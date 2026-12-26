"""Record immutable image IDs from an already provisioned local Docker daemon."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import quote

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
from vibe_audit.worker_entry import docker_api

# Pin both upstream indexes by digest. Historical validation receipts retain their original image IDs.
SCANNER_BASE="public.ecr.aws/docker/library/python@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
SEMGREP_LABEL="org.vibeaudit.semgrep"
SEMGREP_IMAGE="semgrep/semgrep@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402"  # 1.190.0
ZAP_REPLACEMENTS="de0efa917fea9aab58ff49f22e6b46cdb67a18ebbe15edac466148fb8c5d198b"
ZAP_JAR="49458d1a9b43a3187b0a674ab835bf71e2bc07229cf2abb224402eedade8e90b"
ZAP_IMAGE="ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"  # 2.17.1
REFERENCES={"worker":"vibeaudit-worker:test","semgrep":"vibeaudit-semgrep:1.190.0-core2",
    "gitleaks":"vibeaudit-gitleaks:8.30.1-va2","osv":"vibeaudit-osv:2.8.0-va2",
    "zap":"vibeaudit-zap:2.17.1-src2","pyrit":"vibeaudit-tools-python:integration",
    "schemathesis":"vibeaudit-schemathesis:integration",
    **{tool:"vibeaudit-tools-node:integration" for tool in ("playwright","promptfoo")}}

DIGEST_REFERENCE=re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")
BASE_LABEL="org.opencontainers.image.base.name"

def worker_base(image):
    """deploy/worker/Dockerfile records its BASE_IMAGE in the OCI base-image label and refuses tags.
    An image without a digest-pinned label was not built from that recipe, so its ID is not recorded.
    The label is self-declared: anyone who can build or tag images on the Docker daemon can set it, and an
    image built FROM a labeled worker inherits it, so a present label is a claim, not proof of the base image."""
    base=((image.get("Config") or {}).get("Labels") or {}).get(BASE_LABEL)
    if not isinstance(base,str) or not DIGEST_REFERENCE.fullmatch(base):
        raise SystemExit("Worker image has no digest-pinned "+BASE_LABEL+" label; rebuild it from "
                         "deploy/worker/Dockerfile with BASE_IMAGE=<name>@sha256:<digest>")
    return base

def provenance(tool,reference,image):
    """What docs/runtime-images.json keeps of one image. Created tells a rebuild from a build-cache hit: both
    can come with an ID the last record does not have, as when the same image is read from another image store."""
    entry={"reference":reference,"image_id":image["Id"],"repository_digests":image.get("RepoDigests",[]),
           "created":image.get("Created")}
    if tool=="worker":
        entry["base_image_label"]=worker_base(image)
    if tool in {"zap", "semgrep"}:
        expected = SCANNER_BASE
        labels = image["Config"].get("Labels") or {}
        if tool == "zap" and (labels.get("org.vibeaudit.zap.jar") != ZAP_JAR
                              or labels.get("org.vibeaudit.zap.replacements") != ZAP_REPLACEMENTS):
            raise SystemExit("Expected source-built ZAP")
        if tool == "semgrep" and (image["Config"].get("Labels") or {}).get(SEMGREP_LABEL) != "core-1.190.0-r2":
            raise SystemExit("Expected native Semgrep Core")
        if worker_base(image) != expected:
            raise SystemExit("Unexpected upstream image for " + tool)
        entry["base_image_label"] = expected
    return entry

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--work-root",default="/var/lib/vibeaudit/workers")
    parser.add_argument("--database-env",default="VIBEAUDIT_DATABASE_URL")
    parser.add_argument("--offline-db",default="/opt/vibeaudit/osv")
    parser.add_argument("--static-only",action="store_true")
    args=parser.parse_args()
    if os.name!="posix" or not re.fullmatch(r"VIBEAUDIT_[A-Z0-9_]+",args.database_env):
        parser.error("Use local Linux and a VIBEAUDIT_* database credential reference")
    images={}
    recorded={}
    for tool,reference in REFERENCES.items():
        if args.static_only and tool not in {"worker","semgrep","gitleaks","osv"}:
            continue
        status,data=docker_api("GET","/images/"+quote(reference,safe="")+"/json",timeout=20)
        if status!=200:
            raise SystemExit("Missing local provisioned image: "+reference)
        images[tool]=data["Id"]
        recorded[tool]=provenance(tool,reference,data)
    if not args.static_only and len({images[k] for k in ("schemathesis", "pyrit", "promptfoo")}) != 3:
        raise SystemExit("Schemathesis, PyRIT and Node tools require separate images")
    profile={"backend":"docker","work_root":args.work_root,"database_url_env":args.database_env,
             "image_pins":images,"offline_db_dir":args.offline_db,"ttl_seconds":20}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps({"profiles":{"default":profile}},indent=2),encoding="utf-8")
    args.output.with_suffix(".images.json").write_text(json.dumps(recorded,indent=2),encoding="utf-8")
    print("Recorded "+str(len(images))+" local immutable image IDs; model capability tests remain separate.")

if __name__=="__main__":
    main()
