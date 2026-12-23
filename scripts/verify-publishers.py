"""Verify production sources. Retired OCI publisher checks are available for historical comparisons."""
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "semgrep": ("semgrep/semgrep", "semgrep/semgrep-proprietary"),
    "zap": ("ghcr.io/zaproxy/zaproxy", "zaproxy/zaproxy"),
}


def verify(lock):
    if set(lock) != set(SOURCES):
        raise ValueError("Incomplete publisher list")
    failed = []
    for role, (repo, source) in SOURCES.items():
        ref = lock[role]["reference"]
        if not re.fullmatch(re.escape(repo) + "@sha256:[0-9a-f]{64}", ref):
            raise ValueError(f"Invalid index for {role}")
        uri = "oci://" + ("docker.io/" if role == "semgrep" else "") + ref
        command = ["gh", "attestation", "verify", uri, "--repo", source, "--signer-repo", source,
                   "--predicate-type", "https://slsa.dev/provenance/v1"]
        for location, flags in (("GitHub", []), ("OCI", ["--bundle-from-oci"])):
            try:
                subprocess.run(command + flags, check=True, timeout=120)
            except (OSError, subprocess.SubprocessError):
                continue
            print(f"{role}: verified {ref} via {location}")
            break
        else:
            failed.append(role)
    if failed:
        raise ValueError("Publisher verification incomplete: " + ", ".join(failed))


def verify_zap():
    recipe = (ROOT / "deploy/rebuild/Dockerfile.zap").read_text()
    for repo, revision in (("zap-admin", "3fa437d1c0065590e12fc58bd31b31fd8f494224"),
                           ("zaproxy", "4e3ddc14f423d433dccc6ebd81c474beb3f8078c")):
        if revision not in recipe:
            raise ValueError("Unexpected ZAP source reference")
        data = json.loads(subprocess.check_output(["gh", "api", f"repos/zaproxy/{repo}/commits/{revision}"], timeout=60))
        proof = data["commit"]["verification"]
        if data["sha"] != revision or proof["verified"] is not True or proof["reason"] != "valid":
            raise ValueError(f"Unverified source for {repo}")
    historical = runpy.run_path(str(ROOT / "deploy/rebuild/build_zap.py"))["HISTORICAL"]
    for name, (tag, expected) in historical.items():
        uri = f"repos/zaproxy/zap-extensions/releases/tags/{tag}"
        release = json.loads(subprocess.check_output(["gh", "api", uri], timeout=60))
        asset, = [a for a in release["assets"] if a["name"] == name]
        if release["tag_name"] != tag or asset["digest"] != "sha256:" + expected:
            raise ValueError("ZAP release digest mismatch")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--historical-oci"]:
            verify(json.loads((ROOT / "deploy/external-images.lock.json").read_text(encoding="utf-8")))
        elif sys.argv[1:] in ([], ["--zap"]):
            verify_zap()
            if not sys.argv[1:]:
                subprocess.run(["bash", "scripts/verify-semgrep-wheel.sh"], check=True)
        else:
            raise ValueError("Unknown publisher scope")
    except ValueError as error:
        sys.exit(str(error))
