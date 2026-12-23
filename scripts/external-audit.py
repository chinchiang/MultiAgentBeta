"""Check pinned third-party OCI images without executing their entrypoints."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess

ROOT = Path(__file__).resolve().parents[1]
audit = runpy.run_path(str(ROOT / "scripts/image-audit.py"))
bases = runpy.run_path(str(ROOT / "scripts/check-base-images.py"))
read = audit["read"]
REPOS = {"semgrep": "semgrep/semgrep", "zap": "ghcr.io/zaproxy/zaproxy"}


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify_index(role, row, raw, arch):
    reference = REPOS[role] + "@" + digest(raw)
    if row["reference"] != reference or bases["platforms"](raw) != row["platforms"]:
        raise ValueError("External index or platform drift")
    if role == "zap" and json.loads(raw).get("annotations", {}).get("org.opencontainers.image.source") != (
            "https://github.com/zaproxy/zaproxy"):
        raise ValueError("Unexpected ZAP source")
    return REPOS[role] + "@" + row["platforms"][arch]


def verify_image(child, raw, info, arch):
    if child.split("@")[1] != digest(raw) or info["Os"] != "linux" or info["Architecture"] != arch:
        raise ValueError("External platform mismatch")
    config = json.loads(raw)["config"]["digest"]
    if not re.fullmatch("sha256:[a-f0-9]{64}", config) or config != info["Id"]:
        raise ValueError("External image config mismatch")
    return config


def critical_changes(role, scan):
    """Track #215 findings across severity changes without changing release policy."""
    with (ROOT / "docs/phase-2-6-7-critical.csv").open(encoding="utf-8", newline="") as stream:
        previous = {row["advisory"] for row in csv.DictReader(stream) if row["role"] == role}
    observed = {}
    critical = set()
    for result in scan["Results"]:
        for item in result.get("Vulnerabilities", []):
            key = item["VulnerabilityID"]
            if item["Severity"] == "CRITICAL":
                critical.add(key)
            if key in previous:
                observed.setdefault(key, []).append({"package": item["PkgName"], "severity": item["Severity"],
                                                     "version": item["InstalledVersion"], "fixed": item.get("FixedVersion")})
    return {"still_critical": sorted(previous & critical), "new_critical": sorted(critical - previous),
            "other_severity": sorted(set(observed) - critical), "not_detected": sorted(previous - observed.keys()),
            "matches": observed}


def external_report(role, image, bill, scan, db):
    result = audit["assess"](image, bill, scan, db, external=True)
    types = {r.get("Type") for r in scan["Results"] if r.get("Class") == "lang-pkgs"}
    kind, prefix = ("python-pkg", "pkg:pypi/semgrep@") if role == "semgrep" else ("jar", "pkg:maven/")
    if kind not in types or not any(c.get("purl", "").startswith(prefix) for c in bill["components"]):
        raise ValueError(f"Missing {role} application evidence")
    hits = [{"id": v["VulnerabilityID"], "package": v["PkgName"], "version": v["InstalledVersion"],
             "severity": v["Severity"], "fixed": v.get("FixedVersion"), "target": r["Target"]}
            for r in scan["Results"] for v in r.get("Vulnerabilities", []) if v["Severity"] in {"HIGH", "CRITICAL"}]
    # No third-party findings have been accepted. Never derive allowances from the current scan.
    result.update(role=role, regressions=hits, components=len(bill["components"]),
                  critical_changes=critical_changes(role, scan))
    return result


def run(role, arch, directory, cache):
    row = read(ROOT / "deploy/external-images.lock.json")[role]
    ref = row["reference"]
    if not re.fullmatch(re.escape(REPOS[role]) + "@sha256:[0-9a-f]{64}", ref):
        raise ValueError("Unexpected repository or unpinned reference")
    for file in ("scripts/provision-runtime.py", ".github/workflows/integration.yml"):
        if ref not in (ROOT / file).read_text(encoding="utf-8"):
            raise ValueError(f"External reference drift in {file}")
    out = directory / role
    out.mkdir(parents=True, exist_ok=False)
    index = bases["inspect"](ref)
    child = verify_index(role, row, index, arch)
    manifest = bases["inspect"](child)
    (out / "index.json").write_bytes(index)
    (out / "manifest.json").write_bytes(manifest)
    subprocess.run(["bash", "scripts/retry-rate-limited.sh", "docker", "pull", child], check=True)
    info, = json.loads(subprocess.check_output(["docker", "image", "inspect", child]))
    image = verify_image(child, manifest, info, arch)
    cache.mkdir(parents=True, exist_ok=True)
    audit["refresh_db"](cache)
    if role == "zap":
        audit["refresh_db"](cache, java=True)
    audit["scan_archive"](image, out, cache)
    result = external_report(role, image, read(out / "inventory.cdx.json"), read(out / "vulnerabilities.json"),
                             read(cache / "db/metadata.json"))
    result.update(architecture=arch, reference=ref, manifest=child, publisher_signature="unverified")
    (out / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    vex = audit["openvex"](directory, [role])
    (out / "openvex.json").write_text(json.dumps(vex, indent=2) + "\n", encoding="utf-8")
    print(arch, role, image, result["severity"])
    return int(result["blocked"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=REPOS)
    parser.add_argument("arch", choices=("amd64", "arm64"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--cache", required=True, type=Path)
    args = parser.parse_args()
    raise SystemExit(run(args.role, args.arch, args.directory, args.cache.resolve()))
