"""Inventory locally built Docker images without executing them or mounting the daemon in Trivy."""
import argparse
import csv
from collections import Counter
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import unquote

# Trivy 0.77.0, multi-platform index.
TRIVY = "aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
ROOT = Path(__file__).resolve().parents[1]


def packages(bill):
    result = set()
    for component in bill["components"]:
        purl = component.get("purl", "")
        if not purl.startswith(("pkg:pypi/", "pkg:npm/", "pkg:deb/", "pkg:golang/")):
            continue
        kind, path = unquote(purl.split("?", 1)[0]).split("/", 1)
        name, version = path.rsplit("@", 1)
        if kind == "pkg:pypi":
            name = re.sub("[-_.]+", "-", name.lower())
        result.add(f"{kind}/{name}@{version}")
    return result


SCANNERS = {
    "gitleaks": ("usr/local/bin/gitleaks", "pkg:golang/github.com/zricethezav/gitleaks/v8@v8.30.1"),
    "osv": ("usr/local/bin/osv-scanner", "pkg:golang/github.com/google/osv-scanner/v2@v2.8.0"),
}


def required_packages(role, actual, results):
    """Minimum inventory for the pinned Debian/Python base and each executable."""
    types = {r.get("Type") for r in results if r.get("Class") == "lang-pkgs"}
    if "python-pkg" not in types or (role == "tools" and "node-pkg" not in types):
        raise ValueError("Missing language scan")
    required = {"pkg:deb/debian/base-files@13.8+deb13u8", "pkg:deb/debian/libc6@2.41-12+deb13u6", "pkg:pypi/pip@25.0.1"}
    if role in SCANNERS:
        target, module = SCANNERS[role]
        if not any(r.get("Type") == "gobinary" and r.get("Class") == "lang-pkgs" and r.get("Target") == target for r in results):
            raise ValueError("Missing scanner binary result")
        if not any(p.startswith("pkg:golang/stdlib@v") for p in actual):
            raise ValueError("Missing Go standard library")
        required.add(module)
    return required


def advisory_diff(directory, roles):
    """Compare unique HIGH/CRITICAL IDs only after a complete four-image scan."""
    if set(roles) != {"worker", "tools", *SCANNERS}:
        raise ValueError("Incomplete image set")
    with (ROOT / "docs/phase-2-5-advisories.csv").open(encoding="utf-8", newline="") as stream:
        baseline = {r["advisory"] for r in csv.DictReader(stream) if r["current_amd64_priority"] in {"P1", "P2"}}
    current = set()
    for role in roles:
        data = read(directory / role / "vulnerabilities.json")
        current.update(v["VulnerabilityID"] for r in data["Results"] for v in r.get("Vulnerabilities", [])
                       if v["Severity"] in {"HIGH", "CRITICAL"})
    return {"baseline": "phase-2-5 amd64", "added": sorted(current - baseline),
            "still_detected": sorted(current & baseline), "no_longer_detected": sorted(baseline - current)}


def assess(image_id, bill, scan, database, declared=None, *, role=None):
    properties = bill["metadata"]["component"]["properties"]
    ids = [p["value"] for p in properties if p["name"] == "aquasecurity:trivy:ImageID"]
    if ids != [image_id] or scan["Metadata"]["ImageID"] != image_id:
        raise ValueError("Image ID mismatch")
    age = datetime.now(UTC) - datetime.fromisoformat(database["UpdatedAt"])
    if not timedelta() <= age <= timedelta(hours=48):
        raise ValueError("Trivy database is stale or future dated")
    actual = packages(bill)
    if not any(p.startswith("pkg:deb/") for p in actual) or not any(r.get("Class") == "os-pkgs" for r in scan["Results"]):
        raise ValueError("No operating system inventory or vulnerability results")
    expected = packages(declared) if declared else set()
    if declared and not all(any(p.startswith(prefix) for p in expected) for prefix in ("pkg:pypi/", "pkg:npm/", "pkg:deb/")):
        raise ValueError("Incomplete declared tool inventory")
    if role:
        expected.update(required_packages(role, actual, scan["Results"]))
    counts = Counter(v["Severity"] for r in scan["Results"] for v in r.get("Vulnerabilities", []))
    return {"image": image_id, "scanner": TRIVY, "database_updated": database["UpdatedAt"],
            "packages": len(actual), "missing": sorted(expected - actual), "additional": sorted(actual - expected),
            "severity": dict(counts), "blocked": bool(expected - actual or counts["HIGH"] or counts["CRITICAL"])}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def audit(name, image, out, cache, required_arch=None):
    info = json.loads(subprocess.check_output(["docker", "image", "inspect", image]))[0]
    image_id = info["Id"]
    arch = info["Architecture"]
    if required_arch and arch != required_arch:
        raise ValueError(f"Expected {required_arch}, received {arch}")
    if arch not in {"amd64", "arm64"} or not re.fullmatch("sha256:[a-f0-9]{64}", image_id):
        raise ValueError("Unsupported image identity")
    declared = None
    if name == "tools":
        path = out / "declared.cdx.json"
        subprocess.run([sys.executable, str(ROOT / "scripts/package-release.py"), "--tools-sbom", str(path), "--arch", arch], check=True)
        declared = read(path)
    with TemporaryDirectory() as work:
        archive = Path(work) / "image.tar"
        subprocess.run(["docker", "save", "-o", str(archive), image_id], check=True)
        cmd = ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges",
               "-v", f"{archive}:/image.tar:ro", "-v", f"{cache}:/cache:ro", TRIVY, "image", "--cache-dir", "/cache",
               "--cache-backend", "memory", "--disable-telemetry", "--offline-scan", "--skip-db-update",
               "--skip-java-db-update", "--input", "/image.tar"]
        for filename, options in [("inventory.cdx.json", ["--format", "cyclonedx"]),
                                  ("vulnerabilities.json", ["--format", "json", "--scanners", "vuln"])]:
            with (out / filename).open("wb") as stream:
                subprocess.run([*cmd, *options], stdout=stream, check=True)
    result = assess(image_id, read(out / "inventory.cdx.json"), read(out / "vulnerabilities.json"),
                    read(cache / "db/metadata.json"), declared, role=name)
    result.update(architecture=arch, role=name)
    (out / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(name, image_id, arch, result["severity"], len(result["missing"]), "missing")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        counts = result["severity"]
        print(f"::notice::{arch} {name} HIGH={counts.get('HIGH', 0)} CRITICAL={counts.get('CRITICAL', 0)} "
              f"missing={len(result['missing'])}")
    return result["blocked"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--arch", choices=("amd64", "arm64"))
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("images", nargs="+", help="role=image, e.g. worker=vibeaudit-worker:test")
    args = parser.parse_args()
    cache = args.cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    if args.refresh:
        ca = Path("/etc/ssl/certs/ca-certificates.crt")
        trust = ["-v", f"{ca}:{ca}:ro"] if ca.is_file() else []
        subprocess.run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", *trust,
                        "-v", f"{cache}:/cache", TRIVY, "image", "--disable-telemetry",
                        "--cache-dir", "/cache", "--db-repository", "ghcr.io/aquasecurity/trivy-db:2", "--download-db-only"], check=True)
    roles = []
    blocked = False
    for item in args.images:
        name, image = item.split("=", 1)
        if name not in {"worker", "gitleaks", "osv", "tools"} or not image or image.startswith("-"):
            parser.error("Invalid image role or reference")
        out = args.directory / name
        out.mkdir(parents=True, exist_ok=False)
        roles.append(name)
        blocked |= audit(name, image, out, cache, args.arch)
    changes = advisory_diff(args.directory, roles)
    (args.directory / "advisory-diff.json").write_text(json.dumps(changes, indent=2) + "\n", encoding="utf-8")
    sys.exit(int(blocked))
