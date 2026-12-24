"""Bind the native audit receipts to the checked-out release inputs."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import runpy

ROOT = Path(__file__).resolve().parents[1]
AUDIT = runpy.run_path(str(ROOT / "scripts/image-audit.py"))
RECIPES = {
    "worker": "worker/Dockerfile",
    "tools": "worker/Dockerfile.tools.locked",
    "tools-node": "worker/Dockerfile.tools.locked",
    "schemathesis": "rebuild/Dockerfile.tools",
    "gitleaks": "scanners/Dockerfile.gitleaks",
    "osv": "scanners/Dockerfile.osv",
    "semgrep": "rebuild/Dockerfile.semgrep",
    "zap": "rebuild/Dockerfile.zap",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def verify_receipt(folder, summary, revision):
    expected = {name: sha(folder / name) for name in AUDIT["receipt_files"](summary["role"])}
    if (summary.get("schema") != AUDIT["RECEIPT_SCHEMA"] or summary.get("commit") != revision
            or summary.get("scanner") != AUDIT["TRIVY"] or summary.get("files") != expected
            or summary.get("manifest_sha256") != sha(ROOT / "source-manifest.sha256")):
        raise ValueError("Mismatched runtime receipt")
    if summary["role"] == "semgrep":
        expected_osv = [{"package": "semgrep", "version": "1.190.0", "advisories": []}]
        if read(folder / "osv.json") != expected_osv:
            raise ValueError("Unexpected Semgrep version or unresolved advisory")


def identity(summary, bill, scan, role, arch):
    image = summary["image"]
    ids = [p["value"] for p in bill["metadata"]["component"]["properties"] if p["name"] == "aquasecurity:trivy:ImageID"]
    if (not re.fullmatch("sha256:[a-f0-9]{64}", image) or ids != [image] or scan["Metadata"]["ImageID"] != image
            or (summary["role"], summary["architecture"]) != (role, arch) or not bill["components"]):
        raise ValueError(f"Unbound image evidence for {role}/{arch}")
    return image


def verify_advisories(rows):
    tracker = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
    expected = {("sqlite3", identifier) for identifier in tracker["SQLITE_WATCH"]}
    expected.add(("glibc", "CVE-2026-146838"))
    if len(rows) != len(expected) or {(row["source"], row["advisory"]) for row in rows} != expected:
        raise ValueError("Missing, new or duplicate native advisory")
    for row in rows:
        if (row.get("review") is not False or row.get("status") != "open"
                or (row["source"] == "sqlite3" and row.get("version") != tracker["SQLITE_VERSION"])):
            raise ValueError("Review native advisory changes before release")


def collect(root, revision):
    if not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("Expected commit SHA")
    advisories = read(root / "native-advisories.json")
    verify_advisories(advisories)
    verifier = runpy.run_path(str(ROOT / "scripts/glibc-proof.py"))
    rows = []
    for runner, arch in (("ubuntu-24.04", "amd64"), ("ubuntu-24.04-arm", "arm64")):
        for role, recipe in RECIPES.items():
            prefix = f"external-{role}" if role in {"zap", "semgrep"} else "image-audit"
            folder = root / f"{prefix}-{revision}-{runner}" / role
            summary = read(folder / "summary.json")
            verify_receipt(folder, summary, revision)
            bill = folder / "inventory.cdx.json"
            scan = folder / "vulnerabilities.json"
            image = identity(summary, read(bill), read(scan), role, arch)
            row = dict(summary_sha256=sha(folder / "summary.json"), role=role, architecture=arch, image=image, recipe=recipe, scanner=summary["scanner"],
                       recipe_sha256=sha(ROOT / "deploy" / recipe), inventory_sha256=sha(bill), scan_sha256=sha(scan),
                       blocked=summary["blocked"], severity=summary["severity"])
            proof = read(folder / "glibc.json")
            verifier["validate_tracker"]({"releases": {"sid": proof["tracker"]}})
            raw = read(scan)
            match = verifier["fixed_match"](raw, proof)
            counts = Counter(v["Severity"] for r in raw["Results"] for v in r.get("Vulnerabilities", []))
            unresolved = counts["HIGH"] - int(match is not None)
            if (counts != summary["severity"] or unresolved != summary["unresolved_high"]
                    or unresolved or counts["CRITICAL"] or summary["missing"] or summary["blocked"]):
                raise ValueError("Unresolved or inconsistent runtime findings")
            fixed = list(match) if match else None
            if (proof["image"] != image or proof["architecture"] != arch
                    or proof["package_sha256"] != verifier["PACKAGE"]["DIGESTS"][arch]
                    or proof["version"] != verifier["VERSION"] or proof["fixed_match"] != fixed
                    or summary["verified_fixed"] != fixed or not proof["files"]):
                raise ValueError("Unbound glibc proof")
            row["glibc"] = proof
            row["unresolved_high"] = summary["unresolved_high"]
            if role == "zap":
                proof = read(folder / "build.json")
                if (proof["jar_sha256"] not in (ROOT / "deploy" / recipe).read_text()
                        or len(proof["dependencies"]["plugins"]) != 9 or len(proof["dependencies"]["libraries"]) != 30):
                    raise ValueError("Incomplete ZAP receipt")
                row["build"] = proof
            elif role == "semgrep":
                row["lock_sha256"] = sha(ROOT / "deploy/rebuild/semgrep.txt")
                core = read(folder / "core.json")
                if (core["image"] != image or "--hash=sha256:" + core["wheel_sha256"] not in
                        (ROOT / "deploy/rebuild/semgrep.txt").read_text().split()
                        or not all(re.fullmatch("[0-9a-f]{64}", v) for v in core["files"].values())
                        or "semgrep-core" not in core["files"] or not any(k.startswith("libs/") for k in core["files"])
                        or {"libs/libm.so.6", "libs/libresolv.so.2"} & core["files"].keys()):
                    raise ValueError("Unbound Semgrep Core inventory")
                row["core"] = core
                row["osv"] = read(folder / "osv.json")
            elif role == "tools":
                proof = read(folder / "sqlite.json")
                component, = [c for c in read(folder / "measured.cdx.json")["components"] if c["name"] == "sqlite"]
                if component["hashes"] != [{"alg": "SHA-256", "content": proof["sha256"]}] or not proof["pyrit_metadata_sha256"]:
                    raise ValueError("Wrong SQLite digest or missing text profile")
                if (not proof["modules"] or set(proof["modules"]) & {"fts5", "fts5vocab", "zipfile"}
                        or proof["zipfile_functions"] != [] or proof["version"] != "3.55.0"):
                    raise ValueError("Unexpected SQLite runtime capabilities")
                row["native"] = proof
            rows.append(row)
    if len({row["image"] for row in rows}) != 16:
        raise ValueError("Missing or repeated runtime image")
    return dict(schema=AUDIT["RECEIPT_SCHEMA"], commit=revision, manifest_sha256=sha(ROOT / "source-manifest.sha256"),
                native_advisories=advisories, runtimes=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("commit")
    args = parser.parse_args()
    print(json.dumps(collect(args.directory, args.commit), indent=2, sort_keys=True))
