"""Bind the native audit receipts to the checked-out release inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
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


def identity(summary, bill, scan, role, arch):
    image = summary["image"]
    ids = [p["value"] for p in bill["metadata"]["component"]["properties"] if p["name"] == "aquasecurity:trivy:ImageID"]
    if (not re.fullmatch("sha256:[a-f0-9]{64}", image) or ids != [image] or scan["Metadata"]["ImageID"] != image
            or (summary["role"], summary["architecture"]) != (role, arch) or not bill["components"]):
        raise ValueError(f"Unbound image evidence for {role}/{arch}")
    return image


def collect(root, revision):
    if not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("Expected commit SHA")
    rows = []
    for runner, arch in (("ubuntu-24.04", "amd64"), ("ubuntu-24.04-arm", "arm64")):
        for role, recipe in RECIPES.items():
            prefix = f"external-{role}" if role in {"zap", "semgrep"} else "image-audit"
            folder = root / f"{prefix}-{revision}-{runner}" / role
            summary = read(folder / "summary.json")
            bill = folder / "inventory.cdx.json"
            scan = folder / "vulnerabilities.json"
            image = identity(summary, read(bill), read(scan), role, arch)
            row = dict(role=role, architecture=arch, image=image, recipe=recipe, scanner=summary["scanner"],
                       recipe_sha256=sha(ROOT / "deploy" / recipe), inventory_sha256=sha(bill), scan_sha256=sha(scan),
                       blocked=summary["blocked"], severity=summary["severity"])
            if role == "zap":
                proof = read(folder / "build.json")
                if (proof["jar_sha256"] not in (ROOT / "deploy" / recipe).read_text()
                        or len(proof["dependencies"]["plugins"]) != 9 or len(proof["dependencies"]["libraries"]) != 30):
                    raise ValueError("Incomplete ZAP receipt")
                row["build"] = proof
            elif role == "semgrep":
                row["lock_sha256"] = sha(ROOT / "deploy/rebuild/semgrep.txt")
                row["osv"] = read(folder / "osv.json")
                if len(row["osv"]) != 1 or row["osv"][0]["package"] != "semgrep":
                    raise ValueError("Missing Semgrep inventory")
            elif role == "tools":
                proof = read(folder / "sqlite.json")
                component, = [c for c in read(folder / "measured.cdx.json")["components"] if c["name"] == "sqlite"]
                if component["hashes"] != [{"alg": "SHA-256", "content": proof["sha256"]}] or not proof["pyrit_metadata_sha256"]:
                    raise ValueError("Wrong SQLite digest or missing text profile")
                row["native"] = proof
            rows.append(row)
    if len({row["image"] for row in rows}) != 16:
        raise ValueError("Missing or repeated runtime image")
    return dict(commit=revision, manifest_sha256=sha(ROOT / "source-manifest.sha256"), runtimes=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("commit")
    args = parser.parse_args()
    print(json.dumps(collect(args.directory, args.commit), indent=2, sort_keys=True))
