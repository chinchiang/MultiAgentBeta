"""Check reviewed Docker indexes offline and report newer candidates without changing pins."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "public.ecr.aws/docker/library/"


def platforms(raw):
    result = {}
    for row in json.loads(raw)["manifests"]:
        platform = row["platform"]
        arch = platform["architecture"]
        if platform["os"] == "linux" and arch in {"amd64", "arm64"}:
            if arch in result or not re.fullmatch("sha256:[0-9a-f]{64}", row["digest"]):
                raise ValueError("Invalid or duplicate manifest")
            result[arch] = row["digest"]
    if set(result) != {"amd64", "arm64"}:
        raise ValueError("Both architectures are required")
    return result


def check(root=ROOT):
    lock = json.loads((root / "deploy/base-images.lock.json").read_text())
    if set(lock) != {"node", "rust", "python", "golang"}:
        raise ValueError("Missing builder or runtime image")
    refs = {}
    for name, row in lock.items():
        if set(row["platforms"]) != {"amd64", "arm64"} or not all(
            re.fullmatch("sha256:[a-f0-9]{64}", value) for value in [row["index"], *row["platforms"].values()]
        ):
            raise ValueError("Invalid image lock")
        refs[name] = f"{REGISTRY}{name}@{row['index']}"
    stages = {
        "worker/Dockerfile.tools": ["node", "python"],
        "worker/Dockerfile.tools.locked": ["node", "python", "rust", "python", "scratch", "python", "scratch"],
        "scanners/Dockerfile.gitleaks": ["golang", "python", "scratch"],
        "scanners/Dockerfile.osv": ["golang", "python", "scratch"],
        "rebuild/Dockerfile.zap": ["python", "buildpython", "scratch"],
        "rebuild/Dockerfile.tools": ["python", "rust", "python", "python-deps", "schema-input", "python-deps", "pyrit-input", "scratch", "scratch"],
        "rebuild/Dockerfile.glibc": ["python", "scratch"],
        "rebuild/Dockerfile.semgrep": ["python", "build", "scratch"],
        "rebuild/Dockerfile.sqlite": ["rust", "scratch"],
    }
    for file, names in stages.items():
        text = (root / "deploy" / file).read_text()
        if re.findall(r"^FROM\s+(\S+)", text, re.M | re.I) != [refs.get(name, name) for name in names]:
            raise ValueError(f"Base image drift in {file}")
    external_zap = (root / "deploy/external/Dockerfile.zap").read_text()
    if [ref for ref in re.findall(r"^FROM\s+(\S+)", external_zap, re.M | re.I) if ref.startswith(REGISTRY)] != [refs["python"]]:
        raise ValueError("Base image drift in external/Dockerfile.zap")
    worker = (root / "deploy/worker/Dockerfile").read_text()
    if re.findall(r"^FROM\s+(\S+)", worker, re.M | re.I) != ["${BASE_IMAGE}", "scratch"]:
        raise ValueError("Unexpected worker base")
    for file in (".github/workflows/image-audit.yml", ".github/workflows/integration.yml", "docs/LINUX_SETUP.md"):
        text = (root / file).read_text(encoding="utf-8")
        if refs["python"] not in text or any(x != refs["python"] for x in re.findall(r"BASE_IMAGE=(\S+)", text)):
            raise ValueError(f"Worker base drift in {file}")
    deb = json.loads((root / "deploy/debian-packages.lock.json").read_text())
    tools = (root / "deploy/worker/Dockerfile.tools.locked").read_text()
    for file in ("worker/Dockerfile.tools.locked", "rebuild/Dockerfile.zap", "rebuild/Dockerfile.tools", "external/Dockerfile.zap"):
        text = (root / "deploy" / file).read_text()
        if re.findall(r"snapshot=(\d+T\d+Z)", text) != [deb["snapshot"]]:
            raise ValueError(f"Snapshot drift in {file}")
    for row in deb["platforms"].values():
        if any(pin.replace("@", "=") not in tools for pin in row["tools_extra"]):
            raise ValueError("Debian tool pin drift")
    return lock


def inspect(ref):
    return subprocess.check_output(["docker", "buildx", "imagetools", "inspect", "--raw", ref], timeout=120)


def upstream(lock):
    changed = []
    for name, row in lock.items():
        ref = REGISTRY + name
        raw = inspect(ref + "@" + row["index"])
        if "sha256:" + hashlib.sha256(raw).hexdigest() != row["index"] or platforms(raw) != row["platforms"]:
            raise ValueError(f"Unverified index for {name}")
        candidate = inspect(ref + ":" + row["track"])
        digest = "sha256:" + hashlib.sha256(candidate).hexdigest()
        print(name, row["track"], digest, platforms(candidate))
        if digest != row["index"]:
            changed.append(name)
    if changed:
        raise SystemExit("Review updated base images: " + ", ".join(changed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", action="store_true")
    args = parser.parse_args()
    lock = check()
    if args.upstream:
        upstream(lock)
