"""Offline verification from the trusted tag checkout before signing."""
import argparse
from datetime import UTC, datetime
import hashlib
from pathlib import Path
import runpy
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = runpy.run_path(str(ROOT / "scripts/package-release.py"))
RUNTIME = runpy.run_path(str(ROOT / "scripts/runtime-provenance.py"))


def bills():
    yield "", "sbom", PACKAGE["sbom"]()
    for arch in PACKAGE["TOOL_IMAGE_ARCHITECTURES"]:
        yield f"-tools-{arch}", f"tools-sbom-{arch}", PACKAGE["tools_sbom"](arch=arch)
        for runtime in ("python", "node"):
            key = f"{runtime}-{arch}"
            yield f"-tools-{key}", f"tools-sbom-{key}", PACKAGE["tools_sbom"](arch=arch, runtime=runtime)
        for role in ("gitleaks", "osv"):
            key = f"{role}-{arch}"
            yield "-" + key, key, PACKAGE["scanner_sbom"](ROOT, role, arch)


def verify(directory, revision, zap_digest, *, enforce_deadlines=False):
    if PACKAGE["check"]():
        raise ValueError("Source manifest mismatch")
    base = "vibe-audit-" + PACKAGE["VERSION"]
    proof = directory / (base + "-runtime.json")
    data = RUNTIME["read"](proof)
    RUNTIME["verify_runtime"](data, revision, zap_digest)
    if enforce_deadlines:
        vex = RUNTIME["VEX"]
        _, overdue = vex["pending"](vex["register"](data), datetime.now(UTC).date())
        if overdue:
            raise ValueError("Overdue risk reviews: " + ", ".join(sorted({row["advisory"] for row in overdue})))
    archive = directory / (base + ".zip")
    sums = directory / (base + ".SHA256SUMS")
    assets = [archive, proof]
    names = PACKAGE["deliverables"]() + [PACKAGE["MANIFEST"]]
    with zipfile.ZipFile(archive) as package:
        for name in names:
            if package.read("vibe-audit/" + name) != (ROOT / name).read_bytes():
                raise ValueError("Unexpected archive content: " + name)
        for suffix, member, expected in bills():
            path = directory / (base + suffix + ".cdx.json")
            assets.append(path)
            name = member + ".cdx.json"
            names.append(name)
            if path.read_bytes() != expected or package.read("vibe-audit/" + name) != expected:
                raise ValueError("Unexpected SBOM: " + name)
        if sorted(package.namelist()) != sorted("vibe-audit/" + name for name in names):
            raise ValueError("Unexpected or duplicate archive entries")
    if set(directory.iterdir()) != {*assets, sums} or any(p.is_symlink() for p in directory.iterdir()):
        raise ValueError("Unexpected release files")
    expected = [hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in assets]
    if sorted(sums.read_text(encoding="ascii").splitlines()) != sorted(expected):
        raise ValueError("Release checksum mismatch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("zap_digest")
    parser.add_argument("--enforce-deadlines", action="store_true")
    args = parser.parse_args()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    verify(args.directory, commit, args.zap_digest, enforce_deadlines=args.enforce_deadlines)
