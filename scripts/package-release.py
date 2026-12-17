"""Package only project deliverables; exclude credentials, live data, caches and local tool state.

  python scripts/package-release.py                  write source-manifest.sha256, the release archive and its SBOM
  python scripts/package-release.py --manifest-only  regenerate source-manifest.sha256 only
  python scripts/package-release.py --check          fail if source-manifest.sha256 does not match the tree
  python scripts/package-release.py --sbom PATH      write the release's SBOM only

The SBOM (CycloneDX 1.6 JSON) lists what the release runs: every pin of requirements.lock.txt, with the sha256 of each
file PyPI publishes for it, and every npm package frontend/dist is built from (frontend/package-lock.json without its
dev dependencies), with its sha512 and license. It is read from the lock files alone, so one commit gives the same
bytes anywhere; SOURCE_DATE_EPOCH, when set, becomes its timestamp. The test and lint tools, the worker and scanner
images and the operator's models are not in it: the images are built from deploy/ by the operator.
"""
from pathlib import Path, PureWindowsPath
import argparse
import base64
from datetime import UTC, datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.2.1"
MANIFEST = "source-manifest.sha256"
PRIVATE = (".env", "local-secrets.", ".data")
# Claude Code configuration for cloud sessions is committed but is not part of the product.
AGENT_STATE = (".claude",)
AGENT_NOTES = ("CLAUDE.md", "AGENTS.md")


def deliverables(root=ROOT):
    # Git decides what ships, so editor or agent state and scratch files never enter a release; the built UI is added explicitly.
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout.decode("utf-8").split("\0")
    built = [p.relative_to(root).as_posix() for p in (root/"frontend"/"dist").rglob("*")]
    names = {name for name in tracked+built if name and name != MANIFEST and (root/name).is_file() and not (root/name).is_symlink()
             and not any(part.startswith(PRIVATE) or part in AGENT_STATE for part in PureWindowsPath(name).parts)
             and name not in AGENT_NOTES}
    return sorted(names, key=PureWindowsPath)


def render(names, root=ROOT):
    # CRLF and Windows path order on every platform, so Linux and Windows reproduce the same committed bytes.
    return "".join(hashlib.sha256((root/name).read_bytes()).hexdigest()+"  "+name+"\r\n" for name in names).encode("utf-8")


def check(root=ROOT):
    expected = render(deliverables(root), root)
    recorded = (root/MANIFEST).read_bytes() if (root/MANIFEST).is_file() else b""
    if expected == recorded:
        return []
    old, new = set(recorded.decode("utf-8").splitlines()), set(expected.decode("utf-8").splitlines())
    return sorted({line.split("  ", 1)[1] for line in old ^ new}, key=PureWindowsPath)


def _python_components(root):
    """The product's Python pins: requirements.lock.txt, which holds exactly what pyproject's dependencies need."""
    text = (root/"requirements.lock.txt").read_text(encoding="ascii")
    components = []
    for entry in re.findall(r"^[A-Za-z0-9][^\r\n]*(?:\r?\n {4}[^\r\n]*)*", text, re.M):
        name, version = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([^ ;\\\r\n]+)", entry).groups()
        purl_name = re.sub(r"[-_.]+", "-", name).lower()
        purl = f"pkg:pypi/{purl_name}@{version}"
        components.append({"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl,
                           # One hash per file PyPI publishes for the release; pip accepts only these.
                           "hashes": [{"alg": "SHA-256", "content": digest} for digest in re.findall(r"--hash=sha256:([0-9a-f]{64})", entry)]})
    return components


def _npm_components(root):
    """The npm packages the built console is made of: the lock's packages that are not development dependencies."""
    packages = json.loads((root/"frontend"/"package-lock.json").read_text(encoding="utf-8"))["packages"]
    components = []
    for path, info in sorted(packages.items()):
        if not path or info.get("dev") or info.get("devOptional"):
            continue
        name = path.rsplit("node_modules/", 1)[-1]
        purl = "pkg:npm/" + name.replace("@", "%40", 1) + "@" + info["version"]
        component = {"type": "library", "bom-ref": purl, "name": name, "version": info["version"], "purl": purl}
        algorithm, _, value = info.get("integrity", "").partition("-")
        if algorithm == "sha512":
            component["hashes"] = [{"alg": "SHA-512", "content": base64.b64decode(value).hex()}]
        if info.get("license"):
            component["licenses"] = [{"expression": info["license"]}]
        components.append(component)
    return components


def sbom(root=ROOT):
    """The release's CycloneDX 1.6 SBOM as bytes: reproducible from the lock files, its serial number derived from them."""
    project = "pkg:generic/vibe-audit@" + VERSION
    python, npm = _python_components(root), _npm_components(root)
    lock = json.loads((root/"frontend"/"package-lock.json").read_text(encoding="utf-8"))["packages"][""]
    direct = [re.split(r"[\[=<>!~ ]", spec, maxsplit=1)[0] for spec in _project_dependencies(root)]
    depends = sorted({c["bom-ref"] for c in python if re.sub(r"[-_.]+", "-", c["name"]).lower() in {re.sub(r"[-_.]+", "-", d).lower() for d in direct}}
                     | {c["bom-ref"] for c in npm if c["name"] in lock.get("dependencies", {})})
    metadata = {"component": {"type": "application", "bom-ref": project, "name": "vibe-audit", "version": VERSION,
                              "licenses": [{"license": {"id": "Apache-2.0"}}], "purl": project},
                "tools": {"components": [{"type": "application", "name": "scripts/package-release.py", "version": VERSION}]}}
    if os.environ.get("SOURCE_DATE_EPOCH"):
        metadata["timestamp"] = datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": metadata,
                "components": python + npm, "dependencies": [{"ref": project, "dependsOn": depends}]}
    body = json.dumps(document, indent=2, sort_keys=True)
    document["serialNumber"] = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "vibe-audit-sbom:" + hashlib.sha256(body.encode()).hexdigest()))
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _project_dependencies(root):
    import tomllib
    return tomllib.loads((root/"pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]


def package(root=ROOT):
    names = deliverables(root)
    (root/MANIFEST).write_bytes(render(names, root))
    names.append(MANIFEST)
    archive = root.parent/("vibe-audit-"+VERSION+".zip")
    bill = sbom(root)
    # The SBOM goes into the archive and next to it, where a scanner can read it without unpacking anything.
    sbom_file = root.parent/("vibe-audit-"+VERSION+".cdx.json")
    sbom_file.write_bytes(bill)
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as output:
        for name in names:
            output.write(root/name, "vibe-audit/"+name)
        output.writestr("vibe-audit/sbom.cdx.json", bill)
    with zipfile.ZipFile(archive) as output:
        assert output.testzip() is None
        packed = output.namelist()
        assert "vibe-audit/frontend/dist/index.html" in packed
        assert "vibe-audit/docs/VALIDATION.md" in packed
        assert output.read("vibe-audit/sbom.cdx.json") == bill
        assert not any(part.startswith(PRIVATE) or part in {".claude", ".git", "node_modules", "__pycache__"} for name in packed for part in Path(name).parts[1:])
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(".zip.sha256").write_text(checksum+"  "+archive.name+"\n", encoding="ascii")
    return {"archive": str(archive), "files": len(names), "bytes": archive.stat().st_size, "sha256": checksum,
            "sbom": str(sbom_file), "sbom_sha256": hashlib.sha256(bill).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--manifest-only", action="store_true")
    mode.add_argument("--sbom", metavar="PATH", type=Path)
    args = parser.parse_args()
    if args.check:
        stale = check()
        if stale:
            print(MANIFEST+" does not match the tree; regenerate with --manifest-only:\n  "+"\n  ".join(stale), file=sys.stderr)
            return 1
        print(MANIFEST+" matches "+str(len(deliverables()))+" files")
    elif args.sbom:
        bill = sbom()
        args.sbom.write_bytes(bill)
        print(json.dumps({"sbom": str(args.sbom), "components": len(json.loads(bill)["components"]), "sha256": hashlib.sha256(bill).hexdigest()}))
    elif args.manifest_only:
        names = deliverables()
        (ROOT/MANIFEST).write_bytes(render(names))
        print(json.dumps({"manifest": MANIFEST, "files": len(names)}))
    else:
        print(json.dumps(package()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
