"""Reconcile Debian distribution matches against a separately authenticated binary package."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = runpy.run_path(str(ROOT / "deploy/worker/glibc.py"))
VERSION = PACKAGE["VERSION"]
ADVISORY = "CVE-2026-146838"


def validate_tracker(entry):
    sid = entry["releases"]["sid"]
    if (sid["status"] != "resolved" or sid["fixed_version"] != "2.43-10"
            or sid["repositories"]["sid"] != VERSION):
        raise ValueError(f"Reassess glibc source and fixed version for {ADVISORY}: expected sid {VERSION}, "
                         f"resolved in 2.43-10, observed {sid!r}")


CHECKED = {"bzip2recover", "chown", "chgrp", "sort", "uniq", "unexpand", "coreutils", "busybox", "toybox"}


def exported_files(image, names):
    """Read the merged root independently of the image's interpreter and its own receipt."""
    container = subprocess.check_output(["docker", "create", "--network=none", "--entrypoint", "python3", image],
                                        text=True).strip()
    if not re.fullmatch("[a-f0-9]{64}", container):
        raise ValueError("Unexpected disposable container ID")
    found = {}
    matches = []
    gcc = {}
    try:
        with subprocess.Popen(["docker", "export", container], stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
                for item in archive:
                    # Check the full merged filesystem, including aliases outside PATH.
                    if Path(item.name).name in CHECKED and not item.isdir():
                        matches.append(item.name)
                    if Path(item.name).name == "libgcc_s.so.1":
                        if not item.isfile() or item.name in gcc:
                            raise ValueError("Unexpected libgcc alias")
                        gcc[item.name] = hashlib.file_digest(archive.extractfile(item), "sha256").hexdigest()
                        continue
                    if Path(item.name).name not in names:
                        continue
                    if not item.isfile() or "/" + item.name in found:
                        raise ValueError("Unexpected libc alias in runtime")
                    found["/" + item.name] = hashlib.file_digest(archive.extractfile(item), "sha256").hexdigest()
            proc.stdout.read()
            if proc.wait():
                raise ValueError("Runtime export failed")
    finally:
        subprocess.run(["docker", "rm", "-v", container], check=True, stdout=subprocess.DEVNULL)
    return found, sorted(matches), gcc


def validate_projection(receipt, arch, expected, observed):
    files = receipt["files"]
    if (receipt["architecture"] != arch or receipt["version"] != VERSION
            or receipt["package_sha256"] != PACKAGE["DIGESTS"][arch]
            or receipt["source"] != PACKAGE["ARCHIVE"] + f"libc6_{VERSION}_{arch}.deb"
            or files != observed or not files
            or any(expected.get(Path(path).name) != value for path, value in files.items())):
        changed = sorted(k for k in files.keys() | observed.keys() if files.get(k) != observed.get(k))
        raise ValueError(f"glibc projection mismatch, differing paths: {changed}")
    loader = {"amd64": "ld-linux-x86-64.so.2", "arm64": "ld-linux-aarch64.so.1"}[arch]
    mapped = set(receipt["mapped"])
    if not mapped <= files.keys() or not {"libc.so.6", loader} <= {Path(p).name for p in mapped}:
        raise ValueError("Unverified runtime loader")


def verify(image, arch, reference):
    entry = json.loads((reference / "tracker.json").read_bytes())
    validate_tracker(entry)
    deb = reference / f"libc6_{VERSION}_{arch}.deb"
    PACKAGE["verify"](deb, arch)
    with tempfile.TemporaryDirectory() as temp:
        subprocess.run(["dpkg-deb", "-x", str(deb), temp], check=True)
        expected = {p.name: PACKAGE["digest"](p) for p in Path(temp).glob("usr/lib/*-linux-gnu/*.so*") if p.is_file()}
    measured = json.loads(subprocess.check_output([
        "docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "-v", f"{ROOT}/scripts/verify-glibc.py:/verify.py:ro",
        "--entrypoint", "python3", image, "-I", "/verify.py"], timeout=60))
    files, matches, gcc = exported_files(image, expected)
    measured["libgcc"] = dict(image=image, files=gcc)
    validate_projection(measured, arch, expected, files)
    measured["program_inventory"] = dict(image=image, checked=sorted(CHECKED), matches=matches)
    return dict(measured, image=image, advisory=ADVISORY, suite="sid", tracker=entry["releases"]["sid"])


def fixed_match(scan, proof):
    """Only a unique Debian 13 package match may be resolved by the exact sid evidence."""
    if scan["Metadata"]["ImageID"] != proof["image"]:
        raise ValueError("Wrong image for glibc verification")
    hits = [(row, hit) for row in scan["Results"] for hit in row.get("Vulnerabilities", [])
            if hit["VulnerabilityID"] == ADVISORY]
    if len(hits) != 1:
        return None
    row, hit = hits[0]
    if (scan["Metadata"].get("OS") != {"Family": "debian", "Name": "13.8"}
            or row.get("Class") != "os-pkgs" or row.get("Type") != "debian" or hit.get("DataSource", {}).get("ID") != "debian"
            or hit["PkgName"] != "libc6" or hit["InstalledVersion"] != VERSION or hit["Severity"] != "HIGH"
            or hit.get("FixedVersion") or hit.get("Status") != "affected"
            or hit.get("PkgIdentifier", {}).get("PURL") !=
            f"pkg:deb/debian/libc6@{VERSION}?arch={proof['architecture']}&distro=debian-13.8"):
        return None
    return (ADVISORY, "libc6", VERSION, "HIGH")
