"""Project the reviewed Debian libc6 files into an assembled scratch root."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.request import urlopen

VERSION = "2.44-7"
ARCHIVE = "https://snapshot.debian.org/archive/debian/20261225T210000Z/pool/main/g/glibc/"
DIGESTS = {
    "amd64": "cc840db481ca03b3f9f124e099248c39ffc77355b81fffc194f9a8333badc0a0",
    "arm64": "279deca7663df1440c912fef0d6745434ef9f2d2bb91b3e494f801f5e68e40ed",
}
DEB = Path("/tmp/verified-libc6.deb")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(path, arch):
    if digest(path) != DIGESTS[arch]:
        raise ValueError("Unreviewed Debian libc6 package")


def project(root, arch, package):
    verify(package, arch)
    control = subprocess.check_output(["/usr/bin/dpkg-deb", "-f", package], text=True)  # noqa: S603
    for line in ("Package: libc6", "Source: glibc", "Version: " + VERSION, "Architecture: " + arch):
        if line not in control.splitlines():
            raise ValueError("Unexpected libc6 control record")
    status = root / "var/lib/dpkg/status"
    records = status.read_text().strip().split("\n\n")
    old, = [r for r in records if r.startswith("Package: libc6\n")]
    if "Architecture: " + arch not in old.splitlines():
        raise ValueError("Mismatched base architecture")
    # Use the builder's ownership list, including the interpreter aliases.
    members = subprocess.check_output(["/usr/bin/dpkg-query", "-L", "libc6"], text=True).splitlines()
    owned = {Path(name).resolve() for name in members if ".so" in Path(name).name}
    files = {}
    with tempfile.TemporaryDirectory() as work:
        subprocess.run(["/usr/bin/dpkg-deb", "-x", package, work], check=True)  # noqa: S603
        by_name = {p.name: p for p in Path(work).glob("usr/lib/*-linux-gnu/*.so*") if p.is_file()}
        for folder in ("lib", "lib64", "usr/lib", "usr/lib64"):
            for path in sorted((root / folder).rglob("*.so*")):
                if not path.is_file() or ("/" / path.relative_to(root)).resolve() not in owned:
                    continue
                source = by_name[path.name]
                if source.is_symlink() or path.is_symlink():
                    raise ValueError("Ambiguous libc6 projection")
                shutil.copy2(source, path)
                files["/" + str(path.relative_to(root))] = digest(path)
        if not any(n.endswith("/libc.so.6") for n in files) or not any("/ld-linux-" in n for n in files):
            raise ValueError("Missing libc or ELF interpreter")
        doc = root / "usr/share/doc/libc6"
        shutil.copy2(Path(work) / "usr/share/doc/libc6/copyright", doc / "copyright")
    records[records.index(old)] = control.strip().replace("Package: libc6\n", "Package: libc6\nStatus: install ok installed\n", 1)
    status.write_text("\n\n".join(records) + "\n\n")
    receipt = dict(version=VERSION, architecture=arch, package_sha256=digest(package), files=files,
                   source=ARCHIVE + f"libc6_{VERSION}_{arch}.deb")
    (doc / "projection.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    arch = subprocess.check_output(["/usr/bin/dpkg", "--print-architecture"], text=True).strip()
    if sys.argv[1:] == ["download"] and arch in DIGESTS:
        with urlopen(ARCHIVE + f"libc6_{VERSION}_{arch}.deb", timeout=90) as stream, DEB.open("xb") as target:  # noqa: S310
            shutil.copyfileobj(stream, target)
        verify(DEB, arch)
    elif sys.argv[1:] == ["project"]:
        project(Path("/rootfs"), arch, DEB)
    else:
        raise SystemExit("Expected download or project")
