"""Assemble the isolated worker and scanner runtime from a pinned Debian Python stage."""
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path("/rootfs")


def install(source, target=None):
    dest = ROOT / (target or source).lstrip("/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, dest)


def query(*argv):
    # Only pinned build-stage binaries and files are inspected, before any user inputs exist.
    return subprocess.check_output(argv, text=True)  # noqa: S603


def assemble():
    # The mounted worker uses asyncio, SSL, subprocess and ctypes. UUID falls back
    # to the standard library implementation without the optional _uuid extension.
    std = Path("/usr/local/lib/python3.12")
    shutil.copytree(std, ROOT / std.relative_to("/"), ignore=shutil.ignore_patterns(
        "__pycache__", "site-packages", "ensurepip", "idlelib", "tkinter", "_tkinter*.so", "turtledemo",
        "_curses*.so", "readline.*.so", "_sqlite3.*.so", "sqlite3", "_uuid.*.so",
        "_dbm.*.so", "_gdbm.*.so", "_crypt.*.so"))
    install("/usr/local/bin/python3.12", "/usr/local/bin/python3")
    install("/usr/local/lib/libpython3.12.so.1.0")
    install("/etc/os-release")
    install("/etc/debian_version")
    install("/etc/ssl/certs/ca-certificates.crt")
    owners = {"base-files", "ca-certificates"}
    paths = set()
    for binary in [Path("/usr/local/bin/python3.12"), *(ROOT / std.relative_to("/") / "lib-dynload").glob("*.so")]:
        listing = query("/usr/bin/ldd", binary)
        if "not found" in listing:
            raise ValueError(listing)
        paths.update(re.findall(r"(?:^\s*|=> )(/\S+) \(", listing, re.M))
    for lib in sorted(paths):
        source = Path(lib).resolve(strict=True)
        if source == Path("/usr/local/lib/libpython3.12.so.1.0"):
            continue
        owner = query("/usr/bin/dpkg-query", "-S", str(source)).split(":")[0]
        owners.add(owner)
        install(lib)
    # Preserve package records for everything copied from the distribution.
    for package in sorted(owners):
        install(f"/usr/share/doc/{package}/copyright")
    records = query("/usr/bin/dpkg-query", "-s", *sorted(owners))
    status = ROOT / "var/lib/dpkg/status"
    status.parent.mkdir(parents=True)
    status.write_text(records, encoding="utf-8")
    for name in ("inputs", "runtime", "broker", "src", "out", "tmp"):
        (ROOT / name).mkdir()
    (ROOT / "tmp").chmod(0o1777)
    (ROOT / "out").chmod(0o1777)
    print(sorted(owners))


if __name__ == "__main__":
    assemble()
