"""Assemble the isolated worker and scanner runtime from a pinned Debian Python stage."""
from pathlib import Path
import re
import shutil
import sys
import subprocess

ROOT = Path("/rootfs")


def install(source, target=None):
    dest = ROOT / (target or source).lstrip("/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, dest)


def query(*argv):
    # Only pinned build-stage binaries and files are inspected, before any user inputs exist.
    return subprocess.check_output(argv, text=True)  # noqa: S603


def assemble(node=False, python_tools=False, *, profile="combined"):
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
    binaries = [Path("/usr/local/bin/python3.12"), *(ROOT / std.relative_to("/") / "lib-dynload").glob("*.so")]
    if python_tools:
        lib = ROOT / std.relative_to("/")
        if profile in {"combined", "pyrit"}:
            shutil.copytree(std / "sqlite3", lib / "sqlite3")
            sqlite, = (std / "lib-dynload").glob("_sqlite3.*.so")
            install(str(sqlite))
            binaries.append(sqlite)
            install("/native/libsqlite3.so.0", "/usr/lib/libsqlite3.so.0")
        site = std / "site-packages"
        shutil.copytree(site, lib / "site-packages", symlinks=True, ignore=lambda d, names: {
            n for n in names if n == "__pycache__" or (Path(d) == site and (n == "pip" or n.startswith("pip-")))})
        if profile in {"combined", "pyrit"}:
            # Keep the locked build closure intact, project only the text runtime.
            for name in ("PIL", "pillow.libs", "pillow-13.0.0.dist-info", "reportlab", "reportlab-5.0.1.dist-info"):
                shutil.rmtree(lib / "site-packages" / name)
        if profile in {"combined", "schemathesis"}:
            install("/usr/local/bin/st")
        if profile == "semgrep":
            install("/usr/bin/uname", "/usr/local/bin/uname")
            owners.add("coreutils")
            binaries.append(Path("/usr/bin/uname"))
        for alias in ("python", "python3.12"):
            (ROOT / "usr/local/bin" / alias).symlink_to("python3")
        # Wheel extensions load these libraries dynamically. Scan only trusted Debian binaries with ldd.
        for name in ("libodbc.so.2", "libstdc++.so.6", "libgcc_s.so.1", "libpthread.so.0", "librt.so.1",
                     "libdl.so.2", "libutil.so.1", "libresolv.so.2"):
            if name == "libodbc.so.2" and profile not in {"combined", "pyrit"}:
                continue
            library, = Path("/usr/lib").glob("*-linux-gnu/" + name)
            paths.add(str(library).removeprefix("/usr"))
            if name in {"libodbc.so.2", "libstdc++.so.6"}:
                binaries.append(library)
    if node:
        binaries.append(Path("/usr/local/bin/node"))
        # Promptfoo loads the libSQL native addon at runtime.
        realtime, = Path("/usr/lib").glob("*-linux-gnu/librt.so.1")
        paths.add(str(realtime).removeprefix("/usr"))
        install("/usr/local/bin/node")
        shutil.copytree("/opt/vibe-tools", ROOT / "opt/vibe-tools", symlinks=True)
        (ROOT / "node_modules").mkdir()
        (ROOT / "node_modules/playwright").symlink_to("/opt/vibe-tools/node_modules/playwright")
        # Keep the locked CLI bytes intact except for the interpreter path. No shell or env is needed.
        entry = Path("/opt/vibe-tools/node_modules/.bin/promptfoo").resolve(strict=True)
        entry.relative_to("/opt/vibe-tools/node_modules")
        target = ROOT / entry.relative_to("/")
        first, rest = target.read_bytes().split(b"\n", 1)
        if first.strip() != b"#!/usr/bin/env node":
            raise ValueError("Unexpected promptfoo launcher")
        target.write_bytes(b"#!/usr/local/bin/node\n" + rest)
        (ROOT / "usr/local/bin/promptfoo").symlink_to(entry)
    for binary in binaries:
        listing = query("/usr/bin/ldd", binary)
        if "not found" in listing:
            raise ValueError(listing)
        paths.update(re.findall(r"(?:^\s*|=> )(/\S+) \(", listing, re.M))
    for lib in sorted(paths):
        if Path(lib).name == "libsqlite3.so.0" and (ROOT / "usr/lib/libsqlite3.so.0").is_file():
            continue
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
    for name in ("inputs", "runtime", "broker", "out", "tmp"):
        (ROOT / name).mkdir()
    (ROOT / "tmp").chmod(0o1777)
    (ROOT / "out").chmod(0o1777)
    print(sorted(owners))


if __name__ == "__main__":
    assemble(sys.argv[1:] == ["--node"], sys.argv[1:] == ["--python-tools"])
