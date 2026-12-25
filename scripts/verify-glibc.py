"""Offline check of the native converter exposure, independent of package CVE checks."""
import ctypes
import errno
import hashlib
import json
import locale
import os
import sys
from pathlib import Path


def observe():
    """Exercise local standard library calls only, without target or model traffic."""
    calls = []
    for name in ("bz2", "lzma", "ssl", "pyodbc"):
        try:
            module = __import__(name)
        except ImportError:
            continue
        if name in {"bz2", "lzma"}:
            if module.decompress(module.compress(b"offline")) != b"offline":
                raise RuntimeError("Compression probe failed")
            calls.append(name + ".compress/decompress")
        elif name == "ssl":
            module.SSLContext(module.PROTOCOL_TLS_CLIENT)
            calls.append("ssl.SSLContext")
        else:
            calls.append("import pyodbc")
    executables = ["chown", "chgrp", "sort", "uniq", "unexpand", "ldd", "bzip2recover"]
    paths = [str(p) for base in ("/usr/bin", "/bin", "/usr/local/bin") for name in executables
             if (p := Path(base) / name).is_file() and os.access(p, os.X_OK)]
    names = ("libbz2.", "liblzma.", "libssl.", "libcrypto.", "libodbc.", "libc.", "libgcc_s.", "libstdc++.")
    loaded = {line.split()[-1] for line in Path("/proc/self/maps").read_text().splitlines()
              if "/" in line and Path(line.split()[-1]).name.startswith(names)}
    return dict(calls=calls, executable_paths=paths, mapped=sorted(loaded))


def verify():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.gnu_get_libc_version.restype = ctypes.c_char_p
    libc.iconv_open.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    libc.iconv_open.restype = ctypes.c_void_p
    libc.iconv_close.argtypes = [ctypes.c_void_p]
    if os.getuid() == 0 or os.environ.get("GCONV_PATH") or os.environ.get("LOCPATH"):
        raise RuntimeError("Unexpected runtime identity or locale search path")
    if locale.setlocale(locale.LC_CTYPE) not in {"C", "C.UTF-8", "C.utf8"} or sys.getfilesystemencoding() != "utf-8":
        raise RuntimeError("C or C.UTF-8 locale and Python UTF-8 required")
    for source, target in ((b"UTF-8", b"UTF-8"), (b"CP1255", b"UTF-8"), (b"UTF-8", b"CP1255"),
                           (b"CP1258", b"UTF-8"), (b"UTF-8", b"CP1258")):
        handle = libc.iconv_open(target, source)
        if handle == ctypes.c_void_p(-1).value:
            if source == target or ctypes.get_errno() != errno.EINVAL:
                raise RuntimeError("Unexpected converter error")
        else:
            libc.iconv_close(handle)
            if source != target:
                raise RuntimeError("Native CP1255/CP1258 conversion still available")
    if any(Path("/usr/lib").glob("*/gconv/CP125[58].so")):
        raise RuntimeError("Native CP1255/CP1258 module still present")
    if any(Path("/usr/share/i18n/charmaps").glob("CP125[58]*")):
        raise RuntimeError("Unexpected legacy charmap")
    if Path("/usr/lib/locale/locale-archive").exists() or any(Path("/usr/lib/locale").glob("yi_US*")):
        raise RuntimeError("Unexpected compiled legacy locale or uninspected locale archive")
    receipt = json.loads(Path("/usr/share/doc/libc6/projection.json").read_bytes())
    maps = {line.split()[-1] for line in Path("/proc/self/maps").read_text().splitlines() if "/" in line}
    if libc.gnu_get_libc_version() != b"2.44":
        raise RuntimeError("Unexpected loaded glibc")
    for name, expected in receipt["files"].items():
        path = Path(name)
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise RuntimeError("Changed glibc payload")
    receipt["mapped"] = sorted(maps.intersection(receipt["files"]))
    if not any(name.endswith("/libc.so.6") for name in receipt["mapped"]) or not any(
            "/ld-linux-" in name for name in receipt["mapped"]):
        raise RuntimeError("Missing mapped libc or interpreter")
    receipt["paths"] = observe()
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    verify()
