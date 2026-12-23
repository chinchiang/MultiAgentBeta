"""Bind the selected Core files and additional plugins to the ZAP update catalog."""
import hashlib
from pathlib import Path
import tarfile
import xml.etree.ElementTree as ET
import zipfile

VERSION = "2.17.1"
PREFIX = f"ZAP_{VERSION}/"
CATALOG = "20e54f4e01497439f3bd24f20294c3e54421b78c49a40dee619b140a4754dd96"
EXTRA = ("automation-beta-0.62.0.zap", "requester-beta-7.10.0.zap", "commonlib-release-1.45.0.zap")
BUNDLED = ("callhome-release-0.23.0.zap", "database-alpha-0.9.0.zap", "network-beta-0.33.0.zap",
           "pscan-alpha-0.6.0.zap", "pscanrules-release-79.zap", "reports-release-0.46.0.zap")


def verify_catalog(folder):
    data = (folder / "catalog.xml").read_bytes()
    if hashlib.sha256(data).hexdigest() != CATALOG:
        raise ValueError("Unexpected update catalog")
    root = ET.fromstring(data)  # noqa: S314
    if root.findtext("core/version") != VERSION:
        raise ValueError("Unexpected ZAP version")
    for name in (f"ZAP_{VERSION}_Linux.tar.gz", *EXTRA):
        path = folder / ("linux.tar.gz" if name.endswith("gz") else "addons/" + name)
        entry, = [e for e in root.iter() if e.findtext("url", "").endswith("/" + name)]
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if entry.findtext("hash") != "SHA-256:" + digest:
            raise ValueError(f"Catalog mismatch for {name}")


def verify_core(folder):
    with zipfile.ZipFile(folder / "core.zip") as core:
        names = [n for n in core.namelist() if n.startswith(PREFIX) and not n.endswith("/")]
        paths = [n for n in names if n[len(PREFIX):].startswith(("lib/", "license/", "db/", "lang/", "xml/"))]
        paths += [PREFIX + f"zap-{VERSION}.jar", *(PREFIX + "plugin/" + name for name in BUNDLED)]
        if len(paths) != 101 or len(set(names)) != len(names):
            raise ValueError("Unexpected ZAP file selection")
        remaining = set(paths)
        with tarfile.open(folder / "linux.tar.gz", "r|gz") as linux:
            for member in linux:
                if member.name not in paths:
                    continue
                if (member.name not in remaining or not member.isfile() or
                        linux.extractfile(member).read() != core.read(member.name)):
                    raise ValueError(f"ZAP release mismatch for {member.name}")
                remaining.remove(member.name)
        if remaining:
            raise ValueError("Missing ZAP release files")
        for name in paths:
            core.extract(name, folder / "build")
        print("Verified Core files:", len(paths))


if __name__ == "__main__":
    verify_catalog(Path("/"))
    verify_core(Path("/"))
