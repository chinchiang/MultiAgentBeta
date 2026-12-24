"""Compare ZAP libraries with Maven Central. Signature bytes do not establish publisher identity."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import time
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "deploy/zap-maven.lock.json"
MISSING = {"ezmorph-1.0.6.jar", "json-lib-2.4-jdk15.jar"}


def sources(entries, dependencies):
    files = list(dependencies["libraries"].items())
    for plugin in dependencies["plugins"].values():
        files.extend((Path(path).name, digest) for path, digest in plugin["nested"].items())
    if len(files) != len(entries) or dict(files) != {n: row["sha256"] for n, row in entries.items()}:
        raise ValueError("Incomplete or substituted Maven inventory")
    for name, row in entries.items():
        group, artifact, version = (row[k] for k in ("group", "artifact", "version"))
        if (not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", part)
                    for part in [*group.split("."), artifact, version])
                or name != f"{artifact}-{version}" + ("-jdk15.jar" if artifact == "json-lib" else ".jar")):
            raise ValueError("Invalid Maven coordinates")
        sig = row["signature_sha256"]
        if name in MISSING:
            if sig is not None or row["issuer_key_id"] is not None:
                raise ValueError("Review new signature")
        elif (not re.fullmatch("[0-9a-f]{64}", sig or "")
              or not re.fullmatch("[0-9A-F]{16}", row["issuer_key_id"] or "")):
            raise ValueError("Missing signature evidence")
        url = f"https://repo.maven.apache.org/maven2/{group.replace('.', '/')}/{artifact}/{version}/{name}"
        yield url, row["sha256"]
        yield url + ".asc", sig


def fetch(url):
    for attempt in range(4):
        try:
            with urlopen(url, timeout=30) as response:
                return response.read(32 * 1024 * 1024)
        except HTTPError as error:
            if error.code == 404:
                return None
            if error.code not in (429, 500, 502, 503, 504) or attempt == 3:
                raise
        except (URLError, TimeoutError):
            if attempt == 3:
                raise
        time.sleep(2 ** attempt)


def verify(items, read):
    for url, digest in items:
        data = read(url)
        if (hashlib.sha256(data).hexdigest() if data is not None else None) != digest:
            raise ValueError("Review Maven artifact or signature drift: " + url)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, help="Check offline copies instead of downloading")
    args = parser.parse_args()
    dependencies = json.loads((ROOT / "deploy/runtime-components.lock.json").read_bytes())["zap"]["dependencies"]
    items = sources(json.loads(LOCK.read_bytes()), dependencies)

    def cached(url):
        path = args.cache / Path(url).name
        return path.read_bytes() if path.is_file() else None

    verify(items, cached if args.cache else fetch)
    print("57 Maven digests, 55 pinned signature files, 2 missing. Publisher identities not authenticated.")
