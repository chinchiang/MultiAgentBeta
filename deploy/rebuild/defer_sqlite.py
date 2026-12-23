"""Defer pyrate-limiter's optional SQLite imports only in the isolated st runtime."""
import base64
import csv
import hashlib
from importlib import metadata
import json
from pathlib import Path
import re

ORIGINAL = {
    "pyrate_limiter/utils.py": "40870bbd45defed1de03f56f356af50fe2f9b7dc402d4bbe5d645e3cf846f227",
    "pyrate_limiter/buckets/sqlite_bucket.py": "4c2b6520df73cb67cd00fcdc56d466ae10140f73573f3cdaf2fc6996e4eaa8f6",
}


def defer(name, data):
    if hashlib.sha256(data).hexdigest() != ORIGINAL[name]:
        raise ValueError(f"Review new upstream file: {name}")
    text = data.decode().replace("import sqlite3\n", "").replace("sqlite3.Connection", '"sqlite3.Connection"')
    text, count = re.subn(r"^( +)(\w+ = sqlite3\.connect\()", r"\1import sqlite3\n\1\2", text, flags=re.M)
    if count != 1:
        raise ValueError("Unexpected SQLite connection path")
    compile(text, name, "exec")
    return text.encode()


def main():
    dist = metadata.distribution("pyrate-limiter")
    if dist.version != "4.5.0":
        raise ValueError("Review updated limiter")
    record = Path(dist.locate_file("pyrate_limiter-4.5.0.dist-info/RECORD"))
    with record.open(newline="") as stream:
        rows = list(csv.reader(stream))
    changes = {}
    for row in rows:
        name = row[0]
        if name in ORIGINAL:
            path = Path(dist.locate_file(name))
            data = defer(name, path.read_bytes())
            path.write_bytes(data)
            digest = hashlib.sha256(data)
            changes[name] = {"upstream": ORIGINAL[name], "local": digest.hexdigest()}
            row[1:] = ["sha256=" + base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode(), str(len(data))]
    if changes.keys() != ORIGINAL.keys():
        raise ValueError("Incomplete wheel record")
    with record.open("w", newline="") as stream:
        csv.writer(stream).writerows(rows)
    Path("/limiter-changes.json").write_text(json.dumps(changes, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
