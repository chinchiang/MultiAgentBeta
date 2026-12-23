"""Apply the audited text-only dependency profile to the hash-locked PyRIT wheel."""
import base64
import csv
import hashlib
from importlib import metadata, util
from pathlib import Path

SOURCE = "5b34dcdc7ce7374504da17b3a9a60e5e41f25bef95bedc4d089feff2fa80cdad"
MEDIA = (b"pillow>=12.2.0", b"reportlab>=4.4.4")


def project(data):
    if hashlib.sha256(data).hexdigest() != SOURCE:
        raise ValueError("Unreviewed PyRIT metadata")
    for requirement in MEDIA:
        line = b"Requires-Dist: " + requirement
        if data.count(line + b"\r\n") != 1:
            raise ValueError("Unexpected PyRIT dependency")
        data = data.replace(line + b"\r\n", line + b'; extra == "vibeaudit-media"\r\n')
    return data.replace(b"\r\n\r\n", b"\r\nProvides-Extra: vibeaudit-media\r\nX-VibeAudit-Profile: text\r\n\r\n", 1)


def apply():
    for name in ("PIL", "reportlab"):
        if util.find_spec(name) is not None:
            raise ValueError("Media packages are forbidden in text builds")
    dist = metadata.distribution("pyrit")
    if dist.version != "1.1.0":
        raise ValueError("Unreviewed PyRIT version")
    member = "pyrit-1.1.0.dist-info/METADATA"
    path = Path(dist.locate_file(member))
    record = path.with_name("RECORD")
    data = project(path.read_bytes())
    with record.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.reader(stream))
    entry, = [row for row in rows if row[0] == member]
    digest = hashlib.sha256(data).digest()
    entry[1:] = ["sha256=" + base64.urlsafe_b64encode(digest).decode().rstrip("="), str(len(data))]
    path.write_bytes(data)
    with record.open("w", newline="", encoding="utf-8") as stream:
        csv.writer(stream).writerows(rows)
    print("PyRIT text profile METADATA SHA-256", SOURCE, digest.hex())


if __name__ == "__main__":
    apply()
