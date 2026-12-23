"""Repack only the locally compiled base2048 wheel before installation."""
import base64
import csv
import hashlib
import io
import json
from pathlib import Path
import zipfile


def normalize(data):
    bill = json.loads(data)
    if bill["bomFormat"] != "CycloneDX" or bill["metadata"]["component"]["name"] != "base2048":
        raise ValueError("Unexpected embedded SBOM")
    # Optional per-invocation fields from cargo-cyclonedx. Preserve all component and dependency data.
    del bill["serialNumber"], bill["metadata"]["timestamp"]
    return (json.dumps(bill, sort_keys=True, separators=(",", ":")) + "\n").encode()


def repack(source, target):
    wheel, = source.glob("base2048-0.1.3+vibeaudit.1-*.whl")
    original = hashlib.sha256(wheel.read_bytes()).hexdigest()
    if (source / "requirements.txt").read_text().strip() != f"{wheel} --hash=sha256:{original}":
        raise ValueError("Local wheel changed after compilation")
    target.mkdir()
    result = target / wheel.name
    table = io.StringIO()
    writer = csv.writer(table, lineterminator="\n")
    with zipfile.ZipFile(wheel) as src, zipfile.ZipFile(result, "w") as dst:
        names = src.namelist()
        record, = [name for name in names if name.endswith(".dist-info/RECORD")]
        sbom, = [name for name in names if name.endswith(".dist-info/sboms/base2048.cyclonedx.json")]
        if len(names) != len(set(names)) or any(n.endswith((".jws", ".p7s")) for n in names):
            raise ValueError("Ambiguous or signed wheel")
        for name in sorted(names):
            if name == record or name.endswith("/"):
                continue
            data = normalize(src.read(name)) if name == sbom else src.read(name)
            info = zipfile.ZipInfo(name)
            info.external_attr = src.getinfo(name).external_attr
            dst.writestr(info, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            writer.writerow([name, "sha256=" + digest, len(data)])
        writer.writerow([record, "", ""])
        dst.writestr(zipfile.ZipInfo(record), table.getvalue())
    digest = hashlib.sha256(result.read_bytes()).hexdigest()
    print("base2048 local wheel", original, "normalized", digest)
    (target / "requirements.txt").write_text(f"{result} --hash=sha256:{digest}\n")


if __name__ == "__main__":
    repack(Path("/wheels"), Path("/normalized"))
