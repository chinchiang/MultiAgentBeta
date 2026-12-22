"""Pin scanner inputs and provisioning resources without contacting external services."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import hashlib
import json
from pathlib import Path


def file_hash(path: Path):
    checksum=hashlib.sha256()
    with path.open("rb") as stream:
        while block:=stream.read(1024*1024):
            checksum.update(block)
    return checksum.hexdigest()


MAX_DATABASE_AGE = timedelta(days=7)


def require_current_database(data, *, now=None):
    """Use the acquisition time, never the local file modification time."""
    try:
        acquired = datetime.fromisoformat(data["downloaded_at"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("Invalid OSV database download timestamp") from None
    if acquired.tzinfo is None or not timedelta(0) <= (now or datetime.now(UTC)) - acquired <= MAX_DATABASE_AGE:
        raise ValueError("OSV database must have a timezone-aware download time within the last 7 days")


def resource_manifest(config, tools):
    root=Path(__file__).resolve().parents[2]
    rules={name:file_hash(root/"fixtures"/name) for name in ("semgrep-rules.yml","gitleaks.toml","gitleaks-default-rule-ids.txt","osv-scanner.toml")}
    result={"image_pins":config.get("image_pins",{}),"rules":rules,"offline_database":None}
    if "osv" in tools:
        directory=Path(config.get("offline_db_dir") or "__not_provisioned__")
        manifest=directory/"manifest.json"
        if not manifest.is_file():
            raise ValueError("OSV offline database needs a provisioning manifest")
        data=json.loads(manifest.read_text(encoding="utf-8"))
        if data.get("schema_version")!=1 or data.get("scanner_version")!="2.8.0":
            raise ValueError("Unsupported OSV database manifest")
        require_current_database(data)
        if len(data["ecosystems"]) != 2 or {e["ecosystem"] for e in data["ecosystems"]}!={"npm","PyPI"}:
            raise ValueError("Both Python and npm offline databases must be provisioned")
        # The whole directory is mounted for osv-scanner, so an archive nobody hash-checked must not sit beside them.
        if {p.name for p in (directory/"osv-scalibr").iterdir()}-{"npm","PyPI"}:
            raise ValueError("Offline vulnerability database directory holds unverified ecosystems")
        for entry in data["ecosystems"]:
            path=directory/"osv-scalibr"/entry["ecosystem"]/"all.zip"
            if path.stat().st_size!=entry["bytes"] or file_hash(path)!=entry["sha256"]:
                raise ValueError("Offline vulnerability database integrity mismatch")
        result["offline_database"]=data
    return result
