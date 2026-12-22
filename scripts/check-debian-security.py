"""Report Debian stable fix candidates separately from actual image findings."""
import csv
import json
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
TRACKER = "https://security-tracker.debian.org/tracker/data/json"


def tracked(root=ROOT):
    lock = json.loads((root / "deploy/debian-packages.lock.json").read_text())
    ids = {name for profile in lock["platforms"].values() for name in profile["high"]}
    with (root / "docs/phase-2-6-3-risks.csv").open(encoding="utf-8", newline="") as f:
        packages = {r["advisory"]: r["source"] for r in csv.DictReader(f) if r["owner"] == "platform"}
    if not ids <= packages.keys():
        raise ValueError("Unassigned Debian advisory")
    return {key: packages[key] for key in sorted(packages)}


def report(data, entries):
    results = []
    for identifier, package in entries.items():
        release = data[package][identifier]["releases"]["trixie"]
        status = release["status"]
        if status not in {"open", "resolved", "undetermined"}:
            raise ValueError("Unexpected Debian tracker status")
        results.append({"advisory": identifier, "source": package, "status": status,
                        "fixed_version": release.get("fixed_version"), "review": status != "open"})
    return results


if __name__ == "__main__":
    with urlopen(TRACKER, timeout=90) as response:
        rows = report(json.load(response), tracked())
    print(json.dumps(rows, indent=2))
    if any(row["review"] for row in rows):
        raise SystemExit("Review Debian status changes and rebuild both architectures before retiring findings")
