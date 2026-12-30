"""Report Debian stable fix candidates separately from actual image findings."""
import csv
import json
import sys
import runpy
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
        if package == "glibc" and identifier == "CVE-2026-146838":
            versions = release["repositories"]
            baseline = {"trixie": "2.41-12+deb13u5", "trixie-security": "2.41-12+deb13u6"}
            changed = versions != baseline or bool(release.get("fixed_version")) or status != "open"
            results.append({"advisory": identifier, "source": package, "status": status,
                            "repositories": versions, "fixed_version": release.get("fixed_version"),
                            "action": "review stable binaries on both architectures" if changed else "monitor",
                            "review": changed})
            continue
        results.append({"advisory": identifier, "source": package, "status": status,
                        "fixed_version": release.get("fixed_version"), "review": status != "open"})
    return results


# Compare the upstream source version, never infer that a Debian patch is
# present in the separately compiled SQLite amalgamation.
SQLITE_VERSION = "3.55.0"
FTS5 = {f"CVE-2026-{number}" for number in (152923, 154739, 154740, 154741, 154742, 161338, 161339, 162306)}
# Built without SQLITE_ENABLE_FTS3 or SQLITE_ENABLE_FTS4 either: no fts3 or fts4 module.
FTS3 = {"CVE-2026-162307"}
# R-Tree, the built-in JSON table-valued functions and generated columns are compiled in, so these do reach the build;
# each needs SQL or a database file an attacker chose, and the tools image opens only databases its tools create, with
# SQL they write.
REVIEWED = {"CVE-2026-162305": "R-Tree is built in: trusted databases and tool-written SQL only",
            "CVE-2026-162312": "JSON table-valued functions are built in: trusted databases and tool-written SQL only",
            "CVE-2026-162442": "Generated columns are built in: trusted databases and tool-written SQL only",
            "CVE-2026-162672": "R-Tree shadow tables are built in: trusted databases and tool-written SQL only"}
SQLITE_WATCH = FTS5 | FTS3 | set(REVIEWED) | {"CVE-2021-45346", "CVE-2025-70873"}


def sqlite_status(data):
    rows = []
    seen = set()
    for identifier, entry in sorted(data["sqlite3"].items()):
        sid = entry["releases"]["sid"]
        if sid["repositories"]["sid"] != SQLITE_VERSION + "-1":
            raise ValueError("Reassess self-built SQLite against the changed Debian source version")
        if sid["status"] == "resolved" and identifier not in SQLITE_WATCH:
            continue
        seen.add(identifier)
        description = entry.get("description", "")
        feature = identifier in FTS5 and "FTS5" in description
        fts3 = identifier in FTS3 and ("FTS3" in description or "FTS4" in description)
        scope = {"CVE-2025-70873": "verify absence of zipfile extension",
                 "CVE-2021-45346": "untrusted database files remain out of scope", **REVIEWED}.get(identifier, "upstream watch")
        rows.append({"advisory": identifier, "source": "sqlite3", "version": SQLITE_VERSION,
                     "status": sid["status"],
                     "scope": "verify absence of FTS5" if feature else "verify absence of FTS3 and FTS4" if fts3 else scope,
                     "review": identifier not in SQLITE_WATCH or sid["status"] != "open"
                     or (identifier in FTS5 and not feature) or (identifier in FTS3 and not fts3)})
    if SQLITE_WATCH - seen:
        raise ValueError("Incomplete SQLite security feed")
    return rows


if __name__ == "__main__":
    with urlopen(TRACKER, timeout=90) as response:
        data = json.load(response)
        if sys.argv[1:] == ["--glibc"]:
            print(json.dumps(data["glibc"]["CVE-2026-146838"], sort_keys=True))
            raise SystemExit(0)
        if sys.argv[1:] == ["--sqlite"]:
            rows = sqlite_status(data)
        elif sys.argv[1:] == ["--native"]:
            runpy.run_path(str(ROOT / "scripts/runtime-risk.py"))["check_tracker"](data)
            rows = sqlite_status(data) + report(data, {"CVE-2026-146838": "glibc"})
        elif not sys.argv[1:]:
            rows = report(data, tracked())
        else:
            raise SystemExit("Unknown security tracker mode")
    print(json.dumps(rows, indent=2))
    if any(row["review"] for row in rows):
        raise SystemExit("Review Debian status changes and rebuild both architectures before retiring findings")
