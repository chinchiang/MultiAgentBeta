"""Report Debian stable fix candidates separately from actual image findings."""
import csv
import json
import re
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
# Built without SQLITE_ENABLE_RTREE, per #330: no rtree or rtree_i32 module. The tracker's description is kept as it
# was reviewed (2027-01-02): any change to it, even one that still names R-Tree, may reach further and asks for a review.
RTREE = {"CVE-2026-162305": (
    "SQLite through 3.55.0 built with the R-Tree extension contains an out-of-bounds read vulnerability in "
    "rtreeUpdate() that allows attackers to read past the xUpdate argument array by hiding auxiliary columns. "
    "Attackers can use comments and newlines in CREATE VIRTUAL TABLE rtree statements or supply crafted databases to "
    "pass attacker-influenced pointers to sqlite3_bind_value(), crashing the process or reading unrelated memory.")}
# The shadow tables it names, of FTS4, FTS5 and R-Tree, cannot exist: none of them is compiled in, nor FTS3, which has
# shadow tables too. Kept as reviewed, as RTREE is.
SHADOW = {"CVE-2026-162672": (
    "SQLite through 3.55.0 contains a protection mechanism failure in tabIsReadOnly() that allows attackers to bypass "
    "SQLITE_DBCONFIG_DEFENSIVE by writing to virtual table shadow tables through triggers. Attackers able to create "
    "tables, triggers and enable foreign keys can fire a trigger from a virtual table's foreign key cascade to "
    "overwrite FTS4, FTS5 or R-Tree shadow table contents.")}
# The built-in JSON table-valued functions and generated columns are compiled in, so these do reach the build;
# each needs SQL or a database file an attacker chose, and the tools image opens only databases its tools create, with
# SQL they write.
REVIEWED = {"CVE-2026-162312": "JSON table-valued functions are built in: trusted databases and tool-written SQL only",
            "CVE-2026-162442": "Generated columns are built in: trusted databases and tool-written SQL only"}
# tools-node embeds two more SQLite builds, with FTS5 and R-Tree, that this project does not compile (#339): no advisory
# is set aside for them, and each watched one is reviewed on what opens them. Their versions are those measured in
# deploy/runtime-components.lock.json.
EMBEDDED = {
    "node:sqlite": ("3.54.1", "Node 24.24.0's built-in SQLite, not rebuilt here: nothing in tools-node opens it "
                              "(only undici's SqliteCacheStore would, and nothing uses it)"),
    "libsql": ("3.45.1", "libsql 0.5.29's SQLite, not rebuilt here: promptfoo opens only its own database, created fresh "
                         "in the worker's tmpfs, with the SQL it writes"),
}
SQLITE_WATCH = FTS5 | FTS3 | set(RTREE) | set(SHADOW) | set(REVIEWED) | {"CVE-2021-45346", "CVE-2025-70873"}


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
        rtree = identifier in RTREE and description == RTREE[identifier]
        shadow = identifier in SHADOW and description == SHADOW[identifier]
        scope = {"CVE-2025-70873": "verify absence of zipfile extension",
                 "CVE-2021-45346": "untrusted database files remain out of scope", **REVIEWED}.get(identifier, "upstream watch")
        rows.append({"advisory": identifier, "source": "sqlite3", "version": SQLITE_VERSION,
                     "status": sid["status"],
                     "scope": "verify absence of FTS5" if feature else "verify absence of FTS3 and FTS4" if fts3
                     else "verify absence of R-Tree" if rtree else "verify absence of R-Tree, FTS4 and FTS5" if shadow
                     else scope,
                     "review": identifier not in SQLITE_WATCH or sid["status"] != "open"
                     or (identifier in FTS5 and not feature) or (identifier in FTS3 and not fts3)
                     or (identifier in RTREE and not rtree) or (identifier in SHADOW and not shadow)})
    if SQLITE_WATCH - seen:
        raise ValueError("Incomplete SQLite security feed")
    return rows


def _release(version):
    """The upstream release a Debian version names, such as (3, 55, 0) for 3.55.0-1, or None when it cannot be read.

    The epoch (1:), the Debian revision (-1) and what follows + or ~ are not part of it: 3.55.1+dfsg-1 is 3.55.1, and
    3.54.1~rc1-1, a prerelease of 3.54.1, is 3.54.1, which has that fix. Three or four numbers, as SQLite numbers them.
    """
    upstream = re.split(r"[+~]", version.split(":", 1)[-1].rsplit("-", 1)[0], maxsplit=1)[0].split(".")
    return tuple(int(part) for part in upstream) if len(upstream) in (3, 4) and all(p.isdigit() for p in upstream) else None


def embedded_sqlite_status(data):
    """Every SQLite advisory a build tools-node embeds still has: open, or fixed only in a later SQLite (#339). Each is
    open for that build and reviewed on what opens it. A fix whose release cannot be read is not taken as one: it is
    listed and asks for review, as a status the tracker has not settled does. Only fixed_version 0, Debian's word that
    its own build was never affected, is left out; the five such entries of 2027-01-02 (CVE-2019-19317, CVE-2019-19646,
    CVE-2019-19926, CVE-2025-71316 and CVE-2026-39113: sqldiff.exe, sqlar and checks neither build runs) were read and
    do not apply to either build."""
    if not data["sqlite3"]:
        raise ValueError("Incomplete SQLite security feed")
    rows = []
    for identifier, entry in sorted(data["sqlite3"].items()):
        sid = entry["releases"]["sid"]
        fixed = sid.get("fixed_version") if sid["status"] == "resolved" else None
        if fixed == "0":
            continue
        release = _release(fixed) if fixed else None
        unreadable = sid["status"] == "resolved" and release is None
        for source, (version, reason) in EMBEDDED.items():
            if release is not None and release <= _release(version):
                continue
            rows.append({"advisory": identifier, "source": source, "version": version, "status": "open", "fixed_in": fixed,
                         "scope": reason, "review": unreadable or sid["status"] not in {"open", "resolved"}})
    return rows

if __name__ == "__main__":
    with urlopen(TRACKER, timeout=90) as response:
        data = json.load(response)
        if sys.argv[1:] == ["--glibc"]:
            print(json.dumps(data["glibc"]["CVE-2026-146838"], sort_keys=True))
            raise SystemExit(0)
        if sys.argv[1:] == ["--sqlite"]:
            rows = sqlite_status(data) + embedded_sqlite_status(data)
        elif sys.argv[1:] == ["--native"]:
            runpy.run_path(str(ROOT / "scripts/runtime-risk.py"))["check_tracker"](data)
            rows = sqlite_status(data) + embedded_sqlite_status(data) + report(data, {"CVE-2026-146838": "glibc"})
        elif not sys.argv[1:]:
            rows = report(data, tracked())
        else:
            raise SystemExit("Unknown security tracker mode")
    print(json.dumps(rows, indent=2))
    if any(row["review"] for row in rows):
        raise SystemExit("Review Debian status changes and rebuild both architectures before retiring findings")
