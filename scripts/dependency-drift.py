"""Report how far the pinned dependencies lag behind their registries and which carry security advisories.

  python scripts/dependency-drift.py            Markdown report of the pins that lag or have an advisory
  python scripts/dependency-drift.py --all      every pin, lagging or not
  python scripts/dependency-drift.py --json     the same data as JSON
  python scripts/dependency-drift.py --inventory    JSON registry maintenance signals, independent of OSV
  python scripts/dependency-drift.py --advisories   only the pins OSV lists an advisory for; no registry lookups

Reads every lock file of the repository: requirements.lock.txt (what the product installs), requirements.dev.lock.txt
(the test and lint tools), requirements.mutation.lock.txt, requirements.audit.lock.txt (pip-audit), frontend/package-lock.json
and the worker tool image's deploy/worker/locks (python-requirements.txt, python-build-requirements.txt and
package-lock.json); asks PyPI and the npm registry for the latest release of each pin and OSV (api.osv.dev) for advisories
against the pinned version. Nothing is upgraded: the pins change only through scripts/hash-lock.py and npm, after a
review. The OSV checks also include the base2048 builder Cargo.lock and maturin.txt. Registry drift and inventory
cover the Python/npm locks only. Exit 1 indicates unaccepted advisories. Exit 2 indicates an incomplete check or invalid exception.
--advisories is the check ci.yml runs on every pull request: batched OSV queries, so an advisory published since the
last weekly report fails the next pull request rather than waiting for the week to end.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, UTC
import json
import os
import re
import sys
import time
import tomllib
import urllib.error
import urllib.request
from urllib.parse import quote
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9._+!-]+)")
LOCKS = ["requirements.lock.txt", "requirements.dev.lock.txt", "requirements.mutation.lock.txt", "requirements.audit.lock.txt",
         "deploy/worker/locks/python-requirements.txt", "deploy/worker/locks/python-build-requirements.txt",
         "deploy/rebuild/semgrep.txt", "deploy/rebuild/verify.txt"]
PACKAGE_LOCKS = [ROOT / "frontend" / "package-lock.json", ROOT / "deploy" / "worker" / "locks" / "package-lock.json"]
TIMEOUT = 30
# A pull request's check should not fail on one dropped connection or a registry's passing 5xx.
ATTEMPTS = 3
# (OSV id, ecosystem, package, exact version) -> owner, reason, expires (exclusive UTC date), and fix_blocked_by when OSV
# lists a fixed version newer than the pin: what keeps the upgrade from being made. A record no current advisory matches
# fails the check, so none outlives what it accepted.
# Reviewed 2026-12-31: glob fixes these only in 15.0.5 and 15.0.14, a major version past the ^14 that promptfoo 0.126.0
# asks for.
ACCEPTED = {
    ("GHSA-ph72-6qx5-m2gq", "npm", "glob", "14.0.9"): dict(
        owner="platform", expires="2027-01-30",
        fix_blocked_by="promptfoo 0.126.0, glob's only dependent in the worker, asks for glob ^14, and the fix is only in glob 15",
        reason="Only promptfoo 0.126.0 depends on glob in the worker, and none of its 806 packaged files passes "
               "includeChildMatches, so the default true never builds the unescaped ignore pattern"),
    ("GHSA-w4g8-mp59-hhc3", "npm", "glob", "14.0.9"): dict(
        owner="platform", expires="2027-01-30",
        fix_blocked_by="promptfoo 0.126.0, glob's only dependent in the worker, asks for glob ^14, and the fix is only in glob 15",
        reason="The bypass needs a glob call with an ignore option, and none of the 64 globSync, hasMagic and escape calls "
               "into glob in promptfoo 0.126.0, glob's only dependent in the worker, passes ignore"),
}


def validate_exceptions():
    today = datetime.now(UTC).date()
    for key, record in ACCEPTED.items():
        if (not isinstance(key, tuple) or len(key) != 4 or not all(isinstance(part, str) and part.strip() for part in key)
                or not isinstance(record, dict) or not all(isinstance(record.get(field), str) and record[field].strip()
                                                           for field in ("owner", "reason", "expires"))
                or ("fix_blocked_by" in record and not (isinstance(record["fix_blocked_by"], str) and record["fix_blocked_by"].strip()))):
            raise ValueError(f"Invalid advisory exception: {key}")
        if date.fromisoformat(record["expires"]) <= today:
            raise ValueError(f"Expired advisory exception: {key}")


def package_key(ecosystem, name):
    # PyPI compares names the way pip does; the pins are read lowercased, OSV keeps the project's own spelling.
    return ecosystem, canonicalize_name(name) if ecosystem == "PyPI" else name


def fixed_versions(row, advisory):
    """The versions OSV says fix the advisory for this row's package, not for another package it also covers."""
    return [version for fix in advisory.get("fixes", []) if package_key(fix["ecosystem"], fix["package"]) == package_key(row["ecosystem"], row["name"])
            for version in fix["fixed"]]


def upgrade_fixes(row, advisory):
    """The fixed versions newer than the pin. One that cannot be compared counts, so an acceptance must say why."""
    pinned = parse(row["pinned"])
    return [version for version in fixed_versions(row, advisory)
            if pinned is None or (fixed := parse(version)) is None or fixed > pinned]


def pin_advisories(ecosystem, name, version, identifiers, details):
    """A pin's advisories, each with the fixed versions an upgrade of this pin reaches in place of every package's."""
    row = {"ecosystem": ecosystem, "name": name, "pinned": version}
    return [{**{key: value for key, value in details[v].items() if key != "fixes"}, "fixed": upgrade_fixes(row, details[v])}
            for v in identifiers]


def validate_acceptances(rows):
    """An acceptance stands only while no upgrade is known to clear its advisory, unless it says what blocks one, and
    only while some pin still carries that advisory: rows must hold every pin and every advisory OSV lists."""
    current = {acceptance_key(row, advisory) for row in rows for advisory in row["advisories"]}
    if stale := sorted(set(ACCEPTED) - current):
        raise ValueError(f"Advisory exception matches no current advisory: {', '.join(map(str, stale))}")
    for row in rows:
        for advisory in row["advisories"]:
            record = exception(row, advisory)
            if record and (fixes := advisory["fixed"]) and "fix_blocked_by" not in record:
                raise ValueError(f"Advisory exception {advisory['id']} for {row['name']} {row['pinned']} has a fixed version "
                                 f"({', '.join(fixes)}); upgrade, or state fix_blocked_by")


def acceptance_key(row, advisory):
    """What ACCEPTED is keyed by: the advisory on this exact pin."""
    return advisory["id"], row["ecosystem"], row["name"], row["pinned"]


def exception(row, advisory):
    return ACCEPTED.get(acceptance_key(row, advisory))


def fetch(url, data=None):
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "vibe-audit dependency-drift"})
    for attempt in range(ATTEMPTS):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            # A 404 is an answer (latest() reads it); only a server error is worth asking again.
            if error.code < 500 or attempt == ATTEMPTS - 1:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == ATTEMPTS - 1:
                raise
        time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def pins(root=ROOT):
    """[(ecosystem, name, version, where)] for every Python and npm pin; a package pinned twice is listed twice."""
    found = []
    locks = LOCKS
    if root != ROOT and not (root / "deploy/rebuild").exists():
        # Only pre-candidate base revisions can lack the complete directory.
        locks = [lock for lock in LOCKS if not lock.startswith("deploy/rebuild/")]
    for lock in locks:
        for line in (root / lock).read_text(encoding="ascii").splitlines():
            if match := PIN.match(line):
                found.append(("PyPI", match[1].lower(), match[2], lock))
    for package_lock in PACKAGE_LOCKS:
        where = package_lock.relative_to(ROOT).as_posix()
        packages = json.loads((root / where).read_text(encoding="utf-8"))["packages"]
        direct = set(packages[""].get("dependencies", {})) | set(packages[""].get("devDependencies", {}))
        for path, info in packages.items():
            if path.startswith("node_modules/") and "version" in info:
                name = path.split("node_modules/")[-1]
                found.append(("npm", name, info["version"], where + (" (direct)" if name in direct else "")))
    if any(not any(path.split(" ")[0] == lock for _, _, _, path in found)
           for lock in [*locks, *(p.relative_to(ROOT).as_posix() for p in PACKAGE_LOCKS)]):
        raise ValueError("A lock has no readable pins")
    return found


def inventory(entries):
    """A maintenance review queue. Age alone cannot establish abandonment."""
    locations = {}
    for ecosystem, name, version, path in entries:
        locations.setdefault((ecosystem, name, version), []).append(path)
    now = datetime.now(UTC)

    def inspect(key):
        ecosystem, name, version = key
        record = dict(ecosystem=ecosystem, package=name, version=version, locks=locations[key])
        if ecosystem == "PyPI":
            url = f"https://pypi.org/pypi/{quote(name, safe='')}"
            data = fetch(url + "/json")
            pinned = fetch(url + "/" + quote(version, safe="") + "/json")
            newest = data["info"]["version"]
            released = min((f["upload_time_iso_8601"] for f in data["releases"][newest]), default="")
            record.update(advisories=[a["id"] for a in pinned["vulnerabilities"] if not a.get("withdrawn")],
                          yanked=pinned["info"]["yanked"],
                          inactive="Development Status :: 7 - Inactive" in (data["info"]["classifiers"] or []))
        else:
            data = fetch("https://registry.npmjs.org/" + quote(name, safe="@"))
            newest = data["dist-tags"]["latest"]
            released = data.get("time", {}).get(newest, "")
            record["deprecated"] = data["versions"][version].get("deprecated", False)
        record.update(latest=newest, released=released[:10],
                      older_than_730_days=(now.date() - date.fromisoformat(released[:10]) > timedelta(days=730)) if released else None)
        return record

    with ThreadPoolExecutor(6) as pool:
        return {"checked": now.isoformat(), "pins": len(entries), "records": list(pool.map(inspect, locations))}


def parse(version):
    try:
        return Version(version)
    except InvalidVersion:
        return None


def latest(ecosystem, name):
    """(latest stable version, its release date) from the package's registry; ("unknown", "") when it lists none."""
    try:
        return _latest(ecosystem, name)
    except urllib.error.HTTPError as error:
        # A bundled or unpublished package (some tools ship their own) has no registry entry to compare with.
        if error.code == 404:
            return "unknown", ""
        raise


def _latest(ecosystem, name):
    if ecosystem == "PyPI":
        data = fetch(f"https://pypi.org/pypi/{name}/json")
        version = data["info"]["version"]
        files = data["releases"].get(version) or []
    else:
        data = fetch(f"https://registry.npmjs.org/{name}")
        version = data["dist-tags"]["latest"]
        files = [{"upload_time_iso_8601": data.get("time", {}).get(version, "")}]
    released = min((file.get("upload_time_iso_8601") or "" for file in files), default="")
    return version, released[:10]


def advisories(entries):
    """OSV returns positional answers, with a separate continuation token per package."""
    result = {}
    for start in range(0, len(entries), 1000):
        pending = [(item[:3], None) for item in entries[start:start + 1000]]
        seen = set()
        for _ in range(100):
            queries = [{"package": {"name": name, "ecosystem": ecosystem}, "version": version,
                        **({"page_token": token} if token else {})} for (ecosystem, name, version), token in pending]
            reply = fetch("https://api.osv.dev/v1/querybatch", json.dumps({"queries": queries}).encode())
            answers = reply.get("results") if isinstance(reply, dict) else None
            if not isinstance(answers, list) or len(answers) != len(pending):
                raise ValueError("Incomplete OSV batch response")
            more = {}
            for (key, _token), answer in zip(pending, answers, strict=True):
                if not isinstance(answer, dict) or answer.keys() - {"vulns", "next_page_token"} or not isinstance(answer.get("vulns", []), list):
                    raise ValueError("Invalid OSV answer")
                identifiers = result.setdefault(key, set())
                for vuln in answer.get("vulns", []):
                    identifier = vuln.get("id") if isinstance(vuln, dict) else None
                    if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9][-A-Za-z0-9_.:]+", identifier):
                        raise ValueError("Invalid OSV advisory identifier")
                    identifiers.add(identifier)
                token = answer.get("next_page_token", "")
                if not isinstance(token, str) or (key, token) in seen:
                    raise ValueError("Invalid or repeated OSV page token")
                if token:
                    more[key, token] = None
            if not more:
                break
            seen.update(more)
            pending = list(more)
        else:
            raise ValueError("OSV pagination limit reached")
    return {key: sorted(ids) for key, ids in result.items()}


def advisory_summary(identifier):
    data = fetch(f"https://api.osv.dev/v1/vulns/{identifier}")
    if not isinstance(data, dict) or data.get("id") != identifier:
        raise ValueError("OSV advisory detail mismatch")
    severity = ", ".join(f"{item.get('type')} {item.get('score')}" for item in data.get("severity", []))
    # One advisory can cover several packages, each fixed in its own version. A GIT range's events are commits.
    fixes = [{"ecosystem": affected["package"]["ecosystem"], "package": affected["package"]["name"],
              "fixed": [event["fixed"] for span in affected.get("ranges", []) if span.get("type") in {"ECOSYSTEM", "SEMVER"}
                        for event in span.get("events", []) if "fixed" in event]}
             # An entry that tracks a repository's commits names no package, so it fixes no pin.
             for affected in data.get("affected", []) if isinstance(affected, dict) and isinstance(affected.get("package"), dict)]
    return {"id": identifier, "summary": data.get("summary", ""), "severity": severity, "aliases": data.get("aliases", []),
            "fixes": fixes}


def report():
    entries = pins()
    unique = sorted({(ecosystem, name) for ecosystem, name, _, _ in entries})
    with ThreadPoolExecutor(8) as pool:
        newest = dict(zip(unique, pool.map(lambda item: latest(*item), unique)))
        entries += native_pins()
        vulnerable = advisories(entries)
        details = {identifier: summary for identifier, summary in
                   zip(sorted({v for ids in vulnerable.values() for v in ids}), pool.map(advisory_summary, sorted({v for ids in vulnerable.values() for v in ids})))}
    rows = []
    for ecosystem, name, version, where in entries:
        latest_version, released = newest.get((ecosystem, name), ("unknown", ""))
        pinned, current = parse(version), parse(latest_version)
        behind = pinned is not None and current is not None and pinned < current
        rows.append({"ecosystem": ecosystem, "name": name, "pinned": version, "latest": latest_version, "latest_released": released,
                     "behind": behind, "where": where, "advisories": pin_advisories(ecosystem, name, version, vulnerable[(ecosystem, name, version)], details)})
    return rows


def latest_cell(row):
    """The report's Latest column: nothing claimed when the registry was not asked, the release when the pin lags or
    the registry lists none, and "=" when the pin is the latest."""
    if "latest" not in row:
        return "not queried"
    return row["latest"] if row.get("behind") or row["latest"] == "unknown" else "="


def markdown(rows, show_all):
    today = datetime.now(UTC).date().isoformat()
    lines = [f"# Dependency drift ({today})", ""]
    shown = [row for row in rows if show_all or row.get("behind") or row["advisories"]]
    drift = "" if not rows or "behind" not in rows[0] else f"{sum(row['behind'] for row in rows)} behind the latest release; "
    lines.append(f"{len(rows)} pins checked; {drift}{sum(bool(row['advisories']) for row in rows)} with an advisory.")
    lines += ["", "| Ecosystem | Package | Pinned | Latest | Released | Advisories | Where |", "|---|---|---|---|---|---|---|"]
    for row in shown:
        advisories_text = "<br>".join(f"{a['id']}{' (' + a['severity'] + ')' if a['severity'] else ''}: {a['summary']}"
                                      + (f" — fixed in {', '.join(fixed)}" if (fixed := a["fixed"]) else " — no fixed version")
                                      + (" — accepted by {owner} until {expires}: {reason}".format(**record) if (record := exception(row, a)) else "")
                                      for a in row["advisories"]) or "-"
        lines.append(f"| {row['ecosystem']} | {row['name']} | {row['pinned']} | {latest_cell(row)} | "
                     f"{row['latest_released'] if row.get('behind') else ''} | {advisories_text} | {row['where']} |")
    return "\n".join(lines) + "\n"


def scanner_pins(root):
    directory = root / "deploy/scanners/locks"
    if root != ROOT and not directory.exists():
        return []  # PR base before scanner builds were introduced.
    entries = [("Go", "stdlib", "1.27.5", "deploy/scanners/build.sh")]
    for role in ("gitleaks", "osv"):
        path = directory / role / "go.mod"
        lines = path.read_text(encoding="ascii").splitlines()
        if lines[:5] != [f"module vibeaudit.local/{role}", "", "go 1.27.5", "", "require ("] or lines[-1] != ")":
            raise ValueError("Unexpected scanner module format")
        sums = set(path.with_name("go.sum").read_text(encoding="ascii").splitlines())
        locked = set()
        for line in lines[5:-1]:
            match = re.fullmatch(r"\s+(\S+) (v\S+) // indirect", line)
            if not match:
                raise ValueError("Invalid scanner pin")
            name, version = match.groups()
            locked.add((name, version))
            entries.append(("Go", name, version[1:], path.relative_to(root).as_posix()))
        verified = {tuple(line.split()[:2]) for line in sums if re.fullmatch(r"\S+ v\S+ h1:[A-Za-z0-9+/]{43}=", line)}
        embedded = path.with_name("modules.lock").read_text(encoding="ascii").splitlines()
        if not embedded or not locked <= verified or any(
            line not in sums or tuple(line.split()[:2]) not in locked for line in embedded
        ):
            raise ValueError("Scanner dependency checksum mismatch")
    return entries


def native_pins(root=ROOT):
    """Additional OSV inputs for the isolated wheel builder and scanners."""
    directory = root / "deploy/worker/base2048"
    builder = PIN.match((directory / "maturin.txt").read_text(encoding="ascii"))
    if not builder:
        raise ValueError("Missing maturin pin")
    entries = [("PyPI", builder[1], builder[2], "deploy/worker/base2048/maturin.txt")]
    for crate in tomllib.loads((directory / "Cargo.lock").read_text(encoding="utf-8"))["package"]:
        if crate["name"] == "base2048" and "source" not in crate:
            continue  # The root sdist is already in the tool's PyPI lock.
        if not re.fullmatch("[a-f0-9]{64}", crate["checksum"]):
            raise ValueError("Missing Cargo checksum")
        entries.append(("crates.io", crate["name"], crate["version"], "deploy/worker/base2048/Cargo.lock"))
    if len(entries) == 1:
        raise ValueError("No locked Rust dependencies")
    return entries + scanner_pins(root)


def advisory_report():
    """The rows of the pins OSV lists an advisory for, without asking the registries for their latest releases."""
    entries = pins() + native_pins()
    vulnerable = advisories(entries)
    identifiers = sorted({v for ids in vulnerable.values() for v in ids})
    with ThreadPoolExecutor(8) as pool:
        details = dict(zip(identifiers, pool.map(advisory_summary, identifiers)))
    return [{"ecosystem": ecosystem, "name": name, "pinned": version,
             "where": where, "advisories": pin_advisories(ecosystem, name, version, vulnerable[(ecosystem, name, version)], details)}
            for ecosystem, name, version, where in entries]


def pillow_parents(entries, lock, pinned):
    """Follow the two reviewed runtime dependencies in the tools lock using version-specific metadata."""
    parents = []
    for ecosystem, name, version, where in entries:
        if ecosystem != "PyPI" or where != lock or name not in {"pyrit", "reportlab"}:
            continue
        info = fetch(f"https://pypi.org/pypi/{name}/{quote(version, safe='')}/json")["info"]
        if info["version"] != version or not isinstance(info["requires_dist"], list):
            raise ValueError("Incomplete Pillow parent metadata")
        for dependency in map(Requirement, info["requires_dist"]):
            if dependency.name.lower() == "pillow" and dependency.marker is None:
                if pinned not in dependency.specifier:
                    raise ValueError("Pillow pin does not satisfy a required dependency")
                parents.append({"package": name, "version": version, "requires": str(dependency)})
    return parents


def pillow_status():
    rows = []
    entries = pins()
    for ecosystem, name, version, lock in entries:
        if (ecosystem, name) != ("PyPI", "pillow"):
            continue
        url = "https://pypi.org/pypi/pillow/"
        pinned = fetch(url + quote(version, safe="") + "/json")
        if pinned["info"]["version"] != version or not isinstance(pinned["vulnerabilities"], list):
            raise ValueError("Incomplete Pillow metadata")
        active = [{"id": a["id"], "aliases": a["aliases"], "fixed_in": a["fixed_in"]}
                  for a in pinned["vulnerabilities"] if not a.get("withdrawn")]
        rows.append(dict(lock=lock, pinned=version, latest=fetch(url + "json")["info"]["version"],
                         required_by=pillow_parents(entries, lock, version), advisories=active))
    if not rows:
        packages = {name for eco, name, _, _ in entries if eco == "PyPI"}
        if "pyrit" not in packages or "reportlab" in packages:
            raise ValueError("Incomplete text profile")
    return rows


def notify_ci(source, rows):
    if os.environ.get("GITHUB_ACTIONS") == "true":
        # Do not interpolate arbitrary registry text into workflow commands.
        ids = sorted({a["id"] for row in rows for a in row["advisories"] if re.fullmatch(r"[a-zA-Z0-9._-]+", a["id"])})
        print(f"::notice::{source} checked {len(rows)} pins, {len(ids)} distinct advisory IDs: {', '.join(ids[:50])}",
              file=sys.stderr)


def semgrep_advisories(bill):
    """Reject any return of the Python CLI dependency tree."""
    pins = set()
    for item in bill["components"]:
        purl = item.get("purl", "")
        if not purl.startswith("pkg:pypi/"):
            continue
        name, version = purl.removeprefix("pkg:pypi/").partition("?")[0].rsplit("@", 1)
        if not name or not version:
            raise ValueError("Invalid Semgrep package")
        pins.add(("PyPI", name, version))
    if pins != {("PyPI", "semgrep", "1.190.0")}:
        raise ValueError("Unexpected production Semgrep SBOM")
    matches = advisories(sorted(pins))
    return [{"package": name, "version": version, "advisories": [{"id": i} for i in matches[eco, name, version]]}
            for eco, name, version in sorted(pins)]


def added_advisories(base):
    """Compare both trees against one OSV response. Moving a pin into another lock counts as new, and so does an upgrade
    that still carries an advisory, unless ACCEPTED lists that advisory for that exact package version."""
    validate_exceptions()
    previous = set(pins(base) + native_pins(base))
    current = set(pins() + native_pins())
    findings = advisories(sorted(current))
    rows = []
    for eco, name, version, lock in sorted(current - previous):
        ids = [i for i in findings[eco, name, version] if (i, eco, name, version) not in ACCEPTED]
        if ids:
            rows.append({"ecosystem": eco, "package": name, "version": version, "lock": lock, "ids": ids})
    return rows


def main(argv):
    try:
        if len(argv) == 2 and argv[0] == "--semgrep-sbom":
            rows = semgrep_advisories(json.loads(Path(argv[1]).read_bytes()))
            notify_ci("Production Semgrep", rows)
            print(json.dumps(rows, indent=2))
            return int(any(row["advisories"] for row in rows))
        if len(argv) == 2 and argv[0] == "--added-against":
            added = added_advisories(Path(argv[1]))
            print(json.dumps(added, indent=2))
            return int(bool(added))
        if argv == ["--pillow"]:
            status = pillow_status()
            notify_ci("Pillow", status)
            print(json.dumps(status, indent=2))
            return int(bool(status))
        if "--inventory" in argv:
            if "--advisories" in argv:
                raise ValueError("Inventory cannot replace OSV checks")
            print(json.dumps(inventory(pins()), indent=2))
            return 0
        validate_exceptions()
        rows = advisory_report() if "--advisories" in argv else report()
        if not rows:
            raise ValueError("No pins found")
        validate_acceptances(rows)
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(f"Dependency check incomplete: {error}", file=sys.stderr)
        return 2
    notify_ci("OSV", rows)
    if "--json" in argv:
        print(json.dumps(rows, indent=2))
    else:
        print(markdown(rows, "--all" in argv), end="")
    return 1 if any(not exception(row, a) for row in rows for a in row["advisories"]) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
