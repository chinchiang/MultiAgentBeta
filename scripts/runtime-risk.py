"""Reconcile non-blocking Trivy hits with reviewed, versioned runtime exposures."""
from collections import Counter, defaultdict
import csv
from datetime import date
import hashlib
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "deploy/runtime-risks.csv"
KEY = ["type", "package", "version", "advisory", "severity", "status", "fixed", "path"]
LEVELS = ("MEDIUM", "LOW", "UNKNOWN")
GLIBC_VERSION = runpy.run_path(str(ROOT / "deploy/worker/glibc.py"))["VERSION"]
PATCHED = {"CVE-2026-145112": "2.43-10", "CVE-2026-148716": "2.43-10", "CVE-2026-146837": "2.44-7"}
# Aggregate only. v0.2.2 did not ship the individual matches.
PREVIOUS = {"MEDIUM": 206, "LOW": 160, "UNKNOWN": 64}
SOURCES = {"libgcc-s1": "gcc-14", "libstdc++6": "gcc-14", "libc6": "glibc", "libbz2-1.0": "bzip2",
           "liblzma5": "xz-utils", "libodbc2": "unixodbc", "libssl3t64": "openssl", "coreutils": "coreutils"}


def baseline():
    result = {}
    with BASE.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            if date.fromisoformat(row["review_due"]).isoformat() != row["review_due"]:
                raise ValueError("Invalid review deadline")
            key = tuple(row[k] for k in KEY)
            patched = row["advisory"] in PATCHED
            if (key in result or not row["owner"] or not row["condition"] or row["severity"] not in LEVELS
                    or patched != (row["disposition"] == "patched-sid")
                    or (patched and key[:3] != ("debian", "libc6", GLIBC_VERSION))
                    or (row["package"] == "libc6" and row["version"] != GLIBC_VERSION)):
                raise ValueError("Invalid runtime risk baseline")
            result[key] = row
    return result


def check_tracker(feed):
    """Require a new assessment on status changes, including TEMP identifier removal."""
    client = feed["commons-httpclient"]["CVE-2012-5783"]["releases"]["trixie"]
    if (client["status"] != "resolved" or client["fixed_version"] != "3.1-10.1"
            or client["repositories"]["trixie"] != "3.1-16"):
        raise ValueError("Reassess the Debian HttpClient backport")
    lang = feed["libcommons-lang-java"]["CVE-2025-48924"]["releases"]["trixie"]
    if (lang["status"] != "resolved" or lang.get("fixed_version") != "2.6-10+deb13u1"
            or lang["repositories"]["trixie"] != "2.6-10+deb13u1"):
        raise ValueError("Reassess the Debian Commons Lang backport")
    for row in baseline().values():
        if row["type"] != "debian":
            continue
        source = SOURCES[row["package"]]
        releases = feed[source][row["advisory"]]["releases"]
        stable = releases["trixie"]
        if stable["status"] != "open" or stable.get("fixed_version"):
            raise ValueError("Reassess stable package for " + row["advisory"])
        if source == "glibc":
            sid = releases["sid"]
            fixed = PATCHED.get(row["advisory"])
            if (sid["repositories"]["sid"] != row["version"]
                    or sid["status"] != ("resolved" if fixed else "open")
                    or sid.get("fixed_version") != fixed):
                raise ValueError(f"Reassess sid glibc for {row['advisory']}: expected sid {GLIBC_VERSION}, "
                                 f"fixed version {fixed!r}, observed {sid!r}")


def record(hits, scan, role, arch):
    for result in scan["Results"]:
        for hit in result.get("Vulnerabilities", []):
            if hit["Severity"] in ("HIGH", "CRITICAL"):
                continue  # The separate blocking gate handles these.
            key = (result["Type"], hit["PkgName"], hit["InstalledVersion"], hit["VulnerabilityID"],
                   hit["Severity"], hit["Status"], hit.get("FixedVersion", ""), hit.get("PkgPath", ""))
            if key[3] in PATCHED and (result.get("Class") != "os-pkgs" or hit["DataSource"]["ID"] != "debian"
                    or hit["PkgIdentifier"]["PURL"] != f"pkg:deb/debian/libc6@{GLIBC_VERSION}?arch={arch}&distro=debian-13.8"):
                raise ValueError("Unbound sid glibc finding")
            hits.setdefault(key, []).append(role + "/" + arch)


def reconcile(hits):
    reviewed = baseline()
    rows = []
    for key, targets in sorted(hits.items()):
        allowed = reviewed.get(key)
        if not allowed or Counter(targets) - Counter(allowed["targets"].split("|")):
            raise ValueError(f"Unreviewed runtime exposure {key!r} on {targets!r}")
        rows.append(dict(allowed, targets=sorted(targets)))
    return dict(baseline_sha256=hashlib.sha256(BASE.read_bytes()).hexdigest(), findings=rows)


def verify(report, runtimes):
    hits = {}
    observed = defaultdict(Counter)
    for row in report["findings"]:
        key = tuple(row[k] for k in KEY)
        hits[key] = row["targets"]
        for target in row["targets"]:
            observed[target][row["severity"]] += 1
    if report != reconcile(hits):
        raise ValueError("Risk register differs from reviewed dispositions")
    expected = {r["role"] + "/" + r["architecture"]: Counter({s: r["severity"].get(s, 0) for s in LEVELS})
                for r in runtimes}
    if observed.keys() - expected.keys() or any(observed[name] != counts for name, counts in expected.items()):
        raise ValueError("Risk counts differ from runtime receipts")


def summary(report):
    rows = report["findings"]
    lines = ["", "### 剩餘風險與技術債 / Residual risk and technical debt", "",
             "| Severity | v0.2.2 | Reviewed | Current | Δ vs reviewed |",
             "|---|---:|---:|---:|---:|"]
    reviewed = baseline().values()
    for level in LEVELS:
        old = sum(len(r["targets"].split("|")) for r in reviewed if r["severity"] == level)
        now = sum(len(r["targets"]) for r in rows if r["severity"] == level)
        lines.append(f"| {level} | {PREVIOUS[level]} | {old} | {now} | {now-old:+d} |")
    lines.extend(["", f"Advisories: {len({r['advisory'] for r in rows})}. Package findings: {len(rows)}.", ""])
    for category, count in sorted(Counter(r["disposition"] for r in rows).items()):
        lines.append(f"- {category}: {count}")
    return "\n".join(lines) + "\n"
