"""Bind the native audit receipts to the checked-out release inputs."""
import argparse
from collections import Counter
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import re
import runpy

ROOT = Path(__file__).resolve().parents[1]
VEX = runpy.run_path(str(ROOT / "scripts/runtime-vex.py"))
RISK = runpy.run_path(str(ROOT / "scripts/runtime-risk.py"))
AUDIT = runpy.run_path(str(ROOT / "scripts/image-audit.py"))
TRACKER = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
RECIPES = {
    "worker": "worker/Dockerfile",
    "tools": "worker/Dockerfile.tools.locked",
    "tools-node": "worker/Dockerfile.tools.locked",
    "schemathesis": "rebuild/Dockerfile.tools",
    "gitleaks": "scanners/Dockerfile.gitleaks",
    "osv": "scanners/Dockerfile.osv",
    "semgrep": "rebuild/Dockerfile.semgrep",
    "zap": "rebuild/Dockerfile.zap",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def verify_receipt(folder, summary, revision):
    expected = {name: sha(folder / name) for name in AUDIT["receipt_files"](summary["role"])}
    if (summary.get("schema") != AUDIT["RECEIPT_SCHEMA"] or summary.get("commit") != revision
            or summary.get("scanner") != AUDIT["TRIVY"] or summary.get("files") != expected
            or summary.get("manifest_sha256") != sha(ROOT / "source-manifest.sha256")):
        raise ValueError("Mismatched runtime receipt")
    if summary["role"] == "semgrep":
        expected_osv = [{"package": "semgrep", "version": "1.190.0", "advisories": []}]
        if read(folder / "osv.json") != expected_osv:
            raise ValueError("Unexpected Semgrep version or unresolved advisory")


def identity(summary, bill, scan, role, arch):
    image = summary["image"]
    ids = [p["value"] for p in bill["metadata"]["component"]["properties"] if p["name"] == "aquasecurity:trivy:ImageID"]
    if (not re.fullmatch("sha256:[a-f0-9]{64}", image) or ids != [image] or scan["Metadata"]["ImageID"] != image
            or (summary["role"], summary["architecture"]) != (role, arch) or not bill["components"]):
        raise ValueError(f"Unbound image evidence for {role}/{arch}")
    return image


LOCK = read(ROOT / "deploy/runtime-components.lock.json")
GLIBC = runpy.run_path(str(ROOT / "scripts/glibc-proof.py"))


def verify_advisories(rows):
    expected = LOCK["native_advisories"]
    # One advisory is listed once per SQLite build (#339), so the source is part of the key.
    def key(row):
        return row["advisory"], row["source"]

    if sorted(rows, key=key) != sorted(expected, key=key) or any(
            row["review"] is not False or row["status"] != "open" for row in rows):
        raise ValueError("Review native advisory coverage, scope or repository changes")


def verify_components(row):
    role, arch = row["role"], row["architecture"]
    platform = LOCK["platforms"][arch]
    proof = row["glibc"]
    GLIBC["validate_tracker"]({"releases": {"sid": proof["tracker"]}})
    expected = platform["glibc"][role]
    if (proof["image"] != row["image"] or proof["architecture"] != arch
            or any(proof.get(k) != v for k, v in expected.items())):
        raise ValueError("Unexpected glibc projection")
    if role == "zap" and row["build"] != LOCK["zap"]:
        raise ValueError("Unexpected ZAP source or component")
    if role == "tools" and row["native"] != platform["sqlite"]:
        raise ValueError("Unexpected SQLite binary or capabilities")
    if role == "semgrep" and (row["core"] != dict(platform["semgrep"], image=row["image"])
            or row["lock_sha256"] != sha(ROOT / "deploy/rebuild/semgrep.txt")
            or row["osv"] != [{"package": "semgrep", "version": "1.190.0", "advisories": []}]):
        raise ValueError("Unexpected Semgrep inventory or advisories")


def verify_runtime(data, revision, zap_digest):
    rows = data["runtimes"]
    matrix = {(role, arch) for role in RECIPES for arch in ("amd64", "arm64")}
    if (not re.fullmatch("[a-f0-9]{40}", revision) or data["commit"] != revision
            or data["schema"] != AUDIT["RECEIPT_SCHEMA"]
            or data["manifest_sha256"] != sha(ROOT / "source-manifest.sha256")
            or zap_digest != "sha256:" + LOCK["zap"]["jar_sha256"]
            or {(r["role"], r["architecture"]) for r in rows} != matrix
            or len(rows) != len(matrix) or len({r["image"] for r in rows}) != len(matrix)):
        raise ValueError("Unexpected release identity, ZAP digest or runtime matrix")
    verify_advisories(data["native_advisories"])
    for row in rows:
        recipe = RECIPES[row["role"]]
        severity = row["severity"]
        hit = row["glibc"]["fixed_match"]
        if (row["recipe"] != recipe or row["recipe_sha256"] != sha(ROOT / "deploy" / recipe)
                or row["scanner"] != AUDIT["TRIVY"] or not re.fullmatch("sha256:[a-f0-9]{64}", row["image"])
                or any(not re.fullmatch("[a-f0-9]{64}", row[k]) for k in
                       ("summary_sha256", "inventory_sha256", "scan_sha256"))
                or row["blocked"] is not False or row["unresolved_high"] != 0
                or any(type(n) is not int or n < 0 for n in severity.values())
                or severity.get("CRITICAL", 0) or severity.get("HIGH", 0) != int(hit is not None)
                or hit not in (None, [GLIBC["ADVISORY"], "libc6", GLIBC["VERSION"], "HIGH"])):
            raise ValueError("Inconsistent runtime findings or inputs")
        verify_components(row)
    RISK["verify"](data["residual"], rows)
    for row in rows:
        if row["vex"] != VEX["document"](row, data["residual"]["findings"]):
            raise ValueError("Unexpected VEX statement")


def dashboard(data):
    lines = ["### Runtime governance / 執行環境治理", "",
             "| Runtime | Architecture | Critical | Raw high | Unresolved high | Medium | Low | Unknown |",
             "|---|---|---:|---:|---:|---:|---:|---:|"]
    for row in data["runtimes"]:
        counts = row["severity"]
        cells = [row["role"], row["architecture"], counts.get("CRITICAL", 0), counts.get("HIGH", 0),
                 row["unresolved_high"], counts.get("MEDIUM", 0), counts.get("LOW", 0), counts.get("UNKNOWN", 0)]
        lines.append("| " + " | ".join(map(str, cells)) + " |")
    counts = Counter(v["analysis"]["state"] for row in data["runtimes"] for v in row["vex"]["vulnerabilities"])
    pending, overdue = VEX["pending"](VEX["register"](data), datetime.now(UTC).date())
    lines.extend(["", "### CycloneDX VEX / 漏洞適用性", "",
                  f"Resolved: {counts['resolved']}. Not affected: {counts['not_affected']}. In triage: {counts['in_triage']}.",
                  "", "| Package findings | 2.7.6 | 2.7.7 | Current | Overdue |", "|---|---:|---:|---:|---:|",
                  f"| In triage | 38 | 37 | {len(pending)} | {len(overdue)} |", "",
                  "Each VEX document references the measured SBOM. Loading a class alone cannot prove exploitability."])
    lines.extend(["", "Native watch / 原生公告追蹤", ""])
    for row in data["native_advisories"]:
        lines.append(f"- {row['advisory']} ({row['source']}, {row['status']}) — " + (row.get("scope") or row["action"]))
    return "\n".join(lines) + "\n" + RISK["summary"](data["residual"])


def check_sqlite_proof(proof):
    """The probe's sqlite.json names no extension the build leaves out: FTS5 and ZIP, and R-Tree per #330."""
    if (not proof["modules"] or set(proof["modules"]) & {"fts5", "fts5vocab", "zipfile", "rtree", "rtree_i32"}
            or proof["zipfile_functions"] != [] or proof["version"] != "3.55.0"):
        raise ValueError("Unexpected SQLite runtime capabilities")


def check_embedded_sqlite(proof, locked):
    """What the probe measured of the SQLite builds tools-node embeds is what the lock records (#339), at the versions
    check-debian-security.py reviews its advisories for."""
    versions = {source: version for source, (version, _) in TRACKER["EMBEDDED"].items()}
    if (set(proof) != set(versions) or any(proof[source]["version"] != version for source, version in versions.items())
            or proof != locked):
        raise ValueError("Unexpected embedded SQLite builds in tools-node")


def collect(root, revision):
    if not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("Expected commit SHA")
    advisories = read(root / "native-advisories.json")
    inventories = {}
    hits = {}
    verifier = GLIBC
    rows = []
    for runner, arch in (("ubuntu-24.04", "amd64"), ("ubuntu-24.04-arm", "arm64")):
        for role, recipe in RECIPES.items():
            prefix = f"external-{role}" if role in {"zap", "semgrep"} else "image-audit"
            folder = root / f"{prefix}-{revision}-{runner}" / role
            summary = read(folder / "summary.json")
            verify_receipt(folder, summary, revision)
            bill = folder / "inventory.cdx.json"
            inventories[role, arch] = bill
            scan = folder / "vulnerabilities.json"
            image = identity(summary, read(bill), read(scan), role, arch)
            row = dict(summary_sha256=sha(folder / "summary.json"), role=role, architecture=arch, image=image, recipe=recipe, scanner=summary["scanner"],
                       recipe_sha256=sha(ROOT / "deploy" / recipe), inventory_sha256=sha(bill), scan_sha256=sha(scan),
                       blocked=summary["blocked"], severity=summary["severity"])
            proof = read(folder / "glibc.json")
            verifier["validate_tracker"]({"releases": {"sid": proof["tracker"]}})
            raw = read(scan)
            RISK["record"](hits, raw, role, arch)
            match = verifier["fixed_match"](raw, proof)
            counts = Counter(v["Severity"] for r in raw["Results"] for v in r.get("Vulnerabilities", []))
            unresolved = counts["HIGH"] - int(match is not None)
            if (counts != summary["severity"] or unresolved != summary["unresolved_high"]
                    or unresolved or counts["CRITICAL"] or summary["missing"] or summary["blocked"]):
                raise ValueError("Unresolved or inconsistent runtime findings")
            fixed = list(match) if match else None
            if (proof["image"] != image or proof["architecture"] != arch
                    or proof["package_sha256"] != verifier["PACKAGE"]["DIGESTS"][arch]
                    or proof["version"] != verifier["VERSION"] or proof["fixed_match"] != fixed
                    or summary["verified_fixed"] != fixed or not proof["files"]):
                raise ValueError("Unbound glibc proof")
            row["glibc"] = proof
            row["unresolved_high"] = summary["unresolved_high"]
            if role == "zap":
                proof = read(folder / "build.json")
                if (proof["jar_sha256"] not in (ROOT / "deploy" / recipe).read_text()
                        or len(proof["dependencies"]["plugins"]) != 9 or len(proof["dependencies"]["libraries"]) != 30):
                    raise ValueError("Incomplete ZAP receipt")
                row["build"] = proof
                row["classes"] = read(folder / "classes.json")
            elif role == "semgrep":
                row["lock_sha256"] = sha(ROOT / "deploy/rebuild/semgrep.txt")
                core = read(folder / "core.json")
                if (core["image"] != image or "--hash=sha256:" + core["wheel_sha256"] not in
                        (ROOT / "deploy/rebuild/semgrep.txt").read_text().split()
                        or not all(re.fullmatch("[0-9a-f]{64}", v) for v in core["files"].values())
                        or "semgrep-core" not in core["files"] or not any(k.startswith("libs/") for k in core["files"])
                        or {"libs/libm.so.6", "libs/libresolv.so.2", "libs/libgcc_s.so.1"} & core["files"].keys()):
                    raise ValueError("Unbound Semgrep Core inventory")
                row["core"] = core
                row["osv"] = read(folder / "osv.json")
            elif role == "tools-node":
                row["embedded_sqlite"] = read(folder / "node-sqlite.json")
                check_embedded_sqlite(row["embedded_sqlite"], LOCK["platforms"][arch].get("embedded_sqlite"))
            elif role == "tools":
                proof = read(folder / "sqlite.json")
                component, = [c for c in read(folder / "measured.cdx.json")["components"] if c["name"] == "sqlite"]
                if component["hashes"] != [{"alg": "SHA-256", "content": proof["sha256"]}] or not proof["pyrit_metadata_sha256"]:
                    raise ValueError("Wrong SQLite digest or missing text profile")
                check_sqlite_proof(proof)
                row["native"] = proof
            rows.append(row)
    data = dict(schema=AUDIT["RECEIPT_SCHEMA"], commit=revision, manifest_sha256=sha(ROOT / "source-manifest.sha256"),
                native_advisories=advisories, runtimes=rows, residual=RISK["reconcile"](hits))
    for row in rows:
        row["vex"] = VEX["document"](row, data["residual"]["findings"])
        VEX["bind"](row["vex"], read(inventories[row["role"], row["architecture"]]))
    verify_runtime(data, revision, "sha256:" + LOCK["zap"]["jar_sha256"])
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("commit")
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--vex", type=Path)
    parser.add_argument("--governance", type=Path)
    args = parser.parse_args()
    evidence = collect(args.directory, args.commit)
    if args.governance:
        args.governance.write_text(json.dumps(VEX["register"](evidence), sort_keys=True, indent=2) + "\n")
    if args.vex:
        args.vex.mkdir(exist_ok=True)
        for row in evidence["runtimes"]:
            path = args.vex / f"{row['role']}-{row['architecture']}.cdx.json"
            path.write_text(json.dumps(row["vex"], sort_keys=True, indent=2) + "\n")
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as out:
            out.write(dashboard(evidence))
    print(json.dumps(evidence, indent=2, sort_keys=True))
