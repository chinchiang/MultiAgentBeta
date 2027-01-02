"""Inventory locally built Docker images without executing them or mounting the daemon in Trivy."""
import argparse
import csv
import hashlib
from collections import Counter
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import uuid
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, unquote

# Trivy 0.77.0, multi-platform index.
TRIVY = "aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
ROOT = Path(__file__).resolve().parents[1]


GLIBC = runpy.run_path(str(ROOT / "scripts/glibc-proof.py"))
RECEIPT_SCHEMA = "vibe-audit/runtime-evidence/v1"
RECEIPT_FILES = ("inventory.cdx.json", "vulnerabilities.json", "glibc.json")


def receipt_files(role):
    extra = {
        "semgrep": ("core.json", "osv.json"),
        "zap": ("build.json", "classes.json"),
        "tools": ("sqlite.json", "measured.cdx.json", "declared.cdx.json", "origins.json"),
        "tools-node": ("node-sqlite.json", "declared.cdx.json", "origins.json"),
    }
    return RECEIPT_FILES + extra.get(role, ())


def write_runtime_summary(out, result):
    """Use the same source and file bindings for native and external runtimes."""
    revision = os.getenv("GITHUB_SHA")
    if os.getenv("GITHUB_ACTIONS") == "true" and not re.fullmatch("[a-f0-9]{40}", revision or ""):
        raise ValueError("Missing audit revision")
    files = {name: hashlib.sha256((out / name).read_bytes()).hexdigest()
             for name in receipt_files(result["role"]) if (out / name).is_file()}
    if os.getenv("GITHUB_ACTIONS") == "true" and set(files) != set(receipt_files(result["role"])):
        raise ValueError("Missing runtime evidence")
    result.update(schema=RECEIPT_SCHEMA, commit=revision, files=files,
                  manifest_sha256=hashlib.sha256((ROOT / "source-manifest.sha256").read_bytes()).hexdigest())
    (out / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


def packages(bill):
    result = set()
    for component in bill["components"]:
        purl = component.get("purl", "")
        if not purl.startswith(("pkg:pypi/", "pkg:npm/", "pkg:deb/", "pkg:golang/")):
            continue
        kind, path = unquote(purl.split("?", 1)[0]).split("/", 1)
        name, version = path.rsplit("@", 1)
        if kind == "pkg:deb":
            epoch = parse_qs(purl.partition("?")[2]).get("epoch")
            if epoch:
                version = f"{epoch[0]}:{version}"
        if kind == "pkg:pypi":
            name = re.sub("[-_.]+", "-", name.lower())
        result.add(f"{kind}/{name}@{version}")
    return result


SCANNERS = {
    "gitleaks": ("usr/local/bin/gitleaks", "pkg:golang/github.com/zricethezav/gitleaks/v8@v8.30.1"),
    "osv": ("usr/local/bin/osv-scanner", "pkg:golang/github.com/google/osv-scanner/v2@v2.8.0"),
}


def required_packages(role, actual, results):
    """Minimum inventory for the pinned Debian/Python base and each executable."""
    types = {r.get("Type") for r in results if r.get("Class") == "lang-pkgs"}
    if role in {"tools", "schemathesis"} and "python-pkg" not in types:
        raise ValueError("Missing language scan")
    required = {"pkg:deb/debian/base-files@13.8+deb13u8", f"pkg:deb/debian/libc6@{GLIBC['VERSION']}"}
    if role == "tools":
        if any(p.startswith(("pkg:pypi/pillow@", "pkg:pypi/reportlab@", "pkg:deb/debian/libsqlite3-0@")) for p in actual):
            raise ValueError("Unexpected image/PDF dependency or Debian SQLite")
        if any(p.startswith("pkg:pypi/pip@") for p in actual):
            raise ValueError("Unexpected installer in Python runtime")
        if "node-pkg" in types or any(p.startswith("pkg:npm/") for p in actual):
            raise ValueError("Node packages in Python runtime")
    elif role == "schemathesis":
        names = set((ROOT / "deploy/rebuild/schemathesis.list").read_text().splitlines())
        lock = (ROOT / "deploy/worker/locks/python-requirements.txt").read_text()
        pins = {re.sub("[-_.]+", "-", n.lower()): v for n, v in re.findall(r"^([\w.-]+)==(\S+)", lock, re.M)}
        expected = {f"pkg:pypi/{name}@{pins[name]}" for name in names}
        if ("schemathesis" not in names or names & {"pyrit", "reportlab", "pillow"} or
                {v for v in actual if not v.startswith("pkg:deb/")} != expected):
            raise ValueError("Unexpected Schemathesis closure")
        required.update(expected)
    elif role == "tools-node":
        if "node-pkg" not in types or "python-pkg" in types or any(p.startswith("pkg:pypi/") for p in actual):
            raise ValueError("Invalid Node runtime inventory")
    elif any(p.startswith(("pkg:pypi/", "pkg:npm/")) for p in actual):
        raise ValueError("Unexpected package in minimal runtime")
    if role == "worker" and any(p.startswith("pkg:golang/") for p in actual):
        raise ValueError("Unexpected executable in worker")
    if role in SCANNERS:
        target, module = SCANNERS[role]
        if not any(r.get("Type") == "gobinary" and r.get("Class") == "lang-pkgs" and r.get("Target") == target for r in results):
            raise ValueError("Missing scanner binary result")
        if not any(p.startswith("pkg:golang/stdlib@v") for p in actual):
            raise ValueError("Missing Go standard library")
        lines = (ROOT / "deploy/scanners/locks" / role / "modules.lock").read_text(encoding="ascii").splitlines()
        locked = {f"pkg:golang/{name.lower()}@{version}" for name, version, _ in map(str.split, lines)}
        locked.add("pkg:golang/stdlib@v1.27.5")
        if module not in locked or {p for p in actual if p.startswith("pkg:golang/")} != locked:
            raise ValueError("Unexpected Go inventory")
        required.update(locked)
    return required


BASELINE = Path("deploy/debian-packages.lock.json")


def debian_inventory(lock, arch, role):
    profile = lock["platforms"][arch]
    kind = "scanners" if role in SCANNERS else role
    pins = set(profile.get(kind, profile["python"]))
    if role == "schemathesis":
        pins = {v for v in pins if not v.startswith("libsqlite3-0@")}
    if role == "tools":
        pins.update(profile["tools_extra"])
    return {"pkg:deb/debian/" + pin for pin in pins}


def platform_high(lock, arch):
    return {(advisory, f"{role}/{pin}") for role in lock["high_roles"]
            for advisory, pins in lock["platforms"][arch]["high"].items() for pin in pins}


def reviewed_high(base, arch):
    """A PR may retire approved matches but cannot add its own exceptions."""
    current = platform_high(read(ROOT / BASELINE), arch)
    if base.suffix == ".json":
        previous = read(base)
        prior = platform_high(previous, arch)
    else:
        # Migration from #207. The old CSV also includes resolved Go findings.
        prior = known_high(base)
    if not current <= prior:
        raise ValueError("PR expands the reviewed Debian baseline")
    return current


def reject_downgrades(base, current, arch):
    for role in ("worker", "tools", "tools-node", "schemathesis", *SCANNERS):
        before = dict(pin.rsplit("@", 1) for pin in debian_inventory(base, arch, role))
        for pin in debian_inventory(current, arch, role):
            name, version = pin.rsplit("@", 1)
            if name in before and before[name] != version:
                result = subprocess.run(["dpkg", "--compare-versions", version, "ge", before[name]])
                if result.returncode:
                    raise ValueError(f"Debian downgrade or invalid version for {name}")


def known_high(path):
    # Both architectures had exactly the 250 role/package/version matches in this column at #205.
    with path.open(encoding="utf-8", newline="") as stream:
        rows = csv.DictReader(stream)
        return {(row["advisory"], entry.split(" -> ", 1)[0])
                for row in rows if row["current_amd64_priority"] in {"P1", "P2"}
                for entry in row["current_amd64_and_fixes"].split(" | ")}


def verify_runtime_source(result, out, arch):
    # A local audit without independent evidence retains every raw scanner blocker.
    reference = os.getenv("GLIBC_REFERENCE")
    if not reference:
        if os.getenv("GITHUB_ACTIONS") == "true":
            raise ValueError("Missing independent glibc verification")
        return None
    verifier = GLIBC
    proof = verifier["verify"](result["image"], arch, Path(reference))
    match = verifier["fixed_match"](read(out / "vulnerabilities.json"), proof)
    proof["fixed_match"] = match
    (out / "glibc.json").write_text(json.dumps(proof, indent=2) + "\n")
    result["unresolved_high"] = result["severity"].get("HIGH", 0) - int(match is not None)
    result["blocked"] = bool(result["missing"] or result["unresolved_high"] or result["severity"].get("CRITICAL"))
    return match


def advisory_diff(directory, roles, baseline=ROOT / BASELINE, *, arch=None, fixed=None):
    """A known ID in a different image, package or version is a new exposure."""
    if len(roles) != 6 or set(roles) != {"worker", "tools", "tools-node", "schemathesis", *SCANNERS}:
        raise ValueError("Incomplete image set")
    if baseline.suffix == ".json" and not arch:
        raise ValueError("Missing baseline architecture")
    prior = reviewed_high(baseline, arch) if arch else known_high(baseline)
    matches = set()
    embedded = set()
    for role in roles:
        data = read(directory / role / "vulnerabilities.json")
        for result in data["Results"]:
            for item in result.get("Vulnerabilities", []):
                if item["Severity"] in {"HIGH", "CRITICAL"}:
                    if (fixed or {}).get(role) == (item["VulnerabilityID"], item["PkgName"], item["InstalledVersion"], item["Severity"]):
                        continue
                    key = f"{role}/{item['PkgName']}@{item['InstalledVersion']}"
                    if result.get("Type") == "gobinary" or (arch and result.get("Type") != "debian"):
                        embedded.add(key)
                    matches.add((item["VulnerabilityID"], key, item["Severity"]))
    current = {v for v, _, _ in matches}
    previous = {v for v, _ in prior}
    regressions = [{"advisory": v, "component": key, "severity": level}
                   for v, key, level in sorted(matches) if level == "CRITICAL" or key in embedded or (v, key) not in prior]
    return {"baseline": f"Debian {arch}" if arch else baseline.name, "added": sorted(current - previous),
            "still_detected": sorted(current & previous), "no_longer_detected": sorted(previous - current),
            "regressions": regressions}


def openvex(directory, roles, fixed=None):
    """Record observed image IDs without treating a scanner match as an exploitability decision."""
    products = {}
    for role in roles:
        scan = read(directory / role / "vulnerabilities.json")
        image = scan["Metadata"]["ImageID"]
        for result in scan["Results"]:
            for item in result.get("Vulnerabilities", []):
                if item["Severity"] in {"HIGH", "CRITICAL"}:
                    match = (item["VulnerabilityID"], item["PkgName"], item["InstalledVersion"], item["Severity"])
                    status = "fixed" if (fixed or {}).get(role) == match else "under_investigation"
                    products.setdefault((item["VulnerabilityID"], status), set()).add("urn:" + image)
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": uuid.uuid4().urn,
            "author": "Vibe Audit image inventory", "timestamp": datetime.now(UTC).isoformat(), "version": 1,
            "statements": [{"vulnerability": {"name": identifier}, "status": status,
                            "products": [{"@id": image} for image in sorted(images)]}
                           for (identifier, status), images in sorted(products.items())]}


def blocked_for_pr(changes, summaries):
    return bool(changes["regressions"] or any(s["missing"] for s in summaries))


def assess(image_id, bill, scan, database, declared=None, *, role=None, external=False):
    properties = bill["metadata"]["component"]["properties"]
    ids = [p["value"] for p in properties if p["name"] == "aquasecurity:trivy:ImageID"]
    if ids != [image_id] or scan["Metadata"]["ImageID"] != image_id:
        raise ValueError("Image ID mismatch")
    age = datetime.now(UTC) - datetime.fromisoformat(database["UpdatedAt"])
    if not timedelta() <= age <= timedelta(hours=48):
        raise ValueError("Trivy database is stale or future dated")
    actual = packages(bill)
    if not any(r.get("Class") == "os-pkgs" for r in scan["Results"]) or not (
            any(p.startswith("pkg:deb/") for p in actual) or
            external and any(c.get("purl", "").startswith("pkg:apk/") for c in bill["components"])):
        raise ValueError("No operating system inventory or vulnerability results")
    expected = packages(declared) if declared else set()
    prefixes = {"tools": ("pkg:pypi/", "pkg:deb/"), "tools-node": ("pkg:npm/", "pkg:deb/")}
    if declared and not all(any(p.startswith(prefix) for p in expected)
                            for prefix in prefixes.get(role, ("pkg:pypi/", "pkg:npm/", "pkg:deb/"))):
        raise ValueError("Incomplete declared tool inventory")
    if role:
        expected.update(required_packages(role, actual, scan["Results"]))
    counts = Counter(v["Severity"] for r in scan["Results"] for v in r.get("Vulnerabilities", []))
    return {"image": image_id, "scanner": TRIVY, "database_updated": database["UpdatedAt"],
            "packages": len(actual), "missing": sorted(expected - actual), "additional": sorted(actual - expected),
            "severity": dict(counts), "blocked": bool(expected - actual or counts["HIGH"] or counts["CRITICAL"])}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def refresh_db(cache, java=False):
    ca = Path("/etc/ssl/certs/ca-certificates.crt")
    trust = ["-v", f"{ca}:{ca}:ro"] if ca.is_file() else []
    database = (["--java-db-repository", "ghcr.io/aquasecurity/trivy-java-db:1", "--download-java-db-only"] if java else
                ["--db-repository", "ghcr.io/aquasecurity/trivy-db:2", "--download-db-only"])
    subprocess.run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", *trust,
                    "-v", f"{cache}:/cache", TRIVY, "image", "--disable-telemetry",
                    "--cache-dir", "/cache", *database], check=True)


def scan_archive(image_id, out, cache):
    with TemporaryDirectory() as work:
        archive = Path(work) / "image.tar"
        subprocess.run(["docker", "save", "-o", str(archive), image_id], check=True)
        cmd = ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges",
               "-v", f"{archive}:/image.tar:ro", "-v", f"{cache}:/cache:ro", TRIVY, "image", "--cache-dir", "/cache",
               "--cache-backend", "memory", "--disable-telemetry", "--offline-scan", "--skip-db-update",
               "--skip-java-db-update", "--input", "/image.tar"]
        for filename, options in [("inventory.cdx.json", ["--format", "cyclonedx"]),
                                  ("vulnerabilities.json", ["--format", "json", "--scanners", "vuln"])]:
            with (out / filename).open("wb") as stream:
                subprocess.run([*cmd, *options], stdout=stream, check=True)


def tool_origins(role, inventory, additional, lock):
    """Reconcile extra package identities separately from repeated installations."""
    expected = {pin: row for pin, row in lock.items() if row["role"] == role}
    extras = {pin for pin in additional if pin.startswith(("pkg:npm/", "pkg:pypi/"))}
    if extras != set(expected):
        raise ValueError(f"Unexpected tool package difference: {sorted(extras ^ set(expected))}")
    paths = {}
    observed = {}
    for item in inventory["components"]:
        for pin in packages({"components": [item]}):
            if not pin.startswith(("pkg:pypi/", "pkg:npm/")):
                continue
            path, = [p["value"] for p in item.get("properties", []) if p["name"] == "aquasecurity:trivy:FilePath"]
            paths.setdefault(pin, []).append(path)
            if pin in extras:
                row = expected[pin]
                if path != row["path"] or item.get("licenses") != [{"license": {"id": row["license"]}}]:
                    raise ValueError(f"Unexpected tool package origin or license: {pin}")
                observed[pin] = row
    if observed != expected:
        raise ValueError("Incomplete tool package evidence")
    return {"additional": observed, "repeated": {p: sorted(v) for p, v in paths.items() if len(v) > 1}}


def audit(name, image, out, cache, required_arch=None):
    info = json.loads(subprocess.check_output(["docker", "image", "inspect", image]))[0]
    image_id = info["Id"]
    arch = info["Architecture"]
    if required_arch and arch != required_arch:
        raise ValueError(f"Expected {required_arch}, received {arch}")
    if arch not in {"amd64", "arm64"} or not re.fullmatch("sha256:[a-f0-9]{64}", image_id):
        raise ValueError("Unsupported image identity")
    declared = None
    if name in {"tools", "tools-node"}:
        path = out / "declared.cdx.json"
        subprocess.run([sys.executable, str(ROOT / "scripts/package-release.py"), "--tools-sbom", str(path), "--arch", arch,
                               "--tool-runtime", "node" if name == "tools-node" else "python"], check=True)
        declared = read(path)
    scan_archive(image_id, out, cache)
    if name == "tools":
        # Trivy does not identify a standalone SQLite .so as a Debian package.
        receipt = subprocess.check_output(["docker", "run", "--rm", "--network=none", "--read-only",
                                           "--cap-drop=ALL", "--security-opt=no-new-privileges",
                                           "-v", f"{ROOT}/scripts/probe-candidate.py:/probe.py:ro",
                                           image_id, "-I", "/probe.py", "sqlite"], timeout=60)
        (out / "sqlite.json").write_bytes(receipt)
        measured = read(out / "sqlite.json")
        native, = [c for c in declared["components"] if c["name"] == "sqlite"]
        if measured["version"] != native["version"] or not re.fullmatch("[0-9a-f]{64}", measured["sha256"]):
            raise ValueError("Unexpected SQLite build")
        native["hashes"] = [{"alg": "SHA-256", "content": measured["sha256"]}]
        (out / "measured.cdx.json").write_text(json.dumps(declared, indent=2) + "\n", encoding="utf-8")
    if name == "tools-node":
        # Node and libsql embed SQLite builds of their own, which no scanner reports (#339); measure them for the lock.
        (out / "node-sqlite.json").write_bytes(subprocess.check_output(
            ["docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
             "-v", f"{ROOT}/scripts/probe-candidate.py:/probe.py:ro", image_id, "-I", "/probe.py", "node-sqlite"],
            timeout=60))
    result = assess(image_id, read(out / "inventory.cdx.json"), read(out / "vulnerabilities.json"),
                    read(cache / "db/metadata.json"), declared, role=name)
    if declared:
        origins = tool_origins(name, read(out / "inventory.cdx.json"), result["additional"],
                               read(ROOT / "deploy/tool-extras.lock.json"))
        (out / "origins.json").write_text(json.dumps(origins, indent=2) + "\n", encoding="utf-8")
    locked = debian_inventory(read(ROOT / BASELINE), arch, name)
    observed = {p for p in packages(read(out / "inventory.cdx.json")) if p.startswith("pkg:deb/")}
    if observed != locked:
        raise ValueError(f"Debian inventory mismatch for {name}/{arch}: {sorted(observed ^ locked)}")
    result.update(architecture=arch, role=name)
    result["verified_fixed"] = verify_runtime_source(result, out, arch)
    write_runtime_summary(out, result)
    print(name, image_id, arch, result["severity"], len(result["missing"]), "missing")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        counts = result["severity"]
        print(f"::notice::{arch} {name} HIGH={counts.get('HIGH', 0)} CRITICAL={counts.get('CRITICAL', 0)} "
              f"missing={len(result['missing'])}")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--arch", choices=("amd64", "arm64"))
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--pr-baseline", type=Path, help="PR only: compare with the reviewed base commit")
    parser.add_argument("images", nargs="+", help="role=image, e.g. worker=vibeaudit-worker:test")
    args = parser.parse_args()
    cache = args.cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    if args.refresh:
        refresh_db(cache)
    roles = []
    summaries = []
    for item in args.images:
        name, image = item.split("=", 1)
        if name not in {"worker", "gitleaks", "osv", "tools", "tools-node", "schemathesis"} or not image or image.startswith("-"):
            parser.error("Invalid image role or reference")
        out = args.directory / name
        out.mkdir(parents=True, exist_ok=False)
        roles.append(name)
        summaries.append(audit(name, image, out, cache, args.arch))
    if len({s["architecture"] for s in summaries}) != 1:
        parser.error("Expected one architecture per comparison")
    if args.pr_baseline and args.pr_baseline.suffix == ".json":
        reject_downgrades(read(args.pr_baseline), read(ROOT / BASELINE), summaries[0]["architecture"])
    fixed = {s["role"]: s["verified_fixed"] for s in summaries if s["verified_fixed"]}
    changes = advisory_diff(args.directory, roles, args.pr_baseline or ROOT / BASELINE,
                            arch=summaries[0]["architecture"], fixed=fixed)
    changes["verified_fixed"] = fixed
    changes["release_blocked"] = any(s["blocked"] for s in summaries)
    changes["pr_blocked"] = blocked_for_pr(changes, summaries)
    (args.directory / "openvex.json").write_text(json.dumps(openvex(args.directory, roles, fixed), indent=2) + "\n", encoding="utf-8")
    (args.directory / "advisory-diff.json").write_text(json.dumps(changes, indent=2) + "\n", encoding="utf-8")
    print(f"New or critical image matches: {len(changes['regressions'])}, release blocked: {changes['release_blocked']}")
    sys.exit(int(changes["pr_blocked" if args.pr_baseline else "release_blocked"]))
