"""Check pinned third-party OCI images without executing their entrypoints."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess

ROOT = Path(__file__).resolve().parents[1]
audit = runpy.run_path(str(ROOT / "scripts/image-audit.py"))
bases = runpy.run_path(str(ROOT / "scripts/check-base-images.py"))
read = audit["read"]
REPOS = {"semgrep": "semgrep/semgrep", "zap": "ghcr.io/zaproxy/zaproxy"}


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify_index(role, row, raw, arch):
    reference = REPOS[role] + "@" + digest(raw)
    if row["reference"] != reference or bases["platforms"](raw) != row["platforms"]:
        raise ValueError("External index or platform drift")
    if role == "zap" and json.loads(raw).get("annotations", {}).get("org.opencontainers.image.source") != (
            "https://github.com/zaproxy/zaproxy"):
        raise ValueError("Unexpected ZAP source")
    return REPOS[role] + "@" + row["platforms"][arch]


def verify_image(child, raw, info, arch):
    if child.split("@")[1] != digest(raw) or info["Os"] != "linux" or info["Architecture"] != arch:
        raise ValueError("External platform mismatch")
    config = json.loads(raw)["config"]["digest"]
    if not re.fullmatch("sha256:[a-f0-9]{64}", config) or config != info["Id"]:
        raise ValueError("External image config mismatch")
    return config


def critical_changes(role, scan):
    """Track #215 findings across severity changes without changing release policy."""
    with (ROOT / "docs/phase-2-6-7-critical.csv").open(encoding="utf-8", newline="") as stream:
        previous = {row["advisory"] for row in csv.DictReader(stream) if row["role"] == role}
    observed = {}
    critical = set()
    for result in scan["Results"]:
        for item in result.get("Vulnerabilities", []):
            key = item["VulnerabilityID"]
            if item["Severity"] == "CRITICAL":
                critical.add(key)
            if key in previous:
                observed.setdefault(key, []).append({"package": item["PkgName"], "severity": item["Severity"],
                                                     "version": item["InstalledVersion"], "fixed": item.get("FixedVersion")})
    return {"still_critical": sorted(previous & critical), "new_critical": sorted(critical - previous),
            "other_severity": sorted(set(observed) - critical), "not_detected": sorted(previous - observed.keys()),
            "matches": observed}


def external_report(role, image, bill, scan, db):
    result = audit["assess"](image, bill, scan, db, external=True)
    types = {r.get("Type") for r in scan["Results"] if r.get("Class") == "lang-pkgs"}
    kind, prefix = ("python-pkg", "pkg:pypi/semgrep@") if role == "semgrep" else ("jar", "pkg:maven/")
    if kind not in types or not any(c.get("purl", "").startswith(prefix) for c in bill["components"]):
        raise ValueError(f"Missing {role} application evidence")
    hits = [{"id": v["VulnerabilityID"], "package": v["PkgName"], "version": v["InstalledVersion"],
             "severity": v["Severity"], "fixed": v.get("FixedVersion"), "target": r["Target"]}
            for r in scan["Results"] for v in r.get("Vulnerabilities", []) if v["Severity"] in {"HIGH", "CRITICAL"}]
    # No third-party findings have been accepted. Never derive allowances from the current scan.
    result.update(role=role, regressions=hits, components=len(bill["components"]),
                  critical_changes=critical_changes(role, scan))
    return result


def verify_provenance(document):
    for platform in ("linux/amd64", "linux/arm64"):
        claim = document[platform]["SLSA"]
        vcs = claim["metadata"]["https://mobyproject.org/buildkit@v1#metadata"]["vcs"]
        if (claim["invocation"]["environment"]["platform"] != platform or
                vcs["source"] != "https://github.com/semgrep/semgrep-proprietary" or
                vcs["revision"] != "c8296e84e1b3c5f7298fb529da86f2f0b49e12c9" or
                claim["builder"]["id"] != vcs["source"] + "/actions/runs/50129957508/attempts/1"):
            raise ValueError("Semgrep build provenance drift")


def verify_runtime(role, bill):
    pins = {(c["name"], c.get("version")) for c in bill["components"] if c.get("purl", "").startswith("pkg:deb/")}
    if role == "semgrep":
        allowed = {"base-files", "ca-certificates", "coreutils", "libbz2-1.0", "libc6", "libffi8",
                   "libgcc-s1", "liblzma5", "libssl3t64", "libstdc++6", "libzstd1", "zlib1g"}
        if {n for n, _ in pins} != allowed or ("libc6", "2.41-12+deb13u6") not in pins:
            raise ValueError("Unexpected native runtime packages")
    else:
        allowed = {"base-files", "ca-certificates", "ca-certificates-java", "libbz2-1.0", "libc6", "libffi8",
                   "libgcc-s1", "liblzma5", "libssl3t64", "libstdc++6", "libzstd1", "openjdk-21-jre-headless", "zlib1g"}
        if {n for n, _ in pins} != allowed or ("openjdk-21-jre-headless", "21.0.13.1+2-1~deb13u1") not in pins:
            raise ValueError("Unexpected ZAP runtime packages")


def compare_findings(source, runtime):
    """Compare all HIGH/CRITICAL matches without treating absence as a reachability decision."""
    def keys(report):
        return {(v["id"], v["package"], v["version"], v["severity"]) for v in report["regressions"]}

    before, after = keys(source), keys(runtime)
    return {"upstream_only": sorted(before - after), "both": sorted(before & after),
            "runtime_only": sorted(after - before), "database_updated": runtime["database_updated"]}


def risk_register(source, runtime, bill):
    """Keep every finding and its evidence, including repeated targets."""
    if source["database_updated"] != runtime["database_updated"] or source["role"] != runtime["role"]:
        raise ValueError("Inconsistent risk evidence")
    installed = {}
    for component in bill["components"]:
        installed.setdefault(component["name"], set()).add(component.get("version") or "unknown")
    groups = compare_findings(source, runtime)
    scope = {key: group for group in ("upstream_only", "runtime_only", "both") for key in groups[group]}
    active = {(v["id"], v["package"]) for v in runtime["regressions"]}
    records = []
    for layer, report in (("upstream", source), ("runtime", runtime)):
        for index, hit in enumerate(report["regressions"]):
            key = hit["id"], hit["package"], hit["version"], hit["severity"]
            versions = sorted(installed.get(hit["package"], ()))
            if scope[key] == "upstream_only":
                path = "name_absent_from_runtime_bill"
                if versions:
                    path = "version_changed" if hit["version"] not in versions else "same_version_recheck"
            elif key[:3] == ("CVE-2026-115563", "mcp", "1.29.0") and runtime["role"] == "semgrep":
                path = "verify_oauth_module_removal_and_offline_scan"
            elif key[:2] == ("CVE-2026-146838", "libc6"):
                path = "verify_iconv_conversion_paths"
            else:
                path = "trace_runtime_calls"
            records.append(dict(hit, layer=layer, scope=scope[key], runtime_versions=versions,
                                runtime_match=key[:2] in active,
                                review=path, evidence=("upstream/" if layer == "upstream" else "") +
                                f"summary.json#/regressions/{index}"))
    return dict(role=runtime["role"], architecture=runtime["architecture"], upstream=source["image"],
                runtime=runtime["image"], scanner=runtime["scanner"], database_updated=runtime["database_updated"],
                owner="platform", review_by_utc="2026-12-29", status="under_investigation",
                invalidate_on=["deadline", "upstream_fix", "image_change", "scanner_or_database_change",
                               "entrypoint_or_control_change"], records=records)


def run(role, arch, directory, cache):
    row = read(ROOT / "deploy/external-images.lock.json")[role]
    ref = row["reference"]
    if not re.fullmatch(re.escape(REPOS[role]) + "@sha256:[0-9a-f]{64}", ref):
        raise ValueError("Unexpected repository or unpinned reference")
    for file in ("scripts/provision-runtime.py", ".github/workflows/integration.yml"):
        if ref not in (ROOT / file).read_text(encoding="utf-8"):
            raise ValueError(f"External reference drift in {file}")
    out = directory / role
    out.mkdir(parents=True, exist_ok=False)
    index = bases["inspect"](ref)
    child = verify_index(role, row, index, arch)
    manifest = bases["inspect"](child)
    (out / "index.json").write_bytes(index)
    (out / "manifest.json").write_bytes(manifest)
    subprocess.run(["bash", "scripts/retry-rate-limited.sh", "docker", "pull", child], check=True)
    info, = json.loads(subprocess.check_output(["docker", "image", "inspect", child]))
    image = verify_image(child, manifest, info, arch)
    upstream = image
    if role == "semgrep":
        proof = subprocess.check_output(["docker", "buildx", "imagetools", "inspect", "--format",
                                         "{{json .Provenance}}", ref], timeout=120)
        verify_provenance(json.loads(proof))
        (out / "provenance.json").write_bytes(proof)
    recipe = ROOT / f"deploy/external/Dockerfile.{role}"
    if recipe.read_text().splitlines().count(f"FROM {ref} AS upstream") != 1:
        raise ValueError("External runtime source drift")
    tag = f"vibeaudit-{role}:audit"
    subprocess.run(["bash", "scripts/retry-rate-limited.sh", "docker", "build", "-f", str(recipe),
                    "-t", tag, "deploy"], check=True)
    runtime, = json.loads(subprocess.check_output(["docker", "image", "inspect", tag]))
    if runtime["Architecture"] != arch or runtime["Config"]["Labels"]["org.opencontainers.image.base.name"] != ref:
        raise ValueError("Invalid derived runtime")
    image = runtime["Id"]
    flags = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:mode=1777",
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--hostname", "localhost"]
    if role == "zap":
        for script in ("scripts/verify-glibc.py", "deploy/external/check_zap.py"):
            subprocess.run([*flags, "--tmpfs", "/out:mode=1777", "-v", f"{ROOT / script}:/test.py:ro",
                            "--entrypoint", "python3", image, "-I", "/test.py"], timeout=120, check=True)
    else:
        subprocess.run([*flags, "--entrypoint", "python3", image, "-I", "-c",
                        "import importlib.metadata as m, importlib.util; "
                        "assert m.version('mcp') == '1.29.0' and m.version('semgrep') == '1.190.0'; "
                        "assert importlib.util.find_spec('mcp.client.auth') is None"], check=True, timeout=60)
        version = subprocess.check_output([*flags, "-e", "SEMGREP_SEND_METRICS=off", "-e", "SEMGREP_ENABLE_VERSION_CHECK=0",
                                           "--entrypoint", "semgrep", image, "--version"], timeout=60, text=True)
        if version.strip() != "1.190.0":
            raise ValueError("Semgrep version drift")
        tag = "vibeaudit-semgrep:native-audit"
        subprocess.run(["bash", "scripts/retry-rate-limited.sh", "docker", "build", "-f",
                        "deploy/rebuild/Dockerfile.semgrep", "-t", tag, "deploy"], check=True)
        native, = json.loads(subprocess.check_output(["docker", "image", "inspect", tag]))
        if native["Architecture"] != arch or native["Config"]["Labels"]["org.vibeaudit.semgrep"] != "core-1.190.0":
            raise ValueError("Wrong native Semgrep runtime")
        with (out / "equivalence.jsonl").open("wb") as log:
            subprocess.run(["python", "scripts/semgrep-equivalence.py", image, native["Id"]], stdout=log, check=True)
        image = native["Id"]
        subprocess.run([*flags, "-v", f"{ROOT}/scripts/verify-glibc.py:/test.py:ro",
                        "--entrypoint", "python3", image, "-I", "/test.py"], check=True, timeout=60)
    cache.mkdir(parents=True, exist_ok=True)
    audit["refresh_db"](cache)
    if role == "zap":
        audit["refresh_db"](cache, java=True)
    source = out / "upstream"
    source.mkdir()
    audit["scan_archive"](upstream, source, cache)
    prior = external_report(role, upstream, read(source / "inventory.cdx.json"), read(source / "vulnerabilities.json"),
                            read(cache / "db/metadata.json"))
    (source / "summary.json").write_text(json.dumps(prior, indent=2) + "\n", encoding="utf-8")
    audit["scan_archive"](image, out, cache)
    bill = read(out / "inventory.cdx.json")
    verify_runtime(role, bill)
    result = external_report(role, image, bill, read(out / "vulnerabilities.json"),
                             read(cache / "db/metadata.json"))
    (out / "exposure.json").write_text(json.dumps(compare_findings(prior, result), indent=2) + "\n", encoding="utf-8")
    result.update(architecture=arch, upstream_image=upstream, reference=ref, manifest=child, publisher_signature="unverified")
    if role == "semgrep":
        result.update(comparison_reference=result.pop("reference"), comparison_manifest=result.pop("manifest"),
                      reference="deploy/rebuild/semgrep.txt", recipe="deploy/rebuild/Dockerfile.semgrep")
    (out / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    register = risk_register(prior, result, bill)
    (out / "risk-register.json").write_text(json.dumps(register, indent=2) + "\n", encoding="utf-8")
    vex = audit["openvex"](directory, [role])
    (out / "openvex.json").write_text(json.dumps(vex, indent=2) + "\n", encoding="utf-8")
    print(arch, role, image, result["severity"])
    return int(result["blocked"] or prior["blocked"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=REPOS)
    parser.add_argument("arch", choices=("amd64", "arm64"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--cache", required=True, type=Path)
    args = parser.parse_args()
    raise SystemExit(run(args.role, args.arch, args.directory, args.cache.resolve()))
