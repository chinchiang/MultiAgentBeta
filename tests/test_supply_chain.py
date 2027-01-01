"""The product installs only what it runs, and every lock file of the repository is checked for advisories on every
pull request."""
import base64
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tomllib
import urllib.error
from datetime import UTC, datetime, timedelta
from importlib import metadata
from pathlib import Path

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==", re.M)
# The interpreters and platforms the locks serve: a dependency any one of them selects is locked.
ENVIRONMENTS = [{"python_version": version, "python_full_version": version + ".0", "sys_platform": platform,
                 "platform_system": system, "os_name": os_name, "implementation_name": "cpython",
                 "platform_python_implementation": "CPython", "platform_machine": machine}
                for version in ("3.12", "3.13", "3.14")
                for platform, system, os_name in (("linux", "Linux", "posix"), ("win32", "Windows", "nt"), ("darwin", "Darwin", "posix"))
                for machine in ("x86_64", "AMD64", "arm64")]


def locked(name):
    return {canonicalize_name(pin) for pin in PIN.findall((ROOT / name).read_text(encoding="ascii"))}


def closure(specs):
    """Every distribution the specs need on some supported interpreter and platform, read from installed metadata."""
    seen, names, todo = set(), set(), [Requirement(spec) for spec in specs]
    while todo:
        requirement = todo.pop()
        extras = tuple(sorted(requirement.extras))
        if (key := (canonicalize_name(requirement.name), extras)) in seen:
            continue
        seen.add(key)
        names.add(key[0])
        for text in metadata.distribution(requirement.name).requires or []:
            dependency = Requirement(text)
            if dependency.marker is None or any(dependency.marker.evaluate({**environment, "extra": extra})
                                                for environment in ENVIRONMENTS for extra in extras or ("",)):
                todo.append(dependency)
    return names


def test_the_product_lock_holds_exactly_what_it_runs_and_the_dev_lock_only_what_the_tools_add():
    # A test or lint tool in the product's lock is installed, and audited, wherever the product is: setup.sh puts
    # pytest, mypy and ruff on an operator's machine for nothing. The tests run with both locks installed.
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    runtime = closure(project["dependencies"])
    tools = closure(project["optional-dependencies"]["test"]) - runtime
    assert locked("requirements.lock.txt") == runtime
    assert locked("requirements.dev.lock.txt") == tools
    assert {"pytest", "mypy", "ruff", "hypothesis", "coverage"} <= tools


def test_both_python_locks_stay_byte_for_byte_hash_lock_output():
    # scripts/hash-lock.py writes CRLF entries of a pin and its hashes; source-manifest.sha256 hashes the bytes.
    for name in ("requirements.lock.txt", "requirements.dev.lock.txt"):
        text = (ROOT / name).read_bytes().decode("ascii")
        assert text.endswith("\r\n") and "\n" not in text.replace("\r\n", ""), name
        entries = re.findall(r"^[A-Za-z0-9][^\r\n]*\r\n(?:    --hash=sha256:[0-9a-f]{64}(?: \\)?\r\n)+", text, re.M)
        assert "".join(entries) == text, name


def workflow_trigger(workflow):
    """A workflow's triggers: PyYAML reads the bare key on as True."""
    return workflow.get("on", workflow.get(True))


def steps(workflow):
    jobs = yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))["jobs"]
    return {job: [step.get("run", "") for step in body["steps"]] for job, body in jobs.items()}


def test_what_runs_the_tests_installs_the_dev_lock_and_what_installs_the_product_does_not():
    for workflow in ("ci.yml", "integration.yml", "mutation-pr.yml", "mutation.yml"):
        for job, runs in steps(workflow).items():
            if any(re.search(r"\b(pytest|mutation-test\.py)\b", run) for run in runs):
                assert any("-r requirements.dev.lock.txt" in run for run in runs), f"{workflow} {job}"
    for script in ("setup.sh", "setup.ps1"):
        text = (ROOT / "scripts" / script).read_text(encoding="utf-8")
        assert "-r requirements.lock.txt" in text and "requirements.dev.lock.txt" not in text, script
    # The development environment runs the tests, and reinstalls when either lock changes.
    dev = (ROOT / "scripts" / "dev-env.sh").read_text(encoding="utf-8")
    assert "-r requirements.lock.txt -r requirements.dev.lock.txt" in dev and "cat requirements.lock.txt requirements.dev.lock.txt" in dev


def drift():
    spec = importlib.util.spec_from_file_location("dependency_drift", ROOT / "scripts" / "dependency-drift.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tracked_locks():
    python = {path.relative_to(ROOT).as_posix() for path in [*ROOT.glob("requirements*.lock.txt"), *(ROOT / "deploy" / "worker" / "locks").glob("*.txt"), *(ROOT / "deploy" / "rebuild").glob("*.txt")]}
    npm = {path.relative_to(ROOT).as_posix() for path in ROOT.glob("**/package-lock.json") if "node_modules" not in path.parts}
    return python, npm


def test_every_lock_file_is_checked_against_osv_on_every_pull_request():
    module = drift()
    python, npm = tracked_locks()
    assert set(module.LOCKS) == python
    assert {path.relative_to(ROOT).as_posix() for path in module.PACKAGE_LOCKS} == npm
    workflow = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    triggers = workflow_trigger(workflow)
    assert "pull_request" in triggers and "push" in triggers
    assert any("dependency-drift.py --advisories" in run and "pipefail" in run for run in steps("ci.yml")["advisories"])


class Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_the_advisory_check_asks_osv_only_and_fails_on_an_advisory_not_accepted(monkeypatch, capsys):
    module = drift()
    # The fake OSV lists ruff only, so the repository's own exceptions would match nothing and stop the check.
    monkeypatch.setattr(module, "ACCEPTED", {})
    asked = []

    def answer(request, timeout):
        asked.append(request.full_url)
        if request.full_url.endswith("/querybatch"):
            queries = json.loads(request.data)["queries"]
            vulnerable = [{"vulns": [{"id": "GHSA-test"}]} if query["package"]["name"] == "ruff" else {} for query in queries]
            return Reply(json.dumps({"results": vulnerable}).encode())
        return Reply(json.dumps({"id": "GHSA-test", "summary": "test advisory", "severity": []}).encode())

    monkeypatch.setattr(module.urllib.request, "urlopen", answer)
    assert module.main(["--advisories"]) == 1
    # OSV only, in batches of 1000 pins, and one summary per advisory: no registry is asked for a latest release.
    batches = -(-(len(module.pins()) + len(module.native_pins())) // 1000)
    assert asked == ["https://api.osv.dev/v1/querybatch"] * batches + ["https://api.osv.dev/v1/vulns/GHSA-test"]
    report = capsys.readouterr().out
    assert "| PyPI | ruff | " in report and "requirements.dev.lock.txt" in report and "GHSA-test" in report
    # An advisory accepted by id and package, with its reason, still shows but no longer fails the check.
    key = ("GHSA-test", "PyPI", "ruff", metadata.version("ruff"))
    today = datetime.now(UTC).date()
    record = dict(owner="maintainer", reason="review", expires=(today + timedelta(days=1)).isoformat())
    monkeypatch.setattr(module, "ACCEPTED", {key: record})
    assert module.main(["--advisories"]) == 0
    assert "accepted by maintainer" in capsys.readouterr().out
    record["expires"] = today.isoformat()
    assert module.main(["--advisories"]) == 2
    assert "Expired" in capsys.readouterr().err


def test_the_accepted_advisories_are_the_reviewed_glob_ones_and_they_are_still_pinned():
    # Both are fixed only in glob 15 (15.0.5 and 15.0.14), outside the ^14 promptfoo 0.126.0 asks for. GHSA-ph72-6qx5-m2gq
    # needs includeChildMatches: false and GHSA-w4g8-mp59-hhc3 an ignore option, and promptfoo passes neither. Upgrading
    # glob drops the pin, and this then fails until the exceptions go too; the deadline makes validate_exceptions() fail
    # once the review is due.
    module = drift()
    option = {"GHSA-ph72-6qx5-m2gq": "includeChildMatches", "GHSA-w4g8-mp59-hhc3": "ignore"}
    assert set(module.ACCEPTED) == {(advisory, "npm", "glob", "14.0.9") for advisory in option}
    pinned = {(ecosystem, name, version) for ecosystem, name, version, _ in module.pins()}
    assert all(key[1:] in pinned for key in module.ACCEPTED)
    assert all(record["owner"] == "platform" and record["expires"] == "2027-01-30" for record in module.ACCEPTED.values())
    assert all(option[key[0]] in record["reason"] for key, record in module.ACCEPTED.items())
    module.validate_exceptions()


# GHSA-9v8h-qqgm-4m35 as OSV served it on 2026-12-30, trimmed to what the check reads: one advisory for four packages,
# each fixed in its own version. The GIT range is added here; OSV gives such ranges commits, not versions.
BROTLI = {
    "id": "GHSA-9v8h-qqgm-4m35",
    "summary": "Brotli: Out-of-bounds write in the Brotli decoder (\"Node2Shell\") also affects the PyPI Brotli package",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "aliases": ["CVE-2026-111497"],
    "affected": [
        {"package": {"name": "brotli", "ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.3"}, {"fixed": "1.2.1"}]}]},
        {"package": {"name": "brotlicffi", "ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.3"}, {"fixed": "1.2.1.0"}]}]},
        {"package": {"name": "pyarrow", "ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0.14.0"}, {"fixed": "26.0.1"}]},
                                                                          {"type": "GIT", "repo": "https://github.com/apache/arrow", "events": [{"introduced": "0"}, {"fixed": "0123456789abcdef0123456789abcdef01234567"}]}]},
        {"package": {"name": "brotli", "ecosystem": "RubyGems"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0.2.1"}, {"fixed": "0.9.1"}]}]},
    ],
}


def test_an_advisory_summary_keeps_each_packages_fixed_versions_but_not_commits(monkeypatch):
    module = drift()
    monkeypatch.setattr(module.urllib.request, "urlopen", lambda request, timeout: Reply(json.dumps(BROTLI).encode()))
    summary = module.advisory_summary("GHSA-9v8h-qqgm-4m35")
    assert summary["fixes"] == [{"ecosystem": "PyPI", "package": "brotli", "fixed": ["1.2.1"]},
                                {"ecosystem": "PyPI", "package": "brotlicffi", "fixed": ["1.2.1.0"]},
                                {"ecosystem": "PyPI", "package": "pyarrow", "fixed": ["26.0.1"]},
                                {"ecosystem": "RubyGems", "package": "brotli", "fixed": ["0.9.1"]}]


def test_an_advisory_summary_passes_over_an_affected_entry_that_names_no_package(monkeypatch):
    module = drift()
    # The OSV schema requires no field of an affected entry: one that tracks a repository's commits names no package.
    record = {**BROTLI, "affected": [*BROTLI["affected"], {"ranges": [{"type": "GIT", "repo": "https://github.com/google/brotli",
                                                                        "events": [{"introduced": "0"}, {"fixed": "0123456789abcdef0123456789abcdef01234567"}]}]}]}
    monkeypatch.setattr(module.urllib.request, "urlopen", lambda request, timeout: Reply(json.dumps(record).encode()))
    fixes = module.advisory_summary("GHSA-9v8h-qqgm-4m35")["fixes"]
    assert [(fix["ecosystem"], fix["package"]) for fix in fixes] == [("PyPI", "brotli"), ("PyPI", "brotlicffi"), ("PyPI", "pyarrow"), ("RubyGems", "brotli")]


def test_an_advisory_summary_passes_over_an_affected_entry_that_is_not_an_object(monkeypatch):
    module = drift()
    # Not something OSV should serve, but one malformed entry must not crash the check into exit 1, which reads as an
    # advisory nobody accepted.
    record = {**BROTLI, "affected": ["pyarrow", None, *BROTLI["affected"]]}
    monkeypatch.setattr(module.urllib.request, "urlopen", lambda request, timeout: Reply(json.dumps(record).encode()))
    fixes = module.advisory_summary("GHSA-9v8h-qqgm-4m35")["fixes"]
    assert [(fix["ecosystem"], fix["package"]) for fix in fixes] == [("PyPI", "brotli"), ("PyPI", "brotlicffi"), ("PyPI", "pyarrow"), ("RubyGems", "brotli")]


def osv_for_ruff(*vulns):
    """A fake OSV that lists the given advisories against ruff, the pin every test environment has, and nothing else."""
    def answer(request, timeout):
        if request.full_url.endswith("/querybatch"):
            queries = json.loads(request.data)["queries"]
            return Reply(json.dumps({"results": [{"vulns": [{"id": v["id"]} for v in vulns]} if q["package"]["name"] == "ruff" else {}
                                                 for q in queries]}).encode())
        [found] = [v for v in vulns if request.full_url.endswith("/" + v["id"])]
        return Reply(json.dumps(found).encode())
    return answer


def ruff_advisory(identifier, *events, package="ruff", ecosystem="PyPI"):
    return {"id": identifier, "summary": f"{identifier} summary", "severity": [],
            "affected": [{"package": {"name": package, "ecosystem": ecosystem}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, *events]}]}]}


def test_the_advisory_report_names_the_fixed_version_of_each_advisory_and_does_not_claim_a_latest_release(monkeypatch, capsys):
    module = drift()
    # The fake OSV lists ruff only, so the repository's own exceptions would match nothing and stop the check.
    monkeypatch.setattr(module, "ACCEPTED", {})
    # The same advisory id fixed for another package must not read as a fix for ruff.
    fixed = ruff_advisory("GHSA-fixed", {"fixed": "999.0.0"})
    fixed["affected"].append({"package": {"name": "ruff", "ecosystem": "npm"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1000.0.0"}]}]})
    monkeypatch.setattr(module.urllib.request, "urlopen", osv_for_ruff(fixed, ruff_advisory("GHSA-unfixed")))
    assert module.main(["--advisories"]) == 1
    [row] = [line for line in capsys.readouterr().out.splitlines() if line.startswith("| PyPI | ruff | ")]
    cells = [cell.strip() for cell in row.split("|")]
    # --advisories asks no registry, so the Latest column says so instead of "=".
    assert cells[4] == "not queried"
    assert "GHSA-fixed: GHSA-fixed summary — fixed in 999.0.0" in cells[6]
    assert "1000.0.0" not in cells[6]
    assert "GHSA-unfixed: GHSA-unfixed summary — no fixed version" in cells[6]


def test_the_advisory_report_names_only_the_fixed_versions_an_upgrade_reaches(monkeypatch, capsys):
    module = drift()
    # The fake OSV lists ruff only, so the repository's own exceptions would match nothing and stop the check.
    monkeypatch.setattr(module, "ACCEPTED", {})
    # Two branches fixed: 0.0.1 on one the pin is past, 999.0.0 on the pin's own. Only an upgrade can clear the advisory.
    branches = ruff_advisory("GHSA-branches", {"fixed": "0.0.1"})
    branches["affected"][0]["ranges"].append({"type": "ECOSYSTEM", "events": [{"introduced": "0.0.2"}, {"fixed": "999.0.0"}]})
    monkeypatch.setattr(module.urllib.request, "urlopen", osv_for_ruff(branches, ruff_advisory("GHSA-behind", {"fixed": "0.0.1"})))
    assert module.main(["--advisories"]) == 1
    [row] = [line for line in capsys.readouterr().out.splitlines() if line.startswith("| PyPI | ruff | ")]
    assert "GHSA-branches: GHSA-branches summary — fixed in 999.0.0" in row and "0.0.1" not in row
    assert "GHSA-behind: GHSA-behind summary — no fixed version" in row


def test_the_json_report_names_the_same_fixed_versions_as_the_markdown_one(monkeypatch, capsys):
    module = drift()
    # The fake OSV lists ruff only, so the repository's own exceptions would match nothing and stop the check.
    monkeypatch.setattr(module, "ACCEPTED", {})
    # Fixed for ruff on two branches and for another package; the pin's row keeps only what an upgrade of ruff reaches.
    branches = ruff_advisory("GHSA-branches", {"fixed": "0.0.1"})
    branches["affected"][0]["ranges"].append({"type": "ECOSYSTEM", "events": [{"introduced": "0.0.2"}, {"fixed": "999.0.0"}]})
    branches["affected"].append({"package": {"name": "ruff", "ecosystem": "npm"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1000.0.0"}]}]})
    monkeypatch.setattr(module.urllib.request, "urlopen", osv_for_ruff(branches))
    assert module.main(["--advisories", "--json"]) == 1
    [row] = [row for row in json.loads(capsys.readouterr().out) if (row["ecosystem"], row["name"]) == ("PyPI", "ruff")]
    [advisory] = row["advisories"]
    assert advisory["id"] == "GHSA-branches" and advisory["fixed"] == ["999.0.0"]
    assert "fixes" not in advisory


def accept(module, monkeypatch, identifier, **fields):
    record = dict(owner="maintainer", reason="review", expires=(datetime.now(UTC).date() + timedelta(days=1)).isoformat(), **fields)
    monkeypatch.setattr(module, "ACCEPTED", {(identifier, "PyPI", "ruff", metadata.version("ruff")): record})


def test_an_advisory_with_a_newer_fixed_version_is_not_accepted_unless_the_record_says_what_blocks_the_upgrade(monkeypatch, capsys):
    module = drift()
    monkeypatch.setattr(module.urllib.request, "urlopen", osv_for_ruff(ruff_advisory("GHSA-fixed", {"fixed": "999.0.0"})))
    accept(module, monkeypatch, "GHSA-fixed")
    assert module.main(["--advisories"]) == 2
    error = capsys.readouterr().err
    assert "GHSA-fixed" in error and "999.0.0" in error and "fix_blocked_by" in error
    # Saying what blocks the upgrade makes it an acceptance again.
    accept(module, monkeypatch, "GHSA-fixed", fix_blocked_by="pyrit pins ruff below 999")
    assert module.main(["--advisories"]) == 0
    assert "accepted by maintainer" in capsys.readouterr().out
    # So does a fixed version no newer than the pin: upgrading cannot clear an advisory the pin is past.
    monkeypatch.setattr(module.urllib.request, "urlopen", osv_for_ruff(ruff_advisory("GHSA-fixed", {"fixed": "0.0.1"})))
    accept(module, monkeypatch, "GHSA-fixed")
    assert module.main(["--advisories"]) == 0


def test_an_acceptance_states_what_blocks_the_upgrade_in_words_as_it_states_its_owner_and_reason(monkeypatch, capsys):
    module = drift()
    monkeypatch.setattr(module.urllib.request, "urlopen", osv_for_ruff(ruff_advisory("GHSA-fixed", {"fixed": "999.0.0"})))
    for blocked in (True, "  "):
        accept(module, monkeypatch, "GHSA-fixed", fix_blocked_by=blocked)
        assert module.main(["--advisories"]) == 2
        assert "Invalid advisory exception" in capsys.readouterr().err


def test_an_acceptance_that_matches_no_current_advisory_fails_the_checks_that_see_every_advisory(monkeypatch, capsys):
    module = drift()
    osv = osv_for_ruff(ruff_advisory("GHSA-current"))

    def answer(request, timeout):
        # The full report also asks the registries; every package is at its pin there.
        if request.full_url.startswith("https://pypi.org/pypi/"):
            return Reply(json.dumps({"info": {"version": "0"}, "releases": {}}).encode())
        if request.full_url.startswith("https://registry.npmjs.org/"):
            return Reply(json.dumps({"dist-tags": {"latest": "0.0.0"}}).encode())
        return osv(request, timeout)

    monkeypatch.setattr(module.urllib.request, "urlopen", answer)
    accept(module, monkeypatch, "GHSA-gone")
    for argv in (["--advisories"], []):
        assert module.main(argv) == 2
        assert "GHSA-gone" in capsys.readouterr().err
    accept(module, monkeypatch, "GHSA-current")
    assert module.main(["--advisories"]) == 0


def test_a_transient_registry_failure_is_asked_again_and_a_lasting_one_is_raised(monkeypatch):
    module = drift()
    monkeypatch.setattr(module.time, "sleep", lambda seconds: None)
    failures = [urllib.error.URLError("reset"), urllib.error.HTTPError("u", 503, "busy", {}, None)]

    def flaky(request, timeout):
        if failures:
            raise failures.pop(0)
        return Reply(b'{"ok": true}')

    monkeypatch.setattr(module.urllib.request, "urlopen", flaky)
    assert module.fetch("https://api.osv.dev/v1/querybatch") == {"ok": True}
    # A 404 is an answer, and the third failure in a row is the last.
    calls = []

    def missing(request, timeout):
        calls.append(1)
        raise urllib.error.HTTPError("u", 404, "missing", {}, None)

    monkeypatch.setattr(module.urllib.request, "urlopen", missing)
    with pytest.raises(urllib.error.HTTPError):
        module.fetch("https://pypi.org/pypi/none/json")
    assert len(calls) == 1

    def down(request, timeout):
        calls.append(1)
        raise urllib.error.URLError("down")

    calls.clear()
    monkeypatch.setattr(module.urllib.request, "urlopen", down)
    with pytest.raises(urllib.error.URLError):
        module.fetch("https://api.osv.dev/v1/querybatch")
    assert len(calls) == module.ATTEMPTS


def release():
    spec = importlib.util.spec_from_file_location("package_release", ROOT / "scripts" / "package-release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def python_pins(name):
    # The bytes as committed: read_text would turn the CRLF the entries are split on into LF.
    text = (ROOT / name).read_bytes().decode("ascii")
    return {canonicalize_name(entry.split("==")[0]): (entry.split("==")[1].split(" ")[0].rstrip("\\\r"), sorted(re.findall(r"--hash=sha256:([0-9a-f]{64})", entry)))
            for entry in re.findall(r"^[A-Za-z0-9][^\r\n]*(?:\r\n {4}[^\r\n]*)*", text, re.M)}


def test_the_release_sbom_lists_what_the_release_runs_with_the_locks_hashes(monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    module = release()
    bill = json.loads(module.sbom())
    assert (bill["bomFormat"], bill["specVersion"], bill["version"]) == ("CycloneDX", "1.6", 1)
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", bill["serialNumber"]) and "timestamp" not in bill["metadata"]
    assert bill["metadata"]["component"]["version"] == module.VERSION
    python = {c["purl"]: c for c in bill["components"] if c["purl"].startswith("pkg:pypi/")}
    npm = {c["purl"]: c for c in bill["components"] if c["purl"].startswith("pkg:npm/")}
    assert len(python) + len(npm) == len(bill["components"])
    # Every pin of the product's lock, at its version and with each hash pip accepts for it; no test or lint tool.
    pins = python_pins("requirements.lock.txt")
    assert {canonicalize_name(c["name"]): (c["version"], sorted(h["content"] for h in c["hashes"])) for c in python.values()} == pins
    assert not {canonicalize_name(c["name"]) for c in python.values()} & set(python_pins("requirements.dev.lock.txt"))
    assert all(purl == f"pkg:pypi/{canonicalize_name(c['name'])}@{c['version']}" for purl, c in python.items())
    # The packages frontend/dist is built from, with the lock's integrity as hex sha512 and its license.
    packages = json.loads((ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    shipped = {path.rsplit("node_modules/", 1)[-1]: info for path, info in packages.items()
               if path and not info.get("dev") and not info.get("devOptional")}
    assert {c["name"]: c["version"] for c in npm.values()} == {name: info["version"] for name, info in shipped.items()}
    for component in npm.values():
        info = shipped[component["name"]]
        assert component["hashes"] == [{"alg": "SHA-512", "content": base64.b64decode(info["integrity"][7:]).hex()}]
        assert component["licenses"] == [{"expression": info["license"]}]
    # The release depends directly on pyproject's dependencies and the console's.
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    direct = {f"pkg:pypi/{canonicalize_name(Requirement(spec).name)}@{Requirement(spec).specifier}".replace("@==", "@") for spec in project["dependencies"]}
    direct |= {f"pkg:npm/{name}@{shipped[name]['version']}" for name in packages[""]["dependencies"]}
    [graph] = bill["dependencies"]
    assert graph["ref"] == bill["metadata"]["component"]["bom-ref"] and set(graph["dependsOn"]) == direct
    # One commit gives the same bytes; a build date given as SOURCE_DATE_EPOCH is its timestamp.
    assert module.sbom() == module.sbom()
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1765929600")
    dated = json.loads(module.sbom())
    assert dated["metadata"]["timestamp"] == "2025-12-17T00:00:00Z" and dated["serialNumber"] != bill["serialNumber"]


# The Node runtime and build-only npm versions pinned by Dockerfile.tools.locked, written out here so a
# change there shows in these tests.
NODE_VERSION = "24.24.0"
NPM_VERSION = "11.21.3"
# What the tool image's SBOM is read from.
TOOL_IMAGE_INPUTS = ("deploy/debian-packages.lock.json", "deploy/worker/Dockerfile.tools.locked", "deploy/worker/locks/package-lock.json",
                     "deploy/worker/locks/python-requirements.txt", "deploy/worker/locks/python-build-requirements.txt")


@pytest.fixture
def packaged(tmp_path, monkeypatch):
    """A release packaged from a small git repository holding what the SBOMs are read from: (module, repo, result)."""
    import subprocess
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    module = release()
    repo = tmp_path / "repo"
    for name in ("pyproject.toml", "requirements.lock.txt", "frontend/package-lock.json", "docs/VALIDATION.md", *TOOL_IMAGE_INPUTS):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, repo / name)
    shutil.copytree(ROOT / "deploy/scanners/locks", repo / "deploy/scanners/locks")
    (repo / "frontend" / "dist").mkdir(parents=True)
    (repo / "frontend" / "dist" / "index.html").write_text("<html>")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    return module, repo, module.package(repo)


def test_the_release_archive_carries_its_sbom_and_one_beside_it(tmp_path, packaged):
    import zipfile
    module, repo, result = packaged
    beside = (tmp_path / f"vibe-audit-{module.VERSION}.cdx.json").read_bytes()
    with zipfile.ZipFile(result["archive"]) as archive:
        assert archive.read("vibe-audit/sbom.cdx.json") == beside == module.sbom(repo)
        # The SBOM is generated, not tracked: the manifest of tracked files does not list it.
        assert "sbom.cdx.json" not in archive.read("vibe-audit/" + module.MANIFEST).decode("utf-8")
    assert result["sbom_sha256"] == hashlib.sha256(beside).hexdigest()


# The architectures the tool image's SBOM is written for, with the CPU npm reads for each as process.arch.
TOOL_IMAGE_ARCHITECTURES = {"amd64": "x64", "arm64": "arm64"}

# What npm ci leaves out of the tool lock on each architecture, of the packages the lock does not limit to another
# operating system: read on 2026-12-19 from `npm ci --ignore-scripts --os=linux --cpu=<x64|arm64> --libc=glibc` with
# npm 11.17.0, and again with npm 11.21.3, the one the image's Node 24.24.0 ships, to the same result. The CPU and musl
# variants, the one limited to wasm32, and @img/sharp-wasm32 and @emnapi/runtime, which only packages npm skips depend
# on. (Both runs were on Node 22, which also skipped the optional @modelcontextprotocol/server-filesystem for its
# engines >=24, and with it @modelcontextprotocol/core, @modelcontextprotocol/server and diff; the image's Node 24.24.0
# installs them, so they are not listed here.)
_NOT_INSTALLED_ON_ANY = [
    "@emnapi/runtime@1.11.3", "@esbuild/linux-arm@0.28.2", "@esbuild/linux-ia32@0.28.2", "@esbuild/linux-loong64@0.28.2",
    "@esbuild/linux-mips64el@0.28.2", "@esbuild/linux-ppc64@0.28.2", "@esbuild/linux-riscv64@0.28.2", "@esbuild/linux-s390x@0.28.2",
    "@img/sharp-libvips-linux-arm@1.3.4", "@img/sharp-libvips-linux-ppc64@1.3.4", "@img/sharp-libvips-linux-riscv64@1.3.4",
    "@img/sharp-libvips-linux-s390x@1.3.4", "@img/sharp-libvips-linuxmusl-arm64@1.3.4", "@img/sharp-libvips-linuxmusl-x64@1.3.4",
    "@img/sharp-linux-arm@0.35.5", "@img/sharp-linux-ppc64@0.35.5", "@img/sharp-linux-riscv64@0.35.5", "@img/sharp-linux-s390x@0.35.5",
    "@img/sharp-linuxmusl-arm64@0.35.5", "@img/sharp-linuxmusl-x64@0.35.5", "@img/sharp-wasm32@0.35.5",
    "@img/sharp-webcontainers-wasm32@0.35.5", "@libsql/linux-arm-gnueabihf@0.5.29", "@libsql/linux-arm-musleabihf@0.5.29",
    "@napi-rs/canvas-linux-arm-gnueabihf@0.1.80", "@napi-rs/canvas-linux-arm64-musl@0.1.80",
    "@napi-rs/canvas-linux-riscv64-gnu@0.1.80", "@napi-rs/canvas-linux-x64-musl@0.1.80",
]
NPM_NOT_INSTALLED = {
    "amd64": _NOT_INSTALLED_ON_ANY + ["@esbuild/linux-arm64@0.28.2", "@img/sharp-libvips-linux-arm64@1.3.4", "@img/sharp-linux-arm64@0.35.5",
                                      "@libsql/linux-arm64-gnu@0.5.29", "@libsql/linux-arm64-musl@0.5.29", "@napi-rs/canvas-linux-arm64-gnu@0.1.80"],
    "arm64": _NOT_INSTALLED_ON_ANY + ["@esbuild/linux-x64@0.28.2", "@img/sharp-libvips-linux-x64@1.3.4", "@img/sharp-linux-x64@0.35.5",
                                      "@libsql/linux-x64-gnu@0.5.29", "@libsql/linux-x64-musl@0.5.29", "@napi-rs/canvas-linux-x64-gnu@0.1.80"],
}


@pytest.mark.parametrize("arch,cpu", TOOL_IMAGE_ARCHITECTURES.items())
def test_the_tool_image_sbom_lists_what_its_dockerfile_installs_from_the_locks(monkeypatch, arch, cpu):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    module = release()
    bill = json.loads(module.tools_sbom(arch=arch))
    assert (bill["bomFormat"], bill["specVersion"], bill["version"]) == ("CycloneDX", "1.6", 1)
    image = bill["metadata"]["component"]
    assert (image["type"], image["name"], image["version"]) == ("container", "vibeaudit-tools", module.VERSION)
    # Each SBOM is of the image built on one architecture, and says which.
    assert image["purl"] == image["bom-ref"] == f"pkg:generic/vibeaudit-tools@{module.VERSION}?arch={arch}"
    kinds = {}
    for component in bill["components"]:
        kinds.setdefault(component["purl"].split("/", 1)[0], []).append(component)
    assert set(kinds) == {"pkg:pypi", "pkg:npm", "pkg:deb", "pkg:oci", "pkg:generic"}
    # Every pin of both Python locks the Dockerfile installs, with each hash pip accepts for it.
    locks = "deploy/worker/locks/"
    pins = {**python_pins(locks + "python-build-requirements.txt"), **python_pins(locks + "python-requirements.txt")}
    _, source_hashes = pins.pop("base2048")
    [native] = [c for c in kinds["pkg:pypi"] if c["name"] == "base2048"]
    assert native["version"] == "0.1.3+vibeaudit.1" and "hashes" not in native
    assert native["properties"][0]["value"] in source_hashes
    assert {canonicalize_name(c["name"]): (c["version"], sorted(h["content"] for h in c["hashes"]))
            for c in kinds["pkg:pypi"] if c["name"] != "base2048"} == pins
    # npm ci installs every package of the tool lock that this image can hold, each with its sha512: what npm itself left
    # out on this architecture (NPM_NOT_INSTALLED) is not listed, nor is a package the lock limits to another system.
    packages = json.loads((ROOT / "deploy" / "worker" / "locks" / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    not_installed = {tuple(entry.rsplit("@", 1)) for entry in NPM_NOT_INSTALLED[arch]}
    installed = {(path.rsplit("node_modules/", 1)[-1], info["version"]): info for path, info in packages.items()
                 if path and "linux" in info.get("os", ["linux"])}
    assert not_installed <= set(installed)
    installed = {key: info for key, info in installed.items() if key not in not_installed}
    # The npm CLI is mounted only during the build.
    from_lock = kinds["pkg:npm"]
    assert sorted((c["name"], c["version"]) for c in from_lock) == sorted(installed)
    npm = {c["purl"] for c in from_lock}
    assert {f"pkg:npm/%40esbuild/linux-{cpu}@0.28.2", f"pkg:npm/%40img/sharp-linux-{cpu}@0.35.5"} <= npm
    assert not {"pkg:npm/%40esbuild/darwin-arm64@0.28.2", "pkg:npm/%40esbuild/win32-x64@0.28.2", "pkg:npm/%40esbuild/android-arm@0.28.2"} & npm
    assert all(c["hashes"] == [{"alg": "SHA-512", "content": base64.b64decode(installed[c["name"], c["version"]]["integrity"][7:]).hex()}]
               for c in from_lock if installed[c["name"], c["version"]].get("integrity", "").startswith("sha512-"))
    # The Debian packages at the versions apt-get installs, and the image the Dockerfile builds FROM, by digest: written
    # out here as Dockerfile.tools.locked pins them, so a change there or in how they are named shows here.
    assert sorted(c["purl"] for c in kinds["pkg:deb"]) == [
        "pkg:deb/debian/libltdl7@2.5.4-4?distro=trixie",
        "pkg:deb/debian/libodbc2@2.3.12-2%2Bdeb13u1?distro=trixie",
    ]
    # Only the node executable ships from the Node stage.
    assert [c["purl"] for c in kinds["pkg:oci"]] == [
        "pkg:oci/python@sha256%3Adf5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76?repository_url=public.ecr.aws/docker/library/python",
    ]
    node_stage = "pkg:oci/node@sha256%3A57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202?repository_url=public.ecr.aws/docker/library/node"
    copied = {c["purl"]: c for c in bill["components"] if c.get("pedigree")}
    assert sorted(copied) == [f"pkg:generic/node@{NODE_VERSION}"]
    assert all([a["purl"] for a in c["pedigree"]["ancestors"]] == [node_stage] for c in copied.values())
    # No purl type names the Node.js runtime and OSV holds no advisories for it, so node carries the CPE NVD files its
    # CVEs under, with which a scanner that matches by CPE can look them up.
    assert copied[f"pkg:generic/node@{NODE_VERSION}"]["cpe"] == f"cpe:2.3:a:nodejs:node.js:{NODE_VERSION}:*:*:*:*:*:*:*"
    [graph] = bill["dependencies"]
    assert graph["ref"] == image["bom-ref"] and sorted(graph["dependsOn"]) == sorted(c["bom-ref"] for c in bill["components"])
    assert len({c["bom-ref"] for c in bill["components"]}) == len(bill["components"])
    # One commit gives the same bytes, and the serial number differs from the release SBOM's.
    assert module.tools_sbom(arch=arch) == module.tools_sbom(arch=arch)
    assert len({bill["serialNumber"], json.loads(module.sbom())["serialNumber"],
                *(json.loads(module.tools_sbom(arch=a))["serialNumber"] for a in TOOL_IMAGE_ARCHITECTURES)}) == 3


def test_the_release_archive_carries_a_tool_image_sbom_per_architecture_and_one_checksum_list(tmp_path, packaged):
    import zipfile
    module, repo, result = packaged
    # One tool image SBOM per architecture, in the archive and beside it.
    tools = {arch: tmp_path / f"vibe-audit-{module.VERSION}-tools-{arch}.cdx.json" for arch in TOOL_IMAGE_ARCHITECTURES}
    with zipfile.ZipFile(result["archive"]) as archive:
        assert not {"vibe-audit/tools-sbom.cdx.json"} & set(archive.namelist())
        for arch, path in tools.items():
            assert archive.read(f"vibe-audit/tools-sbom-{arch}.cdx.json") == path.read_bytes() == module.tools_sbom(repo, arch)
    assert not (tmp_path / f"vibe-audit-{module.VERSION}-tools.cdx.json").exists()
    # One list names every file the release publishes with its sha256, in the format sha256sum -c reads.
    sums = (tmp_path / f"vibe-audit-{module.VERSION}.SHA256SUMS").read_text(encoding="ascii")
    published = [f"vibe-audit-{module.VERSION}.zip", f"vibe-audit-{module.VERSION}.cdx.json", *(path.name for path in tools.values())]
    with zipfile.ZipFile(result["archive"]) as archive:
        for runtime in ("python", "node"):
            for arch in TOOL_IMAGE_ARCHITECTURES:
                key = f"{runtime}-{arch}"
                path = tmp_path / f"vibe-audit-{module.VERSION}-tools-{key}.cdx.json"
                published.append(path.name)
                tools[key] = path
                assert path.read_bytes() == archive.read(f"vibe-audit/tools-sbom-{key}.cdx.json")
                assert path.read_bytes() == module.tools_sbom(repo, arch, runtime=runtime)
                components = json.loads(path.read_bytes())["components"]
                names = {c["name"].lower() for c in components}
                assert {"libc6", "base-files"} <= names
                assert ({"sqlite", "pyrit", "schemathesis"} <= names) == (runtime == "python")
                assert not names & {"pillow", "reportlab", "libsqlite3-0"}
                assert ({"promptfoo", "playwright"} <= names) == (runtime == "node")
                forbidden = "pkg:pypi/" if runtime == "node" else "pkg:npm/"
                assert not any(c.get("purl", "").startswith(forbidden) for c in components)
        for role in ("gitleaks", "osv"):
            for arch in TOOL_IMAGE_ARCHITECTURES:
                name = f"{role}-{arch}"
                path = Path(result["scanner_sboms"][name])
                published.append(path.name)
                assert archive.read(f"vibe-audit/{name}.cdx.json") == path.read_bytes()
                bill = json.loads(path.read_bytes())
                locks = ROOT / "deploy/scanners/locks" / role
                assert bill["metadata"]["component"]["hashes"][0]["content"] + f"  scanner-{arch}" in (locks / "SHA256SUMS").read_text()
                expected = {tuple(line.split()[:2]) for line in (locks / "modules.lock").read_text().splitlines()}
                assert {(c["name"], c["version"]) for c in bill["components"]} == expected | {("stdlib", "v1.27.5")}
    assert sums == "".join(hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() + "  " + name + "\n" for name in published)
    assert result["tools_sboms"] == {arch: str(path) for arch, path in tools.items()}
    assert result["checksums"] == str(tmp_path / f"vibe-audit-{module.VERSION}.SHA256SUMS")


def test_every_workflow_pins_each_action_to_a_commit():
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for job in yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].values():
            for step in job.get("steps", []):
                if "uses" in step:
                    assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", step["uses"]), f"{path.name}: {step['uses']}"


def test_a_release_is_built_packaged_and_attested_in_ci_from_its_tag():
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    workflow = yaml.safe_load(text)
    # Only a version tag starts it; the workflow reads, and only its one job may write a release and sign.
    assert workflow_trigger(workflow) == {"push": {"tags": ["v*"]}}
    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]
    assert jobs["checks"]["uses"] == "./.github/workflows/ci.yml"
    assert jobs["images"]["uses"] == "./.github/workflows/image-audit.yml"
    assert jobs["integration"]["uses"] == "./.github/workflows/integration.yml"
    build, job = jobs["build"], jobs["release"]
    assert jobs["rebuilds"]["uses"] == "./.github/workflows/candidates.yml"
    assert set(build["needs"]) == {"checks", "images", "protections", "integration", "rebuilds"}
    assert "permissions" not in build
    assert job["needs"] == "build" and job["environment"] == "release"
    assert job["permissions"] == {"contents": "write", "id-token": "write", "attestations": "write"}
    chain = build["steps"] + job["steps"]
    runs = [step.get("run", "") for step in chain]
    uses = [step.get("uses", "") for step in chain]
    assert not any(step.get("uses", "").startswith("actions/checkout@") for step in job["steps"])
    def first(pattern, among):
        return next(index for index, value in enumerate(among) if re.search(pattern, value))
    # The tag names this version, the committed console is what its source builds, and the manifest matches the tree,
    # all before anything is packaged; what is packaged is attested, then published only as a draft of that tag.
    checks = [first(r'pyproject\.toml[\s\S]*test "\$GITHUB_REF_NAME" = "v\$version"', runs), first(r"npm run build", runs), first(r"git diff --exit-code -- frontend/dist", runs),
              first(r"package-release\.py --check", runs)]
    packaged = first(r"SOURCE_DATE_EPOCH=.*package-release\.py$", [r.strip() for r in runs])
    attested = first(r"^actions/attest-build-provenance@", uses)
    published = first(r"gh release create", runs)
    upload = first(r"^actions/upload-artifact@", uses)
    download = len(build["steps"]) + first(r"^actions/download-artifact@", uses[len(build["steps"]):])
    verify = len(build["steps"]) + first("sha256sum --strict -c .*SHA256SUMS", runs[len(build["steps"]):])
    assert packaged < first('cmp ".*first.sha256"', runs) < upload
    assert max(checks) < packaged < upload < len(build["steps"]) <= download < verify < attested < published
    assert chain[attested]["with"] == {"subject-path": "release/*"}
    verified = first(r"gh attestation verify", runs)
    assert first("verify-release.py", runs) < upload
    assert first("candidate/zap-2.17.1.jar", runs) < attested < verified < published
    assert chain[attested + 1]["with"] == {"subject-path": "candidate/zap-2.17.1.jar"}
    assert 'verify_subject candidate/zap-2.17.1.jar "$ZAP_BUNDLE"' in runs[verified]
    assert "--deny-self-hosted-runners" in runs[verified]
    assert all("scripts/" not in step.get("run", "") for step in job["steps"])
    assert all(flag in runs[verified] for flag in ("--bundle", "--signer-workflow", "--source-digest", "--source-ref"))
    assert "$base-runtime.json" in runs[verify]
    # What is attested and published: the archive, every SBOM and the one checksum list that covers them.
    collected = next(run for run in runs if "mkdir release" in run)
    assert re.findall(r"\.\./(\S+)", collected) == ["vibe-audit-*.zip", "vibe-audit-*.cdx.json", "vibe-audit-*.SHA256SUMS"]
    assert "--draft" in runs[published] and "--verify-tag" in runs[published] and "release/*" in runs[published]
    # The tag reaches a shell only as an environment variable, never spliced into the script.
    assert "${{ github.ref_name }}" not in text and "${{ github.event" not in text
    checkout = next(step for step in build["steps"] if step.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False


# The tool image's SBOM is of amd64 unless --arch names another architecture.
@pytest.mark.parametrize("options,build", [(["--sbom"], lambda module: module.sbom()),
                                           (["--tools-sbom"], lambda module: module.tools_sbom(arch="amd64")),
                                           (["--arch", "arm64", "--tools-sbom"], lambda module: module.tools_sbom(arch="arm64"))])
def test_each_sbom_option_writes_that_sbom_alone_and_says_what_it_wrote(tmp_path, monkeypatch, options, build):
    import subprocess
    import sys
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    target = tmp_path / "out.cdx.json"
    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "package-release.py"), *options, str(target)],
                          capture_output=True, text=True, check=True, cwd=ROOT)
    bill = build(release())
    assert target.read_bytes() == bill and sorted(path.name for path in tmp_path.iterdir()) == ["out.cdx.json"]
    assert json.loads(done.stdout) == {"sbom": str(target), "components": len(json.loads(bill)["components"]),
                                       "sha256": hashlib.sha256(bill).hexdigest()}


def tool_sbom_with(tmp_path, edit):
    """The tool image SBOM read from a copy of its inputs whose Dockerfile edit(text) changed."""
    for name in TOOL_IMAGE_INPUTS:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, tmp_path / name)
    dockerfile = tmp_path / "deploy" / "worker" / "Dockerfile.tools.locked"
    dockerfile.write_text(edit(dockerfile.read_text(encoding="utf-8")), encoding="utf-8")
    return release().tools_sbom(tmp_path)


NODE_COPY = "COPY --from=node /usr/local/bin/node /usr/local/bin/node\n"


def test_the_tool_image_sbom_refuses_a_file_copied_from_a_stage_it_cannot_name(tmp_path):
    # Copied in but not listed would be an SBOM that misses what the image holds, whatever flags the COPY carries.
    for line in ("COPY --from=node /usr/local/bin/corepack /usr/local/bin/corepack\n",
                 "COPY --chown=0:0 --from=node /usr/local/bin/corepack /usr/local/bin/corepack\n"):
        with pytest.raises(ValueError, match="/usr/local/bin/corepack"):
            tool_sbom_with(tmp_path, lambda text, line=line: text.replace(NODE_COPY, NODE_COPY + line))


def test_the_tool_image_sbom_reads_the_dockerfile_however_its_lines_are_written(tmp_path):
    expected = release().tools_sbom()
    # Another flag before --from, and trailing blanks after the final FROM, name the same image.
    assert tool_sbom_with(tmp_path, lambda text: text.replace(NODE_COPY, NODE_COPY.replace("COPY ", "COPY --chown=0:0 "))) == expected
    assert tool_sbom_with(tmp_path, lambda text: re.sub(r"^(FROM \S+python@\S+)$", r"\1  ", text, flags=re.M)) == expected
    # The last FROM is the image whether or not it names its stage.
    assert tool_sbom_with(tmp_path, lambda text: re.sub(r"^(FROM \S+python@\S+)$", r"\1 AS tools", text, flags=re.M)) == expected
    # Docker reads instructions in any case, indented, and FROM with a --platform flag: each still names the same image.
    for edit in (lambda text: re.sub(r"^FROM (\S+python@)", r"FROM --platform=linux/amd64 \1", text, flags=re.M),
                 lambda text: re.sub(r"^FROM (\S+python@)", r"from \1", text, flags=re.M),
                 lambda text: re.sub(r"^FROM (\S+python@)", r"  FROM \1", text, flags=re.M),
                 lambda text: text.replace("COPY --from=node /usr/local/bin/node", "copy --from=node /usr/local/bin/node"),
                 # A tab separates an instruction from its arguments as well as a space does.
                 lambda text: re.sub(r"^FROM (\S+python@)", "FROM\t\\1", text, flags=re.M),
                 lambda text: text.replace("COPY --from=node /usr/local/bin/node", "COPY\t--from=node\t/usr/local/bin/node"),
                 # Docker drops the quotes around an ARG's value, so the version is the same.
                 lambda text: text.replace(f"ARG NPM_VERSION={NPM_VERSION}", f'ARG NPM_VERSION="{NPM_VERSION}"'),
                 lambda text: text.replace(f"ARG NODE_VERSION={NODE_VERSION}", f"ARG NODE_VERSION='{NODE_VERSION}'"),
                 # Declared again without a value after it is set, an ARG keeps the value it was set to.
                 lambda text: text.replace(f"ARG NPM_VERSION={NPM_VERSION}\n", f"ARG NPM_VERSION={NPM_VERSION}\nARG NPM_VERSION\n")):
        assert tool_sbom_with(tmp_path, edit) == expected


def test_the_tool_image_sbom_says_what_its_dockerfile_lacks(tmp_path):
    with pytest.raises(ValueError, match="NODE_VERSION"):
        tool_sbom_with(tmp_path, lambda text: text.replace(f"ARG NODE_VERSION={NODE_VERSION}\n", ""))
    # An ARG before the first FROM is out of the final stage's scope, so the build's version check could not read it.
    with pytest.raises(ValueError, match="ARG NODE_VERSION is set only before the first FROM"):
        tool_sbom_with(tmp_path, lambda text: f"ARG NODE_VERSION={NODE_VERSION}\n" + text.replace(f"ARG NODE_VERSION={NODE_VERSION}\n", ""))
    # Declared in the final stage without a value, it takes the one set before the first FROM: valid for Docker, but the
    # SBOM reads the version only where the final stage writes it, and says so rather than call the ARG missing.
    with pytest.raises(ValueError, match="ARG NODE_VERSION in its final stage has no value"):
        tool_sbom_with(tmp_path, lambda text: f"ARG NODE_VERSION={NODE_VERSION}\n" + text.replace(f"ARG NODE_VERSION={NODE_VERSION}\n", "ARG NODE_VERSION\n"))
    # COPY --from an image rather than a stage is refused, and the error says it is an image.
    with pytest.raises(ValueError, match="copies from the image busybox:1, not a stage"):
        tool_sbom_with(tmp_path, lambda text: text.replace(NODE_COPY, NODE_COPY.replace("--from=node", "--from=busybox:1")))
    # A FROM or a COPY --from it cannot read is refused rather than skipped, so no stage passes for the image unseen.
    with pytest.raises(ValueError, match="cannot read the FROM"):
        tool_sbom_with(tmp_path, lambda text: re.sub(r"^(FROM \S+python@\S+) AS node-deps$", r"\1 AS", text, flags=re.M))
    with pytest.raises(ValueError, match="JSON form"):
        tool_sbom_with(tmp_path, lambda text: text.replace(NODE_COPY, 'COPY --from=node ["/usr/local/bin/node", "/usr/local/bin/node"]\n'))
    with pytest.raises(ValueError, match="stage 0"):
        tool_sbom_with(tmp_path, lambda text: text.replace(NODE_COPY, NODE_COPY.replace("--from=node", "--from=0")))
    # A FROM by tag would let the SBOM take another stage for the image, or name an image that a rebuild can change.
    # A FROM that builds on an earlier stage is no image of its own; the error says so instead of calling it unpinned.
    with pytest.raises(ValueError, match="FROM node builds on the earlier stage node"):
        tool_sbom_with(tmp_path, lambda text: re.sub(r"^FROM \S+python@\S+ AS node-deps$", "FROM node AS again", text, flags=re.M))
    # A version that is not one, whatever form of ARG wrote it, would put a wrong version in the SBOM.
    for value in ("${V}", '"1.2.3 x"', "latest"):
        with pytest.raises(ValueError, match=r"not a version such as 1\.2\.3"):
            tool_sbom_with(tmp_path, lambda text, value=value: text.replace(f"ARG NODE_VERSION={NODE_VERSION}", f"ARG NODE_VERSION={value}"))
    # Files can come from another stage only through COPY --from, where the SBOM reads them; anything else is refused.
    run_mount = "RUN --mount=type=bind,from=node,source=/usr/local/bin/corepack,target=/c cp /c /usr/local/bin/corepack\n"
    for line in (run_mount, "ONBUILD COPY --from=node /usr/local/bin/corepack /usr/local/bin/corepack\n"):
        with pytest.raises(ValueError, match="only COPY --from"):
            tool_sbom_with(tmp_path, lambda text, line=line: text.replace(NODE_COPY, NODE_COPY + line))
    # A comment that mentions from= is no instruction.
    assert tool_sbom_with(tmp_path, lambda text: text.replace(NODE_COPY, NODE_COPY + "# see COPY --from=node above\n")) == release().tools_sbom()
    with pytest.raises(ValueError, match="python:3.12-slim is not pinned by digest"):
        tool_sbom_with(tmp_path, lambda text: re.sub(r"^FROM \S+python@\S+ AS node-deps$", "FROM python:3.12-slim AS node-deps", text, flags=re.M))


@pytest.mark.parametrize("allowed,value,installs", [
    # As npm-install-checks reads a lock's os, cpu or libc field (lib/index.js, checkList).
    (None, "x64", True), (["x64"], "x64", True), (["arm64"], "x64", False), (["arm64", "x64"], "x64", True),
    # A "!" entry excludes its value; a list of exclusions alone admits every other value.
    (["!x64"], "x64", False), (["!arm64"], "x64", True), (["!arm64", "x64"], "x64", True), (["!x64", "x64"], "x64", False),
    # "any" alone admits every value, and an empty list admits every value as a list of no exclusions does.
    (["any"], "x64", True), ([], "x64", True),
    # A field written as a string is one entry, not a string to search in.
    ("x64", "x64", True), ("arm64", "arm", False), ("!arm", "arm64", True),
    # An empty string is no limit, as npm's checkPlatform skips a field that is not set.
    ("", "x64", True),
])
def test_npm_installs_a_package_as_npm_reads_its_platform_fields(allowed, value, installs):
    assert release()._npm_installs(allowed, value) is installs


def test_npm_leaves_out_what_only_a_skipped_package_depends_on(tmp_path):
    # npm skips a package built for another platform and, with it, every package only it brings in, wherever the
    # lock puts it; one that another installed package also depends on stays.
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"packages": {
        "": {"dependencies": {"tool": "1"}, "devDependencies": {"lint": "1"}},
        "node_modules/tool": {"version": "1", "optionalDependencies": {"tool-arm64": "1", "tool-x64": "1"}, "dependencies": {"shared": "1"}},
        "node_modules/tool-arm64": {"version": "1", "cpu": ["arm64"], "dependencies": {"only-arm64": "1", "shared": "1"}},
        "node_modules/tool-x64": {"version": "1", "cpu": ["x64"]},
        "node_modules/only-arm64": {"version": "1", "dependencies": {"deeper": "1"}},
        "node_modules/deeper": {"version": "1"},
        "node_modules/shared": {"version": "1"},
        "node_modules/lint": {"version": "1", "dev": True, "dependencies": {"shared": "2"}},
        "node_modules/lint/node_modules/shared": {"version": "2", "dev": True},
    }}), encoding="utf-8")
    listed = {c["purl"] for c in release()._npm_components(lock, shipped_only=False, platform={"os": "linux", "cpu": "x64", "libc": "glibc"})}
    assert listed == {"pkg:npm/tool@1", "pkg:npm/tool-x64@1", "pkg:npm/shared@1", "pkg:npm/lint@1", "pkg:npm/shared@2"}


def npm_listed(tmp_path, packages, cpu):
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"packages": packages}), encoding="utf-8")
    return {c["name"] for c in release()._npm_components(lock, shipped_only=False, platform={"os": "linux", "cpu": cpu, "libc": "glibc"})}


def test_npm_leaves_out_what_needs_a_skipped_package_up_to_the_optional_dependency_that_brought_it_in(tmp_path):
    # A package that cannot do without one npm skips is skipped with it, up to the optional dependency that brought
    # them in, and so is what only they bring in. Read from npm 11.17.0, and again from npm 11.21.3 (`npm ci --cpu=arm64`
    # installs nothing of this lock, `--cpu=x64` all three), as arborist's optional-set.js walks up the dependencies that
    # are not optional.
    packages = {
        "": {"optionalDependencies": {"wrapper": "1"}},
        "node_modules/wrapper": {"version": "1", "optional": True, "dependencies": {"native": "1", "inner": "1"}},
        "node_modules/native": {"version": "1", "optional": True, "cpu": ["x64"]},
        "node_modules/inner": {"version": "1", "optional": True},
    }
    assert npm_listed(tmp_path, packages, "arm64") == set()
    assert npm_listed(tmp_path, packages, "x64") == {"wrapper", "native", "inner"}


def test_npm_reads_a_name_listed_as_a_peer_and_an_optional_dependency_as_optional(tmp_path):
    # arborist loads a package's peers first and its optional dependencies after, and the later edge of a name replaces
    # the earlier one: the dependency is optional, so npm skips it. Read from npm 11.17.0, and again from npm 11.21.3
    # (`npm ci --cpu=arm64` installs only wrapper, `--cpu=x64` both).
    packages = {
        "": {"dependencies": {"wrapper": "1"}},
        "node_modules/wrapper": {"version": "1", "peerDependencies": {"native": "1"}, "optionalDependencies": {"native": "1"}},
        "node_modules/native": {"version": "1", "optional": True, "cpu": ["x64"]},
    }
    assert npm_listed(tmp_path, packages, "arm64") == {"wrapper"}
    assert npm_listed(tmp_path, packages, "x64") == {"wrapper", "native"}


def test_npm_ci_fails_where_a_package_it_cannot_skip_is_for_another_platform(tmp_path):
    # No optional dependency leads to it, so npm stops with EBADPLATFORM rather than install without it; the SBOM is
    # refused rather than written for an image npm could not build.
    packages = {
        "": {"dependencies": {"wrapper": "1"}},
        "node_modules/wrapper": {"version": "1", "dependencies": {"native": "1"}},
        "node_modules/native": {"version": "1", "cpu": ["x64"]},
    }
    # The error names the lock and the platform, field by field, as the file's other errors name the file they read.
    with pytest.raises(ValueError, match=re.escape(f"{tmp_path / 'package-lock.json'}: npm ci fails on os=linux, cpu=arm64, libc=glibc: "
                                                   "node_modules/native is limited to another platform and no optional dependency leads to it")):
        npm_listed(tmp_path, packages, "arm64")


def test_the_tool_image_sbom_names_the_debian_release_its_apt_sources_read(tmp_path):
    def debian(bill):
        return sorted(c["purl"] for c in json.loads(bill)["components"] if c["purl"].startswith("pkg:deb/"))
    # The release is the one apt reads the pinned packages from, so moving the snapshot's suites moves it in the SBOM.
    assert debian(tool_sbom_with(tmp_path, lambda text: text.replace("trixie", "bookworm"))) == [
        "pkg:deb/debian/libltdl7@2.5.4-4?distro=bookworm",
        "pkg:deb/debian/libodbc2@2.3.12-2%2Bdeb13u1?distro=bookworm",
    ]
    # Suites of two releases leave no one release to name.
    with pytest.raises(ValueError, match="Suites of more than one Debian release: bookworm, trixie"):
        tool_sbom_with(tmp_path, lambda text: text.replace("Suites: trixie-security", "Suites: bookworm-security"))
    # Without the snapshot's sources apt reads the base image's own, whose release the Dockerfile does not say.
    with pytest.raises(ValueError, match="no Suites"):
        tool_sbom_with(tmp_path, lambda text: re.sub(r" && printf .*?debian\.sources \\\n", "", text, flags=re.S))
    # A suite that is no codename would go into the SBOM as it stands: an unexpanded variable names no release, and an
    # alias such as stable names another release once Debian moves it.
    with pytest.raises(ValueError, match=r"Suites name \$REL, not a Debian release codename such as bookworm"):
        tool_sbom_with(tmp_path, lambda text: text.replace("'Suites: trixie trixie-updates'", '"Suites: $REL $REL-updates"')
                       .replace("'Suites: trixie-security'", '"Suites: $REL-security"'))
    for alias in ("stable", "testing", "sid"):
        with pytest.raises(ValueError, match=f"Suites name {alias}, an alias rather than a Debian release codename"):
            tool_sbom_with(tmp_path, lambda text, alias=alias: text.replace("trixie", alias))
    # Each suite is checked before the suites are compared, so one that is no codename is named as such rather than
    # counted as a second release.
    for suite, written in (("bookworm/updates", "bookworm/updates"), ("#", "bookworm-security # x")):
        with pytest.raises(ValueError, match=f"Suites name {re.escape(suite)}, not a Debian release codename"):
            tool_sbom_with(tmp_path, lambda text, written=written: text.replace("'Suites: trixie-security'", f"'Suites: {written}'"))
    # A comment that mentions Suites is no apt source.
    assert tool_sbom_with(tmp_path, lambda text: text.replace("# apt reads", "# Suites: trixie\n# apt reads")) == release().tools_sbom()


def dockerfile_froms(text):
    """Every FROM of a Dockerfile, in order, as (flags, image, stage), the stage lowercased as Docker matches stage
    names, "" when the FROM names none: read as Docker reads an instruction, its comment lines dropped first and then its
    lines joined where they end in a backslash, blanks after it or not, in any case and indentation, its flags such as
    --platform kept apart from its image. Every FROM is read, pinned or not; one that is not
    FROM [flags] <image> [AS <stage>] fails the test. Parser directives such as escape are not read, and a heredoc's body
    is not told from instructions: a line in it that starts with FROM is read as a FROM, which fails the test unless the
    other Dockerfile holds the same line."""
    lines = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    froms = []
    for line in re.sub(r"\\[ \t]*\n\s*", " ", lines).splitlines():
        words = line.split()
        if not words or words[0].upper() != "FROM":
            continue
        flags = tuple(word for word in words[1:] if word.startswith("--"))
        operands = [word for word in words[1:] if not word.startswith("--")]
        assert len(operands) == 1 or (len(operands) == 3 and operands[1].upper() == "AS"), f"cannot read {line!r}"
        froms.append((flags, operands[0], operands[2].lower() if len(operands) == 3 else ""))
    return froms


_ZERO_DIGEST = "sha256:" + "0" * 64


@pytest.mark.parametrize("text,froms", [
    # Docker reads an instruction in any case and indentation, a tab as a space, and a stage name in any case.
    (f"  from\tnode@{_ZERO_DIGEST} as node\nFROM python@{_ZERO_DIGEST}\n",
     [((), f"node@{_ZERO_DIGEST}", "node"), ((), f"python@{_ZERO_DIGEST}", "")]),
    (f"FROM node@{_ZERO_DIGEST} AS Node\n", [((), f"node@{_ZERO_DIGEST}", "node")]),
    # A FROM may carry flags before its image; they are kept apart from it, so two FROMs of one image for different
    # platforms differ.
    (f"FROM --platform=linux/amd64 node@{_ZERO_DIGEST} AS node\n", [(("--platform=linux/amd64",), f"node@{_ZERO_DIGEST}", "node")]),
    # A FROM split over lines is one instruction, blanks after its backslashes or not.
    (f"FROM \\\n    node@{_ZERO_DIGEST} \\\n    AS node\n", [((), f"node@{_ZERO_DIGEST}", "node")]),
    (f"FROM \\  \n    node@{_ZERO_DIGEST} \\\t\n    AS node\n", [((), f"node@{_ZERO_DIGEST}", "node")]),
    # One that is not pinned is read all the same, so the caller can refuse it rather than miss it.
    (f"FROM python@{_ZERO_DIGEST}\nFROM busybox:latest\n", [((), f"python@{_ZERO_DIGEST}", ""), ((), "busybox:latest", "")]),
    # A comment is no instruction. Docker drops comment lines before it joins continued ones, so a comment inside a FROM
    # split over lines is left out of it, and one that ends in a backslash does not swallow the line after it.
    (f"# FROM busybox:latest\nFROM python@{_ZERO_DIGEST}\n", [((), f"python@{_ZERO_DIGEST}", "")]),
    (f"FROM \\\n    # the image\n    node@{_ZERO_DIGEST} AS node\n", [((), f"node@{_ZERO_DIGEST}", "node")]),
    (f"FROM python@{_ZERO_DIGEST}\n# see below \\\nFROM busybox:latest\n", [((), f"python@{_ZERO_DIGEST}", ""), ((), "busybox:latest", "")]),
])
def test_dockerfile_froms_reads_every_from_as_docker_does(text, froms):
    assert dockerfile_froms(text) == froms


def test_the_tool_image_recipe_builds_from_the_images_its_locked_build_does():
    # Dockerfile.tools refreshes deploy/worker/locks and Dockerfile.tools.locked builds the image from them: from another
    # node or python image, the locks would be read on one image and installed on another. Nothing else reads
    # Dockerfile.tools, so moving a digest in only one of the two would otherwise go unseen. Every FROM of each is read,
    # and each must be pinned by digest, so a FROM by tag added to either cannot pass unnoticed.
    def pinned_froms(name):
        froms = dockerfile_froms((ROOT / "deploy" / "worker" / name).read_text(encoding="utf-8"))
        assert all(re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", image) for _, image, _ in froms), froms
        return froms
    recipe = (ROOT / "deploy/worker/Dockerfile.tools.locked").read_text(encoding="utf-8")
    *locked, projection = dockerfile_froms(recipe)
    assert locked.pop(4)[1:] == ("scratch", "tools-python")
    assert projection[1:] == ("scratch", "tools-node")
    assert all(re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", image) for _, image, _ in locked)
    # Two files that both read as no FROM at all would otherwise compare equal.
    assert locked
    # The native build stages do not participate in the amd64 lock refresh.
    assert [alias for _, _, alias in locked] == ["node", "buildpython", "base2048", "python-deps", "node-deps"]
    assert locked[1][1] == locked[-2][1] == locked[-1][1]
    assert [(flags, image) for flags, image, _ in pinned_froms("Dockerfile.tools")] == [locked[0][:2], locked[-1][:2]]


def test_build_checks_both_node_and_build_only_npm_versions():
    dockerfile = (ROOT / "deploy" / "worker" / "Dockerfile.tools.locked").read_text(encoding="utf-8")
    final = dockerfile.split("FROM scratch AS tools-node")[0]
    final = final[final.rindex("\nFROM "):]
    assert re.findall(r"^ARG (NODE_VERSION|NPM_VERSION)=(\S+)$", final, re.M) == [("NODE_VERSION", NODE_VERSION), ("NPM_VERSION", NPM_VERSION)]
    assert 'test "$(node --version)" = "v$NODE_VERSION"' in final and 'test "$(node /opt/npm/bin/npm-cli.js --version)" = "$NPM_VERSION"' in final


def test_the_tool_image_installs_debian_packages_from_one_fixed_snapshot_at_exact_versions():
    dockerfile = (ROOT / "deploy" / "worker" / "Dockerfile.tools.locked").read_text(encoding="utf-8")
    joined = re.sub(r"\\\r?\n\s*", " ", dockerfile)
    assert "deb.debian.org" not in dockerfile and "security.debian.org" not in dockerfile
    [stamp] = set(re.findall(r"snapshot=(\d{8}T\d{6}Z)", joined))
    assert re.findall(r"https://snapshot\.debian\.org/archive/(debian(?:-security)?)/\$snapshot", joined) == ["debian", "debian-security"]
    assert joined.count("Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg") == 2
    # Signatures stay checked: only the snapshot's expired Valid-Until is accepted.
    for weakened in ("--allow-unauthenticated", "trusted=yes", "AllowInsecureRepositories", "Check-Signature=false", "--force-yes"):
        assert weakened not in joined
    installs = re.findall(r"apt-get install ([^&]+)", joined)
    assert installs and all(re.fullmatch(r"[a-z0-9][a-z0-9+.-]*=[0-9][A-Za-z0-9.+~:-]*", package)
                            for line in installs for package in line.split() if not package.startswith("-"))
    assert stamp


RETRY = ROOT / "scripts" / "retry-rate-limited.sh"


def _retry(tmp_path, *outcomes, delay="0", path="/usr/bin:/bin", args=None, cwd=None):
    # A fake command that prints and exits as `outcomes` says, one entry per call: (exit status, output).
    tmp_path.mkdir(parents=True)
    script = tmp_path / "fake.sh"
    calls = tmp_path / "calls"
    cases = "\n".join(f"  {i}) echo '{text}'; exit {code};;" for i, (code, text) in enumerate(outcomes, 1))
    script.write_text(f"#!/bin/sh\nn=$(($(cat '{calls}' 2>/dev/null || echo 0) + 1)); echo $n > '{calls}'\n"
                      f"case $n in\n{cases}\nesac\n")
    command = ["sh", str(script)] if args is None else args
    result = subprocess.run(["bash", str(RETRY), *command], capture_output=True, text=True,
                            env={"PATH": path, "RETRY_DELAY_SECONDS": delay}, cwd=cwd)
    return result.returncode, int(calls.read_text()) if calls.exists() else 0, result.stdout + result.stderr


POSIX = pytest.mark.skipif(shutil.which("bash") is None or os.name == "nt", reason="bash and POSIX tools required")
CURL = pytest.mark.skipif(shutil.which("curl") is None, reason="curl required to fetch the mismatched download again")


@POSIX
def test_a_rate_limited_registry_call_is_tried_again_and_any_other_failure_is_not(tmp_path):
    limited = (1, "toomanyrequests: Rate exceeded")
    assert _retry(tmp_path / "a", limited, (0, "done"))[:2] == (0, 2)
    assert _retry(tmp_path / "b", (1, "unexpected status from GET request: 429 Too Many Requests"), (0, "done"))[:2] == (0, 2)
    assert _retry(tmp_path / "c", (1, "failed to solve: Dockerfile:3: unknown instruction"), (0, "done"))[:2] == (1, 1)
    status, calls, output = _retry(tmp_path / "d", *[limited] * 7)
    assert (status, calls) == (1, 6) and "still rate-limited after 6 tries" in output


@POSIX
def test_a_buildkit_download_that_maven_central_rate_limited_is_tried_again(tmp_path):
    # BuildKit's words when an ADD --checksum download got a 429 (PR #249's ZAP build, #251); any other status is not a rate limit.
    assert _retry(tmp_path / "a", (1, "#17 ERROR: invalid response status 429"), (0, "done"))[:2] == (0, 2)
    assert _retry(tmp_path / "b", (1, "#17 ERROR: invalid response status 404"), (0, "done"))[:2] == (1, 1)
    assert _retry(tmp_path / "c", (1, "#17 ERROR: invalid response status 4290"), (0, "done"))[:2] == (1, 1)


# BuildKit's words when an ADD --checksum download came back different: PR #244's ZAP build got a mismatch for a file
# pinned at a fixed commit that downloaded with the pinned digest before and after.
MISMATCH = (1, "ERROR: failed to solve: digest mismatch sha256:38fc905c: sha256:20e54f4e")


@POSIX
def test_a_download_that_did_not_match_its_pinned_checksum_is_tried_again(tmp_path):
    assert _retry(tmp_path / "a", MISMATCH, (0, "done"))[:2] == (0, 2)


@POSIX
def test_a_checksum_that_keeps_failing_stops_after_three_tries_and_says_it_may_not_be_transient(tmp_path):
    # Every try still verifies the pinned digest, so retrying never accepts other bytes; a mismatch that persists may
    # be tampering, so it gives up sooner than a rate limit and never switches to the Docker Hub mirror policy.
    # Named docker and run as `docker build` on an ECR Public base, the case that would switch a rate limit to the mirror.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(f'#!/bin/sh\nexec sh "{tmp_path / "a" / "fake.sh"}" "$@"\n')
    (bin_dir / "docker").chmod(0o755)
    mirrored = 'public.ecr.aws/docker/library/python ' + MISMATCH[1]
    status, calls, output = _retry(tmp_path / "a", *[(1, mirrored)] * 4, args=[str(bin_dir / "docker"), "build"])
    assert (status, calls) == (1, 3)
    assert "still did not match its pinned checksum after 3 tries" in output
    assert "mirror policy" not in output


@POSIX
def test_once_a_download_mismatched_no_later_try_goes_through_the_mirror(tmp_path):
    # A rate limit on an ECR Public base turns the mirror on for even tries; after a mismatch it must stay off, or a
    # checksum failure that may be tampering is retried through another registry.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(f'#!/bin/sh\nexec sh "{tmp_path / "a" / "fake.sh"}" "$@"\n')
    (bin_dir / "docker").chmod(0o755)
    base = "public.ecr.aws/docker/library/python "
    limited, mismatched = (1, base + "toomanyrequests: Rate exceeded"), (1, base + MISMATCH[1])
    status, calls, output = _retry(tmp_path / "a", limited, mismatched, mismatched, mismatched,
                                   args=[str(bin_dir / "docker"), "build"])
    # Try 2 follows the rate limit through the mirror; tries 3 and 4 mismatch again and stop the third time.
    assert (status, calls) == (1, 4)
    assert output.count("mirror policy") == 1


@POSIX
def test_a_mismatch_beside_a_rate_limit_in_the_same_try_counts_as_a_mismatch(tmp_path):
    # BuildKit resolves the base image and runs ADD --checksum in parallel, so one try can print both; the mismatch,
    # which may be tampering, decides: three tries, not six.
    both = (1, "toomanyrequests: Rate exceeded " + MISMATCH[1])
    status, calls, output = _retry(tmp_path / "a", *[both] * 7)
    assert (status, calls) == (1, 3)
    assert "still did not match its pinned checksum after 3 tries" in output


@pytest.fixture
def wrong_download():
    # Stands in for Maven Central handing a non-jar to every try (#336): it serves one body for any path and records
    # the paths asked for.
    import http.server
    import threading
    body = b"<html><body>503 Service Unavailable: backend fetch failed</body></html>\n"
    asked = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            # Maven Central answers through Cloudflare (2027-01-01); Fastly's X-Served-By and X-Cache are not sent.
            self.send_header("Server", "cloudflare")
            self.send_header("CF-Ray", "a72d13eaab0e5c10-IAD")
            self.send_header("CF-Cache-Status", "HIT")
            self.send_header("Age", "485260")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", body, asked
    server.shutdown()
    server.server_close()


# The digests of run 52948696787: findbugs-annotations-3.0.1.jar is pinned at PINNED and came back as GOT.
PINNED = "8de57cec5c240788a4d5301f67d51921d584fb25bff3899695a53e7e46205a71"
GOT = "807ceab071b2ca7c7f79de3502b6aa2dab97795dc0f8054a1a7c7c13189bb94f"
FINDBUGS = "/maven2/com/google/code/findbugs/findbugs-annotations/3.0.1/findbugs-annotations-3.0.1.jar"


def _buildkit_mismatch(url, pinned=PINNED, got=GOT, options="--checksum=sha256:{pinned}"):
    # BuildKit's own lines from run 52948696787: the URL is only on the ADD step line, after the step's options, and
    # the mismatch line names what came back first and the pinned digest second.
    return (f"#6 [buildpython 14/27] ADD {options.format(pinned=pinned)} {url} /compile/\n"
            f"#6 ERROR: digest mismatch sha256:{got}: sha256:{pinned}\n"
            f"ERROR: failed to build: failed to solve: digest mismatch sha256:{got}: sha256:{pinned}")


@POSIX
@CURL
def test_a_mismatched_download_is_fetched_again_and_what_came_back_is_logged(tmp_path, wrong_download):
    # #336: two Maven Central jars came back with one and the same wrong digest three tries running, and nothing
    # recorded what those bytes were. Each mismatch now fetches the URL once more and logs what it got; the number of
    # tries, the delays between them and the exit status are those of any persisting mismatch.
    base, body, asked = wrong_download
    url = base + FINDBUGS
    status, calls, output = _retry(tmp_path / "a", *[(1, _buildkit_mismatch(url))] * 4)
    assert (status, calls) == (1, 3)
    assert output.count("trying again in") == 2
    assert "still did not match its pinned checksum after 3 tries" in output
    evidence = [line for line in output.splitlines() if line.startswith("retry-rate-limited: fetched ")]
    assert len(evidence) == 3 and all(url in line for line in evidence)
    # Headers the response did not send are left out rather than printed empty.
    assert evidence[0] == (f"retry-rate-limited: fetched {url} again: HTTP 200, text/html; charset=utf-8, "
                           f"{len(body)} bytes, sha256 {hashlib.sha256(body).hexdigest()}, Server: cloudflare, "
                           "CF-Ray: a72d13eaab0e5c10-IAD, CF-Cache-Status: HIT, Age: 485260")
    assert "retry-rate-limited: it began: <html><body>503 Service Unavailable: backend fetch failed</body></html>" in output
    assert asked == [FINDBUGS] * 3


@POSIX
@CURL
def test_only_the_download_that_mismatched_is_fetched_again(tmp_path, wrong_download):
    # A ZAP build runs a dozen ADD steps; the one whose pinned digest is on the mismatch line is the one to fetch.
    base, _, asked = wrong_download
    fine = ("#9 [buildpython 15/27] ADD --checksum=sha256:7aa1be07061f740fc891a95821bdb2378f8ceffc18173f356dbe0ef1f9ae4d7c "
            f"{base}/debian/libjson-java_2.4-3.1_all.deb /java-inputs/\n")
    mismatched = _buildkit_mismatch(f"{base}/maven2/biz.aQute.bnd.annotation-7.3.0.jar")
    status, calls, _ = _retry(tmp_path / "a", (1, fine + mismatched), (0, "done"))
    assert (status, calls) == (0, 2)
    assert asked == ["/maven2/biz.aQute.bnd.annotation-7.3.0.jar"]


@POSIX
@CURL
def test_an_add_step_with_other_options_around_its_checksum_is_still_fetched_again(tmp_path, wrong_download):
    # ADD takes --chmod, --link and others before or after --checksum; the URL is the first word after the options.
    base, _, asked = wrong_download
    optioned = _buildkit_mismatch(base + FINDBUGS, options="--chmod=644 --checksum=sha256:{pinned} --link")
    status, calls, output = _retry(tmp_path / "a", (1, optioned), (0, "done"))
    assert (status, calls) == (0, 2)
    assert asked == [FINDBUGS]
    assert f"retry-rate-limited: fetched {base}{FINDBUGS} again: HTTP 200" in output


@POSIX
@CURL
def test_a_mismatch_with_no_http_add_step_for_its_digest_says_it_was_not_fetched_again(tmp_path, wrong_download):
    # Without the ADD step's line, or with a source other than http(s), there is no URL to fetch; the log says so
    # instead of recording nothing, and the mismatch is retried and stops exactly as before.
    base, _, asked = wrong_download
    bare = "\n".join(_buildkit_mismatch(base + FINDBUGS).splitlines()[1:])
    status, calls, output = _retry(tmp_path / "a", *[(1, bare)] * 4)
    assert (status, calls) == (1, 3)
    said = f"retry-rate-limited: no http(s) ADD step pins sha256:{PINNED}, so it was not fetched again"
    assert output.count(said) == 3
    assert "still did not match its pinned checksum after 3 tries" in output
    ftp = _buildkit_mismatch("ftp://127.0.0.1:9" + FINDBUGS)
    status, calls, output = _retry(tmp_path / "b", (1, ftp), (0, "done"))
    assert (status, calls) == (0, 2)
    assert output.count(said) == 1
    assert asked == []


@POSIX
@CURL
def test_every_add_step_that_pinned_the_mismatched_digest_is_fetched_again(tmp_path, wrong_download):
    # Two steps may pin one digest (the same file at two paths); either may be the one that came back different.
    base, _, asked = wrong_download
    second = f"#7 [buildpython 15/27] ADD --checksum=sha256:{PINNED} {base}/mirror{FINDBUGS} /compile/\n"
    status, calls, output = _retry(tmp_path / "a", (1, second + _buildkit_mismatch(base + FINDBUGS)), (0, "done"))
    assert (status, calls) == (0, 2)
    assert sorted(asked) == sorted([FINDBUGS, "/mirror" + FINDBUGS])
    assert output.count("retry-rate-limited: fetched ") == 2


@POSIX
@CURL
def test_a_mismatch_that_names_no_sha256_digests_says_it_was_not_fetched_again(tmp_path, wrong_download):
    # BuildKit accepts other algorithms too; a mismatch line without two sha256 digests points at no ADD step.
    _, _, asked = wrong_download
    sha512_mismatch = f"#6 ERROR: digest mismatch sha512:{'ab' * 64}: sha512:{'cd' * 64}"
    status, calls, output = _retry(tmp_path / "a", *[(1, sha512_mismatch)] * 4)
    assert (status, calls) == (1, 3)
    assert output.count("retry-rate-limited: no digest mismatch names two sha256 digests, so nothing was fetched again") == 3
    assert asked == []


@POSIX
@CURL
def test_a_mismatch_in_other_letter_case_is_still_fetched_again(tmp_path, wrong_download):
    # A mismatch counts whatever its letter case, so the digests are read whatever their case too.
    base, _, asked = wrong_download
    shouted = _buildkit_mismatch(base + FINDBUGS).replace("digest mismatch", "Digest Mismatch")
    status, calls, output = _retry(tmp_path / "a", (1, shouted), (0, "done"))
    assert (status, calls) == (0, 2)
    assert asked == [FINDBUGS]
    assert "sha256 digests" not in output


@POSIX
@CURL
def test_another_line_that_mentions_a_digest_mismatch_adds_no_note(tmp_path, wrong_download):
    # The note is for a mismatch with no sha256 digests to go on, not for every line that names a mismatch.
    base, _, asked = wrong_download
    noted = _buildkit_mismatch(base + FINDBUGS) + "\nnote: retrying after digest mismatch"
    status, calls, output = _retry(tmp_path / "a", (1, noted), (0, "done"))
    assert (status, calls) == (0, 2)
    assert asked == [FINDBUGS]
    assert "sha256 digests" not in output


@POSIX
@CURL
def test_a_url_with_glob_characters_is_fetched_as_it_was_written(tmp_path, wrong_download):
    # A URL is data, not a pattern: a file in the working directory that `?` would match must not replace it.
    base, _, asked = wrong_download
    host = base.removeprefix("http://")
    decoy = tmp_path / "cwd" / "http:" / host / "maven2"
    decoy.mkdir(parents=True)
    (decoy / "xAy.jar").touch()
    url = f"{base}/maven2/x?y.jar"
    status, calls, output = _retry(tmp_path / "a", (1, _buildkit_mismatch(url)), (0, "done"), cwd=tmp_path / "cwd")
    assert (status, calls) == (0, 2)
    assert asked == ["/maven2/x?y.jar"]
    assert f"retry-rate-limited: fetched {url} again: HTTP 200" in output


@POSIX
@CURL
def test_a_mismatch_without_a_temporary_directory_is_retried_as_before_and_says_it_was_not_fetched(tmp_path, wrong_download):
    # mktemp -d failing (a full disk) leaves nowhere to save the fetch; the log says so and the retries are unchanged.
    base, _, asked = wrong_download
    tools = tmp_path / "bin"
    tools.mkdir()
    real = shutil.which("mktemp", path="/usr/bin:/bin")
    (tools / "mktemp").write_text(f'#!/bin/sh\n[ "$1" = -d ] && {{ echo "mktemp: No space left on device" >&2; exit 1; }}\n'
                                  f'exec {real} "$@"\n')
    (tools / "mktemp").chmod(0o755)
    status, calls, output = _retry(tmp_path / "a", *[(1, _buildkit_mismatch(base + FINDBUGS))] * 4,
                                   path=f"{tools}:/usr/bin:/bin")
    assert (status, calls) == (1, 3)
    assert output.count("retry-rate-limited: mktemp -d failed, so the mismatched download was not fetched again") == 3
    assert "still did not match its pinned checksum after 3 tries" in output
    assert asked == []


@POSIX
@CURL
def test_a_url_with_curl_glob_characters_is_fetched_as_it_was_written(tmp_path, wrong_download):
    # curl reads {a,b} and [1-2] in a URL as its own patterns: {e,f} would fetch two files and log both statuses as
    # one, and [1] would not be fetched at all.
    base, _, asked = wrong_download
    for name, path in (("a", "/maven2/{e,f}.jar"), ("b", "/maven2/d[1].jar")):
        asked.clear()
        status, calls, output = _retry(tmp_path / name, (1, _buildkit_mismatch(base + path)), (0, "done"))
        assert (status, calls) == (0, 2)
        assert asked == [path]
        assert f"retry-rate-limited: fetched {base}{path} again: HTTP 200, " in output


@POSIX
@CURL
def test_a_digest_in_upper_case_hex_is_the_same_digest(tmp_path, wrong_download):
    # BuildKit prints lower-case hex, but a digest is a number: one line in upper case and one in lower case name the
    # same download, which is fetched and logged once. Only the note for a digest with no step prints the digest
    # itself, so that is where lower case is checked.
    base, _, asked = wrong_download
    lines = _buildkit_mismatch(base + FINDBUGS).splitlines()
    mixed = "\n".join([*lines[:-1], lines[-1].replace(PINNED, PINNED.upper()).replace(GOT, GOT.upper())])
    assert PINNED.upper() in mixed and PINNED in mixed
    status, calls, output = _retry(tmp_path / "a", (1, mixed), (0, "done"))
    assert (status, calls) == (0, 2)
    assert asked == [FINDBUGS]
    assert output.count("retry-rate-limited: fetched ") == 1
    bare = "\n".join(lines[1:]).replace(PINNED, PINNED.upper())
    status, calls, output = _retry(tmp_path / "b", (1, bare), (0, "done"))
    assert (status, calls) == (0, 2)
    assert f"retry-rate-limited: no http(s) ADD step pins sha256:{PINNED}, so it was not fetched again" in output


@POSIX
@CURL
def test_a_mismatched_download_that_cannot_be_fetched_again_changes_no_try(tmp_path):
    # Fetching again only adds to the log: a refused connection says so in one line, and the mismatch is retried and
    # stops exactly as before.
    import socket
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    url = f"http://127.0.0.1:{port}{FINDBUGS}"
    status, calls, output = _retry(tmp_path / "a", *[(1, _buildkit_mismatch(url))] * 4)
    assert (status, calls) == (1, 3)
    assert output.count(f"retry-rate-limited: could not fetch {url} again: ") == 3
    assert "still did not match its pinned checksum after 3 tries" in output
    status, calls, _ = _retry(tmp_path / "b", (1, _buildkit_mismatch(url)), (0, "done"))
    assert (status, calls) == (0, 2)


@POSIX
def test_a_mismatch_without_curl_is_retried_as_before_and_says_it_was_not_fetched(tmp_path):
    # A runner image without curl keeps the retries; the log says why nothing was fetched.
    tools = tmp_path / "bin"
    tools.mkdir()
    for name in ("bash", "sh", "grep", "sort", "head", "cut", "mktemp", "rm", "tee", "sleep", "tr", "wc", "sha256sum", "cat"):
        found = shutil.which(name, path="/usr/bin:/bin")
        assert found, name
        (tools / name).symlink_to(found)
    url = "http://127.0.0.1:9" + FINDBUGS
    status, calls, output = _retry(tmp_path / "a", *[(1, _buildkit_mismatch(url))] * 4, path=str(tools))
    assert (status, calls) == (1, 3)
    assert output.count("curl not found, so the mismatched download was not fetched again") == 3
    assert "still did not match its pinned checksum after 3 tries" in output


@POSIX
def test_the_retry_script_refuses_to_run_without_what_it_needs(tmp_path):
    # Each of these stops with exit 2 before the command runs, rather than passing for success or failing silently.
    status, calls, output = _retry(tmp_path / "noargs", (0, "done"), args=[])
    assert (status, calls) == (2, 0) and "usage" in output
    status, calls, output = _retry(tmp_path / "delay", (0, "done"), delay="30s")
    assert (status, calls) == (2, 0) and "RETRY_DELAY_SECONDS" in output
    fakebin = tmp_path / "bin"
    fakebin.mkdir()
    (fakebin / "mktemp").write_text("#!/bin/sh\nexit 1\n")
    (fakebin / "mktemp").chmod(0o755)
    status, calls, output = _retry(tmp_path / "mktemp", (0, "done"), path=f"{fakebin}:/usr/bin:/bin")
    assert (status, calls) == (2, 0) and "mktemp" in output


def test_every_image_the_integration_workflow_builds_or_pulls_survives_a_registry_rate_limit():
    # A registry that rate-limits a shared runner fails the job before any test runs (PR #199's docker job, ECR Public
    # on the worker build): every docker build and docker pull goes through the retry script or a retry loop.
    lines = [line.strip() for line in (ROOT / ".github" / "workflows" / "integration.yml").read_text(encoding="utf-8").splitlines()]
    calls = [line for line in lines if re.search(r"\bdocker (build|pull)\b", line) and not line.startswith("#")]
    assert calls
    unguarded = [line for line in calls if not line.startswith("bash scripts/retry-rate-limited.sh docker ")
                 and not line.startswith("for attempt in ")]
    assert unguarded == []


def test_project_uses_the_hash_locked_build_backend():
    backend = tomllib.loads((ROOT / "pyproject.toml").read_text())["build-system"]
    pin = (ROOT / "deploy/worker/locks/python-build-requirements.txt").read_text().split()[0]
    assert backend["requires"] == [pin]


def test_advisories_follow_only_pending_pages_and_merge_duplicates(monkeypatch):
    module = drift()
    entries = [("PyPI", name, "1", "test") for name in ("first", "second", "first")]
    answers = iter([[{"vulns": [{"id":"OSV-1"}], "next_page_token":"token"}, {}, {}],
                    [{"vulns": [{"id":"OSV-1"}, {"id":"OSV-2"}]}]])
    sent = []

    def fetch(url, data):
        sent.append(json.loads(data)["queries"])
        return {"results":next(answers)}

    monkeypatch.setattr(module, "fetch", fetch)
    assert module.advisories(entries) == {("PyPI","first","1"):["OSV-1","OSV-2"], ("PyPI","second","1"):[]}
    assert sent[1] == [{**sent[0][0], "page_token":"token"}]


@pytest.mark.parametrize("results", [[], [{}, {}], [None], [{"vulns":None}], [{"vulns":[{}]}],
                                      [{"error":"failed"}], [{"next_page_token":"repeated"}]])
def test_incomplete_queries_never_report_clean(monkeypatch, capsys, results):
    module = drift()
    monkeypatch.setattr(module, "pins", lambda: [("npm", "example", "1", "test")])
    monkeypatch.setattr(module, "native_pins", lambda: [])
    monkeypatch.setattr(module, "fetch", lambda *args: {"results":results})
    assert module.main(["--advisories"]) == 2
    output = capsys.readouterr()
    assert not output.out and "incomplete" in output.err


def test_image_evidence_checks_identity_freshness_inventory_and_severity():
    spec = importlib.util.spec_from_file_location("audit", ROOT / "scripts/image-audit.py")
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    bill = {"metadata":{"component":{"properties":[{"name":"aquasecurity:trivy:ImageID","value":"a"}]}},
            "components":[{"purl":p} for p in ("pkg:pypi/a_b@1","pkg:npm/%40scope/lib@2","pkg:deb/debian/c@1?arch=amd64")]}
    scan = {"Metadata":{"ImageID":"a"},"Results":[{"Class":"os-pkgs"}]}
    db = {"UpdatedAt":datetime.now(UTC).isoformat()}
    assert not audit.assess("a", bill, scan, db, bill)["blocked"]
    for identity, db_metadata in [("b",db),("a",{"UpdatedAt":"2020-01-01T00:00:00Z"})]:
        with pytest.raises(ValueError):
            audit.assess(identity, bill, scan, db_metadata)
    declared = {"components":bill["components"] + [{"purl":"pkg:pypi/absent@3"}]}
    summary = audit.assess("a", bill, scan, db, declared)
    assert summary["blocked"] and summary["missing"] == ["pkg:pypi/absent@3"]
    scan["Results"][0]["Vulnerabilities"] = [{"Severity":"HIGH"}]
    assert audit.assess("a", bill, scan, db)["blocked"]


def test_registry_signals_keep_each_lock_and_do_not_substitute_for_osv(monkeypatch):
    module = drift()
    pins = [("npm", "@scope/pkg", "1", "first"), ("npm", "@scope/pkg", "1", "second")]
    calls = []

    def registry(url):
        calls.append(url)
        return {"dist-tags":{"latest":"2"}, "time":{"2":"2010-01-01T00:00:00Z"},
                "versions":{"1":{"deprecated":"retired"}}}

    monkeypatch.setattr(module, "fetch", registry)
    result = module.inventory(pins)
    assert calls == ["https://registry.npmjs.org/@scope%2Fpkg"]
    [record] = result["records"]
    assert record["locks"] == ["first", "second"] and result["pins"] == 2
    assert record["deprecated"] == "retired" and record["older_than_730_days"] is True
    assert module.main(["--inventory", "--advisories"]) == 2


def test_release_environment_and_reviewer_policy(monkeypatch):
    spec = importlib.util.spec_from_file_location("protections", ROOT / "scripts/release-environment.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    env = {"name": "release", "can_admins_bypass": False, "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
           "protection_rules": []}
    policy = {"total_count": 1, "branch_policies": [{"type": "tag", "name": "v*"}]}
    with pytest.raises(ValueError, match="administrator"):
        module.verify(dict(env, can_admins_bypass=True), policy)
    with pytest.raises(ValueError, match="Missing independent"):
        module.verify(env, policy)
    for invalid in (dict(policy, total_count=2), dict(policy, branch_policies=[{"type": "branch", "name": "v*"}])):
        with pytest.raises(ValueError):
            module.verify(env, invalid)
    users = [{"type": "User", "reviewer": {"id": uid}} for uid in (1, 2)]
    env["protection_rules"].append({"type": "required_reviewers", "reviewers": users, "prevent_self_review": False})
    with pytest.raises(ValueError):
        module.verify(env, policy)
    env["protection_rules"][0]["prevent_self_review"] = True
    assert module.verify(env, policy) == "Independent review enabled"
    env["protection_rules"][0]["reviewers"] = [users[0], users[0]]
    with pytest.raises(ValueError, match="two eligible"):
        module.verify(env, policy)
    monkeypatch.setattr(module, "api", lambda path: {"total_count": 0, "environments": []})
    with pytest.raises(ValueError, match="distinct"):
        module.configure("example/project", True, [1, 1])
    monkeypatch.setattr(module, "api", lambda path: {"total_count": 1, "environments": [env]})
    with pytest.raises(ValueError, match="overwrite"):
        module.configure("example/project", True)


def test_pillow_tracker_requires_complete_metadata_and_reports_fixes(monkeypatch, capsys):
    module = drift()
    monkeypatch.setattr(module, "pins", lambda: [("PyPI", "pillow", "13.0.0", "lock")])
    issue = {"id": "GHSA-example", "aliases": [], "fixed_in": ["13.0.1"]}
    data = {"info": {"version": "13.0.0"}, "vulnerabilities": [issue]}
    monkeypatch.setattr(module, "fetch", lambda url: data)
    assert module.main(["--pillow"]) == 1
    assert json.loads(capsys.readouterr().out)[0]["advisories"] == [issue]
    issue["withdrawn"] = "2026-12-22"
    assert module.main(["--pillow"]) == 1
    del data["vulnerabilities"]
    assert module.main(["--pillow"]) == 2


def test_build_only_npm_requires_a_pin_and_no_extra_commands(tmp_path):
    with pytest.raises(ValueError, match="NPM_VERSION"):
        tool_sbom_with(tmp_path, lambda text: text.replace(f"ARG NPM_VERSION={NPM_VERSION}", ""))
    with pytest.raises(ValueError, match="only COPY --from"):
        tool_sbom_with(tmp_path, lambda text: text.replace("--no-fund", "--no-fund && cp -r /opt/npm /tmp/npm"))


def test_ci_summary_excludes_untrusted_text(monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    drift().notify_ci("OSV", [{"advisories": [{"id": "GHSA-test"}, {"id": "bad\n::error::message"}]}])
    assert capsys.readouterr().err == "::notice::OSV checked 1 pins, 1 distinct advisory IDs: GHSA-test\n"


def test_native_build_pins_and_install_step_are_required(tmp_path):
    entries = drift().native_pins()
    assert ("Go", "stdlib", "1.27.5", "deploy/scanners/build.sh") in entries
    assert ("Go", "golang.org/x/crypto", "0.60.0", "deploy/scanners/locks/gitleaks/go.mod") in entries
    shutil.copytree(ROOT / "deploy/scanners/locks", tmp_path / "deploy/scanners/locks")
    (tmp_path / "deploy/scanners/locks/osv/go.sum").write_text("")
    with pytest.raises(ValueError, match="checksum mismatch"):
        drift().scanner_pins(tmp_path)
    assert ("PyPI", "maturin", "1.16.0", "deploy/worker/base2048/maturin.txt") in entries
    assert ("crates.io", "pyo3", "0.29.0", "deploy/worker/base2048/Cargo.lock") in entries
    with pytest.raises(ValueError, match="Missing locked base2048"):
        tool_sbom_with(tmp_path, lambda text: re.sub(r"^RUN .*from=base2048,.*$", "", text, flags=re.M))


def test_added_advisories_compare_exact_versions_and_lock_locations(monkeypatch):
    module = drift()
    previous = [("PyPI", "sample", "1", "tools")]
    current = previous + [("PyPI", "sample", "1", "runtime"), ("PyPI", "sample", "2", "tools")]
    monkeypatch.setattr(module, "pins", lambda root=None: previous if root else current)
    monkeypatch.setattr(module, "native_pins", lambda root=None: [])
    monkeypatch.setattr(module, "advisories", lambda rows: {row[:3]: ["OSV-1"] for row in rows})
    assert [(r["version"], r["lock"]) for r in module.added_advisories(ROOT)] == [("1", "runtime"), ("2", "tools")]
    assert module.main(["--added-against", "."]) == 1
    monkeypatch.setattr(module, "advisories", lambda rows: {row[:3]: [] for row in rows})
    assert module.main(["--added-against", "."]) == 0


def test_added_advisories_skip_only_an_exact_accepted_exception_while_it_is_due(monkeypatch, capsys):
    # An upgrade still carrying an advisory fails the check unless ACCEPTED lists that advisory for that very package
    # version; another advisory on the same version, or the same advisory on another version, still fails it.
    module = drift()
    previous = [("npm", "sample", "1", "tools")]
    current = previous + [("npm", "sample", "1", "runtime"), ("npm", "sample", "2", "tools")]
    monkeypatch.setattr(module, "pins", lambda root=None: previous if root else current)
    monkeypatch.setattr(module, "native_pins", lambda root=None: [])
    monkeypatch.setattr(module, "advisories", lambda rows: {row[:3]: ["OSV-1"] for row in rows})
    today = datetime.now(UTC).date()
    record = dict(owner="maintainer", reason="review", expires=(today + timedelta(days=1)).isoformat())
    monkeypatch.setattr(module, "ACCEPTED", {("OSV-1", "npm", "sample", "2"): record})
    assert [(r["version"], r["lock"], r["ids"]) for r in module.added_advisories(ROOT)] == [("1", "runtime", ["OSV-1"])]
    monkeypatch.setattr(module, "advisories", lambda rows: {row[:3]: ["OSV-1", "OSV-2"] for row in rows})
    assert [(r["version"], r["ids"]) for r in module.added_advisories(ROOT)] == [("1", ["OSV-1", "OSV-2"]), ("2", ["OSV-2"])]
    monkeypatch.setattr(module, "advisories", lambda rows: {row[:3]: ["OSV-1"] if row[2] == "2" else [] for row in rows})
    assert module.main(["--added-against", "."]) == 0
    capsys.readouterr()
    # An expired exception is no exception: the check stops instead of passing.
    record["expires"] = today.isoformat()
    assert module.main(["--added-against", "."]) == 2
    assert "Expired" in capsys.readouterr().err


def test_image_checks_require_scanner_evidence_and_complete_comparison(tmp_path):
    spec = importlib.util.spec_from_file_location("audit", ROOT / "scripts/image-audit.py")
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    results = [{"Class": "lang-pkgs", "Type": "python-pkg"}]
    with pytest.raises(ValueError, match="binary"):
        audit.required_packages("osv", set(), results)
    results.append({"Class": "lang-pkgs", "Type": "gobinary", "Target": "usr/local/bin/osv-scanner"})
    with pytest.raises(ValueError, match="standard library"):
        audit.required_packages("osv", set(), results)
    lines = (ROOT / "deploy/scanners/locks/osv/modules.lock").read_text().splitlines()
    actual = {f"pkg:golang/{name.lower()}@{version}" for name, version, _ in map(str.split, lines)}
    actual.add("pkg:golang/stdlib@v1.27.5")
    for wrong in (actual | {"pkg:golang/stdlib@v1.27.3"}, actual - {audit.SCANNERS["osv"][1]}):
        with pytest.raises(ValueError, match="Go inventory"):
            audit.required_packages("osv", wrong, results)
    expected = audit.required_packages("osv", actual, results[1:])
    assert "pkg:pypi/pip@25.0.1" not in expected
    with pytest.raises(ValueError, match="Unexpected package"):
        audit.required_packages("osv", actual | {"pkg:pypi/pip@25.0.1"}, results)
    assert audit.SCANNERS["osv"][1] in expected
    assert any(item.startswith("pkg:deb/debian/libc6@") for item in expected)
    with pytest.raises(ValueError, match="Incomplete"):
        audit.advisory_diff(tmp_path, ["worker"])
    roles = ["schemathesis", "worker", "osv", "tools", "tools-node", "gitleaks"]
    for role in roles:
        (tmp_path / role).mkdir()
        (tmp_path / role / "vulnerabilities.json").write_text(json.dumps({"Results": [{"Vulnerabilities": [
            {"Severity": "CRITICAL", "VulnerabilityID": "TEST-1", "PkgName": "pkg", "InstalledVersion": "1"}, {"Severity": "LOW", "VulnerabilityID": "TEST-2"}
        ]}]}))
    assert audit.advisory_diff(tmp_path, roles, arch="amd64")["added"] == ["TEST-1"]
    baseline = tmp_path / "prior.csv"
    baseline.write_text("advisory,current_amd64_priority,current_amd64_and_fixes\nTEST-1,P1,osv/pkg@1\n")
    for role in roles:
        result = {"Type": "gobinary", "Vulnerabilities": [
            {"Severity": "HIGH", "VulnerabilityID": "TEST-1", "PkgName": "pkg", "InstalledVersion": "1"}
        ]} if role == "osv" else {}
        (tmp_path / role / "vulnerabilities.json").write_text(json.dumps({"Results": [result]}))
    changes = audit.advisory_diff(tmp_path, roles, baseline)
    assert not changes["added"] and audit.blocked_for_pr(changes, [])


def test_pr_image_gate_uses_base_commit_and_never_skips_the_matrix():
    workflow = yaml.safe_load((WORKFLOWS / "image-audit.yml").read_text(encoding="utf-8"))
    assert workflow_trigger(workflow)["pull_request"] is None
    inventory = workflow["jobs"]["inventory"]
    assert set(inventory["strategy"]["matrix"]["runner"]) == {"ubuntu-24.04", "ubuntu-24.04-arm"}
    base, = [s for s in inventory["steps"] if "ref" in s.get("with", {})]
    assert base["with"]["ref"] == "${{ github.event.pull_request.base.sha }}"
    assert base["with"]["persist-credentials"] is False
    check, = [s["run"] for s in inventory["steps"] if "--pr-baseline" in s.get("run", "")]
    assert 'if [[ "$GITHUB_EVENT_NAME" == pull_request ]]' in check
    assert "baseline=scratch/image-base/deploy/debian-packages.lock.json" in check
    assert 'args+=(--pr-baseline "$baseline")' in check
    gate = workflow["jobs"]["image-regressions"]
    assert gate["needs"] == ["inventory", "external", "evidence"] and "always()" in gate["if"]
    assert gate["steps"][0]["env"]["RESULT"] == "${{ needs.inventory.result }}"
    assert gate["steps"][0]["env"]["EXTERNAL"] == "${{ needs.external.result }}"
    assert gate["steps"][0]["run"] == 'test "$RESULT" = success && test "$EXTERNAL" = success && test "$EVIDENCE" = success'
    external = workflow["jobs"]["external"]["strategy"]
    assert external["fail-fast"] is False
    assert external["matrix"] == {"runner": ["ubuntu-24.04", "ubuntu-24.04-arm"], "role": ["semgrep", "zap"]}


def test_known_high_still_blocks_release_and_changed_exposures_block_pr(tmp_path):
    spec = importlib.util.spec_from_file_location("audit", ROOT / "scripts/image-audit.py")
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    base = tmp_path / "base.csv"
    base.write_text("advisory,current_amd64_priority,current_amd64_and_fixes\nCVE-1,P1,osv/stdlib@v1 -> v2\n")
    roles = ["schemathesis", "worker", "tools", "tools-node", "osv", "gitleaks"]
    image = "sha256:" + "a" * 64
    finding = {"Severity": "HIGH", "VulnerabilityID": "CVE-1", "PkgName": "stdlib", "InstalledVersion": "v1"}

    def scan(role, items):
        data = {"Metadata": {"ImageID": image}, "Results": [{"Class": "os-pkgs", "Vulnerabilities": items}]}
        (tmp_path / role / "vulnerabilities.json").write_text(json.dumps(data))
        return data

    for role in roles:
        (tmp_path / role).mkdir()
        scan(role, [])
    report = scan("osv", [finding])
    bill = {"metadata": {"component": {"properties": [{"name": "aquasecurity:trivy:ImageID", "value": image}]}},
            "components": [{"purl": "pkg:deb/debian/base-files@1"}]}
    summary = audit.assess(image, bill, report, {"UpdatedAt": datetime.now(UTC).isoformat()})
    assert summary["blocked"]
    changes = audit.advisory_diff(tmp_path, roles, base)
    assert not audit.blocked_for_pr(changes, [summary])
    assert audit.blocked_for_pr(changes, [dict(summary, missing=["pkg"])])
    [statement] = audit.openvex(tmp_path, roles)["statements"]
    assert statement["status"] == "under_investigation"
    assert statement["products"] == [{"@id": "urn:" + image}]
    for change in ({"Severity": "CRITICAL"}, {"VulnerabilityID": "CVE-2"}, {"InstalledVersion": "v2"}, {"PkgName": "other"}):
        scan("osv", [dict(finding, **change)])
        assert audit.blocked_for_pr(audit.advisory_diff(tmp_path, roles, base), [summary])
    scan("osv", [finding])
    scan("worker", [finding])
    changes = audit.advisory_diff(tmp_path, roles, base)
    assert changes["added"] == [] and changes["regressions"][0]["component"] == "worker/stdlib@v1"
    assert audit.blocked_for_pr(changes, [summary])


def test_pillow_metadata_tracks_required_parents_without_counting_optional_extras(monkeypatch):
    module = drift()
    entries = [("PyPI", "pyrit", "1.1.0", "tools"), ("PyPI", "reportlab", "5.0.1", "tools")]
    data = {"info": {"version": "1.1.0", "requires_dist": ["Pillow>=12.2.0", 'Pillow>=15; extra == "test"']}}
    monkeypatch.setattr(module, "fetch", lambda url: data if "pyrit" in url else
                        {"info": {"version": "5.0.1", "requires_dist": ["pillow>=9.0.0"]}})
    parents = module.pillow_parents(entries, "tools", "13.0.0")
    assert [row["package"] for row in parents] == ["pyrit", "reportlab"]
    with pytest.raises(ValueError, match="does not satisfy"):
        module.pillow_parents(entries, "tools", "11.0.0")
    data["info"]["version"] = "1.0"
    with pytest.raises(ValueError, match="Incomplete"):
        module.pillow_parents(entries, "tools", "13.0.0")


def test_platform_lock_cannot_expand_itself(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("audit", ROOT / "scripts/image-audit.py")
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    lock = audit.read(ROOT / audit.BASELINE)
    assert set(lock["platforms"]) == {"amd64", "arm64"}
    for arch in ("amd64", "arm64"):
        packages = {p.split("/")[-1].split("@")[0] for p in audit.debian_inventory(lock, arch, "tools")}
        assert {"libodbc2", "libltdl7"} <= packages and "libsqlite3-0" not in packages
        assert not packages & {"dpkg", "util-linux", "perl-base", "libc-bin", "bash"}
    for arch in lock["platforms"]:
        allowed = audit.reviewed_high(ROOT / "docs/phase-2-5-advisories.csv", arch)
        assert allowed == audit.platform_high(lock, arch)
        assert not any("stdlib@" in key for _, key in allowed)
        for role in lock["high_roles"]:
            pins = audit.debian_inventory(lock, arch, role)
            assert all("pkg:deb/debian/" + key.split("/", 1)[1] in pins
                       for _, key in allowed if key.startswith(role + "/"))
        smaller = audit.read(ROOT / audit.BASELINE)
        assert not allowed
        lock["platforms"][arch]["high"]["TEST"] = ["libsqlite3-0@old"]
        base = tmp_path / "base.json"
        base.write_text(json.dumps(smaller))
        with monkeypatch.context() as patch:
            patch.setattr(audit, "read", lambda path: smaller if path == base else lock)
            with pytest.raises(ValueError, match="expands"):
                audit.reviewed_high(base, arch)


@pytest.mark.skipif(not shutil.which("dpkg"), reason="Debian version comparison runs on the Linux image runners")
def test_debian_version_epoch_and_downgrade():
    spec = importlib.util.spec_from_file_location("audit", ROOT / "scripts/image-audit.py")
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    bill = {"components": [{"purl": "pkg:deb/debian/example@2?arch=amd64&epoch=1"}]}
    assert audit.packages(bill) == {"pkg:deb/debian/example@1:2"}
    old = audit.read(ROOT / audit.BASELINE)
    new = audit.read(ROOT / audit.BASELINE)
    old["platforms"]["amd64"]["python"].append("example@1:2")
    new["platforms"]["amd64"]["python"].append("example@3")
    with pytest.raises(ValueError, match="downgrade"):
        audit.reject_downgrades(old, new, "amd64")


def test_base_image_sources_and_platform_evidence(tmp_path):
    spec = importlib.util.spec_from_file_location("bases", ROOT / "scripts/check-base-images.py")
    bases = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bases)
    lock = bases.check()
    assert lock["python"]["index"] != lock["golang"]["index"]
    manifests = [{"platform": {"os": "linux", "architecture": arch}, "digest": value}
                 for arch, value in lock["python"]["platforms"].items()]
    assert bases.platforms(json.dumps({"manifests": manifests})) == lock["python"]["platforms"]
    for bad in (manifests[:1], manifests + manifests):
        with pytest.raises(ValueError):
            bases.platforms(json.dumps({"manifests": bad}))
    shutil.copytree(ROOT / "deploy", tmp_path / "deploy")
    file = tmp_path / "deploy/scanners/Dockerfile.osv"
    file.write_text(file.read_text().replace(lock["golang"]["index"], "latest"))
    with pytest.raises(ValueError, match="Base image drift"):
        bases.check(tmp_path)
    shutil.copyfile(ROOT / "deploy/scanners/Dockerfile.osv", file)
    rebuild_zap = tmp_path / "deploy/rebuild/Dockerfile.zap"
    rebuild_zap.write_text(rebuild_zap.read_text().replace(lock["python"]["index"], "latest"))
    with pytest.raises(ValueError, match="Base image drift in rebuild/Dockerfile.zap"):
        bases.check(tmp_path)
    shutil.copyfile(ROOT / "deploy/rebuild/Dockerfile.zap", rebuild_zap)
    for rel in (".github/workflows/image-audit.yml", ".github/workflows/integration.yml", "docs/LINUX_SETUP.md"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, tmp_path / rel)
    deb = json.loads((ROOT / "deploy/debian-packages.lock.json").read_text())
    rebuild_zap.write_text(rebuild_zap.read_text().replace(deb["snapshot"], "20200101T000000Z"))
    with pytest.raises(ValueError, match="Snapshot drift in rebuild/Dockerfile.zap"):
        bases.check(tmp_path)


def test_debian_status_requires_complete_evidence_and_manual_reassessment():
    spec = importlib.util.spec_from_file_location("debian", ROOT / "scripts/check-debian-security.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    entries = module.tracked()
    assert "Pillow" not in entries.values()
    assert entries["CVE-2026-146838"] == "glibc"
    assert "CVE-2026-146838" not in (ROOT / "deploy/debian-packages.lock.json").read_text()
    fixture = {"sqlite3": {"CVE-1": {"releases": {"trixie": {"status": "resolved", "fixed_version": "2"}}}}}
    assert module.report(fixture, {"CVE-1": "sqlite3"})[0]["review"]
    with pytest.raises(KeyError):
        module.report(fixture, {"CVE-2": "sqlite3"})
    with pytest.raises(ValueError):
        module.report({"a": {"b": {"releases": {"trixie": {"status": "unknown"}}}}}, {"b": "a"})


def test_scanner_runtime_has_its_own_inventory_and_no_carried_high():
    spec = importlib.util.spec_from_file_location("audit", ROOT / "scripts/image-audit.py")
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    lock = audit.read(ROOT / audit.BASELINE)
    for arch in ("amd64", "arm64"):
        assert set(lock["high_roles"]).isdisjoint(audit.SCANNERS)
        for role in audit.SCANNERS:
            inventory = audit.debian_inventory(lock, arch, role)
            assert inventory == audit.debian_inventory(lock, arch, "worker")
            assert inventory < audit.debian_inventory(lock, arch, "tools")
            assert {pin.split("@")[0].split("/")[-1] for pin in inventory} == {
                "base-files", "ca-certificates", "libbz2-1.0", "libc6", "libffi8", "liblzma5",
                "libssl3t64", "libzstd1", "zlib1g",
            }


def test_candidate_pins_are_new_against_pre_candidate_base(tmp_path):
    module = drift()
    for path in set.union(*tracked_locks()):
        if not path.startswith("deploy/rebuild/"):
            (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, tmp_path / path)
    added = set(module.pins()) - set(module.pins(tmp_path))
    assert {pin[3] for pin in added} == {"deploy/rebuild/semgrep.txt", "deploy/rebuild/verify.txt"}
    (tmp_path / "deploy/rebuild").mkdir()
    with pytest.raises(FileNotFoundError):
        module.pins(tmp_path)


def test_production_semgrep_sbom_rejects_cli_dependencies(monkeypatch):
    module = drift()
    core = {"purl": "pkg:pypi/semgrep@1.190.0"}
    monkeypatch.setattr(module, "advisories", lambda pins: {p: ["TEST-1"] for p in pins})
    assert module.semgrep_advisories({"components": [core]})[0]["advisories"] == [{"id": "TEST-1"}]
    for extra in ("mcp", "wcmatch", "other"):
        with pytest.raises(ValueError, match="Unexpected"):
            module.semgrep_advisories({"components": [core, {"purl": f"pkg:pypi/{extra}@1"}]})
    with pytest.raises(ValueError, match="Unexpected"):
        module.semgrep_advisories({"components": []})


def test_zip_reproduces_after_checkout_time_change_and_uses_git_modes(packaged, monkeypatch):
    import os
    import zipfile

    module, repo, _ = packaged
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1765929600")
    subprocess.run(["git", "update-index", "--chmod=+x", "docs/VALIDATION.md"], cwd=repo, check=True)
    path = Path(module.package(repo)["archive"])
    before = path.read_bytes()
    os.utime(repo / "docs/VALIDATION.md", (1, 1))
    os.utime(repo / "frontend/dist/index.html", (1700010000, 1700010000))
    module.package(repo)
    assert before == path.read_bytes()
    with zipfile.ZipFile(path) as archive:
        assert {item.date_time for item in archive.infolist()} == {(2025, 12, 17, 0, 0, 0)}
        assert archive.getinfo("vibe-audit/docs/VALIDATION.md").external_attr >> 16 == 0o100755
        assert archive.getinfo("vibe-audit/sbom.cdx.json").external_attr >> 16 == 0o100644


@POSIX
def test_mirror_retries_only_exact_pinned_docker_builds(tmp_path):
    import runpy

    policy = runpy.run_path("scripts/registry-fallback.py")["policy"]
    lock = json.loads((ROOT / "deploy/base-images.lock.json").read_bytes())
    rules = policy(lock)["rules"]
    assert len(rules) == 4
    for rule in rules:
        source = rule["selector"]["identifier"]
        name, digest = source.split("/")[-1].split("@")
        assert rule["selector"]["matchType"] == "EXACT" and digest == lock[name]["index"]
        assert rule["updates"]["identifier"] == source.replace("public.ecr.aws/docker/", "docker.io/")
    docker = tmp_path / "docker"
    docker.write_text("""#!/bin/bash
if [[ -z "${EXPERIMENTAL_BUILDKIT_SOURCE_POLICY:-}" ]]; then
    echo 'public.ecr.aws/docker/library/python: 429 Too Many Requests'
    exit 1
fi
cat "$EXPERIMENTAL_BUILDKIT_SOURCE_POLICY"
""")
    docker.chmod(0o755)
    env = dict(os.environ, RETRY_DELAY_SECONDS="0")
    env.pop("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", None)
    result = subprocess.run(["bash", "scripts/retry-rate-limited.sh", str(docker), "buildx", "build"],
                            capture_output=True, env=env, check=True, text=True)
    assert json.loads(result.stdout.splitlines()[-1]) == {"rules": rules}
