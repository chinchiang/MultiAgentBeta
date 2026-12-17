"""The product installs only what it runs, and every lock file of the repository is checked for advisories on every
pull request."""
import importlib.util
import io
import json
import re
import tomllib
import urllib.error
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
    python = {path.relative_to(ROOT).as_posix() for path in [*ROOT.glob("requirements*.lock.txt"), *(ROOT / "deploy" / "worker" / "locks").glob("*.txt")]}
    npm = {path.relative_to(ROOT).as_posix() for path in ROOT.glob("**/package-lock.json") if "node_modules" not in path.parts}
    return python, npm


def test_every_lock_file_is_checked_against_osv_on_every_pull_request():
    module = drift()
    python, npm = tracked_locks()
    assert set(module.LOCKS) == python
    assert {path.relative_to(ROOT).as_posix() for path in module.PACKAGE_LOCKS} == npm
    workflow = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    # PyYAML reads the bare key `on` as True.
    triggers = workflow.get("on", workflow.get(True))
    assert "pull_request" in triggers and "push" in triggers
    assert any("dependency-drift.py --advisories" in run and "pipefail" in run for run in steps("ci.yml")["advisories"])


class Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_the_advisory_check_asks_osv_only_and_fails_on_an_advisory_not_accepted(monkeypatch, capsys):
    module = drift()
    asked = []

    def answer(request, timeout):
        asked.append(request.full_url)
        if request.full_url.endswith("/querybatch"):
            queries = json.loads(request.data)["queries"]
            vulnerable = [{"vulns": [{"id": "GHSA-test"}]} if query["package"]["name"] == "ruff" else {} for query in queries]
            return Reply(json.dumps({"results": vulnerable}).encode())
        return Reply(json.dumps({"summary": "test advisory", "severity": []}).encode())

    monkeypatch.setattr(module.urllib.request, "urlopen", answer)
    assert module.main(["--advisories"]) == 1
    # OSV only, in batches of 1000 pins, and one summary per advisory: no registry is asked for a latest release.
    batches = -(-len(module.pins()) // 1000)
    assert asked == ["https://api.osv.dev/v1/querybatch"] * batches + ["https://api.osv.dev/v1/vulns/GHSA-test"]
    report = capsys.readouterr().out
    assert "| PyPI | ruff | " in report and "requirements.dev.lock.txt" in report and "GHSA-test" in report
    # An advisory accepted by id and package, with its reason, still shows but no longer fails the check.
    monkeypatch.setattr(module, "ACCEPTED", {("GHSA-test", "ruff"): "test"})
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
