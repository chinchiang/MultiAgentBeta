import ast
import re
import sys
import tomllib
from importlib.metadata import packages_distributions
from pathlib import Path

import pytest

import vibe_audit.__main__ as entry

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "backend" / "vibe_audit"


def test_every_direct_pin_equals_the_lock_file():
    # pip install -e . resolves pyproject's own pins, without hashes: one left behind the lock would put back the
    # version the lock moved away from (an advisory fix, say) and pip check would not notice.
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    def normal(name):
        return re.sub(r"[-_.]+", "-", name).lower()
    def locked(name):
        return {normal(name): version for name, version in
                re.findall(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^ ;\\\r\n]+)", (ROOT / name).read_text(encoding="ascii"), re.M)}
    # The product's pins are in the lock it installs; the test and lint tools' in the one installed next to it.
    for specs, lock in ((project["dependencies"], locked("requirements.lock.txt")),
                        (project["optional-dependencies"]["test"], locked("requirements.dev.lock.txt"))):
        pins = [re.fullmatch(r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==(\S+)", spec) for spec in specs]
        assert all(pins), [spec for spec, pin in zip(specs, pins) if not pin]
        assert {normal(pin[1]): pin[2] for pin in pins if lock.get(normal(pin[1])) != pin[2]} == {}


def test_every_direct_third_party_import_is_a_declared_dependency():
    declared = {re.split(r"[\[=<>~!]", spec, maxsplit=1)[0].lower()
                for spec in tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]}
    siblings = {path.stem for path in PACKAGE.glob("*.py")}
    distributions = packages_distributions()
    missing = {}
    for path in PACKAGE.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                # The worker imports its sibling modules flat inside the container.
                if top in sys.stdlib_module_names or top == "vibe_audit" or top in siblings:
                    continue
                if not {d.lower() for d in distributions.get(top, [])} & declared:
                    missing.setdefault(top, set()).add(path.name)
    assert not missing


def test_entry_point_refuses_to_start_outside_a_source_checkout(tmp_path, monkeypatch, capsys):
    def started(*args, **kwargs):
        raise AssertionError("The workbench started without its catalogs")
    monkeypatch.setattr("vibe_audit.api.create_app", started)
    monkeypatch.setattr("uvicorn.run", started)
    monkeypatch.setattr(entry, "__file__", str(tmp_path / "site-packages" / "vibe_audit" / "__main__.py"))
    monkeypatch.setattr(sys, "argv", ["vibe-audit"])
    with pytest.raises(SystemExit) as stopped:
        entry.main()
    assert stopped.value.code == 2
    assert "source checkout" in capsys.readouterr().err


def test_entry_point_finds_resources_in_this_checkout():
    assert (Path(entry.__file__).resolve().parents[2] / "catalogs").is_dir()


def _release_script():
    import importlib.util
    spec = importlib.util.spec_from_file_location("package_release", ROOT / "scripts" / "package-release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.usefixtures("isolated_git")
def test_release_ships_tracked_files_and_the_built_ui_only(tmp_path):
    import subprocess
    release = _release_script()
    for name, text in {"b.py": "b", "A/z.txt": "z", ".claude/settings.json": "{}", ".claude/hooks/start.sh": "x",
                       "CLAUDE.md": "@AGENTS.md", "AGENTS.md": "notes", "docs/CLAUDE.md": "kept", "scratch.txt": "x",
                       "frontend/dist/index.html": "<html>", ".env.local": "SECRET=1"}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "b.py", "A/z.txt", "docs/CLAUDE.md"], cwd=tmp_path, check=True)
    # Agent configuration stays out of a release even when it is committed for cloud sessions.
    subprocess.run(["git", "add", ".claude", "CLAUDE.md", "AGENTS.md"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-f", ".env.local"], cwd=tmp_path, check=True)
    names = release.deliverables(tmp_path)
    assert names == ["A/z.txt", "b.py", "docs/CLAUDE.md", "frontend/dist/index.html"]
    rendered = release.render(names, tmp_path)
    assert rendered.count(b"\r\n") == 4 and rendered.endswith(b"  frontend/dist/index.html\r\n")
    (tmp_path / release.MANIFEST).write_bytes(rendered)
    assert release.check(tmp_path) == []
    (tmp_path / "b.py").write_text("changed")
    assert release.check(tmp_path) == ["b.py"]


def test_committed_receipts_name_no_host_or_account():
    import subprocess
    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "redact-receipts.py"), "--check"], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_receipt_redaction_changes_only_identifiers():
    import importlib.util
    spec = importlib.util.spec_from_file_location("redact_receipts", ROOT / "scripts" / "redact-receipts.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    raw = (b'<testsuite hostname="DESK-01" tests="1"><testcase name="t" time="0.1">'
           b'<skipped message="needs PG">C:\\Users\\alice\\repo\\tests\\t.py:3 /home/bob/repo /mnt/c/Users/alice/x</skipped></testcase></testsuite>')
    assert module.redact(raw) == (b'<testsuite hostname="redacted-host" tests="1"><testcase name="t" time="0.1">'
                                  b'<skipped message="needs PG">C:\\Users\\user\\repo\\tests\\t.py:3 /home/user/repo /mnt/c/Users/user/x</skipped></testcase></testsuite>')
    assert module.redact(module.redact(raw)) == module.redact(raw)


def _provision_script():
    import importlib.util
    spec = importlib.util.spec_from_file_location("provision_runtime", ROOT / "scripts" / "provision-runtime.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DIGEST = "python@sha256:" + "2f17fc044b579bab302c2e8054d3a686e2cb9a83de48e70534b94cd8ebbe06a9"
NOT_PINNED = ["python:3.13-slim", "python", "python@sha256:" + "A" * 64, "python@sha256:" + "a" * 63,
              DIGEST + "0", DIGEST + " ", "@sha256:" + "a" * 64, DIGEST + "\npython:latest",
              DIGEST + "\n" + DIGEST, DIGEST + "\n", ""]


def test_worker_dockerfile_refuses_a_base_image_that_is_not_digest_pinned():
    import shutil
    import subprocess
    text = (ROOT / "deploy" / "worker" / "Dockerfile").read_text(encoding="utf-8")
    after_from = text.split("FROM ${BASE_IMAGE}", 1)[1]
    # ARG 要在 FROM 之後重新宣告，RUN 與 LABEL 才看得到值；檢查與 mkdir 同一個 RUN，失敗就不會產生映像
    assert after_from.lstrip().startswith("ARG BASE_IMAGE\n")
    assert 'LABEL org.opencontainers.image.base.name="${BASE_IMAGE}"' in after_from
    run = after_from.split("\nRUN ", 1)[1]
    guard, rest = run.split(" \\\n    || { echo ", 1)
    assert "exit 1; } \\\n    && mkdir -p" in rest
    if shutil.which("sh") is None or shutil.which("grep") is None:
        pytest.skip("sh/grep is not available")
    # 直接執行 Dockerfile 中的檢查本身（而不是另寫一份規則），BASE_IMAGE 以環境變數提供
    accepts = lambda value: subprocess.run(["sh", "-c", guard], env={"PATH": "/usr/bin:/bin", "BASE_IMAGE": value}).returncode == 0
    assert accepts(DIGEST) and accepts("public.ecr.aws/docker/library/" + DIGEST)
    assert not any(accepts(value) for value in NOT_PINNED)


def test_provisioning_records_only_a_worker_built_from_a_digest_pinned_base():
    provision = _provision_script()
    image = lambda labels: {"Id": "sha256:" + "b" * 64, "Config": {"Labels": labels}}
    assert provision.worker_base(image({provision.BASE_LABEL: DIGEST})) == DIGEST
    for labels in [None, {}, {provision.BASE_LABEL: None}, {provision.BASE_LABEL: ["x"]},
                   *({provision.BASE_LABEL: value} for value in NOT_PINNED)]:
        with pytest.raises(SystemExit, match="digest-pinned"):
            provision.worker_base(image(labels))
    with pytest.raises(SystemExit):
        provision.worker_base({"Id": "sha256:" + "b" * 64})


def test_provisioning_records_when_each_image_was_built():
    # A rebuilt image and a build-cache hit both get an ID; only the creation time says which one happened.
    provision = _provision_script()
    image = {"Id": "sha256:" + "c" * 64, "Created": "2026-10-11T09:21:07.894403761+08:00",
             "RepoDigests": ["vibeaudit-osv@sha256:" + "c" * 64]}
    assert provision.provenance("osv", "vibeaudit-osv:2.3.5", image) == {
        "reference": "vibeaudit-osv:2.3.5", "image_id": "sha256:" + "c" * 64,
        "repository_digests": ["vibeaudit-osv@sha256:" + "c" * 64], "created": "2026-10-11T09:21:07.894403761+08:00"}
    worker = {"Id": "sha256:" + "b" * 64, "Created": "2026-12-19T22:55:01.947796088+08:00",
              "Config": {"Labels": {provision.BASE_LABEL: DIGEST}}}
    assert provision.provenance("worker", "vibeaudit-worker:test", worker) == {
        "reference": "vibeaudit-worker:test", "image_id": "sha256:" + "b" * 64, "repository_digests": [],
        "created": "2026-12-19T22:55:01.947796088+08:00", "base_image_label": DIGEST}


@pytest.mark.skipif(not __import__("os").getenv("VIBEAUDIT_TEST_WORKER_IMAGE"), reason="Real Linux Docker worker image not provisioned")
def test_provisioned_worker_image_carries_its_digest_pinned_base():
    import os
    from urllib.parse import quote
    from vibe_audit.worker_entry import docker_api
    status, data = docker_api("GET", "/images/" + quote(os.environ["VIBEAUDIT_TEST_WORKER_IMAGE"], safe="") + "/json", timeout=20)
    assert status == 200
    assert _provision_script().DIGEST_REFERENCE.fullmatch(_provision_script().worker_base(data))


@pytest.mark.skipif(__import__("os").name != "posix", reason="provision-runtime.py runs on local Linux only")
def test_provisioning_writes_nothing_for_a_worker_without_a_digest_pinned_base(tmp_path, monkeypatch):
    provision = _provision_script()
    labels = {"worker": {}, "semgrep": None}
    def fake_docker(method, path, timeout):
        tool = "worker" if "vibeaudit-worker" in path else "semgrep"
        return 200, {"Id": "sha256:" + "c" * 64, "RepoDigests": [], "Config": {"Labels": labels[tool]}}
    monkeypatch.setattr(provision, "docker_api", fake_docker)
    out = tmp_path / "runtime.json"
    monkeypatch.setattr(sys, "argv", ["provision-runtime.py", "--output", str(out), "--static-only"])
    with pytest.raises(SystemExit, match="digest-pinned"):
        provision.main()
    assert not out.exists() and not out.with_suffix(".images.json").exists()
    labels["worker"] = {provision.BASE_LABEL: DIGEST}
    labels["semgrep"] = {provision.BASE_LABEL: provision.SCANNER_BASE}
    with pytest.raises(SystemExit, match="native Semgrep"):
        provision.main()
    labels["semgrep"][provision.SEMGREP_LABEL] = "core-1.190.0"
    with pytest.raises(SystemExit, match="native Semgrep"):
        provision.main()
    labels["semgrep"][provision.SEMGREP_LABEL] = "core-1.190.0-r2"
    provision.main()
    import json
    assert json.loads(out.with_suffix(".images.json").read_text())["worker"]["base_image_label"] == DIGEST


def test_upstream_scanner_images_are_pulled_and_looked_up_by_one_digest():
    # tag 可以被重新推送（ZAP 的 2.17.0 在驗收後就換過），所以 CI 與文件拉取、查詢的都必須是 provision-runtime.py 記錄的 digest
    provision = _provision_script()
    upstream = {provision.SEMGREP_IMAGE, provision.ZAP_IMAGE}
    assert all(provision.DIGEST_REFERENCE.fullmatch(reference) for reference in upstream)
    for path in (".github/workflows/integration.yml", "docs/LINUX_SETUP.md", "docs/DOCKER_INTEGRATION_TESTING.md"):
        text = (ROOT / path).read_text(encoding="utf-8")
        named = [ref for ref in re.findall(r"(?:docker pull|python scripts/pull-pinned.py --historical|\{\{\.Id\}\}') ([^\s)]+)", text)
                 if ref.startswith(("semgrep/", "ghcr.io/zaproxy/"))]
        assert set(named) <= upstream, path
        if path.endswith("DOCKER_INTEGRATION_TESTING.md"):
            assert provision.REFERENCES["zap"] in text
        else:
            assert set(named) == upstream
            for role in ("semgrep", "zap"):
                assert f"docker build -f deploy/rebuild/Dockerfile.{role} -t {provision.REFERENCES[role]} deploy" in text
    workflow = (ROOT / ".github" / "workflows" / "integration.yml").read_text(encoding="utf-8")
    assert all("python scripts/pull-pinned.py --historical " + reference in workflow for reference in upstream)
    # 換 digest 時，佈建紀錄與驗收紀錄也要跟著換，不能只改腳本、CI 與文件
    import json
    recorded = json.loads((ROOT / "docs" / "runtime-images.json").read_text(encoding="utf-8"))
    for tool in ("semgrep", "zap"):
        reference = provision.SEMGREP_IMAGE if tool == "semgrep" else provision.ZAP_IMAGE
        assert provision.REFERENCES[tool].startswith("vibeaudit-" + tool + ":")
        with pytest.raises(SystemExit):
            provision.provenance(tool, provision.REFERENCES[tool], {"Id": DIGEST, "Config": {}})
        assert recorded[tool]["reference"] == reference
        assert recorded[tool]["image_id"] == reference.split("@", 1)[1]
    validated = json.loads((ROOT / "docs" / "image-validation.json").read_text(encoding="utf-8"))
    zap = [image for image in validated["images"] if image.get("pull_reference") == provision.ZAP_IMAGE]
    assert [image["id"] for image in zap] == [provision.ZAP_IMAGE.split("@", 1)[1]]


def test_tool_image_installs_every_python_file_by_its_hash():
    locked = (ROOT / "deploy" / "worker" / "Dockerfile.tools.locked").read_text(encoding="utf-8")
    copied = dict((target, source) for source, target in re.findall(r"^COPY (locks/\S+\.txt) (\S+)", locked, re.M))
    installs = [part.split()[2:] for line in re.sub(r"\\\r?\n\s*", " ", locked).splitlines()
                for part in line.removeprefix("RUN ").split("&&") if part.split()[:2] == ["pip", "install"]]
    def option(args, name):
        return args[args.index(name) + 1]
    # 先裝建置後端，再裝工具閉包；每一步都檢查雜湊、只收 wheel
    build, tools = installs
    assert [option(build, "-r"), option(tools, "-r")] == list(copied)
    for args in installs:
        assert "--require-hashes" in args and option(args, "--only-binary") == ":all:"
    # 只有 sdist 的套件不用建置隔離，才會由上一步依雜湊裝好的 setuptools 建置，而不是另外下載一個沒釘版的
    assert "--no-build-isolation" in tools and "--no-binary" not in build
    pinned = {}
    for target, source in copied.items():
        text = (ROOT / "deploy" / "worker" / source).read_text(encoding="ascii")
        for requirement in re.split(r"\r?\n(?=\S)", text.strip()):
            match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==\S+(?: \\\r?\n    --hash=sha256:[0-9a-f]{64})+", requirement)
            assert match, (source, requirement.splitlines()[0])
            pinned.setdefault(target, set()).add(match[1].lower())
    assert set(option(tools, "--no-binary").split(",")) <= pinned[option(tools, "-r")]
    assert pinned[option(build, "-r")] == {"setuptools"}


def test_the_published_schema_says_what_a_scope_entry_may_hold():
    import json
    schema = json.loads((ROOT / "docs" / "run-input.schema.json").read_text(encoding="utf-8"))
    entry = schema["$defs"][schema["properties"]["allowed_requests"]["items"]["$ref"].rsplit("/", 1)[-1]]
    assert entry["additionalProperties"] is False and entry["required"] == ["method", "path"]
    assert set(entry["properties"]) == {"method", "path", "model_body", "model_headers"}
    assert entry["properties"]["method"]["enum"] == ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


def test_published_run_input_schema_is_what_the_code_validates():
    import json
    from vibe_audit.domain import RunInput
    published = json.loads((ROOT / "docs" / "run-input.schema.json").read_text(encoding="utf-8"))
    # Regenerate with: python -c "import json;from vibe_audit.domain import RunInput;print(json.dumps(RunInput.model_json_schema(),indent=2))"
    assert published == RunInput.model_json_schema()


def test_every_release_string_names_the_same_version():
    import json
    from vibe_audit import __version__
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    lock = json.loads((ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))
    found = {
        "backend/vibe_audit/__init__.py": __version__,
        "frontend/package.json": json.loads((ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))["version"],
        "frontend/package-lock.json": lock["version"],
        "frontend/package-lock.json packages['']": lock["packages"][""]["version"],
    }
    for name in ("README.md", "NOTICE", "docs/DELIVERY.md", "docs/VALIDATION.md"):
        first = (ROOT / name).read_text(encoding="utf-8").splitlines()[0]
        found[name] = (re.findall(r"\b\d+\.\d+\.\d+\b", first) or [None])[0]
    sarif = re.search(r'"name":\s*"Vibe Audit",\s*"version":\s*"([^"]+)"', (PACKAGE / "reporting.py").read_text(encoding="utf-8"))
    found["SARIF driver"] = sarif and sarif.group(1)
    assert {name: value for name, value in found.items() if value != version} == {}


def test_security_policy_names_the_supported_release_and_the_advisory_channel():
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "0.2.1" in text
    assert "security advisory" in text.lower()


def test_changelog_follows_keep_a_changelog_and_records_the_release():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "Keep a Changelog" in text
    assert re.search(r"\[0\.2\.1\]", text)


def test_no_dependabot_version_updates():
    # A Dependabot pull request changes a pinned file without regenerating source-manifest.sha256 or the hash-checked
    # lock files, so none of them can pass CI. Updates go through scripts/hash-lock.py and npm after the weekly
    # dependency-drift report and the pip-audit step in ci.yml.
    assert not (ROOT / ".github" / "dependabot.yml").exists()
    drift = (ROOT / ".github" / "workflows" / "dependency-drift.yml").read_text(encoding="utf-8")
    assert "schedule:" in drift and "dependency-drift.py" in drift


@pytest.mark.skipif(__import__("os").name != "posix", reason="Linux Docker provisioning")
def test_dynamic_provisioning_refuses_shared_python_and_node_image(tmp_path, monkeypatch):
    provision = _provision_script()
    refs = provision.REFERENCES
    assert refs["promptfoo"] == refs["playwright"]
    assert len({refs[k] for k in ("schemathesis", "pyrit", "promptfoo")}) == 3
    def inspect(method, path, **kwargs):
        upstream = (provision.SCANNER_BASE if "vibeaudit-semgrep" in path or "vibeaudit-zap" in path else DIGEST)
        return 200, {"Id": "sha256:" + "c" * 64, "Config": {"Labels": {provision.BASE_LABEL: upstream, provision.SEMGREP_LABEL: "core-1.190.0-r2", "org.vibeaudit.zap.jar": provision.ZAP_JAR, "org.vibeaudit.zap.replacements": provision.ZAP_REPLACEMENTS}}}
    monkeypatch.setattr(provision, "docker_api", inspect)
    out = tmp_path / "profile.json"
    monkeypatch.setattr(sys, "argv", ["provision-runtime.py", "--output", str(out)])
    with pytest.raises(SystemExit, match="separate images"):
        provision.main()
    assert not out.exists()
