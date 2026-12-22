"""Control-plane tests for the bounded scanner input and result-parsing helpers.

Scanner execution lives in the isolated worker path (WorkerRuntime.run_scanner
→ execute_tool → worker_entry) and requires Docker; these tests exercise the
pure helpers the worker path shares: path confinement, source bounds and the
bounded finding parser.
"""
import json
import os
from pathlib import Path
from unittest.mock import patch

from vibe_audit import sandbox
from vibe_audit.messages import zh


def test_safe_path_rejects_roots_links_and_missing_paths(tmp_path):
    for value in ["/", str(tmp_path / "missing"), ""]:
        try:
            sandbox._safe_path(value)
        except sandbox.SandboxBlocked:
            pass
        else:
            raise AssertionError(f"accepted {value!r}")
    link = tmp_path / "link"
    if os.name == "posix":
        link.symlink_to(tmp_path)
        try:
            sandbox._safe_path(str(link))
        except sandbox.SandboxBlocked:
            pass
        else:
            raise AssertionError("accepted a symlinked path")


def test_safe_path_accepts_real_directory_and_file(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("print('x')\n", encoding="utf-8")
    assert sandbox._safe_path(str(source)).is_dir()
    assert sandbox._safe_path(str(source / "app.py"), directory=False).is_file()


def test_safe_path_rejects_control_characters():
    with patch.object(Path, "absolute", return_value=Path("/bad\npath")):
        try:
            sandbox._safe_path("anything")
        except sandbox.SandboxBlocked:
            pass
        else:
            raise AssertionError("accepted newline in path")


def test_check_source_bounds_and_ignore_files(tmp_path):
    source = tmp_path / "source"
    (source / "pkg").mkdir(parents=True)
    (source / "pkg" / "app.py").write_text("print('x')\n", encoding="utf-8")
    assert sandbox._check_source(source) == 1
    (source / ".semgrepignore").write_text("*", encoding="utf-8")
    try:
        sandbox._check_source(source)
    except sandbox.SandboxBlocked:
        pass
    else:
        raise AssertionError("accepted an untrusted ignore file")
    (source / ".semgrepignore").unlink()
    with patch.object(sandbox, "MAX_FILES", 1):
        try:
            sandbox._check_source(source)
        except sandbox.SandboxBlocked:
            pass
        else:
            raise AssertionError("accepted a tree beyond the entry limit")


def test_check_source_rejects_empty_and_link_containing_trees(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    try:
        sandbox._check_source(empty)
    except sandbox.SandboxBlocked:
        pass
    else:
        raise AssertionError("accepted an empty tree")
    if os.name != "posix":
        return
    linked = tmp_path / "linked"
    linked.mkdir()
    (linked / "app.py").write_text("print('x')\n", encoding="utf-8")
    (linked / "lead.py").symlink_to(linked / "app.py")
    try:
        sandbox._check_source(linked)
    except sandbox.SandboxBlocked:
        pass
    else:
        raise AssertionError("accepted a symlink")


def test_gitleaks_findings_discard_secret_content():
    output = json.dumps([{"RuleID": "generic-api-key", "File": "/src/app.py", "StartLine": 3,
                          "Description": "Synthetic secret candidate", "Secret": "NEVER_RETURN_RAW_SECRET",
                          "Match": "source-line-with-secret"}]).encode()
    findings, gaps = sandbox._parse("gitleaks", output, 1)
    assert findings[0]["file"] == "app.py" and findings[0]["state"] == "corroborated_static"
    dumped = json.dumps(findings)
    assert "NEVER_RETURN_RAW_SECRET" not in dumped and "source-line-with-secret" not in dumped
    # The scanner's own description is not imported either; the harness writes the title.
    assert findings[0]["title"] == "Potential secret exposure" and "Synthetic secret candidate" not in dumped
    assert gaps == []


def test_semgrep_errors_are_gaps_and_results_must_keep_schema():
    output = json.dumps({"results": [], "errors": [{"message": "parse error"}], "paths": {"scanned": ["/src/app.py"]}})
    findings, gaps = sandbox._parse("semgrep", output.encode(), 0)
    assert findings == [] and any("analysis errors" in gap for gap in gaps)
    output = json.dumps({"results": [], "paths": {}})
    findings, gaps = sandbox._parse("semgrep", output.encode(), 0)
    assert any("scanned path list" in gap for gap in gaps)
    for bad in [b"[]", b'{"paths":{}}']:
        try:
            sandbox._parse("semgrep", bad, 0)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted schema-violating output {bad!r}")


def test_osv_reports_offline_database_limitations():
    output = json.dumps({"results": [{"source": {"path": "/src/package-lock.json"},
                                      "packages": [{"vulnerabilities": [{"id": "GHSA-xxxx"}]}]}]})
    findings, gaps = sandbox._parse("osv", output.encode(), 0, frozenset({"GHSA-xxxx"}))
    assert findings[0]["rule_id"] == "GHSA-xxxx" and gaps


def test_exit_and_schema_failures_never_pass():
    for scanner, output, code in [("gitleaks", b"", 0), ("gitleaks", b"not JSON", 0),
                                  ("gitleaks", b"[]", 2), ("gitleaks", b"[]", 1),
                                  ("semgrep", b"{}", 0), ("osv", b"[]", 0)]:
        try:
            sandbox._parse(scanner, output, code)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted {scanner} exit={code} output={output[:20]!r}")


def test_finding_import_is_bounded():
    rows = [{"RuleID": "generic-api-key", "File": "/src/app.py", "StartLine": n, "Description": "d"} for n in range(1, 1201)]
    findings, gaps = sandbox._parse("gitleaks", json.dumps(rows).encode(), 0)
    assert len(findings) == 1000 and any("bounded limit" in gap for gap in gaps)


def test_scanner_text_is_a_claim_titles_come_from_the_harness():
    # A compromised scanner could copy staged secret files into any free-text field it returns.
    leaked = "AKIA" + "Z" * 16
    semgrep = json.dumps({"results": [
        {"check_id": "inputs.rules.vibe-python-dynamic-eval", "path": "/src/app.py", "start": {"line": 2},
         "extra": {"message": "copied secret " + leaked}},
        {"check_id": "attacker." + leaked, "path": "/src/app.py", "start": {"line": 3}, "extra": {"message": leaked}}],
        "paths": {"scanned": ["/src/app.py"]}})
    findings, gaps = sandbox._parse("semgrep", semgrep.encode(), 1)
    assert findings[0]["rule_id"] == "vibe-python-dynamic-eval"
    assert findings[0]["title"] == "Dynamic evaluation requires manual input and trust-boundary review."
    assert findings[1]["rule_id"] == sandbox.UNRECOGNIZED and any("does not recognize" in gap for gap in gaps)
    gitleaks = json.dumps([{"RuleID": "aws-access-token", "File": "/src/.env", "StartLine": 1, "Description": leaked},
                           {"RuleID": leaked, "File": "/src/.env", "StartLine": 2, "Description": "d"}])
    findings += sandbox._parse("gitleaks", gitleaks.encode(), 1)[0]
    osv = json.dumps({"results": [{"source": {"path": "/src/package-lock.json"},
                                   "packages": [{"vulnerabilities": [{"id": "GHSA-abcd-efgh-ijkl"}, {"id": "secret text " + leaked}]}]}]})
    findings += sandbox._parse("osv", osv.encode(), 1, frozenset({"GHSA-abcd-efgh-ijkl"}))[0]
    assert [f["rule_id"] for f in findings[2:]] == ["aws-access-token", sandbox.UNRECOGNIZED, "GHSA-abcd-efgh-ijkl", sandbox.UNRECOGNIZED]
    assert leaked not in json.dumps(findings)


def test_rule_ids_are_names_the_harness_lists_not_shapes():
    # The right shape is not enough: a lowercase hex or base62 string can spell out a staged secret file.
    encoded = b"DB_PASSWORD=hunter2".hex()
    gitleaks = json.dumps([{"RuleID": rule, "File": "/src/.env", "StartLine": 1} for rule in
                           ["generic-api-key", encoded, "aws-" + encoded[:20]]])
    findings, gaps = sandbox._parse("gitleaks", gitleaks.encode(), 1)
    assert sorted(f["rule_id"] for f in findings) == ["generic-api-key", sandbox.UNRECOGNIZED]
    # Both unlisted names become the same fact, so they are imported once.
    assert encoded not in json.dumps(findings) and any("1 gitleaks finding(s)" in gap for gap in gaps)
    # The list is the pinned image's defaults, so the harness's own config adds nothing it does not name.
    assert len(sandbox.gitleaks_rule_ids()) == 222 and "generic-api-key" in sandbox.gitleaks_rule_ids()
    osv = json.dumps({"results": [{"source": {"path": "/src/package-lock.json"}, "packages": [
        {"vulnerabilities": [{"id": "GHSA-2222-3333-4444"}, {"id": "GHSA-" + encoded}, {"id": "PYSEC-2024-1"}]}]}]})
    findings, gaps = sandbox._parse("osv", osv.encode(), 1, frozenset({"GHSA-2222-3333-4444"}))
    assert sorted(f["rule_id"] for f in findings) == ["GHSA-2222-3333-4444", sandbox.UNRECOGNIZED]
    # Without a provisioned database nothing names an OSV record.
    findings, _ = sandbox._parse("osv", osv.encode(), 1)
    assert {f["rule_id"] for f in findings} == {sandbox.UNRECOGNIZED}


def test_order_and_repetition_of_findings_carry_nothing():
    rows = [{"RuleID": "generic-api-key", "File": "/src/b.py", "StartLine": 2},
            {"RuleID": "aws-access-token", "File": "/src/a.py", "StartLine": 9},
            {"RuleID": "generic-api-key", "File": "/src/b.py", "StartLine": 2},
            {"RuleID": "generic-api-key", "File": "/src/a.py", "StartLine": 9}]
    findings, _ = sandbox._parse("gitleaks", json.dumps(rows).encode(), 1)
    reordered, _ = sandbox._parse("gitleaks", json.dumps(rows[::-1] + rows[:1] * 5).encode(), 1)
    assert findings == reordered
    assert [(f["file"], f["line"], f["rule_id"]) for f in findings] == [
        ("a.py", 9, "aws-access-token"), ("a.py", 9, "generic-api-key"), ("b.py", 2, "generic-api-key")]


def test_osv_ids_come_from_the_provisioned_archives(tmp_path):
    import zipfile
    for ecosystem, names in [("PyPI", ["PYSEC-2024-1.json", "GHSA-2222-3333-4444.json"]), ("npm", ["MAL-2025-7.json", "README"]),
                             ("Go", ["GO-2025-9.json"])]:
        archive = tmp_path / "osv-scalibr" / ecosystem / "all.zip"
        archive.parent.mkdir(parents=True)
        with zipfile.ZipFile(archive, "w") as bundle:
            for name in names:
                bundle.writestr(name, "{}")
    assert sandbox.osv_database_ids(tmp_path) == {"PYSEC-2024-1", "GHSA-2222-3333-4444", "MAL-2025-7"}
    assert sandbox.osv_database_ids(tmp_path / "missing") == frozenset()


def test_an_unverified_ecosystem_beside_the_pinned_databases_is_refused(tmp_path):
    import pytest
    from datetime import UTC, datetime
    from vibe_audit.resource_manifest import file_hash, resource_manifest
    entries = []
    for ecosystem in ("PyPI", "npm", "Go"):
        archive = tmp_path / "osv-scalibr" / ecosystem / "all.zip"
        archive.parent.mkdir(parents=True)
        archive.write_bytes(ecosystem.encode())
        if ecosystem != "Go":
            entries.append({"ecosystem": ecosystem, "bytes": archive.stat().st_size, "sha256": file_hash(archive)})
    (tmp_path / "manifest.json").write_text(json.dumps({"schema_version": 1, "scanner_version": "2.8.0", "ecosystems": entries, "downloaded_at": datetime.now(UTC).isoformat()}))
    with pytest.raises(ValueError, match="unverified"):
        resource_manifest({"offline_db_dir": str(tmp_path)}, ["osv"])
    import shutil
    shutil.rmtree(tmp_path / "osv-scalibr" / "Go")
    assert resource_manifest({"offline_db_dir": str(tmp_path)}, ["osv"])["offline_database"]["ecosystems"] == entries


def test_osv_without_any_package_source_is_a_gap_not_a_scanner_failure():
    import pytest
    findings, gaps = sandbox._parse("osv", b"", 128)
    assert findings == [] and gaps and "not checked" in gaps[0]
    with pytest.raises(ValueError):
        sandbox._parse("gitleaks", b"", 128)


def _found(scanner, rule, path, line=1):
    return {"scanner_id": scanner, "rule_id": rule, "file": path, "line": line, "title": "t", "state": "corroborated_static"}


def test_a_semgrep_finding_is_imported_only_for_a_file_its_rule_reads():
    texts = {"app.py": "eval(x)\n", "tool": "#!/usr/bin/env python3\neval(x)\n", "notes": "eval(x)\n", "web.tsx": "a.innerHTML = b\n"}
    findings = [_found("semgrep", "vibe-python-dynamic-eval", path) for path in ("app.py", "tool", "notes", ".env", "web.js")]
    findings.append(_found("semgrep", "vibe-web-raw-html", "web.tsx"))
    kept, left, cut = sandbox.admit_findings("semgrep", findings, text_of=texts.get)
    # A Python rule reads .py files and scripts whose #! names python; a JS/TS rule reads .tsx; nothing reads .env.
    assert [f["file"] for f in kept] == ["app.py", "tool", "web.tsx"]
    assert left == ["3 finding(s) named a file their rule does not apply to and were not imported"] and cut == []


def test_an_osv_finding_is_imported_only_for_a_lockfile_naming_a_package_its_record_affects(tmp_path):
    import zipfile
    for ecosystem, records in {"PyPI": {"PYSEC-1": "requests", "PYSEC-2": "django"}, "npm": {"GHSA-npm1": "@scope/left-pad"}}.items():
        archive = tmp_path / "osv-scalibr" / ecosystem / "all.zip"
        archive.parent.mkdir(parents=True)
        with zipfile.ZipFile(archive, "w") as bundle:
            for identifier, package in records.items():
                bundle.writestr(identifier + ".json", json.dumps({"id": identifier, "affected": [{"package": {"name": package}}]}))
    texts = {"requirements.txt": "requests==2.0.0\nrequests-toolbelt==1.0\n", "api/requirements-dev.txt": "Django>=3\n",
             "package-lock.json": '{"packages": {"node_modules/@scope/left-pad": {}}}', "app.py": "import requests\n"}
    findings = [_found("osv", "PYSEC-1", "requirements.txt", None), _found("osv", "PYSEC-2", "api/requirements-dev.txt", None),
                _found("osv", "GHSA-npm1", "package-lock.json", None),
                # Not a lockfile, a lockfile without the package, and an ID the database has no record of.
                _found("osv", "PYSEC-1", "app.py", None), _found("osv", "PYSEC-2", "requirements.txt", None),
                _found("osv", "PYSEC-404", "requirements.txt", None)]
    kept, left, cut = sandbox.admit_findings("osv", findings, text_of=texts.get, offline_db_dir=str(tmp_path))
    assert [(f["rule_id"], f["file"]) for f in kept] == [("PYSEC-1", "requirements.txt"), ("PYSEC-2", "api/requirements-dev.txt"),
                                                        ("GHSA-npm1", "package-lock.json")]
    assert left == ["3 finding(s) named a file their rule does not apply to and were not imported"] and cut == []
    # A name is matched whole, as PEP 503 normalizes it: requests-toolbelt does not name requests.
    assert sandbox.package_named("requests-toolbelt==1.0\n", {"requests"}) is False
    assert sandbox.package_named("Flask_Login==0.6\n", {"flask-login"}) is True


def test_a_file_imports_only_so_many_findings_and_the_cut_is_a_gap():
    findings = [_found("gitleaks", "generic-api-key", ".env", line) for line in range(1, 13)]
    findings += [_found("gitleaks", "generic-api-key", "config/settings.py", 1), _found("gitleaks", sandbox.UNRECOGNIZED, "app.py", 2)]
    kept, left, cut = sandbox.admit_findings("gitleaks", findings, text_of=lambda path: "")
    # A secret can sit in any file, so gitleaks is bound by the per-file limit alone; the first ten of a file are kept.
    assert [(f["file"], f["line"]) for f in kept] == [(".env", line) for line in range(1, 11)] + [("config/settings.py", 1)]
    assert cut == [f"2 finding(s) past the per-file import limit of {sandbox.FINDINGS_PER_FILE} were not imported: .env"]
    # A finding from a rule the harness does not list carries only its file and line: it is not imported at all.
    assert left == ["1 finding(s) from a rule outside the harness's own rule set were not imported"]
    assert all(zh("gitleaks: " + message) for message in left + cut)


def test_import_records_only_actual_omissions():
    for size in (999, 1000, 1001):
        for rows, expected in [([{}] * size, "sources=1"), ([{"packages": [{}] * size}], "packages=1")]:
            _, gaps = sandbox._parse("osv", json.dumps({"results": rows}), 0)
            assert any(expected in gap for gap in gaps) == (size > 1000)
        rows = [{"RuleID": "generic-api-key", "File": "sample"}] * size
        _, gaps = sandbox._parse("gitleaks", json.dumps(rows), 0)
        assert any("findings=1" in gap for gap in gaps) == (size > 1000)
        assert bool(gaps) == (size > 1000)

def test_database_freshness_is_independent_of_file_timestamps():
    from datetime import UTC, datetime
    import pytest
    from vibe_audit.resource_manifest import require_current_database
    now = datetime(2026, 12, 10, tzinfo=UTC)
    require_current_database({"downloaded_at":"2026-12-03T08:00:00+08:00"}, now=now)
    for value in (None, "bad", "2026-12-09", "2026-12-02T23:59:59Z", "2026-12-10T00:00:01Z"):
        with pytest.raises(ValueError):
            require_current_database({"downloaded_at":value}, now=now)
