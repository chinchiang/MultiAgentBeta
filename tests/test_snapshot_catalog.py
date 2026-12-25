"""The exact limits, gap texts and digests of the source snapshot, and the integrity checks of the catalog registry."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import types

import pytest

from vibe_audit import snapshot
from vibe_audit.catalog import CatalogError, CatalogRegistry, default_catalog_root, load_catalogs
from vibe_audit.messages import zh
from vibe_audit.snapshot import _is_directory, _linklike, _routes, _secret_path, redact_text, snapshot_source

LIMITATIONS = ["Snapshot is bounded; route extraction and secret redaction are heuristic, not exhaustive. Repository code was not executed."]


def write(root, relative, content="print('ok')\n"):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        # newline="\n": the expected hashes and sizes are of these exact bytes, on Windows too.
        path.write_text(content, encoding="utf-8", newline="\n")
    return path


def digest_of(files):
    material = [{"path": f["path"], "sha256": f["sha256"], "content_sha256": f["content_sha256"]} for f in files]
    return hashlib.sha256(json.dumps(material, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def excluded(result):
    """What the snapshot left out by design: its limitations but for the fixed note on how it is bounded and the
    operator's notice of literals left unredacted, wherever either stands."""
    return [item for item in result["limitations"] if item != snapshot.BOUNDED and not item.startswith("Operator-declared test literals")]


def gaps_read_in_chinese(result):
    assert all(zh(item) is not None for item in result["gaps"] + result["limitations"]), (result["gaps"], result["limitations"])


def test_snapshot_is_sorted_hashed_and_summed_exactly(tmp_path):
    write(tmp_path, "b.py", "b = 1\n")
    write(tmp_path, "a/x.py", "x = 1\n")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["a/x.py", "b.py"]
    assert result["files"][1] == {"path": "b.py", "content": "b = 1\n", "sha256": hashlib.sha256(b"b = 1\n").hexdigest(),
                                  "redacted": False, "content_sha256": hashlib.sha256(b"b = 1\n").hexdigest()}
    assert result["digest"] == digest_of(result["files"])
    assert result["routes"] == [] and result["gaps"] == [] and result["bytes_read"] == 12 and result["limitations"] == LIMITATIONS
    (tmp_path / "a" / "nothing").mkdir()
    empty = snapshot_source(str(tmp_path / "a" / "nothing"))
    assert empty["gaps"] == ["No eligible source files were included."] and empty["digest"] == hashlib.sha256(b"[]").hexdigest()
    gaps_read_in_chinese(empty)


def test_snapshot_refusals_name_their_cause(tmp_path):
    for path in ["", None, 5]:
        with pytest.raises(ValueError, match="^source_path must identify an existing source directory$"):
            snapshot_source(path)
    with pytest.raises(ValueError, match="^Source root must be a real directory without symlink/reparse ancestors$"):
        snapshot_source(str(tmp_path / "missing"))
    write(tmp_path, "file.py")
    with pytest.raises(ValueError, match="^Source root must be a real directory without symlink/reparse ancestors$"):
        snapshot_source(str(tmp_path / "file.py"))
    if os.name == "posix":
        # Windows refuses an over-long path earlier, as a missing root.
        with pytest.raises(ValueError, match="^Source directory is not accessible$"):
            snapshot_source("x" * 5000)


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs POSIX permissions that bind the user running the tests")
def test_a_root_that_cannot_be_examined_is_inaccessible_not_missing(tmp_path):
    (tmp_path / "locked" / "src").mkdir(parents=True)
    (tmp_path / "locked").chmod(0)
    try:
        # The directory exists; the user just may not look inside its parent.
        with pytest.raises(ValueError, match="^Source directory is not accessible$"):
            snapshot_source(str(tmp_path / "locked" / "src"))
    finally:
        (tmp_path / "locked").chmod(0o700)


def test_windows_errors_that_mean_nothing_is_there_read_as_missing_and_others_raise():
    def failing(winerror):
        error = OSError(22, "Synthetic stat failure")
        error.winerror = winerror
        def stat():
            raise error
        return types.SimpleNamespace(stat=stat)
    # ERROR_INVALID_NAME: what Windows answers for an over-long or malformed path.
    assert _is_directory(failing(123)) is False
    # ERROR_ACCESS_DENIED: the path is there but cannot be examined.
    with pytest.raises(OSError):
        _is_directory(failing(5))


def test_gap_list_is_bounded_with_one_closing_note(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_GAPS", 3)
    for index in range(5):
        write(tmp_path, f"{index}.py", "x" * 11)
    monkeypatch.setattr(snapshot, "MAX_FILE_BYTES", 10)
    result = snapshot_source(str(tmp_path))
    assert result["gaps"] == [f"File/byte limit omitted: {index}.py" for index in range(3)] + \
        ["Additional omitted-file gaps suppressed at bounded gap limit."]
    gaps_read_in_chinese(result)


def test_exclusions_are_bounded_with_one_closing_note(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_GAPS", 3)
    write(tmp_path, "app.py")
    for index in range(5):
        write(tmp_path, f".env.{index}", "NEVER_READ")
    result = snapshot_source(str(tmp_path))
    # Left out by design, they are no gap: the review covered all it was meant to.
    assert result["gaps"] == [] and excluded(result) == [f"Secret-designated file excluded without reading: .env.{index}" for index in range(3)] + \
        ["Additional exclusions suppressed at bounded limit."]
    gaps_read_in_chinese(result)


@pytest.mark.parametrize("limit,value", [("MAX_FILES", 1), ("MAX_TOTAL_BYTES", 12), ("MAX_ENTRIES", 2)])
def test_each_exhausted_limit_stops_the_walk_with_a_gap(tmp_path, monkeypatch, limit, value):
    monkeypatch.setattr(snapshot, limit, value)
    write(tmp_path, "a.py", "a = 1\n" * 2)
    write(tmp_path, "sub/b.py", "b = 1\n")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["a.py"]
    assert result["gaps"] == ["Snapshot limit reached; remaining source was not inspected."]
    gaps_read_in_chinese(result)


def test_directory_entries_are_truncated_only_past_the_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_ENTRIES", 3)
    for name in "abc":
        write(tmp_path, f"{name}.py")
    assert snapshot_source(str(tmp_path))["gaps"] == []
    for name in "de":
        write(tmp_path, f"{name}.py")
    result = snapshot_source(str(tmp_path))
    assert len(result["files"]) == 3 and result["gaps"] == ["Directory entry limit reached; directory truncated."]
    gaps_read_in_chinese(result)


def test_depth_limit_and_excluded_directories(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_DEPTH", 1)
    write(tmp_path, "d1/a.py")
    write(tmp_path, "d1/d2/deep.py")
    write(tmp_path, "credentials/c.py", "NEVER_READ")
    write(tmp_path, "node_modules/m.js", "NEVER_READ")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["d1/a.py"]
    assert excluded(result) == ["Excluded directory: credentials", "Excluded directory: node_modules"]
    assert result["gaps"] == ["Depth limit: d1/d2"]
    gaps_read_in_chinese(result)


def test_a_build_output_directory_holding_source_is_a_gap_and_any_other_skipped_one_a_limitation(tmp_path):
    # A repository can hide code in src/build/ as well as anywhere: skipped by name, it would be reviewed by no one.
    write(tmp_path, "app.py")
    write(tmp_path, "src/build/hidden.py", "NEVER_READ")
    write(tmp_path, "dist/deep/nested/bundle.js", "NEVER_READ")
    write(tmp_path, ".next/server/page.ts", "NEVER_READ")
    write(tmp_path, "build/logo.png", b"\x89PNG")          # assets only: nothing the snapshot would read
    write(tmp_path, "node_modules/lib/index.js", "NEVER_READ")
    write(tmp_path, ".git/hooks/pre-commit.sh", "NEVER_READ")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["app.py"]
    assert "NEVER_READ" not in str(result["files"])
    assert sorted(gap for gap in result["gaps"] if gap.startswith("Build-output")) == [
        "Build-output directory holding source files skipped: .next",
        "Build-output directory holding source files skipped: dist",
        "Build-output directory holding source files skipped: src/build"]
    assert {"Excluded directory: build", "Excluded directory: node_modules", "Excluded directory: .git"} <= set(excluded(result))
    gaps_read_in_chinese(result)


def test_whether_a_skipped_directory_may_hold_source_is_answered_conservatively(tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert snapshot.holds_source(empty) is False
    write(tmp_path, "assets/a.png", b"\x89PNG")
    write(tmp_path, "assets/sub/b.woff2", b"wOF2")
    assert snapshot.holds_source(tmp_path / "assets") is False
    write(tmp_path, "assets/sub/deeper/Makefile", "all:\n")
    assert snapshot.holds_source(tmp_path / "assets") is True
    # A file only secret-designated paths name is left out by design there too.
    write(tmp_path, "keys/id_rsa", "NEVER_READ")
    assert snapshot.holds_source(tmp_path / "keys") is False
    # More entries than the search reads, or a directory it cannot list: no one has shown it holds no source.
    many = tmp_path / "many"
    for index in range(4):
        write(many, f"img{index}.png", b"\x89PNG")
    monkeypatch.setattr(snapshot, "SOURCE_SEARCH_ENTRIES", 3)
    assert snapshot.holds_source(many) is True
    monkeypatch.setattr(snapshot, "SOURCE_SEARCH_ENTRIES", 4)
    assert snapshot.holds_source(many) is False
    # The bound is on the whole search, not one directory: three levels of two entries each pass a bound of 4 in total.
    spread = tmp_path / "spread"
    write(spread, "a.png", b"\x89PNG")
    write(spread, "one/b.png", b"\x89PNG")
    write(spread, "one/two/c.png", b"\x89PNG")
    write(spread, "one/two/d.png", b"\x89PNG")
    assert snapshot.holds_source(spread) is True
    assert snapshot.holds_source(tmp_path / "missing") is True
    if hasattr(os, "symlink"):
        linked = tmp_path / "linked"
        linked.mkdir()
        try:
            os.symlink(tmp_path / "assets/sub/deeper/Makefile", linked / "app.py")
        except OSError:
            pytest.skip("symlinks are not available here")
        # A link named as source counts as source; the link itself is not followed.
        assert snapshot.holds_source(linked) is True


def test_text_files_are_chosen_by_suffix_or_build_file_name(tmp_path):
    write(tmp_path, "Dockerfile", "FROM scratch\n")
    write(tmp_path, "MAKEFILE", "all:\n")
    write(tmp_path, "README.rst", "not text for the snapshot\n")
    write(tmp_path, "zapp.PY", "z = 1\n")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["Dockerfile", "MAKEFILE", "zapp.PY"] and result["gaps"] == []


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="Named pipes need POSIX mkfifo")
def test_non_regular_and_hardlinked_files_are_named_not_read(tmp_path):
    write(tmp_path, "a.py", "a = 1\n")
    os.link(tmp_path / "a.py", tmp_path / "b.py")
    os.mkfifo(tmp_path / "pipe.py")
    write(tmp_path, "z.py", "z = 1\n")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["z.py"]
    assert result["gaps"] == [f"Non-regular or hardlinked file omitted: {name}" for name in ["a.py", "b.py", "pipe.py"]]
    gaps_read_in_chinese(result)


def test_file_and_total_byte_limits_are_inclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_FILE_BYTES", 10)
    monkeypatch.setattr(snapshot, "MAX_TOTAL_BYTES", 15)
    write(tmp_path, "a.py", "x" * 10)
    write(tmp_path, "b.py", "y" * 5)
    result = snapshot_source(str(tmp_path))
    assert [(f["path"], f["content"]) for f in result["files"]] == [("a.py", "x" * 10), ("b.py", "y" * 5)]
    assert result["bytes_read"] == 15 and result["gaps"] == []
    write(tmp_path, "b.py", "y" * 6)
    write(tmp_path, "c.py", "z" * 11)
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["a.py"]
    assert result["gaps"] == ["File/byte limit omitted: b.py", "File/byte limit omitted: c.py"]
    gaps_read_in_chinese(result)


def test_binary_non_utf8_bom_and_redacted_files(tmp_path):
    write(tmp_path, "bin.py", b"x = 1\0")
    write(tmp_path, "latin.py", b"caf\xe9 = 1\n")
    write(tmp_path, "bom.py", b"\xef\xbb\xbfbom = 1\n")
    write(tmp_path, "config.py", '{"password": "hunter2"}\n')
    result = snapshot_source(str(tmp_path))
    assert [(f["path"], f["content"], f["redacted"]) for f in result["files"]] == [
        ("bom.py", "bom = 1\n", False), ("config.py", '{"password": "[REDACTED]"}\n', True)]
    assert result["files"][1]["sha256"] == hashlib.sha256(b'{"password": "hunter2"}\n').hexdigest()
    assert result["files"][1]["content_sha256"] == hashlib.sha256(b'{"password": "[REDACTED]"}\n').hexdigest()
    # Named as source but not readable as UTF-8 text, they were not reviewed: gaps. Redaction leaves the file read.
    assert result["gaps"] == ["Binary content omitted: bin.py", "Non-UTF-8 file omitted: latin.py"]
    assert excluded(result) == ["Secret-like literals redacted: config.py"]
    gaps_read_in_chinese(result)


def test_a_directory_that_changes_or_cannot_be_read_is_a_gap_and_the_walk_goes_on(tmp_path, monkeypatch):
    write(tmp_path, "a/a.py", "a = 1\n")
    write(tmp_path, "b/b.py", "b = 1\n")
    write(tmp_path, "c/c.py", "c = 1\n")
    real_safe, real_scandir = snapshot._safe_ancestors, os.scandir
    monkeypatch.setattr(snapshot, "_safe_ancestors", lambda path: path != tmp_path / "c" and real_safe(path))

    def scandir(path):
        if Path(path) == tmp_path / "b":
            raise PermissionError
        return real_scandir(path)
    monkeypatch.setattr(snapshot.os, "scandir", scandir)
    result = snapshot_source(str(tmp_path))
    # Directories are taken from the stack last-first: c changed, b is unreadable, a is still read.
    assert result["gaps"] == ["Skipped linked/reparse directory.", "Unreadable directory omitted."]
    assert [f["path"] for f in result["files"]] == ["a/a.py"]
    gaps_read_in_chinese(result)


def test_entry_counts_accumulate_across_directories(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_ENTRIES", 4)
    write(tmp_path, "a.py")
    write(tmp_path, "sub1/p.py")
    for name in "xy":
        write(tmp_path, f"sub2/{name}.py")
    result = snapshot_source(str(tmp_path))
    # The root's three entries count; sub2 may add one more, then the limit stops the walk before sub1.
    paths = [f["path"] for f in result["files"]]
    assert paths[0] == "a.py" and len(paths) == 2 and paths[1] in ("sub2/x.py", "sub2/y.py")  # the directory order is the OS's
    assert result["gaps"] == ["Directory entry limit reached; directory truncated.", "Snapshot limit reached; remaining source was not inspected."]


def test_depth_counts_each_directory_once(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_DEPTH", 2)
    write(tmp_path, "d1/d2/ok.py")
    write(tmp_path, "d1/d2/d3/deep.py")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["d1/d2/ok.py"] and result["gaps"] == ["Depth limit: d1/d2/d3"]


def test_the_file_limit_is_inclusive_within_one_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_FILES", 1)
    write(tmp_path, "a.py")
    write(tmp_path, "b.py")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["a.py"] and result["gaps"] == ["File/byte limit omitted: b.py"]


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW") or not Path("/proc/self/fd").is_dir(), reason="Reads descriptors through POSIX O_NOFOLLOW and /proc/self/fd")
def test_files_are_opened_without_following_links_and_checked_before_during_and_after_the_read(tmp_path, monkeypatch):
    for name in "abcdefg":
        write(tmp_path, f"{name}.py", f"{name} = 1\n")
    real_open, real_fstat, real_safe = os.open, os.fstat, snapshot._safe_ancestors
    flags_seen, calls = [], {}

    def opened(path, flags, *args):
        flags_seen.append(flags)
        if Path(path).name == "g.py":
            raise OSError("gone")
        return real_open(path, flags, *args)

    def fstat(fd):
        info = real_fstat(fd)
        name = Path(os.readlink(f"/proc/self/fd/{fd}")).name
        calls[name] = calls.get(name, 0) + 1
        fields = dict(st_dev=info.st_dev, st_ino=info.st_ino, st_nlink=info.st_nlink, st_size=info.st_size, st_mtime_ns=info.st_mtime_ns)
        if name == "b.py":
            fields["st_ino"] += 1
        if name == "c.py":
            fields["st_nlink"] = 2
        if name == "d.py" and calls[name] == 2:
            fields["st_mtime_ns"] += 1
        return types.SimpleNamespace(**fields)
    monkeypatch.setattr(snapshot.os, "open", opened)
    monkeypatch.setattr(snapshot.os, "fstat", fstat)
    monkeypatch.setattr(snapshot, "_safe_ancestors", lambda path: path.name != "e.py" and real_safe(path))
    result = snapshot_source(str(tmp_path))
    assert flags_seen and all(flags == os.O_RDONLY | os.O_NOFOLLOW for flags in flags_seen)
    assert [f["path"] for f in result["files"]] == ["a.py", "f.py"]
    assert result["gaps"] == ["File changed before read: b.py", "File changed before read: c.py", "File changed during read: d.py",
                              "Path changed before read: e.py", "Unreadable file omitted: g.py"]
    gaps_read_in_chinese(result)


def test_a_file_that_grew_past_a_limit_since_it_was_listed_is_omitted(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_FILE_BYTES", 10)
    monkeypatch.setattr(snapshot, "MAX_TOTAL_BYTES", 12)
    write(tmp_path, "a.py", "x" * 5)
    write(tmp_path, "b.py", "y" * 8)
    write(tmp_path, "c.py", "z" * 11)
    write(tmp_path, "d.py", "w" * 5)
    real_lstat = Path.lstat

    def lstat(self):
        info = real_lstat(self)
        if self.name in ("b.py", "c.py"):
            return types.SimpleNamespace(st_mode=info.st_mode, st_nlink=info.st_nlink, st_size=5, st_dev=info.st_dev, st_ino=info.st_ino, st_mtime_ns=info.st_mtime_ns)
        return info
    monkeypatch.setattr(Path, "lstat", lstat)
    result = snapshot_source(str(tmp_path))
    # b fits the file limit but not the total; c exceeds the file limit; both were listed as 5 bytes.
    assert [f["path"] for f in result["files"]] == ["a.py", "d.py"] and result["bytes_read"] == 10
    assert result["gaps"] == ["Growing/oversized file omitted: b.py", "Growing/oversized file omitted: c.py"]
    gaps_read_in_chinese(result)


def test_an_unreadable_encoding_does_not_end_the_directory(tmp_path):
    write(tmp_path, "latin.py", b"caf\xe9 = 1\n")
    write(tmp_path, "z.py", "z = 1\n")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["z.py"] and result["gaps"] == ["Non-UTF-8 file omitted: latin.py"]


def test_routes_are_capped_per_file_and_per_snapshot(tmp_path):
    for name in "abc":
        write(tmp_path, f"{name}.js", "\n".join(f'app.get("/{name}{index}", handler);' for index in range(250)))
    result = snapshot_source(str(tmp_path))
    assert len(result["routes"]) == 500
    assert len(_routes("a.js", "\n".join(f'app.get("/{index}")' for index in range(250)))) == 200


def test_route_lines_methods_and_next_app_prefix():
    assert _routes("x.js", "\n\nAPP.GET('/upper')\n\n") == [{"method": "GET", "path": "/upper", "file": "x.js", "line": 3, "confidence": "heuristic"}]
    assert _routes("x.py", "@Api.Post('/p')\n") == [{"method": "POST", "path": "/p", "file": "x.py", "line": 1, "confidence": "heuristic"}]
    assert [r["method"] for r in _routes("x.js", "app.all('/a'); router.route('/b')")] == ["UNKNOWN"]
    assert _routes("app/app/x/route.ts", "\n\nexport function GET() {}\n\n") == [
        {"method": "GET", "path": "/app/x", "file": "app/app/x/route.ts", "line": 3, "confidence": "heuristic"}]
    assert _routes("x/app/route.ts", "export function get() {}") == []


def test_linklike_reads_the_windows_reparse_bit(monkeypatch):
    from pathlib import Path
    def fake(attributes):
        info = types.SimpleNamespace(st_mode=0o100644)
        if attributes is not None:
            info.st_file_attributes = attributes
        return info
    for attributes, linked in [(None, False), (0, False), (0x1, False), (0x400, True), (0x420, True)]:
        monkeypatch.setattr(Path, "lstat", lambda self, attributes=attributes: fake(attributes))
        assert _linklike(Path("/repo/x")) is linked, attributes


@pytest.mark.parametrize("name", ["prod-service-account.yaml", "prod_service_account.yaml", "team-private-key.txt", "ENV.private_key.txt", ".envrc"])
def test_secret_path_words_match_anywhere_in_the_name(name):
    from pathlib import Path
    assert _secret_path(Path("/repo") / name) is True


def test_redaction_marker_is_exact():
    # A quoted key is only the assignment form's business, so its marker and the value's quotes are seen as they are.
    assert redact_text('{"password": "hunter2"}') == '{"password": "[REDACTED]"}'
    assert redact_text("token: 'abc'\nname = 'kept'") == "token: '[REDACTED]'\nname = 'kept'"



def test_template_literals_call_arguments_and_literal_fallbacks_are_redacted():
    # Each form held a secret the model saw verbatim: a JS/TS template literal, a secret-like name passed as a string
    # with its value next, and a literal fallback after a secret-like name.
    cases = {
        "const dbPassword = `Hunter2Secret9`;": "const dbPassword = `[REDACTED]`;",
        "config = { password: `a\\`b` }": "config = { password: `[REDACTED]` }",
        'os.environ.setdefault("DB_PASSWORD", "Hunter2Secret9")': 'os.environ.setdefault("DB_PASSWORD", "[REDACTED]")',
        "headers.set('X-Api-Key', 'abc123')": "headers.set('X-Api-Key', '[REDACTED]')",
        "os.getenv(`API_TOKEN`,`fallback1`)": "os.getenv(`API_TOKEN`,`[REDACTED]`)",
        'const k = process.env.DB_PASSWORD || "Hunter2"': 'const k = process.env.DB_PASSWORD || "[REDACTED]"',
        "k = env.API_TOKEN ?? 'zz'": "k = env.API_TOKEN ?? '[REDACTED]'",
        'x = os.getenv("SECRET_KEY") or "dev-secret"': 'x = os.getenv("SECRET_KEY") or "[REDACTED]"',
        # PHP's define() is the same form; an escaped quote no longer ends the value early.
        "define('DB_PASSWORD', 'ab\\'cd');": "define('DB_PASSWORD', '[REDACTED]');",
    }
    for text, redacted in cases.items():
        assert redact_text(text) == redacted, text
    # Code that only resembles them stays readable for the reviewers.
    for text in ('x = passwordHash || "none"', 'compass || "north"', 'call("name", "value")', "a = b || 'c'",
                 'label = `Password`', 'f("password")', '"password", value'):
        assert redact_text(text) == text, text
    # A declared test literal stays readable in the new forms as in the others.
    keep = frozenset({"fixture-web-a"})
    for text in ('setdefault("DB_PASSWORD", "fixture-web-a")', 'env.DB_PASSWORD || "fixture-web-a"', "password = `fixture-web-a`"):
        assert redact_text(text, keep) == text, text


def test_declared_test_literals_stay_readable_and_nothing_else_does():
    keep = frozenset({"fixture-web-a", "sk-test-ABCDEFGHIJKLMNOP"})
    text = ("token: 'fixture-web-a'\npassword = 'hunter2'\nDB_SECRET=fixture-web-a;\nexport API_TOKEN=fixture-web-a\n"
            "define('AUTH_TOKEN', 'fixture-web-a')\nServer=x;Password=fixture-web-a;\n{\"auth\": \"fixture-web-a\"}\n"
            "key = sk-test-ABCDEFGHIJKLMNOP\nAuthorization: Bearer fixture-web-a\nsession_token: 'fixture-web-a-and-more'\n")
    assert redact_text(text, keep) == (
        "token: 'fixture-web-a'\npassword = [REDACTED]\nDB_SECRET=fixture-web-a;\nexport API_TOKEN=fixture-web-a\n"
        "define('AUTH_TOKEN', 'fixture-web-a')\nServer=x;Password=fixture-web-a;\n{\"auth\": \"fixture-web-a\"}\n"
        "key = sk-test-ABCDEFGHIJKLMNOP\nAuthorization: Bearer fixture-web-a\nsession_token: '[REDACTED]'\n")
    # Without the declaration every one of them is redacted, as before.
    assert "fixture-web-a" not in redact_text(text).replace("fixture-web-a-and-more", "")
    assert redact_text("Bearer fixture-web-b", keep) == "Bearer [REDACTED]"
    # Only quotes and separators around the value are ignored, not its own characters.
    assert redact_text("password = 'XFIXTUREX'", frozenset({"XFIXTUREX"})) == "password = 'XFIXTUREX'"


def test_declared_test_literals_stay_readable_in_bare_token_and_authorization_forms():
    # The bare token form and the non-Bearer Authorization schemes honour the declaration like every other form.
    keep = frozenset({"fixture-tok-1", "dXNlcjpwYXNz"})
    text = "token: fixture-tok-1\n  - \"GH_TOKEN=fixture-tok-1\"\nAuthorization: Basic dXNlcjpwYXNz\n"
    assert redact_text(text, keep) == text
    assert redact_text(text) == "token: [REDACTED]\n  - \"GH_TOKEN=[REDACTED]\"\nAuthorization: Basic [REDACTED]\n"


def test_declared_test_literals_stay_readable_in_the_digest_form():
    # Digest's whole parameter list is its value: declared as a whole, it stays; anything more is redacted.
    keep = frozenset({"fixture-digest-1"})
    assert redact_text("Authorization: Digest fixture-digest-1\n", keep) == "Authorization: Digest fixture-digest-1\n"
    assert redact_text("Authorization: Digest fixture-digest-1, nc=00000001\n", keep) == "Authorization: Digest [REDACTED]\n"
    assert redact_text("Authorization: Digest fixture-digest-1\n") == "Authorization: Digest [REDACTED]\n"


def test_snapshot_states_how_many_declared_literals_it_left_unredacted(tmp_path):
    (tmp_path / "app.py").write_text("token = 'fixture-web-a'\n", newline="\n")
    (tmp_path / "other.py").write_text("x = 1\n", newline="\n")
    (tmp_path / ".env").write_text("SECRET=x\n", newline="\n")
    result = snapshot_source(str(tmp_path), frozenset({"fixture-web-a", "never-in-source"}))
    assert result["files"][0]["content"] == "token = 'fixture-web-a'\n" and result["files"][0]["redacted"] is False
    # The operator's choice, so no gap: counted over the whole snapshot, and listed before every other limitation.
    assert result["gaps"] == []
    assert result["limitations"][0] == "Operator-declared test literals left unredacted: 1 of 2 appear in the snapshot"
    assert result["limitations"][-1] == "Secret-designated file excluded without reading: .env"
    assert not any("unredacted" in item for item in snapshot_source(str(tmp_path))["limitations"])

# --- catalog ---------------------------------------------------------------------------------------------------------


def test_default_catalog_root_is_the_environment_or_the_checkout(monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_CATALOG_ROOT", "/configured/catalogs")
    assert str(default_catalog_root()) == os.path.normpath("/configured/catalogs")
    monkeypatch.delenv("VIBEAUDIT_CATALOG_ROOT")
    root = default_catalog_root()
    assert root.name == "catalogs" and (root / "manifest.json").is_file()
    # The checkout keeps the package in backend/; a mutation run copies it to src/ beside a copy of the catalogs.
    assert any((root.parent / package / "vibe_audit" / "catalog.py").is_file() for package in ("backend", "src"))


class Catalogs:
    """A writable copy of the shipped catalogs whose manifest is re-pinned after each change."""

    def __init__(self, tmp_path):
        self.root = tmp_path / "catalogs"
        shutil.copytree(default_catalog_root(), self.root)
        self.manifest = json.loads((self.root / "manifest.json").read_text(encoding="utf-8"))

    def collection(self, index=0):
        return self.manifest["collections"][index]

    def entries(self, index=0):
        return json.loads((self.root / self.collection(index)["file"]).read_text(encoding="utf-8"))

    def rewrite(self, entries, index=0):
        data = json.dumps(entries).encode("utf-8")
        (self.root / self.collection(index)["file"]).write_bytes(data)
        self.collection(index).update(sha256=hashlib.sha256(data).hexdigest(), count=len(entries))

    def save(self, manifest=None):
        text = manifest if isinstance(manifest, str) else json.dumps(self.manifest if manifest is None else manifest)
        (self.root / "manifest.json").write_text(text, encoding="utf-8")
        return self.root

    def refused(self, message):
        with pytest.raises(CatalogError) as refused:
            CatalogRegistry(self.save())
        assert str(refused.value) == message


def test_registry_refusals_name_their_cause(tmp_path):
    catalogs = Catalogs(tmp_path)
    with pytest.raises(CatalogError, match="^Catalog manifest unavailable or invalid$"):
        CatalogRegistry(tmp_path / "missing")
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "manifest.json").write_text("{", encoding="utf-8")
    with pytest.raises(CatalogError, match="^Catalog manifest unavailable or invalid$"):
        CatalogRegistry(tmp_path / "broken")
    catalogs.manifest["schema_version"] = 2
    catalogs.refused("Unsupported catalog schema")
    catalogs.manifest["schema_version"] = 1
    collections = catalogs.manifest.pop("collections")
    catalogs.refused("Catalog registry is empty")
    catalogs.manifest["collections"] = collections
    entries = catalogs.entries()
    catalogs.collection()["count"] = len(entries) + 1
    catalogs.collection()["sha256"] = hashlib.sha256((catalogs.root / catalogs.collection()["file"]).read_bytes()).hexdigest()
    catalogs.refused("Catalog count mismatch")
    catalogs.rewrite(entries + [{"id": "X-1"}])
    catalogs.refused("Invalid catalog entry")
    catalogs.rewrite(entries + [entries[0]])
    catalogs.refused("Duplicate catalog identifier")
    catalogs.rewrite(entries[:-1] + [{**entries[-1], "version": "0.0.0"}])
    catalogs.refused("Catalog entry edition mismatch")
    catalogs.rewrite(entries[:-1] + [{**entries[-1], "standard": "OTHER"}])
    catalogs.refused("Catalog entry edition mismatch")
    catalogs.rewrite(entries)
    assert CatalogRegistry(catalogs.save()).resolve(entries[0]["id"]) == entries[0]


def test_catalog_files_must_sit_under_the_root_unlinked_and_present(tmp_path):
    catalogs = Catalogs(tmp_path)
    outside = tmp_path / "outside.json"
    shutil.copy(catalogs.root / catalogs.collection()["file"], outside)
    catalogs.collection()["file"] = "../outside.json"
    catalogs.refused("Catalog path escapes its configured root")
    try:
        (catalogs.root / "linked.json").symlink_to(outside)
    except OSError:
        pytest.skip("OS does not permit creating symlinks for this account")
    catalogs.collection()["file"] = "linked.json"
    catalogs.refused("Catalog path escapes its configured root")
    catalogs.collection()["file"] = "absent.json"
    catalogs.refused("Catalog file unavailable: absent.json")


def test_a_catalog_file_past_the_size_limit_is_refused_even_when_its_hash_matches(tmp_path):
    catalogs = Catalogs(tmp_path)
    source = catalogs.collection()["sources"][0]
    def pin(size):
        data = b"x" * size
        (catalogs.root / source["file"]).write_bytes(data)
        source["sha256"] = hashlib.sha256(data).hexdigest()
    # 30,000,000 bytes is the most a catalog file may hold: at the limit it is read, one byte past it is not.
    pin(30_000_000)
    CatalogRegistry(catalogs.save())
    pin(30_000_001)
    catalogs.refused(f"Catalog integrity mismatch: {source['file']}")


def test_query_string_secrets_and_extra_credential_files_are_redacted():
    from vibe_audit.snapshot import redact_text, secret_relative_path

    url = "https://example.com/api?api_key=REAL_SECRET_123&access_token=tok999&sig=AbC%3D&foo=bar#frag"
    assert redact_text(url) == "https://example.com/api?api_key=[REDACTED]&access_token=[REDACTED]&sig=[REDACTED]&foo=bar#frag"
    assert redact_text(url, keep=frozenset({"REAL_SECRET_123"})) == (
        "https://example.com/api?api_key=REAL_SECRET_123&access_token=[REDACTED]&sig=[REDACTED]&foo=bar#frag"
    )
    for name in (".pgpass", ".my.cnf", ".dockercfg", "kubeconfig", "terraform.tfvars", "infra/prod.auto.tfvars"):
        assert secret_relative_path(name) is True
    assert secret_relative_path("infra/main.tf") is False


def test_identifier_lookups_are_bounded_and_copied():
    registry = load_catalogs()
    first = registry.entries("LLM")[0]["id"]
    assert registry.validate_ids([first] * 1000)[0]["id"] == first
    for identifiers in [[first] * 1001, (first,), first, None]:
        with pytest.raises(CatalogError, match="^Standard IDs must be a bounded list$"):
            registry.validate_ids(identifiers)
    with pytest.raises(CatalogError, match="^Unknown or unversioned standard identifier: 5$"):
        registry.resolve(5)
    with pytest.raises(CatalogError, match="^Unknown or unversioned standard identifier: 'LLM99:2026'$"):
        registry.resolve("LLM99:2026")
    manifest = registry.manifest()
    manifest["collections"][0]["sources"].clear()
    assert registry.manifest()["collections"][0]["sources"]
