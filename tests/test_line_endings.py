import importlib.util
import subprocess
from pathlib import Path

import pytest

# The tests that build a throwaway repository use isolated_git (tests/conftest.py); the first reads this checkout's
# own index and keeps the GIT_INDEX_FILE a pre-commit hook passes.

ROOT = Path(__file__).resolve().parents[1]


def _script():
    spec = importlib.util.spec_from_file_location("check_line_endings", ROOT / "scripts" / "check-line-endings.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _repo(tmp_path, files):
    # A throwaway repository; catalogs/sources/ holds the exempt upstream snapshots, as in this one.
    git = lambda *args: subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "test")
    git("config", "core.autocrlf", "false")
    for name, data in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(data)
    git("add", "-A")
    return git


def test_every_tracked_text_file_keeps_one_line_ending():
    assert _script().mixed_files() == []


def test_a_file_is_crlf_lf_mixed_or_neither():
    ending = _script().ending
    assert ending(b"a\r\nb\r\n") == "crlf"
    assert ending(b"a\nb\n") == "lf"
    assert ending(b"a\r\nb\n") == "mixed"
    assert ending(b"no break") is None
    assert ending(b"") is None
    assert ending(b"\x89PNG\r\n\x1a\n\0") is None


@pytest.mark.usefixtures("isolated_git")
def test_a_commit_keeps_each_files_line_ending(tmp_path):
    git = _repo(tmp_path, {"crlf.txt": b"a\r\nb\r\n", "lf.txt": b"a\nb\n", "catalogs/sources/page.html": b"a\r\nb\n"})
    git("commit", "-q", "-m", "start")
    script = _script()
    assert script.staged_problems(tmp_path) == []

    (tmp_path / "crlf.txt").write_bytes(b"a\nb\nc\n")
    (tmp_path / "lf.txt").write_bytes(b"a\nb\r\n")
    (tmp_path / "new.txt").write_bytes(b"x\r\ny\n")
    (tmp_path / "catalogs" / "sources" / "page.html").write_bytes(b"a\r\nb\nc\n")
    git("add", "-A")
    assert sorted(script.staged_problems(tmp_path)) == [
        ("crlf.txt", "was CRLF at HEAD, staged as LF"),
        ("lf.txt", "mixes CRLF and LF lines"),
        ("new.txt", "mixes CRLF and LF lines"),
    ]


@pytest.mark.usefixtures("isolated_git")
def test_a_new_file_or_a_first_commit_may_take_either_ending(tmp_path):
    _repo(tmp_path, {"crlf.txt": b"a\r\n", "lf.txt": b"a\n"})
    assert _script().staged_problems(tmp_path) == []


@pytest.mark.usefixtures("isolated_git")
def test_the_staged_check_reads_the_index_not_the_working_tree(tmp_path):
    git = _repo(tmp_path, {"crlf.txt": b"a\r\n"})
    git("commit", "-q", "-m", "start")
    (tmp_path / "crlf.txt").write_bytes(b"a\r\nb\r\n")
    git("add", "crlf.txt")
    (tmp_path / "crlf.txt").write_bytes(b"a\nb\n")
    assert _script().staged_problems(tmp_path) == []


@pytest.mark.usefixtures("isolated_git")
def test_a_renamed_file_keeps_the_line_ending_it_had_under_its_old_name(tmp_path):
    git = _repo(tmp_path, {"old.txt": b"".join(b"line %d\r\n" % n for n in range(9))})
    git("commit", "-q", "-m", "start")
    git("mv", "old.txt", "new.txt")
    (tmp_path / "new.txt").write_bytes(b"".join(b"line %d\n" % n for n in range(10)))
    git("add", "-A")
    assert _script().staged_problems(tmp_path) == [("new.txt", "was CRLF at HEAD (as old.txt), staged as LF")]


@pytest.mark.usefixtures("isolated_git")
def test_symlinks_and_submodules_are_not_read_as_files(tmp_path):
    git = _repo(tmp_path, {"lf.txt": b"a\n"})
    git("commit", "-q", "-m", "start")
    (tmp_path / "link").symlink_to("lf.txt")
    git("add", "link")
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, capture_output=True, check=True, text=True).stdout.strip()
    git("update-index", "--add", "--cacheinfo", "160000," + commit + ",sub")
    assert _script().staged_problems(tmp_path) == []


@pytest.mark.usefixtures("isolated_git")
def test_the_users_rename_setting_does_not_hide_a_copy_or_a_rename(tmp_path):
    # git diff reads diff.renames from the user's configuration: copies would label a copy C, false a rename A.
    lines = lambda end, count: b"".join(b"line %d" % n + end for n in range(count))
    for setting in ("copies", "false"):
        repo = tmp_path / setting
        repo.mkdir()
        git = _repo(repo, {"lf.txt": lines(b"\n", 9), "crlf.txt": lines(b"\r\n", 9)})
        git("config", "diff.renames", setting)
        git("commit", "-q", "-m", "start")
        (repo / "lf.txt").write_bytes(lines(b"\n", 10))
        (repo / "copy.txt").write_bytes(lines(b"\n", 10) + b"tail\r\n")
        git("mv", "crlf.txt", "moved.txt")
        (repo / "moved.txt").write_bytes(lines(b"\n", 10))
        git("add", "-A")
        assert sorted(_script().staged_problems(repo)) == [
            ("copy.txt", "mixes CRLF and LF lines"),
            ("moved.txt", "was CRLF at HEAD (as crlf.txt), staged as LF"),
        ], setting


@pytest.mark.usefixtures("isolated_git")
def test_a_symlink_replaced_by_a_file_is_checked_like_a_new_file(tmp_path):
    git = _repo(tmp_path, {"lf.txt": b"a\n"})
    (tmp_path / "mixed").symlink_to("lf.txt")
    (tmp_path / "crlf").symlink_to("lf.txt")
    git("add", "-A")
    git("commit", "-q", "-m", "start")
    for name, data in (("mixed", b"a\r\nb\n"), ("crlf", b"a\r\n")):
        (tmp_path / name).unlink()
        (tmp_path / name).write_bytes(data)
    git("add", "-A")
    assert _script().staged_problems(tmp_path) == [("mixed", "mixes CRLF and LF lines")]
