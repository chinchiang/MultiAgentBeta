import importlib.util
import subprocess
from pathlib import Path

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
    assert _script().mixed() == []


def test_a_file_is_crlf_lf_mixed_or_neither():
    ending = _script().ending
    assert ending(b"a\r\nb\r\n") == "crlf"
    assert ending(b"a\nb\n") == "lf"
    assert ending(b"a\r\nb\n") == "mixed"
    assert ending(b"no break") is None
    assert ending(b"") is None
    assert ending(b"\x89PNG\r\n\x1a\n\0") is None


def test_a_commit_keeps_each_files_line_ending(tmp_path):
    git = _repo(tmp_path, {"crlf.txt": b"a\r\nb\r\n", "lf.txt": b"a\nb\n", "catalogs/sources/page.html": b"a\r\nb\n"})
    git("commit", "-q", "-m", "start")
    script = _script()
    assert script.staged(tmp_path) == []

    (tmp_path / "crlf.txt").write_bytes(b"a\nb\nc\n")
    (tmp_path / "lf.txt").write_bytes(b"a\nb\r\n")
    (tmp_path / "new.txt").write_bytes(b"x\r\ny\n")
    (tmp_path / "catalogs" / "sources" / "page.html").write_bytes(b"a\r\nb\nc\n")
    git("add", "-A")
    assert sorted(script.staged(tmp_path)) == [
        ("crlf.txt", "was CRLF at HEAD, staged as LF"),
        ("lf.txt", "mixes CRLF and LF lines"),
        ("new.txt", "mixes CRLF and LF lines"),
    ]


def test_a_new_file_or_a_first_commit_may_take_either_ending(tmp_path):
    _repo(tmp_path, {"crlf.txt": b"a\r\n", "lf.txt": b"a\n"})
    assert _script().staged(tmp_path) == []


def test_the_staged_check_reads_the_index_not_the_working_tree(tmp_path):
    git = _repo(tmp_path, {"crlf.txt": b"a\r\n"})
    git("commit", "-q", "-m", "start")
    (tmp_path / "crlf.txt").write_bytes(b"a\r\nb\r\n")
    git("add", "crlf.txt")
    (tmp_path / "crlf.txt").write_bytes(b"a\nb\n")
    assert _script().staged(tmp_path) == []
