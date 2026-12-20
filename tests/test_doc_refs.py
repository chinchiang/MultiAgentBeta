"""Line references in the threat model and the advisory triage point inside files that exist.

This cannot prove a reference names the right line, only that it still lands in its file after code moves;
scripts/reanchor-doc-refs.py follows the lines a reference names to where the code moved them (CI runs its --check)."""
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

# Every test but the first runs git in a throwaway repository; the first only reads files, so the mark is harmless
# there (isolated_git, tests/conftest.py).
pytestmark = pytest.mark.usefixtures("isolated_git")

ROOT = Path(__file__).resolve().parents[1]


def reanchor_module():
    """scripts/reanchor-doc-refs.py, which owns how a reference is spelled and where its file is looked for."""
    spec = importlib.util.spec_from_file_location("reanchor_doc_refs", ROOT / "scripts" / "reanchor-doc-refs.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


REANCHOR = reanchor_module()
REF = REANCHOR.REF


def resolve(name):
    found = REANCHOR.resolve(ROOT, name)
    return None if found is None else ROOT / found


@pytest.mark.parametrize("doc", ["docs/threat-model.yaml", "docs/VIBESEC_ADVISORIES.md"])
def test_every_line_reference_lands_inside_its_file(doc):
    text = (ROOT / doc).read_text(encoding="utf-8")
    problems, checked = [], 0
    for match in REF.finditer(text):
        path = resolve(match.group(1))
        if path is None:
            problems.append(f"{match.group(0)}: no such file")
            continue
        length = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
        for token in re.split(r"、|, ", match.group(2)):
            numbers = [int(part) for part in token.split("-")]
            checked += 1
            if any(n < 1 or n > length for n in numbers) or numbers != sorted(numbers):
                problems.append(f"{match.group(0)}: {token} outside 1-{length}")
    assert checked and problems == []


def repo_with_moved_code(tmp_path):
    """A git repository whose doc names lines of app.py; the working tree then moves those lines down by two."""
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "test")
    (tmp_path / "app.py").write_text("def a():\n    return 1\n\n\ndef b():\n    return 2\n", encoding="utf-8")
    (tmp_path / "doc.yaml").write_text("a lives at app.py:1-2; b at app.py:5-6 and app.py:6\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-q", "-m", "base")
    (tmp_path / "app.py").write_text("import os\n\ndef a():\n    return 1\n\n\ndef b():\n    return 2\n", encoding="utf-8")
    return tmp_path


def test_a_reference_left_behind_by_moved_code_is_found_and_re_anchored(tmp_path):
    reanchor = REANCHOR
    root = repo_with_moved_code(tmp_path)
    found = reanchor.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False)
    assert [(f.ref, f.expected) for f in found.stale] == [("app.py:1-2", "app.py:3-4"), ("app.py:5-6", "app.py:7-8"), ("app.py:6", "app.py:8")]
    reanchor.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=True)
    assert (root / "doc.yaml").read_text(encoding="utf-8") == "a lives at app.py:3-4; b at app.py:7-8 and app.py:8\n"
    # Once re-anchored, nothing is left behind.
    assert reanchor.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False).stale == []


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"])
def test_re_anchoring_keeps_the_doc_line_endings(tmp_path, eol):
    # The repository keeps every file's own line endings (.gitattributes `* -text`); a rewrite must not convert them.
    root = repo_with_moved_code(tmp_path)
    lines = [b"a lives at app.py:1-2", b"b at app.py:5-6"]
    (root / "doc.yaml").write_bytes(eol.join(lines) + eol)
    REANCHOR.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=True)
    assert (root / "doc.yaml").read_bytes() == eol.join([b"a lives at app.py:3-4", b"b at app.py:7-8"]) + eol


def test_a_reference_someone_already_moved_or_whose_lines_were_rewritten_is_not_stale(tmp_path):
    reanchor = REANCHOR
    root = repo_with_moved_code(tmp_path)
    # Pointed elsewhere by hand: the author's choice stands.
    (root / "doc.yaml").write_text("a lives at app.py:3-4; b at app.py:5-6 and app.py:6\n", encoding="utf-8")
    assert [f.ref for f in reanchor.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False).stale] == ["app.py:5-6", "app.py:6"]
    # Lines rewritten where they stood: no line of them survives to follow, so it is for a person to check.
    (root / "app.py").write_text("def a():\n    return 1\n\n\ndef c():\n    return 3\n", encoding="utf-8")
    (root / "doc.yaml").write_text("b at app.py:5-6\n", encoding="utf-8")
    found = reanchor.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False)
    assert found.stale == [] and [f.ref for f in found.rewritten] == ["app.py:5-6"]


def test_a_reference_pinned_to_a_commit_names_that_commit_and_is_never_moved(tmp_path):
    # The advisory triage records where a scanner found something at a given commit; those lines stay as found.
    root = repo_with_moved_code(tmp_path)
    (root / "doc.yaml").write_text("found at app.py:1-2（c7ae273）, `app.py:5`（5a59458） and app.py:5 (5a59458), now at app.py:6\n", encoding="utf-8")
    subprocess.run(["git", "commit", "-qam", "pin"], cwd=root, check=True, capture_output=True)
    (root / "app.py").write_text("import os\n\n" + (root / "app.py").read_text(encoding="utf-8"), encoding="utf-8")
    assert [f.ref for f in REANCHOR.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False).stale] == ["app.py:6"]


def repo_with_shifted_lines(tmp_path, doc, name="doc.yaml"):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "test")
    (tmp_path / "app.py").write_text("".join(f"line {n}\n" for n in range(1, 11)), encoding="utf-8")
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(doc, encoding="utf-8")
    git("add", ".")
    git("commit", "-q", "-m", "base")
    (tmp_path / "app.py").write_text("new 1\nnew 2\n" + "".join(f"line {n}\n" for n in range(1, 11)), encoding="utf-8")


def test_a_reference_re_anchored_onto_the_spelling_another_had_at_the_base_is_not_left_behind(tmp_path):
    # Moved down by two, b's lines are now where c's were: a reference already re-anchored to app.py:7 must not be
    # mistaken for c's untouched app.py:7 and moved again.
    repo_with_shifted_lines(tmp_path, "b at app.py:5\nc at app.py:7\n")
    assert [(f.ref, f.expected) for f in REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=True).stale] == [
        ("app.py:5", "app.py:7"), ("app.py:7", "app.py:9")]
    assert (tmp_path / "doc.yaml").read_text(encoding="utf-8") == "b at app.py:7\nc at app.py:9\n"
    assert REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=False).stale == []


@pytest.mark.parametrize(("current", "expected", "corrected"), [
    ("- app.py:5\n", [("app.py:5", "app.py:7")], "- app.py:7\n"),
    ("- app.py:3\n- app.py:5\n- app.py:7\n", [("app.py:5", "app.py:7"), ("app.py:7", "app.py:9")],
     "- app.py:3\n- app.py:7\n- app.py:9\n"),
])
def test_repeated_list_rows_inserted_or_deleted(tmp_path, current, expected, corrected):
    repo_with_shifted_lines(tmp_path, "- app.py:5\n- app.py:7\n")
    doc = tmp_path / "doc.yaml"
    doc.write_text(current, encoding="utf-8")
    found = REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=True)
    assert [(f.ref, f.expected) for f in found.stale] == expected
    assert doc.read_text(encoding="utf-8") == corrected
    assert REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""]).stale == []

    repeated = REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=True)
    assert [f.ref for f in repeated.ambiguous] == (["app.py:7"] if corrected == "- app.py:7\n" else [])
    assert doc.read_text(encoding="utf-8") == corrected


def test_ambiguous_row_prints_a_manual_review_location(tmp_path, monkeypatch, capsys):
    name = "docs/threat-model.yaml"
    repo_with_shifted_lines(tmp_path, "- app.py:5\n- app.py:7\n", name)
    doc = tmp_path / name
    doc.write_text("- app.py:7\n", encoding="utf-8")
    monkeypatch.setattr(REANCHOR, "ROOT", tmp_path)
    for args in (["--check"], []):
        assert REANCHOR.main(["--base", "HEAD", *args]) == 0
        assert "docs/threat-model.yaml:1: app.py:7: ambiguous row origin" in capsys.readouterr().out
        assert doc.read_text(encoding="utf-8") == "- app.py:7\n"


def test_surviving_row_uses_both_reference_slots(tmp_path):
    repo_with_shifted_lines(tmp_path, "- app.py:5 / app.py:1\n- app.py:7 / app.py:4\n")
    doc = tmp_path / "doc.yaml"
    doc.write_text("- app.py:7 / app.py:1\n", encoding="utf-8")
    found = REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=True)
    assert [(f.ref, f.expected) for f in found.stale] == [("app.py:1", "app.py:3")]
    assert found.ambiguous == []
    assert doc.read_text(encoding="utf-8") == "- app.py:7 / app.py:3\n"
    again = REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=True)
    assert again.stale == again.ambiguous == []
    assert doc.read_text(encoding="utf-8") == "- app.py:7 / app.py:3\n"


def test_reordered_rows_are_not_moved_again_after_writeback(tmp_path):
    repo_with_shifted_lines(tmp_path, "- app.py:3\n- app.py:5\n- app.py:7\n- app.py:9\n")
    doc = tmp_path / "doc.yaml"
    doc.write_text("- app.py:7\n- app.py:3\n- app.py:5\n", encoding="utf-8")
    first = REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=True)
    assert [(f.ref, f.expected) for f in first.stale] == [
        ("app.py:7", "app.py:9"), ("app.py:3", "app.py:5"), ("app.py:5", "app.py:7")]
    corrected = "- app.py:9\n- app.py:5\n- app.py:7\n"
    assert doc.read_text(encoding="utf-8") == corrected
    for write in (False, True):
        again = REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=write)
        assert again.stale == []
        assert ("doc.yaml:1", "app.py:9") in [(f.doc, f.ref) for f in again.ambiguous]
        assert doc.read_text(encoding="utf-8") == corrected


def test_edited_prose_sharing_a_possible_origin_is_flagged(tmp_path):
    repo_with_shifted_lines(tmp_path, "- app.py:5\n- app.py:7\n")
    doc = tmp_path / "doc.yaml"
    current = "- app.py:7\nrenamed app.py:7\n"
    doc.write_text(current, encoding="utf-8")
    for write in (False, True, True):
        found = REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=write)
        assert found.stale == []
        assert [(f.doc, f.ref) for f in found.ambiguous] == [
            ("doc.yaml:1", "app.py:7"), ("doc.yaml:2", "app.py:7")]
        assert doc.read_text(encoding="utf-8") == current


def test_corrected_multicolumn_rows_can_change_order(tmp_path, monkeypatch, capsys):
    name = "docs/threat-model.yaml"
    repo_with_shifted_lines(tmp_path, "app.py:1 / app.py:3\napp.py:1 / app.py:5\napp.py:3 / app.py:5\n", name)
    # Delete the first row, reverse the survivors, and update all four references.
    doc = tmp_path / name
    corrected = b"app.py:5 / app.py:7\napp.py:3 / app.py:7\n"
    doc.write_bytes(corrected)
    monkeypatch.setattr(REANCHOR, "ROOT", tmp_path)
    for args in (["--check"], [], []):
        assert REANCHOR.main(["--base", "HEAD", *args]) == 0
        assert capsys.readouterr().out == ""
        assert doc.read_bytes() == corrected


def test_equivalent_row_origins_agree_on_the_same_corrections(tmp_path):
    repo_with_shifted_lines(tmp_path, "- app.py:1 / app.py:5\n" * 2)
    for write in (False, True):
        found = REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=write)
        assert [(f.ref, f.expected) for f in found.stale] == [
            ("app.py:1", "app.py:3"), ("app.py:5", "app.py:7")] * 2
        assert found.ambiguous == []
    corrected = "- app.py:3 / app.py:7\n" * 2
    doc = tmp_path / "doc.yaml"
    assert doc.read_text(encoding="utf-8") == corrected
    again = REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=True)
    assert again.stale == again.ambiguous == []
    assert doc.read_text(encoding="utf-8") == corrected


def test_fallback_keeps_the_column_of_a_manually_retargeted_reference(tmp_path, monkeypatch, capsys):
    name = "docs/threat-model.yaml"
    repo_with_shifted_lines(tmp_path, "app.py:3 / app.py:5\napp.py:3 / app.py:7\n", name)
    doc = tmp_path / name
    # Retarget both fields in the first row; follow the moved code in the second.
    edited = b"app.py:1 / app.py:3\napp.py:5 / app.py:9\n"
    doc.write_bytes(edited)
    monkeypatch.setattr(REANCHOR, "ROOT", tmp_path)
    for args in (["--check"], [], []):
        assert REANCHOR.main(["--base", "HEAD", *args]) == 0
        assert capsys.readouterr().out == ""
        assert doc.read_bytes() == edited


def test_fallback_follows_a_split_row_alongside_an_existing_single_column(tmp_path):
    repo_with_shifted_lines(tmp_path, "keep app.py:10\nleft app.py:1 and right app.py:5\n")
    doc = tmp_path / "doc.yaml"
    doc.write_bytes(b"keep app.py:10\nleft app.py:1\nright app.py:5\n")
    REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=True)
    expected = b"keep app.py:12\nleft app.py:3\nright app.py:7\n"
    assert doc.read_bytes() == expected
    again = REANCHOR.reanchor(tmp_path, ["doc.yaml"], base="HEAD", search=[""], write=True)
    assert again.stale == again.ambiguous == []
    assert doc.read_bytes() == expected
