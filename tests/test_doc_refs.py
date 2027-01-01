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


def repo_with_unchanged_code(tmp_path, doc, name="doc.yaml"):
    """A git repository whose doc names lines of app.py; app.py stays as committed, so only the doc can change."""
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
    return tmp_path


def shift_app_down(root):
    """Two lines above app.py's, so every line it had moves down by two."""
    (root / "app.py").write_text("new 1\nnew 2\n" + (root / "app.py").read_text(encoding="utf-8"), encoding="utf-8")


def test_a_reference_changed_while_its_file_did_not_is_reported_with_what_it_was(tmp_path):
    # #326 moved three workspace_api.py references by two lines although workspace_api.py had not changed, and --check
    # passed: with the file unchanged, no code moved, so the new lines are either a mistake or a deliberate retarget.
    root = repo_with_unchanged_code(tmp_path, "a lives at app.py:1-2; b at app.py:5\n")
    (root / "doc.yaml").write_text("a lives at app.py:3-4; b at app.py:5\n", encoding="utf-8")
    found = REANCHOR.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False)
    assert [(f.doc, f.ref, f.was) for f in found.unchanged_file] == [("doc.yaml:1", "app.py:3-4", "app.py:1-2")]
    assert found.stale == found.rewritten == found.ambiguous == []


def test_a_reference_changed_while_its_file_changed_too_is_the_authors_choice(tmp_path):
    # The code moved, so an author who moved the reference with it is trusted, as before.
    root = repo_with_moved_code(tmp_path)
    (root / "doc.yaml").write_text("a lives at app.py:3-4; b at app.py:5-6 and app.py:6\n", encoding="utf-8")
    assert REANCHOR.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False).unchanged_file == []


def test_a_new_row_or_an_untouched_reference_to_an_unchanged_file_is_not_reported(tmp_path):
    # A row whose prose was not there at the base is new, not an edited reference; nothing to compare it with.
    root = repo_with_unchanged_code(tmp_path, "a lives at app.py:1-2\n")
    (root / "doc.yaml").write_text("a lives at app.py:1-2\nc, added, lives at app.py:7\n", encoding="utf-8")
    assert REANCHOR.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False).unchanged_file == []


def test_a_reference_pinned_to_a_commit_is_not_reported_when_it_changes(tmp_path):
    root = repo_with_unchanged_code(tmp_path, "found at app.py:1-2（c7ae273）\n")
    # The same commit, other lines: a pinned reference names that commit's lines, so the file at HEAD says nothing.
    (root / "doc.yaml").write_text("found at app.py:3-4（c7ae273）\n", encoding="utf-8")
    assert REANCHOR.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False).unchanged_file == []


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
    repo_with_unchanged_code(tmp_path, doc, name)
    shift_app_down(tmp_path)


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


THREAT_MODEL = "docs/threat-model.yaml"


def test_check_fails_on_a_reference_changed_while_its_file_did_not(tmp_path, monkeypatch, capsys):
    # Listing it was not enough: CI passes and no one reads the log, which is how #326's three references reached main.
    root = repo_with_unchanged_code(tmp_path, "a lives at app.py:1-2\n", THREAT_MODEL)
    (root / THREAT_MODEL).write_text("a lives at app.py:3-4\n", encoding="utf-8")
    monkeypatch.setattr(REANCHOR, "ROOT", root)
    assert REANCHOR.main(["--check", "--base", "HEAD"]) == 1
    out = capsys.readouterr().out
    assert ("docs/threat-model.yaml:1: app.py:3-4: app.py did not change since the base, but this reference did "
            "(it was app.py:1-2); check it by hand") in out
    assert "Doc-Ref-Checked: docs/threat-model.yaml app.py:3-4" in out


def commit(root, message):
    subprocess.run(["git", "commit", "-qam", message], cwd=root, check=True, capture_output=True)


def head(root):
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True).stdout.strip()


def test_a_trailer_in_a_commit_since_the_base_records_the_change_as_meant(tmp_path, monkeypatch, capsys):
    # A deliberate retarget, such as the fix of #326's three references, says so in its commit message.
    root = repo_with_unchanged_code(tmp_path, "a lives at app.py:1-2\n", THREAT_MODEL)
    base = head(root)
    (root / THREAT_MODEL).write_text("a lives at app.py:3-4\n", encoding="utf-8")
    commit(root, "Point a at the lines it means\n\nDoc-Ref-Checked: docs/threat-model.yaml app.py:3-4\n")
    monkeypatch.setattr(REANCHOR, "ROOT", root)
    assert REANCHOR.main(["--check", "--base", base]) == 0
    out = capsys.readouterr().out
    assert "docs/threat-model.yaml:1: app.py:3-4: checked by hand (Doc-Ref-Checked)" in out
    assert "did not change since the base" not in out


def test_a_trailer_for_another_doc_or_the_old_reference_records_nothing(tmp_path, monkeypatch, capsys):
    root = repo_with_unchanged_code(tmp_path, "a lives at app.py:1-2\n", THREAT_MODEL)
    base = head(root)
    (root / THREAT_MODEL).write_text("a lives at app.py:3-4\n", encoding="utf-8")
    commit(root, "Point a elsewhere\n\nDoc-Ref-Checked: docs/VIBESEC_ADVISORIES.md app.py:3-4\n"
                 "Doc-Ref-Checked: docs/threat-model.yaml app.py:1-2\n")
    monkeypatch.setattr(REANCHOR, "ROOT", root)
    assert REANCHOR.main(["--check", "--base", base]) == 1
    assert "checked by hand" not in capsys.readouterr().out


def test_before_a_commit_a_reference_changed_while_its_file_did_not_only_warns(tmp_path, monkeypatch, capsys):
    # The pre-commit hook runs before the commit has a message, so the trailer it would carry cannot be read yet; CI,
    # which sees every commit, decides. A reference the code moved out from under still fails there.
    root = repo_with_unchanged_code(tmp_path, "a lives at app.py:1-2\nb lives at app.py:5\n", THREAT_MODEL)
    (root / THREAT_MODEL).write_text("a lives at app.py:3-4\nb lives at app.py:5\n", encoding="utf-8")
    monkeypatch.setattr(REANCHOR, "ROOT", root)
    assert REANCHOR.main(["--check", "--pre-commit", "--base", "HEAD"]) == 0
    out = capsys.readouterr().out
    assert "app.py did not change since the base, but this reference did" in out
    assert "CI fails on these unless a commit message records them" in out
    # Two lines above leave b's untouched app.py:5 behind.
    shift_app_down(root)
    assert REANCHOR.main(["--check", "--pre-commit", "--base", "HEAD"]) == 1
    assert "docs/threat-model.yaml: app.py:5 -> app.py:7" in capsys.readouterr().out


def test_rows_with_the_same_prose_whose_references_changed_are_ambiguous_not_missed(tmp_path):
    # Two rows alike but for their references cannot be told apart, so neither is known to be the edited one; with the
    # file unchanged they are listed for a person, not passed over in silence. A row added alongside is still new.
    root = repo_with_unchanged_code(tmp_path, "- app.py:2\n- app.py:4\n")
    (root / "doc.yaml").write_text("- app.py:3\n- app.py:5\n", encoding="utf-8")
    found = REANCHOR.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False)
    assert [(f.doc, f.ref) for f in found.ambiguous] == [("doc.yaml:1", "app.py:3"), ("doc.yaml:2", "app.py:5")]
    assert found.unchanged_file == found.stale == []
    (root / "doc.yaml").write_text("- app.py:2\n- app.py:4\n- app.py:6\n", encoding="utf-8")
    found = REANCHOR.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False)
    assert found.ambiguous == found.unchanged_file == []
    # With app.py changed, the author who pointed both references elsewhere is trusted, as anywhere else. (Not :3 and :5:
    # the line added above moves :2 and :4 there, and those rows would simply match.)
    (root / "doc.yaml").write_text("- app.py:7\n- app.py:9\n", encoding="utf-8")
    (root / "app.py").write_text("new\n" + (root / "app.py").read_text(encoding="utf-8"), encoding="utf-8")
    assert REANCHOR.reanchor(root, ["doc.yaml"], base="HEAD", search=[""], write=False).ambiguous == []


def test_pre_commit_without_check_is_refused(tmp_path, monkeypatch, capsys):
    # --pre-commit only changes what --check fails on; alone it would silently rewrite the docs instead.
    root = repo_with_unchanged_code(tmp_path, "a lives at app.py:1-2\n", THREAT_MODEL)
    monkeypatch.setattr(REANCHOR, "ROOT", root)
    assert REANCHOR.main(["--pre-commit", "--base", "HEAD"]) == 2
    assert "--pre-commit needs --check" in capsys.readouterr().out
