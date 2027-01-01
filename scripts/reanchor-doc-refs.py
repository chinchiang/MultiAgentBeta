"""Find and re-anchor line references in the docs that code moved out from under.

  python scripts/reanchor-doc-refs.py                  rewrite references the code moved, against origin/main
  python scripts/reanchor-doc-refs.py --check          report them and fail instead (CI runs this on pull requests)
  python scripts/reanchor-doc-refs.py --base <ref>     compare against another base than origin/main
  python scripts/reanchor-doc-refs.py --check --pre-commit   the same, but a reference changed although its file did not
                                                              only warns: the hook runs before the commit message it
                                                              would be recorded in exists (see below)

docs/threat-model.yaml and docs/VIBESEC_ADVISORIES.md name code as file:line or file:first-last.
tests/test_doc_refs.py only checks that each lands inside its file; this compares each file with its version at the
merge base and follows the referenced lines to where they are now. A reference counts as left behind only if the doc
still says what it said at the base while the lines it named moved; one an author already changed is theirs. Lines
rewritten where they stood leave nothing to follow, so they are listed for a person to check, and do not fail --check.
When repeated rows allow conflicting interpretations, their ambiguous references are also reported for manual review.
An author's change is not trusted in one case (#333): a reference changed on a row that was there at the base, naming
a file that has not changed since the base. No code moved, so the new lines are a mistake or a deliberate retarget; it
is reported with what it was and fails --check unless a commit since the base carries `Doc-Ref-Checked: <doc> <ref>`.
A reference followed by a commit in parentheses, such as app.py:12（c7ae273）, names that commit's lines and is left alone.
Only the standard library is used, so CI runs this without installing anything.
"""
from __future__ import annotations

import difflib
import re
import subprocess
import sys
from collections import Counter, defaultdict
from functools import cache
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ["docs/threat-model.yaml", "docs/VIBESEC_ADVISORIES.md"]
# Where a bare file name in a reference is looked for, in order.
SEARCH = ["backend/vibe_audit", "", "scripts", "tests", "fixtures/web-api", "fixtures/ai-agent", "frontend/src", "frontend/scripts"]
NUM = r"\d+(?:-\d+)?"
REF = re.compile(r"((?:[\w/-]+/)?[\w-]+\.(?:py|ts|tsx|mjs|cjs)):(" + NUM + r"(?:(?:、|, )" + NUM + r")*)")
PINNED = re.compile(r"`?\s*[（(][0-9a-f]{7,40}\b")


def resolve(root, name, search=SEARCH):
    """The repository-relative path a reference's file name means, or None."""
    for base in search:
        path = Path(base) / name
        if (root / path).is_file():
            return path.as_posix()
    return None


@dataclass
class Finding:
    doc: str
    ref: str
    expected: str = ""
    was: str = ""
    path: str = ""  # the doc's path alone, where doc also names the line


@dataclass
class Found:
    stale: list = field(default_factory=list)
    rewritten: list = field(default_factory=list)
    ambiguous: list = field(default_factory=list)
    unchanged_file: list = field(default_factory=list)


def _git(root, *args):
    # Git writes file content as it is stored, UTF-8 here; the platform's own encoding (cp1252 on Windows) would garble it.
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, encoding="utf-8")


def _at(root, commit, path):
    shown = _git(root, "show", f"{commit}:{path}")
    return shown.stdout if shown.returncode == 0 else None


def _line_map(old, new):
    """{old line number: new line number} for every line that survives unchanged."""
    lines = {}
    matcher = difflib.SequenceMatcher(None, old.splitlines(), new.splitlines(), autojunk=False)
    for tag, i1, i2, j1, _ in matcher.get_opcodes():
        if tag == "equal":
            lines.update({i1 + k + 1: j1 + k + 1 for k in range(i2 - i1)})
    return lines


def _follow(token, lines):
    """Where the lines of one token (n or first-last) are now, or None when none of them survives."""
    numbers = [int(part) for part in token.split("-")]
    first, last = numbers[0], numbers[-1]
    kept = [n for n in range(first, last + 1) if n in lines]
    if not kept:
        return None
    # A first or last line edited in place keeps its distance from the nearest line that survived.
    start, end = lines[kept[0]] - (kept[0] - first), lines[kept[-1]] + (last - kept[-1])
    return str(start) if len(numbers) == 1 else f"{start}-{end}"


def _refs(text):
    return [(m.group(0), m.start(), m.end(), m.group(1), m.group(2)) for m in REF.finditer(text)
            if not PINNED.match(text, m.end())]


def _placed(text, refs):
    """Group rows by their surrounding text; keep all references on a row together."""
    rows = defaultdict(list)
    for index, (_, start, _, _, _) in enumerate(refs):
        first = text.rfind("\n", 0, start) + 1
        rows[first].append(index)

    groups = defaultdict(list)
    slots = {}
    for first, indices in rows.items():
        cursor = first
        prose = []
        for column, index in enumerate(indices):
            slots[index] = (len(indices), column)
            _, start, end, _, _ = refs[index]
            prose.append(text[cursor:start])
            cursor = end
        last = text.find("\n", cursor)
        prose.append(text[cursor:len(text) if last < 0 else last].rstrip("\r"))
        groups[tuple(prose)].append(indices)
    return groups, slots


def _row_origins(old, new, old_refs, new_refs, moved):
    """Match rows by their reference slots, independently of the order of the document."""
    if len(old) == len(new) == 1:
        return [{0}]
    spellings = [[(old_refs[i][0], moved(old_refs[i])) for i in row] for row in old]
    origins = []
    for row in new:
        scores = [sum(new_refs[j][0] in forms for j, forms in zip(row, source)) for source in spellings]
        best = max(scores)
        origins.append({i for i, score in enumerate(scores) if score == best and best > 0})

    # A sole candidate can be reserved only if no other row also needs it as
    # its sole source. Removing reserved sources can resolve another row.
    pending = set(range(len(new)))
    while pending:
        singles = {j: next(iter(origins[j])) for j in pending if len(origins[j]) == 1}
        demand = Counter(singles.values())
        resolved = {j for j, source in singles.items() if demand[source] == 1}
        if not resolved:
            break
        reserved = {singles[j] for j in resolved}
        pending -= resolved
        for j in pending:
            origins[j] -= reserved
    # Rows with the same alternatives can all be matched if there are enough
    # sources exclusive to them. Otherwise an inserted row remains possible.
    alternatives = Counter(frozenset(origins[j]) for j in pending)
    users = Counter(i for j in pending for i in origins[j])
    for j in pending:
        choices = origins[j]
        copies = alternatives[frozenset(choices)]
        if sum(users[i] == copies for i in choices) < copies:
            choices.add(None)
    return origins


def _untouched(then, old_refs, now, new_refs, moved):
    """Sort the references of the doc now by what happened to them since the base, per row the two versions share.

    Returns (untouched, ambiguous, edited, unplaced): untouched references are only moved when the possible row origins
    agree that they were left behind; ambiguous ones could come from rows that disagree; edited ones are (reference,
    what it was) for a slot an author changed on a row matched to a single origin; unplaced ones were changed on rows
    alike as many as at the base, so which row each came from is unknown."""
    old_groups, old_slots = _placed(then, old_refs)
    new_groups, new_slots = _placed(now, new_refs)
    untouched, ambiguous, edited, unplaced = [], [], [], []
    claimed, possible, paired = set(), set(), set()
    spelled_then = {ref[0] for ref in old_refs}
    for key, new in new_groups.items():
        old = old_groups.get(key)
        if not old:
            continue
        origins = _row_origins(old, new, old_refs, new_refs, moved)
        for row, candidates in zip(new, origins):
            if candidates == {None}:
                # As many rows alike as at the base, none matching: each was edited, but which one each was is unknown.
                if len(old) == len(new):
                    unplaced.extend(new_refs[j] for j in row if new_refs[j][0] not in spelled_then)
                continue
            source_rows = [old[i] for i in candidates if i is not None]
            if len(candidates) == 1:
                claimed.update(source_rows[0])
            else:
                for source in source_rows:
                    possible.update(source)
            paired.update(row)
            for slot, j in enumerate(row):
                exact = sum(old_refs[source[slot]][0] == new_refs[j][0] for source in source_rows)
                if exact == len(candidates):
                    untouched.append(new_refs[j])
                elif exact and moved(new_refs[j]) != new_refs[j][0]:
                    ambiguous.append(new_refs[j])
                elif len(candidates) == 1:
                    # The row is the one it was, and this slot names other lines than it did.
                    edited.append((new_refs[j], old_refs[source_rows[0][slot]][0]))
    # Reordered rows and edited prose can still name an old reference. Only confirmed
    # row matches consume their sources. Keep both spellings for the remaining sources.
    rest = [j for j in range(len(new_refs)) if j not in paired]
    if rest:
        # When a row keeps its width, another column cannot supply its
        # reference. A different width can result from splitting prose over lines.
        def compatible(i, j):
            old_width, old_column = old_slots[i]
            new_width, new_column = new_slots[j]
            return old_width != new_width or old_column == new_column

        originals = defaultdict(list)
        corrected = defaultdict(list)
        for i, ref in enumerate(old_refs):
            if i in claimed:
                continue
            originals[ref[0]].append(i)
            after = moved(ref)
            if after != ref[0]:
                corrected[after].append(i)
        current = defaultdict(list)
        for j in rest:
            current[new_refs[j][0]].append(j)
        for j in rest:
            ref = new_refs[j]
            spelling = ref[0]
            sources = [i for i in originals[spelling] if compatible(i, j)]
            if not sources:
                continue
            peers = sum(any(compatible(i, k) for i in sources) for k in current[spelling])
            already_moved = any(compatible(i, j) for i in corrected[spelling])
            if already_moved or possible.intersection(sources) or peers > len(sources):
                if moved(ref) != spelling:
                    ambiguous.append(ref)
            else:
                untouched.append(ref)
    return (sorted(untouched, key=lambda r: r[1]), sorted(ambiguous, key=lambda r: r[1]),
            sorted(edited, key=lambda e: e[0][1]), sorted(unplaced, key=lambda r: r[1]))


def _merge_base(root, base):
    merged = _git(root, "merge-base", base, "HEAD")
    return merged.stdout.strip() if merged.returncode == 0 else base


TRAILER = "Doc-Ref-Checked"


def checked_by_hand(root, base="origin/main"):
    """{(doc, reference)} a commit since the merge base records as meant, one `Doc-Ref-Checked: <doc> <ref>` each."""
    root = Path(root)
    log = _git(root, "log", f"--format=%(trailers:key={TRAILER},valueonly)", f"{_merge_base(root, base)}..HEAD")
    return {tuple(value.split(None, 1)) for value in log.stdout.splitlines() if len(value.split(None, 1)) == 2}


def reanchor(root, docs=DOCS, *, base="origin/main", search=SEARCH, write=False):
    root = Path(root)
    commit = _merge_base(root, base)

    @cache
    def source_lines(name):
        source = resolve(root, name, search)
        before = _at(root, commit, source) if source else None
        if before is None:
            return None
        after = (root / source).read_text(encoding="utf-8", errors="replace")
        return _line_map(before, after) if before != after else None

    @cache
    def unchanged(name):
        source = resolve(root, name, search)
        before = _at(root, commit, source) if source else None
        return before is not None and before == (root / source).read_text(encoding="utf-8", errors="replace")

    def followed_reference(reference):
        ref, _, _, name, tokens = reference
        lines = source_lines(name)
        if lines is None:
            return ref
        followed = [_follow(token, lines) for token in re.split(r"、|, ", tokens)]
        if None in followed:
            return None
        separator = "、" if "、" in tokens else ", "
        return f"{name}:{separator.join(followed)}"

    found = Found()
    for doc in docs:
        then = _at(root, commit, doc)
        path = root / doc
        if then is None or not path.is_file():
            continue
        # Bytes in and out: the repository keeps each file's own line endings, and text mode would rewrite them as the OS's.
        now = path.read_bytes().decode("utf-8")
        old_refs, new_refs = _refs(then), _refs(now)
        # A reference still spelled as it was at the base, in the same place, is one no one touched.
        untouched, ambiguous, edited, unplaced = _untouched(then, old_refs, now, new_refs, followed_reference)
        # An edited reference whose row cannot be told apart from its like is for a person, when its file is unchanged.
        ambiguous = sorted(ambiguous + [r for r in unplaced if unchanged(r[3])], key=lambda r: r[1])
        for ref, start, _, _, _ in ambiguous:
            line = now.count("\n", 0, start) + 1
            found.ambiguous.append(Finding(f"{doc}:{line}", ref))
        for (ref, start, _, name, _), was in edited:
            if unchanged(name):
                line = now.count("\n", 0, start) + 1
                found.unchanged_file.append(Finding(f"{doc}:{line}", ref, was=was, path=doc))
        edits = []
        for reference in untouched:
            ref, start, end, _, _ = reference
            moved = followed_reference(reference)
            if moved is None:
                found.rewritten.append(Finding(doc, ref))
                continue
            if moved != ref:
                found.stale.append(Finding(doc, ref, moved))
                edits.append((start, end, moved))
        if write and edits:
            for start, end, moved in reversed(edits):
                now = now[:start] + moved + now[end:]
            path.write_bytes(now.encode("utf-8"))
    return found


def main(argv):
    check = "--check" in argv
    if "--pre-commit" in argv and not check:
        print("--pre-commit needs --check: it only changes what --check fails on")
        return 2
    base = argv[argv.index("--base") + 1] if "--base" in argv else "origin/main"
    found = reanchor(ROOT, base=base, write=not check)
    checked = checked_by_hand(ROOT, base)
    meant = [f for f in found.unchanged_file if (f.path, f.ref) in checked]
    found.unchanged_file = [f for f in found.unchanged_file if f not in meant]
    for finding in found.stale:
        print(f"{finding.doc}: {finding.ref} -> {finding.expected}" + ("" if check else " (rewritten)"))
    for finding in found.rewritten:
        print(f"{finding.doc}: {finding.ref}: the lines it names were rewritten; check it by hand")
    for finding in found.ambiguous:
        print(f"{finding.doc}: {finding.ref}: ambiguous row origin; check it by hand")
    for finding in meant:
        print(f"{finding.doc}: {finding.ref}: checked by hand ({TRAILER})")
    for finding in found.unchanged_file:
        name = finding.ref.split(":")[0]
        print(f"{finding.doc}: {finding.ref}: {name} did not change since the base, but this reference did "
              f"(it was {finding.was}); check it by hand")
        print(f"  if it is meant, add this trailer to a commit message: {TRAILER}: {finding.path} {finding.ref}")
    failed = False
    if check and found.stale:
        print("These references still name lines the code moved; run python scripts/reanchor-doc-refs.py")
        failed = True
    if check and found.unchanged_file:
        print("These references changed although the files they name did not; fix them, or record each one meant "
              "with the trailer above")
        # The commit being made has no message yet, so its trailer cannot be read: warn, and leave it to CI.
        if "--pre-commit" in argv:
            print("CI fails on these unless a commit message records them")
        else:
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
