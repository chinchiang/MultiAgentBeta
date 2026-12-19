"""Each tracked text file keeps one line ending, and a commit keeps the one the file had.

  python scripts/check-line-endings.py           fail if a tracked text file mixes CRLF and LF lines
  python scripts/check-line-endings.py --staged  fail if a staged file mixes them or changes the ending it has at HEAD
                                                 (scripts/git-hooks/pre-commit runs this)

.gitattributes sets * -text, so Git never converts line endings: a CRLF file rewritten with LF, or an LF line pasted
into a CRLF file, reaches the commit as it is. The upstream pages and files under catalogs/sources/ are kept byte for
byte as fetched (catalogs/source-lock.json pins most by sha256), so they are exempt. A file without NUL bytes is text.
"""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def ending(data):
    """"crlf", "lf" or "mixed"; None for binary data or data without a line break."""
    if b"\0" in data:
        return None
    crlf = data.count(b"\r\n")
    lf = data.count(b"\n") - crlf
    if crlf and lf:
        return "mixed"
    return "crlf" if crlf else "lf" if lf else None


VERBATIM = "catalogs/sources/"


def _git(root, *args):
    return subprocess.run(["git", *args], cwd=root, capture_output=True, check=True).stdout


def mixed_files(root=ROOT):
    """Tracked text files in the working tree that mix CRLF and LF lines."""
    names = [name for name in _git(root, "ls-files", "-z").decode("utf-8").split("\0") if name and not name.startswith(VERBATIM)]
    return [name for name in names if (root/name).is_file() and ending((root/name).read_bytes()) == "mixed"]


def staged_problems(root=ROOT):
    """Staged files that mix line endings, or whose ending differs from HEAD's, each with the reason.

    git diff --cached --raw gives each change's modes and blobs: only regular files (100644, 100755) are read, so a
    symlink or a submodule is not, and a rename is compared with the file under its old name. -M sets rename
    detection whatever the user's diff.renames says: copies would label a copy C, false a rename A. A symlink
    turned into a file (T) is checked like an addition, and before the first commit every file is one."""
    fields = _git(root, "diff", "--cached", "--raw", "-z", "-M", "--diff-filter=AMRT").decode("utf-8").split("\0")
    problems = []
    while len(fields) > 1:
        _, mode, before_blob, now_blob, status = fields.pop(0).lstrip(":").split(" ")
        old = fields.pop(0) if status.startswith("R") else None
        name = fields.pop(0)
        if mode not in ("100644", "100755") or name.startswith(VERBATIM):
            continue
        now = ending(_git(root, "cat-file", "blob", now_blob))
        if now == "mixed":
            problems.append((name, "mixes CRLF and LF lines"))
            continue
        if status in ("A", "T"):
            continue
        before = ending(_git(root, "cat-file", "blob", before_blob))
        if before in ("crlf", "lf") and now in ("crlf", "lf") and now != before:
            was = f"was {before.upper()} at HEAD" + (f" (as {old})" if old else "")
            problems.append((name, f"{was}, staged as {now.upper()}"))
    return problems


def main(argv):
    if argv not in ([], ["--staged"]):
        print(__doc__, file=sys.stderr)
        return 2
    problems = staged_problems() if argv else [(name, "mixes CRLF and LF lines") for name in mixed_files()]
    for name, reason in problems:
        print(f"{name}: {reason}", file=sys.stderr)
    if problems:
        print("Keep each file's line ending: count b'\\r\\n' before editing and write the same ending back.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
