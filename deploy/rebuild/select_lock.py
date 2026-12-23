"""Select complete hash blocks from the reviewed Python tools lock."""
from pathlib import Path
import re
import sys


def select(lock, names):
    blocks = {re.sub(r"[-_.]+", "-", part.split("==", 1)[0].lower()): part for part in lock.splitlines() if part}
    if not names or set(names) - blocks.keys() or len(names) != len(set(names)):
        raise ValueError("Missing or duplicate tool pin")
    return "".join(blocks[name] + "\n" for name in names)


if __name__ == "__main__":
    source = re.sub(r"\\\n\s*", " ", Path("/locks/python-requirements.txt").read_text())
    names = Path(sys.argv[1]).read_text().splitlines()
    Path("/selected.txt").write_text(select(source, names))
