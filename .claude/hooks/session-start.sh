#!/bin/bash
# Prepare a Claude Code session, local or cloud, so pytest, the manifest and line-ending checks, the documentation
# tests and the frontend typecheck run.
set -euo pipefail

root="${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}"
cd "$root"

# Python: the hash-checked .venv, reinstalled only when requirements.lock.txt or requirements.dev.lock.txt changes (the rest of the machine's
# environment, PostgreSQL and the scanner runtime, is scripts/dev-env.sh run in full).
# It also points this repository's core.hooksPath, when unset, at scripts/git-hooks, whose pre-commit hook runs the manifest and
# line-ending checks and the documentation tests.
sh scripts/dev-env.sh venv

# Frontend: install exactly the lockfile once; later sessions reuse the cached node_modules.
if [ ! -d frontend/node_modules ]; then
  (cd frontend && npm ci --ignore-scripts --no-audit --no-fund)
fi

if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  # A Windows Python puts the venv's executables in Scripts/, not bin/; the test is the one scripts/dev-env.sh makes,
  # so PATH leads to the interpreter it installed into. PATH takes pwd, a POSIX path even in Git Bash, because a
  # Windows CLAUDE_PROJECT_DIR (D:\...) carries a colon that would split the entry. PYTHONPATH keeps $root: a native
  # Windows Python, the venv's or the system one PATH finds after it, takes D:\... paths and splits entries on ;. An
  # MSYS2 python3 splits on : instead and would cut the path at the drive letter.
  venv_bin=.venv/bin
  [ -x .venv/Scripts/python.exe ] && venv_bin=.venv/Scripts
  {
    echo "export PATH=\"$(pwd)/$venv_bin:\$PATH\""
    echo "export PYTHONPATH=\"$root/backend\""
  } >> "$CLAUDE_ENV_FILE"
fi
