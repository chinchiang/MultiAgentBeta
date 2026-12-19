#!/bin/bash
# Prepare a Claude Code session, local or cloud, so pytest, the manifest check and the frontend typecheck run.
set -euo pipefail

root="${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}"
cd "$root"

# Python: the hash-checked .venv, reinstalled only when requirements.lock.txt or requirements.dev.lock.txt changes (the rest of the machine's
# environment, PostgreSQL and the scanner runtime, is scripts/dev-env.sh run in full).
sh scripts/dev-env.sh venv

# Frontend: install exactly the lockfile once; later sessions reuse the cached node_modules.
if [ ! -d frontend/node_modules ]; then
  (cd frontend && npm ci --no-audit --no-fund)
fi

if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  # A Windows Python puts the venv's executables in Scripts/, not bin/; the test is the one scripts/dev-env.sh makes,
  # so PATH leads to the interpreter it installed into. PATH takes pwd, a POSIX path even in Git Bash, because a
  # Windows CLAUDE_PROJECT_DIR (D:\...) carries a colon that would split the entry. PYTHONPATH keeps $root: the
  # interpreter that reads it is the venv's Python, which on Windows takes D:\... paths and splits entries on ;.
  venv_bin=.venv/bin
  [ -x .venv/Scripts/python.exe ] && venv_bin=.venv/Scripts
  {
    echo "export PATH=\"$(pwd)/$venv_bin:\$PATH\""
    echo "export PYTHONPATH=\"$root/backend\""
  } >> "$CLAUDE_ENV_FILE"
fi
