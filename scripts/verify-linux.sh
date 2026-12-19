#!/bin/sh
set -eu
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_root"
# A Windows Python lays .venv out as Scripts/python.exe, not bin/python.
venv_python="$project_root/.venv/bin/python"
[ -x "$project_root/.venv/Scripts/python.exe" ] && venv_python="$project_root/.venv/Scripts/python.exe"
python_executable="${VIBEAUDIT_PYTHON:-$venv_python}"
export PYTHONPATH="$project_root/backend"
# Stages skipped for a missing prerequisite; the exit status stays 0, so the last line names them.
skipped=
"$python_executable" -m pip check
# A JUnit receipt is written only where VIBEAUDIT_JUNIT_XML points, never silently into docs/.
if [ -n "${VIBEAUDIT_JUNIT_XML:-}" ]; then
  "$python_executable" -m pytest tests -q -rfEs --junitxml="$VIBEAUDIT_JUNIT_XML"
else
  "$python_executable" -m pytest tests -q -rfEs
fi
# Lint: unused names and imports, syntax errors and the bugbear mistakes (rules in pyproject.toml).
"$python_executable" -m ruff check backend tests scripts
# Like verify.ps1: the committed UI must build from the committed sources, and every visible string and engine
# message must read in both languages.
if [ -d frontend/node_modules ]; then
  (cd frontend && npm run typecheck && npm test && npm run check:i18n && npm run check:messages && npm run build)
else
  printf '%s\n' 'frontend/node_modules missing: run npm ci in frontend to type-check and rebuild the UI; the manifest check below still compares frontend/dist.' >&2
  skipped="$skipped frontend"
fi
# Like verify.ps1: the SSR/API contract smoke runs against a real backend on loopback.
if command -v node >/dev/null 2>&1 && [ -d frontend/node_modules ]; then
  VIBEAUDIT_PYTHON="$python_executable" sh scripts/contract-smoke.sh
else
  printf '%s\n' 'node or frontend/node_modules missing: the SSR/API contract smoke was skipped; run npm ci in frontend to include it.' >&2
  skipped="$skipped contract-smoke"
fi
"$python_executable" scripts/package-release.py --check
if [ -n "$skipped" ]; then
  printf 'verify-linux: passed, but these stages were skipped:%s\n' "$skipped" >&2
else
  printf '%s\n' 'verify-linux: passed; every stage ran (pytest skips are listed in its summary).' >&2
fi
