#!/bin/sh
set -eu
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_root"
# A Windows Python lays .venv out as Scripts/python.exe, not bin/python.
venv_python="$project_root/.venv/bin/python"
[ -x "$project_root/.venv/Scripts/python.exe" ] && venv_python="$project_root/.venv/Scripts/python.exe"
python_executable="${VIBEAUDIT_PYTHON:-$venv_python}"
if [ ! -x "$python_executable" ]; then
  printf '%s\n' 'Create .venv or set VIBEAUDIT_PYTHON to the prepared environment.' >&2
  exit 1
fi
export PYTHONPATH="$project_root/backend"
exec "$python_executable" -m vibe_audit --port "${1:-8000}"
