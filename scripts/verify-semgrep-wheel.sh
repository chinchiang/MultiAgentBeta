#!/usr/bin/env bash
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
python -m venv "$work/verify"
source "$work/verify/bin/activate"
python -m pip install --only-binary=:all: --require-hashes -r deploy/rebuild/verify.txt
grep '^semgrep==' deploy/rebuild/semgrep.txt > "$work/wheel.txt"
python -m pip download --only-binary=:all: --no-deps --require-hashes -r "$work/wheel.txt" -d "$work/wheel"
pypi-attestations verify pypi --repository https://github.com/semgrep/semgrep-proprietary "$work"/wheel/*.whl
if [ -n "${VERIFIED_WHEEL_DIR:-}" ]; then
  mkdir "$VERIFIED_WHEEL_DIR"
  cp "$work"/wheel/*.whl "$VERIFIED_WHEEL_DIR/"
fi
