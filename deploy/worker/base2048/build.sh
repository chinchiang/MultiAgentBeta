#!/bin/sh
# PyPI ships no Linux arm64 wheel for base2048. Build both architectures with the same binding.
set -eu
mkdir /wheels
export PATH="/opt/python/bin:$PATH" LD_LIBRARY_PATH=/opt/python/lib
python3 -m pip install --prefix=/usr/local --no-cache-dir --no-deps --require-hashes --only-binary :all: -r /build/maturin.txt
python3 - <<'PY'
from pathlib import Path
import hashlib
import tarfile
import urllib.request

url = "https://files.pythonhosted.org/packages/00/a5/2c630c47316f6bf0a2a0fc920f7b09f012bb53ee20baac6172ec3a030cdc/base2048-0.1.3.tar.gz"
source = Path("source.tar.gz")
source.write_bytes(urllib.request.urlopen(url, timeout=60).read())
if hashlib.sha256(source.read_bytes()).hexdigest() != "51d9eeae723b8aa84d9721211ca3b62a20cb2b884efbf53b61b3c3a7c440969d":
    raise SystemExit("Unexpected base2048 source")
with tarfile.open(source) as archive:
    archive.extractall(filter="data")
PY
cd base2048-0.1.3
# Backport the binding to PyO3 0.29 for GHSA-36hh-v3qg-5jq4. Leave the codec unchanged.
sed -i 's/"0.17.1"/"=0.29.0"/;s/abi3-py37/abi3-py38/' Cargo.toml
sed -i 's/maturin>=0.13,<0.14/maturin==1.16.0/;s/>=3.7/>=3.8/' pyproject.toml
sed -i 's/PyResult<PyObject>/PyResult<Py<PyBytes>>/;s/Python::with_gil/Python::attach/;s/\&v).into()/\&v).unbind()/;s/m: \&PyModule/m: \&Bound<\x27_, PyModule>/' src/lib.rs
sed -i 's/fn module(/fn init_base2048(/' src/lib.rs
sed -i 's/^version = "0.1.3"/version = "0.1.3+vibeaudit.1"/' pyproject.toml
cp /build/Cargo.lock .
cargo fetch --locked
CARGO_NET_OFFLINE=true maturin build --locked --release --out /wheels --interpreter python3
set -- /wheels/base2048-0.1.3+vibeaudit.1-*.whl
test "$#" = 1
echo "$1 --hash=sha256:$(sha256sum "$1" | cut -d' ' -f1)" > /wheels/requirements.txt
