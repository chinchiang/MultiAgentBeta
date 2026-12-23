#!/usr/bin/env bash
# Use a private loader for this process only. Do not mix package databases.
set -euo pipefail
root=$(realpath "$1")
image=$2
case "$(uname -m)" in
  x86_64) loader=ld-linux-x86-64.so.2 ;;
  aarch64) loader=ld-linux-aarch64.so.1 ;;
  *) exit 2 ;;
esac
mounts=()
for file in "$root"/*.so*; do mounts+=(-v "$file:/trial/${file##*/}:ro"); done
cat "$root/receipt.sha256"
docker run --rm --pull=never --network=none --read-only --tmpfs /tmp:mode=1777 \
  --cap-drop=ALL --security-opt=no-new-privileges --hostname localhost \
  "${mounts[@]}" -v "$PWD/scripts/probe-candidate.py:/probe.py:ro" \
  --entrypoint "/trial/$loader" "$image" --library-path /trial:/usr/local/lib \
  /usr/local/bin/python3 -I -c '
import ctypes, pathlib, runpy, ssl, sqlite3, pyodbc
lib = ctypes.CDLL(None)
lib.gnu_get_libc_version.restype = ctypes.c_char_p
if lib.gnu_get_libc_version() != b"2.44" or "/trial/libc.so.6" not in pathlib.Path("/proc/self/maps").read_text():
    raise RuntimeError("Unexpected libc")
print("trial glibc", lib.gnu_get_libc_version(), ssl.OPENSSL_VERSION, pyodbc.version)
runpy.run_path("/probe.py")["pyrit"](combined=True)'
