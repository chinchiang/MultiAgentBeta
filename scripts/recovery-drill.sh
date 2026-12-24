#!/usr/bin/env bash
# Disposable PostgreSQL cluster only. Never accepts an operator database URL.
set -euo pipefail
umask 077
old=1711fa0a5fa0ba7ab7b269fc9b16fcb5ada87eb9
image=public.ecr.aws/docker/library/postgres@sha256:5a5a84b19854a9ffaa54082c166ff4ec27473a361e496e5ea167f298f2da9722
work=$(mktemp -d)
cid=
cleanup() {
  if [[ -n "$cid" ]]; then docker rm -fv "$cid" >/dev/null; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
git archive "$old" backend/vibe_audit | tar -x -C "$work"
password=$(python -c 'import secrets;print(secrets.token_hex(24))')
cid=$(docker run -d --pull=never -p 127.0.0.1::5432 -e POSTGRES_PASSWORD="$password" "$image")
port=$(docker port "$cid" 5432/tcp | cut -d: -f2)
for attempt in {1..45}; do
  if docker exec "$cid" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
  sleep 1
done
export PGPASSWORD="$password"
probe() {
  PYTHONPATH="$1" python - "$port" "$work/$2" "$2" <<'PY'
import sys
from vibe_audit.store import Store
port, path, name = sys.argv[1:]
store = Store(path, f"postgresql://postgres@127.0.0.1:{port}/{name}")
try:
    if name == "original":
        record = store.put_evidence("drill", "synthetic", {"value": "before"})
        store.save({"id": "drill", "manifest": {}, "status": "complete", "receipt": record})
        store.save_setting("drill", "marker", {"value": "before"})
    run = store.get("drill")
    if (store.settings("drill") != [{"value": "before"}]
            or store.evidence(run["receipt"], "drill")["content"] != {"value": "before"}):
        raise ValueError("Incomplete recovery")
    if name == "upgraded":
        store.save_setting("drill", "marker", {"value": "after"})
        if store.settings("drill") != [{"value": "after"}]:
            raise ValueError("Upgraded store is not writable")
    print(name, "verified")
finally:
    store.close()
PY
}
docker exec "$cid" createdb -U postgres original
probe "$work/backend" original
# The writer is stopped before capturing both halves of the same recovery point.
docker exec "$cid" pg_dump -U postgres -Fc original > "$work/ledger.dump"
tar -C "$work/original" -cf "$work/data.tar" .
(cd "$work" && sha256sum ledger.dump data.tar > SHA256SUMS)
for db in upgraded rollback; do
  (cd "$work" && sha256sum --strict -c SHA256SUMS)
  docker exec "$cid" createdb -U postgres "$db"
  docker exec -i "$cid" pg_restore -U postgres --single-transaction -d "$db" < "$work/ledger.dump"
  mkdir "$work/$db"
  tar -xf "$work/data.tar" -C "$work/$db"
  if [[ "$db" = upgraded ]]; then probe backend "$db"; else probe "$work/backend" "$db"; fi
done
