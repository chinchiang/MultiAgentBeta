#!/usr/bin/env bash
# Disposable PostgreSQL cluster only. Never accepts an operator database URL.
set -euo pipefail
umask 077
old=1711fa0a5fa0ba7ab7b269fc9b16fcb5ada87eb9
image=public.ecr.aws/docker/library/postgres@sha256:5a5a84b19854a9ffaa54082c166ff4ec27473a361e496e5ea167f298f2da9722
clock() { python -c 'import time; print(time.monotonic())'; }
# Local rehearsal and CI use identical phases. Only the encrypted file leaves the runner.
if [[ $# == 0 ]]; then
  state=$(mktemp -d)
  trap 'rm -rf -- "$state"' EXIT
  bash "$0" capture "$state"
  bash "$0" loss "$state"
  mv "$state/backup.gpg" "$state/download/"
  bash "$0" restore "$state"
  exit
fi
state=$(realpath "${2:?missing private drill directory}")
case "$1" in
  capture) mkdir -m 700 "$state/private" ;;
  loss) clock > "$state/private/loss"; mkdir "$state/download"; exit ;;
  restore) test -s "$state/private/loss" ;;
  *) exit 2 ;;
esac
private="$state/private"
work=$(mktemp -d)
export GNUPGHOME="$work"
crypt() {
  gpg --no-options --batch --no-symkey-cache --pinentry-mode loopback --passphrase-fd 3 "$@" 3< "$private/key"
}
cid=
cleanup() {
  if [[ -n "$cid" ]]; then docker rm -fv "$cid" >/dev/null; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
git archive "$old" backend/vibe_audit | tar -x -C "$work"
password=$(python -c 'import secrets;print(secrets.token_hex(24))')
cid=$(docker run -d --pull=never -p 127.0.0.1::5432 -e POSTGRES_PASSWORD="$password" "$image")
wait_postgres() {
  port=$(docker port "$cid" 5432/tcp | cut -d: -f2)
  for attempt in {1..45}; do
    if docker exec "$cid" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then return 0; fi
    sleep 1
  done
  return 1
}
wait_postgres
export PGPASSWORD="$password"
probe() {
  PYTHONPATH="$1" python scripts/recovery-probe.py "$port" "$work/$2" "$2"
}
if [[ $1 == capture ]]; then
  docker exec "$cid" createdb -U postgres original
  probe "$work/backend" original
  # The writer is quiescent. This snapshot is the last guaranteed recovery point.
  clock > "$private/point"
  docker exec "$cid" pg_dump -U postgres -Fc original > "$work/ledger.dump"
  tar -C "$work/original" -cf "$work/data.tar" .
  (cd "$work" && sha256sum ledger.dump data.tar tables.json > SHA256SUMS)
  python -c 'import secrets; print(secrets.token_hex(32))' > "$private/key"
  tar -C "$work" -cf - ledger.dump data.tar tables.json SHA256SUMS |
    crypt --symmetric --cipher-algo AES256 --output "$state/backup.gpg"
  if gpg --no-options --batch --no-symkey-cache --pinentry-mode loopback --passphrase wrong \
      --decrypt "$state/backup.gpg" >/dev/null 2>&1; then
    echo "Wrong passphrase accepted" >&2
    exit 1
  fi
  (cd "$state" && sha256sum backup.gpg > "$private/digest")
  exit
fi

# On a fresh cluster, authenticate the downloaded bytes before extracting anything.
(cd "$state/download" && sha256sum --strict -c "$private/digest")
crypt --output "$work/backup.tar" --decrypt "$state/download/backup.gpg"
tar -C "$work" -xf "$work/backup.tar"
(cd "$work" && sha256sum --strict -c SHA256SUMS)
# Refuse changed archives and exercise a failed restore away from all serving databases.
cp "$work/ledger.dump" "$work/damaged.dump"
truncate -s 32 "$work/damaged.dump"
if (cd "$work" && sed 's/ledger.dump/damaged.dump/' SHA256SUMS | sha256sum --strict -c - >/dev/null 2>&1); then
  exit 1
fi
docker exec "$cid" createdb -U postgres damaged
if docker exec -i "$cid" pg_restore -U postgres --single-transaction -d damaged < "$work/damaged.dump" 2>"$work/rejected.log"; then
  exit 1
fi
test "$(docker exec "$cid" psql -U postgres -d damaged -Atc "SELECT count(*) FROM pg_tables WHERE schemaname='public'")" = 0
docker restart "$cid" >/dev/null
wait_postgres
for db in upgraded rollback; do
  (cd "$work" && sha256sum --strict -c SHA256SUMS)
  docker exec "$cid" createdb -U postgres "$db"
  docker exec -i "$cid" pg_restore -U postgres --single-transaction -d "$db" < "$work/ledger.dump"
  mkdir "$work/$db"
  tar -xf "$work/data.tar" -C "$work/$db"
  if [[ "$db" = upgraded ]]; then probe backend "$db"; else probe "$work/backend" "$db"; fi
done

python scripts/recovery-budget.py "$(cat "$private/point")" "$(cat "$private/loss")" "$(clock)" |
  tee "$state/metrics.json"
