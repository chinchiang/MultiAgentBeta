#!/bin/bash
# Run a command, and run it again when a registry rate-limited it: shared CI runners get "toomanyrequests: Rate
# exceeded" from ECR Public and 429 from Docker Hub at times, which fails a job before any test runs.
#   bash scripts/retry-rate-limited.sh docker build ...
# Up to 6 tries, waiting RETRY_DELAY_SECONDS (default 30) times the try number in between. Any other failure, such as
# a broken Dockerfile, stops at once with the command's own exit status, so it costs no waiting.
set -uo pipefail
# Each of these stops before the command runs: a missing command would pass for success, a bad delay would fail only
# after the first rate limit, and without a log no rate limit could be seen.
[ $# -gt 0 ] || { printf '%s\n' 'retry-rate-limited: usage: retry-rate-limited.sh <command> [<argument>...]' >&2; exit 2; }
delay="${RETRY_DELAY_SECONDS:-30}"
case "$delay" in
  ''|*[!0-9]*) printf '%s\n' "retry-rate-limited: RETRY_DELAY_SECONDS must be a whole number of seconds, not '$delay'" >&2; exit 2;;
esac
log=$(mktemp) || { printf '%s\n' 'retry-rate-limited: mktemp failed, so a rate limit could not be told from another failure' >&2; exit 2; }
trap 'rm -f "$log"' EXIT
for attempt in 1 2 3 4 5 6; do
  "$@" 2>&1 | tee "$log"
  status=${PIPESTATUS[0]}
  [ "$status" -eq 0 ] && exit 0
  grep -qiE 'toomanyrequests|rate exceeded|429 too many requests' "$log" || exit "$status"
  if [ "$attempt" -eq 6 ]; then
    printf '%s\n' "retry-rate-limited: still rate-limited after $attempt tries: $*" >&2
    exit "$status"
  fi
  wait_seconds=$((attempt * delay + RANDOM % (delay + 1)))
  printf '%s\n' "retry-rate-limited: rate-limited on try $attempt; trying again in $wait_seconds s" >&2
  sleep "$wait_seconds"
done
