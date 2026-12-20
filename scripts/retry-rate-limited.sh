#!/bin/bash
# Run a command, and run it again when a registry rate-limited it: shared CI runners get "toomanyrequests: Rate
# exceeded" from ECR Public and 429 from Docker Hub at times, which fails a job before any test runs.
#   bash scripts/retry-rate-limited.sh docker build ...
# Up to 6 tries, waiting RETRY_DELAY_SECONDS (default 30) times the try number in between. Any other failure, such as
# a broken Dockerfile, stops at once with the command's own exit status, so it costs no waiting.
set -uo pipefail
delay="${RETRY_DELAY_SECONDS:-30}"
log=$(mktemp)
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
  printf '%s\n' "retry-rate-limited: rate-limited on try $attempt; trying again in $((attempt * delay)) s" >&2
  sleep $((attempt * delay))
done
