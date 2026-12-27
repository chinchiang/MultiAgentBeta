#!/bin/bash
# Run a command, and run it again when a registry rate-limited it: shared CI runners get "toomanyrequests: Rate
# exceeded" from ECR Public, 429 from Docker Hub, and "invalid response status 429" for an ADD download from Maven
# Central at times, which fails a job before any test runs.
#   bash scripts/retry-rate-limited.sh docker build ...
# Up to 6 tries, waiting RETRY_DELAY_SECONDS (default 30) times the try number in between. A BuildKit "digest
# mismatch" (an ADD --checksum download that came back different, as a file pinned at a fixed commit did once on a
# shared runner) is tried again too, at most three times and never through the mirror: the pinned digest is still
# checked every try, and one that keeps failing may not be transient. Any other failure, such as a broken Dockerfile,
# stops at once with the command's own exit status, so it costs no waiting.
set -uo pipefail
# Each of these stops before the command runs: a missing command would pass for success, a bad delay would fail only
# after the first rate limit, and without a log no rate limit could be seen.
[ $# -gt 0 ] || { printf '%s\n' 'retry-rate-limited: usage: retry-rate-limited.sh <command> [<argument>...]' >&2; exit 2; }
delay="${RETRY_DELAY_SECONDS:-30}"
case "$delay" in
  ''|*[!0-9]*) printf '%s\n' "retry-rate-limited: RETRY_DELAY_SECONDS must be a whole number of seconds, not '$delay'" >&2; exit 2;;
esac
log=$(mktemp) || { printf '%s\n' 'retry-rate-limited: mktemp failed, so a rate limit could not be told from another failure' >&2; exit 2; }
fallback=""
mismatches=0
trap 'rm -f "$log"; if [[ -n "$fallback" ]]; then rm -f "$fallback"; fi' EXIT
for attempt in 1 2 3 4 5 6; do
  # The mirror serves rate limits only: once a download mismatched, every later try goes to the pinned registry.
  if [[ -n "$fallback" && "$mismatches" -eq 0 && $((attempt % 2)) -eq 0 ]]; then
    echo "retry-rate-limited: using digest-preserving Docker Hub mirror policy" >&2
    EXPERIMENTAL_BUILDKIT_SOURCE_POLICY="$fallback" "$@" 2>&1 | tee "$log"
    status=${PIPESTATUS[0]}
  else
    "$@" 2>&1 | tee "$log"
    status=${PIPESTATUS[0]}
  fi
  [ "$status" -eq 0 ] && exit 0
  # A mismatch decides even beside a rate limit in the same try: BuildKit runs the downloads in parallel.
  if grep -qi 'digest mismatch' "$log"; then
    # BuildKit still verifies the pinned digest on every try, so a retry never accepts other bytes. A mismatch that
    # persists may be tampering rather than a bad download, so it gets three tries and no mirror.
    mismatches=$((mismatches + 1))
    if [ "$mismatches" -eq 3 ]; then
      printf '%s\n' "retry-rate-limited: a download still did not match its pinned checksum after $mismatches tries; this may not be transient: $*" >&2
      exit "$status"
    fi
    reason="a download did not match its pinned checksum"
  # BuildKit reports a rate-limited ADD download as "invalid response status 429" (Maven Central, #251).
  elif grep -qiE 'toomanyrequests|rate exceeded|429 too many requests|invalid response status 429([^0-9]|$)' "$log"; then
    reason="rate-limited"
  else
    exit "$status"
  fi
  if [ "$attempt" -eq 6 ]; then
    printf '%s\n' "retry-rate-limited: still rate-limited after $attempt tries: $*" >&2
    exit "$status"
  fi
  if [[ "$reason" == rate-limited && -z "$fallback" && -z "${EXPERIMENTAL_BUILDKIT_SOURCE_POLICY:-}" && "${1##*/}" == docker &&
        ( "${2:-}" == build || ( "${2:-}" == buildx && "${3:-}" == build ) ) ]] &&
        grep -q 'public.ecr.aws/docker/library/' "$log"; then
    fallback=$(mktemp) || exit 2
    python3 "$(dirname "$0")/registry-fallback.py" > "$fallback" || exit 2
  fi
  wait_seconds=$((attempt * delay + RANDOM % (delay + 1)))
  printf '%s\n' "retry-rate-limited: $reason on try $attempt; trying again in $wait_seconds s" >&2
  sleep "$wait_seconds"
done
