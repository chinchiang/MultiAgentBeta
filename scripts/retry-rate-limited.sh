#!/bin/bash
# Run a command, and run it again when a registry rate-limited it: shared CI runners get "toomanyrequests: Rate
# exceeded" from ECR Public, 429 from Docker Hub, and "invalid response status 429" for an ADD download from Maven
# Central at times, which fails a job before any test runs.
#   bash scripts/retry-rate-limited.sh docker build ...
# Up to 6 tries, waiting RETRY_DELAY_SECONDS (default 30) times the try number in between. A BuildKit "digest
# mismatch" (an ADD --checksum download that came back different, as a file pinned at a fixed commit did once on a
# shared runner) is tried again too, at most three times and never through the mirror: the pinned digest is still
# checked every try, and one that keeps failing may not be transient. Each mismatched URL is fetched once more with curl
# and what came back (HTTP status, Content-Type, size, SHA-256, CDN headers, its first bytes) is logged. Any other
# failure, such as a broken Dockerfile, stops at once with the command's own exit status, so it costs no waiting.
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
fetched_dir=""
trap 'rm -f "$log"; if [[ -n "$fallback" ]]; then rm -f "$fallback"; fi; if [[ -n "$fetched_dir" ]]; then rm -rf "$fetched_dir"; fi' EXIT
# Standard input as printable ASCII, each other byte (a line break too) replaced with $1.
printable() { LC_ALL=C tr -c '[:print:]' "$1"; }
# The value of header $2 in the headers file $1 curl saved (after redirects, the final response's), as one line.
header() { grep -i "^$2:" "$1" | tail -n 1 | cut -d ':' -f 2- | LC_ALL=C tr -d '\r\n' | printable ' ' | sed 's/^ *//'; }
# Fetch each download that did not match once more and log what came back (#336: two Maven Central jars got one and
# the same wrong digest three tries running, and nothing showed what those bytes were). BuildKit names only the
# digests on the mismatch line, so the URLs come from every http(s) ADD step that pinned the same digest, the first
# word after its options; letter case does not matter, as it does not for telling a mismatch. Only logs: no mismatch
# with two sha256 digests, a digest with no such step, a fetch that fails, a missing curl and a failed mktemp -d each
# say so in one line, and none changes the number of tries or the exit status. The waits between tries are unchanged
# too, though each fetch, at most 30 seconds, comes before them.
fetch_mismatched() {
  local mismatch_pattern='digest mismatch sha256:[0-9a-f]{64}: sha256:[0-9a-f]{64}' pinned_digests pinned urls url code type size sum name value line
  command -v curl >/dev/null || { printf '%s\n' 'retry-rate-limited: curl not found, so the mismatched download was not fetched again' >&2; return; }
  pinned_digests=$(grep -oiE "$mismatch_pattern" "$log" | grep -oiE '[0-9a-f]{64}$' | tr 'A-F' 'a-f' | sort -u)
  if [[ -z "$pinned_digests" ]]; then
    printf '%s\n' 'retry-rate-limited: no digest mismatch names two sha256 digests, so nothing was fetched again' >&2
    return
  fi
  if [[ -z "$fetched_dir" ]]; then
    fetched_dir=$(mktemp -d 2>/dev/null) ||
      { fetched_dir=""; printf '%s\n' 'retry-rate-limited: mktemp -d failed, so the mismatched download was not fetched again' >&2; return; }
  fi
  for pinned in $pinned_digests; do
    urls=$(grep -oiE "ADD( --[^[:space:]]+)* --checksum=sha256:$pinned( --[^[:space:]]+)* https?://[^[:space:]]+" "$log" |
           grep -oE '[^[:space:]]+$' | sort -u)
    if [[ -z "$urls" ]]; then
      printf '%s\n' "retry-rate-limited: no http(s) ADD step pins sha256:$pinned, so it was not fetched again" >&2
      continue
    fi
    # Read line by line, as an unquoted $urls would expand a URL's * or ? against the working directory; --globoff keeps
    # curl from reading {a,b} or [1-2] in it as patterns of its own.
    while IFS= read -r url; do
      if ! code=$(curl -sS -L --globoff --max-time 30 --max-filesize 67108864 -D "$fetched_dir/headers" -o "$fetched_dir/body" \
                       -w '%{http_code}' "$url" 2>"$fetched_dir/error"); then
        printf '%s\n' "retry-rate-limited: could not fetch $url again: $(printable ' ' < "$fetched_dir/error")" >&2
        continue
      fi
      type=$(header "$fetched_dir/headers" Content-Type)
      size=$(wc -c < "$fetched_dir/body" | tr -d ' ')
      sum=$(sha256sum < "$fetched_dir/body" | cut -d ' ' -f 1)
      line="retry-rate-limited: fetched $url again: HTTP $code, ${type:-no Content-Type}, $size bytes, sha256 $sum"
      # Which CDN node and cache answered: Cloudflare's headers (Maven Central since 2026) and Fastly's.
      for name in Server CF-Ray CF-Cache-Status Age X-Served-By X-Cache; do
        value=$(header "$fetched_dir/headers" "$name")
        if [[ -n "$value" ]]; then line="$line, $name: $value"; fi
      done
      printf '%s\n' "$line" >&2
      printf '%s\n' "retry-rate-limited: it began: $(head -c 512 "$fetched_dir/body" | printable '.')" >&2
    done <<< "$urls"
  done
}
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
    fetch_mismatched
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
