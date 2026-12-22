#!/bin/sh
# Build only from the verified module cache. Keep all version and path metadata reproducible.
set -eu
case "$1" in
  osv)
    main=github.com/google/osv-scanner/v2
    set -- "$main/cmd/osv-scanner" "" "-X $main/internal/version.OSVVersion=2.8.0+vibeaudit.1 -X $main/cmd/osv-scanner/internal/cmd.commit=5c1b03db0f3b2748c69987dccbe5b360ed0135f7"
    ;;
  gitleaks)
    main=github.com/zricethezav/gitleaks/v8
    set -- "$main" "" "-X $main/version.Version=8.30.1+vibeaudit.1"
    ;;
  *) exit 2 ;;
esac
export GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 GOWORK=off GOENV=off
test "$(go env GOVERSION)" = go1.27.5
go mod verify
go build -mod=readonly -buildvcs=false -trimpath -tags="$2" -ldflags="-s -w -buildid= $3" -o scanner "$1"
go version -m scanner > compiled
awk '$1 == "mod" || $1 == "dep" {print $2, $3, $4}' compiled | diff -u modules.lock -
cmp LICENSE "$(go list -m -f '{{.Dir}}' "$main")/LICENSE"
arch=$(go env GOARCH)
awk -v file="scanner-$arch" '$2 == file {print $1 "  scanner"}' SHA256SUMS | sha256sum --strict -c -
