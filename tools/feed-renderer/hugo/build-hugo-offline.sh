#!/bin/sh
# Caller MUST enforce network denial (e.g. Docker RUN --network=none).
# This script additionally disables Go proxy/sumdb/toolchain downloads.
set -eu
[ "$#" -ge 3 ] && [ "$#" -le 6 ] || { echo "usage: $0 SOURCE_DIR OUTPUT STATE_DIR [release|audit] [GOOS] [GOARCH]" >&2; exit 2; }
SOURCE=$(CDPATH= cd -- "$1" && pwd)
OUTPUT=$2
STATE=$3
KIND=${4:-release}
GOOS=${5:-linux}
GOARCH=${6:-amd64}
GO=${GO:-go}
case "$KIND" in release|audit) ;; *) echo 'kind must be release or audit' >&2; exit 2;; esac
case "$GOOS/$GOARCH" in linux/amd64|darwin/arm64) ;; *) echo 'supported proof targets: linux/amd64 or darwin/arm64' >&2; exit 2;; esac
mkdir -p "$STATE" "$(dirname "$OUTPUT")"
STATE=$(CDPATH= cd -- "$STATE" && pwd)
OUTPUT=$(CDPATH= cd -- "$(dirname "$OUTPUT")" && pwd)/$(basename "$OUTPUT")
export GOENV=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
export GOPROXY=off GOSUMDB=off GONOSUMDB= GOPRIVATE= GONOPROXY=
export GOFLAGS=-mod=vendor GOEXPERIMENT= GOAMD64=v1 GOARM64=v8.0 GOOS GOARCH
export GOMODCACHE="$STATE/modcache" GOCACHE="$STATE/cache" GOPATH="$STATE/gopath" TMPDIR="$STATE/tmp" GOTELEMETRYDIR="$STATE/telemetry"
mkdir -p "$GOMODCACHE" "$GOCACHE" "$GOPATH" "$TMPDIR" "$GOTELEMETRYDIR"
[ "$("$GO" env GOVERSION)" = go1.27.5 ] || { echo "exact Go1.27.5 compiler required" >&2; exit 1; }
LDFLAGS='-X github.com/gohugoio/hugo/common/hugo.vendorInfo=craftedsignal-secure-source-42c26b4d674f'
if [ "$KIND" = release ]; then LDFLAGS="-s -w $LDFLAGS"; fi
cd "$SOURCE"
"$GO" build -mod=vendor -trimpath -buildvcs=false -ldflags="$LDFLAGS" -o "$OUTPUT" .
"$GO" version -m "$OUTPUT"
