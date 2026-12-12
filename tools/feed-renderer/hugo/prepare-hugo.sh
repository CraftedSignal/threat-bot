#!/bin/sh
# Acquire modules and create a checksum-bound vendor tree. Requires Go1.27.5,
# tar, patch, and sha256sum or shasum. Run build-hugo-offline.sh separately
# under OS/build-engine network denial (for example Docker RUN --network=none).
set -eu
[ "$#" -eq 3 ] || { echo "usage: $0 SOURCE_DIR VERIFIED_SOURCE_ARCHIVE STATE_DIR" >&2; exit 2; }
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SOURCE=$1
ARCHIVE=$2
STATE=$3
GO=${GO:-go}
export GOENV=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
export GONOSUMDB= GOPRIVATE= GONOPROXY= GOFLAGS= GOEXPERIMENT=
mkdir -p "$STATE"
STATE=$(CDPATH= cd -- "$STATE" && pwd)
export GOMODCACHE="$STATE/modcache" GOCACHE="$STATE/cache" GOPATH="$STATE/gopath" TMPDIR="$STATE/tmp" GOTELEMETRYDIR="$STATE/telemetry"
mkdir -p "$GOMODCACHE" "$GOCACHE" "$GOPATH" "$TMPDIR" "$GOTELEMETRYDIR"
[ "$("$GO" env GOVERSION)" = go1.27.5 ] || { echo "exact Go1.27.5 compiler required" >&2; exit 1; }
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d ' ' -f 1; else shasum -a 256 "$1" | cut -d ' ' -f 1; fi; }
check() { [ "$(sha256 "$1")" = "$2" ] || { echo "checksum mismatch: $1" >&2; exit 1; }; }
check "$ARCHIVE" da3f2d83e68b7ca1b7b85a2413a326c3f06954c82bdc997681c50c74a27729db
check "$HERE/dependency-security.patch" bfe1e7c0af7a6d03914e9827be6c9d9ff59d5b9bd06072e391d13daffa09fb64
# SOURCE must be new: preserve all existing caller files.
mkdir "$SOURCE"
SOURCE=$(CDPATH= cd -- "$SOURCE" && pwd)
tar -xzf "$ARCHIVE" -C "$SOURCE" --strip-components=1
cd "$SOURCE"
check go.mod fdb7eac0c1d8e335ff9cfa3252602fdf6c2c05da8c7069b14b68328641424ef6
check go.sum 09aa4e4854ab3e0c43eca29703112137213d0033c9f51e8147a54eef5a580560
patch -p1 -F0 < "$HERE/dependency-security.patch"
check go.mod 2a1687c4a1eb19381535f264579c5bcf54166b3f4b3f949facff2ab50c7f7d43
check go.sum 84d38126d10c0c8a98a600b472ba208564746d1c2a929351b62e3c6f36f15d25
# Download checksum-bound canonical modules while acquisition is allowed.
# Full graph checksums are verified; tidy then restores the committed minimal lock.
"$GO" mod download all
"$GO" mod verify
"$GO" mod tidy
"$GO" mod tidy -diff
check go.mod 2a1687c4a1eb19381535f264579c5bcf54166b3f4b3f949facff2ab50c7f7d43
check go.sum 84d38126d10c0c8a98a600b472ba208564746d1c2a929351b62e3c6f36f15d25
"$GO" mod vendor
check go.mod 2a1687c4a1eb19381535f264579c5bcf54166b3f4b3f949facff2ab50c7f7d43
check go.sum 84d38126d10c0c8a98a600b472ba208564746d1c2a929351b62e3c6f36f15d25
export GOOS=linux GOARCH=amd64 GOAMD64=v1 GOFLAGS=-mod=vendor
"$GO" list -deps -f '{{.ImportPath}}' . > "$STATE/standard-imports.txt"
while IFS= read -r package; do
  case "$package" in
    *openpgp*|github.com/gohugoio/hugo/deploy|go.opentelemetry.io/*)
      echo "unexpected package in standard renderer: $package" >&2; exit 1 ;;
  esac
done < "$STATE/standard-imports.txt"
echo "Prepared verified standard Hugo vendor material: $SOURCE"
