#!/bin/bash
# Build every command without cgo. Only the client and daemon are distributed.
# --check uses the same build path but never changes release-out/.
set -euo pipefail
cd "$(dirname "$0")/.."
if (( $# > 0 )) && [[ $# != 1 || "$1" != --check ]]; then
  echo "usage: scripts/build-all.sh [--check]" >&2
  exit 2
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
out="$work/release"
mkdir "$out"
export CGO_ENABLED=0
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${t%/*}; arch=${t#*/}; ext=""
  if [[ "$os" == windows ]]; then ext=.exe; fi
  dir="$work/$os-$arch"
  mkdir "$dir"
  GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -buildid=" -o "$dir/" ./cmd/...
  for c in xfer xferd mockcloud; do
    binary="$dir/$c$ext"
    go version -m "$binary" > "$work/buildinfo"
    for setting in CGO_ENABLED=0 GOOS="$os" GOARCH="$arch"; do
      if ! grep -Fqx $'\tbuild\t'"$setting" "$work/buildinfo"; then
        echo "$t $c: missing $setting" >&2
        exit 1
      fi
    done
    echo "$t $c CGO_ENABLED=0"
    if [[ "$c" != mockcloud ]]; then
      mv "$binary" "$out/$c-$os-$arch$ext"
    fi
  done
done
(
  cd "$out"
  if command -v sha256sum >/dev/null; then
    sha256sum xfer-* xferd-* > SHA256SUMS
    sha256sum -c SHA256SUMS
  else
    shasum -a 256 xfer-* xferd-* > SHA256SUMS
    shasum -a 256 -c SHA256SUMS
  fi
)
if (( $# == 0 )); then
  rm -rf release-out
  mv "$out" release-out
  ls -l release-out
fi
