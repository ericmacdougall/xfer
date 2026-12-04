#!/bin/bash
# Cross-compile for linux, darwin and windows (go build only; runtime tests run on Linux). Produces dist-notes/ SHA256SUMS.
set -euo pipefail
cd "$(dirname "$0")/.."
out=release-out
rm -rf "$out"; mkdir -p "$out"
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${t%/*}; arch=${t#*/}; ext=""; [ "$os" = windows ] && ext=".exe"
  for c in xferd xfer; do
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -buildid=" -o "$out/$c-$os-$arch$ext" ./cmd/$c
  done
done
(cd "$out" && sha256sum * > SHA256SUMS)
ls -l "$out"
