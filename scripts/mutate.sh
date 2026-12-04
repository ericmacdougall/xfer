#!/bin/bash
# Poor man's mutation check: apply a source mutation, expect the named tests to FAIL, then restore.
# usage: scripts/mutate.sh <file> <sed-expr> <package> <test-regex>
f=$1; expr=$2; pkg=$3; re=$4
cp "$f" "$f.orig"
sed -i "$expr" "$f"
if cmp -s "$f" "$f.orig"; then echo "MUTATION DID NOT APPLY: $expr"; rm "$f.orig"; exit 2; fi
if go test -count=1 -run "$re" "$pkg" >/dev/null 2>&1; then echo "SURVIVED (tests too weak): $expr"; r=1; else echo "killed: $expr"; r=0; fi
mv "$f.orig" "$f"
exit $r
