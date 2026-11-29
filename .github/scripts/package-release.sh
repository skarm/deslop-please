#!/usr/bin/env bash
set -euo pipefail

prefix=$1
binaries=$2
output=$3
export LC_ALL=C TZ=UTC

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -- "$output"

output=$(cd "$output" && pwd -P)
for target in linux-amd64 darwin-arm64 windows-amd64; do
  binary=deslop
  if [[ "$target" == windows-* ]]; then
    binary=deslop.exe
  fi
  install -m 0755 "$binaries/deslop-$target${binary#deslop}" "$work/$binary"
  archive="$output/$prefix-$target"
  (
    cd "$work"
    if [[ "$target" == windows-* ]]; then
      touch -t 198001010000 "$binary"
      python3 -m zipfile -c "$archive.zip" "$binary"
    else
      tar --format=ustar --mtime="@0" --owner=0 --group=0 --numeric-owner \
        -cf - "$binary" | gzip -n > "$archive.tar.gz"
    fi
  )
done

(cd "$output" && sha256sum -- *.tar.gz *.zip > SHA256SUMS)
