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
for os in linux darwin windows; do
  for arch in amd64 arm64; do
    binary=deslop
    if [[ "$os" == windows ]]; then
      binary=deslop.exe
    fi
    install -m 0755 "$binaries/deslop-$os-$arch${binary#deslop}" "$work/$binary"
    archive="$output/$prefix-$os-$arch"
    (
      cd "$work"
      if [[ "$os" == windows ]]; then
        touch -t 198001010000 "$binary"
        python3 -m zipfile -c "$archive.zip" "$binary"
      else
        tar --format=ustar --mtime="@0" --owner=0 --group=0 --numeric-owner \
          -cf - "$binary" | gzip -n > "$archive.tar.gz"
      fi
    )
  done
done

(cd "$output" && sha256sum -- *.tar.gz *.zip > SHA256SUMS)
