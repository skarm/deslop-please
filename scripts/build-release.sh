#!/usr/bin/env bash
set -euo pipefail

number='(0|[1-9][0-9]*)'
prerelease="($number|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
metadata='[0-9A-Za-z-]+'
version_pattern="^v$number\.$number\.$number(-$prerelease(\.$prerelease)*)?(\+$metadata(\.$metadata)*)?$"
if [[ $# != 2 || ${#1} -gt 128 || ! $1 =~ $version_pattern ]]; then
  printf 'usage: %s vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD] NEW_OUTPUT_DIRECTORY\n' "$0" >&2
  exit 2
fi

version=$1
ldflags="-X github.com/skarm/deslop-please/internal/cli.releaseVersion=$version"
source_dir=$(cd -- "$(dirname -- "$0")/.." && pwd -P)

if command -v sha256sum >/dev/null; then
  sha256=(sha256sum)
else
  sha256=(shasum -a 256)
fi

# A new directory ensures a partial build cannot replace previous artifacts.
mkdir -- "$2"
output=$(cd -- "$2" && pwd -P)
work=
published=0
cleanup() {
  local status=$?
  if (( status != 0 && published > 0 )); then
    for artifact in "${files[@]:0:published}"; do
      rm -f -- "$output/$artifact"
    done
  fi
  if [[ -n "$work" ]]; then
    rm -rf -- "$work"
  fi
  rmdir -- "$output" 2>/dev/null || :
}
trap cleanup EXIT
work=$(mktemp -d "$output/.build.XXXXXXXX")

cd -- "$source_dir"
export CGO_ENABLED=0 GOENV=off GOWORK=off GOTOOLCHAIN=local GOTELEMETRY=off GOPROXY=off
unset GOFLAGS GOEXPERIMENT
artifacts=()
for target in linux-amd64 darwin-arm64 windows-amd64; do
  os=${target%-*}
  arch=${target#*-}
  name="deslop-$target"
  if [[ $os == windows ]]; then
    name="$name.exe"
  fi
  GOOS=$os GOARCH=$arch GOAMD64=v1 GOARM64=v8.0 \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags "$ldflags" \
    -o "$work/$name" ./cmd/deslop
  artifacts+=("$name")
done

(cd -- "$work" && "${sha256[@]}" "${artifacts[@]}" > SHA256SUMS)

files=("${artifacts[@]}" SHA256SUMS)
for artifact in "${files[@]}"; do
  mv -- "$work/$artifact" "$output/$artifact"
  ((published += 1))
done
