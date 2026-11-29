#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# An existing destination stops accepted versions before any build starts.
existing="$work/existing"
mkdir -- "$existing"

check_version() {
  local version=$1 expected=$2 status=0
  bash "$here/build-release.sh" "$version" "$existing" >/dev/null 2>&1 || status=$?
  if [[ $status != "$expected" ]]; then
    printf '%s returned %s, expected %s\n' "$version" "$status" "$expected" >&2
    return 1
  fi
}

for version in v1.2.3 v1.2.3-0 v1.2.3-alpha--beta v1.2.3-01beta v1.2.3+build--metadata.01; do
  check_version "$version" 1
done
for version in 1.2.3 v01.2.3 v1.2.3-01 v1.2.3-alpha.01 v1.2.3-alpha..beta v1.2.3+; do
  check_version "$version" 2
done
printf -v long_version 'v1.2.3+%0122d' 0
check_version "$long_version" 2

# Check the cross-build arguments and publication without running compilers.
mkdir -- "$work/bin"
cat > "$work/bin/go" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ $1 == build ]]
[[ $PWD -ef "$EXPECTED_SOURCE_DIR" ]]
printf '%s/%s\n' "$GOOS" "$GOARCH" >> "$BUILD_LOG"
if [[ ${FAIL_STEP:-} == "$GOOS/$GOARCH" ]]; then
  exit 42
fi
grep -Fxq 'var releaseVersion string' internal/cli/release.go
ldflags=
while [[ $1 != -o ]]; do
  if [[ $1 == -ldflags ]]; then
    ldflags=$2
    shift
  fi
  shift
done
[[ $ldflags == "-X github.com/skarm/deslop-please/internal/cli.releaseVersion=$EXPECTED_RELEASE_VERSION" ]]
printf 'test artifact %s\n' "$EXPECTED_RELEASE_VERSION" > "$2"
EOF
chmod +x "$work/bin/go"
cat > "$work/bin/mv" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
destination=${*: -1}
if [[ ${FAIL_STEP:-} == publication && $destination == */deslop-darwin-arm64 && $destination != */.build.*/* ]]; then
  exit 42
fi
exec /bin/mv "$@"
EOF
chmod +x "$work/bin/mv"
checkout="$work/checkout"
mkdir -p -- "$checkout/scripts" "$checkout/cmd" "$checkout/internal/cli"
cp -- "$here/build-release.sh" "$checkout/scripts/"
cp -- "$here/../go.mod" "$here/../go.sum" "$checkout/"
cp -- "$here/../internal/cli/release.go" "$checkout/internal/cli/"
version=v1.2.3-alpha.2+build.01

run_builder() {
  PATH="$work/bin:$PATH" EXPECTED_SOURCE_DIR="$checkout" EXPECTED_RELEASE_VERSION="$version" \
    BUILD_LOG="$work/targets" bash "$checkout/scripts/build-release.sh" "$version" "$1"
}

destination="$work/retry output"
for step in darwin/arm64 publication; do
  status=0
  FAIL_STEP="$step" run_builder "$destination" || status=$?
  [[ $status == 42 ]]
  if [[ -e "$destination" ]]; then
    printf 'Release left a destination after failure in %s\n' "$step" >&2
    exit 1
  fi
done
: > "$work/targets"
run_builder "$destination"
diff -u <(printf '%s\n' linux/amd64 darwin/arm64 windows/amd64) "$work/targets"
cmp -- "$here/../internal/cli/release.go" "$checkout/internal/cli/release.go"

cd -- "$destination"
files=(*)
[[ ${#files[@]} -eq 4 ]]
checksum=(sha256sum)
if ! command -v sha256sum >/dev/null; then
  checksum=(shasum -a 256)
fi
"${checksum[@]}" -c SHA256SUMS
