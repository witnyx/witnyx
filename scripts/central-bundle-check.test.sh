#!/usr/bin/env bash
# Tests scripts/central-bundle-check.sh (zips and folders) with bundles made of empty files: bash scripts/central-bundle-check.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

# bundle NAME VERSION [DROP] [ADD]: writes the 60 files of VERSION into folder $work/dir/NAME and zips them into
# $work/NAME.zip (a different name: unzip would find NAME.zip for NAME), without DROP and with ADD.
bundle() {
  local name=$1 version=$2 drop=${3:-} add=${4:-} file suffix
  rm -rf "${work:?}/dir/${name:?}" && mkdir -p "$work/dir/$name"
  for file in \
    "witnyx-parent/$version/witnyx-parent-$version.pom" \
    "witnyx-core/$version/witnyx-core-$version.pom" \
    "witnyx-core/$version/witnyx-core-$version.jar" \
    "witnyx-core/$version/witnyx-core-$version-sources.jar" \
    "witnyx-core/$version/witnyx-core-$version-javadoc.jar" \
    "witnyx-core/$version/witnyx-core-$version-tests.jar" \
    "witnyx-cli/$version/witnyx-cli-$version.pom" \
    "witnyx-cli/$version/witnyx-cli-$version.jar" \
    "witnyx-cli/$version/witnyx-cli-$version-sources.jar" \
    "witnyx-cli/$version/witnyx-cli-$version-javadoc.jar"; do
    for suffix in '' .asc .md5 .sha1 .sha256 .sha512; do
      mkdir -p "$work/dir/$name/com/witnyx/$(dirname "$file")"
      : > "$work/dir/$name/com/witnyx/$file$suffix"
    done
  done
  [ -z "$drop" ] || rm "$work/dir/$name/$drop"
  [ -z "$add" ] || : > "$work/dir/$name/$add"
  (cd "$work/dir/$name" && zip -qr "../../$name.zip" com)
}

# expect NAME CODE MESSAGE ZIP VERSION: runs the check and compares the exit code and the output.
expect() {
  local name=$1 code=$2 message=$3 zip=$4 version=$5 out actual
  out=$(bash "$here/central-bundle-check.sh" "$zip" "$version" 2>&1)
  actual=$?
  if [ "$actual" = "$code" ] && [ "$out" = "$message" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: %s %s\n  actual:   %s %s\n' "$code" "$message" "$actual" "$out"
    failures=$((failures + 1))
  fi
}

bundle complete 0.1.0
expect 'a complete bundle passes' 0 "central-bundle-check: $work/complete.zip holds the 60 files of Witnyx 0.1.0" \
  "$work/complete.zip" 0.1.0
bundle unsigned 0.1.0 com/witnyx/witnyx-cli/0.1.0/witnyx-cli-0.1.0.jar.asc
expect 'a missing signature fails' 1 \
  'central-bundle-check: missing com/witnyx/witnyx-cli/0.1.0/witnyx-cli-0.1.0.jar.asc' "$work/unsigned.zip" 0.1.0
bundle sbom 0.1.0 '' com/witnyx/witnyx-cli/0.1.0/witnyx-cli-0.1.0-cyclonedx.json
expect 'an extra file fails' 1 \
  'central-bundle-check: not expected com/witnyx/witnyx-cli/0.1.0/witnyx-cli-0.1.0-cyclonedx.json' "$work/sbom.zip" 0.1.0
out=$(bash "$here/central-bundle-check.sh" "$work/complete.zip" 0.2.0 2>&1)
code=$?
if [ "$code" = 1 ] && [ "$(printf '%s\n' "$out" | grep -c '^central-bundle-check: missing com/witnyx/[a-z-]*/0\.2\.0/')" = 60 ] \
  && [ "$(printf '%s\n' "$out" | grep -c '^central-bundle-check: not expected com/witnyx/[a-z-]*/0\.1\.0/')" = 60 ]; then
  echo "ok   another version fails: 60 missing, 60 not expected"
else
  echo "FAIL another version fails"
  printf '  exit %s, output:\n%s\n' "$code" "$out" | head -n 5
  failures=$((failures + 1))
fi
printf 'not a zip' > "$work/broken.zip"
expect 'an unreadable zip cannot be judged' 2 "central-bundle-check: cannot read $work/broken.zip" "$work/broken.zip" 0.1.0

# The same cases on the folders the zips were made from.
expect 'a complete folder passes' 0 "central-bundle-check: $work/dir/complete holds the 60 files of Witnyx 0.1.0" \
  "$work/dir/complete" 0.1.0
expect 'a folder with a missing signature fails' 1 \
  'central-bundle-check: missing com/witnyx/witnyx-cli/0.1.0/witnyx-cli-0.1.0.jar.asc' "$work/dir/unsigned" 0.1.0
expect 'a folder with an extra file fails' 1 \
  'central-bundle-check: not expected com/witnyx/witnyx-cli/0.1.0/witnyx-cli-0.1.0-cyclonedx.json' "$work/dir/sbom" 0.1.0
: > "$work/dir/complete/SHA256SUMS"
expect 'a folder with a file outside com/ fails' 1 'central-bundle-check: not expected SHA256SUMS' "$work/dir/complete" 0.1.0
rm "$work/dir/complete/SHA256SUMS"
expect 'a folder that does not exist cannot be judged' 2 "central-bundle-check: cannot read $work/nowhere" \
  "$work/nowhere" 0.1.0

if [ "$failures" -gt 0 ]; then
  echo "central-bundle-check.test: $failures failed"
  exit 1
fi
echo "central-bundle-check.test: all passed"
