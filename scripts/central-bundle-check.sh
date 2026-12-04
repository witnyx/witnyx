#!/usr/bin/env bash
# Checks the Maven Central bundle, or a Maven tree, before it is kept or uploaded (plans M8, M10). The bundle must hold exactly: the parent
# POM; for witnyx-core and witnyx-cli the POM, the JAR, the sources JAR and the Javadoc JAR; witnyx-core's tests JAR;
# and for each of those ten files its signature (.asc) and its four checksums (.md5, .sha1, .sha256, .sha512).
#   scripts/central-bundle-check.sh ZIP|DIR VERSION
# DIR is a folder holding com/witnyx/... (the unzipped bundle, or a downloaded tree); every file under it is listed,
# so a file outside com/ is "not expected".
# Exit codes: 0 as expected, 1 a file is missing or extra, 2 the zip or folder cannot be read.
set -euo pipefail

zip=${1:?usage: central-bundle-check.sh ZIP|DIR VERSION}
version=${2:?usage: central-bundle-check.sh ZIP|DIR VERSION}

if [ -d "$zip" ]; then
  if ! listed=$(cd "$zip" && { find . -type f 2>/dev/null | sed 's|^\./||' || true; }); then
    echo "central-bundle-check: cannot read $zip" >&2
    exit 2
  fi
elif ! listed=$(unzip -Z1 "$zip" 2>/dev/null); then
  echo "central-bundle-check: cannot read $zip" >&2
  exit 2
fi

expected() {
  local file suffix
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
      echo "com/witnyx/$file$suffix"
    done
  done
}

want=$(expected | LC_ALL=C sort)
have=$(printf '%s\n' "$listed" | { grep -v '/$' || true; } | LC_ALL=C sort)
missing=$(LC_ALL=C comm -23 <(printf '%s\n' "$want") <(printf '%s\n' "$have"))
extra=$(LC_ALL=C comm -13 <(printf '%s\n' "$want") <(printf '%s\n' "$have"))

if [ -n "$missing$extra" ]; then
  [ -z "$missing" ] || printf '%s\n' "$missing" | sed 's/^/central-bundle-check: missing /' >&2
  [ -z "$extra" ] || printf '%s\n' "$extra" | sed 's/^/central-bundle-check: not expected /' >&2
  exit 1
fi
echo "central-bundle-check: $zip holds the 60 files of Witnyx $version"
