#!/usr/bin/env bash
# The licence notices that ship with Witnyx (spec section 7, item 1; plan M3).
#   scripts/notice.sh check JAR       fails when a Java package the JAR bundles is not named in NOTICE
#   scripts/notice.sh build JAR OUT   writes the NOTICE that ships beside the binaries and in the image: this
#                                     repository's NOTICE, then the JAR's merged META-INF/NOTICE (the Apache-licensed
#                                     parts' own notices), then the licence files jackson-core bundles for the code
#                                     it embeds (FastDoubleParser and Schubfach)
# It needs the JDK's jar tool ($JAVA_HOME/bin/jar, or jar on the PATH).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
notice="$root/NOTICE"
jar_tool=${JAVA_HOME:+$JAVA_HOME/bin/}jar
embedded="META-INF/FastDoubleParser-LICENSE META-INF/FastDoubleParser-ThirdParty-LICENSE META-INF/Schubfach-LICENSE"

usage() {
  echo "usage: notice.sh check JAR | notice.sh build JAR OUT" >&2
  exit 2
}

absolute() { (cd "$(dirname "$1")" && printf '%s/%s\n' "$(pwd)" "$(basename "$1")"); }

# The bundled packages, by their first two name parts (one for a top-level package such as picocli), without ours.
package_roots() {
  "$jar_tool" tf "$1" | { grep '\.class$' || true; } | { grep -v -e '^META-INF/' -e '^com/witnyx/' || true; } \
    | awk -F/ '{ if (NF > 2) print $1 "." $2; else print $1 }' | sort -u
}

check() {
  local jar=$1 missing=0 roots root
  roots=$(package_roots "$jar")
  if [ -z "$roots" ]; then
    echo "notice: $jar bundles no third-party package; is it the shaded JAR?" >&2
    exit 1
  fi
  for root in $roots; do
    if ! grep -q -E "(^|[^A-Za-z0-9_.])${root//./\\.}([^A-Za-z0-9_]|$)" "$notice"; then
      echo "notice: NOTICE does not name the bundled package $root" >&2
      missing=$((missing + 1))
    fi
  done
  if [ "$missing" -gt 0 ]; then exit 1; fi
  echo "notice: NOTICE names every bundled package ($(printf '%s\n' "$roots" | wc -l | tr -d ' ') package roots)"
}

build() {
  local jar out tmp file
  jar=$(absolute "$1")
  out=$2
  tmp=$(mktemp -d)
  # shellcheck disable=SC2064 # expand now: tmp is local
  trap "rm -rf '$tmp'" EXIT
  # shellcheck disable=SC2086 # the list is split on purpose
  (cd "$tmp" && "$jar_tool" xf "$jar" META-INF/NOTICE $embedded)
  for file in META-INF/NOTICE $embedded; do
    if [ ! -s "$tmp/$file" ]; then
      echo "notice: $file is missing from $jar" >&2
      exit 1
    fi
  done
  {
    cat "$notice"
    printf '\n==== The NOTICE files of the Apache-licensed parts, merged (from the JAR'"'"'s META-INF/NOTICE) ====\n\n'
    cat "$tmp/META-INF/NOTICE"
    for file in $embedded; do
      printf '\n==== %s (bundled in jackson-core) ====\n\n' "${file#META-INF/}"
      cat "$tmp/$file"
    done
  } > "$out"
  echo "notice: wrote $out"
}

case "${1:-}" in
  check) [ $# -eq 2 ] || usage; check "$2" ;;
  build) [ $# -eq 3 ] || usage; build "$2" "$3" ;;
  *) usage ;;
esac
