#!/usr/bin/env bash
# Tests scripts/notice.sh against small JARs made here, with a copy of the repository's layout:
#   bash scripts/notice.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
jar_tool=${JAVA_HOME:+$JAVA_HOME/bin/}jar
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

# A copy of the script next to a NOTICE of our own, as in the repository.
mkdir -p "$work/repo/scripts"
cp "$here/notice.sh" "$work/repo/scripts/notice.sh"
cat > "$work/repo/NOTICE" <<'EOF'
Witnyx
- Jackson [com.fasterxml]
- picocli [picocli]
- Reactor Core [reactor.core, reactor.util]
EOF

# make_jar NAME FILE...: a JAR whose entries are the named files (each holds its own name).
make_jar() {
  local name=$1 file
  shift
  rm -rf "$work/content"
  mkdir -p "$work/content"
  for file in "$@"; do
    mkdir -p "$work/content/$(dirname "$file")"
    printf '%s\n' "$file" > "$work/content/$file"
  done
  (cd "$work/content" && "$jar_tool" cf "$work/$name" .)
}

# expect NAME CODE PATTERN ARGS...: runs notice.sh and checks the exit code and that the output matches PATTERN.
expect() {
  local name=$1 code=$2 pattern=$3 out actual
  shift 3
  out=$(bash "$work/repo/scripts/notice.sh" "$@" 2>&1)
  actual=$?
  if [ "$actual" = "$code" ] && printf '%s' "$out" | grep -q -E "$pattern"; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: %s /%s/\n  actual:   %s %s\n' "$code" "$pattern" "$actual" "$out"
    failures=$((failures + 1))
  fi
}

LICENSES="META-INF/NOTICE META-INF/FastDoubleParser-LICENSE META-INF/FastDoubleParser-ThirdParty-LICENSE META-INF/Schubfach-LICENSE"
# shellcheck disable=SC2086,SC2016 # $LICENSES splits on purpose; CommandLine$Help is a literal class name
make_jar good.jar com/witnyx/cli/Main.class com/fasterxml/jackson/core/JsonParser.class picocli/CommandLine.class \
  'picocli/CommandLine$Help.class' reactor/core/publisher/Mono.class reactor/util/Logger.class $LICENSES
expect 'check passes when every bundled package is named' 0 'names every bundled package \(4 package roots\)' check "$work/good.jar"

make_jar extra.jar com/witnyx/cli/Main.class picocli/CommandLine.class org/slf4j/Logger.class reactor/adapter/X.class
expect 'check names each package NOTICE leaves out' 1 'does not name the bundled package org\.slf4j' check "$work/extra.jar"
expect 'check counts reactor.adapter apart from reactor.core' 1 'does not name the bundled package reactor\.adapter' check "$work/extra.jar"

make_jar ours.jar com/witnyx/cli/Main.class META-INF/MANIFEST.MF
expect 'check refuses a JAR with only our classes' 1 'bundles no third-party package' check "$work/ours.jar"

# shellcheck disable=SC2086 # split on purpose
make_jar licensed.jar com/witnyx/cli/Main.class $LICENSES
expect 'build writes our NOTICE, the merged NOTICE and the three bundled licences' 0 'wrote' build "$work/licensed.jar" "$work/OUT"
if [ "$(grep -c -E '^(Witnyx|META-INF/NOTICE|META-INF/FastDoubleParser-LICENSE|META-INF/FastDoubleParser-ThirdParty-LICENSE|META-INF/Schubfach-LICENSE)$' "$work/OUT")" = 5 ]; then
  echo "ok   build keeps every part, in order"
else
  echo "FAIL build keeps every part, in order"
  failures=$((failures + 1))
fi

make_jar partial.jar com/witnyx/cli/Main.class META-INF/NOTICE
expect 'build refuses a JAR without the bundled licences' 1 'META-INF/FastDoubleParser-LICENSE is missing' build "$work/partial.jar" "$work/OUT2"
expect 'a wrong call prints the usage' 2 '^usage:' build "$work/partial.jar"

if [ "$failures" -gt 0 ]; then
  echo "notice.test: $failures failed"
  exit 1
fi
echo "notice.test: all passed"
