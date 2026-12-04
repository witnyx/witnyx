#!/usr/bin/env bash
# Tests scripts/central-month-count.sh: bash scripts/central-month-count.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
failures=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

dir=$tmp/com/witnyx/witnyx-parent
mkdir -p "$dir"
cat > "$dir/maven-metadata.xml" <<'XML'
<metadata>
  <groupId>com.witnyx</groupId>
  <artifactId>witnyx-parent</artifactId>
  <versioning>
    <versions>
      <version>0.1.0</version>
      <version>0.2.0</version>
      <version>0.3.0</version>
    </versions>
  </versioning>
</metadata>
XML
mkpom() {
  mkdir -p "$dir/$1"
  : > "$dir/$1/witnyx-parent-$1.pom"
  TZ=UTC0 touch -t "$2" "$dir/$1/witnyx-parent-$1.pom"
}
mkpom 0.1.0 202611302359.59
mkpom 0.2.0 202612010000.00
mkpom 0.3.0 202612041540.49

# run_case NAME EXPECTED_STDOUT EXPECTED_EXIT [MONTH] [BASE]: compares stdout and exit code; stderr lands in $tmp/err.
run_case() {
  local name=$1 expected=$2 code=$3 month=$4 base=${5:-file://$tmp} actual rc
  actual=$(MONTH=$month bash "$here/central-month-count.sh" "$base" 2> "$tmp/err")
  rc=$?
  if [ "$actual" = "$expected" ] && [ "$rc" -eq "$code" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: %s (exit %s)\n  actual:   %s (exit %s)\n' "$expected" "$code" "$actual" "$rc"
    failures=$((failures + 1))
  fi
}

run_case 'December has two releases' 2 0 2026-12
run_case 'November has one release (last second of the month)' 1 0 2026-11
run_case 'a month with none prints 0' 0 0 2027-01

# A version in the metadata without a POM: exit 2 and stderr names it.
rm "$dir/0.2.0/witnyx-parent-0.2.0.pom"
run_case 'a missing POM fails with exit 2' '' 2 2026-12
if grep -q '0\.2\.0' "$tmp/err"; then
  echo "ok   the error names the version"
else
  echo "FAIL the error names the version"
  printf '  stderr: %s\n' "$(cat "$tmp/err")"
  failures=$((failures + 1))
fi

rm "$dir/maven-metadata.xml"
run_case 'missing metadata fails with exit 2' '' 2 2026-12

if [ "$failures" -gt 0 ]; then
  echo "central-month-count.test: $failures failed"
  exit 1
fi
echo "central-month-count.test: all passed"
