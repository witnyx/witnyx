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

# Maven Central answers GitHub's runners HTTP 429 at times: in v0.6.0's run (48676407555) the metadata got four in a
# row. scripts/maven-stand-in.java stands in for it over HTTP. Under /central/CASE/ the files that CASE's pattern
# matches get HTTP 429 to their first N requests (CASE@N); the log shows each answer. A 1 s wait instead of the
# script's 10 s keeps the test short. Needs java on the PATH; it uses no network beyond 127.0.0.1.
standin=
trap '[ -n "$standin" ] && kill "$standin" 2>/dev/null; rm -rf "$tmp"' EXIT
log=$tmp/requests
java "$here/maven-stand-in.java" "$tmp" "$tmp/port" "$log" \
  'busy@6=maven-metadata\.xml$' 'poms@1=\.pom$' 'gone@7=maven-metadata\.xml$' > "$tmp/stand-in.out" 2>&1 &
standin=$!
for _ in $(seq 100); do [ -s "$tmp/port" ] && break; sleep 0.2; done
if ! [ -s "$tmp/port" ]; then
  echo "FAIL the stand-in did not start"
  sed 's/^/  | /' "$tmp/stand-in.out"
  exit 1
fi
central=http://127.0.0.1:$(cat "$tmp/port")/central
export CENTRAL_COUNT_RETRY_DELAY=1

# answers CASE STATUS: how many times the log shows STATUS for CASE's maven-metadata.xml.
answers() { grep -c "^$2 /central/$1/com/witnyx/witnyx-parent/maven-metadata.xml$" "$log"; }
# check NAME ACTUAL EXPECTED: one more test line.
check() {
  if [ "$2" = "$3" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1"
    printf '  expected: %s\n  actual:   %s\n' "$3" "$2"
    failures=$((failures + 1))
  fi
}

run_case 'over HTTP, December has two releases' 2 0 2026-12 "$central/plain"
run_case 'six 429 answers to the metadata are waited out' 2 0 2026-12 "$central/busy"
check 'the metadata was asked for seven times' "$(answers busy 429) $(answers busy 200)" '6 1'
run_case 'a 429 answer to each POM is waited out' 2 0 2026-12 "$central/poms"
check 'each POM was asked for twice' "$(grep -c '^429 /central/poms/.*\.pom$' "$log") $(grep -c '^200 /central/poms/.*\.pom$' "$log")" '3 3'
run_case 'a seventh 429 answer fails with exit 2' '' 2 2026-12 "$central/gone"
check 'it gave up after six retries' "$(answers gone 429) $(answers gone 200)" '7 0'
check 'the error names the metadata' "$(grep -c 'maven-metadata\.xml' "$tmp/err")" 1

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
