#!/usr/bin/env bash
# Tests scripts/maven-metadata.sh: bash scripts/maven-metadata.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
failures=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; shift; printf '  %s\n' "$@"; failures=$((failures + 1)); }

expected='<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.witnyx</groupId>
  <artifactId>witnyx-cli</artifactId>
  <versioning>
    <latest>0.10.0</latest>
    <release>0.10.0</release>
    <versions>
      <version>0.2.0</version>
      <version>0.9.0</version>
      <version>0.10.0</version>
    </versions>
    <lastUpdated>20261204120000</lastUpdated>
  </versioning>
</metadata>'

out="$tmp/out"
LAST_UPDATED=20261204120000 bash "$here/maven-metadata.sh" witnyx-cli "$out" 0.10.0 0.9.0 0.2.0
rc=$?
if [ "$rc" -eq 0 ]; then pass 'a run exits 0'; else fail 'a run exits 0' "exit $rc"; fi

printf '%s\n' "$expected" > "$tmp/expected.xml"
if cmp -s "$tmp/expected.xml" "$out/maven-metadata.xml"; then
  pass 'the XML matches byte for byte, versions sorted numerically'
else
  fail 'the XML matches byte for byte' "$(diff "$tmp/expected.xml" "$out/maven-metadata.xml" 2>&1 | head -20)"
fi

check_sum() {
  local ext=$1 algo=$2 want got
  want=$(openssl dgst -r "-$algo" "$out/maven-metadata.xml" | cut -d' ' -f1)
  got=$(cat "$out/maven-metadata.xml.$ext" 2>/dev/null || echo MISSING)
  if [ "$want" = "$got" ] && [ "$(wc -l < "$out/maven-metadata.xml.$ext" | tr -d ' ')" = 0 ]; then
    pass ".$ext holds the hex digest only"
  else
    fail ".$ext holds the hex digest only" "expected: $want" "actual:   $got"
  fi
}
check_sum md5 md5
check_sum sha1 sha1
check_sum sha256 sha256
check_sum sha512 sha512

out2="$tmp/out2"
LAST_UPDATED=20261204120000 bash "$here/maven-metadata.sh" witnyx-cli "$out2" 0.2.0 0.10.0 0.9.0 0.2.0 0.10.0
n=$(grep -c '<version>0.2.0</version>' "$out2/maven-metadata.xml")
if [ "$n" = 1 ] && cmp -s "$out/maven-metadata.xml" "$out2/maven-metadata.xml"; then
  pass 'a duplicate version is listed once'
else
  fail 'a duplicate version is listed once' "count of 0.2.0: $n"
fi

out3="$tmp/out3"
bash "$here/maven-metadata.sh" witnyx-cli "$out3" 0.5.0-rc.1 >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && [ ! -e "$out3/maven-metadata.xml" ]; then
  pass 'a pre-release version exits 1 and writes nothing'
else
  fail 'a pre-release version exits 1 and writes nothing' "exit $rc"
fi

out4="$tmp/out4"
bash "$here/maven-metadata.sh" witnyx-cli "$out4" 1.0.0 01.2.3 >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && [ ! -e "$out4/maven-metadata.xml" ]; then
  pass 'one bad version among good ones writes nothing'
else
  fail 'one bad version among good ones writes nothing' "exit $rc"
fi

bash "$here/maven-metadata.sh" witnyx-cli "$tmp/out5" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 2 ]; then pass 'no versions exits 2'; else fail 'no versions exits 2' "exit $rc"; fi

bash "$here/maven-metadata.sh" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 2 ]; then pass 'no arguments exits 2'; else fail 'no arguments exits 2' "exit $rc"; fi

out6="$tmp/out6"
bash "$here/maven-metadata.sh" witnyx-cli "$out6" 1.2.3 >/dev/null 2>&1
if grep -Eq '<lastUpdated>[0-9]{14}</lastUpdated>' "$out6/maven-metadata.xml"; then
  pass 'LAST_UPDATED defaults to a 14-digit UTC time'
else
  fail 'LAST_UPDATED defaults to a 14-digit UTC time'
fi

if [ "$failures" -gt 0 ]; then
  echo "maven-metadata.test: $failures failed"
  exit 1
fi
echo "maven-metadata.test: all passed"
