#!/usr/bin/env bash
# Tests scripts/check-glibc.sh with a stand-in objdump: bash scripts/check-glibc.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
failures=0

# fake_objdump LINES: an objdump that prints LINES for any binary.
fake_objdump() {
  printf '#!/bin/sh\ncat <<'"'"'EOF'"'"'\n%s\nEOF\n' "$1" > "$work/bin/objdump"
  chmod +x "$work/bin/objdump"
}

# expect NAME CODE MESSAGE MAX: runs the check on a dummy binary and compares the exit code and the output.
expect() {
  local name=$1 code=$2 message=$3 max=$4 out actual
  out=$(PATH="$work/bin:$PATH" bash "$here/check-glibc.sh" "$work/witnyx" "$max" 2>&1)
  actual=$?
  if [ "$actual" = "$code" ] && [ "$out" = "$message" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: %s %s\n  actual:   %s %s\n' "$code" "$message" "$actual" "$out"
    failures=$((failures + 1))
  fi
}

touch "$work/witnyx"
fake_objdump "0000000000000000      DF *UND*	0000000000000000 (GLIBC_2.34) __libc_start_main
0000000000000000      DF *UND*	0000000000000000  GLIBC_2.2.5 memcpy
0000000000000000      DF *UND*	0000000000000000 (GLIBC_2.17) clock_gettime
0000000000000000      DF *UND*	0000000000000000 (GLIBC_PRIVATE) __libc_x"
expect 'a binary below the limit passes' 0 "check-glibc: $work/witnyx needs glibc 2.34 or later (limit 2.36)" 2.36
expect 'a binary at the limit passes' 0 "check-glibc: $work/witnyx needs glibc 2.34 or later (limit 2.34)" 2.34
expect 'a binary above the limit fails' 1 "check-glibc: $work/witnyx needs glibc 2.34; the limit is 2.33" 2.33
fake_objdump "0000000000000000      DF *UND*	0000000000000000 (GLIBC_2.4) a
0000000000000000      DF *UND*	0000000000000000 (GLIBC_2.38) b
0000000000000000      DF *UND*	0000000000000000 (GLIBC_2.10) c"
expect 'versions compare as numbers, not text' 1 "check-glibc: $work/witnyx needs glibc 2.38; the limit is 2.36" 2.36
fake_objdump "0000000000000000      DF *UND*	0000000000000000  _dyld_stub_binder"
expect 'a binary with no glibc reference cannot be judged' 2 \
  "check-glibc: $work/witnyx has no GLIBC_ reference; is it a dynamically linked Linux binary?" 2.36

if [ "$failures" -gt 0 ]; then
  echo "check-glibc.test: $failures failed"
  exit 1
fi
echo "check-glibc.test: all passed"
