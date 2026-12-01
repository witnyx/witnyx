#!/usr/bin/env bash
# Fails when a Linux binary needs a newer GNU C library than MAX (spec section 7, item 6; plan M3). The image's
# runtime base, distroless base-debian12, has glibc 2.36, and so has Debian 12, a common CI base.
#   scripts/check-glibc.sh BINARY [MAX]     MAX defaults to 2.36
# It reads the binary's versioned references to the C library (GLIBC_x.y) with objdump and compares the highest
# one with MAX. Exit codes: 0 within MAX, 1 above it, 2 when it cannot tell.
set -euo pipefail

binary=${1:?usage: check-glibc.sh BINARY [MAX]}
max=${2:-2.36}

if ! command -v objdump >/dev/null 2>&1; then
  echo "check-glibc: objdump is missing; install binutils" >&2
  exit 2
fi

by_version() { sort -t. -k1,1n -k2,2n -k3,3n; }

if ! dump=$(objdump -T "$binary" 2>&1); then
  echo "check-glibc: objdump cannot read $binary" >&2
  exit 2
fi
versions=$(printf '%s\n' "$dump" | { grep -o 'GLIBC_[0-9][0-9.]*' || true; } | sed 's/^GLIBC_//' | by_version | uniq)
if [ -z "$versions" ]; then
  echo "check-glibc: $binary has no GLIBC_ reference; is it a dynamically linked Linux binary?" >&2
  exit 2
fi
highest=$(printf '%s\n' "$versions" | tail -n 1)

if [ "$highest" != "$max" ] && [ "$(printf '%s\n%s\n' "$highest" "$max" | by_version | tail -n 1)" = "$highest" ]; then
  echo "check-glibc: $binary needs glibc $highest; the limit is $max" >&2
  exit 1
fi
echo "check-glibc: $binary needs glibc $highest or later (limit $max)"
