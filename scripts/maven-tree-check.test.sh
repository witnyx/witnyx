#!/usr/bin/env bash
# Tests scripts/maven-tree-check.sh with a 60-file tree signed by a throwaway key: bash scripts/maven-tree-check.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
# A short GNUPGHOME: gpg-agent's socket path is too long under macOS $TMPDIR.
GNUPGHOME=$(mktemp -d /tmp/wxgpg.XXXXXX)
export GNUPGHOME
other=$(mktemp -d /tmp/wxgpg.XXXXXX)
cleanup() {
  local home
  for home in "$GNUPGHOME" "$other"; do
    gpgconf --homedir "$home" --kill gpg-agent >/dev/null 2>&1 || true
    rm -rf "$home"
  done
  rm -rf "$work"
}
trap cleanup EXIT
failures=0
version=9.9.9

# fingerprint HOME: prints the fingerprint of the first secret key in HOME.
fingerprint() {
  GNUPGHOME=$1 gpg --batch --list-secret-keys --with-colons 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }'
}

gpg --batch --quiet --passphrase '' --quick-gen-key 'test <t@example.invalid>' ed25519 sign never 2>/dev/null
RELEASE_KEY_FPR=$(fingerprint "$GNUPGHOME")
export RELEASE_KEY_FPR
gpg --batch --armor --export "$RELEASE_KEY_FPR" > "$work/key.asc"

GNUPGHOME=$other gpg --batch --quiet --passphrase '' --quick-gen-key 'other <o@example.invalid>' ed25519 sign never 2>/dev/null
other_fpr=$(fingerprint "$other")
GNUPGHOME=$other gpg --batch --armor --export "$other_fpr" > "$work/other-key.asc"

# digest ALGORITHM FILE: the file's hex digest.
digest() {
  openssl dgst "-$1" -r "$2" | awk '{ print $1 }'
}

# tree NAME: writes the 60 files of $version into folder NAME, with real digests and signatures by the test key,
# and NAME.sums holding the CLI JAR's line of SHA256SUMS.
tree() {
  local name=$1 dir file suffix path
  dir="$work/$name"
  rm -rf "${dir:?}" && mkdir -p "$dir"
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
    path="$dir/com/witnyx/$file"
    mkdir -p "$(dirname "$path")"
    printf 'content of %s\n' "$file" > "$path"
    gpg --batch --quiet --armor --detach-sign --output "$path.asc" "$path"
    for suffix in md5 sha1 sha256 sha512; do
      digest "$suffix" "$path" > "$path.$suffix"
    done
  done
  printf '%s  witnyx-cli-%s.jar\n' "$(digest sha256 "$dir/com/witnyx/witnyx-cli/$version/witnyx-cli-$version.jar")" "$version" \
    > "$work/$name.sums"
}

# expect NAME CODE PATTERN TREE SUMS KEYFILE: runs the check; compares the exit code and greps the output for PATTERN.
expect() {
  local name=$1 code=$2 pattern=$3 dir=$4 sums=$5 key=$6 out actual
  out=$(bash "$here/maven-tree-check.sh" "$dir" "$version" "$sums" "$key" 2>&1)
  actual=$?
  if [ "$actual" = "$code" ] && printf '%s\n' "$out" | grep -q -- "$pattern"; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: %s matching %s\n  actual:   %s %s\n' "$code" "$pattern" "$actual" "$out"
    failures=$((failures + 1))
  fi
}

cli=com/witnyx/witnyx-cli/$version/witnyx-cli-$version.jar

tree good
expect 'a good tree passes' 0 'verified' "$work/good" "$work/good.sums" "$work/key.asc"

tree badsum
printf '%s\n' 0000 > "$work/badsum/com/witnyx/witnyx-core/$version/witnyx-core-$version.pom.sha256"
expect 'a wrong digest fails and is named' 1 "witnyx-core-$version.pom.sha256" "$work/badsum" "$work/badsum.sums" "$work/key.asc"

tree badmd5
printf 'x\n' >> "$work/badmd5/com/witnyx/witnyx-parent/$version/witnyx-parent-$version.pom"
expect 'a changed file fails against its checksums' 1 "witnyx-parent-$version.pom" "$work/badmd5" "$work/badmd5.sums" "$work/key.asc"

tree otherkey
GNUPGHOME=$other gpg --batch --quiet --armor --detach-sign --yes \
  --output "$work/otherkey/com/witnyx/witnyx-core/$version/witnyx-core-$version-tests.jar.asc" \
  "$work/otherkey/com/witnyx/witnyx-core/$version/witnyx-core-$version-tests.jar"
expect 'a signature from another key fails and is named' 1 "witnyx-core-$version-tests.jar.asc" \
  "$work/otherkey" "$work/otherkey.sums" "$work/key.asc"

expect 'a key file with another fingerprint fails' 1 'fingerprint' "$work/good" "$work/good.sums" "$work/other-key.asc"

tree badjar
printf '%s  witnyx-cli-%s.jar\n' "$(printf 'another' | openssl dgst -sha256 -r | awk '{ print $1 }')" "$version" > "$work/badjar.sums"
expect 'another hash on the CLI JAR line fails' 1 'SHA256SUMS' "$work/badjar" "$work/badjar.sums" "$work/key.asc"

printf '%s  witnyx-cli-%s-sources.jar\n' "$(digest sha256 "$work/good/$cli")" "$version" > "$work/nojar.sums"
expect 'SHA256SUMS without the CLI JAR line fails' 1 'SHA256SUMS' "$work/good" "$work/nojar.sums" "$work/key.asc"

tree missing
rm "$work/missing/com/witnyx/witnyx-cli/$version/witnyx-cli-$version-javadoc.jar.sha1"
expect 'a missing file fails' 1 "missing .*witnyx-cli-$version-javadoc.jar.sha1" "$work/missing" "$work/missing.sums" "$work/key.asc"

expect 'a SHA256SUMS that does not exist cannot be judged' 2 'cannot read' "$work/good" "$work/nowhere" "$work/key.asc"
expect 'a key file that does not exist cannot be judged' 2 'cannot read' "$work/good" "$work/good.sums" "$work/nowhere"

if [ "$failures" -gt 0 ]; then
  echo "maven-tree-check.test: $failures failed"
  exit 1
fi
echo "maven-tree-check.test: all passed"
