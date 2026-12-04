#!/usr/bin/env bash
# Checks a Maven tree before it is uploaded to Witnyx's own repository (plan M10). The tree must hold exactly the 60
# files of central-bundle-check.sh; each .md5, .sha1, .sha256 and .sha512 must hold its file's digest; each .asc must
# verify (gpgv) against KEYFILE, whose key must have the fingerprint in env RELEASE_KEY_FPR; and witnyx-cli-VERSION.jar
# must have the SHA-256 on its line of SHA256SUMS.
#   scripts/maven-tree-check.sh DIR VERSION SHA256SUMS KEYFILE
# DIR holds com/witnyx/... ; RELEASE_KEY_FPR defaults to the Witnyx release key, C0B2C589CE7A32BABE881CF19A1C37F0AF9464A4.
# Exit codes: 0 all checks pass, 1 a check fails (the first failing file and check are named), 2 usage or unreadable input.
set -euo pipefail

dir=${1:?usage: maven-tree-check.sh DIR VERSION SHA256SUMS KEYFILE}
version=${2:?usage: maven-tree-check.sh DIR VERSION SHA256SUMS KEYFILE}
sums=${3:?usage: maven-tree-check.sh DIR VERSION SHA256SUMS KEYFILE}
keyfile=${4:?usage: maven-tree-check.sh DIR VERSION SHA256SUMS KEYFILE}
want_fpr=$(printf '%s' "${RELEASE_KEY_FPR:-C0B2C589CE7A32BABE881CF19A1C37F0AF9464A4}" | tr '[:lower:]' '[:upper:]')
here=$(cd "$(dirname "$0")" && pwd)

fail() {
  echo "maven-tree-check: $*" >&2
  exit 1
}

[ -d "$dir" ] || { echo "maven-tree-check: cannot read $dir" >&2; exit 2; }
[ -r "$sums" ] || { echo "maven-tree-check: cannot read $sums" >&2; exit 2; }
[ -r "$keyfile" ] || { echo "maven-tree-check: cannot read $keyfile" >&2; exit 2; }

# 1. The file set.
bash "$here/central-bundle-check.sh" "$dir" "$version" >/dev/null || exit 1

# 2. The key: its primary fingerprint is the release key's.
have_fpr=$(gpg --batch --show-keys --with-colons "$keyfile" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
[ -n "$have_fpr" ] || { echo "maven-tree-check: cannot read a key from $keyfile" >&2; exit 2; }
[ "$have_fpr" = "$want_fpr" ] || fail "$keyfile has fingerprint $have_fpr, not the release key $want_fpr"

# 3. Digests and signatures.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
gpg --batch --dearmor < "$keyfile" > "$tmp/release.gpg" 2>/dev/null || { echo "maven-tree-check: cannot read a key from $keyfile" >&2; exit 2; }

count=0
while IFS= read -r file; do
  case "$file" in
    *.asc | *.md5 | *.sha1 | *.sha256 | *.sha512) continue ;;
  esac
  path="$dir/$file"
  for algorithm in md5 sha1 sha256 sha512; do
    actual=$(openssl dgst "-$algorithm" -r "$path" | awk '{ print $1 }')
    recorded=$(head -n 1 "$path.$algorithm" | awk '{ print tolower($1) }')
    [ "$actual" = "$recorded" ] || fail "$file.$algorithm: holds ${recorded:-nothing}, the file's $algorithm is $actual"
  done
  # The keyring may hold more keys and subkeys; the signature counts only when VALIDSIG's last field, the signing key's
  # primary fingerprint, is the release key's.
  status=$(gpgv --status-fd 1 --keyring "$tmp/release.gpg" "$path.asc" "$path" 2>/dev/null) \
    || fail "$file.asc: not a valid signature by the release key"
  signer=$(printf '%s\n' "$status" | awk '$2 == "VALIDSIG" { print toupper($NF); exit }')
  [ "$signer" = "$want_fpr" ] \
    || fail "$file.asc: not a valid signature by the release key"
  count=$((count + 1))
done < <(cd "$dir" && find com -type f | LC_ALL=C sort)

# 4. The CLI JAR against the release's SHA256SUMS.
jar="witnyx-cli-$version.jar"
recorded=$(awk -v name="$jar" '$2 == name || $2 == "*" name { print tolower($1); exit }' "$sums")
[ -n "$recorded" ] || fail "SHA256SUMS has no line for $jar"
actual=$(openssl dgst -sha256 -r "$dir/com/witnyx/witnyx-cli/$version/$jar" | awk '{ print $1 }')
[ "$actual" = "$recorded" ] || fail "SHA256SUMS: $jar is $actual in the tree, $recorded in SHA256SUMS"

echo "maven-tree-check: $dir holds the 60 files of Witnyx $version ($count files, checksums, signatures and the CLI JAR verified)"
