#!/usr/bin/env bash
# Writes maven-metadata.xml for one artifact of Witnyx's own Maven repository (maven.witnyx.dev), plus its four
# checksum files (.md5 .sha1 .sha256 .sha512, each holding only the lowercase hex digest, no newline).
# Usage: maven-metadata.sh ARTIFACT_ID OUT_DIR VERSION...
#   ARTIFACT_ID  an artifact of group com.witnyx, e.g. witnyx-cli
#   OUT_DIR      where the files go (created if missing)
#   VERSION...   every complete version in the bucket, in any order; plain X.Y.Z only; duplicates count once
# Env: LAST_UPDATED (yyyyMMddHHmmss, default the current time in UTC).
# Exit: 0 written; 1 a version is not plain X.Y.Z (nothing written); 2 usage (missing arguments or no versions).
# The layout is Maven Central's own: versions sorted numerically, latest and release both the highest version.
set -euo pipefail

if [ "$#" -lt 3 ]; then
  echo "usage: maven-metadata.sh ARTIFACT_ID OUT_DIR VERSION..." >&2
  exit 2
fi
artifact=$1
out_dir=$2
shift 2

plain='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
for v in "$@"; do
  if ! [[ "$v" =~ $plain ]]; then
    echo "maven-metadata: $v is not a plain X.Y.Z version" >&2
    exit 1
  fi
done

last_updated=${LAST_UPDATED:-$(date -u +%Y%m%d%H%M%S)}

sorted=$(printf '%s\n' "$@" | sort -t. -k1,1n -k2,2n -k3,3n -u)
latest=$(printf '%s\n' "$sorted" | tail -n 1)

mkdir -p "$out_dir"
xml="$out_dir/maven-metadata.xml"
{
  cat <<HEAD
<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.witnyx</groupId>
  <artifactId>$artifact</artifactId>
  <versioning>
    <latest>$latest</latest>
    <release>$latest</release>
    <versions>
HEAD
  printf '%s\n' "$sorted" | while IFS= read -r v; do
    echo "      <version>$v</version>"
  done
  cat <<TAIL
    </versions>
    <lastUpdated>$last_updated</lastUpdated>
  </versioning>
</metadata>
TAIL
} > "$xml"

for algo in md5 sha1 sha256 sha512; do
  openssl dgst -r "-$algo" "$xml" | cut -d' ' -f1 | tr -d '\n' > "$xml.$algo"
done
