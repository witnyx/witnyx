#!/usr/bin/env bash
# Uploads one checked release version to Witnyx's own Maven repository (a Cloudflare R2 bucket behind https://maven.witnyx.dev)
# through the AWS CLI's S3 API, never overwriting a file; then rewrites each artifact's maven-metadata.xml from the bucket's
# complete versions; then reads every file of this version and the 15 metadata files back through the public URL.
# Usage: maven-repo-upload.sh DIR VERSION
#   DIR      a folder holding com/witnyx/{witnyx-parent,witnyx-core,witnyx-cli}/VERSION/... (the checked tree)
#   VERSION  plain X.Y.Z
# Env: BUCKET, R2_ENDPOINT, PUBLIC_URL (required); READBACK_QUERY (optional, appended to read-back URLs as ?QUERY, e.g. to
#      get past a CDN cache); AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, optional AWS_SESSION_TOKEN (never printed).
# A version is complete exactly when its .pom exists, so the .pom (after its .asc and checksums) is the last write of a
# version; only complete versions go into maven-metadata.xml.
# Exit: 0 done; 1 a file in the bucket differs, a write is refused, a bucket call failed, or a read-back differs (the key is
#       named on stderr); 2 usage or unreadable input.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: maven-repo-upload.sh DIR VERSION" >&2
  exit 2
fi
dir=$1
version=$2
if [ -z "${BUCKET:-}" ] || [ -z "${R2_ENDPOINT:-}" ] || [ -z "${PUBLIC_URL:-}" ]; then
  echo "maven-repo-upload: BUCKET, R2_ENDPOINT and PUBLIC_URL must be set" >&2
  exit 2
fi
if ! [[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "maven-repo-upload: $version is not a plain X.Y.Z version" >&2
  exit 2
fi
[ -d "$dir" ] || { echo "maven-repo-upload: cannot read $dir" >&2; exit 2; }

here=$(cd "$(dirname "$0")" && pwd)
export AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION:-auto}
export AWS_REQUEST_CHECKSUM_CALCULATION=${AWS_REQUEST_CHECKSUM_CALCULATION:-when_required}
export AWS_RESPONSE_CHECKSUM_VALIDATION=${AWS_RESPONSE_CHECKSUM_VALIDATION:-when_required}

artifacts="witnyx-parent witnyx-core witnyx-cli"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail() { echo "maven-repo-upload: $*" >&2; exit 1; }

content_type() {
  case $1 in
    *.jar) echo application/java-archive ;;
    *.pom | *.xml) echo application/xml ;;
    *) echo text/plain ;;
  esac
}

# exists KEY: 0 there, 1 missing; any other head-object failure ends the run.
exists() {
  if aws s3api head-object --endpoint-url "$R2_ENDPOINT" --bucket "$BUCKET" --key "$1" > /dev/null 2> "$tmp/head.err"; then
    return 0
  fi
  if grep -q '(404)' "$tmp/head.err"; then
    return 1
  fi
  fail "cannot look up $1: $(tr '\n' ' ' < "$tmp/head.err")"
}

# put_new KEY FILE: conditional write; a refusal (existing or locked key) ends the run.
put_new() {
  if ! aws s3api put-object --endpoint-url "$R2_ENDPOINT" --bucket "$BUCKET" --key "$1" --body "$2" \
    --if-none-match '*' --content-type "$(content_type "$1")" \
    --cache-control 'public, max-age=31536000, immutable' > /dev/null 2> "$tmp/put.err"; then
    fail "write refused for $1: $(tr '\n' ' ' < "$tmp/put.err")"
  fi
}

# upload_file KEY FILE: write if missing, skip if identical, stop if different.
upload_file() {
  if exists "$1"; then
    aws s3api get-object --endpoint-url "$R2_ENDPOINT" --bucket "$BUCKET" --key "$1" "$tmp/existing" > /dev/null ||
      fail "cannot read $1 from the bucket"
    cmp -s "$tmp/existing" "$2" || fail "$1 is already in the bucket with different bytes. The bucket never lets a file be replaced, so finish this version by hand from the exact bundle that wrote the first files (the oldest central-bundle artifact of the tag). Otherwise the next release gets a new version number."
    echo "same     $1"
  else
    put_new "$1" "$2"
    echo "uploaded $1"
  fi
}

# 0. check the input before the first write: written files can never be replaced.
for a in $artifacts; do
  vdir="$dir/com/witnyx/$a/$version"
  [ -d "$vdir" ] || { echo "maven-repo-upload: $vdir is missing" >&2; exit 2; }
  [ -f "$vdir/$a-$version.pom" ] || { echo "maven-repo-upload: $vdir/$a-$version.pom is missing" >&2; exit 2; }
done

# 1. version files, artifact by artifact: everything else first, then the .pom's .asc and checksums, then the .pom.
for a in $artifacts; do
  vdir="$dir/com/witnyx/$a/$version"
  names=$(cd "$vdir" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)
  pom="$a-$version.pom"
  for n in $names; do
    case $n in "$pom"*) ;; *) upload_file "com/witnyx/$a/$version/$n" "$vdir/$n" ;; esac
  done
  for n in $names; do
    case $n in "$pom") ;; "$pom"*) upload_file "com/witnyx/$a/$version/$n" "$vdir/$n" ;; esac
  done
  upload_file "com/witnyx/$a/$version/$pom" "$vdir/$pom"
done

# 2. metadata from the complete versions in the bucket.
for a in $artifacts; do
  listing=$(aws s3api list-objects-v2 --endpoint-url "$R2_ENDPOINT" --bucket "$BUCKET" --prefix "com/witnyx/$a/" \
    --delimiter / --query 'CommonPrefixes[].Prefix' --output text) || fail "cannot list com/witnyx/$a/"
  versions=''
  for p in $(printf '%s' "$listing" | tr '\t' '\n'); do
    [ "$p" != None ] || continue
    v=${p#com/witnyx/"$a"/}
    v=${v%/}
    [[ "$v" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || continue
    if exists "com/witnyx/$a/$v/$a-$v.pom"; then
      versions="$versions $v"
    fi
  done
  # shellcheck disable=SC2086 # the versions are plain X.Y.Z words
  bash "$here/maven-metadata.sh" "$a" "$tmp/meta/$a" $versions
  for f in maven-metadata.xml maven-metadata.xml.md5 maven-metadata.xml.sha1 maven-metadata.xml.sha256 maven-metadata.xml.sha512; do
    aws s3api put-object --endpoint-url "$R2_ENDPOINT" --bucket "$BUCKET" --key "com/witnyx/$a/$f" \
      --body "$tmp/meta/$a/$f" --content-type "$(content_type "$f")" --cache-control 'public, max-age=300' > /dev/null ||
      fail "cannot write com/witnyx/$a/$f"
    echo "metadata com/witnyx/$a/$f"
  done
done

# 3. read everything back through the public URL.
readback() { # readback KEY LOCALFILE
  curl -fsS --max-time 60 --retry 3 "$PUBLIC_URL/$1${READBACK_QUERY:+?$READBACK_QUERY}" -o "$tmp/readback" 2> "$tmp/curl.err" ||
    fail "read-back failed for $1: $(tr '\n' ' ' < "$tmp/curl.err")"
  cmp -s "$tmp/readback" "$2" || fail "read-back of $1 differs from what was uploaded"
}
for a in $artifacts; do
  vdir="$dir/com/witnyx/$a/$version"
  for n in $(cd "$vdir" && find . -type f | sed 's|^\./||' | LC_ALL=C sort); do
    readback "com/witnyx/$a/$version/$n" "$vdir/$n"
  done
  for f in "$tmp/meta/$a"/*; do
    readback "com/witnyx/$a/${f##*/}" "$f"
  done
done
echo "maven-repo-upload: Witnyx $version uploaded and read back from $PUBLIC_URL"
