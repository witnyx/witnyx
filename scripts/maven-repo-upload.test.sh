#!/usr/bin/env bash
# Tests scripts/maven-repo-upload.sh with a fake `aws` and file:// read-back: bash scripts/maven-repo-upload.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
failures=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/bin"
cat > "$work/bin/aws" <<'FAKE'
#!/usr/bin/env bash
# Fake aws: only the five s3api calls of maven-repo-upload.sh, against $FAKE_BUCKET, mirrored to $FAKE_PUBLIC.
[ "$1" = s3api ] || { echo "fake aws: unexpected $*" >&2; exit 90; }
cmd=$2
shift 2
bucket='' key='' body='' ctype='' cache='' inm='' prefix='' out='' endpoint=''
while [ "$#" -gt 0 ]; do
  case $1 in
    --endpoint-url) endpoint=$2; shift 2 ;;
    --bucket) bucket=$2; shift 2 ;;
    --key) key=$2; shift 2 ;;
    --body) body=$2; shift 2 ;;
    --content-type) ctype=$2; shift 2 ;;
    --cache-control) cache=$2; shift 2 ;;
    --if-none-match) inm=$2; shift 2 ;;
    --prefix) prefix=$2; shift 2 ;;
    --delimiter | --query | --output) shift 2 ;;
    *) out=$1; shift ;;
  esac
done
[ -n "$endpoint" ] || { echo "fake aws: no --endpoint-url" >&2; exit 91; }
[ "$bucket" = "$BUCKET" ] || { echo "fake aws: wrong bucket $bucket" >&2; exit 92; }
case $cmd in
  head-object)
    if [ "$key" = "${FAKE_HEAD_ERROR_KEY:-}" ]; then
      echo "An error occurred (403) when calling the HeadObject operation: Forbidden" >&2
      exit 254
    fi
    if [ -f "$FAKE_BUCKET/$key" ] && [ "$key" != "${FAKE_LIE_MISSING_KEY:-}" ]; then echo '{}'; exit 0; fi
    echo "An error occurred (404) when calling the HeadObject operation: Not Found" >&2
    exit 254
    ;;
  get-object)
    [ -f "$FAKE_BUCKET/$key" ] || { echo "An error occurred (NoSuchKey)" >&2; exit 254; }
    cp "$FAKE_BUCKET/$key" "$out"
    echo '{}'
    ;;
  put-object)
    if [ -n "$inm" ] && [ -f "$FAKE_BUCKET/$key" ]; then
      echo "An error occurred (PreconditionFailed) when calling the PutObject operation" >&2
      exit 254
    fi
    mkdir -p "$(dirname "$FAKE_BUCKET/$key")" "$(dirname "$FAKE_PUBLIC/$key")"
    cp "$body" "$FAKE_BUCKET/$key"
    if [ "$key" = "${FAKE_CORRUPT_KEY:-}" ]; then printf corrupted > "$FAKE_PUBLIC/$key"; else cp "$body" "$FAKE_PUBLIC/$key"; fi
    echo "put $key $ctype $cache inm=$inm" >> "$FAKE_LOG"
    echo '{}'
    ;;
  list-objects-v2)
    found=''
    if [ -d "$FAKE_BUCKET/$prefix" ]; then
      for d in "$FAKE_BUCKET/$prefix"*/; do
        [ -d "$d" ] || continue
        name=${d%/}
        found="$found${found:+	}$prefix${name##*/}/"
      done
    fi
    echo "${found:-None}"
    ;;
  *) echo "fake aws: unexpected call $cmd" >&2; exit 93 ;;
esac
FAKE
chmod +x "$work/bin/aws"

# Fake curl: logs each URL it is asked for to $FAKE_CURL_LOG, then serves the file:// URL's path with the query cut off
# (real curl drops the query on file:// too, so only this log can show it).
cat > "$work/bin/curl" <<'FAKE'
#!/usr/bin/env bash
url='' out=''
while [ "$#" -gt 0 ]; do
  case $1 in
    -o) out=$2; shift 2 ;;
    --max-time | --retry) shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
echo "$url" >> "$FAKE_CURL_LOG"
path=${url#file://}
path=${path%%\?*}
[ -f "$path" ] || { echo "curl: (37) Couldn't open file $path" >&2; exit 37; }
cp "$path" "$out"
FAKE
chmod +x "$work/bin/curl"

version=0.10.0
mktree() { # mktree DIR VERSION: the 60 files with random contents
  local dir=$1 v=$2 stem suffix path
  for stem in "witnyx-parent/witnyx-parent-$v.pom" \
    "witnyx-core/witnyx-core-$v.pom" "witnyx-core/witnyx-core-$v.jar" "witnyx-core/witnyx-core-$v-sources.jar" \
    "witnyx-core/witnyx-core-$v-javadoc.jar" "witnyx-core/witnyx-core-$v-tests.jar" \
    "witnyx-cli/witnyx-cli-$v.pom" "witnyx-cli/witnyx-cli-$v.jar" "witnyx-cli/witnyx-cli-$v-sources.jar" \
    "witnyx-cli/witnyx-cli-$v-javadoc.jar"; do
    for suffix in '' .asc .md5 .sha1 .sha256 .sha512; do
      path="$dir/com/witnyx/${stem%%/*}/$v/${stem#*/}$suffix"
      mkdir -p "$(dirname "$path")"
      head -c 64 /dev/urandom > "$path"
    done
  done
}
tree="$work/tree"
mktree "$tree" "$version"

check() { # check NAME CONDITION-EXIT-STATUS
  if [ "$2" -eq 0 ]; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi
}

bash "$here/central-bundle-check.sh" "$tree" "$version" > /dev/null 2>&1
check 'the test tree is the 60-file set central-bundle-check.sh expects' $?

# run_upload: fresh fake bucket unless NOKEEP; sets $rc, $err; FAKE_* env from caller.
reset() {
  rm -rf "$work/bucket" "$work/public" "$work/log" "$work/curl.log"
  mkdir -p "$work/bucket" "$work/public"
  : > "$work/log"
  : > "$work/curl.log"
}
run_upload() {
  env PATH="$work/bin:$PATH" BUCKET=testbucket R2_ENDPOINT=https://example.invalid \
    PUBLIC_URL="file://$work/public" FAKE_BUCKET="$work/bucket" FAKE_PUBLIC="$work/public" FAKE_LOG="$work/log" FAKE_CURL_LOG="$work/curl.log" \
    AWS_ACCESS_KEY_ID=x AWS_SECRET_ACCESS_KEY=y "$@" bash "$here/maven-repo-upload.sh" "$tree" "$version" > "$work/out" 2> "$work/err"
  rc=$?
}
seed() { # seed KEY [SRCFILE]: puts a file in the bucket and the public folder
  local key=$1 src=${2:-$tree/$1}
  mkdir -p "$(dirname "$work/bucket/$key")" "$(dirname "$work/public/$key")"
  cp "$src" "$work/bucket/$key"
  cp "$src" "$work/public/$key"
}
tree_keys() { (cd "$tree" && find . -type f | sed 's|^\./||' | LC_ALL=C sort); }

# fresh upload
reset
run_upload
check 'fresh upload exits 0' "$rc"
missing=0
while IFS= read -r k; do
  cmp -s "$tree/$k" "$work/bucket/$k" || missing=1
done < <(tree_keys)
check 'fresh upload: all 60 keys hold the tree bytes' "$missing"
[ "$(tree_keys | wc -l | tr -d ' ')" = 60 ]; st=$?; check 'the tree has 60 files' "$st"
bad=0
for a in witnyx-parent witnyx-core witnyx-cli; do
  grep -q "<version>$version</version>" "$work/bucket/com/witnyx/$a/maven-metadata.xml" 2> /dev/null || bad=1
  for s in md5 sha1 sha256 sha512; do [ -f "$work/bucket/com/witnyx/$a/maven-metadata.xml.$s" ] || bad=1; done
done
check 'fresh upload: each artifact metadata lists the version' "$bad"

# order: per artifact, the pom group goes last in its version and the .pom itself is the very last write
bad=0
for a in witnyx-parent witnyx-core witnyx-cli; do
  lastwrite=$(grep " com/witnyx/$a/$version/" "$work/log" | tail -n 1)
  case $lastwrite in "put com/witnyx/$a/$version/$a-$version.pom "*) ;; *) bad=1 ;; esac
  lastpg=$(grep -n " com/witnyx/$a/$version/$a-$version.pom" "$work/log" | cut -d: -f1 | tail -n 1)
  firstmeta=$(grep -n " com/witnyx/$a/maven-metadata.xml " "$work/log" | cut -d: -f1 | head -n 1)
  [ -n "$firstmeta" ] && [ "$firstmeta" -gt "$lastpg" ] || bad=1
  # no non-pom-group file after the first pom-group file
  firstpg=$(grep -n " com/witnyx/$a/$version/$a-$version.pom" "$work/log" | cut -d: -f1 | head -n 1)
  after=$(sed -n "$firstpg,\$p" "$work/log" | grep " com/witnyx/$a/$version/" | grep -vc "/$a-$version.pom")
  [ "$after" -eq 0 ] || bad=1
done
check 'log order: the pom group is last, the pom the very last, metadata after it' "$bad"
# stricter: every non-pom-group file of core precedes the first pom-group write
firstpg=$(grep -n " com/witnyx/witnyx-core/$version/witnyx-core-$version.pom" "$work/log" | cut -d: -f1 | head -n 1)
lastjar=$(grep -n "witnyx-core-$version-tests.jar" "$work/log" | cut -d: -f1 | tail -n 1)
[ "$lastjar" -lt "$firstpg" ]; st=$?; check 'log order: other files precede the pom group' "$st"
lastver=$(grep -n " com/witnyx/[a-z-]*/$version/" "$work/log" | cut -d: -f1 | tail -n 1)
firstmeta=$(grep -n "maven-metadata.xml" "$work/log" | cut -d: -f1 | head -n 1)
[ "$firstmeta" -gt "$lastver" ]; st=$?; check 'log order: all metadata after all version files' "$st"

# headers
grep -q "^put com/witnyx/witnyx-cli/$version/witnyx-cli-$version.jar application/java-archive public, max-age=31536000, immutable inm=\*$" "$work/log"
check 'headers: jar' $?
grep -q "^put com/witnyx/witnyx-cli/$version/witnyx-cli-$version.pom application/xml public, max-age=31536000, immutable inm=\*$" "$work/log"
check 'headers: pom' $?
grep -q "^put com/witnyx/witnyx-cli/maven-metadata.xml application/xml public, max-age=300 inm=$" "$work/log"
check 'headers: metadata' $?
grep -q "^put com/witnyx/witnyx-cli/$version/witnyx-cli-$version.jar.sha1 text/plain public, max-age=31536000, immutable inm=\*$" "$work/log"
check 'headers: sha1' $?
grep -q "^put com/witnyx/witnyx-cli/maven-metadata.xml.sha1 text/plain public, max-age=300 inm=$" "$work/log"
check 'headers: metadata sha1' $?

# re-run with 30 files present
reset
n=0
while IFS= read -r k; do
  n=$((n + 1))
  [ $((n % 2)) -eq 0 ] && seed "$k"
done < <(tree_keys)
run_upload
check 're-run: exits 0' "$rc"
versionwrites=$(grep -c " com/witnyx/[a-z-]*/$version/" "$work/log")
[ "$versionwrites" -eq 30 ]; st=$?; check 're-run: writes only the 30 missing files' "$st"
grep -q 'maven-metadata.xml ' "$work/log"; check 're-run: metadata written' $?

# a differing file
reset
echo other > "$work/other"
seed "com/witnyx/witnyx-cli/$version/witnyx-cli-$version.jar" "$work/other"
run_upload
[ "$rc" -eq 1 ] && grep -q "com/witnyx/witnyx-cli/$version/witnyx-cli-$version.jar" "$work/err"
check 'a differing file: exit 1 naming the key' $?
! grep -q maven-metadata "$work/log"; check 'a differing file: no metadata written' $?

# every version-file write is conditional, metadata writes are not
reset
run_upload
vw=$(grep -c " com/witnyx/[a-z-]*/$version/" "$work/log")
vc=$(grep -c " com/witnyx/[a-z-]*/$version/.* inm=\*$" "$work/log")
[ "$vw" -eq 60 ] && [ "$vc" -eq 60 ]; st=$?; check 'guard: all 60 version writes carry --if-none-match *' "$st"
mw=$(grep -c "maven-metadata.xml.* inm=$" "$work/log")
[ "$mw" -eq 15 ]; st=$?; check 'guard: the 15 metadata writes carry no --if-none-match' "$st"

# head-object lies (404 for an existing key): the conditional put is refused
reset
seed "com/witnyx/witnyx-cli/$version/witnyx-cli-$version.jar"
run_upload FAKE_LIE_MISSING_KEY="com/witnyx/witnyx-cli/$version/witnyx-cli-$version.jar"
[ "$rc" -eq 1 ]; st=$?; check 'refused conditional put: exit 1' "$st"
grep -q "com/witnyx/witnyx-cli/$version/witnyx-cli-$version.jar" "$work/err"; st=$?; check 'refused conditional put: names the key' "$st"
! grep -q maven-metadata "$work/log"; st=$?; check 'refused conditional put: no metadata written' "$st"

# input checked before any write
reset
cp -R "$tree" "$work/tree2"
rm -rf "$work/tree2/com/witnyx/witnyx-cli"
tree_save=$tree; tree="$work/tree2"
run_upload
[ "$rc" -eq 2 ] && [ ! -s "$work/log" ] && [ -z "$(find "$work/bucket" -type f)" ]; st=$?; check 'missing artifact folder: exit 2, nothing written' "$st"
rm -f "$work/tree2/com/witnyx/witnyx-core/$version/witnyx-core-$version.pom"
mkdir -p "$work/tree2/com/witnyx/witnyx-cli"
cp -R "$tree_save/com/witnyx/witnyx-cli/$version" "$work/tree2/com/witnyx/witnyx-cli/"
run_upload
[ "$rc" -eq 2 ] && [ ! -s "$work/log" ] && [ -z "$(find "$work/bucket" -type f)" ]; st=$?; check 'missing .pom: exit 2, nothing written' "$st"
grep -q 'witnyx-core-0.10.0.pom is missing' "$work/err"; st=$?; check 'missing .pom: names it' "$st"
tree=$tree_save; rm -rf "$work/tree2"

# a head-object failure that is not a 404
reset
run_upload FAKE_HEAD_ERROR_KEY="com/witnyx/witnyx-core/$version/witnyx-core-$version.jar"
[ "$rc" -eq 1 ] && grep -q "com/witnyx/witnyx-core/$version/witnyx-core-$version.jar" "$work/err"
check 'head-object error other than 404: exit 1 naming the key' $?

# incomplete versions
reset
: > "$work/empty"
seed com/witnyx/witnyx-cli/0.9.0/witnyx-cli-0.9.0.jar "$work/empty"
seed com/witnyx/witnyx-cli/0.2.0/witnyx-cli-0.2.0.pom "$work/empty"
run_upload
meta="$work/bucket/com/witnyx/witnyx-cli/maven-metadata.xml"
[ "$rc" -eq 0 ] && grep -q '<version>0.2.0</version>' "$meta" && grep -q "<version>$version</version>" "$meta" && ! grep -q '<version>0.9.0</version>' "$meta"
check 'incomplete versions: 0.9.0 left out, 0.2.0 and 0.10.0 listed' $?

# read-back mismatch
reset
run_upload FAKE_CORRUPT_KEY="com/witnyx/witnyx-core/$version/witnyx-core-$version.jar"
[ "$rc" -eq 1 ] && grep -q "com/witnyx/witnyx-core/$version/witnyx-core-$version.jar" "$work/err"
check 'read-back mismatch: exit 1 naming the key' $?

# a corrupted metadata file at the public URL
reset
run_upload FAKE_CORRUPT_KEY=com/witnyx/witnyx-cli/maven-metadata.xml
[ "$rc" -eq 1 ] && grep -q "read-back of com/witnyx/witnyx-cli/maven-metadata.xml differs" "$work/err"
check 'metadata read-back mismatch: exit 1 naming the key' $?

# the read-back query: every read-back URL carries it, none without
reset
run_upload READBACK_QUERY=r=42-2
total=$(wc -l < "$work/curl.log" | tr -d ' ')
withq=$(grep -c '?r=42-2$' "$work/curl.log")
[ "$rc" -eq 0 ] && [ "$total" -eq 75 ] && [ "$withq" -eq 75 ]; st=$?
check 'read-back: all 75 URLs (60 files, 15 metadata) end in ?READBACK_QUERY' "$st"
reset
run_upload
! grep -q '?' "$work/curl.log" && [ -s "$work/curl.log" ]; st=$?
check 'read-back: no query when READBACK_QUERY is unset' "$st"

# a different file in the bucket: the error says the way out
reset
seed "com/witnyx/witnyx-cli/$version/witnyx-cli-$version.jar" "$work/other"
run_upload
grep -q 'oldest central-bundle artifact' "$work/err"; st=$?; check 'a differing file: the error names the way out' "$st"

# usage
env PATH="$work/bin:$PATH" BUCKET=b R2_ENDPOINT=e PUBLIC_URL=file:///x bash "$here/maven-repo-upload.sh" > /dev/null 2>&1
[ $? -eq 2 ]; st=$?; check 'usage: no arguments exits 2' "$st"
env -u BUCKET PATH="$work/bin:$PATH" R2_ENDPOINT=e PUBLIC_URL=file:///x bash "$here/maven-repo-upload.sh" "$tree" "$version" > /dev/null 2>&1
[ $? -eq 2 ]; st=$?; check 'usage: BUCKET unset exits 2' "$st"

if [ "$failures" -ne 0 ]; then
  echo "$failures failed"
  exit 1
fi
echo "all passed"
