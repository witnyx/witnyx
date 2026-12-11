#!/usr/bin/env bash
# Tests release.yml's step "Decide whether this release goes to Maven Central": bash scripts/central-month-step.test.sh
# It takes the step's script from release.yml as it stands and runs it as a runner would (bash -eo pipefail, from the
# repository's root), with a curl on the PATH that answers from a local copy of Central, or fails as Central's HTTP 429
# answers made it fail in v0.6.0's run (48676407555). It checks the step's output and its line in the run summary.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
failures=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The step's run block, without its indentation.
awk '
  /^      - name: Decide whether this release goes to Maven Central$/ { found = 1; next }
  found && !body && /^        run: \|$/ { body = 1; next }
  body && /^          / { print substr($0, 11); next }
  body && /^$/ { print ""; next }
  body { exit }
' "$root/.github/workflows/release.yml" > "$tmp/step.sh"
if ! grep -q 'central-month-count\.sh' "$tmp/step.sh"; then
  echo "FAIL the step's script was not found in release.yml"
  exit 1
fi

# A curl that reads https://repo1.maven.org/maven2 from file://$tmp/central, or fails when CURL_FAILS is set.
real_curl=$(command -v curl)
mkdir -p "$tmp/bin"
cat > "$tmp/bin/curl" <<EOF
#!/usr/bin/env bash
if [ -n "\${CURL_FAILS:-}" ]; then
  echo "curl: (22) The requested URL returned error: 429" >&2
  exit 22
fi
args=()
for arg in "\$@"; do args+=("\${arg/#https:\/\/repo1.maven.org\/maven2/file://$tmp/central}"); done
exec "$real_curl" "\${args[@]}"
EOF
chmod +x "$tmp/bin/curl"

# central N: a local Central whose witnyx-parent has N versions, all published this month (UTC).
central() {
  local dir=$tmp/central/com/witnyx/witnyx-parent i
  rm -rf "$tmp/central"
  mkdir -p "$dir"
  {
    echo '<metadata><versioning><versions>'
    for i in $(seq "$1"); do echo "<version>0.$i.0</version>"; done
    echo '</versions></versioning></metadata>'
  } > "$dir/maven-metadata.xml"
  for i in $(seq "$1"); do
    mkdir -p "$dir/0.$i.0"
    : > "$dir/0.$i.0/witnyx-parent-0.$i.0.pom"
    TZ=UTC0 touch -t "$(date -u +%Y%m)011200.00" "$dir/0.$i.0/witnyx-parent-0.$i.0.pom"
  done
}

# run_case NAME CENTRAL EXPECTED_OUTPUT EXPECTED_SUMMARY [CURL_FAILS]: runs the step and checks that it exits 0, that
# its output is exactly EXPECTED_OUTPUT, and that its summary line is EXPECTED_SUMMARY.
run_case() {
  local name=$1 out=$tmp/output summary=$tmp/summary rc
  : > "$out"
  : > "$summary"
  (cd "$root" && env CENTRAL="$2" CENTRAL_MONTHLY_RELEASES=7 GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY="$summary" \
    CURL_FAILS="${5:-}" PATH="$tmp/bin:$PATH" bash --noprofile --norc -eo pipefail "$tmp/step.sh") 2> "$tmp/err"
  rc=$?
  if [ "$rc" -eq 0 ] && [ "$(cat "$out")" = "$3" ] && [ "$(cat "$summary")" = "$4" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: exit 0, %s, %s\n' "$3" "$4"
    printf '  actual:   exit %s, %s, %s\n' "$rc" "$(cat "$out")" "$(cat "$summary")"
    sed 's/^/  | /' "$tmp/err"
    failures=$((failures + 1))
  fi
}

skipped_line='Maven Central: skipped, 7 releases there this month already. It goes to maven.witnyx.dev when the draft is published.'

central 3
run_case 'a patch release is not uploaded' false 'upload=false' \
  'Maven Central: not a vX.Y.0 release, so not uploaded. It goes to maven.witnyx.dev when the draft is published.'
run_case 'with room this month, a vX.Y.0 release is uploaded' true 'upload=true' \
  'Maven Central: 3 Witnyx releases published there this month; deployments still waiting in the Portal are not counted. Uploaded to the Portal. Check the Usage Center before pressing Publish.'
central 7
run_case 'with 7 this month, a vX.Y.0 release is skipped' true 'upload=false' "$skipped_line"
run_case 'when the count cannot be read, a vX.Y.0 release is not uploaded' true 'upload=false' \
  "Maven Central: this month's count could not be read, so not uploaded. It goes to maven.witnyx.dev when the draft is published. The tag run keeps the signed bundle (central-bundle) for an upload by hand." \
  yes

if [ "$failures" -gt 0 ]; then
  echo "central-month-step.test: $failures failed"
  exit 1
fi
echo "central-month-step.test: all passed"
