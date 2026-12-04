#!/usr/bin/env bash
# Tests scripts/release-plan.sh: bash scripts/release-plan.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
failures=0

# expect NAME EXPECTED [VAR=value ...]: runs release-plan.sh with only those variables and compares its output.
expect() {
  local name=$1 expected=$2 actual
  shift 2
  actual=$(env -i PATH="$PATH" "$@" bash "$here/release-plan.sh" 2>&1)
  if [ "$actual" = "$expected" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: %s\n  actual:   %s\n' "$expected" "$actual"
    failures=$((failures + 1))
  fi
}

plan() { printf 'version=%s\nbuild=%s\npublish=%s\nbump=%s\ncentral=%s' "$1" "$2" "$3" "$4" "$5"; }

expect 'a pushed vX.Y.Z tag builds and publishes' "$(plan 0.1.0 true true false true)" \
  EVENT=push REF_TYPE=tag REF_NAME=v0.1.0
expect 'a pushed release candidate tag is a rehearsal' "$(plan 0.1.0-rc.1 true false false false)" \
  EVENT=push REF_TYPE=tag REF_NAME=v0.1.0-rc.1
expect 'a manual run on a branch is a rehearsal' "$(plan 0.0.0-rehearsal.7 true false false false)" \
  EVENT=workflow_dispatch REF_TYPE=branch REF_NAME=main DRY_RUN=false RUN_NUMBER=7
expect 'a manual dry run on a vX.Y.Z tag publishes nothing' "$(plan 1.2.3 true false false false)" \
  EVENT=workflow_dispatch REF_TYPE=tag REF_NAME=v1.2.3 DRY_RUN=true
expect 'a manual run on a vX.Y.Z tag without dry run publishes' "$(plan 1.2.3 true true false false)" \
  EVENT=workflow_dispatch REF_TYPE=tag REF_NAME=v1.2.3 DRY_RUN=false
expect 'a manual run on a release candidate never publishes' "$(plan 0.1.0-rc.2 true false false false)" \
  EVENT=workflow_dispatch REF_TYPE=tag REF_NAME=v0.1.0-rc.2 DRY_RUN=false
expect 'a published vX.Y.Z release bumps the tap only' "$(plan 0.1.0 false false true false)" \
  EVENT=release REF_TYPE=tag REF_NAME=v0.1.0 PRERELEASE=false
expect 'a published pre-release does nothing' "$(plan 0.1.0 false false false false)" \
  EVENT=release REF_TYPE=tag REF_NAME=v0.1.0 PRERELEASE=true
expect 'a pushed patch tag publishes but skips Central' "$(plan 0.4.3 true true false false)" \
  EVENT=push REF_TYPE=tag REF_NAME=v0.4.3
expect 'a pushed major tag goes to Central' "$(plan 1.0.0 true true false true)" \
  EVENT=push REF_TYPE=tag REF_NAME=v1.0.0
expect 'a manual run on a vX.Y.0 tag without dry run goes to Central' "$(plan 0.5.0 true true false true)" \
  EVENT=workflow_dispatch REF_TYPE=tag REF_NAME=v0.5.0 DRY_RUN=false
expect 'a release candidate of a minor never goes to Central' "$(plan 0.5.0-rc.1 true false false false)" \
  EVENT=push REF_TYPE=tag REF_NAME=v0.5.0-rc.1
expect 'a published vX.Y.0 release bumps only' "$(plan 0.5.0 false false true false)" \
  EVENT=release REF_TYPE=tag REF_NAME=v0.5.0 PRERELEASE=false
expect 'a tag that is not SemVer fails' 'release-plan: the tag v1.2 is not v followed by a SemVer version' \
  EVENT=push REF_TYPE=tag REF_NAME=v1.2
expect 'a leading zero is not SemVer' 'release-plan: the tag v01.2.3 is not v followed by a SemVer version' \
  EVENT=push REF_TYPE=tag REF_NAME=v01.2.3
expect 'another event fails' 'release-plan: unexpected event schedule' \
  EVENT=schedule REF_TYPE=branch REF_NAME=main

if [ "$failures" -gt 0 ]; then
  echo "release-plan.test: $failures failed"
  exit 1
fi
echo "release-plan.test: all passed"
