#!/usr/bin/env bash
# Decides what a run of release.yml does (spec section 7 and D23, plan M3). It reads the run from the environment
# and prints five lines for $GITHUB_OUTPUT:
#   version=<the release version, without the leading v>
#   build=true|false     build, test and bundle every asset and the image
#   publish=true|false   sign, attest, push the image and create the draft release
#   bump=true|false      bump the Homebrew tap
#   central=true|false   also release to Maven Central (only when publishing a vX.Y.0 tag)
# The rules, exactly:
# - A pushed tag must be v followed by a SemVer version, or the run fails.
# - A push of a tag builds. It publishes only when the tag is a plain vX.Y.Z (no pre-release part).
# - A manual run builds. It publishes only when it runs on a plain vX.Y.Z tag with dry-run set to false.
# - A published GitHub release of a plain vX.Y.Z tag, not marked as a pre-release, bumps the tap and does nothing else.
# - A run that publishes goes to Maven Central only when its version is vX.Y.0 (patch part 0); other releases stay off Central.
# So v0.1.0-rc.1 and every manual run from a branch are rehearsals: they build and test everything, publish nothing.
set -euo pipefail

: "${EVENT:?EVENT is not set}" "${REF_TYPE:?REF_TYPE is not set}" "${REF_NAME:?REF_NAME is not set}"
DRY_RUN=${DRY_RUN:-}
RUN_NUMBER=${RUN_NUMBER:-0}
PRERELEASE=${PRERELEASE:-false}

semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z][0-9A-Za-z.-]*)?$'
plain='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

if [ "$REF_TYPE" = tag ]; then
  if ! [[ "$REF_NAME" =~ $semver ]]; then
    echo "release-plan: the tag $REF_NAME is not v followed by a SemVer version" >&2
    exit 1
  fi
  version=${REF_NAME#v}
else
  version="0.0.0-rehearsal.$RUN_NUMBER"
fi

build=false
publish=false
bump=false
central=false
case "$EVENT" in
  push)
    if [ "$REF_TYPE" != tag ]; then
      echo "release-plan: release.yml runs on a push of a tag only" >&2
      exit 1
    fi
    build=true
    if [[ "$REF_NAME" =~ $plain ]]; then publish=true; fi
    ;;
  workflow_dispatch)
    build=true
    if [ "$REF_TYPE" = tag ] && [[ "$REF_NAME" =~ $plain ]] && [ "$DRY_RUN" = false ]; then publish=true; fi
    ;;
  release)
    if [ "$REF_TYPE" = tag ] && [[ "$REF_NAME" =~ $plain ]] && [ "$PRERELEASE" = false ]; then bump=true; fi
    ;;
  *)
    echo "release-plan: unexpected event $EVENT" >&2
    exit 1
    ;;
esac

minor='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.0$'
if [ "$publish" = true ] && [[ "$version" =~ $minor ]]; then central=true; fi

printf 'version=%s\nbuild=%s\npublish=%s\nbump=%s\ncentral=%s\n' "$version" "$build" "$publish" "$bump" "$central"
