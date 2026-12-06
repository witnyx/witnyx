#!/usr/bin/env bash
# Runs Maven, and runs it again when it failed only because a download failed (release.yml, ci.yml, nightly.yml).
# Maven Central sometimes stops sending in the middle of a file, or answers HTTP 429 for longer than Maven's own
# retries wait. With the short request timeout that the workflows put in MAVEN_OPTS, Maven then fails with an [ERROR]
# line that says "Could not transfer artifact ..." (Maven 3.9 and 3.10 alike, for a POM, a plugin, a build extension or
# a dependency), and a second run downloads the file again, because Maven does not cache download errors. A version
# range fails another way: when its maven-metadata.xml did not download, Maven says so in a [WARNING] line and then
# fails with "No versions available for GROUP:ARTIFACT:... within specified range" (maven-gpg-plugin's range on Bouncy
# Castle, in the central job); that counts as a failed download too, but only with the warning about the same artifact.
# Any other failure, such as a failing test or a compile error, ends at once with Maven's exit code, even when a
# [WARNING] line names a download that Maven's own retries then got: a failing test never gets a second run that could
# pass.
# The first run downloads from Maven Central. The runs after a failed download go through Google's mirror of it,
# because Central's HTTP 429 answers to GitHub's runners can last longer than all the runs together: in v0.4.2's first
# attempt (47359184053) the central job spent its 20 min on them. scripts/maven-central-mirror.xml names the mirror;
# it is passed as global settings (-gs), so a user's own settings still apply. The mirror lags Central by minutes to
# hours, so a file published that day may be missing there; Central stays the first source for that reason.
# Once a run went through the mirror, the job's later Maven steps start there too: in a GitHub Actions job, the wrapper
# then adds MVN_RETRY_MIRROR=1 to GITHUB_ENV. Otherwise each step would wait out Central's 429 answers again (about
# 10 min on Maven 3.10 with the workflows' retries), and ask Central once more for every file that came from the
# mirror, because Maven trusts a file only for the repository it came from.
#   scripts/mvn-retry.sh MAVEN_ARGUMENTS...
# MVN_TRIES (default 3) is how many times Maven may run. MVN_RETRY_WAIT (default 30) is the wait in seconds before the
# second run, doubled before each later one. MVN_RETRY_MIRROR=1 makes every run go through the mirror. The exit code
# is Maven's, from its last run.
set -uo pipefail

tries=${MVN_TRIES:-3}
wait=${MVN_RETRY_WAIT:-30}
mirror="$(cd "$(dirname "$0")" && pwd)/maven-central-mirror.xml"
log=$(mktemp)
trap 'rm -f "$log"' EXIT

# download_failed LOG: whether Maven's run in LOG failed on a download.
download_failed() {
  local artifact
  if grep -q -E '^\[ERROR\] .*Could not transfer (artifact|metadata)' "$1"; then
    return 0
  fi
  while read -r artifact; do
    if grep -q -F "Could not transfer metadata $artifact/maven-metadata.xml" "$1"; then
      return 0
    fi
  done < <(sed -n -E 's/^\[ERROR\] .*No versions available for ([^: ]+:[^: ]+):.*/\1/p' "$1")
  return 1
}

settings=()
if [ "${MVN_RETRY_MIRROR:-}" = 1 ]; then
  echo "mvn-retry: a download from Maven Central failed earlier in this job, so Maven runs through Google's mirror of it" >&2
  settings=(-gs "$mirror")
fi
try=1
while true; do
  mvn ${settings[@]+"${settings[@]}"} "$@" 2>&1 | tee "$log"
  code=${PIPESTATUS[0]}
  if [ "$code" -eq 0 ]; then
    exit 0
  fi
  if ! download_failed "$log"; then
    exit "$code"
  fi
  if [ "$try" -ge "$tries" ]; then
    echo "mvn-retry: Maven failed on a download in all $tries runs" >&2
    exit "$code"
  fi
  echo "mvn-retry: Maven failed on a download in run $try of $tries; running it again in $wait s through Google's mirror of Maven Central" >&2
  if [ "${#settings[@]}" -eq 0 ] && [ -n "${GITHUB_ENV:-}" ]; then
    echo "MVN_RETRY_MIRROR=1" >> "$GITHUB_ENV"
    echo "mvn-retry: the job's later Maven steps go through the mirror too (MVN_RETRY_MIRROR=1)" >&2
  fi
  settings=(-gs "$mirror")
  sleep "$wait"
  wait=$((wait * 2))
  try=$((try + 1))
done
