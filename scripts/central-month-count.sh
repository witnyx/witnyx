#!/usr/bin/env bash
# Counts the com.witnyx:witnyx-parent releases on Maven Central whose POM was published in a given month
# (plan M10): release.yml skips Central once the monthly cap is reached. Central's own file dates decide,
# so the count needs no state of ours.
# Usage: [MONTH=YYYY-MM] central-month-count.sh [BASE_URL]
#   MONTH     the month to count, in UTC (default: the current UTC month)
#   BASE_URL  the repository root (default: https://repo1.maven.org/maven2)
#   CENTRAL_COUNT_RETRY_DELAY  seconds between the retries of a read (default 10; the test uses 1)
# It reads BASE_URL/com/witnyx/witnyx-parent/maven-metadata.xml, then the Last-Modified header of each
# listed version's POM, and prints how many fall in MONTH.
# Central answers GitHub's runners HTTP 429 at times: in v0.6.0's run (48676407555) the metadata got four in a row
# within curl's default backoff (1, 2 and 4 s). So each read is retried 6 times, 10 s apart, about a minute in all.
# That outlasts a short burst, not a long one: in that run Central answered 429 for at least 15 min, longer than
# Maven's own retries (MAVEN_OPTS, 10 to 60 s apart), and the count then fails, so release.yml uploads nothing to
# the Portal. curl retries HTTP 408, 429, 500, 502, 503 and 504 and timeouts, not a 404, which is an answer. It waits
# longer when the server sends Retry-After, and gives up at once when that wait would take the read past 2 minutes of
# retries.
# Exit codes: 0 a count was printed; 2 the metadata or a POM date could not be read (stderr says which).
set -euo pipefail

base=${1:-https://repo1.maven.org/maven2}
base=${base%/}
month=${MONTH:-$(date -u +%Y-%m)}
dir=$base/com/witnyx/witnyx-parent
retry=(--retry 6 --retry-delay "${CENTRAL_COUNT_RETRY_DELAY:-10}" --retry-max-time 120)

if ! metadata=$(curl -fsS "${retry[@]}" "$dir/maven-metadata.xml"); then
  echo "central-month-count: cannot read $dir/maven-metadata.xml" >&2
  exit 2
fi

versions=$(printf '%s\n' "$metadata" | sed -n 's|.*<version>\([^<]*\)</version>.*|\1|p')

count=0
for v in $versions; do
  pom=$dir/$v/witnyx-parent-$v.pom
  if ! headers=$(curl -fsSI "${retry[@]}" "$pom"); then
    echo "central-month-count: cannot read $pom (version $v)" >&2
    exit 2
  fi
  # Last-Modified: Wed, 02 Dec 2026 08:25:59 GMT -> "Dec 2026"
  stamp=$(printf '%s\n' "$headers" | tr -d '\r' \
    | awk 'tolower($1) == "last-modified:" { print $4, $5; exit }')
  mon=${stamp% *}
  year=${stamp#* }
  case "$mon" in
    Jan) mm=01 ;; Feb) mm=02 ;; Mar) mm=03 ;; Apr) mm=04 ;; May) mm=05 ;; Jun) mm=06 ;;
    Jul) mm=07 ;; Aug) mm=08 ;; Sep) mm=09 ;; Oct) mm=10 ;; Nov) mm=11 ;; Dec) mm=12 ;;
    *)
      echo "central-month-count: no usable Last-Modified date for $pom (version $v)" >&2
      exit 2
      ;;
  esac
  if [ "$year-$mm" = "$month" ]; then count=$((count + 1)); fi
done

echo "$count"
