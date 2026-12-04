#!/usr/bin/env bash
# Counts the com.witnyx:witnyx-parent releases on Maven Central whose POM was published in a given month
# (plan M10): release.yml skips Central once the monthly cap is reached. Central's own file dates decide,
# so the count needs no state of ours.
# Usage: [MONTH=YYYY-MM] central-month-count.sh [BASE_URL]
#   MONTH     the month to count, in UTC (default: the current UTC month)
#   BASE_URL  the repository root (default: https://repo1.maven.org/maven2)
# It reads BASE_URL/com/witnyx/witnyx-parent/maven-metadata.xml, then the Last-Modified header of each
# listed version's POM, and prints how many fall in MONTH.
# Exit codes: 0 a count was printed; 2 the metadata or a POM date could not be read (stderr says which).
set -euo pipefail

base=${1:-https://repo1.maven.org/maven2}
base=${base%/}
month=${MONTH:-$(date -u +%Y-%m)}
dir=$base/com/witnyx/witnyx-parent

if ! metadata=$(curl -fsS --retry 3 "$dir/maven-metadata.xml"); then
  echo "central-month-count: cannot read $dir/maven-metadata.xml" >&2
  exit 2
fi

versions=$(printf '%s\n' "$metadata" | sed -n 's|.*<version>\([^<]*\)</version>.*|\1|p')

count=0
for v in $versions; do
  pom=$dir/$v/witnyx-parent-$v.pom
  if ! headers=$(curl -fsSI --retry 3 "$pom"); then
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
