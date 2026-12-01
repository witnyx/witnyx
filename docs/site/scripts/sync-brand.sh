#!/usr/bin/env bash
# Copies the brand assets the docs site uses from a checkout of the brand repository, and records the brand
# commit they came from in src/assets/brand/BRAND-SOURCE. CI never runs this: the copies are committed.
# Usage: scripts/sync-brand.sh <brand-checkout>
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <brand-checkout>" >&2
  exit 2
fi

SITE="$(cd "$(dirname "$0")/.." && pwd)"
BRAND="$(cd "$1" && pwd)"

FONTS=(
  fonts/Inter-Regular.woff2
  fonts/Inter-Medium.woff2
  fonts/Inter-SemiBold.woff2
  fonts/JetBrainsMono-Regular.woff2
  fonts/JetBrainsMono-Medium.woff2
  fonts/OFL-Inter.txt
  fonts/OFL-JetBrainsMono.txt
)
ASSETS=(
  logo/lockup-light.svg
  logo/lockup-dark.svg
  logo/mark.svg
  tokens/tokens.json
)
FAVICON=logo/favicon.svg

for file in "${FONTS[@]}" "${ASSETS[@]}" "$FAVICON"; do
  if [ ! -f "$BRAND/$file" ]; then
    echo "$BRAND/$file is missing" >&2
    exit 1
  fi
done

# BRAND-SOURCE names a commit, so the files must be exactly that commit's: refuse uncommitted or untracked copies.
if [ -n "$(git -C "$BRAND" status --porcelain -- "${FONTS[@]}" "${ASSETS[@]}" "$FAVICON")" ]; then
  echo "$BRAND has uncommitted changes to the brand files; commit them first" >&2
  exit 1
fi

mkdir -p "$SITE/public/fonts" "$SITE/src/assets/brand"
for file in "${FONTS[@]}"; do
  cp "$BRAND/$file" "$SITE/public/fonts/"
done
cp "$BRAND/$FAVICON" "$SITE/public/favicon.svg"
for file in "${ASSETS[@]}"; do
  cp "$BRAND/$file" "$SITE/src/assets/brand/"
done

{
  echo "commit: $(git -C "$BRAND" rev-parse HEAD)"
  echo "branch: $(git -C "$BRAND" rev-parse --abbrev-ref HEAD)"
  echo "synced: $(date -u +%Y-%m-%d)"
} > "$SITE/src/assets/brand/BRAND-SOURCE"

echo "copied the brand assets of $(git -C "$BRAND" rev-parse --short HEAD) into $SITE"
