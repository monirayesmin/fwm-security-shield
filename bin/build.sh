#!/usr/bin/env bash
# Builds the two zips into ./dist
#   fwm-security-shield-client.zip  for client sites (GitHub updates + premium update blocking)
#   fwm-security-shield-wporg.zip   for WordPress.org (no client-only files)
# Usage: bin/build.sh OWNER/REPO
set -euo pipefail
REPO="${1:?Usage: bin/build.sh OWNER/REPO}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist"
rm -rf "$OUT" && mkdir -p "$OUT/client" "$OUT/wporg"

copy() {
  mkdir -p "$1/fwm-security-shield"
  tar -C "$ROOT" -cf - \
    --exclude "./.git" --exclude "./.github" --exclude "./.wordpress-org" --exclude "./bin" --exclude "./geo" --exclude "./signatures" \
    --exclude "./dist" --exclude "./README.md" --exclude "./.gitignore" --exclude "./.gitattributes" . \
    | tar -C "$1/fwm-security-shield" -xf -
}

# Client build: add "Update URI" so WordPress asks GitHub for updates.
copy "$OUT/client"
sed -i "s#^\( \* Version: .*\)#\1\n * Update URI:        https://github.com/${REPO}#" "$OUT/client/fwm-security-shield/fwm-security-shield.php"
grep -q "Update URI:        https://github.com/${REPO}" "$OUT/client/fwm-security-shield/fwm-security-shield.php"

# WordPress.org build: remove client-only files.
copy "$OUT/wporg"
rm -f "$OUT/wporg/fwm-security-shield/includes/updates-all.php" "$OUT/wporg/fwm-security-shield/includes/github-updater.php"

(cd "$OUT/client" && zip -qr "$OUT/fwm-security-shield-client.zip" fwm-security-shield)
(cd "$OUT/wporg"  && zip -qr "$OUT/fwm-security-shield-wporg.zip"  fwm-security-shield)
echo "Built: $OUT/fwm-security-shield-client.zip and $OUT/fwm-security-shield-wporg.zip"
