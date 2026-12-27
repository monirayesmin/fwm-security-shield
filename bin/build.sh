#!/usr/bin/env bash
# Builds the two zips into ./dist
#   fwm-security-shield-client.zip  for client sites (GitHub updates + premium update blocking)
#   fwm-security-wporg.zip   for WordPress.org (no client-only files)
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

# WordPress.org does not allow loading data files from other servers, so the country database ships with that build.
mkdir -p "$OUT/wporg/fwm-security-shield/geo"
for v in v4 v6; do gzip -dc "$ROOT/geo/dbip-$v.bin.gz" > "$OUT/wporg/fwm-security-shield/geo/dbip-$v.dat"; done

# WordPress.org build: its folder, main file and text domain are "fwm-security". Client sites keep the old folder, because
# renaming it would switch the plugin off there.
mv "$OUT/wporg/fwm-security-shield" "$OUT/wporg/fwm-security"
mv "$OUT/wporg/fwm-security/fwm-security-shield.php" "$OUT/wporg/fwm-security/fwm-security.php"
python3 - "$OUT/wporg/fwm-security" <<'PY'
import os, sys
for d, _, names in os.walk(sys.argv[1]):
    for n in names:
        if n.endswith((".php", ".js", ".css", ".txt")):
            p = os.path.join(d, n)
            s = open(p, encoding="utf-8").read()
            t = s.replace("fwm-security-shield", "fwm-security")
            if t != s:
                open(p, "w", encoding="utf-8").write(t)
PY

# SHA-256 sums of the client build's own files, used by its scanner to check itself. WordPress.org makes its own list.
python3 - "$OUT" <<'PY'
import hashlib, json, os, re, sys
out, files = sys.argv[1], {}
for build in ("client",):
    root = os.path.join(out, build, "fwm-security-shield")
    for d, _, names in os.walk(root):
        for n in names:
            if n.endswith((".php", ".js")):
                p = os.path.join(d, n)
                h = hashlib.sha256(open(p, "rb").read()).hexdigest()
                sums = files.setdefault(os.path.relpath(p, root).replace(os.sep, "/"), [])
                if h not in sums:
                    sums.append(h)
head = open(os.path.join(out, "client", "fwm-security-shield", "fwm-security-shield.php"), encoding="utf-8").read()
version = re.search(r"^ \* Version:\s*(\S+)", head, re.M).group(1)
with open(os.path.join(out, "fwm-security-shield-checksums.json"), "w") as f:
    json.dump({"version": version, "files": files}, f, indent=1, sort_keys=True)
PY

(cd "$OUT/client" && zip -qr "$OUT/fwm-security-shield-client.zip" fwm-security-shield)
(cd "$OUT/wporg"  && zip -qr "$OUT/fwm-security-wporg.zip"  fwm-security)
echo "Built: $OUT/fwm-security-shield-client.zip and $OUT/fwm-security-wporg.zip"
