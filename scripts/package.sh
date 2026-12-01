#!/usr/bin/env bash
# Package the extension into a zip that can be loaded unpacked or published.
# Only the files the browser needs are included — never the repo tooling,
# docs, screenshots or CI config.
#
# Usage: scripts/package.sh [output.zip]
# Default output: dist/DotGit-<version>.zip  (version read from manifest.json)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

# Files and folders that make up the extension.
ext_files=(
  manifest.json
  dotgit.js
  content_script.js
  about.html
  icons
  lib
  options
  popup
  ui
  LICENSE
)

version="$(node -e "process.stdout.write(require('./manifest.json').version)")"
out="${1:-dist/DotGit-${version}.zip}"

mkdir -p "$(dirname "$out")"
rm -f "$out"

# -X drops extra file attributes for a reproducible archive.
zip -r -X "$out" "${ext_files[@]}" >/dev/null

echo "Built $out"
unzip -l "$out" | tail -n +2
