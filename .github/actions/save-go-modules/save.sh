#!/usr/bin/env bash
# Saves this job's module zips and go.mod files to ROOT/goproxy, in the
# layout of a GOPROXY (action.yml has the why).
#   save.sh ROOT
set -euo pipefail
root=$1
mountpoint -q "$root" && [ -d "$root/goproxy" ] || { echo "No shared modules at $root."; exit 0; }
shared=$root/goproxy
cd "$(go env GOMODCACHE)/cache/download"

# Only what Go checks when it reads it back: .zip and .mod. Not .info or
# list, which have no checksum, nor .ziphash, which is one Go would trust.
list=$(mktemp); trap 'rm -f "$list"' EXIT
find . -path '*/@v/*' -type f \( -name '*.zip' -o -name '*.mod' \) -print0 > "$list"

# The modification time is the last use, for the trim below.
(cd "$shared" && xargs -0 -r touch -c --) < "$list"

# Unused for 14 days, and what a killed job left behind. Before saving, so
# that a full volume can empty itself.
trimmed=$(find "$shared" -ignore_readdir_race -type f -mtime +13 -print -delete | wc -l)

saved=0
while IFS= read -r -d '' f; do
  [ ! -e "$shared/$f" ] || continue
  mkdir -p "$shared/${f%/*}"
  # Renamed into place, so no job reads half a file.
  tmp=$shared/$f.tmp.$HOSTNAME.$$
  if ! { cp -- "$f" "$tmp" && mv -- "$tmp" "$shared/$f"; }; then
    rm -f -- "$tmp"
    exit 1
  fi
  saved=$((saved + 1))
done < "$list"

echo "Saved $saved files, trimmed $trimmed; $(du -sh "$shared" | cut -f1) for this node."
df -h "$root"
