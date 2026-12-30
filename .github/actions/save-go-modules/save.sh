#!/usr/bin/env bash
# Saves this job's module zips and go.mod files to ROOT/goproxy, in the
# layout of a GOPROXY (action.yml has the why).
# Also trims the shared build cache.
#   save.sh ROOT
set -euo pipefail
root=$1
mountpoint -q "$root" && [ -d "$root/goproxy" ] || { echo "No shared modules at $root."; exit 0; }
shared=$root/goproxy

# The build cache: what no job used for 48 hours. Go trims at 5 days, and
# gawk's volume filled up at that rate (ioio actions-runners/ci-cache.yaml).
# Exactly the files Go's own trim removes, by the time Go refreshes on use; a
# job that misses one compiles it again. At most every 6 hours per node.
build=$root/go-build
if [ -d "$build" ] && [ -z "$(find "$root/trim.stamp" -mmin -360 2>/dev/null)" ]; then
  touch "$root/trim.stamp"
  freed=$(find "$build" -mindepth 2 -maxdepth 2 -ignore_readdir_race -type f -name '*-[ad]' \
    -mmin +2880 -printf '%s\n' -delete | awk '{ b += $1 } END { printf "%d files, %.1f GiB", NR, b / 2^30 }')
  echo "Build cache: trimmed $freed; now $(du -sh "$build" 2>/dev/null | cut -f1)."
fi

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
