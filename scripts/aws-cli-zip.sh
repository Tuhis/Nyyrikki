#!/usr/bin/env bash
# Keeps the pinned AWS CLI build (80 MB, docs/11 D12) on the volume CI's
# runners share (docs/01 D18):
#   scripts/aws-cli-zip.sh restore ROOT DIR   copy it from the volume to DIR
#   scripts/aws-cli-zip.sh save ROOT DIR      copy it from DIR to the volume
#
# Every job in the pool can write to the volume, so nothing on it is
# trusted: restore copies the zip to DIR, which is the job's own, and only
# then checks the copy against pin.txt. Never point the generator's cache at
# the volume: it checks the hash, then opens the file again.
#
# Only the x86_64 build, which gates and CI's executor image use. Without
# the volume this does nothing, and whoever needs the zip downloads it.
set -euo pipefail
[ $# -eq 3 ] || { echo "usage: $0 restore|save ROOT DIR" >&2; exit 2; }
root=$2 dir=$3 shared=$2/awscli
pin=$(dirname "$0")/../internal/awstarget/table/pin.txt
mountpoint -q "$root" || { echo "No volume at $root."; exit 0; }

version=$(awk '$1 == "version" { print $2 }' "$pin")
sum=$(awk '$1 == "x86_64" { print $2 }' "$pin")
[[ $version =~ ^[0-9.]+$ && $sum =~ ^[0-9a-f]{64}$ ]] || { echo "can't read $pin" >&2; exit 1; }
name=awscli-exe-linux-x86_64-$version.zip # zipName in gen/main.go
pinned() { [ -f "$1" ] && echo "$sum  $1" | sha256sum --check --status; }

case $1 in
  restore)
    [ -f "$shared/$name" ] || { echo "$name isn't on the volume."; exit 0; }
    mkdir -p "$dir"
    tmp=$(mktemp -p "$dir"); trap 'rm -f "$tmp"' EXIT
    cp -- "$shared/$name" "$tmp"
    pinned "$tmp" || { echo "::warning::$name on the shared volume isn't the pinned build: not used"; exit 0; }
    mv -T -- "$tmp" "$dir/$name"
    # The modification time is the last use, for the trim below.
    touch -c -- "$shared/$name" || true
    echo "$name from the volume." ;;
  save)
    mkdir -p "$shared"
    # Unused for 14 days, as save-go-modules does: older versions, and what
    # a killed job left behind.
    find "$shared" -ignore_readdir_race -type f -mtime +13 -print -delete
    pinned "$dir/$name" || { echo "No $name to save."; exit 0; }
    # Compared, not just looked for: a bad file there is replaced.
    if cmp -s -- "$dir/$name" "$shared/$name"; then echo "$name is on the volume."; exit 0; fi
    # Renamed into place, so no job reads half a file.
    tmp=$(mktemp -p "$shared"); trap 'rm -f "$tmp"' EXIT
    cp -- "$dir/$name" "$tmp"
    mv -T -- "$tmp" "$shared/$name"
    echo "Saved $name." ;;
  *) echo "unknown command $1" >&2; exit 2 ;;
esac
