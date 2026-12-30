#!/usr/bin/env bash
# Builds an image in CI, with what the runners' shared volume has of the
# build's downloads (docs/01 D18, .github/actions/setup-go):
#   scripts/ci-image.sh [docker build options…]   e.g. --target aws-executor -t NAME
#
# `docker build` can't see the volume, so the files are copied to build
# contexts of their own, which the Dockerfile mounts read-only: "ci-cache",
# the module zips and go.mod files that go.sum names and those of
# go-licenses, and for the aws-executor image "ci-awscli", the AWS CLI's zip.
#
# Nothing here is trusted or checked, except the AWS CLI's zip. Go checks
# each module in the build against go.sum or the checksum database, as
# without the volume, and gen checks the zip again. A tampered module fails
# the build. What the volume lacks is downloaded in the build; the jobs that
# run Go on the runner (gates, build) are the ones that save it.
#
# Without the volume this is a plain `docker build`, also on a developer's
# machine: the e2e (test/e2e) builds its image with this too. release.yml doesn't use
# this script.
set -euo pipefail
cd "$(dirname "$0")/.."
root=${CI_CACHE_ROOT:-/mnt/ci-cache}

# The files of a GOPROXY that a go.sum on stdin names. Upper case is written
# as ! and lower case there. Only plain relative paths come out: one of the
# go.sum files is from the volume.
files() {
  awk 'NF == 3 { if (sub(/\/go\.mod$/, "", $2)) print $1 "/@v/" $2 ".mod"; else print $1 "/@v/" $2 ".zip" }' |
    sed -E 's/[A-Z]/!\L&/g' | grep -E '^[a-z0-9][a-z0-9._~!+@/-]*$' | grep -vF '..' || true
}

modules() {
  local shared=$root/goproxy version licenses f
  version=$(sed -n 's/^ARG GO_LICENSES_VERSION=//p' Dockerfile)
  licenses=github.com/google/go-licenses/v2
  {
    files <go.sum
    printf '%s\n' "$licenses/@v/$version.mod" "$licenses/@v/$version.zip"
    if [ -f "$shared/$licenses/@v/$version.zip" ]; then
      unzip -p "$shared/$licenses/@v/$version.zip" "$licenses@$version/go.sum" | head -c 1000000 | files
    fi
  } | sort -u >"$stage/wanted"
  while IFS= read -r f; do
    if [ -f "$shared/$f" ] && [ ! -L "$shared/$f" ]; then printf '%s\0' "$f"; fi
  done <"$stage/wanted" >"$stage/found"
  mkdir "$stage/context/goproxy"
  (cd "$shared" && xargs -0 -r cp --parents -t "$stage/context/goproxy" -- <"$stage/found") || return 1
  # The modification time is the last use, for save-go-modules' trim.
  (cd "$shared" && xargs -0 -r touch -c -- <"$stage/found") || true
  echo "Modules from the volume: $(tr -dc '\0' <"$stage/found" | wc -c) files, $(du -sh "$stage/context/goproxy" | cut -f1)."
}

args=()
if mountpoint -q "$root" 2>/dev/null; then
  stage=$(mktemp -d -p "${RUNNER_TEMP:-${TMPDIR:-/tmp}}"); trap 'rm -rf "$stage"' EXIT
  mkdir "$stage/context"
  # A file that can't be copied costs the downloads, not the job.
  if ! modules; then
    echo "::warning::Go modules not read from the shared volume: the build downloads them"
    rm -rf "$stage/context/goproxy"
  fi
  # "|": on any error Go goes on to the next proxy, as in setup-go.
  args=(--build-context "ci-cache=$stage/context"
    --build-arg "GOPROXY=file:///ci-cache/goproxy|https://proxy.golang.org,direct")
  if [[ " $* " == *" aws-executor "* ]]; then
    mkdir "$stage/awscli"
    scripts/aws-cli-zip.sh restore "$root" "$stage/awscli" \
      || echo "::warning::AWS CLI not read from the shared volume: the build downloads it"
    args+=(--build-context "ci-awscli=$stage/awscli")
  fi
else
  echo "No volume at $root: the build downloads what it needs."
fi
# ${args[@]+…}: an empty array is an error to macOS's bash.
docker build ${args[@]+"${args[@]}"} "$@" .
