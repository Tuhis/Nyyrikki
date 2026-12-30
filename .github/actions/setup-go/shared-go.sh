#!/usr/bin/env bash
# Sets up Go with modules from the shared volume (action.yml has the why).
# Without the volume it does nothing, and action.yml runs setup-go.
#   shared-go.sh 1.26.x [true]   true: use the shared build cache too
set -euo pipefail
want=$1 share_build=${2:-false}
[[ $want =~ ^1\.[0-9]+\.x$ ]] || { echo "go-version must look like 1.26.x, not '$want'" >&2; exit 2; }
root=/mnt/ci-cache
if ! mountpoint -q "$root"; then
  echo "No volume at $root: using setup-go."
  exit 0
fi
# A new CephFS volume belongs to root. Every runner has the same uid.
[ -w "$root" ] || sudo chown "$(id -u):$(id -g)" "$root"
mkdir -p "$root/goproxy"

# After "|", Go goes on to the next proxy on any error, not only when a file
# is missing: a volume that can't be read costs a download, not the job. A
# failed checksum still fails the job.
export GOPROXY="file://$root/goproxy|https://proxy.golang.org,direct"

# The latest patch, as setup-go's check-latest: govulncheck flags fixed
# standard-library vulnerabilities in older patches (docs/01 D1). The short
# list has the two supported minors, the long one every release.
latest() {
  curl -fsS --compressed --retry 3 --retry-all-errors --max-time 60 "https://go.dev/dl/?mode=json$1" |
    jq -r --arg p "go${want%x}" '[.[] | select(.stable and (.version | startswith($p))) | .version][0] // empty'
}
version=$(latest "")
[ -n "$version" ] || version=$(latest "&include=all")
[[ $version =~ ^go1\.[0-9]+\.[0-9]+$ ]] || { echo "no Go release found for $want" >&2; exit 1; }

# If the runner image's Go is that version, this is that Go and nothing is
# fetched. Otherwise it fetches the toolchain as a module and checks it
# against the checksum database. Its bin directory goes first on PATH, so
# gofmt is the same version, and GOTOOLCHAIN=local as setup-go sets it.
goroot=$(GOTOOLCHAIN=$version go env GOROOT)
[ "$("$goroot/bin/go" env GOVERSION)" = "$version" ] || { echo "$goroot is not $version" >&2; exit 1; }
echo "$goroot/bin" >> "$GITHUB_PATH"
{
  echo "GOPROXY=$GOPROXY"
  echo "GOTOOLCHAIN=local"
} >> "$GITHUB_ENV"
echo "used=true" >> "$GITHUB_OUTPUT"

# Only with room to spare: a build that fills the volume fails with "disk
# quota exceeded". save-go-modules trims it.
if [ "$share_build" = true ]; then
  free=$(df --output=avail -BG "$root" | tail -n 1 | tr -dc 0-9)
  if [ "${free:-0}" -ge 10 ]; then
    mkdir -p "$root/go-build"
    echo "GOCACHE=$root/go-build" >> "$GITHUB_ENV"
    echo "Build cache: $root/go-build, shared with other pull requests."
  else
    echo "::warning::${free:-0} GiB free on the shared volume: compiling with this job's own build cache"
  fi
fi
echo "$version, modules from $root/goproxy (${CI_CACHE_NODE:-this node})"
df -h "$root"
