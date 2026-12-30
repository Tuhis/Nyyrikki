#!/usr/bin/env bash
# The build cache the `gates` job of a pull request starts from (docs/01 D18).
# Go doesn't verify build cache entries, so whoever writes them decides what
# the gates report. Only `main` may:
#
#   save     main's `gates`, after every gate passed on a cache it compiled
#            from cold, uploads that cache to the runners' in-cluster registry.
#   publish  a job of its own, with the rights to sign that `gates` lacks,
#            signs its digest key-less (actions/attest), then points the tag
#            at it.
#   restore  a pull request's `gates` unpacks it only if the signature is by
#            ci.yml on refs/heads/main. A pull request's own runs sign as
#            refs/pull/N/merge.
#
# The registry itself is NOT trusted: it has no login, and any job in the pool
# can write to it. A pull request can replace or delete the snapshot, which
# costs later runs time and nothing else. It can also put back an older signed
# one; Go looks entries up by a hash of their inputs, so that's only slower too.
#
# Without the registry (GitHub-hosted runners, forks) each does nothing, and
# whatever goes wrong in `restore` leaves the job compiling from cold.
#
#   gates-cache.sh restore
#   gates-cache.sh save                             writes digest, size and key to $GITHUB_OUTPUT
#   gates-cache.sh publish DIGEST SIZE KEY BUNDLE
set -euo pipefail
# -e inside $(...) too: a failed upload must not pass for a saved one.
shopt -s inherit_errexit
registry=${GATES_CACHE_REGISTRY:-http://registry-cache.actions-runners.svc.cluster.local:5000}
api=$registry/v2/nyyrikki-gates/go-build
tag=main
identity="https://github.com/${GITHUB_REPOSITORY:?}/.github/workflows/ci.yml@refs/heads/main"
manifest_type=application/vnd.oci.image.manifest.v1+json
# Above this a snapshot is refused: it is unpacked next to the checkout in the
# runner's RAM-backed work volume.
max_bytes=$((4 * 1024 * 1024 * 1024))

tmp=$(mktemp -d "${RUNNER_TEMP:-/tmp}/gates-cache.XXXXXX"); trap 'rm -rf "$tmp"' EXIT

have_registry() {
  curl -fsS -m 5 -o /dev/null "$registry/v2/" 2>/dev/null || { echo "No registry at $registry: nothing to do."; return 1; }
}

# Downloads the snapshot to $tmp/snapshot and returns 0 only if main signed it.
fetch_verified() {
  local snapshot bundle
  curl -fsS -m 30 --max-filesize 65536 -H "Accept: $manifest_type" -o "$tmp/manifest" "$api/manifests/$tag" || { echo "No snapshot."; return 1; }
  snapshot=$(jq -er '.layers[0].digest' "$tmp/manifest") && bundle=$(jq -er '.layers[1].digest' "$tmp/manifest") || return 1
  [[ $snapshot =~ ^sha256:[0-9a-f]{64}$ && $bundle =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "Not a snapshot's manifest."; return 1; }
  curl -fsS -m 30 --max-filesize 1048576 -o "$tmp/bundle.json" "$api/blobs/$bundle" || return 1
  curl -fsS -m 300 --max-filesize "$max_bytes" -o "$tmp/snapshot" "$api/blobs/$snapshot" || return 1
  # Hashes the file it is given, so nothing the registry says is relied on.
  gh attestation verify "$tmp/snapshot" --bundle "$tmp/bundle.json" --repo "$GITHUB_REPOSITORY" \
    --cert-identity "$identity" >"$tmp/verify.log" 2>&1 || { cat "$tmp/verify.log"; echo "::warning::The gates' build cache isn't signed by main."; return 1; }
}

# What decides whether a new snapshot is worth uploading: the Go version, the
# dependencies and the gate tools. The repository's own packages change with
# every merge, but they are a small part of the compile.
key() {
  { go env GOVERSION; cat go.sum; grep -E '^  [A-Z_]+_VERSION: ' .github/workflows/ci.yml; } | sha256sum | cut -c1-16
}

# upload FILE: prints its digest
upload() {
  local digest location
  digest=sha256:$(sha256sum "$1" | cut -d' ' -f1)
  location=$(curl -fsS -m 30 -X POST -o /dev/null -D - "$api/blobs/uploads/" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
  [ -n "$location" ] || { echo "the registry gave no upload location" >&2; return 1; }
  case $location in /*) location=$registry$location ;; esac
  case $location in *\?*) location+="&digest=$digest" ;; *) location+="?digest=$digest" ;; esac
  curl -fsS -m 300 -o /dev/null -H 'Content-Type: application/octet-stream' -T "$1" "$location"
  echo "$digest"
}

case ${1:-} in
  restore)
    have_registry || exit 0
    if ! fetch_verified; then echo "Compiling from cold."; exit 0; fi
    cache=$(go env GOCACHE); mkdir -p "$cache"
    # -m: files get the time of now. Go deletes entries unused for 5 days by
    # their modification time, so an older snapshot would be emptied by the
    # first go command.
    if ! zstd -dcq "$tmp/snapshot" | tar -xm -C "$cache"; then
      # Half a file could pass for an entry.
      go clean -cache
      echo "::warning::The gates' build cache didn't unpack: compiling from cold."
      exit 0
    fi
    echo "Build cache from main: $(du -sh "$cache" | cut -f1), $(jq -r '.annotations.revision // "?"' "$tmp/manifest")." ;;
  save)
    have_registry || exit 0
    key=$(key)
    if fetch_verified && [ "$(jq -r '.annotations.key // ""' "$tmp/manifest")" = "$key" ]; then
      echo "The snapshot is current ($key)."; exit 0
    fi
    rm -f "$tmp/snapshot"
    tar -C "$(go env GOCACHE)" -cf - . | zstd -q -3 -T4 -o "$tmp/snapshot"
    size=$(stat -c %s "$tmp/snapshot")
    [ "$size" -le "$max_bytes" ] || { echo "::warning::The gates' build cache is $size bytes, over the limit: not saved."; exit 0; }
    digest=$(upload "$tmp/snapshot")
    printf 'digest=%s\nsize=%s\nkey=%s\n' "$digest" "$size" "$key" >> "${GITHUB_OUTPUT:-/dev/stdout}"
    echo "Uploaded $((size / 1048576)) MiB ($(du -sh "$(go env GOCACHE)" | cut -f1) unpacked), $digest." ;;
  publish)
    digest=$2 size=$3 key=$4 bundle=$5
    [[ $digest =~ ^sha256:[0-9a-f]{64}$ && $size =~ ^[0-9]+$ && $key =~ ^[0-9a-f]{16}$ ]] || { echo "bad arguments: $*" >&2; exit 2; }
    printf '{}' > "$tmp/config"
    config_digest=$(upload "$tmp/config")
    bundle_digest=$(upload "$bundle")
    jq -n --arg type "$manifest_type" --arg config "$config_digest" --arg digest "$digest" --argjson size "$size" \
      --arg bundle "$bundle_digest" --argjson bundle_size "$(stat -c %s "$bundle")" --arg key "$key" --arg revision "${GITHUB_SHA:-}" '
      { schemaVersion: 2, mediaType: $type,
        artifactType: "application/vnd.nyyrikki.gates-cache",
        config: { mediaType: "application/vnd.oci.empty.v1+json", digest: $config, size: 2 },
        layers: [ { mediaType: "application/vnd.nyyrikki.go-build.tar+zstd", digest: $digest, size: $size },
                  { mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json", digest: $bundle, size: $bundle_size } ],
        annotations: { key: $key, revision: $revision } }' > "$tmp/manifest"
    curl -fsS -m 30 -o /dev/null -X PUT -H "Content-Type: $manifest_type" --data-binary "@$tmp/manifest" "$api/manifests/$tag"
    echo "Published $digest as $tag." ;;
  *) echo "usage: gates-cache.sh restore | save | publish DIGEST SIZE KEY BUNDLE" >&2; exit 2 ;;
esac
