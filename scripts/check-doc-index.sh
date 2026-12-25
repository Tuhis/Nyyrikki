#!/usr/bin/env bash
# Fails if a design doc is missing from the index in docs/README.md.
set -euo pipefail

missing=0
find docs -maxdepth 1 -name '[0-9][0-9]-*.md' | sort | while read -r doc; do
  name=$(basename "$doc")
  if ! grep -qF "$name" docs/README.md; then
    echo "not in docs/README.md: $name"
    missing=1
  fi
done

exit "$missing"
