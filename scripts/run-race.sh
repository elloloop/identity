#!/usr/bin/env bash

set -euo pipefail

# Targeted -race checks without -coverpkg instrumentation, so CI gets per-merge
# race detection on concurrent code without paying coverage + race
# instrumentation cost on every DB/E2E shard: the packages whose tests need no
# database, and the fuzz seeds.

source "$(dirname "$0")/shard-names.sh"

core_pkgs=()
while IFS= read -r pkg; do
  [[ -n "$pkg" ]] && core_pkgs+=("$pkg")
done < <(list_core_packages)
if [[ ${#core_pkgs[@]} -gt 0 ]]; then
  go test -count=1 -race -timeout=600s "${core_pkgs[@]}"
fi

fuzz_pkgs=()
while IFS= read -r pkg; do
  [[ -n "$pkg" ]] && fuzz_pkgs+=("$pkg")
done < <(
  grep -rEl --include='*_test.go' \
    --exclude-dir=.claude \
    --exclude-dir=.git \
    --exclude-dir=node_modules \
    '^func Fuzz[A-Za-z0-9_]+\(' . \
    | sed -E 's|/[^/]+$||' \
    | sort -u
)
if [[ ${#fuzz_pkgs[@]} -gt 0 ]]; then
  go test -race -run '^Fuzz' -timeout=120s "${fuzz_pkgs[@]}"
fi
