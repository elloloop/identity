#!/usr/bin/env bash

set -euo pipefail

# RACE_PART runs targeted -race checks without -coverpkg instrumentation so
# CI gets per-merge race detection on concurrent unit/service code without
# paying coverage + race instrumentation cost on every DB/E2E shard.
#   core             fast non-DB unit/app/pkg packages + integration stubs + fuzz seeds
#   service | service:<i>/<n>  sharded ./internal/service
#   all (default)    runs core and service

part="${RACE_PART:-all}"
source "$(dirname "$0")/shard-names.sh"

if [[ "$part" == all || "$part" == core ]]; then
  core_pkgs=()
  while IFS= read -r pkg; do
    [[ -n "$pkg" ]] && core_pkgs+=("$pkg")
  done < <(list_core_packages true)
  if [[ ${#core_pkgs[@]} -gt 0 ]]; then
    go test -count=1 -race -timeout=600s "${core_pkgs[@]}"
  fi

  if compgen -G "tests/integration/*.go" > /dev/null; then
    go test -tags=integration -count=1 -race -timeout=180s ./tests/integration/...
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
fi

if [[ "$part" == all || "$part" == service || "$part" == service:* ]]; then
  svc_run=()
  if [[ "$part" == service:* ]]; then
    shard="${part#service:}"
    index="${shard%/*}"
    count="${shard#*/}"
    names="$(service_shard_names "$index" "$count")"
    svc_run=(-run "^(${names})\$")
  fi
  go test -count=1 -race -timeout=600s ${svc_run[@]+"${svc_run[@]}"} ./internal/service
fi
