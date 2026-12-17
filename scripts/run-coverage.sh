#!/usr/bin/env bash

set -euo pipefail

# COVERAGE_PART runs one part of the atomic coverage suite so CI can fan out
# shards and merge their profiles (scripts/merge-coverage.sh). Coverage runs
# with -covermode=atomic (without -race); unit/service data-race checks live in
# scripts/run-race.sh and DB/E2E -race stress loops run nightly.
#
# Parts:
#   fast-core               unit + app + sqlite:rest + integration on one runner
#   unit                    remaining unit packages (less app, service, sqlite, postgres, static tests)
#   app                     ./internal/app
#   service | service:<i>/<n>
#   conformance:memory | conformance:sqlite | conformance:postgres
#   sqlite:rest             ./internal/repo/sqlite (excluding TestConformance)
#   integration             ./tests/integration/... (-tags=integration)
#   e2e                     ./tests/e2e/... (-tags=e2e)
#   postgres:rest           ./internal/repo/postgres/... (excluding TestConformance)
#   realpostgres | realpostgres:<i>/<n>
#   all (default)           runs every part once and writes cover.out

part="${COVERAGE_PART:-all}"
runs() {
  if [[ "$part" == "$1" ]]; then
    return 0
  fi
  if [[ "$part" == "all" ]]; then
    return 0
  fi
  if [[ "$part" == "fast-core" ]] && [[ "$1" == "unit" || "$1" == "app" || "$1" == "sqlite:rest" || "$1" == "integration" ]]; then
    return 0
  fi
  return 1
}

source "$(dirname "$0")/shard-names.sh"

rm -f cover.out cover.*.out

profiles=()
unit_coverpkg=./internal/...,./pkg/...,./cmd/...
tagged_coverpkg=./internal/...,./pkg/...

if runs unit; then
  unit_pkgs=()
  while IFS= read -r pkg; do
    [[ -n "$pkg" ]] && unit_pkgs+=("$pkg")
  done < <(list_unit_packages)
  if [[ ${#unit_pkgs[@]} -gt 0 ]]; then
    go test -count=1 -covermode=atomic -timeout=600s \
      -skip '^TestConformance$' \
      -coverprofile=cover.unit.out \
      -coverpkg="$unit_coverpkg" \
      "${unit_pkgs[@]}"
    profiles+=(cover.unit.out)
  fi
fi

if runs conformance:memory; then
  go test -count=1 -covermode=atomic -timeout=600s -v \
    -run '^TestConformance$' \
    -coverprofile=cover.conformance-memory.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/memory/...
  profiles+=(cover.conformance-memory.out)
fi

if runs app; then
  go test -count=1 -covermode=atomic -timeout=600s \
    -coverprofile=cover.app.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/app
  profiles+=(cover.app.out)
fi

if [[ "$part" == all || "$part" == service || "$part" == service:* ]]; then
  svc_run=()
  svc_profile=cover.service.out
  if [[ "$part" == service:* ]]; then
    shard="${part#service:}"
    index="${shard%/*}"
    count="${shard#*/}"
    names="$(service_shard_names "$index" "$count")"
    svc_run=(-run "^(${names})\$")
    svc_profile="cover.service-$index.out"
  fi
  go test -count=1 -covermode=atomic -timeout=600s ${svc_run[@]+"${svc_run[@]}"} \
    -coverprofile="$svc_profile" \
    -coverpkg="$unit_coverpkg" \
    ./internal/service
  profiles+=("$svc_profile")
fi

if runs conformance:sqlite; then
  go test -count=1 -covermode=atomic -timeout=600s -v \
    -run '^TestConformance$' \
    -coverprofile=cover.conformance-sqlite.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite/...
  profiles+=(cover.conformance-sqlite.out)
fi

if runs sqlite:rest; then
  go test -count=1 -covermode=atomic -timeout=600s \
    -skip '^TestConformance$' \
    -coverprofile=cover.sqlite-rest.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=(cover.sqlite-rest.out)
fi

if [[ "${RUN_INTEGRATION_COVERAGE:-}" == "1" ]] && runs integration; then
  go test -count=1 -tags=integration -covermode=atomic -timeout=180s \
    -coverprofile=cover.integration.out \
    -coverpkg="$tagged_coverpkg" \
    ./tests/integration/...
  profiles+=(cover.integration.out)
fi

if [[ "${RUN_INTEGRATION_COVERAGE:-}" == "1" ]] && { runs e2e || [[ "$part" == e2e:* ]]; }; then
  e2e_run=()
  e2e_profile=cover.e2e.out
  if [[ "$part" == e2e:* ]]; then
    shard="${part#e2e:}"
    index="${shard%/*}"
    count="${shard#*/}"
    names="$(shard_test_names "tests/e2e/*_test.go" "$index" "$count")"
    e2e_run=(-run "^(${names})\$")
    e2e_profile="cover.e2e-$index.out"
  fi
  go test -count=1 -tags=e2e -covermode=atomic -timeout=600s ${e2e_run[@]+"${e2e_run[@]}"} \
    -coverprofile="$e2e_profile" \
    -coverpkg="$tagged_coverpkg" \
    ./tests/e2e/...
  profiles+=("$e2e_profile")
fi

if [[ -n "${GATEWAY_POSTGRES_DSN:-}" ]] && { [[ "$part" == all || "$part" == realpostgres || "$part" == realpostgres:* ]]; }; then
  rp_run=()
  rp_profile=cover.realpostgres.out
  if [[ "$part" == realpostgres:* ]]; then
    shard="${part#realpostgres:}"
    index="${shard%/*}"
    count="${shard#*/}"
    names="$(shard_test_names "tests/integration/*_test.go" "$index" "$count" \
      TestAccountClassificationRealPostgres \
      TestRealPostgres_RepositorySmoke \
      TestRealBackend_ConcurrentSignupSameEmailCreatesOneUser \
      TestRealBackend_RefreshReplayAcrossReplicasRevokesSessions \
      TestNonHumanIdentityEnrollment_StaleSignInIsRefused \
      TestNonHumanIdentityOperator_HappyPathsAndARevokedGrant \
      TestNonHumanIdentityRotation_LimitsAndReplay \
      TestNonHumanIdentitySessions_RevocationReachesACachingReplica \
      TestRedesign_ProjectConsole_OwnerManagesUsers \
      TestRealBackend_ConcurrentRefreshRotationAcrossReplicas)"
    rp_run=(-run "^(${names})\$")
    rp_profile="cover.realpostgres-$index.out"
  fi
  go test -count=1 -tags="integration realpostgres" -covermode=atomic -timeout=900s ${rp_run[@]+"${rp_run[@]}"} \
    -coverprofile="$rp_profile" \
    -coverpkg="$tagged_coverpkg" \
    ./tests/integration/...
  profiles+=("$rp_profile")
fi

if [[ -n "${GATEWAY_TEST_POSTGRES_DSN:-}" ]] && runs conformance:postgres; then
  go test -count=1 -covermode=atomic -timeout=600s -v \
    -run '^TestConformance$' \
    -coverprofile=cover.conformance-postgres.out \
    -coverpkg="$tagged_coverpkg" \
    ./internal/repo/postgres/...
  profiles+=(cover.conformance-postgres.out)
fi

if [[ -n "${GATEWAY_TEST_POSTGRES_DSN:-}" ]] && runs postgres:rest; then
  go test -count=1 -covermode=atomic -timeout=600s \
    -skip '^TestConformance$' \
    -coverprofile=cover.postgres-rest.out \
    -coverpkg="$tagged_coverpkg" \
    ./internal/repo/postgres/...
  profiles+=(cover.postgres-rest.out)
fi

if [[ "$part" == all ]]; then
  bash "$(dirname "$0")/merge-coverage.sh" cover.out "${profiles[@]}"
fi
