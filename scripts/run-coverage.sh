#!/usr/bin/env bash

set -euo pipefail

# COVERAGE_PART runs one part of the atomic coverage suite so CI can fan out
# shards and merge their profiles (scripts/merge-coverage.sh). Coverage runs
# with -covermode=atomic (without -race); unit/service data-race checks live in
# scripts/run-race.sh and the -race stress loops with a database run nightly.
#
# Parts:
#   unit                    packages whose tests need no database
#   database                packages with a test that reads GATEWAY_TEST_POSTGRES_DSN, which it needs
#   postgres                ./internal/repo/postgres/..., which needs it as well
#   all (default)           runs every part once and writes cover.out

part="${COVERAGE_PART:-all}"
runs() { [[ "$part" == "$1" || "$part" == all ]]; }

# Without a server the tests that need one skip. A part that is there for them must not pass that way.
if [[ "$part" == database || "$part" == postgres ]] && [[ -z "${GATEWAY_TEST_POSTGRES_DSN:-}" ]]; then
  echo "COVERAGE_PART=$part needs GATEWAY_TEST_POSTGRES_DSN" >&2
  exit 1
fi

source "$(dirname "$0")/shard-names.sh"

rm -f cover.out cover.*.out

profiles=()

# cover <name of the profile> <package>...
cover() {
  local name="$1"
  shift
  go test -count=1 -covermode=atomic -timeout=600s \
    -coverprofile="cover.$name.out" \
    -coverpkg=./internal/...,./pkg/...,./cmd/... \
    "$@"
  profiles+=("cover.$name.out")
}

if runs unit; then
  # shellcheck disable=SC2046 # one package in each word
  cover unit $(list_unit_packages)
fi

if runs database; then
  # shellcheck disable=SC2046
  cover database $(list_database_packages)
fi

if runs postgres; then
  cover postgres ./internal/repo/postgres/...
fi

if [[ "$part" == all ]]; then
  bash "$(dirname "$0")/merge-coverage.sh" cover.out "${profiles[@]}"
fi
