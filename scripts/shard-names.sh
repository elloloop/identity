#!/usr/bin/env bash

# Shared test-sharding and package-list helpers sourced by run-coverage.sh,
# run-journeys.sh and run-race.sh so package exclusions stay in sync.

# shard_test_names prints the tests of one share. The names it is given are the
# heaviest, the first the heaviest of all. They are dealt out there and back, so
# that the shares take about equally long.
shard_test_names() {
  local glob="$1" index="$2" count="$3"
  shift 3
  local heavy=("$@") all_names name
  all_names="$(grep -hoE '^func Test[A-Za-z0-9_]+' $glob | sed 's/^func //' | sort -u)"
  for name in ${heavy[@]+"${heavy[@]}"}; do
    if ! grep -qxF "$name" <<< "$all_names"; then
      echo "no test $name in $glob" >&2
      return 1
    fi
  done
  {
    if [[ ${#heavy[@]} -gt 0 ]]; then
      printf '%s\n' "${heavy[@]}"
    fi
    if [[ ${#heavy[@]} -gt 0 ]]; then
      printf '%s\n' "$all_names" | grep -vxF "${heavy[@]/#/-e}" || true
    else
      printf '%s\n' "$all_names"
    fi
  } | awk -v i="$index" -v n="$count" '{ at = (NR - 1) % n; if (int((NR - 1) / n) % 2) at = n - 1 - at } at == i - 1' | paste -sd '|' -
}

list_core_packages() {
  local module
  module="$(go list -m)"
  local excludes=(
    -e "$module/internal/repo/postgres"
    -e "$module/tests/arch"
    -e "$module/tests/docs"
    -e "$module/tests/policy"
  )
  go list ./... | grep -vxF "${excludes[@]}"
}

# The packages with a test that reads GATEWAY_TEST_POSTGRES_DSN, itself or by
# internal/store/storetest. Such a test skips without a server, so they have a
# coverage part of their own. internal/repo/postgres has its own already.
list_database_packages() {
  local module
  module="$(go list -m)"
  grep -rlE --include='*_test.go' \
    -e '"[^"]+/internal/store/storetest"' -e 'Getenv\("GATEWAY_TEST_POSTGRES_DSN"\)' \
    cmd identityserver internal pkg \
    | sed -E 's|/[^/]+$||' | sort -u | grep -vxF internal/repo/postgres \
    | sed "s|^|$module/|"
}

list_unit_packages() {
  list_core_packages | grep -vxFf <(list_database_packages)
}
