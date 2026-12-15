#!/usr/bin/env bash

set -euo pipefail

# COVERAGE_PART runs one part of the suite, so CI can run the parts in
# parallel and merge their profiles (scripts/merge-coverage.sh):
#   unit | unit:<i>/<n>  remaining unit packages (less app, service, sqlite,
#                        postgres, and non-coverage tests/*)
#   app | app:<i>/<n>    ./internal/app (or sharded by test name)
#   service:<i>/<n>      shard of ./internal/service split by test name
#   sqlite:p1 | sqlite:p2 | sqlite:p3  3 balanced sqlite shards covering all conformance + rest tests
#   sqlite:conformance-nhi | sqlite:conformance-core | sqlite:conformance
#   sqlite:rest:<i>/<n>  remaining ./internal/repo/sqlite tests split by test name
#   postgres:conformance | postgres:rest:<i>/<n>
#   realpostgres:<i>/<n> shard of ./tests/integration (realpostgres) by test name
#   e2e | e2e:<i>/<n>    shard of ./tests/e2e split by test name
#   integration | e2e | realpostgres | postgres
# Unset, it runs every part in turn and writes the merged cover.out.
part="${COVERAGE_PART:-all}"
runs() { [[ "$part" == all || "$part" == "$1" ]]; }

rm -f cover.out cover.*.out

profiles=()
unit_coverpkg=./internal/...,./pkg/...,./cmd/...
tagged_coverpkg=./internal/...,./pkg/...

shard_test_names() {
  local glob="$1" index="$2" count="$3"
  shift 3
  local heavy=("$@")
  {
    if [[ ${#heavy[@]} -gt 0 ]]; then
      printf '%s\n' "${heavy[@]}"
    fi
    local all_names
    all_names="$(grep -hoE '^func Test[A-Za-z0-9_]+' $glob | sed 's/^func //' | sort -u)"
    if [[ ${#heavy[@]} -gt 0 ]]; then
      printf '%s\n' "$all_names" | grep -vxF "${heavy[@]/#/-e}" || true
    else
      printf '%s\n' "$all_names"
    fi
  } | awk -v i="$index" -v n="$count" '(NR - 1) % n == i - 1' | paste -sd '|' -
}

if [[ "$part" == all || "$part" == unit || "$part" == unit:* ]]; then
  unit_pkgs=(./...)
  unit_profile=cover.unit.out
  if [[ "$part" == unit ]]; then
    module="$(go list -m)"
    unit_pkgs=()
    while IFS= read -r pkg; do
      [[ -n "$pkg" ]] && unit_pkgs+=("$pkg")
    done < <(
      go list ./... | grep -vxF \
        -e "$module/internal/app" \
        -e "$module/internal/service" \
        -e "$module/internal/repo/sqlite" \
        -e "$module/internal/repo/postgres" \
        -e "$module/tests/arch" \
        -e "$module/tests/docs" \
        -e "$module/tests/policy"
    )
  elif [[ "$part" == unit:* ]]; then
    shard="${part#unit:}"
    index="${shard%/*}"
    count="${shard#*/}"
    module="$(go list -m)"
    heavy_unit=("$module/identityserver" "$module/internal/connect")
    unit_pkgs=()
    while IFS= read -r pkg; do
      [[ -n "$pkg" ]] && unit_pkgs+=("$pkg")
    done < <({
      printf '%s\n' "${heavy_unit[@]}"
      go list ./... | grep -vxF \
        -e "$module/internal/app" \
        -e "$module/internal/service" \
        -e "$module/internal/repo/sqlite" \
        -e "$module/internal/repo/postgres" \
        -e "$module/tests/arch" \
        -e "$module/tests/docs" \
        -e "$module/tests/policy" \
        -e "$module/identityserver" \
        -e "$module/internal/connect"
    } | awk -v i="$index" -v n="$count" '(NR - 1) % n == i - 1')
    unit_profile="cover.unit-$index.out"
  fi
  if [[ ${#unit_pkgs[@]} -gt 0 ]]; then
    go test -count=1 -race -timeout=1200s \
      -coverprofile="$unit_profile" \
      -coverpkg="$unit_coverpkg" \
      "${unit_pkgs[@]}"
    profiles+=("$unit_profile")
  fi
fi

if [[ "$part" == app ]]; then
  go test -count=1 -race -timeout=600s \
    -coverprofile=cover.app.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/app
  profiles+=(cover.app.out)
elif [[ "$part" == app:* ]]; then
  shard="${part#app:}"
  index="${shard%/*}"
  count="${shard#*/}"
  names="$(shard_test_names "internal/app/*_test.go" "$index" "$count")"
  go test -count=1 -race -timeout=600s -run "^(${names})\$" \
    -coverprofile="cover.app-$index.out" \
    -coverpkg="$unit_coverpkg" \
    ./internal/app
  profiles+=("cover.app-$index.out")
fi

if [[ "$part" == service:* ]]; then
  shard="${part#service:}"
  index="${shard%/*}"
  count="${shard#*/}"
  names="$(shard_test_names "internal/service/*_test.go" "$index" "$count" \
    TestProductAgeGate_EveryIssuingPath \
    TestRefreshToken_SelectionHeldToTheTenantsLoginPolicy \
    TestRefreshToken_SelectionNeedsTheVerifiedPhoneTheTenantRequires \
    TestRefreshToken_RefusalsDoNotConsumeTheToken \
    TestRefreshToken_RefusalsAreLoggedWithTheirReason \
    TestPasswordSignup_RecoveryEmailAnswersLikeAFreeOrTakenAddress \
    TestGuardianManagement_RequiresEdgeAndStepUp \
    TestPolicy_RequireVerifiedEmailIsEachProjectsOwn \
    TestRefreshToken_TenantSelectionRefusalsAreLogged \
    TestNonHumanIdentityReactivation_NeedsAtLeastTheSuspendersAuthority \
    TestRedTeamDelegation_GrantNeverOutlivesNorRevives \
    TestOAuth_TransportFailuresAreGenericToTheCaller \
    TestDomainJoinSignup_RefusesWhatTheRuleDoesNotAdmit \
    TestProductAgeGate_IndependentOfJurisdiction \
    TestProductAgeGate_PasswordSignup \
    TestTransferNonHumanIdentity_EveryUnusableRecipientIsRefusedAlike \
    TestEmails_LinkOnTheProjectsOwnBase \
    TestEmails_BrandedByNamedProduct \
    TestRefreshToken_PhoneRuleRefusalWarnsWhereNoPhoneCanBeVerified \
    TestProjectNonHumanIdentities_ActionsFollowTheSetting)"
  go test -count=1 -race -timeout=600s -run "^(${names})\$" \
    -coverprofile="cover.service-$index.out" \
    -coverpkg="$unit_coverpkg" \
    ./internal/service
  profiles+=("cover.service-$index.out")
fi

if [[ "$part" == sqlite:p1 ]]; then
  go test -count=1 -race -timeout=600s -run '^TestConformance/sqlite/NonHumanIdentity' \
    -coverprofile=cover.sqlite-p1-conf.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=(cover.sqlite-p1-conf.out)
  all_rest="$(grep -hoE '^func Test[A-Za-z0-9_]+' internal/repo/sqlite/*_test.go | sed 's/^func //' | sort -u | grep -vxF TestConformance)"
  even_light="$({
    printf '%s\n' "$all_rest" | grep -vE 'RemovalMigration$' | grep -vxF \
      -e TestConcurrencyConformance_FileWAL \
      -e TestNewRefusesASchemaItCannotMigrateFrom \
      -e TestNonHumanIdentityStatesBackfillMigration \
      -e TestNonHumanIdentitySuspendedAuthorityMigration \
      -e TestNonHumanIdentityRenameMigration \
      -e TestNonHumanIdentityKindIndexMigration \
      -e TestNonHumanIdentityRenameRefusesRowsOutsideTheV5Rules \
      -e TestRedTeamKillSwitchHoldsAnIdentityDeactivatedUnderV5 \
      -e TestRetiredKeysTableIsKeyedByProjectAndOutlivesTheAccounts \
      -e TestNonHumanIdentitySignInDownRevokesItsSessions \
      -e TestRedTeamUpgradeKeepsAnOlderIdentityAndItsGrants \
      -e TestRetiredKeysTableComesAndGoesWith0038 || true
  } | awk '(NR - 1) % 2 == 0')"
  p1_names="$({ printf '%s\n' "$even_light"; } | grep -v '^$' | paste -sd '|' -)"
  go test -count=1 -race -timeout=600s -run "^(${p1_names})\$" \
    -coverprofile=cover.sqlite-p1-rest.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=(cover.sqlite-p1-rest.out)
elif [[ "$part" == sqlite:p2 ]]; then
  go test -count=1 -race -timeout=600s -run '^TestConformance$' -skip '^TestConformance/sqlite/NonHumanIdentity' \
    -coverprofile=cover.sqlite-p2-conf.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=(cover.sqlite-p2-conf.out)
  all_rest="$(grep -hoE '^func Test[A-Za-z0-9_]+' internal/repo/sqlite/*_test.go | sed 's/^func //' | sort -u | grep -vxF TestConformance)"
  odd_light="$({
    printf '%s\n' "$all_rest" | grep -vE 'RemovalMigration$' | grep -vxF \
      -e TestConcurrencyConformance_FileWAL \
      -e TestNewRefusesASchemaItCannotMigrateFrom \
      -e TestNonHumanIdentityStatesBackfillMigration \
      -e TestNonHumanIdentitySuspendedAuthorityMigration \
      -e TestNonHumanIdentityRenameMigration \
      -e TestNonHumanIdentityKindIndexMigration \
      -e TestNonHumanIdentityRenameRefusesRowsOutsideTheV5Rules \
      -e TestRedTeamKillSwitchHoldsAnIdentityDeactivatedUnderV5 \
      -e TestRetiredKeysTableIsKeyedByProjectAndOutlivesTheAccounts \
      -e TestNonHumanIdentitySignInDownRevokesItsSessions \
      -e TestRedTeamUpgradeKeepsAnOlderIdentityAndItsGrants \
      -e TestRetiredKeysTableComesAndGoesWith0038 || true
  } | awk '(NR - 1) % 2 == 1')"
  p2_names="$({
    printf '%s\n' "$all_rest" | grep -E 'RemovalMigration$'
    printf '%s\n' \
      TestRetiredKeysTableIsKeyedByProjectAndOutlivesTheAccounts \
      TestNonHumanIdentitySignInDownRevokesItsSessions \
      TestRedTeamUpgradeKeepsAnOlderIdentityAndItsGrants \
      TestRetiredKeysTableComesAndGoesWith0038
    printf '%s\n' "$odd_light"
  } | grep -v '^$' | paste -sd '|' -)"
  go test -count=1 -race -timeout=600s -run "^(${p2_names})\$" \
    -coverprofile=cover.sqlite-p2-rest.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=(cover.sqlite-p2-rest.out)
elif [[ "$part" == sqlite:p3 ]]; then
  p3_names="TestConcurrencyConformance_FileWAL|TestNewRefusesASchemaItCannotMigrateFrom|TestNonHumanIdentityStatesBackfillMigration|TestNonHumanIdentitySuspendedAuthorityMigration|TestNonHumanIdentityRenameMigration|TestNonHumanIdentityKindIndexMigration|TestNonHumanIdentityRenameRefusesRowsOutsideTheV5Rules|TestRedTeamKillSwitchHoldsAnIdentityDeactivatedUnderV5"
  go test -count=1 -race -timeout=600s -run "^(${p3_names})\$" \
    -coverprofile=cover.sqlite-p3.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=(cover.sqlite-p3.out)
elif [[ "$part" == sqlite:conformance-nhi ]]; then
  go test -count=1 -race -timeout=600s -run '^TestConformance/sqlite/NonHumanIdentity' \
    -coverprofile=cover.sqlite-conformance-nhi.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=(cover.sqlite-conformance-nhi.out)
elif [[ "$part" == sqlite:conformance-core ]]; then
  go test -count=1 -race -timeout=600s -run '^TestConformance$' -skip '^TestConformance/sqlite/NonHumanIdentity' \
    -coverprofile=cover.sqlite-conformance-core.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=(cover.sqlite-conformance-core.out)
elif [[ "$part" == sqlite:conformance ]]; then
  go test -count=1 -race -timeout=600s -run '^TestConformance$' \
    -coverprofile=cover.sqlite-conformance.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=(cover.sqlite-conformance.out)
elif [[ "$part" == sqlite:rest:* ]]; then
  shard="${part#sqlite:rest:}"
  index="${shard%/*}"
  count="${shard#*/}"
  all_rest="$(grep -hoE '^func Test[A-Za-z0-9_]+' internal/repo/sqlite/*_test.go | sed 's/^func //' | sort -u | grep -vxF TestConformance)"
  names="$({
    printf '%s\n' \
      TestConcurrencyConformance_FileWAL \
      TestNewRefusesASchemaItCannotMigrateFrom \
      TestNonHumanIdentitySuspendedAuthorityMigration \
      TestNonHumanIdentityRenameMigration \
      TestNonHumanIdentityRenameRefusesRowsOutsideTheV5Rules \
      TestNonHumanIdentityStatesBackfillMigration \
      TestNonHumanIdentityKindIndexMigration \
      TestRetiredKeysTableIsKeyedByProjectAndOutlivesTheAccounts \
      TestRedTeamUpgradeKeepsAnOlderIdentityAndItsGrants \
      TestNonHumanIdentitySignInDownRevokesItsSessions \
      TestRedTeamKillSwitchHoldsAnIdentityDeactivatedUnderV5 \
      TestRetiredKeysTableComesAndGoesWith0038
    printf '%s\n' "$all_rest" | grep -vxF \
      -e TestConcurrencyConformance_FileWAL \
      -e TestNewRefusesASchemaItCannotMigrateFrom \
      -e TestNonHumanIdentitySuspendedAuthorityMigration \
      -e TestNonHumanIdentityRenameMigration \
      -e TestNonHumanIdentityRenameRefusesRowsOutsideTheV5Rules \
      -e TestNonHumanIdentityStatesBackfillMigration \
      -e TestNonHumanIdentityKindIndexMigration \
      -e TestRetiredKeysTableIsKeyedByProjectAndOutlivesTheAccounts \
      -e TestRedTeamUpgradeKeepsAnOlderIdentityAndItsGrants \
      -e TestNonHumanIdentitySignInDownRevokesItsSessions \
      -e TestRedTeamKillSwitchHoldsAnIdentityDeactivatedUnderV5 \
      -e TestRetiredKeysTableComesAndGoesWith0038 || true
  } | awk -v i="$index" -v n="$count" '(NR - 1) % n == i - 1' | paste -sd '|' -)"
  go test -count=1 -race -timeout=600s -run "^(${names})\$" \
    -coverprofile="cover.sqlite-rest-$index.out" \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=("cover.sqlite-rest-$index.out")
elif [[ "$part" == sqlite:rest ]]; then
  go test -count=1 -race -timeout=600s -skip '^TestConformance$' \
    -coverprofile=cover.sqlite-rest.out \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=(cover.sqlite-rest.out)
elif [[ "$part" == sqlite:* ]]; then
  shard="${part#sqlite:}"
  index="${shard%/*}"
  count="${shard#*/}"
  names="$(shard_test_names "internal/repo/sqlite/*_test.go" "$index" "$count" \
    TestConformance TestConcurrencyConformance_FileWAL TestNewRefusesASchemaItCannotMigrateFrom)"
  go test -count=1 -race -timeout=600s -run "^(${names})\$" \
    -coverprofile="cover.sqlite-$index.out" \
    -coverpkg="$unit_coverpkg" \
    ./internal/repo/sqlite
  profiles+=("cover.sqlite-$index.out")
fi

if [[ "${RUN_INTEGRATION_COVERAGE:-}" == "1" ]] && runs integration; then
  go test -count=1 -tags=integration -race -timeout=180s \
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
  go test -count=1 -tags=e2e -race -timeout=600s ${e2e_run[@]+"${e2e_run[@]}"} \
    -coverprofile="$e2e_profile" \
    -coverpkg="$tagged_coverpkg" \
    ./tests/e2e/...
  profiles+=("$e2e_profile")
fi

if [[ -n "${GATEWAY_POSTGRES_DSN:-}" ]] && { runs realpostgres || [[ "$part" == realpostgres:* ]]; }; then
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
      TestRedesign_ProjectConsole_OwnerManagesUsers \
      TestNonHumanIdentitySessions_RevocationReachesACachingReplica \
      TestRealBackend_ConcurrentRefreshRotationAcrossReplicas)"
    rp_run=(-run "^(${names})\$")
    rp_profile="cover.realpostgres-$index.out"
  fi
  go test -count=1 -tags="integration realpostgres" -race -timeout=900s ${rp_run[@]+"${rp_run[@]}"} \
    -coverprofile="$rp_profile" \
    -coverpkg="$tagged_coverpkg" \
    ./tests/integration/...
  profiles+=("$rp_profile")
fi

if [[ -n "${GATEWAY_TEST_POSTGRES_DSN:-}" ]] && { runs postgres || [[ "$part" == postgres:* ]]; }; then
  pg_run=()
  pg_profile=cover.postgres.out
  if [[ "$part" == postgres:conformance ]]; then
    pg_run=(-run '^TestConformance$')
    pg_profile=cover.postgres-conformance.out
  elif [[ "$part" == postgres:rest:* ]]; then
    shard="${part#postgres:rest:}"
    index="${shard%/*}"
    count="${shard#*/}"
    all_pg_rest="$(grep -hoE '^func Test[A-Za-z0-9_]+' internal/repo/postgres/*_test.go | sed 's/^func //' | sort -u | grep -vxF TestConformance)"
    pg_heavy=(
      TestPostgres_Container
      TestAutoFormStore_Container
      TestControlPlaneAdminStore_Container
      TestCustomAuthDomainStore_Container
      TestLoginPolicyStore_Container
      TestMembershipStore_Container
      TestPlatformAdminStore_Container
      TestPostgres_AuditScopedToRequestProject_Container
      TestPostgres_RLS_Container
      TestPrimaryAuthDomainPolicy_Container
      TestProjectConfigCAS_Container
      TestProjectConfig_Container
      TestProjectResolver_Container
      TestProjectStore_Container
      TestProjectStore_EnsureAuthDomain_Container
      TestProjectStore_EnsureDefaultProject_Container
      TestProjectStore_ListProjects_Container
      TestSelfServiceTenants_Container
      TestSetPrimaryAuthDomainStore_Container
      TestTenantDomainStore_Container
    )
    names="$({
      printf '%s\n' "${pg_heavy[@]}"
      printf '%s\n' "$all_pg_rest" | grep -vxF "${pg_heavy[@]/#/-e}" || true
    } | awk -v i="$index" -v n="$count" '(NR - 1) % n == i - 1' | paste -sd '|' -)"
    pg_run=(-run "^(${names})\$")
    pg_profile="cover.postgres-rest-$index.out"
  elif [[ "$part" == postgres:rest ]]; then
    pg_run=(-skip '^TestConformance$')
    pg_profile=cover.postgres-rest.out
  elif [[ "$part" == postgres:* ]]; then
    shard="${part#postgres:}"
    index="${shard%/*}"
    count="${shard#*/}"
    names="$(shard_test_names "internal/repo/postgres/*_test.go" "$index" "$count" TestConformance)"
    pg_run=(-run "^(${names})\$")
    pg_profile="cover.postgres-$index.out"
  fi
  go test -count=1 -race -timeout=600s ${pg_run[@]+"${pg_run[@]}"} \
    -coverprofile="$pg_profile" \
    -coverpkg="$tagged_coverpkg" \
    ./internal/repo/postgres/...
  profiles+=("$pg_profile")
fi

if [[ "$part" == all ]]; then
  bash "$(dirname "$0")/merge-coverage.sh" cover.out "${profiles[@]}"
fi
