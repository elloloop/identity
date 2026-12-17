#!/usr/bin/env bash

# Shared test-sharding and package-list helpers sourced by run-coverage.sh
# and run-race.sh so heavy-test overrides and package exclusions stay in sync.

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

service_shard_names() {
  local index="$1" count="$2"
  shard_test_names "internal/service/*_test.go" "$index" "$count" \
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
    TestProjectNonHumanIdentities_ActionsFollowTheSetting
}

list_core_packages() {
  local exclude_service="${1:-false}"
  local module
  module="$(go list -m)"
  local excludes=(
    -e "$module/internal/repo/sqlite"
    -e "$module/internal/repo/postgres"
    -e "$module/tests/arch"
    -e "$module/tests/docs"
    -e "$module/tests/policy"
  )
  if [[ "$exclude_service" == "true" ]]; then
    excludes+=(-e "$module/internal/service")
  fi
  go list ./... | grep -vxF "${excludes[@]}"
}

list_unit_packages() {
  local module
  module="$(go list -m)"
  list_core_packages true | grep -vxF -e "$module/internal/app"
}
