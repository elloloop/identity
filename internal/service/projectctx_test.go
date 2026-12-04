package service

import (
	"context"
	"testing"

	"github.com/elloloop/identity/internal/config"
)

// hostProjectConfig is a server whose default project is "host".
var hostProjectConfig = &config.Config{DefaultProjectID: "host"}

func TestProjectScope_RoundTrip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	if got := ProjectScopeFromContext(ctx); got != nil {
		t.Fatalf("empty context: got %+v, want nil", got)
	}

	scope := hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: "proj-1", StorageScopeID: "scope-1"})
	ctx = WithProjectScope(ctx, scope)

	got := ProjectScopeFromContext(ctx)
	if got == nil {
		t.Fatal("scope not found in context")
	}
	if got.ProjectID != "proj-1" || got.StorageScopeID != "scope-1" {
		t.Fatalf("round-trip mismatch: got %+v", got)
	}
}

func TestWithProjectScope_NilIsNoOp(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	if WithProjectScope(ctx, nil) != ctx {
		t.Fatal("WithProjectScope(nil) must return the same context unchanged")
	}
}

// The host's own project takes a host default only where its stored source is
// empty: a source an admin of the project set is their choice and stays.
func TestTakeHostDefaults_AnExplicitSourceWins(t *testing.T) {
	t.Parallel()

	empty := &ProjectScope{ProjectID: "host"}
	empty.TakeHostDefaults(hostProjectConfig)
	if !empty.CORSUsesHostDefault() {
		t.Error("cors: an empty source did not take the host default")
	}
	for name, source := range map[string]string{
		"passkey": empty.Passkey.Source, "age_gate": empty.AgeGate.Source,
		"guardian": empty.Guardian.Source, "jurisdictions": empty.Jurisdictions.Source,
	} {
		if source != IntegrationSourceHostDefault {
			t.Errorf("%s: an empty source became %q, want host_default", name, source)
		}
	}

	for _, chosen := range []string{IntegrationSourceNone, IntegrationSourceProject, IntegrationSourceHostDefault} {
		scope := &ProjectScope{
			ProjectID:     "host",
			CORSSource:    chosen,
			Passkey:       ProjectPasskeyConfig{Source: chosen},
			AgeGate:       ProjectAgeGateConfig{Source: chosen},
			Guardian:      ProjectGuardianConfig{Source: chosen},
			Jurisdictions: ProjectJurisdictionsConfig{Source: chosen},
		}
		scope.TakeHostDefaults(hostProjectConfig)
		for name, source := range map[string]string{
			"cors": scope.CORSSource, "passkey": scope.Passkey.Source, "age_gate": scope.AgeGate.Source,
			"guardian": scope.Guardian.Source, "jurisdictions": scope.Jurisdictions.Source,
		} {
			if source != chosen {
				t.Errorf("%s: an explicit %q became %q", name, chosen, source)
			}
		}
	}
}

// A relying party the project names itself is kept in place of the host's even
// when its source is empty.
func TestTakeHostDefaults_AnOwnRelyingPartyIsKept(t *testing.T) {
	t.Parallel()

	scope := &ProjectScope{ProjectID: "host", Passkey: ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://acme.example"}}
	scope.TakeHostDefaults(hostProjectConfig)
	if scope.Passkey.usesHostRelyingParty() {
		t.Fatal("the host's relying party replaced the project's own")
	}
}

// Only the host's own projects take a default, and sourceForProject decides
// which they are: the default, developer and staff projects. Another project
// is left as its config says, and so is any project when the server names none.
func TestTakeHostDefaults_OnlyTheHostsOwnProjectsTakeThem(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{DefaultProjectID: "host", DeveloperProjectID: "developer", StaffProjectID: "staff"}
	taken := func(projectID string, cfg *config.Config) bool {
		scope := &ProjectScope{ProjectID: projectID}
		scope.TakeHostDefaults(cfg)
		return scope.CORSUsesHostDefault() &&
			scope.Passkey.usesHostRelyingParty() &&
			usesHostDefault(scope.AgeGate.Source) &&
			usesHostDefault(scope.Guardian.Source) &&
			usesHostDefault(scope.Jurisdictions.Source)
	}
	for _, id := range []string{"host", "developer", "staff"} {
		if !taken(id, cfg) {
			t.Errorf("%s: the host's own project did not take the host defaults", id)
		}
	}
	for _, id := range []string{"acme", "host-2", " host", ""} {
		if taken(id, cfg) {
			t.Errorf("%q: a project that is not the host's own took the host defaults", id)
		}
	}
	if taken("host", nil) {
		t.Error("a nil config named a host project")
	}
}

// Settings the project does not use stay as stored: thresholds it sets, and a
// step-up rule it requires, are not the host's to replace.
func TestTakeHostDefaults_LeavesSettingsTheProjectDoesNotUse(t *testing.T) {
	t.Parallel()

	scope := &ProjectScope{
		ProjectID:     "host",
		Guardian:      ProjectGuardianConfig{RequireStepUp: true},
		Jurisdictions: ProjectJurisdictionsConfig{Default: "US", Thresholds: map[string]JurisdictionThresholds{"US": {ChildMaxAge: 13, AdultAge: 18}}},
	}
	scope.TakeHostDefaults(hostProjectConfig)
	if usesHostDefault(scope.Guardian.Source) {
		t.Error("a project that requires step-up took the passwordless guardian exception")
	}
	if usesHostDefault(scope.Jurisdictions.Source) {
		t.Error("a project with its own thresholds took the host's")
	}
}
