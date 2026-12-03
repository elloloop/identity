package service

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/elloloop/identity/internal/config"
)

// TestProjectConsole_IDVRequirementIsTheHostsToGrant: a project's owners
// cannot touch its identity-verification requirement until the host lists
// idv among the sections they edit, and even then they take the host's
// requirement for their project only where the server lets them
// (GATEWAY_IDV_OWNERS_MAY_CHOOSE_HOST_DEFAULT).
func TestProjectConsole_IDVRequirementIsTheHostsToGrant(t *testing.T) {
	const projectID = "project-a"
	f := newConsoleFixture(t, true)
	f.members.add(projectID, testConsoleOwner, ProjectRoleOwner)
	f.settings.config[projectID] = `{}`
	f.settings.version[projectID] = 2

	update := func(settings string) error {
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), testConsoleOwner, passwordSignIn(), projectID, settings, f.settings.version[projectID], "", "")
		return err
	}
	stored := func(want string) {
		t.Helper()
		if got := decodeForTest(t, f.settings.config[projectID]); !reflect.DeepEqual(got, decodeForTest(t, want)) {
			t.Fatalf("stored config = %s, want %s", f.settings.config[projectID], want)
		}
	}

	_, _, editable, err := f.svc.GetProjectSettings(consoleCtx(), testConsoleOwner, projectID)
	if err != nil {
		t.Fatalf("GetProjectSettings: %v", err)
	}
	if slices.Contains(editable, "idv") {
		t.Fatalf("editable sections %v name idv by default", editable)
	}
	if err := update(`{"idv":{"required":true}}`); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("idv by default: err = %v, want ErrInvalidArgument", err)
	}
	stored(`{}`)

	f.setConsole(`{"owner_editable_settings": ["access", "idv"]}`)
	if err := update(`{"idv":{"required_source":"host_default"}}`); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("the host default unlet: err = %v, want ErrPermissionDenied", err)
	}
	stored(`{}`)
	if err := update(`{"idv":{"required":true}}`); err != nil {
		t.Fatalf("an owner requiring verification of their own project: %v", err)
	}
	stored(`{"idv":{"required":true}}`)
	if err := update(`{"idv":{"required":true,"required_source":"none"}}`); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a requirement not in force: err = %v, want ErrInvalidArgument", err)
	}
	if err := update(`{"idv":{"required_source":"none"}}`); err != nil {
		t.Fatalf("an owner choosing none: %v", err)
	}
	stored(`{"idv":{"required_source":"none"}}`)

	f.svc.serverConfig = &config.Config{IDVOwnersMayChooseHostDefault: true}
	if err := update(`{"idv":{"required_source":"host_default"}}`); err != nil {
		t.Fatalf("the host default where the server lets owners choose it: %v", err)
	}
	stored(`{"idv":{"required_source":"host_default"}}`)
}

// TestProjectConsole_ClearingTheDefaultProjectsSourceIsChoosingTheHostDefault:
// in the default project an unset source resolves to the host's default, so
// an owner who clears a source the project chose is moving it to the host's
// requirement, which only the operator may do unless the server lets owners
// (GATEWAY_IDV_OWNERS_MAY_CHOOSE_HOST_DEFAULT). In any other project clearing
// it is choosing the project's own value.
func TestProjectConsole_ClearingTheDefaultProjectsSourceIsChoosingTheHostDefault(t *testing.T) {
	const (
		defaultProject = "project-default"
		otherProject   = "project-other"
		chose          = `{"idv":{"required_source":"none"}}`
		cleared        = `{"idv":{"required_source":""}}`
	)
	f := newConsoleFixture(t, true)
	f.setConsole(`{"owner_editable_settings": ["access", "idv"]}`)
	for _, projectID := range []string{defaultProject, otherProject} {
		f.members.add(projectID, testConsoleOwner, ProjectRoleOwner)
		f.settings.config[projectID] = chose
		f.settings.version[projectID] = 2
	}
	update := func(projectID string) error {
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), testConsoleOwner, passwordSignIn(), projectID, cleared, f.settings.version[strings.TrimSpace(projectID)], "", "")
		return err
	}

	f.svc.serverConfig = &config.Config{DefaultProjectID: defaultProject}
	if err := update(defaultProject); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("clearing the default project's source unlet: err = %v, want ErrPermissionDenied", err)
	}
	// The id as the caller sent it reaches the membership lookup trimmed,
	// so a padded one must not slip past the host's own projects either.
	for _, padded := range []string{" " + defaultProject, defaultProject + " ", "\t" + defaultProject + "\n"} {
		if err := update(padded); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("clearing the default project's source as %q: err = %v, want ErrPermissionDenied", padded, err)
		}
	}
	if got := f.settings.config[defaultProject]; !reflect.DeepEqual(decodeForTest(t, got), decodeForTest(t, chose)) {
		t.Fatalf("stored config = %s, want %s", got, chose)
	}
	if err := update(otherProject); err != nil {
		t.Fatalf("clearing another project's source is its own value: %v", err)
	}

	f.svc.serverConfig = &config.Config{DefaultProjectID: defaultProject, IDVOwnersMayChooseHostDefault: true}
	if err := update(defaultProject); err != nil {
		t.Fatalf("clearing the default project's source where the server lets owners: %v", err)
	}
}

// TestUpsertProjectConfig_IDVRequirement: the operator sets either field, and
// a config that would carry a requirement not in force, or an unknown
// source, is refused.
func TestUpsertProjectConfig_IDVRequirement(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(policyAdminSecret)
	ctx := context.Background()
	caller := OperatorCredentials{AdminSecret: policyAdminSecret}
	projectID, err := f.svc.AdminCreateProject(ctx, caller, "P", "scope-p")
	if err != nil {
		t.Fatalf("AdminCreateProject: %v", err)
	}
	for _, cfg := range []string{
		`{"idv":{"required_source":"host_default"}}`,
		`{"idv":{"required_source":"none"}}`,
		`{"idv":{"required":true,"required_source":"project"}}`,
		`{"idv":{"required":true}}`,
	} {
		stored, _, err := f.svc.UpsertProjectConfig(ctx, caller, projectID, cfg, nil)
		if err != nil {
			t.Fatalf("%s: %v", cfg, err)
		}
		if stored != cfg {
			t.Errorf("stored = %s, want %s", stored, cfg)
		}
	}
	for _, cfg := range []string{
		`{"idv":{"required_source":"inherit"}}`,
		`{"idv":{"required":true,"required_source":"host_default"}}`,
		`{"idv":{"required":true,"required_source":"none"}}`,
		`{"idv":{"required":"yes"}}`,
	} {
		if _, _, err := f.svc.UpsertProjectConfig(ctx, caller, projectID, cfg, nil); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: err = %v, want ErrInvalidArgument", cfg, err)
		}
	}
}
