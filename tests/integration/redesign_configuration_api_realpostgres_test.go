//go:build integration && realpostgres

package integration

import (
	"context"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/prototext"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// TestRedesign_ConfigurationAPI drives the configuration reference RPCs over
// the wire against a real server and Postgres, with the admin secret and no
// access token: the catalog, the server's settings with its secrets withheld,
// the project listing, and a config write guarded by the version it read.
func TestRedesign_ConfigurationAPI(t *testing.T) {
	h := startRedesignHarness(t)
	ctx := context.Background()
	admin := h.adminClient(harnessAdminSecret)

	// ── The catalog names real settings ──────────────────────────────────
	catalog, err := admin.AdminDescribeProjectSettings(ctx, connect.NewRequest(&identitypb.AdminDescribeProjectSettingsRequest{}))
	if err != nil {
		t.Fatalf("AdminDescribeProjectSettings: %v", err)
	}
	var mode *identitypb.ProjectSettingDescriptor
	for _, s := range catalog.Msg.GetSettings() {
		if s.GetPath() == "access.mode" {
			mode = s
		}
	}
	if mode == nil || mode.GetKind() != identitypb.SettingKind_SETTING_KIND_STRING || len(mode.GetAllowedValues()) == 0 || !mode.GetMemberEditable() {
		t.Fatalf("access.mode is described as %v", mode)
	}

	// ── The server's settings, with nothing secret in them ───────────────
	settings, err := admin.AdminGetServerSettings(ctx, connect.NewRequest(&identitypb.AdminGetServerSettingsRequest{}))
	if err != nil {
		t.Fatalf("AdminGetServerSettings: %v", err)
	}
	byName := map[string]*identitypb.ServerSetting{}
	for _, s := range settings.Msg.GetSettings() {
		byName[s.GetName()] = s
	}
	if got := byName["GATEWAY_REPO_DRIVER"]; got == nil || got.GetRedacted() || got.GetValue() != "postgres" {
		t.Errorf("GATEWAY_REPO_DRIVER = %v, want postgres shown", got)
	}
	if got := byName["GATEWAY_DEFAULT_PROJECT_ID"]; got == nil || got.GetValue() != h.ProjectID || !got.GetDiffersFromDefault() {
		t.Errorf("GATEWAY_DEFAULT_PROJECT_ID = %v, want the harness's project %q", got, h.ProjectID)
	}
	for _, name := range []string{"GATEWAY_POSTGRES_DSN", "GATEWAY_ADMIN_API_SECRET", "GATEWAY_PROJECT_SECRETS_KEY"} {
		if got := byName[name]; got == nil || !got.GetRedacted() || got.GetValue() != "" || !got.GetIsSet() {
			t.Errorf("%s = %v, want it withheld and reported as set", name, got)
		}
	}
	shown := prototext.Format(settings.Msg)
	for name, secret := range map[string]string{"the database DSN": os.Getenv("GATEWAY_POSTGRES_DSN"), "the admin secret": harnessAdminSecret} {
		if secret != "" && strings.Contains(shown, secret) {
			t.Errorf("the response holds %s", name)
		}
	}

	// ── The listing finds the harness's project, as its config reads ─────
	stored, err := admin.GetProjectConfig(ctx, connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: h.ProjectID}))
	if err != nil {
		t.Fatalf("GetProjectConfig: %v", err)
	}
	var listed *identitypb.AdminProjectSummary
	seen := map[string]bool{}
	for cursor, pages := "", 0; listed == nil; pages++ {
		page, err := admin.AdminListProjects(ctx, connect.NewRequest(&identitypb.AdminListProjectsRequest{Limit: 200, Cursor: cursor}))
		if err != nil {
			t.Fatalf("AdminListProjects(cursor %q): %v", cursor, err)
		}
		for _, p := range page.Msg.GetProjects() {
			if seen[p.GetProjectId()] {
				t.Fatalf("project %s was listed twice", p.GetProjectId())
			}
			seen[p.GetProjectId()] = true
			if p.GetProjectId() == h.ProjectID {
				listed = p
			}
		}
		if cursor = page.Msg.GetNextCursor(); cursor == "" {
			break
		}
	}
	if listed == nil {
		t.Fatalf("the harness's project %s is not in the listing of %d projects", h.ProjectID, len(seen))
	}
	if listed.GetStatus() != "active" || listed.GetStorageScopeId() != h.TenantID ||
		listed.GetPrimaryAuthDomain() != h.BrandedAuthDomain || listed.GetConfigVersion() != stored.Msg.GetVersion() ||
		listed.GetCreatedAt() == nil {
		t.Fatalf("listed project = %v, want storage scope %q, primary host %q and config version %d",
			listed, h.TenantID, h.BrandedAuthDomain, stored.Msg.GetVersion())
	}

	// ── A write guarded by the version it read lands once ────────────────
	version := stored.Msg.GetVersion()
	upsert := func(expected int64) (*connect.Response[identitypb.UpsertProjectConfigResponse], error) {
		return admin.UpsertProjectConfig(ctx, connect.NewRequest(&identitypb.UpsertProjectConfigRequest{
			ProjectId: h.ProjectID, ConfigJson: stored.Msg.GetConfigJson(), ExpectedVersion: &expected,
		}))
	}
	written, err := upsert(version)
	if err != nil || written.Msg.GetVersion() != version+1 {
		t.Fatalf("write at the version read: %v, version %d, want %d", err, written.Msg.GetVersion(), version+1)
	}
	if _, err := upsert(version); connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("write at a stale version: %v, want ABORTED", err)
	}
	after, err := admin.GetProjectConfig(ctx, connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: h.ProjectID}))
	if err != nil || after.Msg.GetVersion() != version+1 {
		t.Fatalf("after a refused write the config is at version %d (err %v), want %d", after.Msg.GetVersion(), err, version+1)
	}

	// ── Only the admin secret opens them ─────────────────────────────────
	for name, client := range map[string]interface {
		AdminListProjects(context.Context, *connect.Request[identitypb.AdminListProjectsRequest]) (*connect.Response[identitypb.AdminListProjectsResponse], error)
		AdminGetServerSettings(context.Context, *connect.Request[identitypb.AdminGetServerSettingsRequest]) (*connect.Response[identitypb.AdminGetServerSettingsResponse], error)
		AdminDescribeProjectSettings(context.Context, *connect.Request[identitypb.AdminDescribeProjectSettingsRequest]) (*connect.Response[identitypb.AdminDescribeProjectSettingsResponse], error)
	}{
		"a wrong secret": h.adminClient("not-the-secret"),
		"no credential":  h.Client,
	} {
		if _, err := client.AdminListProjects(ctx, connect.NewRequest(&identitypb.AdminListProjectsRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("AdminListProjects with %s: %v, want PERMISSION_DENIED", name, err)
		}
		if _, err := client.AdminGetServerSettings(ctx, connect.NewRequest(&identitypb.AdminGetServerSettingsRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("AdminGetServerSettings with %s: %v, want PERMISSION_DENIED", name, err)
		}
		if _, err := client.AdminDescribeProjectSettings(ctx, connect.NewRequest(&identitypb.AdminDescribeProjectSettingsRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("AdminDescribeProjectSettings with %s: %v, want PERMISSION_DENIED", name, err)
		}
	}
}
