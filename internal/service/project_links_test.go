package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

func TestSourceForProject_TheHostsOwnProjectsTakeTheHostsWhenNothingIsChosen(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{DefaultProjectID: "host-default", DeveloperProjectID: "host-developers", StaffProjectID: "host-staff"}
	for _, project := range []string{"host-default", "host-developers", "host-staff"} {
		assert.Equal(t, IntegrationSourceHostDefault, sourceForProject(cfg, project, "", true), project)
		assert.Equal(t, IntegrationSourceNone, sourceForProject(cfg, project, IntegrationSourceNone, true), project+" may still choose none")
	}
	assert.Equal(t, "", sourceForProject(cfg, "acme", "", true))
	empty := &config.Config{}
	assert.Equal(t, "", sourceForProject(empty, "acme", "", true), "an unset developer or staff project is nobody's")
}

// ── Changing the link base ──────────────────────────────────────────────

const testSecondOwner = "user-second-owner"

func newLinksConsole(t *testing.T) *consoleFixture {
	t.Helper()
	f, _ := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}}`
	f.members.add(testUsersProject, testSecondOwner, ProjectRoleOwner)
	f.members.add(testUsersProject, "user-an-admin", "admin")
	return f
}

func updateLinks(f *consoleFixture, settings string) error {
	_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
	_, _, err := f.updateSettings(consoleCtx(), testConsoleOwner, testUsersProject, settings, version, "203.0.113.7", "agent")
	return err
}

func TestConsoleSettings_OnlyAnOwnerMovesALinkBase(t *testing.T) {
	const admin = "user-an-admin"
	f := newLinksConsole(t)
	f.users.put(testConsoleProject, admin, "admin@example.com")
	_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)

	_, _, err := f.updateSettings(consoleCtx(), admin, testUsersProject, `{"look":{"link_base":"https://app.acme.example"}}`, version, "", "")

	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Equal(t, "{}", f.settings.config[testUsersProject])
	assert.NotContains(t, f.audit.events, string(audit.EventProjectLinkBaseChanged))

	// The same admin still edits what is not the link base.
	_, _, err = f.updateSettings(consoleCtx(), admin, testUsersProject, `{"look":{"name":"Acme"}}`, version, "", "")
	require.NoError(t, err)
}

func TestConsoleSettings_MovingALinkBaseIsAudited(t *testing.T) {
	f := newLinksConsole(t)

	require.NoError(t, updateLinks(f, `{"look":{"link_base":"https://app.acme.example"}}`))

	found := f.auditOf(audit.EventProjectLinkBaseChanged)
	require.Len(t, found, 1)
	i := found[0]
	assert.Equal(t, testConsoleOwner, f.audit.actors[i])
	assert.Equal(t, testUsersProject, f.audit.targets[i], "the event is about the project, not the caller")
	details := f.auditDetails(t, i)
	assert.Equal(t, testUsersProject, details["project_id"])
	assert.Equal(t, map[string]any{"look.link_base": map[string]any{"from": "", "to": "https://app.acme.example"}}, details["link_bases"])

	// An edit that leaves the address alone writes no such line.
	require.NoError(t, updateLinks(f, `{"look":{"link_base":"https://app.acme.example","name":"Acme"}}`))
	assert.Len(t, f.auditOf(audit.EventProjectLinkBaseChanged), 1)
}

func TestConsoleSettings_OwnersChooseTheHostsLinksOnlyWhereTheHostLetsThem(t *testing.T) {
	f := newLinksConsole(t)
	choose := func() error { return updateLinks(f, `{"look":{"source":"host_default"}}`) }

	require.ErrorIs(t, choose(), ErrPermissionDenied)
	f.svc.serverConfig = &config.Config{TemplateMessageOwnersMayChooseHostDefault: true}
	require.ErrorIs(t, choose(), ErrPermissionDenied, "the WhatsApp switch is not the look one")
	assert.NotContains(t, f.settings.config[testUsersProject], "host_default")

	f.svc.serverConfig = &config.Config{LookOwnersMayChooseHostDefault: true}
	require.NoError(t, choose())
	assert.Contains(t, f.settings.config[testUsersProject], "host_default")
}

// ── The operator ────────────────────────────────────────────────────────

func TestUpsertProjectConfig_MovingALinkBaseIsAudited(t *testing.T) {
	f := newAdminFixture()
	projectID := seedOAuthProject(t, f)
	write := func(config string) error {
		_, _, err := f.svc.UpsertProjectConfig(asOperator(context.Background()), projectID, config, nil)
		return err
	}
	linkEvents := func() int {
		n := 0
		for _, event := range f.audit.events {
			if event == string(audit.EventProjectLinkBaseChanged) {
				n++
			}
		}
		return n
	}

	require.NoError(t, write(`{"look":{"name":"Acme"}}`))
	assert.Zero(t, linkEvents())
	require.NoError(t, write(`{"look":{"link_base":"https://app.acme.example"}}`))
	assert.Equal(t, 1, linkEvents())
	require.NoError(t, write(`{"look":{"link_base":"https://app.acme.example","name":"Acme"}}`))
	assert.Equal(t, 1, linkEvents(), "an unchanged base is not a change")
}
