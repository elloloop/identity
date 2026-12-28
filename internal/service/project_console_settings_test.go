package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	testConsoleAdmin     = "user-an-admin"
	consoleTestIP        = "203.0.113.7"
	consoleTestUserAgent = "test-agent"
)

// consoleTrier is a SettingsTrier that answers what it was given and keeps
// what it was asked last.
type consoleTrier struct {
	left int
	err  error

	asked     int
	projectID string
	was       int64
	next      string
}

func (c *consoleTrier) Try(_ context.Context, projectID string, was int64, next string) (int, error) {
	c.asked++
	c.projectID, c.was, c.next = projectID, was, next
	return c.left, c.err
}

// consoleStarts is a ProjectStarts that gives every project the same
// configuration and keeps the ids it was asked for.
type consoleStarts struct {
	config string
	err    error
	asked  []string
}

func (c *consoleStarts) NewConfig(projectID string) (string, error) {
	c.asked = append(c.asked, projectID)
	return c.config, c.err
}

// consoleLeaver is a ConsoleLeavers that keeps whose things it ended, and in
// which project.
type consoleLeaver struct {
	err  error
	left [][2]string
}

func (c *consoleLeaver) ConsoleLeft(ctx context.Context, accountID string) error {
	c.left = append(c.left, [2]string{identity.ProjectOf(ctx).ID, accountID})
	return c.err
}

// inProjectTx runs do as one transaction of projectID on the fake members:
// an error of do leaves them as they were.
func (f *consoleFixture) inProjectTx(ctx context.Context, projectID string, do func(context.Context) error) error {
	before := maps.Clone(f.members.byProject[projectID])
	err := do(identity.WithProject(ctx, identity.Project{ID: projectID}))
	if err != nil {
		f.members.byProject[projectID] = before
	}
	return err
}

// consoleCallerIn is a call by userID, signed in to the console's project,
// that is about projectID.
func consoleCallerIn(projectID, userID string) context.Context {
	ctx := WithProjectScope(context.Background(), &ProjectScope{ProjectID: projectID})
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, ProjectID: testConsoleProject})
}

// newWaysConsole is a console whose owners may edit every section there is by
// default, a project with an owner and an admin, and what a try is asked.
func newWaysConsole(t *testing.T) (*consoleFixture, *consoleTrier) {
	t.Helper()
	f := newLinksConsole(t)
	f.users.put(testConsoleProject, testConsoleAdmin, "admin@example.com")
	f.settings.version[testUsersProject] = 4
	trier := &consoleTrier{}
	f.svc.tries = trier
	return f, trier
}

func waysShown(t *testing.T, settingsJSON string) identity.ProjectWays {
	t.Helper()
	var shown struct {
		Ways identity.ProjectWays `json:"ways"`
	}
	require.NoError(t, json.Unmarshal([]byte(settingsJSON), &shown))
	return shown.Ways
}

func TestConsoleSettings_WhatOnlyAnOwnerChanges(t *testing.T) {
	const (
		programs = "ways.programs.on"
		merging  = "ways.merge_accounts"
	)
	for _, c := range []struct {
		name, stored, change string
		only                 string // the setting that is an owner's, and empty where an admin may make the change
	}{
		{"programs turned on", `{}`, `{"ways":{"programs":{"on":true}}}`, programs},
		{"programs turned off", `{"ways":{"programs":{"on":true}}}`, `{"ways":{"programs":{"on":false}}}`, programs},
		{"programs turned off by saying nothing of them", `{"ways":{"programs":{"on":true}}}`, `{"ways":{"max_emails":2}}`, programs},
		{"every way taken back", `{"ways":{"programs":{"on":true}}}`, `{"ways":null}`, programs},
		{"merging turned on", `{}`, `{"ways":{"merge_accounts":true}}`, merging},
		{"merging turned off", `{"ways":{"merge_accounts":true}}`, `{"ways":{"merge_accounts":false}}`, merging},
		{"both as they are, and something else", `{"ways":{"merge_accounts":true,"programs":{"on":true}}}`, `{"ways":{"max_emails":2,"merge_accounts":true,"programs":{"on":true}}}`, ""},
		{"another setting of programs", `{}`, `{"ways":{"programs":{"codes":true}}}`, ""},
	} {
		for _, role := range []struct{ name, userID string }{{"an owner", testConsoleOwner}, {"an admin", testConsoleAdmin}} {
			for _, tryOnly := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s by %s, tried only %t", c.name, role.name, tryOnly), func(t *testing.T) {
					f, _ := newWaysConsole(t)
					f.settings.config[testUsersProject] = c.stored

					_, _, _, err := f.svc.UpdateProjectSettings(consoleCallerIn(testUsersProject, role.userID), role.userID, testUsersProject,
						c.change, 4, tryOnly, consoleTestIP, consoleTestUserAgent)

					if c.only == "" || role.userID == testConsoleOwner {
						require.NoError(t, err)
						return
					}
					require.ErrorIs(t, err, ErrPermissionDenied)
					require.ErrorContains(t, err, c.only)
					assert.Equal(t, c.stored, f.settings.config[testUsersProject])
					assert.Zero(t, f.settings.writes)
				})
			}
		}
	}
}

func TestConsoleUpdateTryOnly(t *testing.T) {
	const change = `{"ways":{"max_emails":2}}`
	by := func(f *consoleFixture, userID, change string, version int64, tryOnly bool) (string, int64, int, error) {
		return f.svc.UpdateProjectSettings(consoleCallerIn(testUsersProject, userID), userID, testUsersProject, change, version, tryOnly, consoleTestIP, consoleTestUserAgent)
	}

	t.Run("two tenants nobody could enter", func(t *testing.T) {
		f, trier := newWaysConsole(t)
		trier.left = 2

		shown, version, left, err := by(f, testConsoleOwner, change, 4, true)

		require.NoError(t, err)
		assert.Equal(t, 2, left)
		assert.Equal(t, int64(4), version, "the version there is")
		assert.Equal(t, settings.DefaultWays(), waysShown(t, shown), "the settings there are")
		assert.Equal(t, testUsersProject, trier.projectID)
		assert.Equal(t, int64(4), trier.was)
		tried, err := ParseProjectConfig(trier.next)
		require.NoError(t, err)
		assert.EqualValues(t, 2, tried.Ways.MaxEmails)

		assert.Zero(t, f.settings.writes)
		assert.Equal(t, "{}", f.settings.config[testUsersProject])
		assert.Empty(t, f.audit.events)
	})

	t.Run("a link base nobody is told of yet", func(t *testing.T) {
		f, trier := newWaysConsole(t)

		_, version, left, err := by(f, testConsoleOwner, `{"look":{"link_base":"https://app.acme.example"}}`, 4, true)

		require.NoError(t, err)
		assert.Equal(t, int64(4), version)
		assert.Zero(t, left)
		assert.Equal(t, 1, trier.asked)
		assert.Empty(t, f.audit.events)
	})

	t.Run("what is refused is refused the same", func(t *testing.T) {
		for name, tc := range map[string]struct {
			by      string
			change  string
			version int64
			want    error
		}{
			"an old version":           {testConsoleOwner, change, 3, ErrProjectConfigConflict},
			"a section of the host":    {testConsoleOwner, `{"oauth":{"hub":true}}`, 4, ErrInvalidArgument},
			"a value that may not be":  {testConsoleOwner, `{"access":{"mode":"no-such-mode"}}`, 4, ErrInvalidArgument},
			"somebody else's project":  {"user-someone-else", change, 4, ErrPermissionDenied},
			"a link base, by an admin": {testConsoleAdmin, `{"look":{"link_base":"https://app.acme.example"}}`, 4, ErrPermissionDenied},
		} {
			t.Run(name, func(t *testing.T) {
				f, trier := newWaysConsole(t)
				f.users.put(testConsoleProject, "user-someone-else", "else@example.com")

				_, _, _, tried := by(f, tc.by, tc.change, tc.version, true)
				_, _, _, written := by(f, tc.by, tc.change, tc.version, false)

				require.ErrorIs(t, tried, tc.want)
				require.ErrorIs(t, written, tc.want)
				assert.Equal(t, written.Error(), tried.Error())
				assert.Zero(t, trier.asked, "it is refused before anybody's tenants are read")
				assert.Zero(t, f.settings.writes)
			})
		}
	})

	t.Run("what the try refuses", func(t *testing.T) {
		f, trier := newWaysConsole(t)
		trier.err = identity.Refuse(connect.CodeFailedPrecondition, refusal.SettingShutsOut, "No.")

		_, _, _, err := by(f, testConsoleOwner, change, 4, true)

		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, refusal.SettingShutsOut, refused.Reason)
	})

	t.Run("somebody saved while it was tried", func(t *testing.T) {
		f, trier := newWaysConsole(t)
		trier.err = settings.ErrConflict

		_, _, _, err := by(f, testConsoleOwner, change, 4, true)

		require.ErrorIs(t, err, ErrProjectConfigConflict)
	})

	t.Run("a server that cannot try", func(t *testing.T) {
		f, _ := newWaysConsole(t)
		f.svc.tries = nil

		_, _, _, err := by(f, testConsoleOwner, change, 4, true)

		require.ErrorIs(t, err, ErrUnimplemented)
		assert.Zero(t, f.settings.writes)
	})
}

func TestConsoleUpdateWays(t *testing.T) {
	const change = `{"ways":{"max_emails":2,"addresses_listed":false}}`
	by := func(f *consoleFixture, userID, projectID, change string) (string, int64, int, error) {
		return f.svc.UpdateProjectSettings(consoleCallerIn(projectID, userID), userID, projectID, change, f.settings.version[projectID], false, consoleTestIP, consoleTestUserAgent)
	}

	t.Run("an admin", func(t *testing.T) {
		f, trier := newWaysConsole(t)

		shown, version, left, err := by(f, testConsoleAdmin, testUsersProject, change)

		require.NoError(t, err)
		assert.Equal(t, int64(5), version)
		assert.Zero(t, left)
		assert.Zero(t, trier.asked, "a write is judged by the store that writes it")
		want := settings.DefaultWays()
		want.MaxEmails, want.AddressesListed = 2, false
		assert.Equal(t, want, waysShown(t, shown))
		stored, err := ParseProjectConfig(f.settings.config[testUsersProject])
		require.NoError(t, err)
		assert.Equal(t, want, stored.Ways)

		require.Equal(t, []string{string(audit.EventProjectSettingsUpdated)}, f.audit.events)
		assert.Equal(t, testConsoleProject, f.audit.projects[0], "the console account's own project keeps the line")
		assert.Equal(t, testConsoleAdmin, f.audit.actors[0])
		assert.Equal(t, consoleTestIP, f.audit.ips[0])
		assert.Equal(t, consoleTestUserAgent, f.audit.uas[0])
		assert.Equal(t, map[string]any{"project_id": testUsersProject, "sections": []any{"ways"}}, f.auditDetails(t, 0))
	})

	t.Run("somebody who is no member", func(t *testing.T) {
		f, _ := newWaysConsole(t)
		f.users.put(testConsoleProject, "user-someone-else", "else@example.com")

		_, _, _, err := by(f, "user-someone-else", testUsersProject, change)

		require.ErrorIs(t, err, ErrPermissionDenied)
		assert.Zero(t, f.settings.writes)
	})

	t.Run("a section kept from owners", func(t *testing.T) {
		f, _ := newWaysConsole(t)
		f.setConsole(`{"owner_editable_settings":["access"]}`)

		_, _, _, err := by(f, testConsoleOwner, testUsersProject, change)

		require.ErrorIs(t, err, ErrInvalidArgument)
		require.ErrorContains(t, err, "ways")
		assert.Zero(t, f.settings.writes)
	})

	t.Run("the host's own project", func(t *testing.T) {
		f, _ := newWaysConsole(t)
		f.members.add(testConsoleProject, testConsoleOwner, ProjectRoleOwner)
		before := f.settings.config[testConsoleProject]

		_, _, _, err := by(f, testConsoleOwner, testConsoleProject, change)

		require.ErrorIs(t, err, ErrPermissionDenied)
		assert.Equal(t, before, f.settings.config[testConsoleProject])
	})

	t.Run("only an owner moves the link base", func(t *testing.T) {
		const move = `{"look":{"link_base":"https://app.acme.example"}}`
		f, _ := newWaysConsole(t)

		_, _, _, err := by(f, testConsoleAdmin, testUsersProject, move)
		require.ErrorIs(t, err, ErrPermissionDenied)
		assert.Zero(t, f.settings.writes)

		_, _, _, err = by(f, testConsoleOwner, testUsersProject, move)
		require.NoError(t, err)
		moved := f.auditOf(audit.EventProjectLinkBaseChanged)
		require.Len(t, moved, 1)
		assert.Equal(t, testConsoleProject, f.audit.projects[moved[0]])
		assert.Equal(t, testUsersProject, f.audit.targets[moved[0]])
	})
}

func TestConsoleCreateProjectStarts(t *testing.T) {
	create := func(f *consoleFixture) (*MemberProject, error) {
		return f.svc.CreateProject(consoleCtx(), testConsoleOwner, "Acme Storefront", "", "")
	}

	t.Run("its id and its settings are stored together", func(t *testing.T) {
		f := newConsoleFixture(t, true)
		starts := &consoleStarts{config: `{"ways":{"max_emails":2}}`}
		f.svc.starts = starts

		_, err := create(f)

		require.NoError(t, err)
		require.Len(t, f.members.created, 1)
		stored := f.members.created[0]
		assert.NotEmpty(t, stored.ID)
		assert.Equal(t, []string{stored.ID}, starts.asked, "the settings are made for the id the project gets")
		assert.JSONEq(t, starts.config, stored.ConfigJSON)
	})

	t.Run("no settings, no project", func(t *testing.T) {
		f := newConsoleFixture(t, true)
		noKey := errors.New("no key to encrypt with")
		f.svc.starts = &consoleStarts{err: noKey}

		_, err := create(f)

		require.ErrorIs(t, err, noKey)
		assert.Empty(t, f.members.created)
		assert.Empty(t, f.audit.events)
	})

	t.Run("a server that starts projects with nothing", func(t *testing.T) {
		f := newConsoleFixture(t, true)

		_, err := create(f)

		require.NoError(t, err)
		require.Len(t, f.members.created, 1)
		assert.Empty(t, f.members.created[0].ID, "the store makes it")
		assert.Empty(t, f.members.created[0].ConfigJSON)
	})

	t.Run("what the host gives", func(t *testing.T) {
		f := newConsoleFixture(t, true)
		host := settings.Defaults()
		host.Ways.MaxEmails = 2
		host.Ways.AddressesListed = false
		host.Look.Name = "Beta"
		host.Look.SenderAddress = "mail@beta.example"
		host.Look.CodeInSubject = false
		f.svc.starts = settings.New(settings.Deps{Host: host, Seals: testSecretVault()})

		_, err := create(f)

		require.NoError(t, err)
		stored, err := ParseProjectConfig(f.members.created[0].ConfigJSON)
		require.NoError(t, err)
		assert.EqualValues(t, 2, stored.Ways.MaxEmails)
		assert.False(t, stored.Ways.AddressesListed)
		assert.False(t, stored.Look.CodeInSubject)
		assert.Empty(t, stored.Look.Name, "the host's name is not the project's")
		assert.Empty(t, stored.Look.SenderAddress)
		assert.Zero(t, stored.AddressKeys, "a project that keeps addresses needs no key")
		written := decodeForTest(t, f.members.created[0].ConfigJSON)
		for _, section := range wholeSections {
			assert.Contains(t, written, section, "it is written out, so a later change of the host changes nothing here")
		}
	})

	t.Run("a host that keeps digests gives it a key", func(t *testing.T) {
		f := newConsoleFixture(t, true)
		host := settings.Defaults()
		host.Ways.AddressesKept = "digest_of_work"
		vault := testSecretVault()
		f.svc.starts = settings.New(settings.Deps{Host: host, Seals: vault})

		_, err := create(f)

		require.NoError(t, err)
		created := f.members.created[0]
		stored, err := ParseProjectConfig(created.ConfigJSON)
		require.NoError(t, err)
		assert.EqualValues(t, 1, stored.AddressKeys.Version)
		_, err = vault.OpenRecordSecret(created.ID, "address_keys:1", stored.AddressKeys.KeyEnc)
		require.NoError(t, err, "it opens for this project")
		_, err = vault.OpenRecordSecret(testOtherProject, "address_keys:1", stored.AddressKeys.KeyEnc)
		require.Error(t, err, "and for no other")
	})
}

func TestConsoleAllows(t *testing.T) {
	f := newConsoleFixture(t, true)
	f.addProject(testOtherProject, ProjectAccessConfig{})
	f.setConsole(`{"owner_user_actions":["invite"],"owner_integrations":["scim"]}`)
	// The project the call is about says the opposite, and has no say in it.
	f.settings.config[testOtherProject] = `{"console":{"owner_user_actions":["delete"],"owner_integrations":["webhooks"]}}`
	ctx := consoleCallerIn(testOtherProject, testConsoleOwner)

	for name, tc := range map[string]struct {
		allows  func(context.Context, string) (bool, error)
		of      string
		want    bool
		unknown bool
	}{
		"an action that is on":         {allows: f.svc.AllowsUserAction, of: OwnerUserActionInvite, want: true},
		"an action that is off":        {allows: f.svc.AllowsUserAction, of: OwnerUserActionDelete},
		"an action nobody knows":       {allows: f.svc.AllowsUserAction, of: "promote", unknown: true},
		"an integration that is on":    {allows: f.svc.AllowsIntegration, of: OwnerIntegrationSCIM, want: true},
		"an integration that is off":   {allows: f.svc.AllowsIntegration, of: OwnerIntegrationWebhooks},
		"an integration nobody knows":  {allows: f.svc.AllowsIntegration, of: "fax", unknown: true},
		"an integration with no name":  {allows: f.svc.AllowsIntegration, unknown: true},
		"an action by an integration":  {allows: f.svc.AllowsUserAction, of: OwnerIntegrationSCIM, unknown: true},
		"an integration by its action": {allows: f.svc.AllowsIntegration, of: OwnerUserActionInvite, unknown: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := tc.allows(ctx, tc.of)
			if tc.unknown {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("settings that cannot be read", func(t *testing.T) {
		unread := newConsoleFixture(t, true)
		delete(unread.settings.config, testConsoleProject)
		_, err := unread.svc.AllowsUserAction(ctx, OwnerUserActionInvite)
		require.ErrorIs(t, err, ErrNotFound)
		_, err = unread.svc.AllowsIntegration(ctx, OwnerIntegrationSCIM)
		require.ErrorIs(t, err, ErrNotFound)
	})
}

func TestRequireConsoleAccountAsksTheToken(t *testing.T) {
	scoped := func(projectID string) context.Context {
		return WithProjectScope(context.Background(), &ProjectScope{ProjectID: projectID})
	}
	tokenOf := func(ctx context.Context, projectID string) context.Context {
		return identity.WithCaller(ctx, identity.Caller{UserID: testConsoleOwner, ProjectID: projectID})
	}

	for name, tc := range map[string]struct {
		ctx      context.Context
		callerID string
		want     error
	}{
		"the console's token, about another project": {ctx: tokenOf(scoped(testOtherProject), testConsoleProject), callerID: testConsoleOwner},
		"the console's token, about the console":     {ctx: tokenOf(scoped(testConsoleProject), testConsoleProject), callerID: testConsoleOwner},
		"a token of the project it is about":         {ctx: tokenOf(scoped(testOtherProject), testOtherProject), callerID: testConsoleOwner, want: ErrPermissionDenied},
		"another project's token, about the console": {ctx: tokenOf(scoped(testConsoleProject), testOtherProject), callerID: testConsoleOwner, want: ErrPermissionDenied},
		"a token that says no project":               {ctx: tokenOf(scoped(testConsoleProject), ""), callerID: testConsoleOwner, want: ErrPermissionDenied},
		"a request of the console's project":         {ctx: scoped(testConsoleProject), callerID: testConsoleOwner},
		"a request of another project":               {ctx: scoped(testOtherProject), callerID: testConsoleOwner, want: ErrPermissionDenied},
		"neither":                                    {ctx: context.Background(), callerID: testConsoleOwner, want: ErrPermissionDenied},
		"nobody signed in":                           {ctx: scoped(testConsoleProject), want: ErrUnauthenticated},
		"an account that is not active":              {ctx: tokenOf(scoped(testOtherProject), testConsoleProject), callerID: "user-who-left", want: ErrPermissionDenied},
		"an account there is not":                    {ctx: tokenOf(scoped(testOtherProject), testConsoleProject), callerID: "user-nobody", want: ErrPermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			f := newConsoleFixture(t, true)
			f.addProject(testOtherProject, ProjectAccessConfig{})
			// The same id is somebody else's in the other project.
			f.users.put(testOtherProject, testConsoleOwner, "somebody@example.com")
			f.users.set(testConsoleProject, &User{ID: "user-who-left", Email: "left@example.com", EmailVerified: true, Status: identity.StatusDeactivated})

			caller, err := f.svc.requireConsoleAccount(tc.ctx, tc.callerID)

			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "owner@example.com", caller.user.Email, "the account is the console's")
		})
	}

	t.Run("each call says which project it is about", func(t *testing.T) {
		f, call := newSecretsConsole(t)
		// The account does not exist, so an answer about the project shows
		// that the project is asked first.
		call.CallerID, call.ProjectID = "user-nobody", "  "
		ctx := consoleCtx()
		for name, ask := range map[string]func() error{
			"GetProjectSettings": func() error {
				_, _, _, err := f.svc.GetProjectSettings(ctx, call.CallerID, call.ProjectID)
				return err
			},
			"UpdateProjectSettings": func() error {
				_, _, _, err := f.svc.UpdateProjectSettings(ctx, call.CallerID, call.ProjectID, "{}", 0, false, "", "")
				return err
			},
			"ListProjectSecrets": func() error {
				_, err := f.svc.ListProjectSecrets(ctx, call)
				return err
			},
			"SetProjectSecret": func() error {
				_, err := f.svc.SetProjectSecret(ctx, call, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
				return err
			},
		} {
			err := ask()
			require.ErrorIs(t, err, ErrInvalidArgument, name)
			require.ErrorContains(t, err, "project_id", name)
		}
	})
}

func TestRemovingAnOwnerEndsWhatTheyMade(t *testing.T) {
	leaving := func(t *testing.T) (*consoleFixture, *consoleLeaver) {
		t.Helper()
		f := newOwnersFixture(t)
		f.members.add(testAppointedProject, testConsoleOwner, ProjectRoleOwner)
		leaver := &consoleLeaver{}
		f.svc.leavers, f.svc.inProject = leaver, f.inProjectTx
		return f, leaver
	}
	owner := [][2]string{{testAppointedProject, testConsoleOwner}}

	t.Run("by the console", func(t *testing.T) {
		f, leaver := leaving(t)
		require.NoError(t, f.svc.removeMember(context.Background(), testAppointedProject, testConsoleOwner, ""))
		assert.Equal(t, owner, leaver.left)
		assert.Empty(t, f.members.role(testAppointedProject, testConsoleOwner))
		assert.Len(t, f.auditOf(audit.EventProjectMemberRemoved), 1)
	})

	t.Run("by the staff", func(t *testing.T) {
		f, leaver := leaving(t)
		admin := newAdminFixture().svc.WithProjectConsole(f.svc)
		require.NoError(t, admin.AdminRemoveProjectMember(asOperator(context.Background()), testAppointedProject, testConsoleOwner, ""))
		assert.Equal(t, owner, leaver.left)
		assert.Empty(t, f.members.role(testAppointedProject, testConsoleOwner))
	})

	t.Run("what they made does not end, and they stay", func(t *testing.T) {
		f, leaver := leaving(t)
		leaver.err = errors.New("the database is gone")
		err := f.svc.removeMember(context.Background(), testAppointedProject, testConsoleOwner, "")
		require.ErrorIs(t, err, leaver.err)
		assert.Equal(t, ProjectRoleOwner, f.members.role(testAppointedProject, testConsoleOwner))
		assert.Empty(t, f.auditOf(audit.EventProjectMemberRemoved))
	})

	t.Run("somebody who is no member", func(t *testing.T) {
		f, leaver := leaving(t)
		require.ErrorIs(t, f.svc.removeMember(context.Background(), testAppointedProject, "user-nobody", ""), ErrNotFound)
		assert.Empty(t, leaver.left)
	})

	t.Run("an appointment nobody took up", func(t *testing.T) {
		f, leaver := leaving(t)
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee})
		require.NoError(t, err)
		require.Len(t, f.members.admissions, 1)
		require.NoError(t, f.svc.removeMember(context.Background(), testAppointedProject, "", f.members.admissions[0].ID))
		assert.Empty(t, leaver.left)
		assert.Empty(t, f.members.admissions)
	})

	t.Run("no transaction to do both in", func(t *testing.T) {
		f, leaver := leaving(t)
		f.svc.inProject = nil
		require.Error(t, f.svc.removeMember(context.Background(), testAppointedProject, testConsoleOwner, ""))
		assert.Empty(t, leaver.left)
		assert.Equal(t, ProjectRoleOwner, f.members.role(testAppointedProject, testConsoleOwner))
	})
}
