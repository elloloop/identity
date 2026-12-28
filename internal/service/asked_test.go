package service

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestTally(t *testing.T) {
	const window = int64(60_000)
	start := int64(1_700_000_000_000)

	t.Run("all or none", func(t *testing.T) {
		tally := NewTally(window)
		assert.True(t, tally.Take("a", 2, 3, start))
		assert.False(t, tally.Take("a", 2, 3, start), "one is left, and two were asked for")
		assert.True(t, tally.Take("a", 1, 3, start), "the refused ones took nothing")
		assert.False(t, tally.Take("a", 1, 3, start))
		assert.True(t, tally.Take("b", 3, 3, start), "each key has its own")
	})
	t.Run("a new window", func(t *testing.T) {
		tally := NewTally(window)
		assert.True(t, tally.Take("a", 1, 1, start))
		assert.False(t, tally.Take("a", 1, 1, start+window-1))
		assert.True(t, tally.Take("a", 1, 1, start+window))
	})
	t.Run("given back", func(t *testing.T) {
		tally := NewTally(window)
		assert.True(t, tally.Take("a", 1, 1, start))
		tally.GiveBack("a", start)
		tally.GiveBack("a", start)
		assert.True(t, tally.Take("a", 1, 1, start))
		assert.False(t, tally.Take("a", 1, 1, start), "one that was never taken cannot be given back")
	})
	t.Run("no limit", func(t *testing.T) {
		tally := NewTally(window)
		for range 100 {
			assert.True(t, tally.Take("a", 1, 0, start))
		}
	})
}

// Whoever makes up a new key for each try does not fill the memory of the server.
func TestTallyKeepsNoMoreKeysThanItsSize(t *testing.T) {
	tally := NewTally(time.Minute.Milliseconds())
	now := int64(1_700_000_000_000)
	for i := range probeBudgetMaxSize + 100 {
		require.True(t, tally.Take(strconv.Itoa(i), 1, 1, now))
	}
	assert.Len(t, tally.spent.spent, probeBudgetMaxSize)
}

func TestOwnerActions(t *testing.T) {
	onPeopleToday := []string{
		OwnerUserActionInvite, OwnerUserActionDeactivate, OwnerUserActionReactivate,
		OwnerUserActionSendPasswordReset, OwnerUserActionSetRole,
	}
	onNonHumansToday := []string{
		NonHumanIdentityActionCreate, NonHumanIdentityActionUpdate, NonHumanIdentityActionDeactivate,
		NonHumanIdentityActionReactivate, NonHumanIdentityActionTransfer, NonHumanIdentityActionAddKey,
		NonHumanIdentityActionRevokeKey, NonHumanIdentityActionRevokeSessions, NonHumanIdentityActionSetRole,
		NonHumanIdentityActionSetAllowedNetwork, NonHumanIdentityActionSuspendAll,
		NonHumanIdentityActionManageResourceServers,
	}
	for name, tc := range map[string]struct {
		console      string
		ctx          context.Context
		onPeople     []string
		onNonHumans  []string
		otherConsole string
	}{
		"a console that sets neither": {
			console: `{}`, ctx: consoleCtx(), onPeople: onPeopleToday, onNonHumans: onNonHumansToday,
		},
		"both set": {
			console: `{"owner_user_actions": ["delete", "invite"], "owner_non_human_identity_actions": ["revoke_key"]}`,
			ctx:     consoleCtx(),
			// In the order the pages show them, and not as they were typed.
			onPeople: []string{OwnerUserActionInvite, OwnerUserActionDelete}, onNonHumans: []string{NonHumanIdentityActionRevokeKey},
		},
		"both set to nothing": {
			console: `{"owner_user_actions": [], "owner_non_human_identity_actions": []}`,
			ctx:     consoleCtx(), onPeople: []string{}, onNonHumans: []string{},
		},
		"the project of the context has others": {
			console:      `{"owner_user_actions": ["invite"], "owner_non_human_identity_actions": ["create"]}`,
			ctx:          inProjectWeb(testAppointedProject, ProjectAssuranceWeb{}),
			onPeople:     []string{OwnerUserActionInvite},
			onNonHumans:  []string{NonHumanIdentityActionCreate},
			otherConsole: `{"console": {"owner_user_actions": ["delete"], "owner_non_human_identity_actions": ["delete"]}}`,
		},
		"no project at all": {
			console: `{}`, ctx: context.Background(), onPeople: onPeopleToday, onNonHumans: onNonHumansToday,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOwnersFixture(t)
			f.setConsole(tc.console)
			if tc.otherConsole != "" {
				f.settings.config[testAppointedProject] = tc.otherConsole
			}

			onPeople, onNonHumans, err := f.svc.OwnerActions(tc.ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.onPeople, onPeople)
			assert.Equal(t, tc.onNonHumans, onNonHumans)
		})
	}

	t.Run("the settings cannot be read", func(t *testing.T) {
		f := newOwnersFixture(t)
		delete(f.settings.config, testConsoleProject)

		onPeople, onNonHumans, err := f.svc.OwnerActions(consoleCtx())
		require.ErrorIs(t, err, ErrNotFound)
		assert.Empty(t, onPeople, "a list that cannot be read allows nothing")
		assert.Empty(t, onNonHumans)
	})
}

func TestAssured(t *testing.T) {
	const asked = AssuranceEndpointPasswordSignup
	withHostCaptcha := ProjectAssuranceWeb{Source: IntegrationSourceHostDefault}
	in := func(projectID string, web ProjectAssuranceWeb, enforce ProjectAssuranceEnforce) context.Context {
		return WithProjectScope(context.Background(), &ProjectScope{
			ProjectID: projectID, Assurance: ProjectAssuranceConfig{Web: web, Enforce: enforce},
		})
	}
	issued := func(t *testing.T, f *webFixture, projectID string) string {
		t.Helper()
		token, err := f.svc.IssueAssuranceToken(inProjectWeb(projectID, withHostCaptcha),
			AssuranceEvidence{Platform: AssurancePlatformWeb, WebToken: testWebCaptchaToken, ClientIP: "203.0.113.7"})
		require.NoError(t, err)
		return token.Token
	}
	asks := ProjectAssuranceEnforce{PasswordSignup: true}

	for name, tc := range map[string]struct {
		setUp func(f *webFixture)
		ctx   context.Context
		token func(t *testing.T, f *webFixture) string
		want  error
		noted bool
	}{
		"the whole layer is off": {
			setUp: func(f *webFixture) { f.svc.cfg.AssuranceEnabled = false },
			ctx:   in("project-a", withHostCaptcha, asks),
		},
		"a project that does not ask": {
			ctx: in("project-a", withHostCaptcha, ProjectAssuranceEnforce{PasswordLogin: true}),
		},
		"the project asks and a good token came": {
			ctx:   in("project-a", withHostCaptcha, asks),
			token: func(t *testing.T, f *webFixture) string { t.Helper(); return issued(t, f, "project-a") },
		},
		"the host asks of all and none came": {
			setUp: func(f *webFixture) { f.svc.cfg.AssuranceEnforcePasswordSignup = true },
			ctx:   in("project-a", withHostCaptcha, ProjectAssuranceEnforce{}),
			want:  ErrAssuranceRequired,
		},
		"none came": {
			ctx: in("project-a", withHostCaptcha, asks), want: ErrAssuranceRequired,
		},
		"it is no token": {
			ctx:   in("project-a", withHostCaptcha, asks),
			token: func(*testing.T, *webFixture) string { return "junk" }, want: ErrAssuranceRequired,
		},
		"one of another project": {
			ctx:   in("project-a", withHostCaptcha, asks),
			token: func(t *testing.T, f *webFixture) string { t.Helper(); return issued(t, f, "project-b") },
			want:  ErrAssuranceRequired,
		},
		"a project whose browsers can get none": {
			ctx: in("project-a", ProjectAssuranceWeb{}, asks), want: ErrAssuranceRequired, noted: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWebFixture(t)
			if tc.setUp != nil {
				tc.setUp(f)
			}
			var token string
			if tc.token != nil {
				token = tc.token(t, f)
			}

			err := f.svc.Assured(tc.ctx, asked, token)
			if tc.want == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.want)
			}
			if !tc.noted {
				assert.Empty(t, f.refusals())
				return
			}
			require.Len(t, f.refusals(), 1)
			assert.Contains(t, f.refusals()[0], webRefusedEnforcedWithoutCaptcha)
		})
	}
}

func TestInvitedOwner(t *testing.T) {
	t.Run("an admin's invitation", func(t *testing.T) {
		// A service with no store at all: whatever it read would stop the test.
		invited, err := new(ProjectConsoleService).InvitedOwner(consoleCtx(), &InvitationRecord{InvitedBy: "user-admin"}, &User{})
		require.NoError(t, err)
		assert.False(t, invited)
	})

	for name, tc := range map[string]struct {
		change func(t *testing.T, f *consoleFixture, pending *OwnerAdmission, user *User)
		ctx    context.Context
		want   error
	}{
		"one of the list": {ctx: developerCtx()},
		"one off the list": {
			change: func(t *testing.T, f *consoleFixture, pending *OwnerAdmission, _ *User) {
				t.Helper()
				require.NoError(t, f.svc.removeMember(context.Background(), testAppointedProject, "", pending.ID))
			},
			ctx: developerCtx(), want: ErrInvitationUsed,
		},
		"one that ran out": {
			change: func(_ *testing.T, f *consoleFixture, pending *OwnerAdmission, _ *User) {
				f.now = time.UnixMilli(pending.ExpiresAtMs)
			},
			ctx: developerCtx(), want: ErrInvitationExpired,
		},
		"another address since": {
			change: func(_ *testing.T, _ *consoleFixture, _ *OwnerAdmission, user *User) {
				user.Email = "alice@acme.example"
			},
			ctx: developerCtx(), want: ErrPermissionDenied,
		},
		"another account": {
			change: func(_ *testing.T, _ *consoleFixture, _ *OwnerAdmission, user *User) { user.ID = "user-someone-else" },
			ctx:    developerCtx(), want: ErrPermissionDenied,
		},
		"the console invites no owners now": {
			change: func(_ *testing.T, f *consoleFixture, _ *OwnerAdmission, _ *User) {
				f.setConsole(`{"owner_admission": ["existing_account"]}`)
			},
			ctx: developerCtx(), want: ErrOwnerAdmissionDisabled,
		},
		"another project than the console's": {
			ctx: inProjectWeb(testAppointedProject, ProjectAssuranceWeb{}), want: ErrPermissionDenied,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOwnersFixture(t)
			appointed, err := f.svc.appointOwner(context.Background(),
				OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee})
			require.NoError(t, err)
			pending := appointed.Pending
			user := &User{ID: pending.UserID, Email: testInvitee, Status: identity.StatusInvited}
			inv := &InvitationRecord{
				NodeID: pending.InvitationID, Email: testInvitee, InvitedBy: OwnerAdmissionInviter,
			}
			if tc.change != nil {
				tc.change(t, f, pending, user)
			}

			invited, err := f.svc.InvitedOwner(tc.ctx, inv, user)
			assert.True(t, invited, "it was sent for the console's list, whatever became of it")
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.want)
		})
	}
}

// askedProducts is which project has claimed each product, or an error in place of it.
type askedProducts struct {
	claimed map[string]string
	err     error
}

func (p askedProducts) ProjectIDForNativeProduct(_ context.Context, product string) (string, bool, error) {
	id, claimed := p.claimed[product]
	return id, claimed, p.err
}

func TestProjectOfProduct(t *testing.T) {
	auth := (&AuthService{}).WithNativeProductRoutes(askedProducts{claimed: map[string]string{"com.example.app": "project-acme"}})

	for name, tc := range map[string]struct{ product, want string }{
		"one that is claimed":    {"com.example.app", "project-acme"},
		"written in another way": {" Com.Example.App ", "project-acme"},
		"one nobody has claimed": {"com.example.other", ""},
		"no product":             {"", ""},
		"the id of a project":    {"project-acme", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := auth.ProjectOfProduct(t.Context(), tc.product)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("a server where no project claims any", func(t *testing.T) {
		got, err := (&AuthService{}).ProjectOfProduct(t.Context(), "com.example.app")
		require.NoError(t, err)
		assert.Empty(t, got)
	})
	t.Run("the table cannot be read", func(t *testing.T) {
		down := errors.New("the table is away")
		got, err := (&AuthService{}).WithNativeProductRoutes(askedProducts{
			claimed: map[string]string{"com.example.app": "project-acme"}, err: down,
		}).ProjectOfProduct(t.Context(), "com.example.app")
		require.ErrorIs(t, err, down)
		assert.Empty(t, got)
	})
}
