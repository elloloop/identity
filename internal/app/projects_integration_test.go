package app

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/tenant"
)

const (
	projectsOwn   = "acme-project"
	projectsMaker = "alice"
	// projectsKeep is how long a server remembers a project.
	projectsKeep = time.Minute
)

// projectsRules are companies that ask nothing of their people.
type projectsRules struct{ identity.Rules }

func (projectsRules) Hold(context.Context, string) (identity.TenantRule, error) {
	return identity.TenantRule{}, nil
}

// projectsMail is a project whose mail goes out, and whose readers reported no invitation.
type projectsMail struct{ identity.Teller }

func (projectsMail) Sends(context.Context) (bool, error)             { return true, nil }
func (projectsMail) Ready(context.Context, string) error             { return nil }
func (projectsMail) MayInvite(context.Context, string, string) error { return nil }
func (projectsMail) Now(context.Context, string, identity.Told, map[string]string) (identity.Outgoing, error) {
	return identity.Outgoing{}, nil
}

// projectsRead reads an address as it is written.
type projectsRead struct{ member.People }

func (projectsRead) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	return identity.Name{Kind: kind, Value: typed, Address: typed}, nil
}

// projectsStrangers have no account yet, so nobody but whoever invites them says what language they read.
type projectsStrangers struct{ identity.Accounts }

func (projectsStrangers) Holder(context.Context, identity.Name) (*identity.Identifier, error) {
	return nil, nil //nolint:nilnil // Nil is an address that nobody has.
}

// projectsPeople are accounts that may each make a company, by the one address they proved.
type projectsPeople struct{ tenant.People }

func (projectsPeople) Lock(_ context.Context, userIDs ...string) ([]identity.User, error) {
	users := make([]identity.User, len(userIDs))
	for n, id := range userIDs {
		users[n] = identity.User{ID: id, Status: identity.StatusActive, Kind: identity.UserKindHuman}
	}
	return users, nil
}

func (projectsPeople) Of(_ context.Context, userID string) ([]identity.Identifier, error) {
	return []identity.Identifier{{
		ID: userID + "-email", UserID: userID, Kind: identity.KindEmail, Use: identity.ForSignIn, State: identity.IdentifierActive,
		IsMain: true, ProvedAtMs: 1,
	}}, nil
}

// projectsPlaces gives whoever makes a company their place in it.
type projectsPlaces struct{ identity.Members }

func (projectsPlaces) Join(context.Context, identity.NewPlace) (identity.TenantMembership, error) {
	return identity.TenantMembership{}, nil
}

// projectsRoles reads that place back.
type projectsRoles struct{ tenant.Roles }

func (projectsRoles) Member(context.Context, string, string) (store.Member, error) {
	return store.Member{}, nil
}

// projectsGrown has nobody in a guardian's care.
type projectsGrown struct{ identity.Guardians }

func (projectsGrown) Managed(context.Context, string) (bool, error) { return false, nil }

// projectsDoors are open to everybody.
type projectsDoors struct{ identity.Sessions }

func (projectsDoors) Enter(context.Context, string, string) (identity.Token, error) {
	return identity.Token{}, nil
}

// projectsNames takes every text somebody types.
type projectsNames struct{}

func (projectsNames) CheckTyped(string, string, int, bool) error { return nil }

// projectsServer is one server: its own memory of the projects, its own counts, and the areas a project limits.
type projectsServer struct {
	h *host
	a *areas
}

func newProjectsServer(t *testing.T, db *store.DB, built *repo.Built, clock func() time.Time) *projectsServer {
	t.Helper()
	deps := hostGiven(t)
	deps.Config = projectsHost().cfg
	deps.Config.ProjectResolutionCacheTTLSeconds = int(projectsKeep / time.Second)
	deps.ProjectResolver, deps.Clock = built.ProjectStore, clock
	h, err := hostOf(deps, db)
	require.NoError(t, err)
	a := &areas{}
	require.NoError(t, makeSettings(h, a))
	a.event.Service = event.New(event.Deps{
		DB: db, Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Now: h.now, Log: h.log,
	})
	a.member.Service = member.New(member.Deps{
		DB: db, TenantInvitations: store.NewTenantInvitations(db), Companies: store.NewTenants(db),
		Rules: projectsRules{}, Relay: projectsMail{}, Reports: projectsMail{}, Teller: projectsMail{}, Events: &a.event,
		People: projectsRead{}, Accounts: projectsStrangers{},
		Limits: memberLimits(h), Now: h.now, Log: h.log,
	})
	a.tenant.Service = tenant.New(tenant.Deps{
		DB: db, Tenants: store.NewTenants(db), Projects: &a.settings, Events: &a.event, Names: projectsNames{},
		People: projectsPeople{}, Guardians: projectsGrown{}, Members: projectsPlaces{}, Roles: projectsRoles{},
		Sessions: projectsDoors{},
		Limits:   tenantLimits(h), Now: h.now, Log: h.log,
	})
	return &projectsServer{h, a}
}

// in is the context of a call for the project, as this server knows it.
func (s *projectsServer) in(t *testing.T) context.Context {
	t.Helper()
	ctx, err := s.a.settings.With(t.Context(), projectsOwn)
	require.NoError(t, err)
	return ctx
}

// invite has the company's directory invite an address.
func (s *projectsServer) invite(t *testing.T, address string) error {
	t.Helper()
	return s.a.member.Invite(s.in(t), "acme", identity.Name{
		Kind: identity.KindEmail, Value: address, Address: address, Domain: "example.com",
	})
}

// found has a person make a company.
func (s *projectsServer) found(t *testing.T, name string) error {
	t.Helper()
	ctx := identity.WithCaller(s.in(t), identity.Caller{UserID: projectsMaker, SID: "sid"})
	_, err := s.a.tenant.Create(ctx, tenant.Creating{Name: name, IdentifierID: projectsMaker + "-email"})
	return err
}

// reset says whether one more link that sets a password may go to a mailbox.
func (s *projectsServer) reset(t *testing.T) bool {
	t.Helper()
	may, err := setupMails{s.h}.Allow(s.in(t), "alice@example.com", 1)
	require.NoError(t, err)
	return may
}

func TestAProjectsOwnLimitHoldsAtOnce(t *testing.T) {
	t.Parallel()
	const (
		loose = `{"ways": {"companies": "people"}, "invitations": {"max_per_tenant": 3}, "tenants": {"max_per_user": 3},
			"cooldowns": {"email_send_seconds": 60}}`
		strict = `{"ways": {"companies": "people"}, "invitations": {"max_per_tenant": 1}, "tenants": {"max_per_user": 1},
			"cooldowns": {"email_send_seconds": 600}}`
	)
	db, built := ownersDatabase(t, map[string]string{projectsOwn: loose})
	_, err := db.Exec(servedIn(t, projectsOwn), `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ('acme', $1, 'Acme', 'claimed', 1, 1)`,
		projectsOwn)
	require.NoError(t, err)
	now := hostTime
	clock := func() time.Time { return now }
	first, second := newProjectsServer(t, db, built, clock), newProjectsServer(t, db, built, clock)

	require.NoError(t, first.invite(t, "alan@example.com"))
	require.NoError(t, second.invite(t, "bob@example.com"))
	require.NoError(t, second.found(t, "Beta"))
	require.True(t, second.reset(t))

	_, err = first.a.settings.Save(first.in(t), projectsOwn, 1, strict)
	require.NoError(t, err)
	refused := hostedRefused(t, first.invite(t, "erin@example.com"))
	assert.Equal(t, connect.CodeResourceExhausted, refused.Code, "the server that made the change goes by it at once")
	assert.Equal(t, refusal.InvitationTooMany, refused.Reason)
	require.NoError(t, second.invite(t, "carol@example.com"), "the second server still goes by what it remembers")

	now = now.Add(projectsKeep)
	refused = hostedRefused(t, second.invite(t, "dave@example.com"))
	assert.Equal(t, connect.CodeResourceExhausted, refused.Code)
	assert.Equal(t, refusal.InvitationTooMany, refused.Reason)

	refused = hostedRefused(t, second.found(t, "Gamma"))
	assert.Equal(t, connect.CodeResourceExhausted, refused.Code)
	assert.Equal(t, refusal.TenantTooManyMade, refused.Reason)

	// A window of another length has its own count, so the first link after the change starts the new one. The next would
	// have been let out by the old length.
	require.True(t, second.reset(t))
	now = now.Add(2 * time.Minute)
	assert.False(t, second.reset(t))
	now = now.Add(8 * time.Minute)
	assert.True(t, second.reset(t), "the project's ten minutes are over")
}
