package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// ownersByConsole is who an invitation of the console's list is from.
const ownersByConsole = "system:owner_admission"

// ownersWorld is a console, the list of owners it keeps and the accounts of its own project, in real tables.
type ownersWorld struct {
	db      *store.DB
	members service.ProjectMemberStore
	owners  owners
}

// ownersDatabase returns a database of this test's own that has these projects with these configurations, and what the
// server builds over it for the console's project.
func ownersDatabase(t *testing.T, projects map[string]string) (*store.DB, *repo.Built) {
	t.Helper()
	dsn := storetest.DSN(t)
	built, err := repo.Build(t.Context(), repo.Config{
		PostgresDSN: dsn, PostgresMaxConns: 4, ProjectID: wiringDeveloperProject,
		RequireVerifiedAuthDomain: true,
	}, zap.NewNop())
	require.NoError(t, err)
	t.Cleanup(built.Close)

	pooled, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	pooled.PrepareConn = store.PrepareConn
	pool, err := pgxpool.NewWithConfig(t.Context(), pooled)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	db := store.New(pool)
	for id, config := range projects {
		_, err := db.Exec(servedIn(t, id), `
			INSERT INTO projects (id, storage_scope_id, name, config_json, config_version, created_at_ms, updated_at_ms)
			VALUES ($1, $1, 'Acme', $2::jsonb, 1, 1, 1)`, id, config)
		require.NoError(t, err)
	}
	return db, built
}

func newOwnersWorld(t *testing.T) *ownersWorld {
	t.Helper()
	db, built := ownersDatabase(t, map[string]string{wiringDeveloperProject: `{}`, "acme": `{}`, "beta": `{}`})
	a := &areas{}
	a.account.Service = account.New(account.Deps{DB: db, Users: store.NewUsers(db)})
	console := service.NewProjectConsoleService(service.ProjectConsoleDeps{
		DeveloperProjectID: wiringDeveloperProject, Members: built.ProjectStore, Settings: built.ProjectStore,
	})
	return &ownersWorld{
		db: db, members: built.ProjectStore, owners: owners{&host{db: db, kept: kept{console: console}}, a},
	}
}

// in is the context of a request for a project.
func (w *ownersWorld) in(t *testing.T, projectID string) context.Context {
	t.Helper()
	return service.WithProjectScope(servedIn(t, projectID), &service.ProjectScope{ProjectID: projectID})
}

// account adds an account of the console's project that waits to be set up, and returns its id.
func (w *ownersWorld) account(t *testing.T, address string) string {
	t.Helper()
	ctx, id, now := w.in(t, wiringDeveloperProject), identity.NewID(), time.Now()
	require.NoError(t, store.NewUsers(w.db).Insert(ctx, identity.User{
		ID: id, Status: identity.StatusInvited, Kind: identity.UserKindHuman, Role: "member", CreatedAt: now, UpdatedAt: now,
	}))
	_, domain, _ := strings.Cut(address, "@")
	added, err := store.NewIdentifiers(w.db).Insert(ctx, identity.Identifier{
		ID: identity.NewID(), ProjectID: wiringDeveloperProject, UserID: id,
		Kind: identity.KindEmail, Value: address, Address: address, Domain: domain,
		Use: identity.ForSignIn, State: identity.IdentifierActive, IsMain: true, AddedAtMs: now.UnixMilli(),
	})
	require.NoError(t, err)
	require.True(t, added)
	return id
}

// invite puts an account on the list of who is to own a project, as the console does, and returns the invitation it
// mails. Another one to the same address takes the place of the one before.
func (w *ownersWorld) invite(t *testing.T, userID, address, projectID string, expiresAt time.Time) store.UserInvitation {
	t.Helper()
	ctx, id, nowMs := w.in(t, wiringDeveloperProject), identity.NewID(), time.Now().UnixMilli()
	inv := store.UserInvitation{
		ID: id, ProjectID: wiringDeveloperProject, TokenHash: "digest-" + id, Email: address, UserID: userID,
		InvitedBy: ownersByConsole, Role: "member", ExpiresAtMs: expiresAt.UnixMilli(), CreatedAtMs: nowMs,
	}
	put, err := store.NewUserInvitations(w.db).Put(ctx, inv)
	require.NoError(t, err)
	require.True(t, put)
	require.NoError(t, w.members.SaveOwnerAdmission(ctx, &service.OwnerAdmission{
		ProjectID: projectID, Method: service.OwnerAdmissionInvitation, Email: address, UserID: userID,
		InvitationID: inv.ID, ExpiresAtMs: inv.ExpiresAtMs, CreatedAtMs: nowMs,
	}))
	return inv
}

// uninvite takes an address off the list of a project.
func (w *ownersWorld) uninvite(t *testing.T, address, projectID string) {
	t.Helper()
	ctx := w.in(t, wiringDeveloperProject)
	waiting, err := w.members.ListOwnerAdmissions(ctx, projectID)
	require.NoError(t, err)
	for _, one := range waiting {
		if one.Email == address {
			removed, err := w.members.RemoveOwnerAdmission(ctx, projectID, one.ID)
			require.NoError(t, err)
			require.NotNil(t, removed)
			return
		}
	}
	require.Fail(t, "nobody of that address is on the list")
}

// owned are the projects an account owns.
func (w *ownersWorld) owned(t *testing.T, userID string) []string {
	t.Helper()
	projects, err := w.members.ListMemberProjects(w.in(t, wiringDeveloperProject), userID)
	require.NoError(t, err)
	var ids []string
	for _, project := range projects {
		require.Equal(t, service.ProjectRoleOwner, project.Role)
		ids = append(ids, project.ID)
	}
	return ids
}

// listed are the projects an address is still on the list of.
func (w *ownersWorld) listed(t *testing.T, address string) []string {
	t.Helper()
	var ids []string
	for _, projectID := range []string{"acme", "beta"} {
		waiting, err := w.members.ListOwnerAdmissions(w.in(t, wiringDeveloperProject), projectID)
		require.NoError(t, err)
		for _, one := range waiting {
			if one.Email == address {
				ids = append(ids, projectID)
			}
		}
	}
	return ids
}

func TestOwnersInvited(t *testing.T) {
	t.Parallel()

	t.Run("no console", func(t *testing.T) {
		t.Parallel()
		// Without an area of accounts, which it must not ask either.
		invited, err := owners{&host{}, &areas{}}.Invited(servedIn(t, "acme"), store.UserInvitation{InvitedBy: ownersByConsole})
		require.NoError(t, err)
		assert.False(t, invited)
	})

	w := newOwnersWorld(t)
	inAnHour := time.Now().Add(time.Hour)

	t.Run("an admin's own invitation", func(t *testing.T) {
		t.Parallel()
		alice := w.account(t, "alice@acme.example")
		inv := w.invite(t, alice, "alice@acme.example", "acme", inAnHour)
		inv.InvitedBy = "bob"
		invited, err := w.owners.Invited(w.in(t, wiringDeveloperProject), inv)
		require.NoError(t, err)
		assert.False(t, invited)
	})

	t.Run("one of the list", func(t *testing.T) {
		t.Parallel()
		carol := w.account(t, "carol@acme.example")
		inv := w.invite(t, carol, "carol@acme.example", "acme", inAnHour)
		invited, err := w.owners.Invited(w.in(t, wiringDeveloperProject), inv)
		require.NoError(t, err)
		assert.True(t, invited)
	})

	t.Run("one taken off it since", func(t *testing.T) {
		t.Parallel()
		dave := w.account(t, "dave@acme.example")
		inv := w.invite(t, dave, "dave@acme.example", "acme", inAnHour)
		w.uninvite(t, "dave@acme.example", "acme")
		invited, err := w.owners.Invited(w.in(t, wiringDeveloperProject), inv)
		peopleRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.True(t, invited, "it is still one of the console's, so it is refused and not taken for another")
	})

	t.Run("one whose account has another address by now", func(t *testing.T) {
		t.Parallel()
		erin := w.account(t, "erin@beta.example")
		inv := w.invite(t, erin, "erin@acme.example", "acme", inAnHour)
		_, err := w.owners.Invited(w.in(t, wiringDeveloperProject), inv)
		peopleRefused(t, err, connect.CodePermissionDenied, refusal.InvitationNotFound)
	})

	t.Run("one whose account is gone", func(t *testing.T) {
		t.Parallel()
		frank := w.account(t, "frank@acme.example")
		inv := w.invite(t, frank, "frank@acme.example", "acme", inAnHour)
		inv.UserID = "nobody"
		_, err := w.owners.Invited(w.in(t, wiringDeveloperProject), inv)
		peopleRefused(t, err, connect.CodePermissionDenied, refusal.InvitationNotFound)
	})

	t.Run("the list is read in the console's project", func(t *testing.T) {
		t.Parallel()
		grace := w.account(t, "grace@acme.example")
		inv := w.invite(t, grace, "grace@acme.example", "beta", inAnHour)
		invited, err := w.owners.Invited(w.in(t, wiringDeveloperProject), inv)
		require.NoError(t, err)
		assert.True(t, invited)

		_, err = w.owners.Invited(w.in(t, "beta"), inv)
		peopleRefused(t, err, connect.CodePermissionDenied, refusal.InvitationNotFound) // Not in the project that is to be owned.
	})
}

func TestOwnersRedeem(t *testing.T) {
	t.Parallel()

	t.Run("a host without a console is never asked", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, owners{&host{}, &areas{}}.Redeem(servedIn(t, "acme"), "alice"))
	})

	w := newOwnersWorld(t)
	inAnHour := time.Now().Add(time.Hour)

	t.Run("two projects at once", func(t *testing.T) {
		t.Parallel()
		alice := w.account(t, "alice@acme.example")
		w.invite(t, alice, "alice@acme.example", "acme", inAnHour)
		w.invite(t, alice, "alice@acme.example", "beta", inAnHour)
		require.NoError(t, w.owners.Redeem(w.in(t, wiringDeveloperProject), alice))
		assert.ElementsMatch(t, []string{"acme", "beta"}, w.owned(t, alice))
		assert.Empty(t, w.listed(t, "alice@acme.example"))

		// A second time.
		peopleRefused(t, w.owners.Redeem(w.in(t, wiringDeveloperProject), alice), connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
	})

	t.Run("one that ran out meanwhile", func(t *testing.T) {
		t.Parallel()
		carol := w.account(t, "carol@acme.example")
		w.invite(t, carol, "carol@acme.example", "acme", time.Now().Add(-time.Minute))
		peopleRefused(t, w.owners.Redeem(w.in(t, wiringDeveloperProject), carol), connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Empty(t, w.owned(t, carol))

		w.invite(t, carol, "carol@acme.example", "beta", inAnHour)
		require.NoError(t, w.owners.Redeem(w.in(t, wiringDeveloperProject), carol))
		assert.Equal(t, []string{"beta"}, w.owned(t, carol), "the one that ran out gives nothing beside one that did not")
	})

	t.Run("an acceptance that is undone leaves the list as it was", func(t *testing.T) {
		t.Parallel()
		dave := w.account(t, "dave@acme.example")
		w.invite(t, dave, "dave@acme.example", "acme", inAnHour)
		undone := errors.New("undone")
		err := w.db.InTx(w.in(t, wiringDeveloperProject), func(ctx context.Context) error {
			if err := w.owners.Redeem(ctx, dave); err != nil {
				return err
			}
			return undone
		})
		require.ErrorIs(t, err, undone)
		assert.Empty(t, w.owned(t, dave))
		assert.Equal(t, []string{"acme"}, w.listed(t, "dave@acme.example"))
	})

	t.Run("an account that is gone", func(t *testing.T) {
		t.Parallel()
		require.Error(t, w.owners.Redeem(w.in(t, wiringDeveloperProject), "nobody"))
	})
}

// serversKept are the resource servers of every project, or a store that is away. It reads the project of the context,
// as the store does.
type serversKept struct {
	rows []identity.ResourceServer
	err  error
}

func (s serversKept) Get(ctx context.Context, id string) (*identity.ResourceServer, error) {
	for _, row := range s.rows {
		if row.ProjectID == identity.ProjectOf(ctx).ID && row.ID == id {
			return &row, nil
		}
	}
	return nil, s.err
}

func (s serversKept) At(ctx context.Context, resource string) (*identity.ResourceServer, error) {
	for _, row := range s.rows {
		if row.ProjectID == identity.ProjectOf(ctx).ID && row.Resource == resource {
			return &row, nil
		}
	}
	return nil, s.err
}

const (
	serversSecret   = "the-calendar-knows"
	serversCalendar = "https://calendar.acme.example"
	serversDrive    = "https://drive.beta.example"
)

// serversOfTwo are the servers of two projects, which have one each.
func serversOfTwo() servers {
	digest := sha256.Sum256([]byte(serversSecret))
	return servers{h: &host{kept: kept{servers: serversKept{rows: []identity.ResourceServer{
		{ProjectID: "acme", ID: "calendar", Resource: serversCalendar, SecretSHA256: digest[:]},
		{ProjectID: "beta", ID: "drive", Resource: serversDrive, SecretSHA256: digest[:]},
		{ProjectID: "acme", ID: "without-a-secret", Resource: "https://notes.acme.example"},
	}}}}}
}

// serversAway are the servers of a store that does not answer, and what it says.
func serversAway() (servers, error) {
	away := errors.New("the database is away")
	return servers{h: &host{kept: kept{servers: serversKept{err: away}}}}, away
}

func TestServersResourceServer(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		id, secret string
		want       bool
	}{
		"right":                  {"calendar", serversSecret, true},
		"a wrong secret":         {"calendar", "the-calendar-knew", false},
		"no secret":              {"calendar", "", false},
		"an unknown id":          {"mail", serversSecret, false},
		"one of another project": {"drive", serversSecret, false},
		"one without a digest":   {"without-a-secret", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fits, err := serversOfTwo().ResourceServer(servedIn(t, "acme"), tc.id, tc.secret)
			require.NoError(t, err)
			assert.Equal(t, tc.want, fits)
		})
	}

	t.Run("the store fails", func(t *testing.T) {
		t.Parallel()
		s, away := serversAway()
		fits, err := s.ResourceServer(servedIn(t, "acme"), "calendar", serversSecret)
		require.ErrorIs(t, err, away)
		assert.False(t, fits)
	})
}

func TestServersOf(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ id, want string }{
		"one":                    {"calendar", serversCalendar},
		"none":                   {"mail", ""},
		"one of another project": {"drive", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resource, err := serversOfTwo().Of(servedIn(t, "acme"), tc.id)
			require.NoError(t, err)
			assert.Equal(t, tc.want, resource)
		})
	}

	t.Run("the store fails", func(t *testing.T) {
		t.Parallel()
		s, away := serversAway()
		resource, err := s.Of(servedIn(t, "acme"), "calendar")
		require.ErrorIs(t, err, away)
		assert.Empty(t, resource)
	})
}

func TestServersRegistered(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		resource string
		want     bool
	}{
		"one":               {serversCalendar, true},
		"none":              {"https://mail.acme.example", false},
		"another project's": {serversDrive, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			registered, err := serversOfTwo().Registered(servedIn(t, "acme"), tc.resource)
			require.NoError(t, err)
			assert.Equal(t, tc.want, registered)
		})
	}

	t.Run("the store fails", func(t *testing.T) {
		t.Parallel()
		s, away := serversAway()
		registered, err := s.Registered(servedIn(t, "acme"), serversCalendar)
		require.ErrorIs(t, err, away)
		assert.False(t, registered)
	})
}
