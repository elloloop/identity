package apps

import (
	"context"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
)

// minePublicMail knows no public mail provider.
type minePublicMail struct{}

func (minePublicMail) IsPublicEmailDomain(string) bool { return false }

// mineReal has the service ask the real sessions what a session opens and who is at a door.
func mineReal(t *testing.T, b *insideBench) {
	t.Helper()
	sessions := session.New(session.Deps{
		DB:         b.db,
		Sessions:   store.NewSessions(b.db),
		Proofs:     store.NewSessionProofs(b.db),
		Visits:     store.NewTenantVisits(b.db),
		Visitors:   store.NewVisitors(b.db),
		Places:     store.NewMemberships(b.db),
		Rules:      store.NewTenantRules(b.db),
		Looks:      words.New(words.Deps{Looks: store.NewTenantLooks(b.db)}),
		PublicMail: minePublicMail{},
		Settings:   func(context.Context) (session.Settings, error) { return session.Settings{}, nil },
		Now:        b.clock.Load,
		Log:        zap.NewNop(),
	})
	meters, err := NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	b.d.Sessions, b.d.Visitors, b.d.Meters = sessions, sessions, meters
	b.d.Origins = ownersOrigins{}
	b.d.Settings = &ownersSettings{provider: Provider{On: true, SignInMaxAgeSeconds: 12 * 3600, MaxAccessTokenSeconds: 3600}}
}

// mineAsks writes a request that an app makes now, and returns its id.
func mineAsks(ctx context.Context, t *testing.T, b *insideBench, app Registered) string {
	t.Helper()
	row := store.OIDCRequest{
		ProjectID: app.Client.ProjectID, ID: identity.NewID(), ClientID: app.Client.ID, ClientRevision: app.Client.Revision,
		RedirectURI: app.Client.RedirectURIs[0], Scopes: app.Client.Scopes, MaxAgeSec: -1, AMR: []string{},
		CreatedAtMs: b.now(), ExpiresAtMs: b.now() + insideMinute, Status: store.RequestPending,
		RetainUntilMs: b.now() + insideDay, Revision: 1,
	}
	written, err := b.d.Requests.InsertWithin(ctx, row, store.RequestLimits{PerClient: 100, PerRequester: 100})
	require.NoError(t, err)
	require.True(t, written)
	return row.ID
}

func TestTheListAndTheDoorAgree(t *testing.T) {
	t.Parallel()
	var sent atomic.Int64
	cut := &storetest.Cut{}
	cut.When(func(string) storetest.Fate {
		sent.Add(1)
		return storetest.Answered
	})
	b, ctx := newInsideBench(t, cut.Into)
	mineReal(t, b)

	alice := b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", "acme.example")
	beta := b.company(ctx, t, "Beta", "beta.example")
	gamma := b.company(ctx, t, "Gamma", "gamma.example")
	atAcme := b.joins(ctx, t, alice, acme, identity.RoleAdmin, "alice@acme.example")
	atBeta := b.joins(ctx, t, alice, beta, identity.RoleMember, "alice@beta.example")
	atGamma := b.joins(ctx, t, alice, gamma, identity.RoleMember, "alice@gamma.example")
	b.passkey(ctx, t, alice.id)
	sid := b.session(ctx, t, alice, alice.home, atAcme.address, atBeta.address, atGamma.address)
	b.rule(ctx, t, beta, mineTwoSteps)
	require.NoError(t, b.pauses(ctx, atGamma))

	wiki := b.app(ctx, t, "", mineNamed("Wiki"))
	board := b.app(ctx, t, "", mineNamed("Board"),
		insideFor(identity.AppAccess{WhoKind: WhoHuman, Who: alice.id, AppRole: "Writer"}))
	ledger := b.app(ctx, t, acme, mineNamed("Ledger"), insideFor(
		identity.AppAccess{WhoKind: WhoRole, Who: identity.RoleAdmin, AppRole: "Editor"},
		identity.AppAccess{WhoKind: WhoEveryone, AppRole: "Viewer"},
	))
	unlined := b.app(ctx, t, acme, mineNamed("Unlined"), insideFor())
	off := b.app(ctx, t, acme, mineNamed("Off"), func(app *Registered) { app.Client.Disabled = true })
	payroll := b.app(ctx, t, beta, mineNamed("Payroll"))
	unlisted := b.app(ctx, t, beta)
	paused := b.app(ctx, t, gamma, mineNamed("Paused"))

	ctx = b.calls(ctx, alice, sid)
	mine, err := b.Mine(ctx)
	require.NoError(t, err)

	type tile struct{ ClientID, TenantName, AppRole, Door string }
	tiles := make([]tile, len(mine))
	for i, app := range mine {
		tiles[i] = tile{app.ClientID, app.TenantName, app.AppRole, app.Door}
	}
	assert.Equal(t, []tile{
		{board.Client.ID, "", "Writer", ""},
		{wiki.Client.ID, "", "Viewer", ""},
		{ledger.Client.ID, "Acme", "Editor", ""},
		{payroll.Client.ID, "Beta", "Viewer", door.MoreProofNeeded},
	}, tiles)
	require.Len(t, mine, 4)
	require.Len(t, mine[3].Missing, 1, "Beta asks for one step more")
	assert.True(t, slices.ContainsFunc(mine[3].Missing[0], func(n identity.Need) bool { return n.Way == identity.WayPasskey }))

	t.Run("the door of each says the same", func(t *testing.T) {
		for _, app := range []Registered{wiki, board, ledger, payroll} {
			at := slices.IndexFunc(mine, func(m MyApp) bool { return m.ClientID == app.Client.ID })
			require.GreaterOrEqual(t, at, 0, app.Client.Name)
			shown, err := b.Authorization(ctx, mineAsks(ctx, t, b, app))
			require.NoError(t, err, app.Client.Name)
			assert.True(t, shown.Opening.Fits, app.Client.Name)
			assert.Equal(t, mine[at].Door, shown.Opening.Door, app.Client.Name)
			assert.Equal(t, mine[at].Door == "", shown.Opening.MayOpen, app.Client.Name)
			assert.Equal(t, mine[at].Missing, shown.Opening.Missing, app.Client.Name)
			assert.Equal(t, mine[at].AppRole, shown.Opening.AppRole, app.Client.Name)
		}

		shown, err := b.Authorization(ctx, mineAsks(ctx, t, b, unlined))
		require.NoError(t, err)
		assert.False(t, shown.Opening.MayOpen)
		assert.False(t, shown.Opening.Fits)
		assert.NotEqual(t, door.MoreProofNeeded, shown.Opening.Door)

		shown, err = b.Authorization(ctx, mineAsks(ctx, t, b, paused))
		require.NoError(t, err)
		assert.False(t, shown.Opening.MayOpen)
		assert.Equal(t, door.AddressGone, shown.Opening.Door)

		_, err = b.Authorization(ctx, mineAsks(ctx, t, b, off))
		insideRefused(t, err, connect.CodeFailedPrecondition, refusal.AppRequestChanged)

		// A list has nothing to link this one to. Its own door is Beta's, like that of the other app there.
		shown, err = b.Authorization(ctx, mineAsks(ctx, t, b, unlisted))
		require.NoError(t, err)
		assert.Equal(t, door.MoreProofNeeded, shown.Opening.Door)
		assert.Equal(t, mine[3].Missing, shown.Opening.Missing)
	})

	t.Run("the step it names opens the rest", func(t *testing.T) {
		b.proves(ctx, t, sid, identity.SessionProof{Way: identity.WayPasskey, CredentialID: b.passkey(ctx, t, alice.id), TwoSteps: true})
		again, err := b.Mine(ctx)
		require.NoError(t, err)
		require.Len(t, again, 4)
		for _, app := range again {
			assert.Empty(t, app.Door, app.Name)
			assert.Empty(t, app.Missing, app.Name)
		}
		shown, err := b.Authorization(ctx, mineAsks(ctx, t, b, payroll))
		require.NoError(t, err)
		assert.True(t, shown.Opening.MayOpen)
	})

	t.Run("thirty more apps take as many statements", func(t *testing.T) {
		statements := func(apps int) int64 {
			before := sent.Load()
			mine, err := b.Mine(ctx)
			require.NoError(t, err)
			require.Len(t, mine, apps)
			return sent.Load() - before
		}
		few := statements(4)
		owners := []string{"", acme, beta}
		for n := range 30 {
			b.app(ctx, t, owners[n%len(owners)], mineNamed("More "+strconv.Itoa(n)))
		}
		assert.Equal(t, few, statements(34))
	})
}
