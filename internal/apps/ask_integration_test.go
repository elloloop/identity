package apps

import (
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestAnAppAsksAboutItsOwnSessionsOnly(t *testing.T) {
	t.Parallel()
	b, ctx := newInsideBench(t)
	b.d.People = &ownersPeople{users: store.NewUsers(b.db)}
	acme := b.company(ctx, t, "Acme", "acme.example")
	beta := b.company(ctx, t, "Beta", "beta.example")
	alice := b.person(ctx, t, "alice")
	atAcme := b.joins(ctx, t, alice, acme, identity.RoleMember, "alice@acme.example")
	atBeta := b.joins(ctx, t, alice, beta, identity.RoleMember, "alice@beta.example")
	onCall := b.group(ctx, t, acme, "On call", alice)
	b.group(ctx, t, beta, "Writers", alice)
	dashboards := b.app(ctx, t, acme, insideFor(identity.AppAccess{WhoKind: WhoGroup, Who: onCall, AppRole: "Editor"}))
	wiki := b.app(ctx, t, beta)
	phone := b.session(ctx, t, alice, atAcme.address, atBeta.address, alice.home)
	inDashboards, inWiki := b.opens(ctx, t, dashboards, alice, phone), b.opens(ctx, t, wiki, alice, phone)

	asks := func(t *testing.T, app Registered, id, network string) Standing {
		t.Helper()
		standing, err := b.Check(ctx, app.Client.ID, id, network)
		require.NoError(t, err)
		return standing
	}
	atWork := Standing{
		Open: true, UserID: alice.id, Name: "alice", Address: "alice@acme.example", AppRole: "Editor",
		ExpiresAtMs: inDashboards.ExpiresAtMs,
	}

	t.Run("each app hears of its own company and of no other", func(t *testing.T) {
		assert.Equal(t, atWork, asks(t, dashboards, inDashboards.ID, insideNetwork))
		who, err := b.known(ctx, dashboards.App, inDashboards)
		require.NoError(t, err)
		require.NotNil(t, who)
		assert.Equal(t, []string{"On call"}, who.Groups)

		assert.Equal(t, Standing{
			Open: true, UserID: alice.id, Name: "alice", Address: "alice@beta.example", AppRole: "Viewer",
			ExpiresAtMs: inWiki.ExpiresAtMs,
		}, asks(t, wiki, inWiki.ID, insideNetwork))
		who, err = b.known(ctx, wiki.App, inWiki)
		require.NoError(t, err)
		require.NotNil(t, who)
		assert.Equal(t, []string{"Writers"}, who.Groups)
	})

	t.Run("whatever is not open is answered with the same bytes", func(t *testing.T) {
		tablet := b.session(ctx, t, alice, atAcme.address)
		ended := b.opens(ctx, t, dashboards, alice, tablet)
		n, err := b.End(ctx, identity.Which{SID: tablet}, EndedLeft)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		ranOut := b.puts(ctx, t, identity.AppSession{
			ClientID: dashboards.Client.ID, UserID: alice.id, SID: "laptop", TenantID: acme, AppRole: "Editor",
			BeganAtMs: b.now() - insideHour, ExpiresAtMs: b.now(),
		}, insideTell())

		nothing, err := json.Marshal(Standing{})
		require.NoError(t, err)
		for name, id := range map[string]string{
			"another app's":        inWiki.ID,
			"one that ended":       ended.ID,
			"one that ran out":     ranOut.ID,
			"one there never was":  identity.NewID(),
			"a word that is no id": "a session of mine\x00",
			"their own session":    phone,
		} {
			said, err := json.Marshal(asks(t, dashboards, id, insideNetwork))
			require.NoError(t, err)
			assert.Equal(t, string(nothing), string(said), name)
		}
	})

	t.Run("from a network the company takes nobody from it is no, and the session goes on", func(t *testing.T) {
		b.rule(ctx, t, acme, `{"networks":["192.0.2.0/24"]}`)
		assert.Equal(t, Standing{}, asks(t, dashboards, inDashboards.ID, askingElsewhere))
		assert.Empty(t, b.endedWhy(ctx, t, inDashboards))
		assert.Equal(t, atWork, asks(t, dashboards, inDashboards.ID, insideNetwork), "back in the office")
		assert.True(t, asks(t, wiki, inWiki.ID, askingElsewhere).Open, "the other company says nothing of networks")
	})
}

func TestWrongSecretsShutNobodyElseOut(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	const most = 10
	b.d.Tries = middleware.NewFixedWindowLimiter(time.Minute, most, 1000)
	dashboards, secret := b.ofCompany(t, b.company(t, "Acme"))
	wiki, wikiSecret := b.own(t)
	off, offSecret := b.own(t, ownersNamed("Reports"), ownersOff)
	public, _, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki(ownersNamed("Phone")))
	require.NoError(t, err)
	guesser, server := b.askingFrom("198.51.100.9"), b.askingFrom("192.0.2.7")

	// Three times as many as may be tried, all at the same moment.
	guesses := make([]func() error, 3*most)
	for i := range guesses {
		guesses[i] = func() error {
			_, err := b.Calling(guesser, dashboards.Client.ID, "a guess")
			return err
		}
	}
	tried := 0
	for _, err := range ownersAtOnce(guesses...) {
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		if refused.Reason == refusal.AppSecretWrong {
			tried++
			continue
		}
		ownersRefused(t, err, connect.CodeResourceExhausted, refusal.AppSecretTries)
	}
	assert.Equal(t, most, tried)

	for name, c := range map[string]struct {
		id, secret string
		elsewhere  bool
	}{
		"the app itself, from its own network":                                {dashboards.Client.ID, secret, true},
		"another app, from the same network":                                  {wiki.Client.ID, wikiSecret, false},
		"the app, from the network of whoever guesses, as many may share one": {dashboards.Client.ID, secret, false},
	} {
		from := guesser
		if c.elsewhere {
			from = server
		}
		app, err := b.Calling(from, c.id, c.secret)
		require.NoError(t, err, name)
		assert.Equal(t, c.id, app.Client.ID, name)
	}
	_, err = b.Calling(guesser, dashboards.Client.ID, "a guess")
	ownersRefused(t, err, connect.CodeResourceExhausted, refusal.AppSecretTries)

	_, err = b.Calling(server, dashboards.Client.ID, "a guess")
	wrong := ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSecretWrong)
	for name, c := range map[string]struct{ id, secret string }{
		"switched off": {off.Client.ID, offSecret},
		"unknown":      {openingID("z"), secret},
		"public":       {public.Client.ID, secret},
	} {
		right, err := b.AppClient(server, c.id, c.secret)
		require.NoError(t, err, name)
		assert.False(t, right, name)
		_, err = b.Calling(server, c.id, c.secret)
		assert.Equal(t, wrong, ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSecretWrong), name)
	}
}
