package connection

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/oauth"
)

// kept is all that the tables hold of what is saved, as text.
func (b *savingBench) kept(ctx context.Context, t *testing.T) string {
	t.Helper()
	var text string
	require.NoError(t, b.db.QueryRow(ctx, `
		SELECT COALESCE(string_agg(line, ' '), '') FROM (
			SELECT to_jsonb(r)::text AS line FROM sign_in_connections AS r WHERE project_id = $1
			UNION ALL SELECT to_jsonb(r)::text FROM client_requests AS r WHERE project_id = $1
			UNION ALL SELECT to_jsonb(r)::text FROM audit_events AS r WHERE project_id = $1
		) AS lines`, identity.ProjectOf(ctx).ID).Scan(&text))
	return text
}

// savingAtOnce starts calls at the same moment, and returns the error of each.
func savingAtOnce(calls ...func() error) []error {
	errs := make([]error, len(calls))
	start := make(chan struct{})
	var running sync.WaitGroup
	for i, call := range calls {
		running.Go(func() {
			<-start
			errs[i] = call()
		})
	}
	close(start)
	running.Wait()
	return errs
}

func TestADraftIsMadeChangedAndRemoved(t *testing.T) {
	t.Parallel()
	site := newSavingSite(t)
	site.describes(t, site.URL)
	b, ctx := newSavingBench(t, func(d *Deps) {
		d.Issuers = oauth.NewIssuers(oauth.IssuersConfig{HTTPClient: site.client(5 * time.Second)})
	})
	in := b.ask(savingFrom(site.URL), savingAgain("one", "Acme sign-in"))

	first, err := b.Save(ctx, in)
	require.NoError(t, err)
	rows := b.rows(ctx, t)
	require.Len(t, rows, 1)
	assert.Equal(t, []any{first.ID, StateDraft, int64(1)}, []any{rows[0].ID, rows[0].State, rows[0].Version})
	assert.Equal(t, savingOrigin+"/company/"+b.acme+"/return", first.RedirectURI)
	assert.Equal(t, savingOrigin+"/company/"+b.acme, first.EntityID)
	events := b.events.of(b.acme)
	require.Len(t, events, 1)
	assert.Equal(t, "sign_in.changed", events[0].Type)
	lines := b.lines(ctx, t, "connection_changed")
	require.Len(t, lines, 1)
	assert.NotContains(t, string(lines[0].Details), savingSecret)

	kept := b.kept(ctx, t)
	assert.Contains(t, kept, first.ID)
	assert.NotContains(t, kept, savingSecret)
	assert.NotContains(t, kept, hex.EncodeToString([]byte(savingSecret)))
	assert.Equal(t, savingSecret, savingSecretOf(t, rows[0]))

	site.down.Store(true)
	again, err := b.Save(ctx, in)
	require.NoError(t, err)
	assert.Equal(t, first, again)
	assert.Len(t, b.events.of(b.acme), 1)
	site.down.Store(false)

	second, err := b.Save(ctx, savingBack(t, rows[0], savingNamed("Another name")))
	require.NoError(t, err)
	assert.Equal(t, int64(2), second.Version)
	_, err = b.Save(ctx, savingBack(t, rows[0], savingNamed("A third")))
	savingRefused(t, err, connect.CodeAborted, refusal.ConnectionVersionStale)
	now := b.row(ctx, t, first.ID)
	assert.Equal(t, "Another name", now.Name)
	assert.Equal(t, savingSecret, savingSecretOf(t, now), "it stays while the client does")
	_, err = b.Save(ctx, savingBack(t, now, savingFrom(savingIssuer)))
	savingRefused(t, err, connect.CodeInvalidArgument, refusal.ConnectionSecretNeeded)

	require.NoError(t, b.Remove(ctx, b.acme, first.ID))
	assert.Empty(t, b.rows(ctx, t))
	assert.Len(t, b.events.of(b.acme), 3)
	savingRefused(t, b.Remove(ctx, b.acme, first.ID), connect.CodeNotFound, refusal.ConnectionNotFound)
	assert.Len(t, b.events.of(b.acme), 3)
}

func TestADraftStandsBesideTheOneThatIsOn(t *testing.T) {
	t.Parallel()
	b, ctx := newSavingBench(t)
	b.rules.controller = &identity.Controller{TenantID: b.acme, DomainID: savingDomain, Domain: "acme.example"}
	on := b.put(ctx, t, StateOn)
	letsIn := func(want *identity.SignInConnection) {
		got, err := b.For(ctx, "acme.example")
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	letsIn(&on)

	shown, err := b.Save(ctx, savingBack(t, on, func(in *Saving) {
		in.Settings, in.Secret = savingOIDC(func(o *OIDCSettings) { o.ClientID = "another-client" }), "another-secret"
	}))
	require.NoError(t, err)
	draft := b.row(ctx, t, shown.ID)
	assert.Equal(t, []string{StateDraft, on.ID}, []string{draft.State, draft.ReplacesID})
	assert.Equal(t, on, b.row(ctx, t, on.ID), "it works as it did")
	letsIn(&on)

	_, err = b.Save(ctx, savingBack(t, on, savingNamed("Another name")))
	savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionDraftWaits)

	b.ways.count = savingShutOut(2)
	_, err = b.Save(ctx, savingBack(t, on, savingState(StateOff)))
	savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionLastWayIn)
	assert.ErrorContains(t, err, "2 people")
	assert.Equal(t, on, b.row(ctx, t, on.ID))
	assert.Equal(t, draft, b.row(ctx, t, draft.ID))
	letsIn(&on)

	b.ways.count = savingShutOut(0)
	shown, err = b.Save(ctx, savingBack(t, on, savingState(StateOff)))
	require.NoError(t, err)
	assert.Equal(t, StateOff, shown.State)
	assert.Empty(t, b.row(ctx, t, draft.ID).ReplacesID)
	letsIn(nil)
	assert.Len(t, b.events.of(b.acme), 2, "a refusal is no event")
}

func TestTwoOwnersSaveAtOnce(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 6 })
	b, ctx := savingBenchOn(ctx, t, db)
	alice, bob := savingAs(ctx, identity.Caller{UserID: "alice"}), savingAs(ctx, identity.Caller{UserID: "bob"})
	saves := func(ctx context.Context, in Saving) func() error {
		return func() error {
			_, err := b.Save(ctx, in)
			return err
		}
	}
	// oneWins requires that one call answered well and the other was refused like this.
	oneWins := func(t *testing.T, errs []error, code connect.Code, reason refusal.Reason) {
		t.Helper()
		at := slices.IndexFunc(errs, func(err error) bool { return err != nil })
		require.GreaterOrEqual(t, at, 0, "both were kept")
		savingRefused(t, errs[at], code, reason)
		require.NoError(t, errs[1-at])
	}

	for range 20 {
		b.acme = savingCompany(ctx, t, db) // One of its own each time, and so its own events.

		oneWins(t, savingAtOnce(saves(alice, b.ask(savingNamed("Of Alice"))), saves(bob, b.ask(savingNamed("Of Bob")))),
			connect.CodeFailedPrecondition, refusal.ConnectionDraftWaits)
		rows := b.rows(ctx, t)
		require.Len(t, rows, 1)
		require.Len(t, b.events.of(b.acme), 1)

		oneWins(t, savingAtOnce(saves(alice, savingBack(t, rows[0], savingNamed("A second"))), saves(bob, savingBack(t, rows[0], savingNamed("A third")))),
			connect.CodeAborted, refusal.ConnectionVersionStale)
		row := b.row(ctx, t, rows[0].ID)
		require.Equal(t, int64(2), row.Version)
		require.Len(t, b.events.of(b.acme), 2)

		errs := savingAtOnce(
			saves(alice, savingBack(t, row, savingNamed("A fourth"))),
			func() error { return b.Remove(bob, b.acme, row.ID) },
		)
		require.NoError(t, errs[1])
		events := 4 // Both were kept, and the draft went with the change in it.
		if errs[0] != nil {
			savingRefused(t, errs[0], connect.CodeNotFound, refusal.ConnectionNotFound)
			events = 3
		}
		require.Empty(t, b.rows(ctx, t))
		require.Len(t, b.events.of(b.acme), events)
	}
}

func TestStaffChangeAConnection(t *testing.T) {
	t.Parallel()
	b, ctx := newSavingBench(t)
	ctx = savingAs(ctx, identity.Caller{UserID: "erin", Staff: true, Reason: "asked by phone"})

	shown, err := b.Save(ctx, b.ask())
	require.NoError(t, err)
	for _, kind := range []string{"connection_changed", "staff_change"} {
		lines := b.lines(ctx, t, kind)
		require.Len(t, lines, 1, kind)
		assert.Equal(t, []string{shown.ID, b.acme}, []string{lines[0].Target, lines[0].TenantID})
		assert.Contains(t, string(lines[0].Details), "asked by phone")
		assert.NotContains(t, string(lines[0].Details), savingSecret)
	}

	b.events.failsAt = "staff_change"
	_, err = b.Save(ctx, b.ask(func(in *Saving) { in.DomainID = savingDomain }))
	require.ErrorIs(t, err, errSavingFault)
	assert.Len(t, b.rows(ctx, t), 1, "nothing is done that the company is not told of")
	assert.Len(t, b.lines(ctx, t, "connection_changed"), 1)
	assert.Len(t, b.events.of(b.acme), 1)
}

func TestADomainGivenUpTakesItsConnections(t *testing.T) {
	t.Parallel()
	b, ctx := newSavingBench(t)
	on := b.put(ctx, t, StateOn, savingFor(savingDomain))
	draft := b.put(ctx, t, StateDraft, savingInPlaceOf(on))
	forOthers := b.put(ctx, t, StateOn)
	all := b.rows(ctx, t)
	givesUp := func(then error) error {
		return b.db.InTx(ctx, func(ctx context.Context) error {
			return errors.Join(b.Dropped(ctx, b.acme, savingDomain), then)
		})
	}

	require.ErrorIs(t, givesUp(errSavingFault), errSavingFault)
	assert.Equal(t, all, b.rows(ctx, t))
	assert.Empty(t, b.events.of(b.acme))
	assert.Empty(t, b.subjects.ended)

	require.NoError(t, givesUp(nil))
	assert.Equal(t, []identity.SignInConnection{forOthers}, b.rows(ctx, t))
	assert.ElementsMatch(t, []string{identity.KindCompany + " " + on.ID, identity.KindCompany + " " + draft.ID}, b.subjects.ended)
	assert.Len(t, b.events.of(b.acme), 2)
}
