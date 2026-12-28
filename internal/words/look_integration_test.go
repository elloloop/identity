package words

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// lookConns gives a test a pool of its own with room for a few transactions at once, so that it never waits for a
// connection that another test holds.
func lookConns(c *pgxpool.Config) { c.MaxConns = 4 }

// TestACompanysLookIsSavedShownAndCleared is the look of one company from its owner's first save until the product's
// staff take it away.
func TestACompanysLookIsSavedShownAndCleared(t *testing.T) {
	t.Parallel()
	b, ctx := newLookBench(t, lookConns)
	acme := b.company(ctx, t, "Acme", "claimed", "acme.example")
	owner, staff := lookBy(ctx, "alice", false), lookBy(ctx, "steve", true)

	// shows returns the company as a page shows it, and holds the list of companies to say the same.
	shows := func(ctx context.Context) identity.ShownTenant {
		t.Helper()
		look, err := b.Look(ctx, acme)
		require.NoError(t, err)
		require.NotNil(t, look.Tenant)
		listed, err := b.Shown(ctx, acme)
		require.NoError(t, err)
		assert.Equal(t, map[string]identity.ShownTenant{acme: *look.Tenant}, listed)
		return *look.Tenant
	}
	bare := identity.ShownTenant{TenantID: acme, Name: "Acme", Domain: "acme.example", Live: true}
	assert.Equal(t, bare, shows(ctx))

	b.nowMs.Store(1000)
	first, err := b.SetTenantLook(owner, acme, identity.TenantLook{LogoURL: lookMark, Help: "Ask Alice", Language: "pt-br"})
	require.NoError(t, err)
	want := bare
	want.LogoURL, want.Help, want.Language, want.Version, want.UpdatedAtMs = lookMark, "Ask Alice", "pt-BR", 1, 1000
	assert.Equal(t, want, first)
	assert.Equal(t, want, shows(ctx))
	require.Len(t, b.audit.lines, 1)
	assert.Equal(t, "look_changed", b.audit.lines[0].EventType)
	assert.JSONEq(t, `{"changed":["logo_url","help","language"],"version":1}`, string(b.audit.lines[0].Details), "names and no text")

	b.nowMs.Store(2000)
	helps := []string{"Ask Bob", "Ask Carol"}
	saved, errs := make([]identity.ShownTenant, len(helps)), make([]error, len(helps))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, help := range helps {
		wg.Go(func() {
			<-start
			saved[i], errs[i] = b.SetTenantLook(owner, acme, identity.TenantLook{LogoURL: lookMark, Help: help, Language: "pt-BR", Version: 1})
		})
	}
	close(start)
	wg.Wait()
	won := 0
	if errs[0] != nil {
		won = 1
	}
	require.NoError(t, errs[won])
	lookRefused(t, errs[1-won], connect.CodeAborted, refusal.LookChangedSince, "")
	want.Help, want.Version, want.UpdatedAtMs = helps[won], 2, 2000
	assert.Equal(t, want, saved[won])
	assert.Equal(t, want, shows(ctx))
	assert.Len(t, b.audit.lines, 2, "the one that lost wrote no line")

	elsewhere := want
	elsewhere.LogoURL = ""
	assert.Equal(t, elsewhere, shows(lookFor(ctx, identity.ProjectLook{Name: "Example", LogoHosts: []string{"img.example.com"}})))
	assert.Equal(t, want, shows(ctx), "the mark is back with its host")

	_, err = b.SetTenantLook(staff, acme, identity.TenantLook{LogoURL: lookMark, Help: "Ask us", Version: 2})
	lookRefused(t, err, connect.CodePermissionDenied, refusal.LookStaffClearsOnly, "")
	assert.Equal(t, want, shows(ctx))

	b.audit.fails = errors.New("the list is full")
	_, err = b.SetTenantLook(staff, acme, identity.TenantLook{Version: 2})
	require.ErrorIs(t, err, b.audit.fails)
	b.audit.fails = nil
	assert.Equal(t, want, shows(ctx), "without its line the change is undone")
	assert.Len(t, b.audit.lines, 2)

	b.nowMs.Store(3000)
	cleared, err := b.SetTenantLook(staff, acme, identity.TenantLook{Version: 2})
	require.NoError(t, err)
	bare.Version, bare.UpdatedAtMs = 3, 3000
	assert.Equal(t, bare, cleared)
	assert.Equal(t, bare, shows(ctx))
	require.Len(t, b.audit.lines, 4)
	assert.Equal(t, "look_changed", b.audit.lines[2].EventType)
	assert.Equal(t, "staff_change", b.audit.lines[3].EventType)
	assert.Equal(t, acme, b.audit.lines[3].TenantID)
	assert.Equal(t, json.RawMessage(`{"what":"look_cleared"}`), b.audit.lines[3].Details)
}

// inTurn runs first in a transaction, and second in another while that one is open. It fails unless second waited for
// the end of first.
func (b *languageBench) inTurn(ctx context.Context, t *testing.T, first, second func(ctx context.Context) error) {
	t.Helper()
	after := make(chan error, 1)
	require.NoError(t, b.db.InTx(ctx, func(inside context.Context) error {
		if err := first(inside); err != nil {
			return err
		}
		var pid int32
		if err := b.db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { after <- b.db.InTx(ctx, second) }()
		for len(after) == 0 {
			var waits bool
			err := b.db.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
			if err != nil {
				return err
			}
			if waits {
				return nil
			}
		}
		assert.Fail(t, "the second did not wait for the first")
		return nil
	}))
	require.NoError(t, <-after)
}

// TestAChosenLanguageStays is one account whose apps are in one language after the other, before and after the person
// chose one.
func TestAChosenLanguageStays(t *testing.T) {
	t.Parallel()
	b, ctx := newLanguageBench(t, lookConns)
	of := func(want string) {
		t.Helper()
		got, err := b.Of(ctx, b.alice)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	heard := func(language string) func(context.Context) error {
		return func(ctx context.Context) error { return b.Heard(ctx, b.alice, language) }
	}
	chosen := func(language string) func(context.Context) error {
		return func(ctx context.Context) error { return b.Choose(ctx, b.alice, language) }
	}

	require.NoError(t, heard("pt-BR")(ctx))
	of("pt-BR")
	require.NoError(t, heard("fr")(ctx))
	of("fr")
	require.NoError(t, chosen("pt-br")(ctx))
	of("pt-BR")
	require.NoError(t, heard("fr")(ctx))
	of("pt-BR")

	require.NoError(t, chosen("")(ctx))
	of("")
	require.NoError(t, heard("fr")(ctx))
	of("fr")

	// The person chooses while an app of theirs signs in. Whichever is first, what they chose stands. It is tried with
	// a language heard before, and with nothing kept at all.
	for _, before := range []string{"fr", ""} {
		for _, turn := range []struct{ first, second func(context.Context) error }{
			{heard("es"), chosen("de")},
			{chosen("de"), heard("es")},
		} {
			require.NoError(t, b.Forget(ctx, b.alice))
			require.NoError(t, heard(before)(ctx))
			b.inTurn(ctx, t, turn.first, turn.second)
			assert.Equal(t, b.row(b.alice, "de", true, b.nowMs), b.kept(ctx, t, b.alice))
		}
	}

	other := storetest.Project(t, b.db)
	storetest.Accounts(other, t, b.db, 1)
	carol := storetest.AccountID(other, 1)
	require.NoError(t, b.Choose(other, carol, "fr"))
	got, err := b.Of(ctx, carol)
	require.NoError(t, err)
	assert.Empty(t, got, "this project has no such account")
	require.NoError(t, b.Forget(ctx, carol))
	got, err = b.Of(other, carol)
	require.NoError(t, err)
	assert.Equal(t, "fr", got, "and forgets nothing of it")

	of("de")
	require.NoError(t, b.Forget(ctx, b.alice))
	of("")
	assert.Nil(t, b.kept(ctx, t, b.alice))
}
