package attach

import (
	"context"
	"math"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestAccounts(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	accounts := func(kind, value string) []identity.AttachedLogin {
		t.Helper()
		found, err := w.s.Accounts(ctx, w.project, kind, value)
		require.NoError(t, err)
		return found
	}
	assert.Empty(t, accounts(identity.KindPhone, attachPhone), "none")

	w.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms, proved_at_ms)
		VALUES ($2, $1, $3, 'phone', $4, 'active', 1, 1)`, identity.NewID(), w.dana, attachPhone)
	assert.Empty(t, accounts(identity.KindPhone, attachPhone), "the account whose own it is, is not listed")

	later := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
	later.AddedAtMs = 2000
	w.exec(ctx, t, `UPDATE attached_logins SET added_at_ms = 2000 WHERE project_id = $1 AND id = $2`, later.ID)
	assert.Equal(t, []identity.AttachedLogin{later}, accounts(identity.KindPhone, attachPhone), "one")
	first := w.login(ctx, t, w.carol, identity.KindPhone, attachPhone, attachNow)
	assert.Equal(t, []identity.AttachedLogin{first, later}, accounts(identity.KindPhone, attachPhone),
		"two companies, in the order they were attached")
	assert.Empty(t, accounts(identity.KindEmail, attachPhone), "the same value as the other kind")

	require.NoError(t, w.allow(ctx, w.beta, false, true))
	assert.Equal(t, []identity.AttachedLogin{later}, accounts(identity.KindPhone, attachPhone), "one company turned phones off")

	other := attachWays(storetest.Project(t, w.db), func(ways *identity.ProjectWays) { ways.AttachedUnusedDays = attachDays })
	theirs, err := w.s.Accounts(other, identity.ProjectOf(other).ID, identity.KindPhone, attachPhone)
	require.NoError(t, err)
	assert.Empty(t, theirs, "another project has none")
	for name, projectID := range map[string]string{"another project than the call's": w.project, "no project": ""} {
		found, err := w.s.Accounts(other, projectID, identity.KindPhone, attachPhone)
		require.ErrorIs(t, err, errOtherProject, name)
		assert.Empty(t, found, name)
	}

	w.rules.err = errAttachBroken
	found, err := w.s.Accounts(ctx, w.project, identity.KindPhone, attachPhone)
	require.ErrorIs(t, err, errAttachBroken, "one that is left out silently would open another account")
	assert.NotContains(t, err.Error(), attachPhone)
	assert.Empty(t, found)
	assert.Empty(t, accounts(identity.KindUsername, attachPhone), "a kind that is never attached is not looked for")
}

func TestUse(t *testing.T) {
	t.Parallel()
	const edge = attachNow - attachDays*dayMs
	for name, tc := range map[string]struct {
		kind, value string
		usedAt      int64
		by          func(w *attachWorld) string
		ways        func(*identity.ProjectWays)
		before      func(ctx context.Context, t *testing.T, w *attachWorld, login identity.AttachedLogin)
		opens       bool
	}{
		"a phone":                               {usedAt: attachNow - 1, opens: true},
		"an address":                            {kind: identity.KindEmail, value: attachAddress, usedAt: attachNow - 1, opens: true},
		"last used just within the days":        {usedAt: edge + 1, opens: true},
		"last used exactly as many days before": {usedAt: edge},
		"one of another account": {
			usedAt: attachNow - 1, by: func(w *attachWorld) string { return w.bob },
		},
		"the company turned phones off": {
			usedAt: attachNow - 1,
			before: func(ctx context.Context, t *testing.T, w *attachWorld, _ identity.AttachedLogin) {
				t.Helper()
				require.NoError(t, w.allow(ctx, w.acme, false, true))
			},
		},
		"the account was suspended": {
			usedAt: attachNow - 1,
			before: func(ctx context.Context, t *testing.T, w *attachWorld, login identity.AttachedLogin) {
				t.Helper()
				w.exec(ctx, t, `UPDATE users SET status = 'suspended' WHERE project_id = $1 AND id = $2`, login.UserID)
			},
		},
		"its domain was verified since": {
			kind: identity.KindEmail, value: "alice@beta.example", usedAt: attachNow - 1,
			before: func(ctx context.Context, t *testing.T, w *attachWorld, _ identity.AttachedLogin) {
				t.Helper()
				w.verify(ctx, t, w.beta, "beta.example")
			},
		},
		"the project now takes only addresses at public providers": {
			kind: identity.KindEmail, value: "alice@work.example", usedAt: attachNow - 1,
			ways: func(ways *identity.ProjectWays) { ways.OwnAddresses = "public_mail" },
		},
		"an address at such a provider, then": {
			kind: identity.KindEmail, value: attachAddress, usedAt: attachNow - 1, opens: true,
			ways: func(ways *identity.ProjectWays) { ways.OwnAddresses = "public_mail" },
		},
		"a phone, then": {
			usedAt: attachNow - 1, opens: true,
			ways: func(ways *identity.ProjectWays) {
				ways.OwnAddresses, ways.MailDomains = "public_mail", []string{"mail.example"}
			},
		},
		"the product now gives companies names under its domain": {
			kind: identity.KindEmail, value: "alice@mail.example", usedAt: attachNow - 1,
			ways: func(ways *identity.ProjectWays) { ways.MailDomains = []string{"mail.example"} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			if tc.ways != nil {
				ctx = attachWays(ctx, tc.ways)
			}
			kind, value, by := identity.KindPhone, attachPhone, w.alice
			if tc.kind != "" {
				kind, value = tc.kind, tc.value
			}
			if tc.by != nil {
				by = tc.by(w)
			}
			login := w.login(ctx, t, w.alice, kind, value, tc.usedAt)
			if tc.before != nil {
				tc.before(ctx, t, w, login)
			}

			var used identity.AttachedLogin
			var refused error
			require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
				used, refused = w.s.Use(ctx, login.ID, by)
				return nil // The caller's transaction is kept whatever the answer.
			}))
			if tc.opens {
				require.NoError(t, refused)
				login.LastUsedAtMs = attachNow
				assert.Equal(t, login, used)
			} else {
				attachRefused(t, refused, connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore)
				assert.Equal(t, identity.AttachedLogin{}, used)
			}
			assert.Equal(t, []identity.AttachedLogin{login}, w.rows(ctx, t), "a refusal leaves the login as it was")
		})
	}

	t.Run("taken off", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		login := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
		require.NoError(t, w.s.Remove(ctx, w.acme, w.alice, login.ID, w.bob))
		_, err := w.s.Use(ctx, login.ID, w.alice)
		attachRefused(t, err, connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore)
	})

	t.Run("a rule that cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		login := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow-1)
		w.rules.err = errAttachBroken
		_, err := w.s.Use(ctx, login.ID, w.alice)
		require.ErrorIs(t, err, errAttachBroken)
		assert.Equal(t, []identity.AttachedLogin{login}, w.rows(ctx, t))
	})
}

// signIn opens a session of an account with an attached login, as whoever finishes a proof does: the account first,
// then the login, then the session, in one transaction.
func (w *attachWorld) signIn(sid string, login identity.AttachedLogin) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		return w.db.InTx(ctx, func(ctx context.Context) error {
			if _, err := w.logins.LockAccount(ctx, w.project, login.UserID); err != nil {
				return err
			}
			if _, err := w.s.Use(ctx, login.ID, login.UserID); err != nil {
				return err
			}
			return w.open(ctx, sid, login.UserID, login.ID)
		})
	}
}

// turnOff turns phones off at a company and drops them in one transaction, as whoever saves a rule does.
func (w *attachWorld) turnOff(tenantID string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		return w.db.InTx(ctx, func(ctx context.Context) error {
			if _, err := w.rules.Hold(ctx, tenantID); err != nil {
				return err
			}
			if err := w.allow(ctx, tenantID, false, true); err != nil {
				return err
			}
			_, err := w.s.Drop(ctx, identity.Dropped{ProjectID: w.project, TenantID: tenantID, Kind: identity.KindPhone})
			return err
		})
	}
}

func (w *attachWorld) sessionCount(ctx context.Context, t *testing.T) int {
	t.Helper()
	return attachRead[int](ctx, t, w, `SELECT count(*) FROM sessions WHERE project_id = $1`)
}

func TestUseAgainstTakingItOff(t *testing.T) {
	t.Parallel()
	for name, ends := range map[string]func(w *attachWorld, login identity.AttachedLogin) func(ctx context.Context) error{
		"an admin takes it off": func(w *attachWorld, login identity.AttachedLogin) func(ctx context.Context) error {
			return func(ctx context.Context) error { return w.s.Remove(ctx, w.acme, w.alice, login.ID, w.bob) }
		},
		"the company turns phones off": func(w *attachWorld, _ identity.AttachedLogin) func(ctx context.Context) error {
			return w.turnOff(w.acme)
		},
	} {
		t.Run(name+" first", func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			login := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow-1)
			err := attachTurns(ctx, t, w, ends(w, login), w.signIn("by-the-phone", login))
			attachRefused(t, err, connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore)
			assert.Zero(t, w.sessionCount(ctx, t))
			assert.Empty(t, w.rows(ctx, t))
		})
		t.Run(name+" second", func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			login := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow-1)
			require.NoError(t, attachTurns(ctx, t, w, w.signIn("by-the-phone", login), ends(w, login)))
			assert.Equal(t, "attached_removed", w.endOf(ctx, t, "by-the-phone"))
			assert.Empty(t, w.rows(ctx, t))
		})
	}
}

func TestOf(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	of := func(ctx context.Context, userIDs ...string) []identity.AttachedLogin {
		t.Helper()
		found, err := w.s.Of(ctx, userIDs...)
		require.NoError(t, err)
		return found
	}
	alices := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
	bobs := w.login(ctx, t, w.bob, identity.KindEmail, "bob@example.com", attachNow-attachDays*dayMs+1)
	w.login(ctx, t, w.bob, identity.KindPhone, "+15550124", attachNow-attachDays*dayMs)

	assert.Empty(t, of(ctx), "no accounts asked")
	assert.Empty(t, of(ctx, w.carol), "none attached")
	assert.Equal(t, []identity.AttachedLogin{alices}, of(ctx, w.alice))
	assert.Equal(t, []identity.AttachedLogin{alices, bobs}, of(ctx, w.bob, w.carol, w.alice),
		"two accounts, and a quiet one is left out")

	other := attachWays(storetest.Project(t, w.db), func(ways *identity.ProjectWays) { ways.AttachedUnusedDays = attachDays })
	assert.Empty(t, of(other, w.alice), "another project has no such account")
}

func TestOpens(t *testing.T) {
	t.Parallel()
	const live = int64(1000)
	good := func(o *store.AttachedOpening, r *identity.TenantRule) {
		o.Kind, o.UserStatus, o.PlaceActive, o.LastUsedAtMs = identity.KindPhone, identity.StatusActive, true, live+1
		r.AttachedPhonesAllowed = true
	}
	for name, tc := range map[string]struct {
		change func(o *store.AttachedOpening, r *identity.TenantRule)
		want   bool
	}{
		"all is well":              {func(*store.AttachedOpening, *identity.TenantRule) {}, true},
		"used exactly at the edge": {func(o *store.AttachedOpening, _ *identity.TenantRule) { o.LastUsedAtMs = live }, false},
		"no kind is allowed":       {func(_ *store.AttachedOpening, r *identity.TenantRule) { r.AttachedPhonesAllowed = false }, false},
		"only the other kind is allowed": {func(_ *store.AttachedOpening, r *identity.TenantRule) {
			r.AttachedPhonesAllowed, r.AttachedAddressesAllowed = false, true
		}, false},
		"the account is suspended": {func(o *store.AttachedOpening, _ *identity.TenantRule) { o.UserStatus = "suspended" }, false},
		"the account waits to be deleted": {func(o *store.AttachedOpening, _ *identity.TenantRule) {
			o.UserStatus = identity.StatusPendingDeletion
		}, false},
		"the place is not active":       {func(o *store.AttachedOpening, _ *identity.TenantRule) { o.PlaceActive = false }, false},
		"the company is suspended":      {func(o *store.AttachedOpening, _ *identity.TenantRule) { o.TenantSuspended = true }, false},
		"a company verified its domain": {func(o *store.AttachedOpening, _ *identity.TenantRule) { o.OnCompanyDomain = true }, false},
	} {
		var o store.AttachedOpening
		var rule identity.TenantRule
		good(&o, &rule)
		tc.change(&o, &rule)
		assert.Equal(t, tc.want, opens(o, rule, live), name)
	}
}

func TestOwnAddress(t *testing.T) {
	t.Parallel()
	s := New(Deps{MailProviders: attachMail{}})
	for name, tc := range map[string]struct {
		own    string
		listed []string
		domain string
		want   bool
	}{
		"any":                                   {own: "any", domain: "work.example", want: true},
		"public mail, at a provider":            {own: "public_mail", domain: "example.com", want: true},
		"public mail, elsewhere":                {own: "public_mail", domain: "work.example"},
		"public mail, no domain":                {own: "public_mail"},
		"the product's own domain":              {own: "any", listed: []string{"mail.example"}, domain: "mail.example"},
		"under the product's own domain":        {own: "any", listed: []string{"mail.example"}, domain: "acme.mail.example"},
		"beside the product's own domain":       {own: "any", listed: []string{"mail.example"}, domain: "othermail.example", want: true},
		"the product's own, and a public one":   {own: "public_mail", listed: []string{"example.com"}, domain: "example.com"},
		"public mail, and the product's is not": {own: "public_mail", listed: []string{"mail.example"}, domain: "example.com", want: true},
	} {
		ways := identity.ProjectWays{OwnAddresses: tc.own, MailDomains: tc.listed}
		assert.Equal(t, tc.want, s.ownAddress(ways, tc.domain), name)
	}
}

func TestAllows(t *testing.T) {
	t.Parallel()
	phones, addresses := identity.TenantRule{AttachedPhonesAllowed: true}, identity.TenantRule{AttachedAddressesAllowed: true}
	both := identity.TenantRule{AttachedPhonesAllowed: true, AttachedAddressesAllowed: true}

	assert.True(t, allows(phones, identity.KindPhone))
	assert.False(t, allows(phones, identity.KindEmail))
	assert.True(t, allows(addresses, identity.KindEmail))
	assert.False(t, allows(addresses, identity.KindPhone))
	assert.False(t, allows(identity.TenantRule{}, identity.KindPhone))
	assert.False(t, allows(identity.TenantRule{}, identity.KindEmail))
	assert.False(t, allows(both, identity.KindUsername))
	assert.False(t, allows(both, identity.KindProvider))
}

func TestLiveAfter(t *testing.T) {
	t.Parallel()
	assert.Equal(t, attachNow-7_776_000_000, liveAfter(attachNow, 90))
	assert.Equal(t, attachNow-86_400_000, liveAfter(attachNow, 1))
	assert.Equal(t, attachNow-int64(math.MaxInt32)*86_400_000, liveAfter(attachNow, math.MaxInt32), "no number of days is too many")

	for _, days := range []int{1, 90} {
		edge := liveAfter(attachNow, days)
		for usedAt, opens := range map[int64]bool{edge - 1: false, edge: false, edge + 1: true} {
			login := identity.AttachedLogin{LastUsedAtMs: usedAt}
			assert.Equal(t, opens, usedAt > edge)
			assert.Equal(t, opens, login.StopsAtMs(days) > attachNow, "it opens until the time its holder is shown")
		}
	}
}
