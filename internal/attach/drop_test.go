package attach

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// attachQuiet is when a login was last used that went unused for exactly as long as the project lets it.
const attachQuiet = attachNow - attachDays*dayMs

func TestRemove(t *testing.T) {
	t.Parallel()
	for name, by := range map[string]func(w *attachWorld) string{
		"by an admin":   func(w *attachWorld) string { return w.bob },
		"by its holder": func(w *attachWorld) string { return w.alice },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			login := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
			stays := w.login(ctx, t, w.alice, identity.KindEmail, attachAddress, attachNow)
			w.session(ctx, t, "by-the-phone", w.alice, login.ID)

			require.NoError(t, w.s.Remove(ctx, w.acme, w.alice, login.ID, by(w)))
			assert.Equal(t, []identity.AttachedLogin{stays}, w.rows(ctx, t))
			assert.Equal(t, "attached_removed", w.endOf(ctx, t, "by-the-phone"))
			assert.Equal(t, []attachEnded{{
				ids: []string{login.ID}, end: identity.End{Why: "attached_removed", By: by(w)},
			}}, w.ending.taken())
			lines := w.events.taken()
			require.Len(t, lines, 1)
			assert.Equal(t, "attached_removed", lines[0].EventType)
			assert.Equal(t, w.acme, lines[0].TenantID)
			assert.Equal(t, w.alice, lines[0].Target)
			assert.Equal(t, map[string]string{
				"attached_login_id": login.ID, "kind": "phone", "shown": "•••• 0123", "why": "taken_off",
			}, attachDetails(t, lines[0]))
			assert.Equal(t, []attachTold{{kind: "way_removed", about: identity.Told{
				ProjectID: w.project, EventID: login.ID, UserID: w.alice, TenantID: w.acme,
				Fields: map[string]string{"what": "attached_phone"},
			}}}, w.teller.taken())

			require.NoError(t, w.s.Remove(ctx, w.acme, w.alice, login.ID, by(w)), "a second time")
			assert.Empty(t, w.ending.taken())
			assert.Empty(t, w.events.taken())
			assert.Empty(t, w.teller.taken())
		})
	}

	t.Run("twice at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		login := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
		remove := func() error { return w.s.Remove(ctx, w.acme, w.alice, login.ID, w.bob) }
		for _, err := range attachAtOnce(remove, remove) {
			require.NoError(t, err)
		}
		assert.Empty(t, w.rows(ctx, t))
		assert.Len(t, w.ending.taken(), 1)
		assert.Len(t, w.events.taken(), 1)
		assert.Len(t, w.teller.taken(), 1)
	})

	t.Run("one of another account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		bobs := w.login(ctx, t, w.bob, identity.KindPhone, attachPhone, attachNow)
		require.NoError(t, w.s.Remove(ctx, w.acme, w.alice, bobs.ID, w.alice))
		assert.Equal(t, []identity.AttachedLogin{bobs}, w.rows(ctx, t))
		assert.Empty(t, w.events.taken())
	})

	t.Run("the person cannot be told", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		login := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
		w.session(ctx, t, "by-the-phone", w.alice, login.ID)
		w.teller.err = errAttachBroken
		require.ErrorIs(t, w.s.Remove(ctx, w.acme, w.alice, login.ID, w.bob), errAttachBroken)
		assert.Equal(t, []identity.AttachedLogin{login}, w.rows(ctx, t), "nothing of it is kept")
		assert.Empty(t, w.endOf(ctx, t, "by-the-phone"))
		assert.Empty(t, w.events.taken())
	})
}

func TestRemoveIsRefused(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	alices := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
	carols := w.login(ctx, t, w.carol, identity.KindPhone, attachPhone, attachNow)
	other := storetest.Project(t, w.db)

	for name, tc := range map[string]struct {
		ctx                  context.Context
		tenantID, userID, id string
	}{
		"an account a person made":                    {ctx, w.acme, w.dana, alices.ID},
		"an account a person made, and no company":    {ctx, "", w.dana, alices.ID},
		"an account another company made":             {ctx, w.acme, w.carol, carols.ID},
		"no company":                                  {ctx, "", w.alice, alices.ID},
		"no such account":                             {ctx, w.acme, w.project + "/nobody", alices.ID},
		"an account in another project than the call": {other, w.acme, w.alice, alices.ID},
	} {
		err := w.s.Remove(tc.ctx, tc.tenantID, tc.userID, tc.id, w.bob)
		refused := attachRefused(t, err, connect.CodeNotFound, refusal.AttachedAccountUnknown)
		assert.Equal(t, "This company made no such account.", refused.Say, name)
	}
	assert.Equal(t, []identity.AttachedLogin{alices, carols}, w.rows(ctx, t))
	assert.Empty(t, w.ending.taken())
	assert.Empty(t, w.events.taken())
	assert.Empty(t, w.teller.taken())
}

// attachSome attaches the logins the cases of attachDrops speak of, and returns their ids by the names used there.
func attachSome(ctx context.Context, t *testing.T, w *attachWorld) map[string]string {
	t.Helper()
	ids := map[string]string{}
	for name, l := range map[string]struct {
		userID, kind, value string
		usedAt              int64
	}{
		"alice's phone":                {w.alice, identity.KindPhone, attachPhone, attachNow},
		"alice's address":              {w.alice, identity.KindEmail, "alice@own.example", attachNow},
		"bob's quiet phone":            {w.bob, identity.KindPhone, "+15550124", attachQuiet},
		"bob's address on a subdomain": {w.bob, identity.KindEmail, "bob@mail.own.example", attachNow},
		"carol's phone":                {w.carol, identity.KindPhone, attachPhone, attachNow},
		"carol's address":              {w.carol, identity.KindEmail, "carol@own.example", attachQuiet + 1},
	} {
		ids[name] = w.login(ctx, t, l.userID, l.kind, l.value, l.usedAt).ID
	}
	return ids
}

// attachDrops are the ways a change names what it leaves without a reason, with what each takes and why.
var attachDrops = map[string]struct {
	which func(w *attachWorld) identity.Dropped
	takes []string
	why   string
}{
	"the phones of a company": {
		func(w *attachWorld) identity.Dropped {
			return identity.Dropped{TenantID: w.acme, Kind: identity.KindPhone}
		},
		[]string{"alice's phone", "bob's quiet phone"},
		"not_allowed",
	},
	"everything of a company": {
		func(w *attachWorld) identity.Dropped { return identity.Dropped{TenantID: w.beta} },
		[]string{"carol's phone", "carol's address"},
		"company_ended",
	},
	"a domain, at every company": {
		func(*attachWorld) identity.Dropped { return identity.Dropped{Domain: "Own.Example"} },
		[]string{"alice's address", "carol's address"},
		"domain_verified",
	},
	"an account": {
		func(w *attachWorld) identity.Dropped { return identity.Dropped{ProjectID: w.project, UserID: w.alice} },
		[]string{"alice's phone", "alice's address"},
		"account_ended",
	},
	"those unused for as long": {
		func(*attachWorld) identity.Dropped { return identity.Dropped{UnusedMs: attachDays * dayMs} },
		[]string{"bob's quiet phone"},
		"unused",
	},
	"an account that has none": {
		func(w *attachWorld) identity.Dropped { return identity.Dropped{UserID: w.dana} }, nil, "",
	},
}

func TestDrop(t *testing.T) {
	t.Parallel()
	for name, tc := range attachDrops {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			ids := attachSome(ctx, t, w)
			var takes, stays []string
			for _, taken := range tc.takes {
				takes = append(takes, ids[taken])
				delete(ids, taken)
			}
			for _, id := range ids {
				stays = append(stays, id)
			}

			count, err := w.s.Drop(ctx, tc.which(w))
			require.NoError(t, err)
			assert.Equal(t, len(tc.takes), count)
			var left, lines []string
			for _, login := range w.rows(ctx, t) {
				left = append(left, login.ID)
			}
			assert.ElementsMatch(t, stays, left)
			for _, line := range w.events.taken() {
				says := attachDetails(t, line)
				assert.Equal(t, tc.why, says["why"])
				lines = append(lines, says["attached_login_id"])
			}
			assert.ElementsMatch(t, takes, lines, "one line each")
			assert.Empty(t, w.teller.taken(), "the change itself is told, not each login")

			count, err = w.s.Drop(ctx, tc.which(w))
			require.NoError(t, err)
			assert.Zero(t, count, "a second time there is nothing left")
			assert.Empty(t, w.events.taken())
		})
	}

	t.Run("nothing is named", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		attachSome(ctx, t, w)
		_, err := w.s.Drop(ctx, identity.Dropped{ProjectID: w.project})
		require.Error(t, err)
		assert.Len(t, w.rows(ctx, t), 6)
	})

	t.Run("the rule cannot be held", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		attachSome(ctx, t, w)
		w.rules.err = errAttachBroken
		_, err := w.s.Drop(ctx, identity.Dropped{TenantID: w.acme})
		require.ErrorIs(t, err, errAttachBroken)
		assert.Len(t, w.rows(ctx, t), 6)
	})
}

func TestDropEndsWhatTheyOpened(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	phone := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
	second := w.login(ctx, t, w.bob, identity.KindPhone, "+15550124", attachNow)
	theirs := w.login(ctx, t, w.carol, identity.KindPhone, attachPhone, attachNow)
	w.session(ctx, t, "by-the-phone", w.alice, phone.ID)
	w.session(ctx, t, "by-both", w.alice, phone.ID, "the company's own")
	w.session(ctx, t, "at-beta", w.carol, theirs.ID)
	which := identity.Dropped{TenantID: w.acme, Kind: identity.KindPhone}

	err := w.db.InTx(ctx, func(ctx context.Context) error {
		count, err := w.s.Drop(ctx, which)
		assert.Equal(t, 2, count)
		require.NoError(t, err)
		return errAttachBroken
	})
	require.ErrorIs(t, err, errAttachBroken)
	assert.Equal(t, []identity.AttachedLogin{phone, second, theirs}, w.rows(ctx, t), "it is undone with the change it is part of")
	assert.Empty(t, w.endOf(ctx, t, "by-the-phone"))
	assert.Empty(t, w.events.taken())
	assert.Empty(t, w.ending.taken())
	assert.Zero(t, w.logs.Len())

	count, err := w.s.Drop(ctx, which)
	require.NoError(t, err)
	assert.Equal(t, 2, count)
	assert.Equal(t, []identity.AttachedLogin{theirs}, w.rows(ctx, t))
	assert.Equal(t, "attached_removed", w.endOf(ctx, t, "by-the-phone"))
	assert.Empty(t, w.endOf(ctx, t, "by-both"), "the company's own proof keeps it open")
	assert.Equal(t, []string{"the company's own"}, attachRead[[]string](ctx, t, w,
		`SELECT array_agg(identifier_id) FROM session_proofs WHERE project_id = $1 AND sid = 'by-both'`))
	assert.Empty(t, w.endOf(ctx, t, "at-beta"))

	ended := w.ending.taken()
	require.Len(t, ended, 1)
	assert.ElementsMatch(t, []string{phone.ID, second.ID}, ended[0].ids)
	assert.Equal(t, identity.End{Why: "attached_removed", By: w.alice}, ended[0].end, "whoever makes the change ends them")
	lines := w.events.taken()
	require.Len(t, lines, 2)
	for _, line := range lines {
		assert.Equal(t, "not_allowed", attachDetails(t, line)["why"])
	}
	logged := w.logs.FilterMessage("attached_logins_dropped").All()
	require.Len(t, logged, 1)
	assert.Equal(t, int64(2), logged[0].ContextMap()["count"])
	assert.Equal(t, "not_allowed", logged[0].ContextMap()["why"])
	assert.Equal(t, w.acme, logged[0].ContextMap()["tenant_id"])
}

// reset resets an account as whoever does it does: the account first, then what is attached to it. After it, the
// sessions the account had prove nothing.
func (w *attachWorld) reset(userID, sid string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		return w.db.InTx(ctx, func(ctx context.Context) error {
			if _, err := w.logins.LockAccount(ctx, w.project, userID); err != nil {
				return err
			}
			w.sessions.missing[sid] = attachOwnWay
			_, err := w.s.Drop(ctx, identity.Dropped{UserID: userID})
			return err
		})
	}
}

func TestDropAgainstAttach(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		ends   func(w *attachWorld) func(ctx context.Context) error
		reason refusal.Reason
	}{
		"phones are turned off": {
			func(w *attachWorld) func(ctx context.Context) error { return w.turnOff(w.acme) }, refusal.AttachedKindNotAllowed,
		},
		"the account is reset": {
			func(w *attachWorld) func(ctx context.Context) error { return w.reset(w.alice, attachSID) }, refusal.AttachedNeedsCompanysWay,
		},
	} {
		attach := func(w *attachWorld, proof string) func(ctx context.Context) error {
			return func(ctx context.Context) error {
				_, err := w.s.Attach(ctx, w.alice, proof)
				return err
			}
		}
		t.Run(name+" first", func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			proof := w.proof(ctx, t, attachSID, attachByPhone(attachPhone))
			err := attachTurns(ctx, t, w, tc.ends(w), attach(w, proof))
			attachRefused(t, err, connect.CodeFailedPrecondition, tc.reason)
			assert.Empty(t, w.rows(ctx, t))
			assert.False(t, w.used(ctx, t, proof))
		})
		t.Run(name+" second", func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			proof := w.proof(ctx, t, attachSID, attachByPhone(attachPhone))
			require.NoError(t, attachTurns(ctx, t, w, attach(w, proof), tc.ends(w)))
			assert.Empty(t, w.rows(ctx, t))
			var said []string
			for _, line := range w.events.taken() {
				said = append(said, line.EventType)
			}
			assert.ElementsMatch(t, []string{"login_attached", "attached_removed"}, said, "it was attached, and it is gone")
		})
	}
}

// Nothing but the company's rule is held by both, so without it a login that is being attached would be left behind.
func TestDropWaitsForWhatIsBeingAttached(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	proof, count := w.proof(ctx, t, attachSID, attachByPhone(attachPhone)), 0
	require.NoError(t, attachTurns(ctx, t, w, func(ctx context.Context) error {
		_, err := w.s.Attach(ctx, w.alice, proof)
		return err
	}, func(ctx context.Context) (err error) {
		count, err = w.s.Drop(ctx, identity.Dropped{TenantID: w.acme})
		return err
	}))
	assert.Equal(t, 1, count)
	assert.Empty(t, w.rows(ctx, t))
}

func TestCount(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	attachSome(ctx, t, w)
	before := w.rows(ctx, t)
	for name, tc := range attachDrops {
		count, err := w.s.Count(ctx, tc.which(w))
		require.NoError(t, err, name)
		assert.Equal(t, len(tc.takes), count, name)
		assert.Equal(t, before, w.rows(ctx, t), name)

		var dropped int
		err = w.db.InTx(ctx, func(ctx context.Context) (err error) {
			if dropped, err = w.s.Drop(ctx, tc.which(w)); err != nil {
				return err
			}
			return errAttachBroken // What one case drops is there again for the next.
		})
		require.ErrorIs(t, err, errAttachBroken, name)
		assert.Equal(t, dropped, count, name)
	}
	assert.Empty(t, w.events.taken())
	assert.Empty(t, w.ending.taken())

	_, err := w.s.Count(ctx, identity.Dropped{Kind: identity.KindPhone})
	require.Error(t, err, "the phones of every company are nobody's to ask for")
}

func TestSweepUnused(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	ctx = attachAs(ctx, "", "") // A sweep is work nobody asked for.
	quiet := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachQuiet)
	yesterday := w.login(ctx, t, w.bob, identity.KindPhone, "+15550124", attachNow-dayMs)
	w.session(ctx, t, "by-the-phone", w.alice, quiet.ID)
	sweep := func(ctx context.Context) int {
		t.Helper()
		count, err := w.s.SweepUnused(ctx)
		require.NoError(t, err)
		return count
	}

	assert.Equal(t, 1, sweep(ctx))
	assert.Equal(t, []identity.AttachedLogin{yesterday}, w.rows(ctx, t))
	assert.Equal(t, "attached_removed", w.endOf(ctx, t, "by-the-phone"))
	assert.Equal(t, []attachEnded{{
		ids: []string{quiet.ID}, end: identity.End{Why: "attached_removed", By: "system"},
	}}, w.ending.taken())
	lines := w.events.taken()
	require.Len(t, lines, 1)
	assert.Equal(t, "unused", attachDetails(t, lines[0])["why"])
	assert.Equal(t, 1, w.logs.FilterMessage("attached_logins_dropped").Len())

	assert.Zero(t, sweep(ctx), "a second time")
	assert.Empty(t, w.ending.taken())
	assert.Empty(t, w.events.taken())
	assert.Equal(t, 1, w.logs.Len(), "a sweep that finds nothing says nothing")

	days := func(n int) context.Context {
		return attachWays(ctx, func(ways *identity.ProjectWays) { ways.AttachedUnusedDays = n })
	}
	_, err := w.s.SweepUnused(days(0))
	require.Error(t, err, "without a number of days it must not take everything")
	assert.Equal(t, []identity.AttachedLogin{yesterday}, w.rows(ctx, t))
	assert.Equal(t, 1, sweep(days(1)), "a project that lets one go unused for a day only")
	assert.Empty(t, w.rows(ctx, t))
}

func TestEnd(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	alices := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
	bobs := w.login(ctx, t, w.bob, identity.KindEmail, "bob@example.com", attachNow)
	carols := w.login(ctx, t, w.carol, identity.KindPhone, attachPhone, attachNow)
	w.session(ctx, t, "alice-1", w.alice, alices.ID)
	w.session(ctx, t, "alice-2", w.alice, alices.ID)
	w.session(ctx, t, "carol", w.carol, carols.ID)
	end := func(gone ...identity.AttachedLogin) error {
		return w.db.InTx(ctx, func(ctx context.Context) error { return w.s.end(ctx, gone, whyAccount, "somebody") })
	}

	require.NoError(t, end())
	assert.Empty(t, w.ending.taken(), "none")
	assert.Empty(t, w.events.taken())

	w.ending.err = errAttachBroken
	require.ErrorIs(t, end(alices), errAttachBroken)
	w.ending.err, w.events.err = nil, errAttachBroken
	require.ErrorIs(t, end(alices), errAttachBroken)
	w.events.err = nil
	assert.Empty(t, w.endOf(ctx, t, "alice-1"), "a line that cannot be written undoes the end")
	assert.Empty(t, w.ending.taken())
	assert.Empty(t, w.events.taken())

	require.NoError(t, end(alices))
	assert.Equal(t, "attached_removed", w.endOf(ctx, t, "alice-1"))
	assert.Equal(t, "attached_removed", w.endOf(ctx, t, "alice-2"))
	assert.Empty(t, w.endOf(ctx, t, "carol"))
	assert.Len(t, w.ending.taken(), 1)
	assert.Len(t, w.events.taken(), 1, "a line for the login, not for each session")

	require.NoError(t, end(bobs, carols))
	assert.Equal(t, "attached_removed", w.endOf(ctx, t, "carol"))
	assert.Equal(t, []attachEnded{{
		ids: []string{bobs.ID, carols.ID}, end: identity.End{Why: "attached_removed", By: "somebody"},
	}}, w.ending.taken(), "all of them in one call")
	lines := w.events.taken()
	require.Len(t, lines, 2)
	for i, login := range []identity.AttachedLogin{bobs, carols} {
		assert.Equal(t, login.TenantID, lines[i].TenantID, "each in the list of its own company")
		assert.Equal(t, login.UserID, lines[i].Target)
		assert.Equal(t, "account_ended", attachDetails(t, lines[i])["why"])
	}
}

func TestNamed(t *testing.T) {
	t.Parallel()
	const project = "project"
	for name, tc := range map[string]struct {
		which, want identity.Dropped
	}{
		"a company":   {identity.Dropped{TenantID: "acme"}, identity.Dropped{ProjectID: project, TenantID: "acme"}},
		"an account":  {identity.Dropped{UserID: "alice"}, identity.Dropped{ProjectID: project, UserID: "alice"}},
		"a domain":    {identity.Dropped{Domain: "acme.example"}, identity.Dropped{ProjectID: project, Domain: "acme.example"}},
		"unused ones": {identity.Dropped{UnusedMs: 1}, identity.Dropped{ProjectID: project, UnusedMs: 1}},
		"in capitals": {identity.Dropped{Domain: "ACME.Example"}, identity.Dropped{ProjectID: project, Domain: "acme.example"}},
		"in unicode":  {identity.Dropped{Domain: "bücher.example"}, identity.Dropped{ProjectID: project, Domain: "xn--bcher-kva.example"}},
		"every field": {
			identity.Dropped{ProjectID: project, TenantID: "acme", UserID: "alice", Kind: "email", Domain: "acme.example", UnusedMs: 1},
			identity.Dropped{ProjectID: project, TenantID: "acme", UserID: "alice", Kind: "email", Domain: "acme.example", UnusedMs: 1},
		},
	} {
		got, err := named(tc.which, project)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, got, name)
	}
	for name, which := range map[string]identity.Dropped{
		"nothing":               {},
		"a project alone":       {ProjectID: project},
		"a kind alone":          {Kind: identity.KindPhone},
		"another project":       {ProjectID: "another", TenantID: "acme"},
		"less than no time":     {TenantID: "acme", UnusedMs: -1},
		"a domain of blanks":    {TenantID: "acme", Domain: "  "},
		"only a domain of dots": {Domain: "."},
	} {
		got, err := named(which, project)
		require.Error(t, err, name)
		assert.Equal(t, identity.Dropped{}, got, name)
	}
}

func TestReasonOf(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		which   identity.Dropped
		caller  string
		why, by string
	}{
		"a company":                 {identity.Dropped{TenantID: "acme"}, "alice", "company_ended", "alice"},
		"an account":                {identity.Dropped{UserID: "bob"}, "alice", "account_ended", "alice"},
		"an account of a company":   {identity.Dropped{TenantID: "acme", UserID: "bob"}, "alice", "account_ended", "alice"},
		"a kind of a company":       {identity.Dropped{TenantID: "acme", Kind: "phone"}, "alice", "not_allowed", "alice"},
		"a domain":                  {identity.Dropped{Domain: "acme.example"}, "alice", "domain_verified", "alice"},
		"unused ones":               {identity.Dropped{UnusedMs: 1}, "job", "unused", "system"},
		"unused ones of a company":  {identity.Dropped{TenantID: "acme", UnusedMs: 1}, "alice", "unused", "system"},
		"a domain nobody asked for": {identity.Dropped{Domain: "acme.example"}, "system", "domain_verified", "system"},
	} {
		why, by := reasonOf(tc.which, tc.caller)
		assert.Equal(t, tc.why, why, name)
		assert.Equal(t, tc.by, by, name)
	}
}

func TestAuditLine(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		kind, value, why string
		says             map[string]string
	}{
		"a phone that was attached": {
			identity.KindPhone, attachPhone, "",
			map[string]string{"attached_login_id": "login", "kind": "phone", "shown": "•••• 0123"},
		},
		"an address that is gone": {
			identity.KindEmail, attachAddress, whyTakenOff,
			map[string]string{"attached_login_id": "login", "kind": "email", "shown": "a•••@example.com", "why": "taken_off"},
		},
	} {
		login := identity.AttachedLogin{
			ID: "login", ProjectID: "project", TenantID: "acme", UserID: "alice", Kind: tc.kind, Value: tc.value,
			AddedAtMs: 1, LastUsedAtMs: 2,
		}
		line, err := auditLine(auditRemoved, login, tc.why)
		require.NoError(t, err, name)
		assert.Equal(t, tc.says, attachDetails(t, line), name)
		assert.NotContains(t, string(line.Details), tc.value, name)
		assert.Equal(t, identity.AuditEvent{
			ProjectID: "project", TenantID: "acme", EventType: "attached_removed", Target: "alice", Success: true, Details: line.Details,
		}, line, name)
	}
}

func TestToldAs(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "attached_phone", toldAs(identity.KindPhone))
	assert.Equal(t, "attached_address", toldAs(identity.KindEmail))
}
