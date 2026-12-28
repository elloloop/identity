package apps

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// askingElsewhere is a network that no company here names.
const askingElsewhere = "198.51.100.9"

// errAsking is what a part that a test breaks fails with.
var errAsking = errors.New("the test broke this")

// askingBench is Alice inside an app of Acme's, which they opened a moment ago.
type askingBench struct {
	*insideBench
	acme   string
	alice  insideHuman
	place  insidePlace
	sid    string
	boards Registered
	opened identity.AppSession
}

func newAskingBench(t *testing.T, change ...func(*pgxpool.Config)) (*askingBench, context.Context) {
	t.Helper()
	b, ctx := newInsideBench(t, change...)
	a := &askingBench{insideBench: b, acme: b.company(ctx, t, "Acme", "acme.example"), alice: b.person(ctx, t, "alice")}
	a.place = b.joins(ctx, t, a.alice, a.acme, identity.RoleMember, "alice@acme.example")
	a.sid = b.session(ctx, t, a.alice, a.place.address, a.alice.home)
	a.boards = b.app(ctx, t, a.acme)
	a.opened = b.opens(ctx, t, a.boards, a.alice, a.sid)
	b.sessions.used = nil
	return a, ctx
}

// isOpen asks about an app session as its app does, and says whether the answer is yes. With a yes comes the session,
// and with a no nothing.
func (a *askingBench) isOpen(ctx context.Context, t *testing.T, session identity.AppSession, network string) bool {
	t.Helper()
	got, open, err := a.Ask(ctx, session.ClientID, session.ID, network)
	require.NoError(t, err)
	if open {
		assert.Equal(t, a.kept(ctx, t, session).AppSession, got)
	} else {
		assert.Empty(t, got)
	}
	return open
}

// askedAt is when an app was last seen to ask.
func (a *askingBench) askedAt(ctx context.Context, t *testing.T, app Registered) int64 {
	t.Helper()
	row, err := a.d.Apps.Get(ctx, app.Client.ID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return row.LastAskedAtMs
}

// askingLoses does something again and again, each time with the next of its statements lost, until none was: each time
// that must fail, and the last must not.
func askingLoses(t *testing.T, cut *storetest.Cut, do func() error) {
	t.Helper()
	for n := 1; ; n++ {
		seen := 0
		cut.When(func(string) storetest.Fate {
			seen++
			if seen == n {
				return storetest.Lost
			}
			return storetest.Answered
		})
		err := do()
		cut.When(nil)
		if seen < n {
			require.NoError(t, err)
			require.Greater(t, n, 1, "it reads something")
			return
		}
		require.Error(t, err, "statement %d is lost", n)
	}
}

func TestAsk(t *testing.T) {
	t.Parallel()

	t.Run("open", func(t *testing.T) {
		t.Parallel()
		a, ctx := newAskingBench(t)
		a.later(insideMinute)

		assert.True(t, a.isOpen(ctx, t, a.opened, ""))
		assert.Equal(t, []insideUse{{SID: a.sid, TenantID: a.acme}}, a.sessions.used, "their visit goes on")
		assert.Equal(t, a.now(), a.askedAt(ctx, t, a.boards))
		assert.False(t, a.woken())
	})

	t.Run("until the moment it runs out", func(t *testing.T) {
		t.Parallel()
		a, ctx := newAskingBench(t)
		a.later(insideHour - 1)
		assert.True(t, a.isOpen(ctx, t, a.opened, insideNetwork))
		a.later(1)
		assert.False(t, a.isOpen(ctx, t, a.opened, insideNetwork), "before any sweep")
	})

	t.Run("ended, never there, another app's and no id at all are answered alike", func(t *testing.T) {
		t.Parallel()
		a, ctx := newAskingBench(t)
		wiki := a.app(ctx, t, "")
		theirs := a.opens(ctx, t, wiki, a.alice, a.opened.SID)
		bob := a.person(ctx, t, "bob")
		left := a.puts(ctx, t, identity.AppSession{ClientID: a.boards.Client.ID, UserID: bob.id, SID: "tablet", TenantID: a.acme}, nil)
		n, err := a.End(ctx, identity.Which{ProjectID: a.opened.ProjectID, SID: "tablet"}, EndedSignedOut)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		a.sessions.used = nil

		for name, id := range map[string]string{
			"ended":                  left.ID,
			"never there":            identity.NewID(),
			"another app's":          theirs.ID,
			"empty":                  "",
			"a word":                 "session",
			"in capitals":            strings.ToUpper(a.opened.ID),
			"with one letter more":   a.opened.ID + "0",
			"with a space":           " " + a.opened.ID[1:],
			"no text at all":         strings.Repeat("\xff", renewalIDLen),
			"what no table can hold": strings.Repeat("\x00", renewalIDLen),
		} {
			assert.False(t, a.isOpen(ctx, t, identity.AppSession{ID: id, ClientID: a.boards.Client.ID}, insideNetwork), name)
		}
		assert.Empty(t, a.sessions.used)
		assert.Zero(t, a.askedAt(ctx, t, a.boards), "an app that asks about nobody was not seen to ask")
		assert.True(t, a.isOpen(ctx, t, theirs, insideNetwork), "the other app's is open to it")
	})

	t.Run("from a network that is not taken it is no, and the session stays", func(t *testing.T) {
		t.Parallel()
		a, ctx := newAskingBench(t)
		assert.True(t, a.isOpen(ctx, t, a.opened, askingElsewhere), "a company that names no networks takes any")
		a.rule(ctx, t, a.acme, `{"networks":["192.0.2.0/24"]}`)
		a.sessions.used = nil

		assert.False(t, a.isOpen(ctx, t, a.opened, askingElsewhere))
		assert.Empty(t, a.endedWhy(ctx, t, a.opened))
		assert.Empty(t, a.sessions.used, "who is refused is not at work there")

		assert.True(t, a.isOpen(ctx, t, a.opened, insideNetwork), "back at a desk")
		assert.True(t, a.isOpen(ctx, t, a.opened, ""), "an app that does not say from where is answered")
	})

	t.Run("the network of an app of the project is nobody's rule", func(t *testing.T) {
		t.Parallel()
		a, ctx := newAskingBench(t)
		session := a.opens(ctx, t, a.app(ctx, t, ""), a.alice, a.sid)
		a.sessions.used = nil
		a.d.Visitors = askingNobody{}

		assert.True(t, a.isOpen(ctx, t, session, askingElsewhere))
		assert.Equal(t, []insideUse{{SID: a.sid}}, a.sessions.used)
	})

	t.Run("a visit that ran out ends it", func(t *testing.T) {
		t.Parallel()
		a, ctx := newAskingBench(t)
		laptop := a.opens(ctx, t, a.boards, a.alice, a.session(ctx, t, a.alice, a.place.address))
		a.sessions.fault = fmt.Errorf("at the door: %w",
			identity.Refuse(connect.CodeUnauthenticated, refusal.SessionOver, "this session is over"))

		assert.False(t, a.isOpen(ctx, t, a.opened, insideNetwork))
		assert.Equal(t, EndedVisits, a.endedWhy(ctx, t, a.opened))
		assert.Equal(t, a.now(), a.kept(ctx, t, a.opened).NextTellAtMs, "its app is due to be told")
		assert.True(t, a.woken())
		assert.Len(t, a.lines(ctx, t, "app_closed"), 1)
		assert.Empty(t, a.endedWhy(ctx, t, laptop), "their other session stays inside")
		assert.Zero(t, a.askedAt(ctx, t, a.boards))
	})

	t.Run("a session that is over ends it, whatever the network", func(t *testing.T) {
		t.Parallel()
		a, ctx := newAskingBench(t)
		a.signsOut(ctx, t, a.sid)
		a.sessions.fault = identity.Refuse(connect.CodeUnauthenticated, refusal.SessionOver, "this session is over")

		assert.False(t, a.isOpen(ctx, t, a.opened, insideNetwork))
		assert.Equal(t, EndedVisits, a.endedWhy(ctx, t, a.opened))
	})

	t.Run("a store that fails is an error and never a no", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		a, ctx := newAskingBench(t, cut.Into)
		askingLoses(t, cut, func() error {
			got, open, err := a.Ask(ctx, a.boards.Client.ID, a.opened.ID, insideNetwork)
			if err != nil {
				assert.False(t, open)
				assert.Empty(t, got)
			} else {
				assert.True(t, open)
			}
			return err
		})
		assert.Empty(t, a.endedWhy(ctx, t, a.opened), "nobody is put out by it")

		a.sessions.fault = errAsking
		_, open, err := a.Ask(ctx, a.boards.Client.ID, a.opened.ID, "")
		require.ErrorIs(t, err, errAsking)
		assert.False(t, open)
		assert.Empty(t, a.endedWhy(ctx, t, a.opened))
	})
}

// askingNobody fails wherever somebody at a door is read.
type askingNobody struct{ Visitors }

func (askingNobody) Visitor(context.Context, string, string, string) (identity.Visitor, error) {
	return identity.Visitor{}, errAsking
}

// askingAccount changes an account before anybody sees it.
type askingAccount struct {
	*ownersPeople
	change func(*identity.User)
}

func (p askingAccount) Account(ctx context.Context, userID string) (*identity.User, error) {
	account, err := p.ownersPeople.Account(ctx, userID)
	if account != nil {
		p.change(account)
	}
	return account, err
}

func TestCheck(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	acme := b.company(t, "Acme")
	alice := b.person(t, "alice@example.com")
	b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	theirs, _ := b.ofCompany(t, acme)
	ours, _ := b.own(t)

	stands := func(t *testing.T, session identity.AppSession) Standing {
		t.Helper()
		standing, err := b.Check(b.ctx, session.ClientID, session.ID, "192.0.2.7")
		require.NoError(t, err)
		return standing
	}
	atWork, atOurs := b.inside(t, theirs, alice), b.inside(t, ours, alice)
	want := Standing{
		Open: true, UserID: alice.id, Name: "alice", Address: "alice@acme.example", AppRole: "Viewer",
		ExpiresAtMs: atWork.ExpiresAtMs,
	}

	assert.Equal(t, want, stands(t, atWork), "a company's app is told the address at work")
	ofOurs := want
	ofOurs.Address = "alice@example.com"
	assert.Equal(t, ofOurs, stands(t, atOurs), "and the project's the main one")

	left := b.inside(t, theirs, alice, ownersFrom("tablet"))
	_, err := b.End(b.ctx, identity.Which{ProjectID: b.project(), SID: "tablet"}, EndedLeft)
	require.NoError(t, err)
	assert.Equal(t, Standing{}, stands(t, left), "nothing at all is told of one that is not open")

	b.ways(func(ways *identity.ProjectWays) { ways.AddressInTokens = false })
	bare := want
	bare.Address = ""
	assert.Equal(t, bare, stands(t, atWork), "a project that keeps addresses out of tokens")

	b.people.fault = errAsking
	standing, err := b.Check(b.ctx, theirs.Client.ID, atWork.ID, "")
	require.ErrorIs(t, err, errAsking)
	assert.Equal(t, Standing{}, standing)
	b.people.fault = nil

	b.d.People = askingAccount{b.people, func(u *identity.User) { u.Status = identity.StatusDeactivated }}
	assert.Equal(t, Standing{}, stands(t, atWork), "an account that was closed a moment ago")
}

func TestKnown(t *testing.T) {
	t.Parallel()

	t.Run("each app is told what its owner knows them by, and nothing of another", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme, beta := b.company(t, "Acme"), b.company(t, "Beta")
		alice, bob := b.person(t, "alice@example.com"), b.person(t, "bob@example.com")
		b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		b.joins(t, alice, beta, identity.RoleGuest, "alice@beta.example")
		b.joins(t, bob, acme, identity.RoleMember, "bob@acme.example")
		b.group(t, acme, "On call", alice)
		b.group(t, acme, "Editors", alice, bob)
		b.group(t, acme, "Owners of the wiki", bob)
		b.group(t, beta, "Writers", alice)
		b.group(t, "", "Testers", alice)
		ours, _ := b.own(t)
		dashboards, _ := b.ofCompany(t, acme)
		wiki, _ := b.ofCompany(t, beta)

		for _, c := range []struct {
			app     Registered
			address string
			groups  []string
		}{
			{dashboards, "alice@acme.example", []string{"Editors", "On call"}},
			{wiki, "alice@beta.example", []string{"Writers"}},
			{ours, "alice@example.com", []string{"Testers"}},
		} {
			who, err := b.known(b.ctx, c.app.App, b.inside(t, c.app, alice))
			require.NoError(t, err)
			require.NotNil(t, who)
			assert.Equal(t, alice.id, who.Account.ID)
			assert.Equal(t, c.address, who.Address)
			assert.Equal(t, c.groups, who.Groups)
		}

		who, err := b.known(b.ctx, ours.App, b.inside(t, ours, bob))
		require.NoError(t, err)
		require.NotNil(t, who)
		assert.Equal(t, []string{}, who.Groups, "no groups is an empty list")
	})

	t.Run("an account or a session that is gone is nobody", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		alice := b.person(t, "alice@example.com")
		app, _ := b.own(t)
		session := b.inside(t, app, alice)
		knows := func(t *testing.T, session identity.AppSession) bool {
			t.Helper()
			who, err := b.known(b.ctx, app.App, session)
			require.NoError(t, err)
			return who != nil
		}

		for name, c := range map[string]struct {
			change func(*identity.User)
			knows  bool
		}{
			"active":                             {func(*identity.User) {}, true},
			"to be deleted, which they may stop": {func(u *identity.User) { u.Status = identity.StatusPendingDeletion }, true},
			"closed":                             {func(u *identity.User) { u.Status = identity.StatusDeactivated }, false},
			"waiting for a parent":               {func(u *identity.User) { u.Status = identity.StatusPendingParentalConsent }, false},
			"merged into another":                {func(u *identity.User) { u.MergedIntoUserID = "bob" }, false},
		} {
			b.d.People = askingAccount{b.people, c.change}
			assert.Equal(t, c.knows, knows(t, session), name)
		}
		b.d.People = b.people

		nobody := session
		nobody.UserID = "nobody"
		assert.False(t, knows(t, nobody), "there is no such account")

		ended, err := store.NewSessions(b.db).End(b.ctx, []string{alice.sid}, "signed_out", b.now())
		require.NoError(t, err)
		require.Len(t, ended, 1)
		assert.False(t, knows(t, session), "the session is over")
	})

	t.Run("a store that fails is an error, and never a list of fewer groups", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newOwnersBench(t, cut.Into)
		acme, alice := b.company(t, "Acme"), b.person(t, "alice@example.com")
		b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		b.group(t, acme, "On call", alice)
		app, _ := b.ofCompany(t, acme)
		session := b.inside(t, app, alice)

		askingLoses(t, cut, func() error {
			who, err := b.known(b.ctx, app.App, session)
			if err != nil {
				assert.Nil(t, who)
			} else if assert.NotNil(t, who) {
				assert.Equal(t, []string{"On call"}, who.Groups)
			}
			return err
		})
	})
}

// askingFrom is the context of a call from a network by somebody nobody knows yet, as the token endpoint has it.
func (b *ownersBench) askingFrom(network string) context.Context {
	return identity.WithCaller(b.ctx, identity.Caller{Network: network})
}

func TestAppClient(t *testing.T) {
	t.Parallel()

	t.Run("one secret passes, and everything else is answered alike", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		meters, read := meteringRead(t)
		b.d.Meters = meters
		wiki, secret := b.own(t)
		off, offSecret := b.own(t, ownersNamed("Reports"), ownersOff)
		public, _, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki(ownersNamed("Phone")))
		require.NoError(t, err)
		unknown := openingID("z")

		b.logs.TakeAll()
		assert.True(t, b.passes(t, wiki.Client.ID, secret))
		assert.Empty(t, read(meteringRefused))
		assert.Empty(t, b.logs.TakeAll())

		for name, c := range map[string]struct {
			id, secret, why string
			// logged is the id the log names, and counted the one of the number.
			logged  any
			counted string
		}{
			"wrong":                 {wiki.Client.ID, secret + "A", "wrong", wiki.Client.ID, wiki.Client.ID},
			"another app's":         {wiki.Client.ID, offSecret, "wrong", wiki.Client.ID, wiki.Client.ID},
			"empty":                 {wiki.Client.ID, "", "wrong", wiki.Client.ID, wiki.Client.ID},
			"its digest":            {wiki.Client.ID, digest(secret), "wrong", wiki.Client.ID, wiki.Client.ID},
			"switched off":          {off.Client.ID, offSecret, "off", off.Client.ID, off.Client.ID},
			"public, with a secret": {public.Client.ID, secret, "public", public.Client.ID, public.Client.ID},
			"public, without":       {public.Client.ID, "", "public", public.Client.ID, public.Client.ID},
			"unknown":               {unknown, secret, "unknown", unknown, ""},
			"unknown, with what stands for no digest": {unknown, noDigest, "unknown", unknown, ""},
			"a secret in place of the id":             {secret, secret, "unknown", nil, ""},
			"no id":                                   {"", secret, "unknown", nil, ""},
		} {
			before := read(meteringRefused)["client_id="+c.counted+",reason=secret"]
			assert.False(t, b.passes(t, c.id, c.secret), name)
			assert.InDelta(t, before+1, read(meteringRefused)["client_id="+c.counted+",reason=secret"], 0, name)

			lines := b.logs.TakeAll()
			require.Len(t, lines, 1, name)
			assert.Equal(t, "app secret refused", lines[0].Message, name)
			said := lines[0].ContextMap()
			assert.Equal(t, c.why, said["why"], name)
			assert.Equal(t, c.logged, said["client_id"], name)
			assert.NotContains(t, fmt.Sprint(said), secret, name)
		}
	})

	t.Run("wrong ones are counted for the app and the network, and the right one is always taken", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		b.d.Tries = middleware.NewFixedWindowLimiter(time.Minute, 3, 100)
		wiki, secret := b.own(t)
		reports, _ := b.own(t, ownersNamed("Reports"))
		here, there := b.askingFrom("192.0.2.7"), b.askingFrom("198.51.100.9")
		wrong := func(ctx context.Context, app Registered) error {
			right, err := b.AppClient(ctx, app.Client.ID, "a guess")
			assert.False(t, right)
			return err
		}

		for range 3 {
			require.NoError(t, wrong(here, wiki))
		}
		refused := ownersRefused(t, wrong(here, wiki), connect.CodeResourceExhausted, refusal.AppSecretTries)
		assert.Equal(t, "too many tries; wait a while", refused.Say)
		require.NoError(t, wrong(there, wiki), "another network has its own tries")
		require.NoError(t, wrong(here, reports), "and so has another app")
		for _, from := range []context.Context{here, there} {
			right, err := b.AppClient(from, wiki.Client.ID, secret)
			require.NoError(t, err)
			assert.True(t, right)
		}

		b.clock.Add(ownersMinute)
		require.NoError(t, wrong(here, wiki), "a while later it may try again")
	})

	t.Run("a store that fails is an error", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newOwnersBench(t, cut.Into)
		app, secret := b.own(t)
		askingLoses(t, cut, func() error {
			right, err := b.AppClient(b.ctx, app.Client.ID, secret)
			assert.Equal(t, err == nil, right)
			return err
		})
		assert.Zero(t, b.logs.FilterMessage("app secret refused").Len())
	})
}

func TestCalling(t *testing.T) {
	t.Parallel()

	t.Run("who is let in", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		wiki, secret := b.own(t)
		off, offSecret := b.own(t, ownersNamed("Reports"), ownersOff)
		public, _, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki(ownersNamed("Phone")))
		require.NoError(t, err)
		publicOff, _, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki(ownersNamed("Old phone"), ownersOff))
		require.NoError(t, err)

		for name, c := range map[string]struct {
			id, secret string
			may        bool
		}{
			"public":                            {public.Client.ID, "", true},
			"public, with a secret":             {public.Client.ID, secret, false},
			"public and switched off":           {publicOff.Client.ID, "", false},
			"confidential, with its secret":     {wiki.Client.ID, secret, true},
			"confidential, with another":        {wiki.Client.ID, offSecret, false},
			"confidential, without":             {wiki.Client.ID, "", false},
			"confidential and switched off":     {off.Client.ID, offSecret, false},
			"unknown":                           {openingID("z"), secret, false},
			"unknown, without a secret":         {openingID("z"), "", false},
			"no id at all, with a secret":       {"", secret, false},
			"no id, with a byte no table holds": {"oidc_\x00", secret, false},
		} {
			b.logs.TakeAll()
			app, err := b.Calling(b.askingFrom("192.0.2.7"), c.id, c.secret)
			lines := b.logs.TakeAll()
			if c.may {
				require.NoError(t, err, name)
				require.NotNil(t, app, name)
				assert.Equal(t, b.stands(t, c.id), *app, name)
				continue
			}
			assert.Nil(t, app, name)
			refused := ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSecretWrong)
			assert.Equal(t, "no such app, or not its secret", refused.Say, name)
			require.Len(t, lines, 1, name)
			assert.Equal(t, refusal.MsgRPC, lines[0].Message, name)
			assert.Equal(t, string(refusal.AppSecretWrong), lines[0].ContextMap()["reason"], name)
			assert.NotEmpty(t, lines[0].ContextMap()["why"], name)
		}
	})

	t.Run("too many tries are told apart from a wrong secret", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		b.d.Tries = middleware.NewFixedWindowLimiter(time.Minute, 1, 100)
		wiki, secret := b.own(t)
		here := b.askingFrom("192.0.2.7")
		_, err := b.Calling(here, wiki.Client.ID, "a guess")
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSecretWrong)
		_, err = b.Calling(here, wiki.Client.ID, "a guess")
		ownersRefused(t, err, connect.CodeResourceExhausted, refusal.AppSecretTries)
		app, err := b.Calling(here, wiki.Client.ID, secret)
		require.NoError(t, err)
		assert.Equal(t, wiki.Client.ID, app.Client.ID)
	})

	t.Run("a store that fails is an error and no refusal", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newOwnersBench(t, cut.Into)
		app, secret := b.own(t)
		askingLoses(t, cut, func() error {
			_, err := b.Calling(b.ctx, app.Client.ID, secret)
			var refused *identity.Refusal
			assert.NotErrorAs(t, err, &refused)
			return err
		})
	})
}

func TestGoodClientID(t *testing.T) {
	t.Parallel()
	good := "oidc_abcdefghijklmnopqrstuvwxyz"
	for name, c := range map[string]struct {
		id   string
		good bool
	}{
		"one of ours":                    {good, true},
		"with digits":                    {"oidc_234567abcdefghijklmnopqrst", true},
		"another prefix":                 {"oidt_abcdefghijklmnopqrstuvwxyz", false},
		"no prefix":                      {"abcdefghijklmnopqrstuvwxyzabcde", false},
		"in capitals":                    {strings.ToUpper(good), false},
		"of one that was a program":      {"ABCDEFGHIJKLMNOPQRSTUVW234", true},
		"that one in small letters":      {"abcdefghijklmnopqrstuvw234", false},
		"that one a letter too long":     {"ABCDEFGHIJKLMNOPQRSTUVW2345", false},
		"that one behind the prefix":     {"oidc_ABCDEFGHIJKLMNOPQRSTUVW234", false},
		"too long":                       {good + "a", false},
		"too short":                      {good[:len(good)-1], false},
		"a digit that base32 leaves out": {good[:len(good)-1] + "1", false},
		"a letter of two bytes":          {good[:len(good)-2] + "é", false},
		"a line that ends in it":         {good[:len(good)-1] + "\n", false},
		"only the prefix":                {"oidc_", false},
		"empty":                          {"", false},
		"a secret":                       {"oidcs_abcdefghijklmnopqrstuvwxyz", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.good, goodClientID(c.id))
		})
	}
}
