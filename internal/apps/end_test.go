package apps

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestEnd(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		which identity.Which
		ended []string
	}{
		"a company":                     {identity.Which{TenantID: "acme"}, []string{"wiki", "board"}},
		"a person":                      {identity.Which{UserID: "alice"}, []string{"wiki", "board", "forum"}},
		"a session":                     {identity.Which{SID: "phone"}, []string{"wiki", "forum"}},
		"a person at a company":         {identity.Which{TenantID: "beta", UserID: "bob"}, []string{"chat"}},
		"a session at a company":        {identity.Which{TenantID: "acme", SID: "laptop"}, []string{"board"}},
		"nobody who is inside anything": {identity.Which{UserID: "carol"}, nil},
		"a person who is not in there":  {identity.Which{TenantID: "acme", UserID: "bob"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newInsideBench(t)
			var sessions []identity.AppSession
			for _, session := range []identity.AppSession{
				{ClientID: "wiki", TenantID: "acme", UserID: "alice", SID: "phone"},
				{ClientID: "board", TenantID: "acme", UserID: "alice", SID: "laptop"},
				{ClientID: "chat", TenantID: "beta", UserID: "bob", SID: "tablet"},
				{ClientID: "forum", UserID: "alice", SID: "phone"},
			} {
				sessions = append(sessions, b.puts(ctx, t, session, insideTell()))
			}
			b.later(insideMinute)

			ended, err := b.End(ctx, c.which, EndedLeft)
			require.NoError(t, err)
			assert.Equal(t, len(c.ended), ended)
			for _, session := range sessions {
				want := ""
				if slices.Contains(c.ended, session.ClientID) {
					want = EndedLeft
				}
				assert.Equal(t, want, b.endedWhy(ctx, t, session), session.ClientID)
			}
		})
	}

	t.Run("nothing named, or only the project, is an error and ends nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session := b.puts(ctx, t, identity.AppSession{ClientID: "wiki", UserID: "alice", SID: "phone"}, nil)
		for _, which := range []identity.Which{{}, {ProjectID: session.ProjectID}} {
			ended, err := b.End(ctx, which, EndedSession)
			require.Error(t, err)
			assert.Zero(t, ended)
		}
		assert.Empty(t, b.endedWhy(ctx, t, session))
	})

	t.Run("a word that is no reason is an error and ends nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session := b.puts(ctx, t, identity.AppSession{ClientID: "wiki", UserID: "alice", SID: "phone"}, nil)
		_, err := b.End(ctx, identity.Which{SID: "phone"}, "tired")
		require.ErrorContains(t, err, `"tired"`)
		assert.Empty(t, b.endedWhy(ctx, t, session))
	})

	t.Run("a project that is not there is refused as whoever knows the projects refuses it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		_, err := b.End(ctx, identity.Which{ProjectID: "another", SID: "phone"}, EndedSession)
		insideRefused(t, err, connect.CodeNotFound, refusal.AppUnknown)
	})

	t.Run("what the caller rolls back has not ended, and no app is told", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session := b.puts(ctx, t, identity.AppSession{ClientID: "wiki", UserID: "alice", SID: "phone"}, insideTell())
		err := b.db.InTx(ctx, func(ctx context.Context) error {
			ended, err := b.End(ctx, identity.Which{SID: "phone"}, EndedSession)
			assert.Equal(t, 1, ended)
			return errors.Join(err, errInside)
		})
		require.ErrorIs(t, err, errInside)
		row := b.kept(ctx, t, session)
		assert.Zero(t, row.EndedAtMs)
		assert.Zero(t, row.NextTellAtMs)
		assert.Empty(t, b.lines(ctx, t, "app_closed"))
		assert.False(t, b.woken())
		assert.Zero(t, b.logged("app sessions ended"))
	})

	t.Run("every reason there is can be kept", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		for _, why := range slices.Concat(endedWords, identity.EndReasons) {
			session := b.puts(ctx, t, identity.AppSession{ClientID: "wiki", UserID: "alice", SID: "phone"}, nil)
			ended, err := b.End(ctx, identity.Which{SID: "phone"}, why)
			require.NoError(t, err, why)
			assert.Equal(t, 1, ended, why)
			assert.Equal(t, why, b.endedWhy(ctx, t, session))
		}
	})
}

func TestGoodReason(t *testing.T) {
	t.Parallel()
	for _, why := range []string{
		EndedSignedOut, EndedSession, EndedLeft, EndedPaused, EndedSuspended, EndedVisits, EndedRuleChanged,
		EndedAccessChanged, EndedTenantSuspended, EndedAccountClosed, EndedAppChanged, EndedAppRemoved, EndedRenewalReused,
		EndedExpired, EndedReplaced,
	} {
		assert.True(t, goodReason(why), why)
	}
	for _, why := range identity.EndReasons {
		assert.True(t, goodReason(why), why)
	}
	for _, why := range []string{"", " ", "LEFT", "the person left the company"} {
		assert.False(t, goodReason(why), why)
	}
}

func TestShut(t *testing.T) {
	t.Parallel()

	// inside has Alice in the apps named, from their phone.
	inside := func(ctx context.Context, t *testing.T, b *insideBench, clientIDs ...string) []identity.AppSession {
		t.Helper()
		sessions := make([]identity.AppSession, len(clientIDs))
		for i, id := range clientIDs {
			sessions[i] = b.puts(ctx, t, identity.AppSession{ClientID: id, TenantID: "acme", UserID: "alice", SID: "phone"}, insideTell())
		}
		return sessions
	}
	phone := store.AppSessionsOf{SID: "phone"}

	t.Run("two of three, with a line for each", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		two := inside(ctx, t, b, "wiki", "board")
		other := b.puts(ctx, t, identity.AppSession{ClientID: "wiki", UserID: "alice", SID: "laptop"}, insideTell())

		ended, err := b.shut(ctx, phone, EndedSession)
		require.NoError(t, err)
		assert.Equal(t, 2, ended)
		assert.Empty(t, b.endedWhy(ctx, t, other))

		lines := b.lines(ctx, t, "app_closed")
		require.Len(t, lines, 2)
		said := map[string]string{}
		for _, line := range lines {
			assert.Equal(t, "acme", line.TenantID)
			assert.Equal(t, "alice", line.Actor)
			assert.True(t, line.Success)
			details := insideSays(t, line)
			assert.Equal(t, EndedSession, details["why"])
			said[line.Target] = details["app_session_id"]
		}
		assert.Equal(t, map[string]string{"wiki": two[0].ID, "board": two[1].ID}, said)

		logged := b.logs.FilterMessage("app sessions ended").All()
		require.Len(t, logged, 1, "one line, however many ended")
		assert.Equal(t, int64(2), logged[0].ContextMap()["count"])
	})

	t.Run("the wake comes after the commit and not before", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		inside(ctx, t, b, "wiki")
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			_, err := b.shut(ctx, phone, EndedSession)
			assert.False(t, b.woken(), "whoever looked now would find nobody to tell")
			return err
		}))
		assert.True(t, b.woken())
		assert.False(t, b.woken())
	})

	t.Run("no wake after a rollback", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		inside(ctx, t, b, "wiki")
		require.ErrorIs(t, b.db.InTx(ctx, func(ctx context.Context) error {
			_, err := b.shut(ctx, phone, EndedSession)
			return errors.Join(err, errInside)
		}), errInside)
		assert.False(t, b.woken())
	})

	t.Run("a wake that waits already holds nobody up", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		for range 3 {
			inside(ctx, t, b, "wiki")
			ended, err := b.shut(ctx, phone, EndedSession)
			require.NoError(t, err)
			assert.Equal(t, 1, ended)
		}
		assert.True(t, b.woken())
		assert.False(t, b.woken(), "three ends are one wake")
	})

	t.Run("nobody inside: no line and no wake", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		ended, err := b.shut(ctx, phone, EndedSession)
		require.NoError(t, err)
		assert.Zero(t, ended)
		assert.Empty(t, b.lines(ctx, t, "app_closed"))
		assert.False(t, b.woken())
		assert.Zero(t, b.logged("app sessions ended"))
	})

	t.Run("more than one statement has room for lines", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		b.putsMany(ctx, t, "wiki", linesAtOnce+1, insideAt+insideHour)
		ended, err := b.shut(ctx, store.AppSessionsOf{ClientID: "wiki"}, EndedAppChanged)
		require.NoError(t, err)
		assert.Equal(t, linesAtOnce+1, ended)

		var lines int
		require.NoError(t, b.db.QueryRow(ctx, `SELECT count(DISTINCT details->>'app_session_id') FROM audit_events
			WHERE project_id = $1 AND event_type = 'app_closed'`, identity.ProjectOf(ctx).ID).Scan(&lines))
		assert.Equal(t, linesAtOnce+1, lines)
	})

	t.Run("what cannot be written to the audit list has not ended", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		sessions := inside(ctx, t, b, "wiki")
		b.events.fault = errInside
		ended, err := b.shut(ctx, phone, EndedSession)
		require.ErrorIs(t, err, errInside)
		assert.Zero(t, ended)
		assert.Empty(t, b.endedWhy(ctx, t, sessions[0]))
	})
}

func TestRecheck(t *testing.T) {
	t.Parallel()

	// asks has every app that Alice is inside of asked again, and wants this many to end.
	asks := func(ctx context.Context, t *testing.T, d *insideDoor, want int) {
		t.Helper()
		ended, err := d.Recheck(ctx, "", d.alice.id, EndedAccessChanged)
		require.NoError(t, err)
		assert.Equal(t, want, ended)
	}

	t.Run("a group was left: the one app that let them in by it ends", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		byGroup := d.opens(ctx, t, d.app(ctx, t, d.acme, insideFor(d.byGroup())), d.alice, d.sid)
		forAll := d.opens(ctx, t, d.app(ctx, t, d.acme), d.alice, d.sid)
		d.leaves(ctx, t, d.alice, d.editors)

		asks(ctx, t, d, 1)
		assert.Equal(t, EndedAccessChanged, d.endedWhy(ctx, t, byGroup))
		assert.Empty(t, d.endedWhy(ctx, t, forAll))
		assert.Equal(t, d.now(), d.kept(ctx, t, byGroup).NextTellAtMs)
		lines := d.lines(ctx, t, "app_closed")
		require.Len(t, lines, 1)
		assert.Equal(t, byGroup.ClientID, lines[0].Target)
		assert.True(t, d.woken())
		assert.Equal(t, 1, d.logged("app sessions ended"))
	})

	t.Run("another line gives the same role: it stays", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		session := d.opens(ctx, t, d.app(ctx, t, d.acme, insideFor(d.byGroup(), insideAll("Editor"))), d.alice, d.sid)
		d.leaves(ctx, t, d.alice, d.editors)
		asks(ctx, t, d, 0)
		assert.Empty(t, d.endedWhy(ctx, t, session))
	})

	t.Run("another line gives another role: it ends", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		session := d.opens(ctx, t, d.app(ctx, t, d.acme, insideFor(d.byGroup(), insideAll("Viewer"))), d.alice, d.sid)
		d.leaves(ctx, t, d.alice, d.editors)
		asks(ctx, t, d, 1)
		assert.Equal(t, EndedAccessChanged, d.endedWhy(ctx, t, session))
	})

	t.Run("the role was lowered", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		forAdmins := d.app(ctx, t, d.acme, insideFor(identity.AppAccess{
			WhoKind: WhoRole, Who: identity.RoleAdmin, AppRole: "Admin",
		}))
		session := d.opens(ctx, t, forAdmins, d.alice, d.sid)
		d.becomes(ctx, t, d.place, identity.RoleMember)
		asks(ctx, t, d, 1)
		assert.Equal(t, EndedAccessChanged, d.endedWhy(ctx, t, session))
	})

	t.Run("a proof was taken away: what it opened ends, and what another opens stays", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		d.rule(ctx, t, d.acme, `{"address":"`+identity.AddressTheOneTheyBelong+`"}`)
		ofAcme := d.opens(ctx, t, d.app(ctx, t, d.acme), d.alice, d.sid)
		ofProject := d.opens(ctx, t, d.app(ctx, t, ""), d.alice, d.sid)
		d.exec(ctx, t, `DELETE FROM session_proofs WHERE project_id = $1 AND sid = $2 AND identifier_id = $3`,
			identity.ProjectOf(ctx).ID, d.sid, d.place.address)
		asks(ctx, t, d, 1)
		assert.Equal(t, EndedAccessChanged, d.endedWhy(ctx, t, ofAcme))
		assert.Empty(t, d.endedWhy(ctx, t, ofProject))
	})

	t.Run("a company's rule asks for more: its own apps end", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		ofAcme := d.opens(ctx, t, d.app(ctx, t, d.acme), d.alice, d.sid)
		ofProject := d.opens(ctx, t, d.app(ctx, t, ""), d.alice, d.sid)
		d.rule(ctx, t, d.acme, `{"two_steps":true}`)

		ended, err := d.Recheck(ctx, identity.ProjectOf(ctx).ID, d.alice.id, EndedRuleChanged)
		require.NoError(t, err)
		assert.Equal(t, 1, ended)
		assert.Equal(t, EndedRuleChanged, d.endedWhy(ctx, t, ofAcme))
		assert.Empty(t, d.endedWhy(ctx, t, ofProject))
	})

	t.Run("nothing changed: nothing ends", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		d.opens(ctx, t, d.app(ctx, t, d.acme, insideFor(d.byGroup())), d.alice, d.sid)
		d.opens(ctx, t, d.app(ctx, t, ""), d.alice, d.sid)
		asks(ctx, t, d, 0)
		assert.Empty(t, d.lines(ctx, t, "app_closed"))
		assert.False(t, d.woken())
		assert.Zero(t, d.logged("app sessions ended"))
	})

	t.Run("a proof that grew old ends nothing in an app that asks for a fresh one", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		app := d.app(ctx, t, d.acme, insideLasts(7200), func(app *Registered) { app.App.FreshSeconds = 300 })
		session := d.opens(ctx, t, app, d.alice, d.sid)
		d.later(insideHour)
		require.False(t, d.shown(ctx, t, app, d.alice, d.sid).MayOpen, "it would not open now")
		asks(ctx, t, d, 0)
		assert.Empty(t, d.endedWhy(ctx, t, session))
	})

	t.Run("two sessions of one person are each judged by their own proofs", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		app := d.app(ctx, t, d.acme)
		d.proves(ctx, t, d.sid, identity.SessionProof{Way: identity.WayPasskey, CredentialID: d.passkey(ctx, t, d.alice.id), TwoSteps: true})
		laptop := d.session(ctx, t, d.alice, d.place.address)
		withTwo, withOne := d.opens(ctx, t, app, d.alice, d.sid), d.opens(ctx, t, app, d.alice, laptop)
		d.rule(ctx, t, d.acme, `{"two_steps":true}`)

		asks(ctx, t, d, 1)
		assert.Empty(t, d.endedWhy(ctx, t, withTwo))
		assert.Equal(t, EndedAccessChanged, d.endedWhy(ctx, t, withOne))
	})

	t.Run("nobody is asked where they are", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		d.rule(ctx, t, d.acme, `{"networks":["192.0.2.0/24"]}`)
		session := d.opens(ctx, t, d.app(ctx, t, d.acme), d.alice, d.sid)
		byAnAdmin := identity.WithCaller(ctx, identity.Caller{UserID: "an admin", Network: "198.51.100.9"})
		asks(byAnAdmin, t, d, 0)
		assert.Empty(t, d.endedWhy(ctx, t, session))
	})

	t.Run("an app that is gone lets nobody stay", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		app := d.app(ctx, t, d.acme)
		session := d.opens(ctx, t, app, d.alice, d.sid)
		gone, err := d.d.Clients.Delete(ctx, app.Client.ID)
		require.NoError(t, err)
		require.True(t, gone)
		asks(ctx, t, d, 1)
		assert.Equal(t, EndedAccessChanged, d.endedWhy(ctx, t, session))
	})

	t.Run("an account that is suspended is inside nothing", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		d.opens(ctx, t, d.app(ctx, t, d.acme), d.alice, d.sid)
		d.opens(ctx, t, d.app(ctx, t, ""), d.alice, d.sid)
		d.exec(ctx, t, `UPDATE users SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, d.alice.id)
		asks(ctx, t, d, 2)
	})

	t.Run("a session that ended holds nothing open", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		app := d.app(ctx, t, d.acme)
		laptop := d.session(ctx, t, d.alice, d.place.address)
		phones, laptops := d.opens(ctx, t, app, d.alice, d.sid), d.opens(ctx, t, app, d.alice, laptop)
		d.signsOut(ctx, t, laptop)
		asks(ctx, t, d, 1)
		assert.Empty(t, d.endedWhy(ctx, t, phones))
		assert.Equal(t, EndedAccessChanged, d.endedWhy(ctx, t, laptops))
	})

	t.Run("somebody else is not asked again", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		bob := d.person(ctx, t, "bob")
		place := d.joins(ctx, t, bob, d.acme, identity.RoleMember, "bob@acme.example")
		session := d.opens(ctx, t, d.app(ctx, t, d.acme), bob, d.session(ctx, t, bob, place.address))
		d.rule(ctx, t, d.acme, `{"two_steps":true}`)
		asks(ctx, t, d, 0)
		assert.Empty(t, d.endedWhy(ctx, t, session))
	})

	t.Run("what cannot be read is an error, and ends nothing", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		ofAcme := d.opens(ctx, t, d.app(ctx, t, d.acme), d.alice, d.sid)
		d.looks.fault = errInside
		ended, err := d.Recheck(ctx, "", d.alice.id, EndedAccessChanged)
		require.ErrorIs(t, err, errInside)
		assert.Zero(t, ended)
		assert.Empty(t, d.endedWhy(ctx, t, ofAcme))
	})

	t.Run("a word that is no reason, and a project that is not there", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		_, err := d.Recheck(ctx, "", d.alice.id, "tired")
		require.ErrorContains(t, err, `"tired"`)
		_, err = d.Recheck(ctx, "another", d.alice.id, EndedAccessChanged)
		insideRefused(t, err, connect.CodeNotFound, refusal.AppUnknown)
	})
}

func TestStays(t *testing.T) {
	t.Parallel()
	session := identity.AppSession{AppRole: "Editor"}
	for name, c := range map[string]struct {
		now  identity.Opening
		want bool
	}{
		"the same":            {identity.Opening{MayOpen: true, Fits: true, AppRole: "Editor"}, true},
		"another role":        {identity.Opening{MayOpen: true, Fits: true, AppRole: "Viewer"}, false},
		"no role any more":    {identity.Opening{MayOpen: true, Fits: true}, false},
		"no line that fits":   {identity.Opening{}, false},
		"the door shut":       {identity.Opening{Door: "not_a_member", AppRole: "Editor"}, false},
		"a step that is owed": {identity.Opening{Fits: true, AppRole: "Editor", Missing: identity.Missing{{{Way: identity.WayPasskey}}}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stays(session, c.now))
		})
	}
	assert.True(t, stays(identity.AppSession{}, identity.Opening{MayOpen: true, Fits: true}), "an app that has no roles")
}

func TestSweepExpired(t *testing.T) {
	t.Parallel()

	t.Run("those whose time is over are ended, and their apps due to be told", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		over := b.puts(ctx, t, identity.AppSession{ClientID: "wiki", UserID: "alice", SID: "phone", ExpiresAtMs: insideAt + insideMinute}, insideTell())
		untold := b.puts(ctx, t, identity.AppSession{ClientID: "board", UserID: "alice", SID: "phone", ExpiresAtMs: insideAt + insideMinute}, nil)
		live := b.puts(ctx, t, identity.AppSession{ClientID: "chat", UserID: "alice", SID: "phone", ExpiresAtMs: insideAt + insideMinute + 1}, insideTell())
		b.later(insideMinute)

		ended, err := b.SweepExpired(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, ended)
		assert.Equal(t, EndedExpired, b.endedWhy(ctx, t, over))
		assert.Equal(t, b.now(), b.kept(ctx, t, over).NextTellAtMs)
		assert.Equal(t, EndedExpired, b.endedWhy(ctx, t, untold))
		assert.Zero(t, b.kept(ctx, t, untold).NextTellAtMs)
		assert.Empty(t, b.endedWhy(ctx, t, live))
		assert.True(t, b.woken())
		assert.Empty(t, b.lines(ctx, t, "app_closed"), "nobody closed anything")
	})

	t.Run("more than one round of them", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		b.putsMany(ctx, t, "wiki", expireAtOnce+1, insideAt+insideMinute)
		b.later(insideMinute)
		ended, err := b.SweepExpired(ctx)
		require.NoError(t, err)
		assert.Equal(t, expireAtOnce+1, ended)
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		b.puts(ctx, t, identity.AppSession{ClientID: "wiki", UserID: "alice", SID: "phone"}, insideTell())
		ended, err := b.SweepExpired(ctx)
		require.NoError(t, err)
		assert.Zero(t, ended)
		assert.False(t, b.woken())
	})

	t.Run("a round that fails leaves those before it ended, and their apps are told", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b, ctx := newInsideBench(t, cut.Into)
		b.putsMany(ctx, t, "wiki", expireAtOnce+1, insideAt+insideMinute)
		b.later(insideMinute)
		rounds := 0
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "UPDATE app_sessions") {
				rounds++
			}
			if rounds == 2 {
				return storetest.Lost
			}
			return storetest.Answered
		})
		ended, err := b.SweepExpired(ctx)
		cut.When(nil)
		require.ErrorContains(t, err, "ending app sessions that ran out")
		assert.Equal(t, expireAtOnce, ended)
		assert.True(t, b.woken())
	})
}

func TestSweepOld(t *testing.T) {
	t.Parallel()

	// ended is an app session that ended now.
	ended := func(ctx context.Context, t *testing.T, b *insideBench, clientID, sid string, tell *store.AppTelling) identity.AppSession {
		t.Helper()
		session := b.puts(ctx, t, identity.AppSession{ClientID: clientID, UserID: "alice", SID: sid}, tell)
		n, err := b.End(ctx, identity.Which{SID: sid}, EndedSignedOut)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		return session
	}
	// agrees has somebody agree to what an app asks for.
	agrees := func(ctx context.Context, t *testing.T, b *insideBench, app Registered, userID string) {
		t.Helper()
		require.NoError(t, b.d.Consents.Put(ctx, store.OIDCConsent{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, ClientID: app.Client.ID, ClientRevision: 1,
			Scopes: []string{ScopeOpenID}, GrantedAtMs: insideAt,
		}))
	}
	// one writes one of each that will be old, and moves the clock until they are.
	one := func(ctx context.Context, t *testing.T, b *insideBench) (app Registered, old identity.AppSession, request string) {
		t.Helper()
		app = b.app(ctx, t, "")
		old = ended(ctx, t, b, app.Client.ID, "phone", nil)
		request = b.asked(ctx, t, old, "")
		agrees(ctx, t, b, app, "somebody whose account is gone")
		b.later(keepEndedMs + 1)
		return app, old, request
	}

	t.Run("each of the three, and nothing that is still of use", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		untold := ended(ctx, t, b, "chat", "tablet", insideTell())
		app, old, request := one(ctx, t, b)
		alice := b.person(ctx, t, "alice")
		agrees(ctx, t, b, app, alice.id)
		young := ended(ctx, t, b, app.Client.ID, "laptop", nil)
		stillAsked := b.asked(ctx, t, young, "")

		dropped, err := b.SweepOld(ctx)
		require.NoError(t, err)
		assert.Equal(t, 3, dropped)

		gone, err := b.d.Openings.Get(ctx, old.ID, old.ClientID)
		require.NoError(t, err)
		assert.Nil(t, gone)
		b.kept(ctx, t, untold)
		b.kept(ctx, t, young)
		for id, there := range map[string]bool{request: false, stillAsked: true} {
			row, err := b.d.Requests.Get(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, there, row != nil)
		}
		for id, there := range map[string]bool{"somebody whose account is gone": false, alice.id: true} {
			consent, err := b.d.Consents.Get(ctx, id, app.Client.ID)
			require.NoError(t, err)
			assert.Equal(t, there, consent != nil)
		}
	})

	t.Run("the count is of all, however many rounds they take", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		b.putsMany(ctx, t, "wiki", dropAtOnce+1, insideAt+insideHour)
		n, err := b.shut(ctx, store.AppSessionsOf{ClientID: "wiki"}, EndedAppRemoved)
		require.NoError(t, err)
		require.Equal(t, dropAtOnce+1, n)
		one(ctx, t, b)

		dropped, err := b.SweepOld(ctx)
		require.NoError(t, err)
		assert.Equal(t, dropAtOnce+4, dropped)
	})

	for name, c := range map[string]struct {
		lost    string
		dropped int
		says    []string
	}{
		"one fails and the others run": {"DELETE FROM app_sessions", 2, []string{"deleting old app sessions"}},
		"all of them fail": {"DELETE FROM ", 0, []string{
			"deleting old app sessions", "deleting old requests of apps", "deleting old consents",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			b, ctx := newInsideBench(t, cut.Into)
			one(ctx, t, b)
			cut.When(func(sql string) storetest.Fate {
				if strings.Contains(sql, c.lost) {
					return storetest.Lost
				}
				return storetest.Answered
			})
			dropped, err := b.SweepOld(ctx)
			cut.When(nil)
			assert.Equal(t, c.dropped, dropped)
			for _, says := range c.says {
				require.ErrorContains(t, err, says)
			}
		})
	}
}

func TestUntilFewer(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		rounds []int
		fault  error
		want   int
	}{
		"none":                           {[]int{0}, nil, 0},
		"fewer than one round":           {[]int{2}, nil, 2},
		"just one round":                 {[]int{3, 0}, nil, 3},
		"some rounds":                    {[]int{3, 3, 1}, nil, 7},
		"a round that fails is the last": {[]int{3, 0}, errInside, 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			round := 0
			got, err := untilFewer(3, func(limit int) (int, error) {
				assert.Equal(t, 3, limit)
				n := c.rounds[round]
				round++
				if round == len(c.rounds) {
					return n, c.fault
				}
				return n, nil
			})
			require.ErrorIs(t, err, c.fault)
			assert.Equal(t, c.want, got)
			assert.Len(t, c.rounds, round, "it goes on for as long as a round is full")
		})
	}
}
