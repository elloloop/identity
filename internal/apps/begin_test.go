package apps

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// insideDoor is somebody at the door of an app: Alice, an admin of Acme by an address of theirs there, who signed in
// with a code to it and to their own, and is in Acme's group of editors.
type insideDoor struct {
	*insideBench
	acme    string
	alice   insideHuman
	place   insidePlace
	sid     string
	editors string
}

func newInsideDoor(t *testing.T, change ...func(*pgxpool.Config)) (*insideDoor, context.Context) {
	t.Helper()
	b, ctx := newInsideBench(t, change...)
	d := &insideDoor{insideBench: b, acme: b.company(ctx, t, "Acme", "acme.example"), alice: b.person(ctx, t, "alice")}
	d.place = b.joins(ctx, t, d.alice, d.acme, identity.RoleAdmin, "alice@acme.example")
	d.sid = b.session(ctx, t, d.alice, d.place.address, d.alice.home)
	d.editors = b.group(ctx, t, d.acme, "Editors", d.alice)
	return d, ctx
}

// about is the opening that follows on what Alice is shown of an app, which must let them in.
func (d *insideDoor) about(ctx context.Context, t *testing.T, app Registered) beginning {
	t.Helper()
	o := d.shown(ctx, t, app, d.alice, d.sid)
	require.True(t, o.MayOpen, "the door says %q and asks for %v", o.Door, o.Missing)
	return beginning{
		App: app.App, Revision: app.Client.Revision, UserID: d.alice.id, SID: d.sid, Network: insideNetwork, Role: o.AppRole,
	}
}

// holds is hold in a transaction of its own.
func (d *insideDoor) holds(ctx context.Context, b beginning) (Opened, error) {
	var held Opened
	err := d.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		held, err = d.hold(ctx, b)
		return err
	})
	return held, err
}

// byGroup lets the editors in as Editor.
func (d *insideDoor) byGroup() identity.AppAccess {
	return identity.AppAccess{WhoKind: WhoGroup, Who: d.editors, AppRole: "Editor"}
}

// insideAll lets everybody in as somebody.
func insideAll(role string) identity.AppAccess {
	return identity.AppAccess{WhoKind: WhoEveryone, AppRole: role}
}

func TestBegin(t *testing.T) {
	t.Parallel()

	t.Run("it is written, with the role and the end of the opening", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		app := d.app(ctx, t, d.acme, insideLasts(600), insideFor(d.byGroup(), insideAll("Viewer")))
		o := d.shown(ctx, t, app, d.alice, d.sid)

		session, err := d.Begin(d.calls(ctx, d.alice, d.sid), app.App, app.Client.Revision, o, d.alice.id, d.sid)
		require.NoError(t, err)
		assert.Equal(t, "Editor", session.AppRole)
		assert.Equal(t, insideAt, session.BeganAtMs)
		assert.Equal(t, insideAt+600_000, session.ExpiresAtMs)
		assert.Equal(t, o.ExpiresAtMs, session.ExpiresAtMs)
		assert.Equal(t, d.acme, session.TenantID)
		assert.Equal(t, session, d.kept(ctx, t, session).AppSession)
		assert.Equal(t, []insideUse{{SID: d.sid, TenantID: d.acme}}, d.sessions.used)
	})

	t.Run("it is open to them no more: nothing is written", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		app := d.app(ctx, t, d.acme, insideFor(d.byGroup()))
		o := d.shown(ctx, t, app, d.alice, d.sid)
		require.True(t, o.MayOpen)
		d.leaves(ctx, t, d.alice, d.editors)

		session, err := d.Begin(d.calls(ctx, d.alice, d.sid), app.App, app.Client.Revision, o, d.alice.id, d.sid)
		insideRefused(t, err, connect.CodePermissionDenied, refusal.AppNotOpened)
		assert.Empty(t, session)
		assert.Zero(t, d.live(ctx, t, app))
		assert.Empty(t, d.lines(ctx, t, "app_opened"))
		assert.Empty(t, d.sessions.used)
		assert.Zero(t, d.logged("app opened"))
	})

	t.Run("a second opening from the same session ends the first, and no other", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		app := d.app(ctx, t, d.acme)
		laptop := d.session(ctx, t, d.alice, d.place.address)
		first, elsewhere := d.opens(ctx, t, app, d.alice, d.sid), d.opens(ctx, t, app, d.alice, laptop)
		other := d.opens(ctx, t, d.app(ctx, t, d.acme), d.alice, d.sid)

		second := d.opens(ctx, t, app, d.alice, d.sid)
		assert.NotEqual(t, first.ID, second.ID)
		assert.Equal(t, EndedReplaced, d.endedWhy(ctx, t, first))
		for _, live := range []identity.AppSession{second, elsewhere, other} {
			assert.Empty(t, d.endedWhy(ctx, t, live))
		}
	})

	t.Run("the network of the call is the one the rule is asked about", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		d.rule(ctx, t, d.acme, `{"networks":["192.0.2.0/24"]}`)
		app := d.app(ctx, t, d.acme)
		o := d.shown(ctx, t, app, d.alice, d.sid)
		require.True(t, o.MayOpen)

		elsewhere := identity.WithCaller(ctx, identity.Caller{UserID: d.alice.id, SID: d.sid, Network: "198.51.100.9"})
		_, err := d.Begin(elsewhere, app.App, app.Client.Revision, o, d.alice.id, d.sid)
		insideRefused(t, err, connect.CodePermissionDenied, refusal.AppNotOpened)
		_, err = d.Begin(d.calls(ctx, d.alice, d.sid), app.App, app.Client.Revision, o, d.alice.id, d.sid)
		require.NoError(t, err)
	})

	t.Run("what cannot be written to the audit list does not happen", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		app := d.app(ctx, t, d.acme)
		o := d.shown(ctx, t, app, d.alice, d.sid)
		d.events.fault = errInside

		_, err := d.Begin(d.calls(ctx, d.alice, d.sid), app.App, app.Client.Revision, o, d.alice.id, d.sid)
		require.ErrorIs(t, err, errInside)
		assert.Zero(t, d.live(ctx, t, app))
	})
}

func TestHold(t *testing.T) {
	t.Parallel()

	t.Run("open, with the line it hangs on", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		line := d.byGroup()
		b := d.about(ctx, t, d.app(ctx, t, d.acme, insideFor(line, insideAll("Viewer"))))

		held, err := d.holds(ctx, b)
		require.NoError(t, err)
		assert.True(t, held.MayOpen)
		assert.Equal(t, "Editor", held.AppRole)
		assert.Equal(t, WhoGroup, held.Line.WhoKind)
		assert.Equal(t, d.editors, held.Line.Who)
		assert.Equal(t, "alice@acme.example", held.Address)
	})

	t.Run("an app of the project, for somebody with no place anywhere", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		bob := d.person(ctx, t, "bob")
		sid := d.session(ctx, t, bob, bob.home)
		app := d.app(ctx, t, "")

		held, err := d.holds(ctx, beginning{
			App: app.App, Revision: app.Client.Revision, UserID: bob.id, SID: sid, Network: insideNetwork, Role: "Viewer",
		})
		require.NoError(t, err)
		assert.True(t, held.MayOpen)
		assert.Equal(t, "bob@example.com", held.Address)
	})

	type refused struct {
		lines  func(d *insideDoor) []identity.AppAccess
		change func(ctx context.Context, t *testing.T, d *insideDoor, app Registered)
		code   connect.Code
		reason refusal.Reason
		// asks says that the refusal names the steps that would open the app.
		asks bool
	}
	everybody := func(*insideDoor) []identity.AppAccess { return []identity.AppAccess{insideAll("Viewer")} }
	editors := func(d *insideDoor) []identity.AppAccess { return []identity.AppAccess{d.byGroup()} }
	for name, c := range map[string]refused{
		"the account was closed": {
			lines: everybody, code: connect.CodePermissionDenied, reason: refusal.AppNotOpened,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, _ Registered) {
				t.Helper()
				d.exec(ctx, t, `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`,
					identity.ProjectOf(ctx).ID, d.alice.id)
			},
		},
		"the place was paused": {
			lines: everybody, code: connect.CodePermissionDenied, reason: refusal.AppNotOpened,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, _ Registered) {
				t.Helper()
				require.NoError(t, d.pauses(ctx, d.place))
			},
		},
		"the session ended": {
			lines: everybody, code: connect.CodePermissionDenied, reason: refusal.AppNotOpened,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, _ Registered) {
				t.Helper()
				d.signsOut(ctx, t, d.sid)
			},
		},
		"the group was left": {
			lines: editors, code: connect.CodePermissionDenied, reason: refusal.AppNotOpened,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, _ Registered) {
				t.Helper()
				d.leaves(ctx, t, d.alice, d.editors)
			},
		},
		"the group was left, and another line makes them something else": {
			lines: func(d *insideDoor) []identity.AppAccess {
				return []identity.AppAccess{d.byGroup(), insideAll("Viewer")}
			},
			code: connect.CodeAborted, reason: refusal.AppSessionChanged,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, _ Registered) {
				t.Helper()
				d.leaves(ctx, t, d.alice, d.editors)
			},
		},
		"the role was lowered": {
			lines: func(*insideDoor) []identity.AppAccess {
				return []identity.AppAccess{{WhoKind: WhoRole, Who: identity.RoleAdmin, AppRole: "Admin"}}
			},
			code: connect.CodePermissionDenied, reason: refusal.AppNotOpened,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, _ Registered) {
				t.Helper()
				d.becomes(ctx, t, d.place, identity.RoleMember)
			},
		},
		"the line was taken away": {
			lines: everybody, code: connect.CodePermissionDenied, reason: refusal.AppNotOpened,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, app Registered) {
				t.Helper()
				require.NoError(t, d.d.Lines.Replace(ctx, app.Client.ID, nil))
			},
		},
		"the app was switched off": {
			lines: everybody, code: connect.CodeAborted, reason: refusal.AppSessionChanged,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, app Registered) {
				t.Helper()
				app.Client.Disabled = true
				changed, err := d.d.Clients.Change(ctx, app.Client, app.Client.Revision)
				require.NoError(t, err)
				require.True(t, changed)
			},
		},
		"the app was removed": {
			lines: everybody, code: connect.CodeAborted, reason: refusal.AppSessionChanged,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, app Registered) {
				t.Helper()
				gone, err := d.d.Clients.Delete(ctx, app.Client.ID)
				require.NoError(t, err)
				require.True(t, gone)
			},
		},
		"the app was saved again in the same millisecond": {
			lines: everybody, code: connect.CodeAborted, reason: refusal.AppSessionChanged,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, app Registered) {
				t.Helper()
				changed, err := d.d.Clients.Change(ctx, app.Client, app.Client.Revision)
				require.NoError(t, err)
				require.True(t, changed)
				d.saves(ctx, t, app)
			},
		},
		"the rule asks for more": {
			lines: everybody, code: connect.CodePermissionDenied, reason: refusal.AppNotOpened, asks: true,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, _ Registered) {
				t.Helper()
				d.passkey(ctx, t, d.alice.id)
				d.rule(ctx, t, d.acme, `{"two_steps":true}`)
			},
		},
		"the company was suspended": {
			lines: everybody, code: connect.CodePermissionDenied, reason: refusal.AppNotOpened,
			change: func(ctx context.Context, t *testing.T, d *insideDoor, _ Registered) {
				t.Helper()
				d.exec(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
					identity.ProjectOf(ctx).ID, d.acme)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d, ctx := newInsideDoor(t)
			app := d.app(ctx, t, d.acme, insideFor(c.lines(d)...))
			b := d.about(ctx, t, app)
			c.change(ctx, t, d, app)

			held, err := d.holds(ctx, b)
			said := insideRefused(t, err, c.code, c.reason)
			assert.Equal(t, c.asks, len(said.Missing) > 0, "%v", said.Missing)
			assert.Empty(t, held)
		})
	}

	t.Run("somebody else's session", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		bob := d.person(ctx, t, "bob")
		b := d.about(ctx, t, d.app(ctx, t, d.acme))
		b.SID = d.session(ctx, t, bob, bob.home)

		_, err := d.holds(ctx, b)
		insideRefused(t, err, connect.CodePermissionDenied, refusal.AppNotOpened)
	})

	t.Run("the group was left, and another line makes them the same", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		b := d.about(ctx, t, d.app(ctx, t, d.acme, insideFor(d.byGroup(), insideAll("Editor"))))
		d.leaves(ctx, t, d.alice, d.editors)

		held, err := d.holds(ctx, b)
		require.NoError(t, err)
		assert.Equal(t, WhoEveryone, held.Line.WhoKind)
	})

	t.Run("a proof that is older than the request lets it be", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		b := d.about(ctx, t, d.app(ctx, t, d.acme))
		b.SinceMs = insideAt + 1

		_, err := d.holds(ctx, b)
		said := insideRefused(t, err, connect.CodePermissionDenied, refusal.AppNotOpened)
		assert.NotEmpty(t, said.Missing)
		b.SinceMs = insideAt
		_, err = d.holds(ctx, b)
		require.NoError(t, err)
	})
}

// Whoever takes somebody out of a group holds the group. An opening by that group waits for it, and then sees that they
// are out.
func TestHoldWaitsForTheGroup(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	d, ctx := newInsideDoor(t, cut.Into, insideMost(4))
	b := d.about(ctx, t, d.app(ctx, t, d.acme, insideFor(d.byGroup())))
	groups := store.NewGroups(d.db)

	asksForGroup := make(chan struct{})
	reached := sync.OnceFunc(func() { close(asksForGroup) })
	opening := make(chan error, 1)
	err := d.db.InTx(ctx, func(removing context.Context) error {
		if _, err := groups.Lock(removing, d.editors); err != nil {
			return err
		}
		if _, err := groups.Drop(removing, d.editors, d.alice.id); err != nil {
			return err
		}
		cut.When(func(sql string) storetest.Fate {
			if m := insideLock.FindStringSubmatch(sql); m != nil && m[1] == "groups" {
				reached()
			}
			return storetest.Answered
		})
		go func() {
			defer reached()
			_, err := d.holds(ctx, b)
			opening <- err
		}()
		<-asksForGroup
		return nil
	})
	require.NoError(t, err)
	insideRefused(t, <-opening, connect.CodePermissionDenied, refusal.AppNotOpened)
}

// insideLock finds the table whose rows a statement locks.
var insideLock = regexp.MustCompile(`(?s)FROM (\w+)\s+WHERE .*FOR (?:UPDATE|SHARE)`)

func TestHoldLockOrder(t *testing.T) {
	t.Parallel()

	// locked are the tables whose rows an opening locks, in its order.
	locked := func(ctx context.Context, t *testing.T, d *insideDoor, cut *storetest.Cut, app Registered) []string {
		t.Helper()
		var tables []string
		o := d.shown(ctx, t, app, d.alice, d.sid)
		cut.When(func(sql string) storetest.Fate {
			if m := insideLock.FindStringSubmatch(sql); m != nil {
				tables = append(tables, m[1])
			}
			return storetest.Answered
		})
		defer cut.When(nil)
		_, err := d.Begin(d.calls(ctx, d.alice, d.sid), app.App, app.Client.Revision, o, d.alice.id, d.sid)
		require.NoError(t, err)
		return tables
	}

	t.Run("a company's app", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		d, ctx := newInsideDoor(t, cut.Into)
		app := d.app(ctx, t, d.acme, insideFor(d.byGroup()))
		assert.Equal(t, []string{
			"users", "tenants", "tenant_memberships", "sessions", "groups", "oidc_clients", "app_sessions",
		}, locked(ctx, t, d, cut, app))
	})

	t.Run("a project's app", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		d, ctx := newInsideDoor(t, cut.Into)
		staff := d.group(ctx, t, "", "Staff", d.alice)
		app := d.app(ctx, t, "", insideFor(identity.AppAccess{WhoKind: WhoGroup, Who: staff, AppRole: "Editor"}))
		assert.Equal(t, []string{"users", "sessions", "groups", "oidc_clients", "app_sessions"}, locked(ctx, t, d, cut, app))
	})
}

func TestVisitor(t *testing.T) {
	t.Parallel()

	t.Run("each owner's app hears of the groups that are its own", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		staff := d.group(ctx, t, "", "Staff", d.alice)

		ofAcme, err := d.visitor(ctx, identity.App{TenantID: d.acme}, d.alice.id, d.sid, insideNetwork)
		require.NoError(t, err)
		assert.Equal(t, []string{d.editors}, ofAcme.Groups)
		assert.Equal(t, d.acme, ofAcme.Visitor.Membership.TenantID)
		assert.Equal(t, insideNetwork, ofAcme.Visitor.Network)

		ofProject, err := d.visitor(ctx, identity.App{}, d.alice.id, d.sid, insideNetwork)
		require.NoError(t, err)
		assert.Equal(t, []string{staff}, ofProject.Groups)
		assert.Empty(t, ofProject.Visitor.Membership.ID)
	})

	t.Run("a company that is suspended has no place for anybody", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		d.exec(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, d.acme)

		who, err := d.visitor(ctx, identity.App{TenantID: d.acme}, d.alice.id, d.sid, insideNetwork)
		require.NoError(t, err)
		assert.Empty(t, who.Visitor.Membership)
	})

	t.Run("their standing is what the tables say, and not what their token does", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		asOwner := identity.WithCaller(ctx, identity.Caller{UserID: d.alice.id, SID: d.sid, Claims: identity.Claims{
			Kind: identity.ClaimPerson, Role: identity.RoleOwner, BreakGlass: true,
		}})

		who, err := d.visitor(asOwner, identity.App{}, d.alice.id, d.sid, insideNetwork)
		require.NoError(t, err)
		assert.Equal(t, identity.Claims{Kind: identity.ClaimPerson, Role: identity.RoleMember}, who.Token)
	})

	t.Run("a session that is over is refused as that", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		d.signsOut(ctx, t, d.sid)
		_, err := d.visitor(ctx, identity.App{TenantID: d.acme}, d.alice.id, d.sid, insideNetwork)
		insideRefused(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
	})

	t.Run("a company whose state cannot be read is a fault, and a project's app does not ask for one", func(t *testing.T) {
		t.Parallel()
		d, ctx := newInsideDoor(t)
		d.looks.fault = errInside
		_, err := d.visitor(ctx, identity.App{TenantID: d.acme}, d.alice.id, d.sid, insideNetwork)
		require.ErrorIs(t, err, errInside)
		_, err = d.visitor(ctx, identity.App{}, d.alice.id, d.sid, insideNetwork)
		require.NoError(t, err)
	})
}

func TestNewSession(t *testing.T) {
	t.Parallel()
	o := Opened{Opening: identity.Opening{AppRole: "Editor", ExpiresAtMs: insideAt + insideHour}}
	b := beginning{
		App: identity.App{ProjectID: "a project", ClientID: "oidc_wiki", TenantID: "acme"}, UserID: "alice", SID: "phone",
		Role: "Editor", Network: insideNetwork, SinceMs: insideAt,
	}

	session := newSession(o, b, insideAt)
	assert.Regexp(t, `\A[0-9a-f]{32}\z`, session.ID)
	assert.NotEqual(t, session.ID, newSession(o, b, insideAt).ID)
	session.ID = ""
	assert.Equal(t, identity.AppSession{
		ProjectID: "a project", ClientID: "oidc_wiki", UserID: "alice", SID: "phone", TenantID: "acme", AppRole: "Editor",
		BeganAtMs: insideAt, ExpiresAtMs: insideAt + insideHour,
	}, session)
}

func TestWrite(t *testing.T) {
	t.Parallel()

	// about is a session of Alice's in an app, not written yet.
	about := func(b *insideBench, app Registered) identity.AppSession {
		o := Opened{Opening: identity.Opening{AppRole: "Editor", ExpiresAtMs: b.now() + insideHour}}
		return newSession(o, beginning{App: app.App, UserID: "alice", SID: "phone"}, b.now())
	}
	// writes is write in a transaction of its own.
	writes := func(ctx context.Context, b *insideBench, app Registered, session identity.AppSession) error {
		return b.db.InTx(ctx, func(ctx context.Context) error { return b.write(ctx, session, Opened{Name: "Wiki"}, app.App) })
	}

	t.Run("the row, and how its app is told", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		app := b.app(ctx, t, "")
		session := about(b, app)

		require.NoError(t, writes(ctx, b, app, session))
		assert.Equal(t, store.AppSessionRow{AppSession: session, Tell: insideTell()}, b.kept(ctx, t, session))
		assert.Equal(t, []insideUse{{SID: "phone"}}, b.sessions.used)
		assert.Equal(t, 1, b.logged("app opened"))
		assert.False(t, b.woken(), "nobody was put out")
	})

	t.Run("the older one is ended, and its app is due to be told", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		app := b.app(ctx, t, "")
		older := about(b, app)
		require.NoError(t, writes(ctx, b, app, older))
		b.later(insideMinute)

		require.NoError(t, writes(ctx, b, app, about(b, app)))
		row := b.kept(ctx, t, older)
		assert.Equal(t, EndedReplaced, row.EndedWhy)
		assert.Equal(t, b.now(), row.NextTellAtMs)
		assert.True(t, b.woken())
		assert.Equal(t, 1, b.live(ctx, t, app))
	})

	t.Run("the line in the audit list is the company's whose app it is", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		acme := b.company(ctx, t, "Acme", "acme.example")
		app := b.app(ctx, t, acme)
		session := about(b, app)
		require.NoError(t, writes(ctx, b, app, session))

		lines := b.lines(ctx, t, "app_opened")
		require.Len(t, lines, 1)
		assert.Equal(t, acme, lines[0].TenantID)
		assert.Equal(t, "alice", lines[0].Actor)
		assert.Equal(t, app.Client.ID, lines[0].Target)
		assert.True(t, lines[0].Success)
		assert.Equal(t, map[string]string{"app_session_id": session.ID, "app_name": "Wiki", "role": "Editor"}, insideSays(t, lines[0]))
	})

	t.Run("an app that is told nothing has nothing to be told by", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		app := b.app(ctx, t, "", insideUntold)
		session := about(b, app)
		require.NoError(t, writes(ctx, b, app, session))
		assert.Nil(t, b.kept(ctx, t, session).Tell)
	})

	t.Run("a session that cannot be used opens nothing, and the older one stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		app := b.app(ctx, t, "")
		older := about(b, app)
		require.NoError(t, writes(ctx, b, app, older))
		b.sessions.fault = identity.Refuse(connect.CodeUnauthenticated, refusal.SessionOver, "this session is over")

		insideRefused(t, writes(ctx, b, app, about(b, app)), connect.CodeUnauthenticated, refusal.SessionOver)
		assert.Empty(t, b.endedWhy(ctx, t, older))
		assert.Equal(t, 1, b.live(ctx, t, app))
		assert.Len(t, b.lines(ctx, t, "app_opened"), 1)
		assert.False(t, b.woken())
	})

	t.Run("what is rolled back is not said to have been opened", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		app := b.app(ctx, t, "")
		err := b.db.InTx(ctx, func(ctx context.Context) error {
			return errors.Join(b.write(ctx, about(b, app), Opened{}, app.App), errInside)
		})
		require.ErrorIs(t, err, errInside)
		assert.Zero(t, b.live(ctx, t, app))
		assert.Zero(t, b.logged("app opened"))
	})
}

func TestTellOf(t *testing.T) {
	t.Parallel()
	saml := func(nameID string) json.RawMessage {
		raw, err := json.Marshal(SAMLSettings{EntityID: "https://wiki.example.com", NameID: nameID})
		require.NoError(t, err)
		return raw
	}

	for name, c := range map[string]struct {
		app     identity.App
		address string
		want    *store.AppTelling
	}{
		"an OIDC app": {
			identity.App{Kind: KindOIDC, SignOutURL: insideEnds},
			"alice@acme.example",
			&store.AppTelling{Kind: KindOIDC, URL: insideEnds},
		},
		"a gate": {
			identity.App{Kind: KindGate, SignOutURL: insideEnds},
			"",
			&store.AppTelling{Kind: KindGate, URL: insideEnds},
		},
		"a SAML app that knows people by their id": {
			identity.App{Kind: KindSAML, SignOutURL: insideEnds, SAML: saml(NameIDAccount)},
			"",
			&store.AppTelling{Kind: KindSAML, URL: insideEnds, NameID: "alice"},
		},
		"a SAML app that knows people by their address": {
			identity.App{Kind: KindSAML, SignOutURL: insideEnds, SAML: saml(NameIDAddress)},
			"alice@acme.example",
			&store.AppTelling{Kind: KindSAML, URL: insideEnds, NameID: "alice@acme.example"},
		},
		"an app that is told nothing":     {identity.App{Kind: KindOIDC}, "alice@acme.example", nil},
		"a SAML app that is told nothing": {identity.App{Kind: KindSAML, SAML: saml(NameIDAddress)}, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := tellOf(c.app, "alice", c.address)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("a SAML app that knows people by an address, for somebody without one", func(t *testing.T) {
		t.Parallel()
		_, err := tellOf(identity.App{Kind: KindSAML, SignOutURL: insideEnds, SAML: saml(NameIDAddress)}, "alice", "")
		insideRefused(t, err, connect.CodeFailedPrecondition, refusal.AppNoAddress)
	})

	t.Run("settings that cannot be read are a fault of ours, and no refusal", func(t *testing.T) {
		t.Parallel()
		_, err := tellOf(identity.App{Kind: KindSAML, SignOutURL: insideEnds, SAML: json.RawMessage(`[`)}, "alice", "")
		require.Error(t, err)
		var refused *identity.Refusal
		require.NotErrorAs(t, err, &refused)
	})
}

// Begin writes the app session of an opening, as an answer to an app's request does. It reads again everything the opening hangs on, with the rows locked, so
// a removal at the same moment either waits and then ends it, or comes first and it is refused.
//
// Whoever judged how old the app's request lets a proof be did so before, and the time that passed since closes no door.
func (s *Service) Begin(
	ctx context.Context, a identity.App, revision int64, o identity.Opening, userID, sid string,
) (identity.AppSession, error) {
	b := beginning{
		App: a, Revision: revision, UserID: userID, SID: sid, Network: identity.CallerOf(ctx).Network, Role: o.AppRole,
	}
	var session identity.AppSession
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		held, err := s.hold(ctx, b)
		if err != nil {
			return err
		}
		session = newSession(held, b, s.now())
		return s.write(ctx, session, held, a)
	})
	if err != nil {
		return identity.AppSession{}, err
	}
	return session, nil
}
