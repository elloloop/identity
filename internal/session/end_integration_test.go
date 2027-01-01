package session

import (
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// endingRules holds a company in place of its rule, which only the door reads here.
type endingRules struct {
	identity.Rules
	tenants *store.Tenants
}

func (r endingRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	_, err := r.tenants.Lock(ctx, tenantID)
	return identity.TenantRule{TenantID: tenantID}, err
}

// endingHolders says of everybody that they are a person without a role in the project.
type endingHolders struct{ apps.People }

func (endingHolders) Standing(context.Context, string) (identity.Claims, error) {
	return identity.Claims{Kind: identity.ClaimPerson}, nil
}

// endingLooks shows companies as they are kept.
type endingLooks struct{ looks *store.TenantLooks }

func (l endingLooks) Shown(ctx context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
	rows, err := l.looks.Shown(ctx, identity.ProjectOf(ctx).ID, tenantIDs)
	if err != nil {
		return nil, err
	}
	shown := make(map[string]identity.ShownTenant, len(rows))
	for _, row := range rows {
		shown[row.TenantID] = row
	}
	return shown, nil
}

// endingWithApps puts the real apps part beside the sessions of this bench, as they are where the service runs.
func (b *enteringBench) endingWithApps() {
	b.d.Apps = apps.New(apps.Deps{
		DB:       b.db,
		Clients:  store.NewOIDCClients(b.db),
		Apps:     store.NewApps(b.db),
		Lines:    store.NewAppLines(b.db),
		Openings: store.NewAppSessions(b.db),
		Rules:    endingRules{tenants: store.NewTenants(b.db)},
		Sessions: b.Service,
		Events:   b.events,
		Visitors: b.Service,
		People:   endingHolders{},
		Groups:   store.NewGroups(b.db),
		Holds:    store.NewSessions(b.db),
		Places:   store.NewMemberships(b.db),
		Looks:    endingLooks{looks: store.NewTenantLooks(b.db)},
		Now:      b.clock.Load,
		Log:      b.d.Log,
	})
}

// endingApp registers an app of a company that everybody there may open.
func (b *enteringBench) endingApp(ctx context.Context, t *testing.T, tenantID string) identity.App {
	t.Helper()
	app := identity.App{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: "app of " + tenantID, TenantID: tenantID, Kind: apps.KindOIDC,
		SignOutURL: "https://wiki.example.com/out", SessionSeconds: 3600, UpdatedBy: "an admin", UpdatedAtMs: enteringAt - 1,
	}
	require.NoError(t, store.NewOIDCClients(b.db).Insert(ctx, store.OIDCClient{
		ProjectID: app.ProjectID, ID: app.ClientID, Name: "Wiki", Type: store.ClientPublic,
		RedirectURIs: []string{"https://wiki.example.com/back"}, PostLogoutRedirectURIs: []string{},
		Scopes: []string{apps.ScopeOpenID}, RequirePKCE: true, AccessTokenSeconds: 300, IDTokenSeconds: 300,
		Revision: 1, CreatedAtMs: enteringAt - 1, UpdatedAtMs: enteringAt - 1,
	}))
	written, err := store.NewApps(b.db).Put(ctx, app)
	require.NoError(t, err)
	require.True(t, written)
	require.NoError(t, store.NewAppLines(b.db).Replace(ctx, app.ClientID, endingEverybody()))
	return app
}

// endingEverybody is who may open the apps of these tests.
func endingEverybody() []identity.AppAccess {
	return []identity.AppAccess{{WhoKind: apps.WhoEveryone, AppRole: "Viewer"}}
}

// endingOpens writes that a session, to which the door of the app's owner is open, opened an app. It returns the id of
// the app session.
func (b *enteringBench) endingOpens(ctx context.Context, t *testing.T, app identity.App, s enteringSession) string {
	t.Helper()
	v, err := b.Visitor(b.calls(ctx, s), s.sid, app.TenantID, enteringNetwork)
	require.NoError(t, err)
	may := apps.Open(app, endingEverybody(), identity.Claims{Kind: identity.ClaimPerson}, v, nil, 0)
	require.True(t, may.MayOpen, "%+v", may)
	now := b.clock.Load()
	opened := identity.AppSession{
		ID: identity.NewID(), ProjectID: app.ProjectID, ClientID: app.ClientID, UserID: s.userID, SID: s.sid, TenantID: app.TenantID,
		AppRole: may.AppRole, BeganAtMs: now, ExpiresAtMs: may.ExpiresAtMs,
	}
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		if err := b.Used(ctx, s.sid, app.TenantID); err != nil {
			return err
		}
		return store.NewAppSessions(b.db).Insert(ctx, store.AppSessionRow{AppSession: opened})
	}))
	return opened.ID
}

// endingClosed is why an app session ended, and empty for a live one.
func (b *enteringBench) endingClosed(ctx context.Context, t *testing.T, app identity.App, id string) string {
	t.Helper()
	row, err := store.NewAppSessions(b.db).Get(ctx, id, app.ClientID)
	require.NoError(t, err)
	require.NotNil(t, row)
	require.Equal(t, row.EndedWhy != "", row.EndedAtMs != 0)
	return row.EndedWhy
}

// endingPasskey adds a proof by a passkey of its person to a session.
func (b *enteringBench) endingPasskey(ctx context.Context, t *testing.T, s enteringSession) {
	t.Helper()
	b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayPasskey, CredentialID: b.passkey(ctx, t, s.userID), TwoSteps: true})
}

// endingLeft counts what one person has: live sessions, proofs, companies a session is inside of, apps that are open,
// and lines on the audit list that say that something of theirs ended.
type endingLeft struct{ Live, Proofs, Inside, Apps, Lines int }

func (b *enteringBench) endingLeft(ctx context.Context, t *testing.T, userID string) endingLeft {
	t.Helper()
	var left endingLeft
	require.NoError(t, b.db.QueryRow(ctx, `
		WITH theirs AS (SELECT sid, revoked_at_ms FROM sessions WHERE project_id = $1 AND user_id = $2)
		SELECT
			(SELECT count(*) FROM theirs WHERE revoked_at_ms = 0),
			(SELECT count(*) FROM session_proofs WHERE project_id = $1 AND sid IN (SELECT sid FROM theirs)),
			(SELECT count(*) FROM tenant_visits
				WHERE project_id = $1 AND entered_at_ms > 0 AND sid IN (SELECT sid FROM theirs)),
			(SELECT count(*) FROM app_sessions WHERE project_id = $1 AND user_id = $2 AND ended_at_ms = 0),
			(SELECT count(*) FROM audit_events WHERE project_id = $1
				AND (target = $2 AND event_type IN ('session_ended', 'member_changed') OR actor = $2 AND event_type = 'app_closed'))`,
		identity.ProjectOf(ctx).ID, userID,
	).Scan(&left.Live, &left.Proofs, &left.Inside, &left.Apps, &left.Lines))
	return left
}

func TestAnEndReachesEverything(t *testing.T) {
	t.Parallel()

	t.Run("a way, the visits to a company, and then everything", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		b.endingWithApps()
		alice := b.alice(ctx, t)
		betaID, _ := b.beta(ctx, t, alice.id, "alice")
		acmeApp, betaApp := b.endingApp(ctx, t, alice.acme), b.endingApp(ctx, t, betaID)
		only, both := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
		work := b.session(ctx, t, alice.id, alice.work)
		b.endingPasskey(ctx, t, both)
		b.enters(ctx, t, work, alice.acme)
		inAcme, inBeta := b.endingOpens(ctx, t, acmeApp, both), b.endingOpens(ctx, t, betaApp, both)

		ended, err := b.unproves(ctx, alice.own)

		require.NoError(t, err)
		assert.Equal(t, 1, ended)
		b.endingEach(ctx, t, endingTaken.Why, only)
		b.endingEach(ctx, t, "", both, work)
		assert.Empty(t, b.endingClosed(ctx, t, acmeApp, inAcme), "her passkey opens it too")
		assert.Empty(t, b.endingClosed(ctx, t, betaApp, inBeta))

		bob := b.member(ctx, t, "bob", alice.acme, identity.RoleAdmin)
		inside, err := b.EndVisits(b.calls(ctx, b.session(ctx, t, bob.id, bob.work)), alice.acme, alice.id)

		require.NoError(t, err)
		assert.Equal(t, 2, inside)
		b.endingEach(ctx, t, "", both, work)
		assert.False(t, b.inside(ctx, t, both.sid, alice.acme))
		assert.False(t, b.inside(ctx, t, work.sid, alice.acme))
		assert.True(t, b.inside(ctx, t, both.sid, betaID))
		assert.Equal(t, appsVisits, b.endingClosed(ctx, t, acmeApp, inAcme))
		assert.Empty(t, b.endingClosed(ctx, t, betaApp, inBeta), "an admin of Acme ends nothing at Beta")

		b.people.passwords[alice.id] = endingPassword
		everywhere, err := b.SignOutEverywhere(b.calls(ctx, both), endingPassword)

		require.NoError(t, err)
		assert.Equal(t, 2, everywhere)
		b.endingEach(ctx, t, whySignedOutEverywhere, both, work)
		b.endingEach(ctx, t, endingTaken.Why, only)
		assert.Zero(t, b.liveOf(ctx, t, alice.id))
		assert.Equal(t, appsVisits, b.endingClosed(ctx, t, acmeApp, inAcme), "what ended before keeps its reason")
		assert.Equal(t, appsSignedOut, b.endingClosed(ctx, t, betaApp, inBeta))
		assert.ElementsMatch(t, []string{endingTaken.Why, whySignedOutEverywhere, whySignedOutEverywhere},
			enteringSays(t, "why", b.lines(ctx, t, auditEnded, alice.id)), "each end is one line")
		assert.Equal(t, []string{appsVisits}, enteringSays(t, "why", b.lines(ctx, t, "app_closed", acmeApp.ClientID)))
		assert.Equal(t, []string{appsSignedOut}, enteringSays(t, "why", b.lines(ctx, t, "app_closed", betaApp.ClientID)))

		var said []string
		for _, s := range []enteringSession{only, both, work} {
			_, err := b.Renew(b.from(ctx), Renewal{Token: s.token})
			enteringRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
			said = append(said, err.Error())
		}
		assert.Len(t, slices.Compact(said), 1, "no app is told why")
	})

	t.Run("an app that only the way that is gone opened", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		b.endingWithApps()
		alice := b.alice(ctx, t)
		b.rule(ctx, t, alice.acme, `{"ways":["email_code"]}`)
		app := b.endingApp(ctx, t, alice.acme)
		s := b.session(ctx, t, alice.id, alice.own)
		b.endingPasskey(ctx, t, s)
		id := b.endingOpens(ctx, t, app, s)

		ended, err := b.unproves(ctx, alice.own)

		require.NoError(t, err)
		assert.Zero(t, ended)
		b.endingEach(ctx, t, "", s)
		assert.Equal(t, endingTaken.Why, b.endingClosed(ctx, t, app, id))
	})
}

func TestAnEndIsCutOff(t *testing.T) {
	t.Parallel()
	const most = 200 // Far more statements than any of these sends.
	// Alice has two sessions. One is proved by her address alone. The other has a passkey beside it, and an app at Acme.
	before := endingLeft{Live: 2, Proofs: 3, Inside: 1, Apps: 1}
	for name, c := range map[string]struct {
		ends func(ctx context.Context, b *enteringBench, alice enteringHuman) error
		left endingLeft
	}{
		"every session": {
			ends: func(ctx context.Context, b *enteringBench, alice enteringHuman) error {
				_, err := b.Sessions(ctx, identity.ProjectOf(ctx).ID, alice.id, identity.End{Why: whySignedOutEverywhere, By: alice.id})
				return err
			},
			left: endingLeft{Proofs: 3, Inside: 1, Lines: 3},
		},
		"the visits to a company": {
			ends: func(ctx context.Context, b *enteringBench, alice enteringHuman) error {
				_, err := b.EndVisits(ctx, alice.acme, alice.id)
				return err
			},
			left: endingLeft{Live: 2, Proofs: 3, Lines: 2},
		},
		"a way that is gone": {
			ends: func(ctx context.Context, b *enteringBench, alice enteringHuman) error {
				_, err := b.unproves(ctx, alice.own)
				return err
			},
			left: endingLeft{Live: 1, Proofs: 1, Inside: 1, Apps: 1, Lines: 1},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			b, ctx := newEnteringBench(t, cut.Into)
			b.endingWithApps()
			acme := b.company(ctx, t, "Acme", "acme.example")
			app := b.endingApp(ctx, t, acme)
			whole := false
			for at := 0; !whole; at++ {
				require.Less(t, at, most)
				alice := b.member(ctx, t, "alice"+strconv.Itoa(at), acme, identity.RoleMember)
				b.session(ctx, t, alice.id, alice.own)
				both := b.session(ctx, t, alice.id, alice.own)
				b.endingPasskey(ctx, t, both)
				b.endingOpens(ctx, t, app, both)
				require.Equal(t, before, b.endingLeft(ctx, t, alice.id))
				var err error

				whole = enteringCutAt(cut, at, func() { err = c.ends(ctx, b, alice) }) <= at

				if whole {
					require.NoError(t, err)
				}
				left := before
				if err == nil {
					left = c.left
				}
				require.Equal(t, left, b.endingLeft(ctx, t, alice.id), "cut at statement %d: %v", at, err)
				require.NoError(t, c.ends(ctx, b, alice))
				require.Equal(t, c.left, b.endingLeft(ctx, t, alice.id), "asked again after a cut at statement %d", at)
			}
		})
	}
}

// endingWrites says whether a package under internal/ has a word among the texts of its source.
func endingWrites(t *testing.T, folder, word string) bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", folder, "*.go"))
	require.NoError(t, err)
	return slices.ContainsFunc(files, func(name string) bool {
		if strings.HasSuffix(name, "_test.go") {
			return false
		}
		source, err := os.ReadFile(name)
		require.NoError(t, err)
		return strings.Contains(string(source), strconv.Quote(word))
	})
}

func TestEverySessionEndsWithAReason(t *testing.T) {
	t.Parallel()
	type ends func(ctx context.Context, b *enteringBench, alice enteringHuman, s enteringSession) error
	renews := func(ctx context.Context, b *enteringBench, _ enteringHuman, s enteringSession) error {
		_, err := b.Renew(b.from(ctx), Renewal{Token: s.token})
		return err
	}
	// after is a renewal that finds something changed. $1 of the statement is the account of Alice.
	after := func(sql string) ends {
		return func(ctx context.Context, b *enteringBench, alice enteringHuman, s enteringSession) error {
			if _, err := b.db.Exec(ctx, sql, alice.id); err != nil {
				return err
			}
			return renews(ctx, b, alice, s)
		}
	}
	// The three that other packages end sessions by: all of an account, those a way opened, and one.
	account := func(why string) ends {
		return func(ctx context.Context, b *enteringBench, alice enteringHuman, _ enteringSession) error {
			_, err := b.Sessions(ctx, identity.ProjectOf(ctx).ID, alice.id, identity.End{Why: why, By: alice.id})
			return err
		}
	}
	way := func(why string) ends {
		return func(ctx context.Context, b *enteringBench, alice enteringHuman, _ enteringSession) error {
			return b.db.InTx(ctx, func(ctx context.Context) error {
				_, err := b.Unproved(ctx, identity.ProjectOf(ctx).ID, []string{alice.own}, identity.End{Why: why, By: alice.id})
				return err
			})
		}
	}
	one := func(why string) ends {
		return func(ctx context.Context, b *enteringBench, _ enteringHuman, s enteringSession) error {
			return b.Session(ctx, s.sid, identity.End{Why: why, By: "an admin"})
		}
	}

	causes := map[string]struct {
		ends ends
		told refusal.Reason // What the call that finds the session over is refused with. Empty where the end is asked for.
		by   string         // The package that ends sessions for it, where this one does not by itself.
	}{
		"signed_out": {ends: func(ctx context.Context, b *enteringBench, _ enteringHuman, s enteringSession) error {
			return b.SignOut(b.from(ctx), s.token)
		}},
		"signed_out_elsewhere": {ends: func(ctx context.Context, b *enteringBench, alice enteringHuman, s enteringSession) error {
			return b.Revoke(b.calls(ctx, enteringSession{userID: alice.id, sid: "another session"}), s.sid)
		}},
		"signed_out_everywhere": {ends: func(ctx context.Context, b *enteringBench, alice enteringHuman, s enteringSession) error {
			b.people.passwords[alice.id] = endingPassword
			_, err := b.SignOutEverywhere(b.calls(ctx, s), endingPassword)
			return err
		}},
		"expired": {ends: func(ctx context.Context, b *enteringBench, _ enteringHuman, _ enteringSession) error {
			b.later(b.set.RenewSeconds*1000 + ranOutMarginMs)
			_, err := b.SweepSessions(ctx)
			return err
		}},
		"renewal_reused": {
			ends: func(ctx context.Context, b *enteringBench, alice enteringHuman, s enteringSession) error {
				next, err := b.Renew(b.from(ctx), Renewal{Token: s.token})
				if err != nil {
					return err
				}
				if err := renews(ctx, b, alice, enteringSession{token: next.RefreshToken}); err != nil {
					return err
				}
				b.later(enteringReplay + 1)
				return renews(ctx, b, alice, s)
			},
			told: refusal.RefreshTokenReplay,
		},
		"ways_changed": {
			ends: after(`DELETE FROM session_proofs WHERE sid IN (SELECT sid FROM sessions WHERE user_id = $1)`),
			told: refusal.SessionOver,
		},
		"way_unknown": {
			ends: after(`UPDATE session_proofs SET way = 'earlier', identifier_id = '' WHERE sid IN (SELECT sid FROM sessions WHERE user_id = $1)`),
			told: refusal.SessionOver,
		},
		"account_merged": {
			ends: after(`UPDATE users SET merged_into_user_id = 'another account' WHERE id = $1`),
			told: refusal.AccountNotActive,
		},
		"account_suspended": {
			ends: after(`UPDATE users SET status = 'suspended' WHERE id = $1`),
			told: refusal.AccountNotActive,
		},
		"access_changed": {
			ends: func(ctx context.Context, b *enteringBench, alice enteringHuman, s enteringSession) error {
				b.access.blocked = []string{"example.com", "acme.example"}
				return renews(ctx, b, alice, s)
			},
			told: refusal.ProjectAccessDenied,
		},
		"password_changed": {ends: account("password_changed"), by: "account"},
		"account_closed":   {ends: account("account_closed"), by: "account"},
		"account_reset":    {ends: account("account_reset"), by: "member"},
		"account_released": {ends: account("account_released"), by: "member"},
		"way_taken_back":   {ends: way("way_taken_back"), by: "member"},
		"attached_removed": {ends: way("attached_removed"), by: "attach"},
		"by_staff":         {ends: one("by_staff"), by: "nonhuman"},
		"tenant_suspended": {ends: one("tenant_suspended"), by: "nonhuman"},
		"key_stopped":      {ends: one("key_stopped"), by: "nonhuman"},
		// A session of a person lasts as long as its refresh token. One that a non-human identity leaves idle is over.
		"idle": {ends: one("idle"), by: "nonhuman"},
	}
	// No session ends for this one. A stricter rule ends the visit to a company and the apps there.
	never := []string{"rule_changed"}

	t.Run("each reason has a cause", func(t *testing.T) {
		t.Parallel()
		assert.ElementsMatch(t, identity.EndReasons, slices.AppendSeq(slices.Clone(never), maps.Keys(causes)))
	})

	for why, c := range causes {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			alice := b.alice(ctx, t)
			s := b.session(ctx, t, alice.id, alice.own)

			err := c.ends(ctx, b, alice, s)

			if c.told == "" {
				require.NoError(t, err)
			} else {
				require.Equal(t, c.told, reasonOf(err), "%v", err)
			}
			assert.Equal(t, why, b.endedWhy(ctx, t, s.sid))
			assert.Equal(t, []string{why}, enteringSays(t, "why", b.lines(ctx, t, auditEnded, alice.id)))
			logged := b.logs.FilterMessage("session_ended").All()
			require.Len(t, logged, 1)
			assert.Equal(t, why, logged[0].ContextMap()["reason"])
			b.refuses(ctx, t, Renewal{Token: s.token}, connect.CodeUnauthenticated, refusal.SessionOver)
			if c.by != "" {
				assert.True(t, endingWrites(t, c.by, why), "the package %s has no such reason any more", c.by)
			}
		})
	}

	t.Run("one file ends sessions", func(t *testing.T) {
		t.Parallel()
		ending := regexp.MustCompile("\\bUPDATE\\s+sessions\\b[^`\"]*\\brevoked_at_ms\\b")
		var found []string
		err := filepath.WalkDir("..", func(name string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return err
			}
			source, err := os.ReadFile(name)
			if err == nil && ending.Match(source) {
				found = append(found, strings.TrimPrefix(filepath.ToSlash(name), "../"))
			}
			return err
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"store/sessions.go"}, found, "a session is ended by identity.Ending, which says why")
	})
}
