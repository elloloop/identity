package nonhuman

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

func TestSignIn(t *testing.T) {
	t.Parallel()

	t.Run("in no company", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.tokens.limits[""] = enteringLimits{idleMs: enteringDay}
		w.tokens.limits[s.acme] = enteringLimits{idleMs: enteringMinute, longestMs: enteringHour}

		got, err := w.SignIn(ctx, w.assertion(ctx, t, s.alices))
		require.NoError(t, err)
		sid := got.Session.SID
		assert.Equal(t, Token{
			AccessToken: "a token of " + sid, LastsSeconds: 600,
			Session: store.NonHumanSession{
				ProjectID: identity.ProjectOf(ctx).ID, SID: sid, IdentityID: s.alices.identityID, KeyID: s.alices.id,
				IPAddress: enteringFrom, UserAgent: enteringUserAgent, CreatedAtMs: enteringNow, RenewedAtMs: enteringNow, IdleTimeoutMs: enteringDay,
			},
		}, got)
		assert.Equal(t, &got.Session, w.session(ctx, t, sid))
		assert.Equal(t, enteringSigned{
			userID: s.alices.identityID, sid: sid, lastsSeconds: 600,
			claims: identity.Claims{Kind: identity.ClaimNonHuman, AuthTime: enteringNow / 1000},
		}, w.tokens.last(t))
		assert.Equal(t, []enteringLine{{
			actor: s.alices.identityID, target: s.alices.identityID, success: true, network: enteringFrom, agent: enteringUserAgent,
			details: map[string]any{"owner_user_id": s.alice, "key_id": s.alices.id, "session_id": sid, "tenant_id": ""},
		}}, w.lines(ctx, t, audit.EventNonHumanIdentitySignedIn))
	})

	t.Run("in a company", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.tokens.limits[""] = enteringLimits{idleMs: enteringDay}
		w.tokens.limits[s.acme] = enteringLimits{idleMs: 15 * enteringMinute, longestMs: 8 * enteringHour}

		got, err := w.SignIn(ctx, w.assertion(ctx, t, s.acmes, enteringInto(s.acme)))
		require.NoError(t, err)
		sid := got.Session.SID
		assert.Equal(t, Token{
			AccessToken: "a token of " + sid, LastsSeconds: 300,
			Session: store.NonHumanSession{
				ProjectID: identity.ProjectOf(ctx).ID, SID: sid, IdentityID: s.acmes.identityID, KeyID: s.acmes.id, TenantID: s.acme,
				IPAddress: enteringFrom, UserAgent: enteringUserAgent, CreatedAtMs: enteringNow, RenewedAtMs: enteringNow,
				ExpiresAtMs: enteringNow + 8*enteringHour, IdleTimeoutMs: 15 * enteringMinute,
			},
		}, got)
		assert.Equal(t, &got.Session, w.session(ctx, t, sid))

		row, err := store.NewSessions(w.db).Get(ctx, sid)
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.Equal(t, store.SessionRow{
			ID: row.ID, ProjectID: identity.ProjectOf(ctx).ID, SID: sid, UserID: s.acmes.identityID, CreatedAtMs: enteringNow,
		}, *row)

		assert.Equal(t, enteringSigned{
			userID: s.acmes.identityID, sid: sid, lastsSeconds: 300,
			claims: identity.Claims{
				Kind: identity.ClaimNonHuman, Tenant: s.acme, TenantRole: identity.RoleMember, AuthTime: enteringNow / 1000,
			},
		}, w.tokens.last(t))
		assert.Equal(t, []enteringLine{{
			tenantID: s.acme, actor: s.acmes.identityID, target: s.acmes.identityID, success: true,
			network: enteringFrom, agent: enteringUserAgent,
			details: map[string]any{"key_id": s.acmes.id, "session_id": sid, "tenant_id": s.acme},
		}}, w.lines(ctx, t, audit.EventNonHumanIdentitySignedIn))
	})

	t.Run("a token that cannot be signed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.tokens.fault = errors.New("no key to sign with")
		got, err := w.SignIn(ctx, w.assertion(ctx, t, s.alices))
		require.ErrorIs(t, err, w.tokens.fault)
		assert.Zero(t, got)
	})
}

func TestSignInIsRefused(t *testing.T) {
	t.Parallel()
	asks := func(rule string) func(context.Context, *testing.T, *enteringWorld, enteringScene) {
		return func(_ context.Context, _ *testing.T, w *enteringWorld, s enteringScene) {
			w.rules.kept[s.acme] = json.RawMessage(rule)
		}
	}
	nothing := func(context.Context, *testing.T, *enteringWorld, enteringScene) {}
	alices := func(s enteringScene) enteringKey { return s.alices }
	acmes := func(s enteringScene) enteringKey { return s.acmes }
	intoAcme := func(s enteringScene) func(*jwt.NonHumanIdentityAssertion) { return enteringInto(s.acme) }

	for _, tc := range []struct {
		name   string
		reason refusal.Reason
		before func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene)
		key    func(s enteringScene) enteringKey
		says   func(s enteringScene) func(*jwt.NonHumanIdentityAssertion)
	}{
		{"it names a session", refusal.SessionClaim, nothing, alices, func(enteringScene) func(*jwt.NonHumanIdentityAssertion) {
			return enteringAgain("a session")
		}},
		{"into a company nobody knows", refusal.TenantNotMember, nothing, alices, func(enteringScene) func(*jwt.NonHumanIdentityAssertion) {
			return enteringInto("nowhere")
		}},
		{"into a company it has no place in", refusal.TenantNotMember, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) {
			t.Helper()
			require.NoError(t, w.outOf(ctx, s.acme, s.alices.identityID))
		}, alices, intoAcme},
		{"into a suspended company", refusal.TenantNotMember, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) {
			t.Helper()
			w.exec(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, s.acme)
		}, alices, intoAcme},
		{"from a network the company does not take", refusal.NonHumanNetwork, asks(`{"networks": ["198.51.100.0/24"]}`), alices, intoAcme},
		{"with a key the company finds too old", refusal.NonHumanKeyOld, asks(`{"max_key_age_seconds": 60}`), alices, intoAcme},
		{"its owner is suspended there", refusal.NonHumanOwnerOut, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) {
			t.Helper()
			w.becomes(ctx, t, s.acme, s.alice, "status = 'suspended'")
		}, alices, intoAcme},
		{"its owner was not there lately", refusal.NonHumanOwnerAway, asks(`{"owner_within_seconds": 60}`), alices, intoAcme},
		{"a company's own whose key's adder is suspended", refusal.NonHumanAdderOut, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) {
			t.Helper()
			w.becomes(ctx, t, s.acme, s.bob, "status = 'suspended'")
		}, acmes, intoAcme},
		{"a company's own without its company", refusal.NonHumanCompanyMissing, nothing, acmes, func(enteringScene) func(*jwt.NonHumanIdentityAssertion) {
			return enteringInto("")
		}},
		{"a company's own into another", refusal.TenantNotMember, nothing, acmes, func(s enteringScene) func(*jwt.NonHumanIdentityAssertion) {
			return enteringInto(s.beta)
		}},
		{"a suspended identity", refusal.IdentityInactive, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) {
			t.Helper()
			w.suspended(ctx, t, s.alices.identityID)
		}, alices, intoAcme},
		{"past its tries", refusal.RateLimited, func(ctx context.Context, _ *testing.T, w *enteringWorld, s enteringScene) {
			w.limiter.most = 1
			w.limiter.Allow(identity.ProjectOf(ctx).ID+"\x00"+s.alices.identityID, time.UnixMilli(enteringNow))
		}, alices, intoAcme},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newEnteringWorld(t)
			s := w.scene(ctx, t)
			tc.before(ctx, t, w, s)
			k := tc.key(s)

			got, err := w.SignIn(ctx, w.assertion(ctx, t, k, tc.says(s)))
			enteringRefused(t, err, tc.reason)
			assert.Zero(t, got)
			assert.Zero(t, w.open(ctx, t, k.identityID))
			assert.Empty(t, w.tokens.signed)
			assert.Empty(t, w.lines(ctx, t, audit.EventNonHumanIdentitySignedIn))
			assert.Equal(t, []refusal.Reason{tc.reason}, w.refusals(ctx, t))
		})
	}

	t.Run("its place is taken away while it waits", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.alices, enteringInto(s.acme))
		err := w.meanwhile(ctx, t,
			func(ctx context.Context) error { return w.outOf(ctx, s.acme, s.alices.identityID) },
			func(ctx context.Context) error {
				_, err := w.SignIn(ctx, compact)
				return err
			})
		enteringRefused(t, err, refusal.TenantNotMember)
		assert.Zero(t, w.open(ctx, t, s.alices.identityID))
	})
}

func TestRenew(t *testing.T) {
	t.Parallel()

	t.Run("a session goes on under the limits it was opened with", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.tokens.limits[s.acme] = enteringLimits{idleMs: 15 * enteringMinute, longestMs: 8 * enteringHour}
		opened, err := w.SignIn(ctx, w.assertion(ctx, t, s.alices, enteringInto(s.acme)))
		require.NoError(t, err)
		sid := opened.Session.SID

		w.tokens.limits[s.acme] = enteringLimits{idleMs: enteringMinute, longestMs: 2 * enteringMinute}
		w.passes(15*enteringMinute - 1)
		from := enteringCalls(ctx, enteringElsewhere)
		got, err := w.Renew(from, w.assertion(ctx, t, s.alices, enteringAgain(sid)))
		require.NoError(t, err)

		renewed := opened.Session // It keeps where it was opened from.
		renewed.RenewedAtMs = enteringNow + 15*enteringMinute - 1
		assert.Equal(t, Token{AccessToken: "a token of " + sid, LastsSeconds: 300, Session: renewed}, got)
		assert.Equal(t, &renewed, w.session(ctx, t, sid))
		assert.Equal(t, enteringSigned{
			userID: s.alices.identityID, sid: sid, lastsSeconds: 300,
			claims: identity.Claims{
				Kind: identity.ClaimNonHuman, Tenant: s.acme, TenantRole: identity.RoleMember, AuthTime: enteringNow / 1000,
			},
		}, w.tokens.last(t), "the token says when the program signed in, not when it renewed")
		assert.Equal(t, []enteringLine{{
			tenantID: s.acme, actor: s.alices.identityID, target: s.alices.identityID, success: true,
			network: enteringElsewhere, agent: enteringUserAgent,
			details: map[string]any{"owner_user_id": s.alice, "key_id": s.alices.id, "session_id": sid},
		}}, w.lines(ctx, t, audit.EventNonHumanIdentitySessionRenewed))
	})

	t.Run("a session hangs on the key that renewed it last", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		sid := w.enters(ctx, t, s.alices, s.acme)
		next := w.rotates(ctx, t, s.alices)
		require.NoError(t, w.renews(ctx, t, next, sid))
		assert.Equal(t, next.id, w.session(ctx, t, sid).KeyID)

		owner := identity.WithCaller(ctx, identity.Caller{UserID: s.alice, Network: enteringFrom})
		_, err := w.RevokeKey(owner, SurfaceOwn, s.alices.identityID, s.alices.id, RevokedByHand)
		require.NoError(t, err)
		assert.Equal(t, enteringOpen, w.why(ctx, t, sid))
		_, err = w.RevokeKey(owner, SurfaceOwn, s.alices.identityID, next.id, RevokedByHand)
		require.NoError(t, err)
		assert.Equal(t, endKeyStopped, w.why(ctx, t, sid))
	})

	asks := func(rule string) func(context.Context, *testing.T, *enteringWorld, enteringScene, string) error {
		return func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, sid string) error {
			t.Helper()
			w.rules.kept[s.acme] = json.RawMessage(rule)
			return w.renews(ctx, t, s.alices, sid)
		}
	}
	t.Run("in no company it runs out as well", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.tokens.limits[""] = enteringLimits{idleMs: 15 * enteringMinute}
		sid := w.enters(ctx, t, s.alices, "")
		w.passes(15*enteringMinute - 1)
		require.NoError(t, w.renews(ctx, t, s.alices, sid))
		w.passes(15 * enteringMinute)
		enteringRefused(t, w.renews(ctx, t, s.alices, sid), refusal.SessionEnded)
	})

	// The session seems over as its company is looked for, so nobody asked that company's door.
	t.Run("while another renewal of it is not committed yet", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		w.tokens.limits[s.acme] = enteringLimits{idleMs: 15 * enteringMinute}
		sid := w.enters(ctx, t, s.alices, s.acme)
		w.passes(15 * enteringMinute)
		compact := w.assertion(ctx, t, s.alices, enteringAgain(sid))
		signed := len(w.tokens.signed)

		err := w.meanwhile(ctx, t,
			func(ctx context.Context) error {
				return w.d.Sessions.Renewed(ctx, identity.ProjectOf(ctx).ID, s.alices.identityID, sid, s.alices.id, w.clock.Load()-1)
			},
			func(ctx context.Context) error {
				_, err := w.Renew(ctx, compact)
				return err
			})

		enteringRefused(t, err, refusal.SessionEnded)
		assert.Len(t, w.tokens.signed, signed, "no token without the company's door")
		require.NoError(t, w.renews(ctx, t, s.alices, sid), "the next one finds it open, and asks the door")
	})

	for _, tc := range []struct {
		name   string
		reason refusal.Reason
		why    string // of the session, after it
		do     func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, sid string) error
	}{
		{"it went without a renewal for too long", refusal.SessionEnded, enteringOpen, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, sid string) error {
			t.Helper()
			w.passes(15 * enteringMinute)
			return w.renews(ctx, t, s.alices, sid)
		}},
		{"past its end", refusal.SessionEnded, enteringOpen, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, sid string) error {
			t.Helper()
			for range 4 {
				w.passes(14 * enteringMinute)
				require.NoError(t, w.renews(ctx, t, s.alices, sid))
			}
			w.passes(4 * enteringMinute)
			return w.renews(ctx, t, s.alices, sid)
		}},
		{"it was ended", refusal.SessionEnded, endByStaff, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, sid string) error {
			t.Helper()
			_, err := store.NewSessions(w.db).End(ctx, []string{sid}, endByStaff, enteringNow)
			require.NoError(t, err)
			return w.renews(ctx, t, s.alices, sid)
		}},
		{"it is another identity's", refusal.SessionEnded, enteringOpen, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, sid string) error {
			t.Helper()
			return w.renews(ctx, t, s.acmes, sid)
		}},
		{"no session is named", refusal.SessionClaim, enteringOpen, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, _ string) error {
			t.Helper()
			return w.renews(ctx, t, s.alices, "")
		}},
		{"another company is named beside it", refusal.Malformed, enteringOpen, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, sid string) error {
			t.Helper()
			_, err := w.Renew(ctx, w.assertion(ctx, t, s.alices, enteringAgain(sid), enteringInto(s.beta)))
			return err
		}},
		{"the identity has no place there any more", refusal.TenantNotMember, endKeyStopped, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, sid string) error {
			t.Helper()
			require.NoError(t, w.outOf(ctx, s.acme, s.alices.identityID))
			return w.renews(ctx, t, s.alices, sid)
		}},
		{"its owner is suspended there", refusal.NonHumanOwnerOut, endKeyStopped, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, sid string) error {
			t.Helper()
			w.becomes(ctx, t, s.acme, s.alice, "status = 'suspended'")
			return w.renews(ctx, t, s.alices, sid)
		}},
		{"the company takes only younger keys now", refusal.NonHumanKeyOld, endKeyStopped, asks(`{"max_key_age_seconds": 60}`)},
		{"from a network the company does not take", refusal.NonHumanNetwork, endKeyStopped, asks(`{"networks": ["198.51.100.0/24"]}`)},
		{"from a network the identity is not kept to", refusal.NetworkNotAllowed, enteringOpen, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene, sid string) error {
			t.Helper()
			require.NoError(t, w.d.Accounts.SetNetworks(ctx, identity.ProjectOf(ctx).ID, s.alices.identityID, []string{"198.51.100.0/24"}))
			return w.renews(ctx, t, s.alices, sid)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newEnteringWorld(t)
			s := w.scene(ctx, t)
			w.tokens.limits[s.acme] = enteringLimits{idleMs: 15 * enteringMinute, longestMs: enteringHour}
			sid := w.enters(ctx, t, s.alices, s.acme)

			enteringRefused(t, tc.do(ctx, t, w, s, sid), tc.reason)
			assert.Equal(t, []refusal.Reason{tc.reason}, w.refusals(ctx, t))
			assert.Equal(t, tc.why, w.why(ctx, t, sid))
			ends := map[string]identity.End{}
			if tc.why == endKeyStopped {
				ends[sid] = identity.End{Why: endKeyStopped, By: "system"}
			}
			assert.Equal(t, ends, w.ending.all())
		})
	}
}

func TestStillOpen(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		session store.NonHumanSession
		want    bool
	}{
		{"without limits", store.NonHumanSession{RenewedAtMs: 1}, true},
		{"a millisecond before its end", store.NonHumanSession{ExpiresAtMs: enteringNow + 1}, true},
		{"at its end", store.NonHumanSession{ExpiresAtMs: enteringNow}, false},
		{"renewed just in time", store.NonHumanSession{RenewedAtMs: enteringNow - 999, IdleTimeoutMs: 1000}, true},
		{"renewed a millisecond too late", store.NonHumanSession{RenewedAtMs: enteringNow - 1000, IdleTimeoutMs: 1000}, false},
		{"renewed in time and past its end", store.NonHumanSession{RenewedAtMs: enteringNow, IdleTimeoutMs: 1000, ExpiresAtMs: enteringNow}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, stillOpen(tc.session, enteringNow))
		})
	}
}

func TestUserAgentKept(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, agent, want string }{
		{"nothing", "", ""},
		{"a short one", enteringUserAgent, enteringUserAgent},
		{"as long as is kept", strings.Repeat("a", maxUserAgentBytes), strings.Repeat("a", maxUserAgentBytes)},
		{"one byte longer", strings.Repeat("a", maxUserAgentBytes+1), strings.Repeat("a", maxUserAgentBytes)},
		{"a character across the cut", strings.Repeat("a", maxUserAgentBytes-1) + "é", strings.Repeat("a", maxUserAgentBytes-1)},
		{"no text at all", "reports\xff/2\x00.1", "reports/2.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := userAgentKept(tc.agent)
			assert.Equal(t, tc.want, got)
			assert.True(t, utf8.ValidString(got))
		})
	}
}

func TestAt(t *testing.T) {
	t.Parallel()
	w, ctx := newEnteringWorld(t)
	s := w.scene(ctx, t)
	w.visits(ctx, t, s.acme, s.alice, enteringNow-enteringHour)
	at := func(t *testing.T, tenantID string, k enteringKey, humanID string) (entrance, error) {
		t.Helper()
		who := w.account(ctx, t, k.identityID)
		var read entrance
		err := w.db.InTx(ctx, func(ctx context.Context) error {
			var err error
			read, err = w.at(ctx, tenantID, who, humanID)
			return err
		})
		return read, err
	}

	t.Run("a person's", func(t *testing.T) {
		w.rules.kept[s.acme] = json.RawMessage(`{"max_key_age_seconds": 3600, "networks": ["192.0.2.0/24"], "owner_within_seconds": 60}`)
		got, err := at(t, s.acme, s.alices, s.alice)
		require.NoError(t, err)
		assert.Equal(t, entrance{
			rule:    identity.NonHumanRule{MaxKeyAgeSeconds: 3600, Networks: []string{"192.0.2.0/24"}, OwnerWithinSeconds: 60},
			project: identity.ProjectOf(ctx).Ways,
			standing: store.NonHumanStanding{
				TenantLive: true, PlaceStatus: identity.PlaceActive, PlaceRole: identity.RoleMember, PlaceDuties: []string{},
				HumanStatus: identity.PlaceActive, HumanRole: identity.RoleMember, HumanDuties: []string{},
				HumanEnteredAtMs: enteringNow - enteringHour,
			},
		}, got)
	})

	t.Run("a company's own", func(t *testing.T) {
		delete(w.rules.kept, s.acme)
		got, err := at(t, s.acme, s.acmes, s.bob)
		require.NoError(t, err)
		assert.Equal(t, entrance{
			project: identity.ProjectOf(ctx).Ways,
			standing: store.NonHumanStanding{
				TenantLive: true, PlaceStatus: identity.PlaceActive, PlaceRole: identity.RoleMember, PlaceDuties: []string{},
				HumanStatus: identity.PlaceActive, HumanRole: identity.RoleAdmin, HumanDuties: []string{identity.DutyNonHuman},
			},
		}, got)
	})

	t.Run("no such company", func(t *testing.T) {
		got, err := at(t, "nowhere", s.alices, s.alice)
		require.NoError(t, err)
		assert.Equal(t, entrance{project: identity.ProjectOf(ctx).Ways}, got)
	})

	t.Run("a rule nobody can read", func(t *testing.T) {
		w.rules.kept[s.acme] = json.RawMessage(`{"networks": 7}`)
		_, err := at(t, s.acme, s.alices, s.alice)
		require.Error(t, err)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused, "that is our fault, and not the program's")
	})
}

// enteringStands is an identity at a company's door, with all that mayEnter looks at.
type enteringStands struct {
	e        entrance
	who      store.NonHumanAccount
	key      identity.NonHumanKey
	tenantID string
	network  string
	nowMs    int64
}

func (d *enteringStands) reason() refusal.Reason {
	return mayEnter(d.e, d.who, d.key, d.tenantID, d.network, d.nowMs)
}

// newEnteringStands is a person's identity in Acme, or Acme's own, that nothing keeps out. The company asks nothing.
func newEnteringStands(companysOwn bool) *enteringStands {
	d := &enteringStands{
		e: entrance{standing: store.NonHumanStanding{
			TenantLive: true, PlaceStatus: identity.PlaceActive, PlaceRole: identity.RoleMember,
			HumanStatus: identity.PlaceActive, HumanRole: identity.RoleMember,
		}},
		who:      store.NonHumanAccount{ID: "reports", OwnerUserID: "alice"},
		key:      identity.NonHumanKey{ID: "key", FirstAddedAtMs: enteringNow - enteringHour},
		tenantID: "acme", network: enteringFrom, nowMs: enteringNow,
	}
	if companysOwn {
		d.who.OwnerUserID, d.who.OwnerTenantID = "", "acme"
		d.e.standing.HumanRole = identity.RoleAdmin
	}
	return d
}

func TestMayEnter(t *testing.T) {
	t.Parallel()

	type fault struct {
		name   string
		reason refusal.Reason
		do     func(d *enteringStands)
	}
	// In the order in which they are looked at.
	both := []fault{
		{"the company is suspended", refusal.TenantNotMember, func(d *enteringStands) { d.e.standing.TenantLive = false }},
		{"it has no place", refusal.TenantNotMember, func(d *enteringStands) { d.e.standing.PlaceStatus = "" }},
		{"its place is suspended", refusal.TenantNotMember, func(d *enteringStands) { d.e.standing.PlaceStatus = identity.PlaceSuspended }},
		{"its place ended", refusal.TenantNotMember, func(d *enteringStands) { d.e.standing.PlaceEndsAtMs = enteringNow }},
		{"another network", refusal.NonHumanNetwork, func(d *enteringStands) { d.e.rule.Networks = []string{"198.51.100.0/24"} }},
		{"an old key", refusal.NonHumanKeyOld, func(d *enteringStands) { d.e.rule.MaxKeyAgeSeconds = 60 }},
	}
	persons := slices.Concat(both, []fault{
		{"its owner is suspended there", refusal.NonHumanOwnerOut, func(d *enteringStands) {
			d.e.standing.HumanStatus = identity.PlaceSuspended
		}},
		{"its owner's place ended", refusal.NonHumanOwnerOut, func(d *enteringStands) { d.e.standing.HumanEndsAtMs = enteringNow }},
		{"its owner was not there lately", refusal.NonHumanOwnerAway, func(d *enteringStands) {
			d.e.rule.OwnerWithinSeconds, d.e.standing.HumanEnteredAtMs = 60, enteringNow-enteringHour
		}},
	})
	companys := slices.Concat([]fault{
		{"it is another company's own", refusal.TenantNotMember, func(d *enteringStands) { d.who.OwnerTenantID = "beta" }},
	}, both, []fault{
		{"the adder of its key is suspended there", refusal.NonHumanAdderOut, func(d *enteringStands) {
			d.e.standing.HumanStatus = identity.PlaceSuspended
		}},
	})

	for _, whose := range []struct {
		name        string
		companysOwn bool
		faults      []fault
	}{{"a person's", false, persons}, {"a company's own", true, companys}} {
		t.Run(whose.name, func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, newEnteringStands(whose.companysOwn).reason(), "a rule that asks nothing lets every member in")
			for i, first := range whose.faults {
				alone := newEnteringStands(whose.companysOwn)
				first.do(alone)
				assert.Equal(t, first.reason, alone.reason(), first.name)
				for _, later := range whose.faults[i+1:] {
					two := newEnteringStands(whose.companysOwn)
					later.do(two)
					first.do(two)
					assert.Equal(t, first.reason, two.reason(), "%s, and %s", first.name, later.name)
				}
			}
		})
	}

	for _, tc := range []struct {
		name        string
		companysOwn bool
		do          func(d *enteringStands)
		reason      refusal.Reason
	}{
		{"its place ends in a millisecond", false, func(d *enteringStands) { d.e.standing.PlaceEndsAtMs = enteringNow + 1 }, ""},
		{"its owner's place ends in a millisecond", false, func(d *enteringStands) { d.e.standing.HumanEndsAtMs = enteringNow + 1 }, ""},
		{"its owner was there just in time", false, func(d *enteringStands) {
			d.e.rule.OwnerWithinSeconds, d.e.standing.HumanEnteredAtMs = 60, enteringNow-enteringMinute
		}, ""},
		{"its owner was there a millisecond too long ago", false, func(d *enteringStands) {
			d.e.rule.OwnerWithinSeconds, d.e.standing.HumanEnteredAtMs = 60, enteringNow-enteringMinute-1
		}, refusal.NonHumanOwnerAway},
		{"its owner never had a place there", false, func(d *enteringStands) {
			d.e.standing.HumanStatus, d.e.standing.HumanRole = "", ""
		}, ""},
		{"its owner never had a place, where owners must be near", false, func(d *enteringStands) {
			d.e.standing.HumanStatus, d.e.standing.HumanRole = "", ""
			d.e.rule.OwnerWithinSeconds = 60
		}, refusal.NonHumanOwnerAway},
		{"its owner never had a place, where any day at all is near enough", false, func(d *enteringStands) {
			d.e.standing.HumanStatus, d.e.standing.HumanRole = "", ""
			d.e.rule.OwnerWithinSeconds = enteringNow
		}, refusal.NonHumanOwnerAway},
		{"a company's own, where owners must be near", true, func(d *enteringStands) { d.e.rule.OwnerWithinSeconds = 60 }, ""},
		{"a company's own in another company", true, func(d *enteringStands) { d.tenantID = "beta" }, refusal.TenantNotMember},
		{"from nowhere known, where any network does", false, func(d *enteringStands) { d.network = "" }, ""},
		{"from nowhere known, where only some do", false, func(d *enteringStands) {
			d.e.rule.Networks, d.network = []string{"192.0.2.0/24"}, ""
		}, refusal.NonHumanNetwork},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := newEnteringStands(tc.companysOwn)
			tc.do(d)
			assert.Equal(t, tc.reason, d.reason())
		})
	}
}

func TestMayEnterByAdder(t *testing.T) {
	t.Parallel()
	const gone = "gone"
	for _, tc := range []struct {
		name, becomes string
		in            bool
	}{
		{"an owner", "role = 'owner', duties = '{}'", true},
		{"an admin with every duty", "duties = '{}'", true},
		{"an admin with this duty", "duties = ARRAY['" + identity.DutyPeople + "', '" + identity.DutyNonHuman + "']", true},
		{"an admin with another duty", "duties = ARRAY['" + identity.DutyPeople + "']", false},
		{"a member", "role = 'member', duties = '{}'", false},
		{"suspended", "status = 'suspended'", false},
		{"paused", "status = 'paused', paused_reason = '" + identity.PausedEnded + "'", false},
		{"a place that ended", "ends_at_ms = 1", false},
		{"no place", gone, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newEnteringWorld(t)
			s := w.scene(ctx, t)
			next := w.rotates(ctx, t, s.acmes)
			if tc.becomes == gone {
				require.NoError(t, w.outOf(ctx, s.acme, s.bob))
			} else {
				w.becomes(ctx, t, s.acme, s.bob, tc.becomes)
			}

			for name, k := range map[string]enteringKey{"the key they added": s.acmes, "the one it was rotated to": next} {
				err := w.tries(ctx, t, k, s.acme)
				if tc.in {
					assert.NoError(t, err, name)
					continue
				}
				assert.Equal(t, refusal.NonHumanAdderOut, enteringReason(err), name)
			}
		})
	}
}

// TestMayEnterByAdderOfNoUse: whoever added a key keeps their place while their account is out of use, and the key opens
// nothing for as long.
func TestMayEnterByAdderOfNoUse(t *testing.T) {
	t.Parallel()
	w, ctx := newEnteringWorld(t)
	s := w.scene(ctx, t)
	next := w.rotates(ctx, t, s.acmes)
	keys := map[string]enteringKey{"the key they added": s.acmes, "the one it was rotated to": next}
	status := func(to string) {
		w.exec(ctx, t, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, s.bob, to)
	}
	for _, out := range []string{identity.StatusDeactivated, identity.StatusSuspended, identity.StatusPendingDeletion} {
		status(out)
		for name, k := range keys {
			assert.Equal(t, refusal.NonHumanAdderOut, enteringReason(w.tries(ctx, t, k, s.acme)), "%s, %s", name, out)
		}
		status(identity.StatusActive)
		for name, k := range keys {
			assert.NoError(t, w.tries(ctx, t, k, s.acme), "%s, back after %s", name, out)
		}
	}
}

func TestTooOld(t *testing.T) {
	t.Parallel()
	const second = int64(1000)
	for _, tc := range []struct {
		name              string
		rule, project     int64 // the longest a key may be in use, in seconds
		ageMs             int64
		persons, companys bool // whether it is too old, by whose the identity is
	}{
		{"no limit", 0, 0, 4000 * enteringDay, false, false},
		{"as old as the company takes", 60, 0, 60 * second, false, false},
		{"a millisecond older", 60, 0, 60*second + 1, true, true},
		{"as old as the project takes a company's own", 0, 60, 60 * second, false, false},
		{"a millisecond older than that", 0, 60, 60*second + 1, false, true},
		{"the company's is shorter", 60, 90, 60*second + 1, true, true},
		{"the project's is shorter", 90, 60, 60*second + 1, false, true},
		{"older than both", 90, 60, 90*second + 1, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := entrance{
				rule:    identity.NonHumanRule{MaxKeyAgeSeconds: tc.rule},
				project: identity.ProjectWays{NonHumanKeyMaxAgeSeconds: tc.project},
			}
			// It was rotated a moment ago, and that does not make it young.
			key := identity.NonHumanKey{FirstAddedAtMs: enteringNow - tc.ageMs, CreatedAtMs: enteringNow}
			assert.Equal(t, tc.persons, tooOld(key, e, false, enteringNow), "a person's")
			assert.Equal(t, tc.companys, tooOld(key, e, true, enteringNow), "a company's own")
		})
	}
}

func TestStandsForKeys(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, status, role string
		duties             []string
		endsAtMs           int64
		want               bool
	}{
		{"an owner", identity.PlaceActive, identity.RoleOwner, nil, 0, true},
		{"an admin with no duty named", identity.PlaceActive, identity.RoleAdmin, []string{}, 0, true},
		{"an admin with this duty", identity.PlaceActive, identity.RoleAdmin, []string{identity.DutyNonHuman}, 0, true},
		{"an admin with this duty and another", identity.PlaceActive, identity.RoleAdmin, []string{identity.DutySecurity, identity.DutyNonHuman}, 0, true},
		{"an admin with another duty", identity.PlaceActive, identity.RoleAdmin, []string{identity.DutySecurity}, 0, false},
		{"a member", identity.PlaceActive, identity.RoleMember, nil, 0, false},
		{"a member with this duty left over", identity.PlaceActive, identity.RoleMember, []string{identity.DutyNonHuman}, 0, false},
		{"a guest", identity.PlaceActive, identity.RoleGuest, nil, 0, false},
		{"a suspended owner", identity.PlaceSuspended, identity.RoleOwner, nil, 0, false},
		{"a paused owner", identity.PlacePaused, identity.RoleOwner, nil, 0, false},
		{"an owner for a millisecond more", identity.PlaceActive, identity.RoleOwner, nil, enteringNow + 1, true},
		{"an owner until a millisecond ago", identity.PlaceActive, identity.RoleOwner, nil, enteringNow - 1, false},
		{"nobody", "", "", nil, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, standsForKeys(store.NonHumanStanding{
				HumanStatus: tc.status, HumanRole: tc.role, HumanDuties: tc.duties, HumanEndsAtMs: tc.endsAtMs,
			}, enteringNow))
			assert.False(t, standsForKeys(store.NonHumanStanding{
				HumanStatus: tc.status, HumanRole: tc.role, HumanDuties: tc.duties, HumanEndsAtMs: tc.endsAtMs, HumanOff: true,
			}, enteringNow), "with an account that is out of use")
		})
	}
}

func TestToken(t *testing.T) {
	t.Parallel()
	duties := []string{identity.DutyPeople}
	for _, tc := range []struct {
		name                string
		role, placeRole     string
		adminRoles          bool
		tenantID            string
		tenantTokensSeconds int64
		claims              identity.Claims
		lastsSeconds        int64
	}{
		{
			"in no company", identity.RoleMember, "", true, "", 300,
			identity.Claims{Kind: identity.ClaimNonHuman},
			600,
		},
		{
			"in a company", identity.RoleMember, identity.RoleMember, true, "acme", 300,
			identity.Claims{Kind: identity.ClaimNonHuman, Tenant: "acme", TenantRole: identity.RoleMember},
			300,
		},
		{
			"in a company whose tokens last longer", identity.RoleMember, identity.RoleMember, true, "acme", 900,
			identity.Claims{Kind: identity.ClaimNonHuman, Tenant: "acme", TenantRole: identity.RoleMember},
			600,
		},
		{
			"an admin of the project, in no company", identity.RoleAdmin, "", true, "", 300,
			identity.Claims{Kind: identity.ClaimNonHuman, Role: identity.RoleAdmin},
			600,
		},
		{
			"an admin of the project and of the company", identity.RoleAdmin, identity.RoleAdmin, true, "acme", 300,
			identity.Claims{Kind: identity.ClaimNonHuman, Role: identity.RoleAdmin, Tenant: "acme", TenantRole: identity.RoleAdmin, TenantDuties: duties},
			300,
		},
		{
			"an owner of the company", identity.RoleMember, identity.RoleOwner, true, "acme", 300,
			identity.Claims{Kind: identity.ClaimNonHuman, Tenant: "acme", TenantRole: identity.RoleAdmin, TenantDuties: duties},
			300,
		},
		{
			"an owner of the company, while the project lets none", identity.RoleMember, identity.RoleOwner, false, "acme", 300,
			identity.Claims{Kind: identity.ClaimNonHuman, Tenant: "acme", TenantRole: identity.RoleMember},
			300,
		},
		{
			"an admin of both, while the project lets none", identity.RoleAdmin, identity.RoleAdmin, false, "acme", 300,
			identity.Claims{Kind: identity.ClaimNonHuman, Tenant: "acme", TenantRole: identity.RoleMember},
			300,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tokens := &enteringTokens{}
			s := &Service{d: Deps{Tokens: tokens}}
			a := accepted{
				policy: Policy{TokenLastsSeconds: 600, AdminRoles: tc.adminRoles},
				who:    store.NonHumanAccount{ID: "reports", Role: tc.role, OwnerUserID: "alice"},
			}
			a.entrance.project.Times.TenantTokenSeconds = tc.tenantTokensSeconds
			a.entrance.standing.PlaceRole, a.entrance.standing.PlaceDuties = tc.placeRole, duties
			session := store.NonHumanSession{SID: "a session", TenantID: tc.tenantID, CreatedAtMs: enteringNow + 999}

			got, err := s.token(t.Context(), a, session)
			require.NoError(t, err)
			assert.Equal(t, Token{AccessToken: "a token of a session", LastsSeconds: tc.lastsSeconds, Session: session}, got)
			tc.claims.AuthTime = enteringNow / 1000
			signed := tokens.last(t)
			assert.Equal(t, enteringSigned{userID: "reports", sid: "a session", claims: tc.claims, lastsSeconds: tc.lastsSeconds}, signed)
			assert.NotContains(t, fmt.Sprintf("%+v", signed), "alice", "nothing in it says whose the identity is")
		})
	}
}
