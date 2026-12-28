package nonhuman

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

// enteringTries is an attempt to be let in to the company an assertion names, as a sign-in is.
func enteringTries() attempt {
	return attempt{
		typ:  jwt.NonHumanIdentityAssertionType,
		step: audit.EventNonHumanIdentitySignedIn,
		tenant: func(_ context.Context, claims *jwt.NonHumanIdentityAssertion, _ store.NonHumanAccount) (string, error) {
			return claims.Tenant, nil
		},
	}
}

// enteringDoor lets in whom the company's door lets in, and writes nothing.
func enteringDoor(ctx context.Context, a accepted) (refusal.Reason, error) {
	return shutOut(a, identity.CallerOf(ctx).Network), nil
}

func TestSigned(t *testing.T) {
	t.Parallel()

	t.Run("an assertion that holds", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		claims := w.says(ctx, t, s.alices, enteringInto(s.acme))
		var got []accepted
		require.NoError(t, w.signed(ctx, enteringSigns(t, s.alices, claims), enteringTries(),
			func(_ context.Context, a accepted) (refusal.Reason, error) {
				got = append(got, a)
				return "", nil
			}))

		require.Len(t, got, 1)
		assert.Equal(t, w.policies.Policy, got[0].policy)
		assert.Equal(t, claims, got[0].claims)
		assert.Equal(t, s.alices.identityID, got[0].who.ID)
		assert.Equal(t, s.alices.id, got[0].key.ID)
		assert.Equal(t, s.acme, got[0].tenantID)
		assert.Equal(t, identity.PlaceActive, got[0].entrance.standing.PlaceStatus)
		assert.Equal(t, enteringNow, got[0].atMs)

		assert.Equal(t, enteringNow, w.kept(ctx, t, s.alices.id).LastUsedAtMs)
		who := w.account(ctx, t, s.alices.identityID)
		assert.Equal(t, enteringNow, who.LastActiveAtMs)
		assert.Zero(t, who.LastRotatedAtMs)
		assert.Empty(t, w.refusals(ctx, t))
	})

	t.Run("switched off", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.alices)
		w.policies.On = false

		var refused *identity.Refusal
		require.ErrorAs(t, w.signed(ctx, compact, enteringTries(), enteringDoor), &refused)
		assert.Equal(t, refusal.NonHumanOff, refused.Reason)
		assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
		assert.Empty(t, w.refusals(ctx, t))

		w.policies.On = true
		assert.NoError(t, w.signed(ctx, compact, enteringTries(), enteringDoor), "it was not used while all was off")
	})

	for _, tc := range []struct {
		name   string
		reason refusal.Reason
		nobody bool // It cannot be said whose assertion it is.
		says   func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string
	}{
		{"no assertion at all", refusal.Malformed, true, func(context.Context, *testing.T, *enteringWorld, enteringScene) string {
			return "not a token"
		}},
		{"a key nobody holds", refusal.KeyUnknown, true, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			return w.assertion(ctx, t, newEnteringKey(t, s.alices.identityID, "eddsa"))
		}},
		{"signed by another key", refusal.AssertionInvalid, false, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			return enteringSigns(t, newEnteringKey(t, s.alices.identityID, "eddsa"), w.says(ctx, t, s.alices))
		}},
		{"a revoked key", refusal.KeyStopped, false, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			require.NoError(t, w.revokes(ctx, s.alices))
			return w.assertion(ctx, t, s.alices)
		}},
		{"past its end", refusal.OutsideWindow, false, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			compact := w.assertion(ctx, t, s.alices)
			w.passes(enteringMinute)
			return compact
		}},
		{"a suspended identity", refusal.IdentityInactive, false, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			w.suspended(ctx, t, s.alices.identityID)
			return w.assertion(ctx, t, s.alices)
		}},
		{"from a network the identity is not kept to", refusal.NetworkNotAllowed, false, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			require.NoError(t, w.d.Accounts.SetNetworks(ctx, identity.ProjectOf(ctx).ID, s.alices.identityID, []string{"198.51.100.0/24"}))
			return w.assertion(ctx, t, s.alices)
		}},
		{"used before", refusal.Replayed, false, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			compact := w.assertion(ctx, t, s.alices)
			require.NoError(t, w.signed(ctx, compact, enteringTries(), enteringDoor))
			return compact
		}},
		{"what it asks for is refused", refusal.TenantNotMember, false, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			return w.assertion(ctx, t, s.alices, enteringInto(w.company(ctx, t, "Gamma")))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newEnteringWorld(t)
			s := w.scene(ctx, t)
			compact := tc.says(ctx, t, w, s)

			err := w.signed(ctx, compact, enteringTries(), enteringDoor)
			assert.Equal(t, identity.Refuse(connect.CodeUnauthenticated, tc.reason, "non-human identity assertion refused"), err)

			line := enteringLine{
				actor: s.alices.identityID, target: s.alices.identityID, network: enteringFrom, agent: enteringUserAgent,
				details: map[string]any{"reason": string(tc.reason), "operation": string(audit.EventNonHumanIdentitySignedIn)},
			}
			if tc.nobody {
				line.actor, line.target = "", ""
			}
			assert.Equal(t, []enteringLine{line}, w.lines(ctx, t, audit.EventNonHumanIdentitySignInRefused))
		})
	}

	t.Run("a line has no part of the assertion", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		claims := w.says(ctx, t, s.alices)
		compact := enteringSigns(t, s.alices, claims)
		require.NoError(t, w.signed(ctx, compact, enteringTries(), enteringDoor))
		require.Error(t, w.signed(ctx, compact, enteringTries(), enteringDoor))

		var kept string
		require.NoError(t, w.db.QueryRow(ctx, `SELECT string_agg(a::text, ' ') FROM audit_events a WHERE project_id = $1`,
			identity.ProjectOf(ctx).ID).Scan(&kept))
		for _, part := range append(strings.Split(compact, "."), claims.JWTID) {
			assert.NotContains(t, kept, part)
		}
	})

	t.Run("a forgery does not use it up", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		claims := w.says(ctx, t, s.alices)
		forger := s.alices
		forger.private = s.acmes.private
		require.Error(t, w.signed(ctx, enteringSigns(t, forger, claims), enteringTries(), enteringDoor))
		assert.NoError(t, w.signed(ctx, enteringSigns(t, s.alices, claims), enteringTries(), enteringDoor))
	})

	t.Run("used twice at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.alices)
		var ran atomic.Int32
		uses := func() error {
			return w.signed(ctx, compact, enteringTries(), func(context.Context, accepted) (refusal.Reason, error) {
				ran.Add(1)
				return "", nil
			})
		}
		errs := enteringAtOnce(uses, uses)
		assert.ElementsMatch(t, []refusal.Reason{"", refusal.Replayed}, []refusal.Reason{enteringReason(errs[0]), enteringReason(errs[1])})
		assert.EqualValues(t, 1, ran.Load())
	})

	t.Run("past the limit", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.limiter.most = 1
		require.NoError(t, w.signed(ctx, w.assertion(ctx, t, s.alices), enteringTries(), enteringDoor))

		tooMany := w.assertion(ctx, t, s.alices)
		enteringRefused(t, w.signed(ctx, tooMany, enteringTries(), enteringDoor), refusal.RateLimited)
		enteringRefused(t, w.signed(ctx, tooMany, enteringTries(), enteringDoor), refusal.Replayed)
		assert.ElementsMatch(t, []refusal.Reason{refusal.RateLimited, refusal.Replayed}, w.refusals(ctx, t))

		assert.NoError(t, w.signed(ctx, w.assertion(ctx, t, s.acmes, enteringInto(s.acme)), enteringTries(), enteringDoor),
			"each identity has tries of its own")
	})

	t.Run("one used before does not count toward the limit", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.limiter.most = 2
		compact := w.assertion(ctx, t, s.alices)
		require.NoError(t, w.signed(ctx, compact, enteringTries(), enteringDoor))
		for range 5 {
			enteringRefused(t, w.signed(ctx, compact, enteringTries(), enteringDoor), refusal.Replayed)
		}
		assert.Equal(t, 1, w.limiter.counted(ctx, s.alices.identityID))
		assert.NoError(t, w.signed(ctx, w.assertion(ctx, t, s.alices), enteringTries(), enteringDoor))
	})

	t.Run("a fault leaves it unused", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.alices)
		fault := errors.New("the disk is full")
		require.ErrorIs(t, w.signed(ctx, compact, enteringTries(), func(context.Context, accepted) (refusal.Reason, error) {
			return "", fault
		}), fault)
		assert.Zero(t, w.kept(ctx, t, s.alices.id).LastUsedAtMs)
		assert.Empty(t, w.refusals(ctx, t))
		assert.NoError(t, w.signed(ctx, compact, enteringTries(), enteringDoor))
	})

	t.Run("its key is revoked while it waits", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.alices)
		err := w.meanwhile(ctx, t,
			func(ctx context.Context) error { return w.revokes(ctx, s.alices) },
			func(ctx context.Context) error { return w.signed(ctx, compact, enteringTries(), enteringDoor) })
		enteringRefused(t, err, refusal.KeyStopped)
	})

	t.Run("an admin leaves first", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.acmes, enteringInto(s.acme))
		err := w.meanwhile(ctx, t,
			func(ctx context.Context) error { return w.leaves(ctx, s.acme, s.bob) },
			func(ctx context.Context) error {
				_, err := w.SignIn(ctx, compact)
				return err
			})
		enteringRefused(t, err, refusal.KeyStopped)
		assert.Zero(t, w.open(ctx, t, s.acmes.identityID))
	})

	t.Run("an admin leaves right after", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.acmes, enteringInto(s.acme))
		require.NoError(t, w.meanwhile(ctx, t,
			func(ctx context.Context) error {
				_, err := w.SignIn(ctx, compact)
				return err
			},
			func(ctx context.Context) error { return w.leaves(ctx, s.acme, s.bob) }))
		assert.Equal(t, RevokedLeft, w.kept(ctx, t, s.acmes.id).RevocationReason)
		assert.Zero(t, w.open(ctx, t, s.acmes.identityID))
	})

	t.Run("an admin leaves at that moment", func(t *testing.T) {
		t.Parallel()
		for range 5 {
			w, ctx := newEnteringWorld(t, enteringPool)
			s := w.scene(ctx, t)
			compact := w.assertion(ctx, t, s.acmes, enteringInto(s.acme))
			errs := enteringAtOnce(
				func() error {
					_, err := w.SignIn(ctx, compact)
					return err
				},
				func() error { return w.leaves(ctx, s.acme, s.bob) })
			assert.Contains(t, []refusal.Reason{"", refusal.KeyStopped}, enteringReason(errs[0]))
			require.NoError(t, errs[1])
			assert.Zero(t, w.open(ctx, t, s.acmes.identityID))
		}
	})

	t.Run("whose list the line of a refusal is in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.rules.kept[s.acme] = json.RawMessage(`{"networks": ["198.51.100.0/24"]}`)
		enteringRefused(t, w.signed(ctx, w.assertion(ctx, t, s.alices, enteringInto(s.acme)), enteringTries(), enteringDoor), refusal.NonHumanNetwork)
		enteringRefused(t, w.signed(ctx, w.assertion(ctx, t, s.acmes, enteringInto(s.beta)), enteringTries(), enteringDoor), refusal.TenantNotMember)

		lists := map[string]string{}
		for _, line := range w.lines(ctx, t, audit.EventNonHumanIdentitySignInRefused) {
			lists[line.actor] = line.tenantID
		}
		assert.Equal(t, map[string]string{s.alices.identityID: s.acme, s.acmes.identityID: ""}, lists,
			"a stranger's program writes nothing into a company's list")
	})
}

// enteringHeaded is an assertion under another header, signed again with the key.
func enteringHeaded(t *testing.T, k enteringKey, compact, header string) string {
	t.Helper()
	input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + strings.Split(compact, ".")[1]
	signature, err := k.private.Sign(rand.Reader, []byte(input), crypto.Hash(0))
	require.NoError(t, err)
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestVerified(t *testing.T) {
	t.Parallel()
	w, ctx := newEnteringWorld(t)
	s := w.scene(ctx, t)
	projectID := identity.ProjectOf(ctx).ID
	const signIn, rotation = jwt.NonHumanIdentityAssertionType, jwt.NonHumanIdentityRotationType

	for _, algorithm := range []string{"es256", "eddsa"} {
		t.Run(algorithm, func(t *testing.T) {
			id := w.machine(ctx, t, algorithm, enteringOf(s.alice))
			k := w.holds(ctx, t, newEnteringKey(t, id, algorithm), s.alice)
			said := w.says(ctx, t, k, enteringInto(s.acme))
			claims, key, reason, err := w.verified(ctx, enteringSigns(t, k, said), signIn)
			require.NoError(t, err)
			assert.Empty(t, reason)
			assert.Equal(t, said, claims)
			assert.Equal(t, w.kept(ctx, t, k.id), key)
		})
	}

	stranger := newEnteringKey(t, s.alices.identityID, "eddsa")
	right := w.assertion(ctx, t, s.alices)
	of := func(change func(*jwt.NonHumanIdentityAssertion)) string { return w.assertion(ctx, t, s.alices, change) }
	head := func(algorithm string) string {
		return enteringHeaded(t, s.alices, right, `{`+algorithm+`"kid":"`+s.alices.id+`","typ":"`+signIn+`"}`)
	}
	for _, tc := range []struct {
		name, compact, typ string
		reason             refusal.Reason
	}{
		{"nothing", "", signIn, refusal.Malformed},
		{"not a token", "not a token", signIn, refusal.Malformed},
		{"longer than a minute", of(func(a *jwt.NonHumanIdentityAssertion) { a.ExpiresAt++ }), signIn, refusal.Malformed},
		{"the header names no algorithm", head(``), signIn, refusal.Malformed},
		{"the header names the algorithm none", head(`"alg":"none",`), signIn, refusal.Malformed},
		{"a zero byte in the key's id", of(func(a *jwt.NonHumanIdentityAssertion) { a.KeyID += "\x00" }), signIn, refusal.Malformed},
		{"a zero byte in the identity's id", of(func(a *jwt.NonHumanIdentityAssertion) {
			a.Issuer += "\x00"
			a.Subject = a.Issuer
		}), signIn, refusal.Malformed},
		{"a zero byte in the company's id", of(enteringInto("\x00")), signIn, refusal.Malformed},
		{"a zero byte in the session's id", of(enteringAgain("\x00")), signIn, refusal.Malformed},
		{"a key nobody holds", w.assertion(ctx, t, stranger), signIn, refusal.KeyUnknown},
		{"a key of another identity", of(func(a *jwt.NonHumanIdentityAssertion) {
			a.Issuer, a.Subject = s.acmes.identityID, s.acmes.identityID
		}), signIn, refusal.KeyUnknown},
		{"signed by another key", enteringSigns(t, stranger, w.says(ctx, t, s.alices)), signIn, refusal.AssertionInvalid},
		{"the header names another algorithm", head(`"alg":"ES256",`), signIn, refusal.AssertionInvalid},
		{"for another project", of(func(a *jwt.NonHumanIdentityAssertion) {
			a.Audience = jwt.NonHumanIdentityAudience(enteringIssuer, projectID+"-other")
		}), signIn, refusal.AssertionInvalid},
		{"for another server", of(func(a *jwt.NonHumanIdentityAssertion) {
			a.Audience = jwt.NonHumanIdentityAudience("https://id.other.example", projectID)
		}), signIn, refusal.AssertionInvalid},
		{"a rotation where a sign-in is asked for", of(enteringNext(stranger)), signIn, refusal.AssertionInvalid},
		{"a sign-in where a rotation is asked for", right, rotation, refusal.AssertionInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims, key, reason, err := w.verified(ctx, tc.compact, tc.typ)
			require.NoError(t, err)
			assert.Equal(t, tc.reason, reason)
			assert.Nil(t, claims)
			if tc.reason == refusal.AssertionInvalid {
				assert.Equal(t, s.alices.id, key.ID, "a refusal can say whose key was named")
			} else {
				assert.Zero(t, key)
			}
		})
	}

	t.Run("in another project", func(t *testing.T) {
		elsewhere := storetest.Project(t, w.db)
		claims, key, reason, err := w.verified(elsewhere, w.assertion(elsewhere, t, s.alices), signIn)
		require.NoError(t, err)
		assert.Equal(t, refusal.KeyUnknown, reason)
		assert.Nil(t, claims)
		assert.Zero(t, key)
	})
}

// enteringHeld is an assertion of which the signature held, and what is locked for it.
type enteringHeld struct {
	who     *store.NonHumanAccount
	key     *identity.NonHumanKey
	claims  *jwt.NonHumanIdentityAssertion
	network string
	nowMs   int64
}

func newEnteringHeld() *enteringHeld {
	return &enteringHeld{
		who:     &store.NonHumanAccount{ID: "reports", Kind: identity.UserKindNonHuman, Status: identity.StatusActive},
		key:     &identity.NonHumanKey{ID: "key", ExpiresAtMs: enteringNow + enteringDay},
		claims:  &jwt.NonHumanIdentityAssertion{IssuedAt: enteringNow / 1000, ExpiresAt: enteringNow/1000 + 60},
		network: enteringFrom,
		nowMs:   enteringNow,
	}
}

func (h *enteringHeld) reason() refusal.Reason {
	return stillHolds(h.who, h.key, h.claims, h.network, h.nowMs)
}

func TestStillHolds(t *testing.T) {
	t.Parallel()
	assert.Empty(t, newEnteringHeld().reason())

	// In the order in which they are looked at.
	faults := []struct {
		name   string
		reason refusal.Reason
		do     func(h *enteringHeld)
	}{
		{"the identity is gone", refusal.KeyUnknown, func(h *enteringHeld) { h.who = nil }},
		{"it is a person", refusal.KeyUnknown, func(h *enteringHeld) { h.who.Kind = identity.UserKindHuman }},
		{"the key is gone", refusal.KeyStopped, func(h *enteringHeld) { h.key = nil }},
		{"the key was revoked", refusal.KeyStopped, func(h *enteringHeld) { h.key.RevokedAtMs = enteringNow }},
		{"the key ran out", refusal.KeyStopped, func(h *enteringHeld) { h.key.ExpiresAtMs = enteringNow }},
		{"its time has not come", refusal.OutsideWindow, func(h *enteringHeld) { h.claims.IssuedAt += 11 }},
		{"its time is over", refusal.OutsideWindow, func(h *enteringHeld) { h.claims.ExpiresAt = enteringNow / 1000 }},
		{"the identity is suspended", refusal.IdentityInactive, func(h *enteringHeld) { h.who.Status = identity.StatusDeactivated }},
		{"another network", refusal.NetworkNotAllowed, func(h *enteringHeld) {
			h.who.AllowedNetworks = json.RawMessage(`["198.51.100.0/24"]`)
		}},
	}
	for i, first := range faults {
		t.Run(first.name, func(t *testing.T) {
			t.Parallel()
			alone := newEnteringHeld()
			first.do(alone)
			assert.Equal(t, first.reason, alone.reason())
			for _, later := range faults[i+1:] {
				both := newEnteringHeld()
				later.do(both)
				first.do(both)
				assert.Equal(t, first.reason, both.reason(), "together with: %s", later.name)
			}
		})
	}

	for _, tc := range []struct {
		name                       string
		issuedAt, notBefore, endAt int64 // in seconds from enteringNow
		atMs                       int64 // from enteringNow
		reason                     refusal.Reason
	}{
		{"ten seconds before it was issued", 10, 0, 60, 0, ""},
		{"a millisecond earlier", 10, 0, 60, -1, refusal.OutsideWindow},
		{"ten seconds before it may be used", 0, 10, 60, 0, ""},
		{"a millisecond earlier than that", 0, 10, 60, -1, refusal.OutsideWindow},
		{"a millisecond before its end", -60, 0, 0, -1, ""},
		{"at its end", -60, 0, 0, 0, refusal.OutsideWindow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newEnteringHeld()
			h.claims.IssuedAt = enteringNow/1000 + tc.issuedAt
			h.claims.ExpiresAt = enteringNow/1000 + tc.endAt
			if tc.notBefore != 0 {
				h.claims.NotBefore = enteringNow/1000 + tc.notBefore
			}
			h.nowMs += tc.atMs
			assert.Equal(t, tc.reason, h.reason())
		})
	}

	for _, tc := range []struct {
		name, networks, from string
		reason               refusal.Reason
	}{
		{"kept to no network", ``, enteringFrom, ""},
		{"kept to an empty list", `[]`, enteringFrom, ""},
		{"kept to no network, from nowhere known", ``, "", ""},
		{"from one of its networks", `["198.51.100.0/24", "192.0.2.0/24"]`, enteringFrom, ""},
		{"from nowhere known", `["192.0.2.0/24"]`, "", refusal.NetworkNotAllowed},
		{"networks nobody can read", `"192.0.2.0/24"`, enteringFrom, refusal.NetworkNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newEnteringHeld()
			h.who.AllowedNetworks, h.network = json.RawMessage(tc.networks), tc.from
			assert.Equal(t, tc.reason, h.reason())
		})
	}
}

func TestAnswer(t *testing.T) {
	t.Parallel()
	for reason, code := range map[refusal.Reason]connect.Code{
		refusal.RateLimited:     connect.CodeResourceExhausted,
		refusal.SelfRotationOff: connect.CodeFailedPrecondition,
		refusal.RotatedRecently: connect.CodeFailedPrecondition,
		refusal.KeyLimit:        connect.CodeFailedPrecondition,
		refusal.KeyExists:       connect.CodeAlreadyExists,
		refusal.NewKeyInvalid:   connect.CodeInvalidArgument,
	} {
		t.Run(string(reason), func(t *testing.T) {
			t.Parallel()
			got := answer(reason)
			assert.Equal(t, code, got.Code)
			assert.Equal(t, reason, got.Reason)
			assert.NotEqual(t, answer(refusal.Malformed).Say, got.Say, "it says what is wrong")
		})
	}
	// A program that was told to stop by a word finds that word in what it is told.
	assert.Contains(t, answer(refusal.SelfRotationOff).Say, "self_rotation_off")
	assert.Contains(t, answer(refusal.RotatedRecently).Say, "rotated_recently")

	for _, reason := range []refusal.Reason{
		refusal.Malformed, refusal.KeyUnknown, refusal.AssertionInvalid, refusal.KeyStopped, refusal.OutsideWindow,
		refusal.IdentityInactive, refusal.NetworkNotAllowed, refusal.Replayed, refusal.SessionClaim, refusal.SessionEnded,
		refusal.TenantNotMember, refusal.NonHumanCompanyMissing, refusal.NonHumanNetwork, refusal.NonHumanKeyOld,
		refusal.NonHumanAdderOut, refusal.NonHumanOwnerOut, refusal.NonHumanOwnerAway, "a reason nobody knows",
	} {
		t.Run(string(reason), func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, identity.Refuse(connect.CodeUnauthenticated, reason, "non-human identity assertion refused"), answer(reason))
		})
	}
}
