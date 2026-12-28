package nonhuman

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

func TestRotate(t *testing.T) {
	t.Parallel()

	t.Run("the next key works at once, and the old one a while longer", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		sid := w.enters(ctx, t, s.alices, s.acme)
		before := w.kept(ctx, t, s.alices.id)

		second := newEnteringKey(t, s.alices.identityID, "es256")
		next, previous, err := w.Rotate(ctx, w.assertion(ctx, t, s.alices, enteringNext(second)))
		require.NoError(t, err)
		second.id = next.ID

		assert.NotEmpty(t, next.ID)
		assert.NotEqual(t, s.alices.id, next.ID)
		assert.Equal(t, identity.NonHumanKey{
			ProjectID: identity.ProjectOf(ctx).ID, ID: next.ID, IdentityID: s.alices.identityID, Name: "next", Algorithm: "es256",
			PublicKey: second.public, CreatedBy: s.alices.identityID, FirstAddedBy: s.alice, FirstAddedAtMs: before.FirstAddedAtMs,
			CreatedAtMs: enteringNow, ExpiresAtMs: enteringNow + 365*enteringDay,
		}, next)
		assert.Equal(t, next, w.kept(ctx, t, next.ID))
		assert.Equal(t, s.alices.id, previous.ID)
		assert.Equal(t, enteringNow+enteringHour, previous.ExpiresAtMs)
		assert.Equal(t, w.kept(ctx, t, s.alices.id), previous, "the answer is what is kept, with the use it was put to just now")
		who := w.account(ctx, t, s.alices.identityID)
		assert.Equal(t, enteringNow, who.LastRotatedAtMs)
		assert.Equal(t, enteringNow, who.LastActiveAtMs)

		assert.Equal(t, []enteringLine{{
			actor: s.alices.identityID, target: s.alices.identityID, success: true, network: enteringFrom, agent: enteringUserAgent,
			details: map[string]any{
				"owner_user_id": s.alice, "key_id": next.ID, "fingerprint": Fingerprint(second.public),
				"previous_key_id": s.alices.id, "previous_expires_at_ms": float64(enteringNow + enteringHour),
			},
		}}, w.lines(ctx, t, audit.EventNonHumanIdentityKeyRotated))
		assert.Equal(t, []identity.Told{{
			ProjectID: identity.ProjectOf(ctx).ID, EventID: next.ID, UserID: s.alice,
			Fields: map[string]string{"what": keyAdded, "which": "reports: next"},
		}}, w.teller.ofKeys())

		require.NoError(t, w.tries(ctx, t, second, s.acme))
		w.passes(enteringHour - 1)
		require.NoError(t, w.tries(ctx, t, s.alices, s.acme))
		w.passes(1)
		enteringRefused(t, w.tries(ctx, t, s.alices, s.acme), refusal.KeyStopped)
		require.NoError(t, w.tries(ctx, t, second, s.acme))
		assert.NoError(t, w.renews(ctx, t, second, sid), "a session that was open goes on")
	})

	t.Run("a rotated key is no younger, and stands with the same person", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		first := w.kept(ctx, t, s.acmes.id)
		second := w.rotates(ctx, t, s.acmes)
		w.passes(enteringDay)
		third := w.rotates(ctx, t, second)

		for _, k := range []enteringKey{second, third} {
			got := w.kept(ctx, t, k.id)
			assert.Equal(t, s.bob, got.FirstAddedBy)
			assert.Equal(t, first.FirstAddedAtMs, got.FirstAddedAtMs)
			assert.Equal(t, s.acmes.identityID, got.CreatedBy)
		}
		told := w.teller.ofKeys()
		require.Len(t, told, 2)
		assert.Equal(t, identity.Told{
			ProjectID: identity.ProjectOf(ctx).ID, EventID: third.id, TenantID: s.acme,
			Fields: map[string]string{"what": keyAdded, "which": "backup: next"},
		}, told[1])
	})

	for _, tc := range []struct {
		name    string
		rule    string
		project int64 // the longest it takes a company's own key, in seconds
		longest int64 // the longest it lets any key last
		persons int64 // when a person's next key ends, from now
		acmes   int64 // when that of a company's own does. Its first day was an hour ago.
	}{
		{"nothing but the longest of all", ``, 0, 30 * enteringDay, 30 * enteringDay, 30 * enteringDay},
		{"the company takes keys of two days", `{"max_key_age_seconds": 172800}`, 0, 30 * enteringDay, 30 * enteringDay, 47 * enteringHour},
		{"the project takes keys of two days", ``, 172800, 30 * enteringDay, 30 * enteringDay, 47 * enteringHour},
		{"the longest of all is shorter", `{"max_key_age_seconds": 172800}`, 0, enteringDay, enteringDay, enteringDay},
	} {
		t.Run("the end of the next key: "+tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newEnteringWorld(t)
			project := identity.ProjectOf(ctx)
			project.Ways.NonHumanKeyMaxAgeSeconds = tc.project
			ctx = identity.WithProject(ctx, project)
			s := w.scene(ctx, t)
			w.rules.kept[s.acme] = json.RawMessage(tc.rule)
			w.policies.KeyLongestMs = tc.longest

			assert.Equal(t, enteringNow+tc.persons, w.kept(ctx, t, w.rotates(ctx, t, s.alices).id).ExpiresAtMs)
			assert.Equal(t, enteringNow+tc.acmes, w.kept(ctx, t, w.rotates(ctx, t, s.acmes).id).ExpiresAtMs)
		})
	}

	t.Run("a key that ends sooner than both may work keeps its end", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		id := w.machine(ctx, t, "nightly", enteringOf(s.alice))
		k := w.key(ctx, t, id, s.alice, func(k *identity.NonHumanKey) { k.ExpiresAtMs = enteringNow + enteringMinute })
		_, previous, err := w.Rotate(ctx, w.assertion(ctx, t, k, enteringNext(newEnteringKey(t, id, "eddsa"))))
		require.NoError(t, err)
		assert.Equal(t, enteringNow+enteringMinute, previous.ExpiresAtMs)
		assert.Equal(t, enteringNow, previous.LastUsedAtMs, "this is the first use it was put to")
		assert.Equal(t, w.kept(ctx, t, k.id), previous)
	})

	t.Run("two at once are one after the other", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		rotates := func() func(ctx context.Context) error {
			compact := w.assertion(ctx, t, s.alices, enteringNext(newEnteringKey(t, s.alices.identityID, "eddsa")))
			return func(ctx context.Context) error {
				_, _, err := w.Rotate(ctx, compact)
				return err
			}
		}
		first, second := rotates(), rotates()
		enteringRefused(t, w.meanwhile(ctx, t, first, second), refusal.RotatedRecently)
		keys, err := w.d.Keys.Of(ctx, identity.ProjectOf(ctx).ID, s.alices.identityID)
		require.NoError(t, err)
		assert.Len(t, keys, 2)
	})
}

func TestRotateIsRefused(t *testing.T) {
	t.Parallel()
	alices := func(_ context.Context, _ *testing.T, _ *enteringWorld, s enteringScene) enteringKey { return s.alices }
	to := func(change func(asked *jwt.NonHumanIdentityNewKey)) func(*testing.T, enteringScene) func(*jwt.NonHumanIdentityAssertion) {
		return func(t *testing.T, s enteringScene) func(*jwt.NonHumanIdentityAssertion) {
			t.Helper()
			next := enteringNext(newEnteringKey(t, s.alices.identityID, "eddsa"))
			return func(a *jwt.NonHumanIdentityAssertion) {
				next(a)
				change(a.NewKey)
			}
		}
	}
	good := to(func(*jwt.NonHumanIdentityNewKey) {})

	for _, tc := range []struct {
		name   string
		reason refusal.Reason
		key    func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) enteringKey // that signs
		says   func(t *testing.T, s enteringScene) func(*jwt.NonHumanIdentityAssertion)
	}{
		{"the project does not let it", refusal.SelfRotationOff, func(_ context.Context, _ *testing.T, w *enteringWorld, s enteringScene) enteringKey {
			w.policies.SelfRotation = false
			return s.alices
		}, good},
		{"it did an hour ago", refusal.RotatedRecently, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) enteringKey {
			t.Helper()
			next := w.rotates(ctx, t, s.alices)
			w.passes(enteringHour)
			return next
		}, good},
		{"two keys work", refusal.KeyLimit, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) enteringKey {
			t.Helper()
			w.key(ctx, t, s.alices.identityID, s.alice)
			return s.alices
		}, good},
		{"another identity holds the new key", refusal.KeyExists, alices, func(_ *testing.T, s enteringScene) func(*jwt.NonHumanIdentityAssertion) {
			return enteringNext(s.acmes)
		}},
		{"the new key is the old one", refusal.KeyExists, alices, func(_ *testing.T, s enteringScene) func(*jwt.NonHumanIdentityAssertion) {
			return enteringNext(s.alices)
		}},
		{"anybody could sign with the new key", refusal.NewKeyInvalid, alices, to(func(asked *jwt.NonHumanIdentityNewKey) {
			point := asked.PublicKey[len(asked.PublicKey)-32:] // The neutral point of the curve verifies what anybody signs.
			clear(point)
			point[0] = 1
		})},
		{"the new key is of another algorithm", refusal.NewKeyInvalid, alices, to(func(asked *jwt.NonHumanIdentityNewKey) {
			asked.Algorithm = jwt.NonHumanIdentityAlgES256
		})},
		{"the new key names no algorithm we know", refusal.NewKeyInvalid, alices, to(func(asked *jwt.NonHumanIdentityNewKey) {
			asked.Algorithm = "RS256"
		})},
		{"the new key has no name", refusal.NewKeyInvalid, alices, to(func(asked *jwt.NonHumanIdentityNewKey) { asked.Name = " " })},
		{"it signed to sign in", refusal.AssertionInvalid, alices, func(_ *testing.T, s enteringScene) func(*jwt.NonHumanIdentityAssertion) {
			return enteringInto(s.acme)
		}},
		{"a company's own whose key's adder is suspended", refusal.NonHumanAdderOut, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) enteringKey {
			t.Helper()
			w.becomes(ctx, t, s.acme, s.bob, "status = 'suspended'")
			return s.acmes
		}, good},
		{"a company's own from a network its company does not take", refusal.NonHumanNetwork, func(_ context.Context, _ *testing.T, w *enteringWorld, s enteringScene) enteringKey {
			w.rules.kept[s.acme] = json.RawMessage(`{"networks": ["198.51.100.0/24"]}`)
			return s.acmes
		}, good},
		{"a company's own on the last moment its key is young enough", refusal.NonHumanKeyOld, func(_ context.Context, _ *testing.T, w *enteringWorld, s enteringScene) enteringKey {
			w.rules.kept[s.acme] = json.RawMessage(`{"max_key_age_seconds": 3600}`)
			return s.acmes
		}, good},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newEnteringWorld(t)
			s := w.scene(ctx, t)
			k := tc.key(ctx, t, w, s)
			projectID := identity.ProjectOf(ctx).ID
			before, err := w.d.Keys.Of(ctx, projectID, k.identityID)
			require.NoError(t, err)
			rotated, told := w.account(ctx, t, k.identityID).LastRotatedAtMs, w.teller.ofKeys()

			next, previous, err := w.Rotate(ctx, w.assertion(ctx, t, k, tc.says(t, s)))
			enteringRefused(t, err, tc.reason)
			assert.Zero(t, next)
			assert.Zero(t, previous)

			after, err := w.d.Keys.Of(ctx, projectID, k.identityID)
			require.NoError(t, err)
			assert.Equal(t, before, after, "no key is new, and none ends sooner")
			assert.Equal(t, rotated, w.account(ctx, t, k.identityID).LastRotatedAtMs)
			assert.Equal(t, told, w.teller.ofKeys())
			assert.Equal(t, []refusal.Reason{tc.reason}, w.refusals(ctx, t))
		})
	}

	t.Run("the same assertion again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.alices, enteringNext(newEnteringKey(t, s.alices.identityID, "eddsa")))
		_, _, err := w.Rotate(ctx, compact)
		require.NoError(t, err)
		_, _, err = w.Rotate(ctx, compact)
		enteringRefused(t, err, refusal.Replayed)
	})

	t.Run("two at once make one key", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		rotates := func(compact string) func() error {
			return func() error {
				_, _, err := w.Rotate(ctx, compact)
				return err
			}
		}
		errs := enteringAtOnce(
			rotates(w.assertion(ctx, t, s.alices, enteringNext(newEnteringKey(t, s.alices.identityID, "eddsa")))),
			rotates(w.assertion(ctx, t, s.alices, enteringNext(newEnteringKey(t, s.alices.identityID, "eddsa")))))
		assert.ElementsMatch(t, []refusal.Reason{"", refusal.RotatedRecently}, []refusal.Reason{enteringReason(errs[0]), enteringReason(errs[1])})
		keys, err := w.d.Keys.Of(ctx, identity.ProjectOf(ctx).ID, s.alices.identityID)
		require.NoError(t, err)
		assert.Len(t, keys, 2)
	})
}

func TestMayRotate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		on            bool
		lastRotatedMs int64
		want          refusal.Reason
	}{
		{"it never did", true, 0, ""},
		{"the project does not let it", false, 0, refusal.SelfRotationOff},
		{"the project does not let it, and it did a moment ago", false, enteringNow, refusal.SelfRotationOff},
		{"a day ago", true, enteringNow - enteringDay, ""},
		{"a millisecond less than a day ago", true, enteringNow - enteringDay + 1, refusal.RotatedRecently},
		{"at this moment", true, enteringNow, refusal.RotatedRecently},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, mayRotate(Policy{SelfRotation: tc.on}, tc.lastRotatedMs, enteringNow))
		})
	}
}
