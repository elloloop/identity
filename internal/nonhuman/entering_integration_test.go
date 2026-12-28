package nonhuman

import (
	"context"
	"encoding/json"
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
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

// enteringOneAnswer checks that a program was refused for a reason, in the words every such reason has.
func enteringOneAnswer(t *testing.T, err error, reason refusal.Reason) {
	t.Helper()
	assert.Equal(t, identity.Refuse(connect.CodeUnauthenticated, reason, "non-human identity assertion refused"), err)
}

func TestWhatACompanysDoorAsks(t *testing.T) {
	t.Parallel()
	type step func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene)
	asks := func(rule string) step {
		return func(_ context.Context, _ *testing.T, w *enteringWorld, s enteringScene) {
			w.rules.kept[s.acme] = json.RawMessage(rule)
		}
	}
	becomes := func(who func(s enteringScene) string, what string) step {
		return func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) {
			t.Helper()
			w.becomes(ctx, t, s.acme, who(s), what)
		}
	}
	const suspended, active = "status = 'suspended'", "status = 'active'"
	alice := func(s enteringScene) string { return s.alice }
	bob := func(s enteringScene) string { return s.bob }
	alices := func(s enteringScene) enteringKey { return s.alices }
	acmes := func(s enteringScene) enteringKey { return s.acmes }

	for _, tc := range []struct {
		name         string
		key          func(s enteringScene) enteringKey
		wrong, right step
		reason       refusal.Reason // A sign-in is refused for it, and the renewal of the session that was open.
	}{
		{
			"the place of Alice's is suspended", alices,
			becomes(func(s enteringScene) string { return s.alices.identityID }, suspended),
			becomes(func(s enteringScene) string { return s.alices.identityID }, active),
			refusal.TenantNotMember,
		},
		{
			"the place of Acme's own is suspended", acmes,
			becomes(func(s enteringScene) string { return s.acmes.identityID }, suspended),
			becomes(func(s enteringScene) string { return s.acmes.identityID }, active),
			refusal.TenantNotMember,
		},
		{
			"Alice's calls from a network Acme does not take", alices,
			asks(`{"networks": ["198.51.100.0/24"]}`), asks(`{"networks": ["198.51.100.0/24", "192.0.2.0/24"]}`),
			refusal.NonHumanNetwork,
		},
		{
			"Acme's own calls from a network Acme does not take", acmes,
			asks(`{"networks": ["198.51.100.0/24"]}`), asks(`{"networks": ["198.51.100.0/24", "192.0.2.0/24"]}`),
			refusal.NonHumanNetwork,
		},
		{
			"Bob is switched off", acmes, becomes(bob, suspended), becomes(bob, active),
			refusal.NonHumanAdderOut,
		},
		{
			"Bob has another duty", acmes,
			becomes(bob, "duties = ARRAY['"+identity.DutyPeople+"']"), becomes(bob, "duties = ARRAY['"+identity.DutyNonHuman+"']"),
			refusal.NonHumanAdderOut,
		},
		{
			"Alice is suspended there", alices, becomes(alice, suspended), becomes(alice, active),
			refusal.NonHumanOwnerOut,
		},
		{
			"Alice was not there for longer than the rule says", alices,
			func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) {
				t.Helper()
				w.visits(ctx, t, s.acme, s.alice, enteringNow-2*enteringHour)
				w.rules.kept[s.acme] = json.RawMessage(`{"owner_within_seconds": 3600}`)
			},
			func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) {
				t.Helper()
				w.visits(ctx, t, s.acme, s.alice, enteringNow)
			},
			refusal.NonHumanOwnerAway,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newEnteringWorld(t)
			s := w.scene(ctx, t)
			k := tc.key(s)
			open, inBeta := w.enters(ctx, t, k, s.acme), w.enters(ctx, t, s.alices, s.beta)

			tc.wrong(ctx, t, w, s)
			enteringOneAnswer(t, w.tries(ctx, t, k, s.acme), tc.reason)
			assert.Equal(t, enteringOpen, w.why(ctx, t, open), "it goes on until it is renewed")
			enteringOneAnswer(t, w.renews(ctx, t, k, open), tc.reason)
			assert.Equal(t, endKeyStopped, w.why(ctx, t, open))
			assert.Equal(t, []refusal.Reason{tc.reason, tc.reason}, w.refusals(ctx, t))
			assert.NoError(t, w.renews(ctx, t, s.alices, inBeta))
			assert.NoError(t, w.tries(ctx, t, s.alices, s.beta))

			tc.right(ctx, t, w, s)
			again := w.enters(ctx, t, k, s.acme)
			assert.NoError(t, w.renews(ctx, t, k, again))
			enteringOneAnswer(t, w.renews(ctx, t, k, open), refusal.SessionEnded)
		})
	}

	t.Run("a key is too old by its first day", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		alices, acmes := s.alices, s.acmes
		for range 2 {
			alices, acmes = w.rotates(ctx, t, alices), w.rotates(ctx, t, acmes)
			w.passes(enteringDay)
		}
		inBeta := w.enters(ctx, t, alices, s.beta)
		openAlices, openAcmes := w.enters(ctx, t, alices, s.acme), w.enters(ctx, t, acmes, s.acme)

		// These keys were made a day ago, and the first of each two days and an hour ago: a day too long.
		w.rules.kept[s.acme] = json.RawMessage(`{"max_key_age_seconds": 90000}`)
		for _, old := range []struct {
			name    string
			key     enteringKey
			open    string
			adderID string
		}{
			{"Alice's", alices, openAlices, s.alice},
			{"Acme's own", acmes, openAcmes, s.bob},
		} {
			enteringOneAnswer(t, w.tries(ctx, t, old.key, s.acme), refusal.NonHumanKeyOld)
			enteringOneAnswer(t, w.renews(ctx, t, old.key, old.open), refusal.NonHumanKeyOld)
			assert.Equal(t, endKeyStopped, w.why(ctx, t, old.open), old.name)

			assert.NoError(t, w.tries(ctx, t, w.key(ctx, t, old.key.identityID, old.adderID), s.acme), "%s with a new key", old.name)
			enteringOneAnswer(t, w.tries(ctx, t, old.key, s.acme), refusal.NonHumanKeyOld)
		}
		assert.Equal(t, slices.Repeat([]refusal.Reason{refusal.NonHumanKeyOld}, 6), w.refusals(ctx, t))
		assert.NoError(t, w.renews(ctx, t, alices, inBeta))
		assert.NoError(t, w.tries(ctx, t, alices, s.beta))
	})

	t.Run("an owner who never had a place there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		carol := w.person(ctx, t, "Carol")
		carols := w.machine(ctx, t, "audit", enteringOf(carol))
		w.joins(ctx, t, s.acme, carols, identity.RoleMember)
		k := w.key(ctx, t, carols, carol)
		require.NoError(t, w.tries(ctx, t, k, s.acme))
		w.rules.kept[s.acme] = json.RawMessage(`{"owner_within_seconds": 3600}`)
		enteringOneAnswer(t, w.tries(ctx, t, k, s.acme), refusal.NonHumanOwnerAway)
	})
}

func TestAnAssertionOpensOnce(t *testing.T) {
	t.Parallel()

	t.Run("twenty times at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.alices, enteringInto(s.acme))
		signsIn := func() error {
			_, err := w.SignIn(ctx, compact)
			return err
		}
		reasons := make([]refusal.Reason, 0, 20)
		for _, err := range enteringAtOnce(slices.Repeat([]func() error{signsIn}, 20)...) {
			reasons = append(reasons, enteringReason(err))
		}
		replayed := slices.Repeat([]refusal.Reason{refusal.Replayed}, 19)
		assert.ElementsMatch(t, slices.Concat(replayed, []refusal.Reason{""}), reasons)
		assert.Equal(t, replayed, w.refusals(ctx, t))
		assert.Equal(t, 1, w.open(ctx, t, s.alices.identityID))
		assert.Len(t, w.lines(ctx, t, audit.EventNonHumanIdentitySignedIn), 1)
		assert.Equal(t, 1, w.limiter.counted(ctx, s.alices.identityID), "whoever saw it cannot use up the tries")
	})

	t.Run("refused at the door it is used all the same", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.alices, enteringInto(s.acme))
		w.rules.kept[s.acme] = json.RawMessage(`{"networks": ["198.51.100.0/24"]}`)
		_, err := w.SignIn(ctx, compact)
		enteringOneAnswer(t, err, refusal.NonHumanNetwork)
		assert.Equal(t, 1, w.limiter.counted(ctx, s.alices.identityID))

		delete(w.rules.kept, s.acme)
		_, err = w.SignIn(ctx, compact)
		enteringOneAnswer(t, err, refusal.Replayed)
		assert.NoError(t, w.tries(ctx, t, s.alices, s.acme))
	})

	for name, statement := range map[string]string{
		"as the session is kept": "INSERT INTO non_human_identity_sessions",
		"at the end":             "commit",
	} {
		t.Run("the database fails after it was used, "+name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			w, ctx := newEnteringWorld(t, cut.Into)
			s := w.scene(ctx, t)
			compact := w.assertion(ctx, t, s.alices, enteringInto(s.acme))
			used := false
			cut.When(func(sql string) storetest.Fate {
				used = used || strings.HasPrefix(sql, "INSERT INTO non_human_identity_assertions")
				if used && strings.HasPrefix(sql, statement) {
					return storetest.Lost
				}
				return storetest.Answered
			})
			_, err := w.SignIn(ctx, compact)
			cut.When(nil)
			require.Error(t, err)
			var refused *identity.Refusal
			assert.NotErrorAs(t, err, &refused)
			assert.True(t, used)
			assert.Zero(t, w.open(ctx, t, s.alices.identityID))
			assert.Empty(t, w.tokens.signed)
			assert.Empty(t, w.lines(ctx, t, audit.EventNonHumanIdentitySignedIn))
			assert.Empty(t, w.refusals(ctx, t))

			_, err = w.SignIn(ctx, compact)
			require.NoError(t, err)
			assert.Equal(t, 1, w.open(ctx, t, s.alices.identityID))
		})
	}

	for _, tc := range []struct {
		name   string
		reason refusal.Reason
		says   func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string
	}{
		{"signed by a key of another identity", refusal.AssertionInvalid, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			return enteringSigns(t, s.acmes, w.says(ctx, t, s.alices))
		}},
		{"signed by a key of another identity, and naming that", refusal.KeyUnknown, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			return w.assertion(ctx, t, s.acmes, func(a *jwt.NonHumanIdentityAssertion) {
				a.Issuer, a.Subject = s.alices.identityID, s.alices.identityID
			})
		}},
		{"for another project", refusal.AssertionInvalid, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			return w.assertion(ctx, t, s.alices, func(a *jwt.NonHumanIdentityAssertion) {
				a.Audience = jwt.NonHumanIdentityAudience(enteringIssuer, "another")
			})
		}},
		{"from before its time", refusal.OutsideWindow, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			return w.assertion(ctx, t, s.alices, func(a *jwt.NonHumanIdentityAssertion) {
				a.IssuedAt, a.ExpiresAt = a.IssuedAt+11, a.ExpiresAt+11
			})
		}},
		{"past its time", refusal.OutsideWindow, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			compact := w.assertion(ctx, t, s.alices)
			w.passes(enteringMinute)
			return compact
		}},
		{"of the wrong type", refusal.AssertionInvalid, func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) string {
			t.Helper()
			return w.assertion(ctx, t, s.alices, enteringNext(newEnteringKey(t, s.alices.identityID, "eddsa")))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newEnteringWorld(t)
			s := w.scene(ctx, t)
			_, err := w.SignIn(ctx, tc.says(ctx, t, w, s))
			enteringOneAnswer(t, err, tc.reason)
			assert.Equal(t, []refusal.Reason{tc.reason}, w.refusals(ctx, t))
			assert.Zero(t, w.open(ctx, t, s.alices.identityID))
			assert.Zero(t, w.open(ctx, t, s.acmes.identityID))
			assert.Zero(t, w.limiter.counted(ctx, s.alices.identityID))
		})
	}

	t.Run("its key is revoked while it is on its way", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.alices, enteringInto(s.acme))
		err := w.meanwhile(ctx, t,
			func(ctx context.Context) error { return w.revokes(ctx, s.alices) },
			func(ctx context.Context) error {
				_, err := w.SignIn(ctx, compact)
				return err
			})
		enteringOneAnswer(t, err, refusal.KeyStopped)
		assert.Zero(t, w.open(ctx, t, s.alices.identityID))
		assert.Zero(t, w.limiter.counted(ctx, s.alices.identityID))
	})
}

func TestRotatingKeepsTheFirstNameAndDay(t *testing.T) {
	t.Parallel()
	// working says how many keys of Acme's own open something.
	working := func(ctx context.Context, t *testing.T, w *enteringWorld, s enteringScene) int {
		t.Helper()
		n, err := w.d.Keys.CountWorking(ctx, identity.ProjectOf(ctx).ID, s.acmes.identityID, w.clock.Load())
		require.NoError(t, err)
		return n
	}

	t.Run("until Bob leaves", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.rules.kept[s.acme] = json.RawMessage(`{"max_key_age_seconds": 864000}`)
		first := w.kept(ctx, t, s.acmes.id)
		next := w.rotates(ctx, t, s.acmes)
		made := w.kept(ctx, t, next.id)
		assert.Equal(t, s.bob, made.FirstAddedBy)
		assert.Equal(t, first.FirstAddedAtMs, made.FirstAddedAtMs)
		assert.Equal(t, first.FirstAddedAtMs+10*enteringDay, made.ExpiresAtMs)

		both := []enteringKey{s.acmes, next}
		var open []string
		for _, k := range both {
			open = append(open, w.enters(ctx, t, k, s.acme))
		}
		_, _, err := w.Rotate(ctx, w.assertion(ctx, t, next, enteringNext(newEnteringKey(t, next.identityID, "eddsa"))))
		enteringRefused(t, err, refusal.RotatedRecently)
		assert.Equal(t, 2, working(ctx, t, w, s))

		require.NoError(t, w.leaves(ctx, s.acme, s.bob))
		for i, k := range both {
			gone := w.kept(ctx, t, k.id)
			assert.Equal(t, RevokedLeft, gone.RevocationReason)
			assert.Equal(t, enteringNow, gone.RevokedAtMs)
			assert.Equal(t, endKeyStopped, w.why(ctx, t, open[i]))
			enteringOneAnswer(t, w.tries(ctx, t, k, s.acme), refusal.KeyStopped)
		}
		w.joins(ctx, t, s.acme, s.bob, identity.RoleOwner)
		for _, k := range both {
			enteringOneAnswer(t, w.tries(ctx, t, k, s.acme), refusal.KeyStopped)
		}
	})

	// In each, Bob leaves and his key rotates. do returns the error of the rotation.
	for name, do := range map[string]func(ctx context.Context, t *testing.T, w *enteringWorld, rotates, leaves func(ctx context.Context) error) error{
		"Bob leaves while it rotates": func(ctx context.Context, t *testing.T, w *enteringWorld, rotates, leaves func(ctx context.Context) error) error {
			t.Helper()
			var err error
			require.NoError(t, w.meanwhile(ctx, t, func(ctx context.Context) error {
				err = rotates(ctx)
				return err
			}, leaves))
			return err
		},
		"it rotates while Bob leaves": func(ctx context.Context, t *testing.T, w *enteringWorld, rotates, leaves func(ctx context.Context) error) error {
			t.Helper()
			err := w.meanwhile(ctx, t, leaves, rotates)
			enteringOneAnswer(t, err, refusal.KeyStopped)
			return err
		},
		"both at once": func(ctx context.Context, t *testing.T, _ *enteringWorld, rotates, leaves func(ctx context.Context) error) error {
			t.Helper()
			errs := enteringAtOnce(func() error { return rotates(ctx) }, func() error { return leaves(ctx) })
			require.NoError(t, errs[1])
			return errs[0]
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newEnteringWorld(t, enteringPool)
			s := w.scene(ctx, t)
			compact := w.assertion(ctx, t, s.acmes, enteringNext(newEnteringKey(t, s.acmes.identityID, "eddsa")))
			err := do(ctx, t, w,
				func(ctx context.Context) error {
					_, _, err := w.Rotate(ctx, compact)
					return err
				},
				func(ctx context.Context) error { return w.leaves(ctx, s.acme, s.bob) })
			assert.Contains(t, []refusal.Reason{"", refusal.KeyStopped}, enteringReason(err))
			assert.Zero(t, working(ctx, t, w, s))
		})
	}

	t.Run("the project does not let it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.policies.SelfRotation = false
		before := w.kept(ctx, t, s.acmes.id)
		_, _, err := w.Rotate(ctx, w.assertion(ctx, t, s.acmes, enteringNext(newEnteringKey(t, s.acmes.identityID, "eddsa"))))
		assert.Equal(t, identity.Refuse(connect.CodeFailedPrecondition, refusal.SelfRotationOff,
			"self_rotation_off: the project does not let an identity rotate its own keys"), err)
		assert.Equal(t, before, w.kept(ctx, t, s.acmes.id))
		assert.Equal(t, 1, working(ctx, t, w, s))
	})
}

func TestASessionFromBefore(t *testing.T) {
	t.Parallel()
	w, ctx := newEnteringWorld(t)
	projectID := identity.ProjectOf(ctx).ID
	s := w.scene(ctx, t)
	// The code from before says nothing of who first added a key, and when.
	k := newEnteringKey(t, s.alices.identityID, "es256")
	w.exec(ctx, t, `INSERT INTO non_human_identity_keys
		(project_id, id, identity_id, name, algorithm, public_key, created_by, created_at_ms, expires_at_ms)
		VALUES ($1, $2, $3, 'runtime', 'es256', $4, $5, $6, $7)`,
		projectID, k.id, k.identityID, k.public, s.alice, enteringNow-100*enteringDay, enteringNow+200*enteringDay)
	key := w.kept(ctx, t, k.id)

	for _, tc := range []struct {
		name, tenantID string
		claims         identity.Claims
		lastsSeconds   int64
	}{
		{"in no company", "", identity.Claims{Kind: identity.ClaimNonHuman}, 600},
		{
			"in a company whose rule says nothing of identities", s.acme,
			identity.Claims{Kind: identity.ClaimNonHuman, Tenant: s.acme, TenantRole: identity.RoleMember},
			300,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := store.NonHumanSession{
				ProjectID: projectID, SID: identity.NewID(), IdentityID: k.identityID, KeyID: k.id, TenantID: tc.tenantID,
				IPAddress: enteringElsewhere, UserAgent: "reports/1.0",
				CreatedAtMs: enteringNow - enteringDay, RenewedAtMs: enteringNow - enteringHour,
				ExpiresAtMs: enteringNow + enteringDay, IdleTimeoutMs: 2 * enteringHour,
			}
			w.exec(ctx, t, `INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms, revoked_at_ms, second_factor)
				VALUES ($1, $2, $3, $4, $5, 0, FALSE)`, identity.NewID(), projectID, session.SID, k.identityID, session.CreatedAtMs)
			w.exec(ctx, t, `INSERT INTO non_human_identity_sessions (project_id, sid, identity_id, key_id, tenant_id, ip_address,
				user_agent, created_at_ms, renewed_at_ms, idle_timeout_ms, expires_at_ms)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
				projectID, session.SID, k.identityID, k.id, tc.tenantID, session.IPAddress, session.UserAgent,
				session.CreatedAtMs, session.RenewedAtMs, session.IdleTimeoutMs, session.ExpiresAtMs)

			got, err := w.Renew(ctx, w.assertion(ctx, t, k, enteringAgain(session.SID)))
			require.NoError(t, err)
			session.RenewedAtMs = enteringNow
			assert.Equal(t, Token{AccessToken: "a token of " + session.SID, LastsSeconds: tc.lastsSeconds, Session: session}, got)
			assert.Equal(t, &session, w.session(ctx, t, session.SID))
			assert.Equal(t, enteringOpen, w.why(ctx, t, session.SID))
			tc.claims.AuthTime = session.CreatedAtMs / 1000
			assert.Equal(t, enteringSigned{
				userID: k.identityID, sid: session.SID, claims: tc.claims, lastsSeconds: tc.lastsSeconds,
			}, w.tokens.last(t))

			assert.NoError(t, w.tries(ctx, t, k, tc.tenantID), "the key signs in as well")
		})
	}

	assert.Empty(t, w.ending.all())
	assert.Empty(t, w.refusals(ctx, t))
	assert.Equal(t, 4, w.open(ctx, t, k.identityID))
	key.LastUsedAtMs = enteringNow
	assert.Equal(t, key, w.kept(ctx, t, k.id))
}
