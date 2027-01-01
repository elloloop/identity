package session

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
)

// kept is a refresh token as it is kept, which must be there.
func (b *enteringBench) kept(ctx context.Context, t *testing.T, token string) store.RefreshTokenRow {
	t.Helper()
	row, err := b.d.Renewals.ByHash(ctx, digestOf(token))
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// renews renews a session that must be renewed, for a company or for none.
func (b *enteringBench) renews(ctx context.Context, t *testing.T, token, tenantID string) Renewed {
	t.Helper()
	renewed, err := b.Renew(b.from(ctx), Renewal{Token: token, TenantID: tenantID})
	require.NoError(t, err)
	require.NotEqual(t, token, renewed.RefreshToken)
	return renewed
}

// refuses has a renewal that must be refused, with a code and a reason.
func (b *enteringBench) refuses(ctx context.Context, t *testing.T, r Renewal, code connect.Code, reason refusal.Reason) {
	t.Helper()
	renewed, err := b.Renew(b.from(ctx), r)
	enteringRefusedFor(t, err, code, reason)
	require.Zero(t, renewed)
}

func TestRenew(t *testing.T) {
	t.Parallel()

	t.Run("for no company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.later(enteringMinute)

		renewed := b.renews(ctx, t, s.token, "")

		assert.Equal(t, identity.Token{AccessToken: "access token of " + s.sid, ExpiresIn: 900, Opens: identity.OpensAccount}, renewed.Token)
		require.NotNil(t, renewed.User)
		assert.Equal(t, alice.id, renewed.User.ID)
		assert.Equal(t, "alice@example.com", renewed.User.Email)
		used, next := b.kept(ctx, t, s.token), b.kept(ctx, t, renewed.RefreshToken)
		assert.Equal(t, enteringAt+enteringMinute, used.ConsumedAtMs)
		assert.Zero(t, next.ConsumedAtMs)
		assert.Equal(t, s.sid, next.SID)
		assert.Equal(t, enteringAt, next.SessionStartedAtMs, "the session began when it did")
		assert.Equal(t, enteringAt+enteringMinute+b.set.RenewSeconds*1000, next.ExpiresAtMs)
		assert.Equal(t, enteringNetwork, next.IPAddress)

		again := b.renews(ctx, t, renewed.RefreshToken, "")
		assert.Equal(t, s.sid, b.kept(ctx, t, again.RefreshToken).SID)
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
	})

	t.Run("for a company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		renewed := b.renews(ctx, t, s.token, " "+alice.acme+" ")

		assert.Equal(t, identity.Token{
			AccessToken: "access token of " + s.sid, ExpiresIn: 300, TenantID: alice.acme, Opens: identity.OpensAccount,
		}, renewed.Token)
		assert.Equal(t, alice.acme, b.signer.last(t).Tenant)
		assert.True(t, b.inside(ctx, t, s.sid, alice.acme))
		assert.Len(t, b.lines(ctx, t, auditEntered, alice.id), 1)

		b.renews(ctx, t, renewed.RefreshToken, alice.acme)
		assert.Len(t, b.lines(ctx, t, auditEntered, alice.id), 1, "a renewal within a visit is no entry")
	})

	t.Run("from one company to another, and back to their own space", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		beta, _ := b.beta(ctx, t, alice.id, "alice")
		s := b.session(ctx, t, alice.id, alice.own)

		token := s.token
		for _, tenantID := range []string{alice.acme, beta, ""} {
			renewed := b.renews(ctx, t, token, tenantID)
			assert.Equal(t, tenantID, renewed.TenantID)
			assert.Equal(t, s.sid, b.kept(ctx, t, renewed.RefreshToken).SID)
			token = renewed.RefreshToken
		}

		assert.True(t, b.inside(ctx, t, s.sid, alice.acme), "going elsewhere leaves no company")
		assert.True(t, b.inside(ctx, t, s.sid, beta))
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
	})

	t.Run("a session that opens only companies", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.work)

		renewed := b.renews(ctx, t, s.token, "")

		assert.Equal(t, identity.OpensTenants, renewed.Opens)
		assert.Equal(t, jwt.PurposePickTenant, b.signer.last(t).Purpose)
		require.NotNil(t, renewed.User)
		assert.Equal(t, "alice@acme.example", renewed.User.Email, "it reads the address it proved, and not her own")
	})

	t.Run("no token is written to the log", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		lost := b.renews(ctx, t, s.token, alice.acme)
		b.later(enteringReplay + 1)
		renewed := b.renews(ctx, t, s.token, alice.acme)
		b.refuses(ctx, t, Renewal{Token: lost.RefreshToken}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)

		require.Equal(t, 1, b.logs.FilterMessage("lost_answer_accepted").Len())
		for _, entry := range b.logs.All() {
			said := entry.Message + fmt.Sprint(entry.ContextMap())
			for _, token := range []string{s.token, lost.RefreshToken, lost.AccessToken, renewed.RefreshToken, renewed.AccessToken} {
				assert.NotContains(t, said, token)
				assert.NotContains(t, said, digestOf(token))
			}
		}
	})
}

func TestRenewKeepsTheToken(t *testing.T) {
	t.Parallel()
	open := enteringRule(`{}`)
	set := func(change func(*enteringBench)) enteringShut {
		return func(_ context.Context, _ *testing.T, b *enteringBench, _ enteringHuman) { change(b) }
	}
	cases := map[string]struct {
		breaks, mends enteringShut
		nowhere       bool // The renewal is for the person's own space.
		code          connect.Code
		reason        refusal.Reason
	}{
		"more proof is asked": {
			breaks: enteringRule(`{"address":"the_one_they_belong_by"}`), mends: open,
			code: connect.CodeFailedPrecondition, reason: refusal.EntryMoreProof,
		},
		"another network": {
			breaks: enteringRule(`{"networks":["198.51.100.0/24"]}`), mends: open,
			code: connect.CodePermissionDenied, reason: refusal.EntryNetwork,
		},
		"the address was taken back": {
			breaks: enteringChanged(`UPDATE tenant_memberships SET status = 'paused', paused_reason = 'address_taken_back' WHERE id = $1`),
			mends:  enteringChanged(`UPDATE tenant_memberships SET status = 'active', paused_reason = '' WHERE id = $1`),
			code:   connect.CodePermissionDenied, reason: refusal.EntryAddressGone,
		},
		"the place has ended": {
			breaks: enteringChanged(`UPDATE tenant_memberships SET ends_at_ms = 1800000000000 WHERE id = $1`),
			mends:  enteringChanged(`UPDATE tenant_memberships SET ends_at_ms = 0 WHERE id = $1`),
			code:   connect.CodePermissionDenied, reason: refusal.EntryEnded,
		},
		"no member now": {
			breaks: enteringChanged(`UPDATE tenant_memberships SET status = 'suspended' WHERE id = $1`),
			mends:  enteringChanged(`UPDATE tenant_memberships SET status = 'active' WHERE id = $1`),
			code:   connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"renewals pick no company here": {
			breaks: set(func(b *enteringBench) { b.set.TenantTokens = false }),
			mends:  set(func(b *enteringBench) { b.set.TenantTokens = true }),
			code:   connect.CodeFailedPrecondition, reason: refusal.TenantSelectionNotEnabled,
		},
		"the project asks for something first": {
			breaks: set(func(b *enteringBench) {
				b.gate = func(identity.NewSession) error {
					return identity.Refuse(connect.CodeFailedPrecondition, refusal.ParentalConsentRequired, "ask a parent")
				}
			}),
			mends:   set(func(b *enteringBench) { b.gate = nil }),
			nowhere: true, code: connect.CodeFailedPrecondition, reason: refusal.ParentalConsentRequired,
		},
		"the signer is down": {
			breaks: set(func(b *enteringBench) { b.signer.fault = errEntering }),
			mends:  set(func(b *enteringBench) { b.signer.fault = nil }),
			code:   connect.CodeUnavailable, reason: refusal.SessionNotSigned,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			alice := b.alice(ctx, t)
			s := b.session(ctx, t, alice.id, alice.own)
			tenantID := alice.acme
			if c.nowhere {
				tenantID = ""
			}

			c.breaks(ctx, t, b, alice)
			b.refuses(ctx, t, Renewal{Token: s.token, TenantID: tenantID}, c.code, c.reason)

			assert.Zero(t, b.kept(ctx, t, s.token).ConsumedAtMs)
			assert.Empty(t, b.endedWhy(ctx, t, s.sid))
			assert.False(t, b.inside(ctx, t, s.sid, alice.acme))
			c.mends(ctx, t, b, alice)
			b.renews(ctx, t, s.token, tenantID)
		})
	}

	t.Run("no address was proved", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id)
		b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayPasskey, CredentialID: b.passkey(ctx, t, alice.id), TwoSteps: true})
		b.set.ProvedAddress = true
		b.exec(ctx, t, `UPDATE identifiers SET state = 'unproved' WHERE user_id = $1`, alice.id)

		b.refuses(ctx, t, Renewal{Token: s.token}, connect.CodeFailedPrecondition, refusal.EmailNotVerified)

		b.exec(ctx, t, `UPDATE identifiers SET state = 'active' WHERE id = $1`, alice.own)
		b.renews(ctx, t, s.token, "")
	})

	t.Run("the company cannot be read", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b, ctx := newEnteringBench(t, cut.Into)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		read := 0
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "WITH asked AS") {
				if read++; read == 2 { // The first reads the person's own space.
					return storetest.Lost
				}
			}
			return storetest.Answered
		})

		b.refuses(ctx, t, Renewal{Token: s.token, TenantID: alice.acme}, connect.CodeUnavailable, refusal.TenantSelectionUnavailable)

		cut.When(nil)
		assert.Equal(t, 1, b.logs.FilterMessage(string(refusal.TenantSelectionUnavailable)).Len())
		b.renews(ctx, t, s.token, alice.acme)
	})

	t.Run("the account cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.people.fault = errEntering

		_, err := b.Renew(b.from(ctx), Renewal{Token: s.token})

		require.ErrorIs(t, err, errEntering)
		b.people.fault = nil
		b.renews(ctx, t, s.token, "")
	})
}

// Whoever guesses at the password of somebody locks the account, and must not end a session of its holder with that.
func TestALockEndsNoSession(t *testing.T) {
	t.Parallel()
	b, ctx := newEnteringBench(t)
	alice := b.alice(ctx, t)
	s := b.session(ctx, t, alice.id, alice.own)
	b.exec(ctx, t, `UPDATE users SET locked_until_ms = $2 WHERE id = $1`, alice.id, enteringAt+enteringHour)

	renewed := b.renews(ctx, t, s.token, "")
	b.enters(ctx, t, s, alice.acme)
	b.renews(ctx, t, renewed.RefreshToken, alice.acme)

	assert.Empty(t, b.endedWhy(ctx, t, s.sid))
	assert.Empty(t, b.lines(ctx, t, auditRefused, alice.id))
}

// enteringSpent checks that a renewal is refused and ends its session: with one line, and with what was opened from it.
func enteringSpent(ctx context.Context, t *testing.T, b *enteringBench, s enteringSession, code connect.Code, reason refusal.Reason, why string) {
	t.Helper()
	b.refuses(ctx, t, Renewal{Token: s.token}, code, reason)

	assert.Equal(t, why, b.endedWhy(ctx, t, s.sid))
	b.refuses(ctx, t, Renewal{Token: s.token}, connect.CodeUnauthenticated, refusal.SessionOver)
	lines := b.lines(ctx, t, auditEnded, s.userID)
	require.Equal(t, []string{why}, enteringSays(t, "why", lines), "one end is one line")
	assert.Equal(t, bySystem, lines[0].Actor)
	assert.Equal(t, []enteringTold{{
		Which: identity.Which{ProjectID: identity.ProjectOf(ctx).ID, UserID: s.userID, SID: s.sid}, Why: appsSession,
	}}, b.apps.endings())
}

// nonHuman adds an identity that somebody owns, and returns its id.
func (b *enteringBench) nonHuman(ctx context.Context, t *testing.T, ownerID string) string {
	t.Helper()
	id := identity.NewID()
	b.exec(ctx, t, `INSERT INTO users (id, project_id, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'non_human', $3, $4, $4)`, id, identity.ProjectOf(ctx).ID, ownerID, enteringAt-1)
	return id
}

func TestRenewEndsTheSession(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		sql    string // $1 is the account of Alice.
		laterS int64
		code   connect.Code
		reason refusal.Reason
		why    string
	}{
		"the account was merged": {
			sql:  `UPDATE users SET merged_into_user_id = 'another account' WHERE id = $1`,
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive, why: whyAccountMerged,
		},
		"the account was suspended": {
			sql:  `UPDATE users SET status = 'suspended' WHERE id = $1`,
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive, why: whyAccountSuspended,
		},
		"the company that made the account switched it off": {
			sql: `WITH place AS (UPDATE tenant_memberships SET status = 'suspended' WHERE user_id = $1 RETURNING tenant_id)
				UPDATE users SET managed_by_tenant_id = place.tenant_id, set_up_at_ms = 1 FROM place WHERE id = $1`,
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive, why: whyAccountSuspended,
		},
		"no proof is left": {
			sql:  `DELETE FROM session_proofs WHERE sid IN (SELECT sid FROM sessions WHERE user_id = $1)`,
			code: connect.CodeUnauthenticated, reason: refusal.SessionOver, why: whyWaysChanged,
		},
		"nobody used it in time": {
			laterS: 30 * 24 * 3600,
			code:   connect.CodeUnauthenticated, reason: refusal.RefreshTokenExpired, why: whyExpired,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			alice := b.alice(ctx, t)
			s := b.session(ctx, t, alice.id, alice.own)
			if c.sql != "" {
				b.exec(ctx, t, c.sql, alice.id)
			}
			b.later(c.laterS * 1000)

			enteringSpent(ctx, t, b, s, c.code, c.reason, c.why)
		})
	}

	t.Run("a non-human identity", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		ownerID, _ := b.person(ctx, t, "alice")
		s := b.session(ctx, t, b.nonHuman(ctx, t, ownerID))
		enteringSpent(ctx, t, b, s, connect.CodePermissionDenied, refusal.NonHumanIdentitySignIn, whyAccountSuspended)
	})

	t.Run("the account was closed", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.gate = func(identity.NewSession) error { // The account goes while the renewal is being decided.
			b.gate = nil
			b.exec(ctx, t, `DELETE FROM users WHERE id = $1`, alice.id)
			return nil
		}

		b.refuses(ctx, t, Renewal{Token: s.token}, connect.CodeNotFound, refusal.RefreshUserNotFound)

		row, err := b.d.Sessions.Get(ctx, s.sid)
		require.NoError(t, err)
		assert.Nil(t, row, "its sessions went with it")
		assert.Zero(t, b.signer.count())
		b.refuses(ctx, t, Renewal{Token: s.token}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	})
}

func TestRenewATokenAgain(t *testing.T) {
	t.Parallel()

	t.Run("within the replay time, and once after it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		first := b.renews(ctx, t, s.token, "")
		b.later(enteringReplay) // Its last moment.
		second := b.renews(ctx, t, s.token, alice.acme)

		assert.NotEqual(t, first.RefreshToken, second.RefreshToken, "each is answered with a token of its own")
		assert.Equal(t, alice.acme, second.TenantID, "it is a renewal like any other")
		assert.Equal(t, enteringAt, b.kept(ctx, t, s.token).ConsumedAtMs, "the time runs from the first use")
		newest := []string{
			b.renews(ctx, t, first.RefreshToken, "").RefreshToken,
			b.renews(ctx, t, second.RefreshToken, "").RefreshToken,
		}
		for _, token := range newest {
			b.renews(ctx, t, token, "")
		}
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))

		b.later(1)
		b.refuses(ctx, t, Renewal{Token: s.token}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)

		assert.Equal(t, whyRenewalReused, b.endedWhy(ctx, t, s.sid))
		for _, token := range newest {
			b.refuses(ctx, t, Renewal{Token: token}, connect.CodeUnauthenticated, refusal.SessionOver)
		}
	})

	t.Run("where the project gives no time", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		project := identity.ProjectOf(ctx)
		project.Ways.Times.ReplaySeconds = 0
		ctx = identity.WithProject(ctx, project)

		b.renews(ctx, t, s.token, "")
		b.refuses(ctx, t, Renewal{Token: s.token}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)

		assert.Equal(t, whyRenewalReused, b.endedWhy(ctx, t, s.sid))
	})

	t.Run("its session ended in between", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.renews(ctx, t, s.token, "")
		require.NoError(t, b.Session(ctx, s.sid, identity.End{Why: whySignedOut, By: alice.id}))

		for _, ms := range []int64{0, enteringReplay + 1} {
			b.later(ms)
			b.refuses(ctx, t, Renewal{Token: s.token}, connect.CodeUnauthenticated, refusal.SessionOver)
		}

		assert.Equal(t, whySignedOut, b.endedWhy(ctx, t, s.sid))
		assert.Len(t, b.lines(ctx, t, auditEnded, alice.id), 1)
	})

	t.Run("one of the two that follow it is never used", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		unused := b.renews(ctx, t, s.token, "").RefreshToken
		b.later(enteringMinute)
		newest := b.renews(ctx, t, s.token, "").RefreshToken

		b.later(b.set.RenewSeconds*1000 - enteringMinute)
		b.refuses(ctx, t, Renewal{Token: unused}, connect.CodeUnauthenticated, refusal.RefreshTokenExpired)
		assert.Empty(t, b.endedWhy(ctx, t, s.sid), "the other still renews it")

		b.later(enteringMinute)
		b.refuses(ctx, t, Renewal{Token: newest}, connect.CodeUnauthenticated, refusal.RefreshTokenExpired)
		assert.Equal(t, whyExpired, b.endedWhy(ctx, t, s.sid))
	})
}

func TestRenewAsksWhoMayBeInTheProject(t *testing.T) {
	t.Parallel()

	t.Run("their only domain was blocked", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		userID, addressID := b.person(ctx, t, "alice")
		s, other := b.session(ctx, t, userID, addressID), b.session(ctx, t, userID, addressID)
		b.access.blocked = []string{"example.com"}

		enteringSpent(ctx, t, b, s, connect.CodePermissionDenied, refusal.ProjectAccessDenied, whyAccessChanged)

		assert.Empty(t, b.endedWhy(ctx, t, other.sid), "each session ends when it is next used")
	})

	t.Run("they have another address", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.access.blocked = []string{"example.com"}

		renewed := b.renews(ctx, t, s.token, "")
		b.renews(ctx, t, renewed.RefreshToken, alice.acme)
	})

	t.Run("it cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.access.fault = errEntering

		_, err := b.Renew(b.from(ctx), Renewal{Token: s.token})

		require.ErrorIs(t, err, errEntering)
		assert.Zero(t, b.kept(ctx, t, s.token).ConsumedAtMs)
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
		b.access.fault = nil
		b.renews(ctx, t, s.token, "")
	})
}

func TestRenewToken(t *testing.T) {
	t.Parallel()
	b, ctx := newEnteringBench(t)
	alice := b.alice(ctx, t)
	s, ended := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
	require.NoError(t, b.Session(ctx, ended.sid, identity.End{Why: whySignedOut, By: alice.id}))
	another := enteringProject(storetest.Project(t, b.db))

	b.refuses(ctx, t, Renewal{}, connect.CodeUnauthenticated, refusal.RefreshTokenMissing)
	b.refuses(ctx, t, Renewal{Token: "a token nobody was given"}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	b.refuses(ctx, t, Renewal{Token: ended.token}, connect.CodeUnauthenticated, refusal.SessionOver)
	b.refuses(another, t, Renewal{Token: s.token}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)

	b.renews(ctx, t, s.token, "")
}

func TestRenewPastRule(t *testing.T) {
	t.Parallel()
	const shut = `{"ways":["phone_code"]}`

	t.Run("who may", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		owner, s := b.owner(ctx, t, shut)
		b.refuses(ctx, t, Renewal{Token: s.token, TenantID: owner.acme}, connect.CodeFailedPrecondition, refusal.EntryMoreProof)

		renewed, err := b.Renew(b.from(ctx), Renewal{Token: s.token, TenantID: owner.acme, PastRule: true})

		require.NoError(t, err)
		assert.Equal(t, owner.acme, renewed.TenantID)
		assert.Equal(t, int64(600), renewed.ExpiresIn, "it is short, whatever a token there lasts")
		assert.True(t, b.signer.last(t).BreakGlass)
		visit := b.visit(ctx, t, s.sid, owner.acme)
		require.NotNil(t, visit)
		assert.Equal(t, enteringAt, visit.GlassBrokenAtMs)
		assert.Zero(t, visit.EnteredAtMs, "she did not enter by the rule")
		assert.Len(t, b.lines(ctx, t, auditPastRule, owner.id), 1)
		assert.Empty(t, b.lines(ctx, t, auditEntered, owner.id))

		b.refuses(ctx, t, Renewal{Token: renewed.RefreshToken, TenantID: owner.acme},
			connect.CodeFailedPrecondition, refusal.EntryMoreProof)
	})

	t.Run("who has one step", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		owner, _ := b.owner(ctx, t, shut)
		s := b.session(ctx, t, owner.id, owner.own)

		_, err := b.Renew(b.from(ctx), Renewal{Token: s.token, TenantID: owner.acme, PastRule: true})

		enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.EntryMoreProof)
		var more *NotEntered
		require.ErrorAs(t, err, &more)
		assert.Equal(t, door.MoreProofNeeded, more.Door)
		assert.NotEmpty(t, more.Steps)
		assert.Zero(t, b.kept(ctx, t, s.token).ConsumedAtMs)
	})

	t.Run("who is not named", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		owner, s := b.owner(ctx, t, shut)
		b.rule(ctx, t, owner.acme, shut, "somebody else")

		b.refuses(ctx, t, Renewal{Token: s.token, TenantID: owner.acme, PastRule: true},
			connect.CodePermissionDenied, refusal.EntryPastRule)

		assert.Nil(t, b.visit(ctx, t, s.sid, owner.acme))
		assert.Empty(t, b.events.written())
	})
}

func TestWanted(t *testing.T) {
	t.Parallel()
	set := Settings{DefaultTenantID: "none"}
	long := strings.Repeat("a", tenantIDMost)
	cases := map[string]struct {
		ask    Renewal
		want   string
		code   connect.Code
		reason refusal.Reason
	}{
		"no company":                 {ask: Renewal{Token: "token"}},
		"a company":                  {ask: Renewal{Token: "token", TenantID: "Acme_1-b"}, want: "Acme_1-b"},
		"with spaces around it":      {ask: Renewal{Token: "token", TenantID: " acme\n"}, want: "acme"},
		"64 characters":              {ask: Renewal{Token: "token", TenantID: long}, want: long},
		"the default":                {ask: Renewal{Token: "token", TenantID: "none"}},
		"past the rule of a company": {ask: Renewal{Token: "token", TenantID: "acme", PastRule: true}, want: "acme"},
		"no token": {
			ask: Renewal{TenantID: "acme"}, code: connect.CodeUnauthenticated, reason: refusal.RefreshTokenMissing,
		},
		"65 characters": {
			ask: Renewal{Token: "token", TenantID: long + "a"}, code: connect.CodeInvalidArgument, reason: refusal.SessionTenantInvalid,
		},
		"a slash": {
			ask: Renewal{Token: "token", TenantID: "acme/beta"}, code: connect.CodeInvalidArgument, reason: refusal.SessionTenantInvalid,
		},
		"a letter of no id": {
			ask: Renewal{Token: "token", TenantID: "acmé"}, code: connect.CodeInvalidArgument, reason: refusal.SessionTenantInvalid,
		},
		"past the rule of nobody": {
			ask: Renewal{Token: "token", PastRule: true}, code: connect.CodeInvalidArgument, reason: refusal.SessionTenantInvalid,
		},
		"past the rule of the default": {
			ask:  Renewal{Token: "token", TenantID: "none", PastRule: true},
			code: connect.CodeInvalidArgument, reason: refusal.SessionTenantInvalid,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tenantID, err := wanted(c.ask, set)
			if c.reason != "" {
				enteringRefusedFor(t, err, c.code, c.reason)
				assert.Empty(t, tenantID)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, tenantID)
		})
	}
}

func TestStateOf(t *testing.T) {
	t.Parallel()
	ended := store.SessionRow{SID: "session", RevokedAtMs: 1, EndedWhy: whySignedOut}
	const seconds = enteringReplay / 1000
	used := func(ago, expiresAtMs int64) store.RefreshTokenRow {
		return store.RefreshTokenRow{ConsumedAtMs: enteringAt - ago, ExpiresAtMs: expiresAtMs}
	}
	retired := used(enteringHour, enteringAt+1)
	retired.RetiredAtMs = new(int64)
	retiredLong := retired
	retiredLong.ExpiresAtMs = enteringAt - enteringHour
	cases := map[string]struct {
		row     store.RefreshTokenRow
		session store.SessionRow
		seconds int64
		want    tokenState
	}{
		"good":                        {row: store.RefreshTokenRow{ExpiresAtMs: enteringAt + enteringHour}, want: tokenGood},
		"at its last millisecond":     {row: store.RefreshTokenRow{ExpiresAtMs: enteringAt + 1}, want: tokenGood},
		"ran out this moment":         {row: store.RefreshTokenRow{ExpiresAtMs: enteringAt}, want: tokenRanOut},
		"used this moment":            {row: used(0, enteringAt+1), seconds: seconds, want: tokenGood},
		"used, at its last moment":    {row: used(enteringReplay, enteringAt+1), seconds: seconds, want: tokenGood},
		"used, a moment too long ago": {row: used(enteringReplay+1, enteringAt+1), seconds: seconds, want: tokenSpent},
		"used in time, and ran out":   {row: used(1, enteringAt-1), seconds: seconds, want: tokenGood},
		"used long ago, and ran out":  {row: used(enteringHour, enteringAt), seconds: seconds, want: tokenCopy},
		"used long ago, one ms left":  {row: used(enteringHour, enteringAt+1), seconds: seconds, want: tokenSpent},
		"taken back, and ran out":     {row: retiredLong, seconds: seconds, want: tokenCopy},
		"used where no time is given": {row: used(0, enteringAt+1), want: tokenCopy},
		"taken back":                  {row: retired, seconds: seconds, want: tokenCopy},
		"taken back, and it is over":  {row: retired, session: ended, seconds: seconds, want: tokenOver},
		"its session ended":           {row: store.RefreshTokenRow{ExpiresAtMs: enteringAt + 1}, session: ended, want: tokenOver},
		"used, and its session ended": {row: used(1, enteringAt+1), session: ended, seconds: seconds, want: tokenOver},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stateOf(c.row, c.session, c.seconds, enteringAt))
		})
	}
}

func TestAdopt(t *testing.T) {
	t.Parallel()
	const anHourAgo, aMinuteAgo = enteringAt - enteringHour, enteringAt - enteringMinute
	cases := map[string]struct {
		row  store.RefreshTokenRow
		want int64
	}{
		"a token with no session":             {row: store.RefreshTokenRow{SessionStartedAtMs: anHourAgo, CreatedAtMs: aMinuteAgo}, want: anHourAgo},
		"one whose session was never written": {row: store.RefreshTokenRow{SID: "older session", SessionStartedAtMs: anHourAgo, CreatedAtMs: aMinuteAgo}, want: anHourAgo},
		"one that does not say when it began": {row: store.RefreshTokenRow{CreatedAtMs: aMinuteAgo}, want: aMinuteAgo},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			c.row.UserID, _ = b.person(ctx, t, "alice")
			token := b.token(ctx, t, c.row)

			renewed := b.renews(ctx, t, token, "")

			sid := b.kept(ctx, t, token).SID
			require.NotEmpty(t, sid)
			if c.row.SID != "" {
				assert.Equal(t, c.row.SID, sid)
			}
			assert.Equal(t, c.want, b.row(ctx, t, sid).CreatedAtMs, "it began when it did, and not now")
			next := b.kept(ctx, t, renewed.RefreshToken)
			assert.Equal(t, sid, next.SID)
			assert.Equal(t, c.want, next.SessionStartedAtMs)
			proofs, err := b.d.Proofs.Of(ctx, sid)
			require.NoError(t, err)
			require.Len(t, proofs, 1)
			assert.Equal(t, identity.WayEarlier, proofs[0].Way)
			assert.Equal(t, c.want, proofs[0].ProvedAtMs)

			b.renews(ctx, t, renewed.RefreshToken, "")
			live, err := storetest.LiveSessions(ctx, b.db, c.row.UserID)
			require.NoError(t, err)
			assert.Len(t, live, 1, "the next renewal finds the session")
		})
	}

	for name, sid := range map[string]string{"two at once with no session": "", "two at once with a sid": "older session"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t, enteringMost(4))
			userID, _ := b.person(ctx, t, "alice")
			row := b.kept(ctx, t, b.token(ctx, t, store.RefreshTokenRow{UserID: userID, SID: sid}))
			var got [2]*store.SessionRow
			var errs [2]error

			enteringAtOnce(
				func() { got[0], errs[0] = b.adopt(ctx, row) },
				func() { got[1], errs[1] = b.adopt(ctx, row) },
			)

			require.NoError(t, errs[0])
			require.NoError(t, errs[1])
			assert.Equal(t, got[0].SID, got[1].SID)
			live, err := storetest.LiveSessions(ctx, b.db, userID)
			require.NoError(t, err)
			assert.Len(t, live, 1)
		})
	}

	t.Run("an account that was switched off", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		userID, _ := b.person(ctx, t, "alice")
		token := b.token(ctx, t, store.RefreshTokenRow{UserID: userID})
		b.exec(ctx, t, `UPDATE users SET status = 'deactivated' WHERE id = $1`, userID)

		b.refuses(ctx, t, Renewal{Token: token}, connect.CodeFailedPrecondition, refusal.AccountNotActive)

		assert.Empty(t, b.kept(ctx, t, token).SID)
		live, err := storetest.LiveSessions(ctx, b.db, userID)
		require.NoError(t, err)
		assert.Empty(t, live)
	})
}

func TestReused(t *testing.T) {
	t.Parallel()

	t.Run("only its own session ends", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		copied, other := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
		b.renews(ctx, t, b.renews(ctx, t, copied.token, "").RefreshToken, "")
		row := b.kept(ctx, t, copied.token)
		b.later(enteringReplay + 1)

		_, err := b.Renew(b.from(ctx), Renewal{Token: copied.token})

		enteringRefusedFor(t, err, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)
		assert.Equal(t, identity.Whom{UserID: alice.id, SID: copied.sid, Why: whyRenewalReused}, enteringAbout(t, err))
		assert.Equal(t, whyRenewalReused, b.endedWhy(ctx, t, copied.sid))
		b.renews(ctx, t, other.token, "")
		b.refuses(ctx, t, Renewal{Token: copied.token}, connect.CodeUnauthenticated, refusal.SessionOver)
		lines := b.lines(ctx, t, auditEnded, alice.id)
		require.Len(t, lines, 1, "what ended does not end again")
		assert.Equal(t, "the refresh token "+row.ID, lines[0].Actor)
	})

	// older is a token that was used long ago, of a session that was never written.
	older := func(ctx context.Context, t *testing.T, b *enteringBench, userID, sid string) string {
		t.Helper()
		return b.token(ctx, t, store.RefreshTokenRow{UserID: userID, SID: sid, ConsumedAtMs: enteringAt - enteringHour})
	}

	t.Run("its session was never written", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		used := older(ctx, t, b, alice.id, "older session")
		newest := b.token(ctx, t, store.RefreshTokenRow{UserID: alice.id, SID: "older session"})
		other := b.session(ctx, t, alice.id, alice.own)

		b.refuses(ctx, t, Renewal{Token: used}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)

		assert.Equal(t, whyRenewalReused, b.endedWhy(ctx, t, "older session"))
		b.refuses(ctx, t, Renewal{Token: newest}, connect.CodeUnauthenticated, refusal.SessionOver)
		b.renews(ctx, t, other.token, "")
	})

	t.Run("it names no session", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		bob := b.member(ctx, t, "bob", alice.acme, identity.RoleMember)
		used := older(ctx, t, b, alice.id, "")
		hers := []enteringSession{b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.work)}
		his := b.session(ctx, t, bob.id, bob.own)

		b.refuses(ctx, t, Renewal{Token: used}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)

		for _, s := range hers {
			assert.Equal(t, whyRenewalReused, b.endedWhy(ctx, t, s.sid), "nobody can tell which of them it was")
		}
		b.renews(ctx, t, his.token, "")
	})

	t.Run("the session cannot be ended", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.renews(ctx, t, b.renews(ctx, t, s.token, "").RefreshToken, "")
		b.later(enteringReplay + 1)
		b.apps.fault = errEntering

		_, err := b.Renew(b.from(ctx), Renewal{Token: s.token})

		require.ErrorIs(t, err, errEntering, "nobody is told that it ended")
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
	})
}

// following makes the refresh token that comes after the one of a session, and writes nothing.
func (b *enteringBench) following(ctx context.Context, t *testing.T, s enteringSession) (string, store.RefreshTokenRow) {
	t.Helper()
	token, next, err := b.next(ctx, b.set, b.kept(ctx, t, s.token), b.row(ctx, t, s.sid))
	require.NoError(t, err)
	return token, next
}

func TestRotate(t *testing.T) {
	t.Parallel()

	t.Run("the next is there and the old one is used", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		other := b.token(ctx, t, store.RefreshTokenRow{UserID: alice.id, SID: s.sid}) // Its answer was given twice.
		elsewhere := b.session(ctx, t, alice.id, alice.own)
		a := b.admitted(ctx, t, s, "", false)
		token, next := b.following(ctx, t, s)

		written, err := b.rotate(b.from(ctx), a, b.kept(ctx, t, s.token), next)

		require.NoError(t, err)
		assert.True(t, written)
		assert.Equal(t, enteringAt, b.kept(ctx, t, s.token).ConsumedAtMs)
		b.refuses(ctx, t, Renewal{Token: other}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
		b.renews(ctx, t, token, "")
		b.renews(ctx, t, elsewhere.token, "")
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t, enteringMost(4))
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		a := b.admitted(ctx, t, s, "", false)
		used := b.kept(ctx, t, s.token)
		var tokens [2]string
		var rows [2]store.RefreshTokenRow
		for i := range tokens {
			tokens[i], rows[i] = b.following(ctx, t, s)
		}
		var written [2]bool
		var errs [2]error
		rotates := func(i int) func() {
			return func() { written[i], errs[i] = b.rotate(b.from(ctx), a, used, rows[i]) }
		}

		enteringAtOnce(rotates(0), rotates(1))

		won, lost := 0, 1
		if written[1] {
			won, lost = 1, 0
		}
		require.NoError(t, errs[won])
		require.NoError(t, errs[lost], "it is decided again, on a token that was just used")
		assert.True(t, written[won])
		assert.False(t, written[lost])
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
		b.refuses(ctx, t, Renewal{Token: tokens[lost]}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
		b.renews(ctx, t, tokens[won], "")
	})

	t.Run("the session ended a moment before", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		a := b.admitted(ctx, t, s, alice.acme, false)
		token, next := b.following(ctx, t, s)
		require.NoError(t, b.Session(ctx, s.sid, identity.End{Why: whySignedOut, By: alice.id}))

		written, err := b.rotate(b.from(ctx), a, b.kept(ctx, t, s.token), next)

		enteringRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
		assert.False(t, written)
		assert.False(t, b.inside(ctx, t, s.sid, alice.acme))
		b.refuses(ctx, t, Renewal{Token: token}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	})

	t.Run("the visit was ended a moment before", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.enters(ctx, t, s, alice.acme)
		a := b.admitted(ctx, t, s, alice.acme, false)
		_, next := b.following(ctx, t, s)
		b.later(enteringMinute)
		_, err := b.EndVisits(ctx, alice.acme, alice.id)
		require.NoError(t, err)

		written, err := b.rotate(b.from(ctx), a, b.kept(ctx, t, s.token), next)

		require.NoError(t, err)
		assert.False(t, written)
		assert.False(t, b.inside(ctx, t, s.sid, alice.acme))
		assert.Zero(t, b.kept(ctx, t, s.token).ConsumedAtMs, "the token is there to be decided on again")
		b.refuses(ctx, t, Renewal{Token: s.token, TenantID: alice.acme}, connect.CodeFailedPrecondition, refusal.EntryMoreProof)
	})

	t.Run("the account was switched off a moment before", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		a := b.admitted(ctx, t, s, "", false)
		_, next := b.following(ctx, t, s)
		b.exec(ctx, t, `UPDATE users SET status = 'deactivated' WHERE id = $1`, alice.id)

		written, err := b.rotate(b.from(ctx), a, b.kept(ctx, t, s.token), next)

		enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
		assert.False(t, written)
		assert.Zero(t, b.kept(ctx, t, s.token).ConsumedAtMs)
	})

	t.Run("something cannot be written", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		a := b.admitted(ctx, t, s, alice.acme, false)
		_, next := b.following(ctx, t, s)
		b.events.fault = errEntering

		written, err := b.rotate(b.from(ctx), a, b.kept(ctx, t, s.token), next)

		require.ErrorIs(t, err, errEntering)
		assert.False(t, written)
		assert.Nil(t, b.visit(ctx, t, s.sid, alice.acme))
		b.events.fault = nil
		b.renews(ctx, t, s.token, alice.acme)
	})
}

func TestDigestOf(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "e0f86a1300873f78f49b4b76805d54f8bd245cc3b381474980c07ff41a942ff1", digestOf("refresh token"))
	assert.NotEqual(t, digestOf("refresh token"), digestOf("Refresh token"))
}
