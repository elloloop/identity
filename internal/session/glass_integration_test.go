package session

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// glassRule takes nothing but Acme's own sign-in.
const glassRule = `{"ways":["company"]}`

// glassBob adds Bob, an owner of Acme whom its rule names, with a session that unlocked a passkey of his own a minute
// ago.
func (b *enteringBench) glassBob(ctx context.Context, t *testing.T) (enteringHuman, enteringSession) {
	t.Helper()
	bob := b.member(ctx, t, "bob", b.company(ctx, t, "Acme", "acme.example"), identity.RoleOwner)
	b.rule(ctx, t, bob.acme, glassRule, bob.id)
	s := b.session(ctx, t, bob.id)
	b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayPasskey, CredentialID: b.passkey(ctx, t, bob.id), TwoSteps: true})
	b.later(enteringMinute)
	return bob, s
}

func TestOneOwnerComesInPastTheRule(t *testing.T) {
	t.Parallel()

	t.Run("by a passkey of a minute ago", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		bob, s := b.glassBob(ctx, t)
		b.refuses(ctx, t, Renewal{Token: s.token, TenantID: bob.acme}, connect.CodeFailedPrecondition, refusal.EntryMoreProof)

		in, err := b.Renew(b.from(ctx), Renewal{Token: s.token, TenantID: bob.acme, PastRule: true})

		require.NoError(t, err)
		assert.Equal(t, bob.acme, in.TenantID)
		assert.Equal(t, identity.ProjectOf(ctx).Ways.Times.BreakGlassSeconds, in.ExpiresIn)
		claims := b.signer.last(t)
		assert.True(t, claims.BreakGlass)
		assert.Equal(t, bob.acme, claims.Tenant)
		visit := b.visit(ctx, t, s.sid, bob.acme)
		require.NotNil(t, visit)
		assert.Equal(t, enteringAt+enteringMinute, visit.GlassBrokenAtMs)
		lines := b.lines(ctx, t, auditPastRule, bob.id)
		require.Len(t, lines, 1)
		assert.Equal(t, bob.acme, lines[0].TenantID)
		told := b.events.written()
		require.Len(t, told, 1)
		assert.Equal(t, pastRuleUsed, told[0].Type)
		assert.Equal(t, bob.acme, told[0].TenantID)
		assert.Equal(t, bob.id, told[0].UserID)

		// The rule no longer names him, so the next time he is refused.
		b.rule(ctx, t, bob.acme, glassRule, "somebody else")
		b.refuses(ctx, t, Renewal{Token: in.RefreshToken, TenantID: bob.acme, PastRule: true},
			connect.CodePermissionDenied, refusal.EntryPastRule)
		assert.Len(t, b.events.written(), 1)
	})

	t.Run("from a network the rule does not take", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		bob, s := b.glassBob(ctx, t)
		b.rule(ctx, t, bob.acme, `{"networks":["198.51.100.0/24"]}`, bob.id)
		b.refuses(ctx, t, Renewal{Token: s.token, TenantID: bob.acme}, connect.CodePermissionDenied, refusal.EntryNetwork)

		_, err := b.Renew(b.from(ctx), Renewal{Token: s.token, TenantID: bob.acme, PastRule: true})

		require.NoError(t, err)
	})

	t.Run("nobody is in without the company being told", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		bob, s := b.glassBob(ctx, t)
		b.d.Events = glassEvents{b.events}

		in, err := b.Renew(b.from(ctx), Renewal{Token: s.token, TenantID: bob.acme, PastRule: true})

		require.ErrorIs(t, err, errEntering)
		assert.Zero(t, in)
		assert.Nil(t, b.visit(ctx, t, s.sid, bob.acme))
		assert.Empty(t, b.lines(ctx, t, auditPastRule, bob.id))
		assert.Zero(t, b.kept(ctx, t, s.token).ConsumedAtMs)
	})

	refused := map[string]struct {
		change func(ctx context.Context, t *testing.T, b *enteringBench, bob enteringHuman, s *enteringSession)
		code   connect.Code
		reason refusal.Reason
	}{
		"with one step": {
			change: func(ctx context.Context, t *testing.T, b *enteringBench, bob enteringHuman, s *enteringSession) {
				t.Helper()
				*s = b.session(ctx, t, bob.id, bob.own)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.EntryMoreProof,
		},
		"with a passkey he did not unlock": {
			change: func(ctx context.Context, t *testing.T, b *enteringBench, bob enteringHuman, s *enteringSession) {
				t.Helper()
				*s = b.session(ctx, t, bob.id)
				b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayPasskey, CredentialID: b.passkey(ctx, t, bob.id)})
			},
			code: connect.CodeFailedPrecondition, reason: refusal.EntryMoreProof,
		},
		"with two steps of too long ago": {
			change: func(ctx context.Context, t *testing.T, b *enteringBench, _ enteringHuman, _ *enteringSession) {
				t.Helper()
				b.later(identity.ProjectOf(ctx).Ways.Times.RecentSeconds * 1000)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.EntryMoreProof,
		},
		"with a passkey that is Acme's": {
			change: func(ctx context.Context, t *testing.T, b *enteringBench, bob enteringHuman, _ *enteringSession) {
				t.Helper()
				b.exec(ctx, t, `INSERT INTO credentials_under_tenant (project_id, kind, credential_id, user_id, tenant_id, added_at_ms)
					SELECT project_id, 'passkey', credential_id, user_id, $2, $3 FROM passkeys WHERE user_id = $1`, bob.id, bob.acme, enteringAt)
			},
			// He has no other second step, and one he adds now is no proof of who he is.
			code: connect.CodePermissionDenied, reason: refusal.EntryPastRule,
		},
		"an owner who is not named": {
			change: func(ctx context.Context, t *testing.T, b *enteringBench, bob enteringHuman, _ *enteringSession) {
				t.Helper()
				b.rule(ctx, t, bob.acme, glassRule, "somebody else")
			},
			code: connect.CodePermissionDenied, reason: refusal.EntryPastRule,
		},
		"somebody named who is no owner": {
			change: glassChanged(`UPDATE tenant_memberships SET role = 'admin' WHERE id = $1`),
			code:   connect.CodePermissionDenied, reason: refusal.EntryPastRule,
		},
		"an owner who is paused": {
			change: glassChanged(`UPDATE tenant_memberships SET status = 'paused', paused_reason = 'address_taken_back' WHERE id = $1`),
			code:   connect.CodePermissionDenied, reason: refusal.EntryAddressGone,
		},
		"an owner who is suspended": {
			change: glassChanged(`UPDATE tenant_memberships SET status = 'suspended' WHERE id = $1`),
			code:   connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"an owner whose place ended": {
			change: glassChanged(`UPDATE tenant_memberships SET ends_at_ms = 1800000000000 WHERE id = $1`),
			code:   connect.CodePermissionDenied, reason: refusal.EntryEnded,
		},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			bob, s := b.glassBob(ctx, t)
			c.change(ctx, t, b, bob, &s)

			b.refuses(ctx, t, Renewal{Token: s.token, TenantID: bob.acme, PastRule: true}, c.code, c.reason)

			assert.False(t, b.inside(ctx, t, s.sid, bob.acme))
			assert.Empty(t, b.events.written())
			assert.Empty(t, b.lines(ctx, t, auditPastRule, bob.id))
			assert.Zero(t, b.kept(ctx, t, s.token).ConsumedAtMs)
		})
	}
}

// glassChanged is one statement about the place of Bob, whose id is $1.
func glassChanged(sql string) func(context.Context, *testing.T, *enteringBench, enteringHuman, *enteringSession) {
	return func(ctx context.Context, t *testing.T, b *enteringBench, bob enteringHuman, _ *enteringSession) {
		t.Helper()
		b.exec(ctx, t, sql, bob.place)
	}
}

// glassEvents writes the audit list and cannot write an event.
type glassEvents struct{ *enteringEvents }

func (glassEvents) Write(context.Context, ...identity.Event) error { return errEntering }
