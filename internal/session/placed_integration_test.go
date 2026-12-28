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

// A session from before proofs were kept does not say how it was opened. Where the account has ways of more than one
// side it ends when it is first used, and is refused like any other that is over.
func TestASessionThatCannotSayWhatItOpens(t *testing.T) {
	t.Parallel()
	uses := map[string]func(ctx context.Context, b *enteringBench, s enteringSession, tenantID string) error{
		"a renewal": func(ctx context.Context, b *enteringBench, s enteringSession, _ string) error {
			_, err := b.Renew(b.from(ctx), Renewal{Token: s.token})
			return err
		},
		"a renewal at the company": func(ctx context.Context, b *enteringBench, s enteringSession, tenantID string) error {
			_, err := b.Renew(b.from(ctx), Renewal{Token: s.token, TenantID: tenantID})
			return err
		},
		"coming in at the company": func(ctx context.Context, b *enteringBench, s enteringSession, tenantID string) error {
			_, err := b.Enter(b.calls(ctx, s), s.sid, tenantID)
			return err
		},
		"the list of companies": func(ctx context.Context, b *enteringBench, s enteringSession, _ string) error {
			_, _, err := b.Mine(b.calls(ctx, s))
			return err
		},
	}
	accounts := map[string]struct {
		change func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman, s enteringSession)
		ends   bool
	}{
		"ways of her own and of a company": {ends: true},
		"ways of two companies": {ends: true, change: func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman, _ enteringSession) {
			t.Helper()
			b.beta(ctx, t, alice.id, "alice")
			b.exec(ctx, t, `DELETE FROM identifiers WHERE id = $1`, alice.own)
		}},
		"ways of one company": {change: func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman, _ enteringSession) {
			t.Helper()
			b.exec(ctx, t, `DELETE FROM identifiers WHERE id = $1`, alice.own)
		}},
		"both, and one proved since": {change: func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman, s enteringSession) {
			t.Helper()
			b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: alice.work})
		}},
	}
	for account, a := range accounts {
		for use, asks := range uses {
			t.Run(account+", at "+use, func(t *testing.T) {
				t.Parallel()
				b, ctx := newEnteringBench(t)
				b.set.TenantTokens = true
				alice := b.alice(ctx, t)
				s := b.session(ctx, t, alice.id)
				b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayEarlier})
				if a.change != nil {
					a.change(ctx, t, b, alice, s)
				}
				b.later(enteringMinute)

				err := asks(ctx, b, s, alice.acme)

				if !a.ends {
					require.NoError(t, err)
					assert.Empty(t, b.endedWhy(ctx, t, s.sid))
					return
				}
				enteringRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
				b.endingEach(ctx, t, whyWayUnknown, s)
				assert.Equal(t, []string{whyWayUnknown}, enteringSays(t, "why", b.lines(ctx, t, auditEnded, alice.id)))
				_, again := b.Renew(b.from(ctx), Renewal{Token: s.token})
				enteringRefusedFor(t, again, connect.CodeUnauthenticated, refusal.SessionOver)
				assert.Equal(t, again.Error(), err.Error(), "it reads as any session that is over")
			})
		}
	}
}
