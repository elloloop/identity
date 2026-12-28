package session

import (
	"context"
	"strconv"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// enteringRounds is how often two calls are made to meet, as each time another of them may be first.
const enteringRounds = 100

// enteringMeet has the first two that call it wait for each other. Whoever comes later goes on.
func enteringMeet() func() {
	var came atomic.Int32
	met := make(chan struct{})
	return func() {
		if came.Add(1) == 2 {
			close(met)
		}
		<-met
	}
}

func TestRenewalsAtTheSameMoment(t *testing.T) {
	t.Parallel()

	t.Run("two with one token", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t, enteringMost(4))
		alice := b.alice(ctx, t)
		var last enteringSession
		var newest string
		for n := range enteringRounds {
			s := b.session(ctx, t, alice.id, alice.own)
			tenantID := ""
			if n%2 == 1 {
				tenantID = alice.acme
			}
			b.signer.before = enteringMeet() // Both have read the token as good before either uses it.
			var renewed [2]Renewed
			var errs [2]error
			renews := func(i int) func() {
				return func() { renewed[i], errs[i] = b.Renew(b.from(ctx), Renewal{Token: s.token, TenantID: tenantID}) }
			}

			enteringAtOnce(renews(0), renews(1))

			b.signer.before = nil
			for i := range renewed {
				require.NoError(t, errs[i], enteringRound(n))
				require.Equal(t, tenantID, renewed[i].TenantID, enteringRound(n))
				newest = b.renews(ctx, t, renewed[i].RefreshToken, tenantID).RefreshToken
			}
			require.Empty(t, b.endedWhy(ctx, t, s.sid), enteringRound(n))
			last = s
		}

		b.later(enteringReplay + 1)
		b.refuses(ctx, t, Renewal{Token: last.token}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)
		b.refuses(ctx, t, Renewal{Token: newest}, connect.CodeUnauthenticated, refusal.SessionOver)
		live, err := storetest.LiveSessions(ctx, b.db, alice.id)
		require.NoError(t, err)
		assert.Len(t, live, enteringRounds-1, "a used token that is sent too late ends its own session alone")
	})

	cases := map[string]struct {
		against func(ctx context.Context, b *enteringBench, alice enteringHuman, s enteringSession) error
		refused []refusal.Reason // What the renewal may be told, where it came second.
		after   refusal.Reason   // What a renewal for the company is told from then on.
		over    bool             // The session is over, and not only the way into the company.
	}{
		"the end of the session": {
			against: func(ctx context.Context, b *enteringBench, alice enteringHuman, s enteringSession) error {
				return b.Session(ctx, s.sid, identity.End{Why: whySignedOut, By: alice.id})
			},
			refused: []refusal.Reason{refusal.SessionOver}, after: refusal.SessionOver, over: true,
		},
		"the suspension of the account": {
			against: func(ctx context.Context, b *enteringBench, alice enteringHuman, _ enteringSession) error {
				return b.suspends(ctx, alice.id)
			},
			refused: []refusal.Reason{refusal.SessionOver, refusal.AccountNotActive}, after: refusal.SessionOver, over: true,
		},
		"the end of the visit": {
			against: func(ctx context.Context, b *enteringBench, alice enteringHuman, _ enteringSession) error {
				_, err := b.EndVisits(ctx, alice.acme, alice.id)
				return err
			},
			refused: []refusal.Reason{refusal.EntryMoreProof}, after: refusal.EntryMoreProof,
		},
		"the end of the place": {
			against: func(ctx context.Context, b *enteringBench, alice enteringHuman, _ enteringSession) error {
				return b.db.InTx(ctx, func(ctx context.Context) error {
					if _, err := b.db.Exec(ctx, `UPDATE tenant_memberships SET status = 'suspended' WHERE id = $1`, alice.place); err != nil {
						return err
					}
					_, err := b.EndPlace(ctx, alice.place)
					return err
				})
			},
			refused: []refusal.Reason{refusal.TenantNotMember}, after: refusal.TenantNotMember,
		},
		"a stricter rule": {
			against: func(ctx context.Context, b *enteringBench, alice enteringHuman, _ enteringSession) error {
				_, err := b.db.Exec(ctx, `UPDATE tenant_rules SET members = '{"address":"the_one_they_belong_by"}', version = version + 1
					WHERE tenant_id = $1`, alice.acme)
				return err
			},
			refused: []refusal.Reason{refusal.EntryMoreProof}, after: refusal.EntryMoreProof,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t, enteringMost(4))
			acme := b.company(ctx, t, "Acme", "acme.example")
			for n := range enteringRounds {
				b.rule(ctx, t, acme, `{}`)
				alice := b.member(ctx, t, "alice"+strconv.Itoa(n), acme, identity.RoleMember)
				s := b.session(ctx, t, alice.id, alice.own)
				// Every second time the other call waits until the renewal was decided, and meets it as it writes.
				decided := make(chan struct{})
				if n%2 == 0 {
					close(decided)
				} else {
					b.signer.once(func() { close(decided) })
				}
				var renewed Renewed
				var err, againstErr error

				enteringAtOnce(
					func() { renewed, err = b.Renew(b.from(ctx), Renewal{Token: s.token, TenantID: acme}) },
					func() {
						<-decided
						againstErr = c.against(ctx, b, alice, s)
					},
				)

				require.NoError(t, againstErr, enteringRound(n))
				newest := s.token
				if err == nil {
					newest = renewed.RefreshToken
				} else {
					require.Contains(t, c.refused, reasonOf(err), "%s: %v", enteringRound(n), err)
				}
				_, err = b.Renew(b.from(ctx), Renewal{Token: newest, TenantID: acme})
				require.Equal(t, c.after, reasonOf(err), "%s: %v", enteringRound(n), err)
				if c.over {
					b.refuses(ctx, t, Renewal{Token: newest}, connect.CodeUnauthenticated, refusal.SessionOver)
				} else {
					b.renews(ctx, t, newest, "")
				}
			}
		})
	}
}

// enteringCutAt loses the connection at one statement of do, counted from 0, and says how many do sent. Where they are
// no more than that, nothing was lost.
func enteringCutAt(cut *storetest.Cut, at int, do func()) int {
	sent := 0
	cut.When(func(string) storetest.Fate {
		sent++
		if sent == at+1 {
			return storetest.Lost
		}
		return storetest.Answered
	})
	do()
	cut.When(nil)
	return sent
}

func TestARenewalIsCutOff(t *testing.T) {
	t.Parallel()
	const most = 200 // Far more statements than either call sends.

	t.Run("a renewal, at each of its statements", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b, ctx := newEnteringBench(t, cut.Into)
		acme := b.company(ctx, t, "Acme", "acme.example")
		whole := false
		for at := 0; !whole; at++ {
			require.Less(t, at, most)
			alice := b.member(ctx, t, "alice"+strconv.Itoa(at), acme, identity.RoleMember)
			s := b.session(ctx, t, alice.id, alice.own)
			var renewed Renewed
			var err error

			whole = enteringCutAt(cut, at, func() {
				renewed, err = b.Renew(b.from(ctx), Renewal{Token: s.token, TenantID: acme})
			}) <= at

			newest := s.token
			if err == nil {
				newest = renewed.RefreshToken
			}
			require.Equal(t, b.inside(ctx, t, s.sid, acme), len(b.lines(ctx, t, auditEntered, alice.id)) == 1,
				"cut at statement %d: a visit and its line are there together, or neither is", at)
			require.Empty(t, b.endedWhy(ctx, t, s.sid), "cut at statement %d", at)
			b.renews(ctx, t, newest, acme)
			if whole {
				require.NoError(t, err)
			}
		}
	})

	t.Run("an entry, at each of its statements", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b, ctx := newEnteringBench(t, cut.Into)
		acme := b.company(ctx, t, "Acme", "acme.example")
		whole := false
		for at := 0; !whole; at++ {
			require.Less(t, at, most)
			alice := b.member(ctx, t, "alice"+strconv.Itoa(at), acme, identity.RoleMember)
			s := b.session(ctx, t, alice.id, alice.own)
			var err error

			whole = enteringCutAt(cut, at, func() { _, err = b.Enter(b.calls(ctx, s), s.sid, acme) }) <= at

			inside := b.inside(ctx, t, s.sid, acme)
			require.Equal(t, inside, len(b.lines(ctx, t, auditEntered, alice.id)) == 1,
				"cut at statement %d: a visit and its line are there together, or neither is", at)
			require.Equal(t, err == nil, inside, "cut at statement %d", at)
			b.renews(ctx, t, s.token, acme)
			if whole {
				require.NoError(t, err)
			}
		}
	})

	t.Run("the signer is down", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.signer.fault = errEntering

		b.refuses(ctx, t, Renewal{Token: s.token, TenantID: alice.acme}, connect.CodeUnavailable, refusal.SessionNotSigned)

		assert.Zero(t, b.kept(ctx, t, s.token).ConsumedAtMs)
		assert.Nil(t, b.visit(ctx, t, s.sid, alice.acme))
		b.signer.fault = nil
		b.renews(ctx, t, s.token, alice.acme)
	})
}
