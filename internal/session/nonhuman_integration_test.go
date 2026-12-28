package session

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// besides is how many rows the part that checks keys keeps beside the sessions of a non-human identity.
func (b *openingBench) besides(ctx context.Context, t *testing.T, identityID string) int {
	t.Helper()
	var rows int
	require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM non_human_identity_sessions WHERE project_id = $1 AND identity_id = $2`,
		identity.ProjectOf(ctx).ID, identityID).Scan(&rows))
	return rows
}

// listed are the sids of the live sessions that a non-human identity is shown on its session, in no order.
func (b *openingBench) listed(ctx context.Context, t *testing.T, identityID, sid string) []string {
	t.Helper()
	sessions, err := b.List(openingProgram(ctx, identityID, sid))
	require.NoError(t, err)
	sids := make([]string, len(sessions))
	for i, one := range sessions {
		sids[i] = one.SID
	}
	return sids
}

func TestAnIdentityHasASessionLikeAnyOther(t *testing.T) {
	t.Parallel()

	t.Run("it begins with the row beside it, or neither is there", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		reports := b.program(ctx, t, b.alice(ctx, t).id)
		var undone string
		err := b.db.InTx(ctx, func(ctx context.Context) error {
			var err error
			undone, err = b.Begin(ctx, reports, openingStart)
			require.NoError(t, err)
			require.NoError(t, b.d.NonHumans.Insert(ctx, openingRun(ctx, undone, reports)))
			return errOpening
		})
		require.ErrorIs(t, err, errOpening)
		assert.Equal(t, openingKept{}, b.kept(ctx, t, reports))
		assert.Zero(t, b.besides(ctx, t, reports))
		openingRefused(t, b.Used(ctx, undone, ""), connect.CodeUnauthenticated, refusal.SessionOver)

		sid := b.runs(ctx, t, reports)
		assert.Equal(t, openingKept{Sessions: 1}, b.kept(ctx, t, reports))
		assert.Equal(t, 1, b.besides(ctx, t, reports))
		require.NoError(t, b.Used(ctx, sid, ""))
		assert.Equal(t, []string{sid}, b.listed(ctx, t, reports, sid))
	})

	t.Run("its token says what it is and where", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		reports := b.program(ctx, t, alice.id)
		b.member(ctx, t, alice.acme, reports, "")
		of := identity.Claims{Kind: identity.ClaimNonHuman, Opens: identity.OpensAccount, AuthTime: openingStart / 1000}
		atAcme := of
		atAcme.Tenant, atAcme.TenantRole = alice.acme, identity.RoleMember
		for name, c := range map[string]struct {
			claims identity.Claims
			names  []string
		}{
			"in no company": {of, openingNamed("opens", "auth_time")},
			"in Acme":       {atAcme, openingNamed("opens", "auth_time", "tenant_role")},
		} {
			sid := b.runs(ctx, t, reports, func(n *store.NonHumanSession) { n.TenantID = c.claims.Tenant })
			token, err := b.Sign(ctx, reports, sid, c.claims, 900)
			require.NoError(t, err, name)
			assert.Equal(t, c.names, openingNames(t, token), name)
			read := b.says(t, token, 900)
			assert.Equal(t, reports, read.Sub, name)
			assert.Equal(t, sid, read.SID, name)
			assert.Equal(t, "Reports", read.Name, name)
			assert.Equal(t, c.claims, ClaimsOf(&read), name)
		}
	})

	for name, c := range map[string]struct {
		// ends ends sessions of the identity, on its session sid, which has another beside it.
		ends  func(ctx context.Context, b *openingBench, identityID, sid, other string) error
		this  string // Why the session it asked on ended, and empty where it goes on.
		other string
	}{
		"it signs out": {
			ends: func(ctx context.Context, b *openingBench, _, _, _ string) error { return b.SignOut(ctx, "") },
			this: "signed_out",
		},
		"it ends another of its sessions": {
			ends:  func(ctx context.Context, b *openingBench, _, _, other string) error { return b.Revoke(ctx, other) },
			other: "signed_out_elsewhere",
		},
		"it ends the one it asks on": {
			ends: func(ctx context.Context, b *openingBench, _, sid, _ string) error { return b.Revoke(ctx, sid) },
			this: "signed_out",
		},
		"it signs out everywhere": {
			ends: func(ctx context.Context, b *openingBench, _, _, _ string) error {
				_, err := b.SignOutEverywhere(ctx, "")
				return err
			},
			this: "signed_out_everywhere", other: "signed_out_everywhere",
		},
		"its account ends": {
			ends: func(ctx context.Context, b *openingBench, identityID, _, _ string) error {
				_, err := b.Sessions(ctx, identity.ProjectOf(ctx).ID, identityID, identity.End{Why: "account_closed", By: "staff"})
				return err
			},
			this: "account_closed", other: "account_closed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			alice := b.alice(ctx, t)
			reports := b.program(ctx, t, alice.id)
			sid, other := b.runs(ctx, t, reports), b.runs(ctx, t, reports)
			owners := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
			assert.ElementsMatch(t, []string{sid, other}, b.listed(ctx, t, reports, sid))

			require.NoError(t, c.ends(openingProgram(ctx, reports, sid), b, reports, sid, other))
			var goOn []string
			ended := 0
			for one, why := range map[string]string{sid: c.this, other: c.other} {
				if why == "" {
					goOn = append(goOn, one)
					require.NoError(t, b.Used(ctx, one, ""))
					continue
				}
				ended++
				row, err := b.d.Sessions.Get(ctx, one)
				require.NoError(t, err)
				require.NotNil(t, row)
				assert.Equal(t, why, row.EndedWhy)
				assert.Equal(t, openingStart, row.RevokedAtMs)
				openingRefused(t, b.Used(ctx, one, ""), connect.CodeUnauthenticated, refusal.SessionOver)
			}
			assert.ElementsMatch(t, goOn, b.listed(ctx, t, reports, sid))
			assert.Len(t, b.lines(ctx, t, "session_ended", reports), ended)
			require.NoError(t, b.Used(ctx, owners.SID, ""), "what its owner has open goes on")
		})
	}

	t.Run("the sweep of sessions nobody renewed leaves it alone", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		reports := b.program(ctx, t, alice.id)
		sid := b.runs(ctx, t, reports)
		owners := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})

		b.clock.Store(openingStart + 31*openingDay)
		swept, err := b.SweepSessions(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, swept)
		openingRefused(t, b.Used(ctx, owners.SID, ""), connect.CodeUnauthenticated, refusal.SessionOver)
		require.NoError(t, b.Used(ctx, sid, ""))
		assert.Equal(t, []string{sid}, b.listed(ctx, t, reports, sid))
	})

	t.Run("it lasts as long as Acme's rule lets it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		reports := b.program(ctx, t, alice.id)
		b.member(ctx, t, alice.acme, reports, "")
		begins := func() (string, error) {
			var sid string
			err := b.db.InTx(ctx, func(ctx context.Context) error {
				idle, longest, err := b.Limits(ctx, alice.acme)
				if err != nil {
					return err
				}
				if sid, err = b.Begin(ctx, reports, openingStart); err != nil {
					return err
				}
				return b.d.NonHumans.Insert(ctx, openingRun(ctx, sid, reports, func(n *store.NonHumanSession) {
					n.TenantID, n.ExpiresAtMs, n.IdleTimeoutMs = alice.acme, openingStart+longest, idle
				}))
			})
			return sid, err
		}

		b.asks(ctx, t, alice.acme, `{"idle_seconds":900,"again_after_seconds":3600}`)
		sid, err := begins()
		require.NoError(t, err)
		sessions, err := b.List(openingProgram(ctx, reports, sid))
		require.NoError(t, err)
		require.Len(t, sessions, 1)
		assert.Equal(t, openingStart+900*openingSecond, sessions[0].ExpiresAtMs, "nobody renewed it yet")
		b.clock.Store(openingStart + 900*openingSecond)
		assert.Empty(t, b.listed(ctx, t, reports, sid))

		before := b.kept(ctx, t, reports)
		b.asks(ctx, t, alice.acme, `{"address":"nowhere"}`)
		_, err = begins()
		openingFault(t, err)
		assert.Equal(t, before, b.kept(ctx, t, reports), "with a rule that does not read nothing begins")
		assert.Equal(t, 1, b.besides(ctx, t, reports))
	})
}
