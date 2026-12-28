package store_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// TestSessionRowsUnderRaces lets calls that want the same rows meet, a hundred times each. A round that ends in a
// deadlock fails, as its error comes back. A second project has rows of the same names all along, and keeps them.
func TestSessionRowsUnderRaces(t *testing.T) {
	t.Parallel()
	const rounds, callers = 100, 20
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = callers })
	other := storetest.Project(t, db)
	both := []context.Context{ctx, other}
	for _, ctx := range both {
		storetest.Accounts(ctx, t, db, rounds)
		visitCompany(ctx, t, db, "acme")
	}
	sessions, tokens, proofs := store.NewSessions(db), store.NewRefreshTokens(db), store.NewSessionProofs(db)
	visits, qr := store.NewTenantVisits(db), store.NewQRLogins(db)

	t.Run("a refresh token used by twenty is used by one", func(t *testing.T) {
		for n := range rounds {
			hash := "token " + strconv.Itoa(n)
			for _, ctx := range both {
				refreshAdd(ctx, t, db, "renewed", storetest.AccountID(ctx, n+1), func(row *store.RefreshTokenRow) { row.TokenHash = hash })
			}
			used := make([]bool, callers)
			calls := make([]func(context.Context) error, callers)
			for i := range calls {
				calls[i] = func(ctx context.Context) (err error) {
					used[i], err = tokens.Consume(ctx, hash, sessionNow+int64(i))
					return err
				}
			}
			sessionAtOnce(ctx, t, db, calls...)

			var by []int64
			for i, one := range used {
				if one {
					by = append(by, sessionNow+int64(i))
				}
			}
			require.Equal(t, []int64{refreshRead(ctx, t, db, hash).ConsumedAtMs}, by)
		}
	})

	t.Run("a session ended for two reasons has the one of whoever ended it", func(t *testing.T) {
		reasons := []string{"signed_out", "by_staff"}
		for n := range rounds {
			sid := "ended " + strconv.Itoa(n)
			for _, ctx := range both {
				sessionAdd(ctx, t, db, sid, storetest.AccountID(ctx, n+1))
			}
			var one, two []store.Ended
			sessionAtOnce(ctx, t, db, func(ctx context.Context) (err error) {
				one, err = sessions.End(ctx, []string{sid}, reasons[0], sessionNow)
				return err
			}, func(ctx context.Context) (err error) {
				two, err = sessions.EndOf(ctx, storetest.AccountID(ctx, n+1), reasons[1], sessionNow)
				return err
			})

			want := reasons[0]
			if len(two) == 1 {
				want = reasons[1]
			}
			require.Equal(t, []store.Ended{{SID: sid, UserID: storetest.AccountID(ctx, n+1)}}, append(one, two...))
			require.Equal(t, want, sessionRead(ctx, t, db, sid).EndedWhy)
		}
	})

	t.Run("an entry on what was read before an admin ended the visit never leaves it open", func(t *testing.T) {
		for n := range rounds {
			sid := "visit " + strconv.Itoa(n)
			var was identity.TenantVisit
			for _, project := range both {
				userID := storetest.AccountID(project, n+1)
				place := visitPlace(project, t, db, "acme", userID)
				sessionAdd(project, t, db, sid, userID)
				visit := visitAdd(project, t, db, identity.TenantVisit{
					SID: sid, TenantID: visitID(project, "acme"), MembershipID: place, EnteredAtMs: 100, LastUsedAtMs: 100,
				})
				if project == ctx {
					was = visit
				}
			}
			again := was
			again.EnteredAtMs, again.LastUsedAtMs = 200, 200
			var ended []store.VisitEnded
			var written bool
			sessionAtOnce(ctx, t, db, func(ctx context.Context) (err error) {
				written, err = visits.Write(ctx, again, was)
				return err
			}, func(ctx context.Context) (err error) {
				ended, err = visits.EndIn(ctx, was.TenantID, []string{storetest.AccountID(ctx, n+1)}, 300)
				return err
			})

			want := was
			want.EnteredAtMs, want.EndedAtMs = 0, 300
			if written {
				want.LastUsedAtMs = 200
			}
			require.Equal(t, []store.VisitEnded{{SID: sid, UserID: storetest.AccountID(ctx, n+1)}}, ended)
			require.Equal(t, &want, visitRead(ctx, t, db, sid, "acme"))
			late, err := visits.Write(ctx, again, was)
			require.NoError(t, err)
			require.False(t, late, "it was ended since it was read")
		}
	})

	t.Run("proofs dropped by two that name them in opposite orders", func(t *testing.T) {
		for n := range rounds {
			round := " " + strconv.Itoa(n)
			address, phone, login, kept := "address"+round, "phone"+round, "login"+round, "kept"+round
			a, b, c := "a"+round, "b"+round, "c"+round
			for _, ctx := range both {
				for sid, made := range map[string][]string{a: {address, phone}, b: {phone, login}, c: {address, login, kept}} {
					sessionAdd(ctx, t, db, sid, storetest.AccountID(ctx, n+1))
					for _, id := range made {
						sessionProofAdd(ctx, t, db, sid, func(p *identity.SessionProof) { p.IdentifierID = id })
					}
				}
			}
			var one, two []store.ProofSession
			sessionAtOnce(ctx, t, db, func(ctx context.Context) (err error) {
				one, err = proofs.DropMadeWith(ctx, []string{address, phone})
				return err
			}, func(ctx context.Context) (err error) {
				two, err = proofs.DropMadeWith(ctx, []string{login, phone})
				return err
			})

			var without []string
			for _, touched := range append(one, two...) {
				if !touched.Left {
					without = append(without, touched.SID)
				}
			}
			require.ElementsMatch(t, []string{a, b}, without, "each session that has none left is said to have none once")
			require.Empty(t, sessionProofsOf(ctx, t, db, a))
			require.Empty(t, sessionProofsOf(ctx, t, db, b))
			require.Len(t, sessionProofsOf(ctx, t, db, c), 1)
		}
	})

	t.Run("a sign-in on a new device is decided by one and collected by one", func(t *testing.T) {
		for n := range rounds {
			id := "device " + strconv.Itoa(n)
			for _, ctx := range both {
				qrAdd(ctx, t, db, id)
			}
			var decided, collected [2]bool
			decide := func(i int) func(context.Context) error {
				return func(ctx context.Context) (err error) {
					decided[i], err = qr.Decide(ctx, store.QRLoginRow{
						SessionID: id, Status: "approved", UserID: storetest.AccountID(ctx, i+1), UpdatedAtMs: sessionNow,
					})
					return err
				}
			}
			collect := func(i int) func(context.Context) error {
				return func(ctx context.Context) (err error) {
					collected[i], err = qr.Consume(ctx, id, sessionNow)
					return err
				}
			}
			sessionAtOnce(ctx, t, db, decide(0), decide(1))
			sessionAtOnce(ctx, t, db, collect(0), collect(1))

			require.NotEqual(t, decided[0], decided[1])
			require.NotEqual(t, collected[0], collected[1])
			by := storetest.AccountID(ctx, 1)
			if decided[1] {
				by = storetest.AccountID(ctx, 2)
			}
			row := qrRead(ctx, t, db, id)
			require.Equal(t, by, row.UserID)
			require.Equal(t, "consumed", row.Status)
		}
	})

	for _, kept := range []struct {
		what, sql string
		want      int
	}{
		{what: "tokens", sql: `SELECT count(*) FROM refresh_tokens WHERE project_id = $1 AND consumed_at_ms = 0`, want: rounds},
		{what: "sessions", sql: `SELECT count(*) FROM sessions WHERE project_id = $1 AND revoked_at_ms = 0`, want: 5 * rounds},
		{what: "visits", sql: `SELECT count(*) FROM tenant_visits WHERE project_id = $1 AND entered_at_ms = 100 AND ended_at_ms = 0`, want: rounds},
		{what: "proofs", sql: `SELECT count(*) FROM session_proofs WHERE project_id = $1`, want: 7 * rounds},
		{what: "requests", sql: `SELECT count(*) FROM qr_login_sessions WHERE project_id = $1 AND status = 'pending'`, want: rounds},
	} {
		got, err := store.One[int](other, db, kept.sql, identity.ProjectOf(other).ID)
		require.NoError(t, err)
		assert.Equal(t, kept.want, *got, "the %s of the second project", kept.what)
	}
}
