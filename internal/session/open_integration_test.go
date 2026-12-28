package session

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// finishes opens a session as the end of a proof does: in the transaction that writes when the address was proved. It
// ends that transaction with an error where after is one.
func (b *openingBench) finishes(ctx context.Context, n identity.NewSession, after error) (identity.SignedIn, error) {
	var in identity.SignedIn
	err := b.db.InTx(ctx, func(ctx context.Context) error {
		_, err := b.db.Exec(ctx, `UPDATE identifiers SET proved_at_ms = $2 WHERE user_id = $1`, n.UserID, openingStart)
		if err != nil {
			return err
		}
		if in, err = b.Open(ctx, n); err != nil {
			return err
		}
		return after
	})
	return in, err
}

// provedNow is how many addresses of an account a finished proof wrote.
func (b *openingBench) provedNow(ctx context.Context, t *testing.T, userID string) int {
	t.Helper()
	var proved int
	require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM identifiers WHERE user_id = $1 AND proved_at_ms = $2`,
		userID, openingStart).Scan(&proved))
	return proved
}

func TestASessionIsOpenedWithItsProof(t *testing.T) {
	t.Parallel()

	t.Run("it is there with its proof, or neither is", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		n := identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)}

		undone, err := b.finishes(ctx, n, errOpening)
		require.ErrorIs(t, err, errOpening)
		assert.Equal(t, openingKept{}, b.kept(ctx, t, alice.id))
		assert.Zero(t, b.provedNow(ctx, t, alice.id))
		openingRefused(t, b.Used(ctx, undone.SID, ""), connect.CodeUnauthenticated, refusal.SessionOver)
		_, err = b.Renew(ctx, Renewal{Token: undone.RefreshToken})
		openingRefused(t, err, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)

		in, err := b.finishes(ctx, n, nil)
		require.NoError(t, err)
		assert.Equal(t, openingKept{Sessions: 1, Proofs: 1, Tokens: 1, In: 1}, b.kept(ctx, t, alice.id))
		assert.Equal(t, 1, b.provedNow(ctx, t, alice.id))
		require.NoError(t, b.Used(ctx, in.SID, ""))
		listed, err := b.List(b.calls(ctx, alice.id, in.SID))
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, in.SID, listed[0].SID)
		assert.True(t, listed[0].Current)
		_, err = b.Renew(ctx, Renewal{Token: in.RefreshToken})
		require.NoError(t, err)
	})

	for name, c := range map[string]struct {
		sql    string
		reason refusal.Reason
	}{
		"nobody comes in with a suspended account": {`UPDATE users SET status = 'suspended' WHERE id = $1`, refusal.AccountNotActive},
		"nor with a closed one":                    {`DELETE FROM users WHERE id = $1`, refusal.AccountNotActive},
		"nor with a merged one":                    {`UPDATE users SET merged_into_user_id = 'another' WHERE id = $1`, refusal.AccountNotActive},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			alice := b.alice(ctx, t)
			b.exec(ctx, t, c.sql, alice.id)
			in, err := b.finishes(ctx, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)}, nil)
			openingRefused(t, err, connect.CodeFailedPrecondition, c.reason)
			assert.Empty(t, in)
			assert.Zero(t, b.provedNow(ctx, t, alice.id), "what the proof wrote is undone")
			b.leftOnlyTheLine(ctx, t, alice.id, c.reason)
		})
	}

	t.Run("nor with one that is suspended at the same moment", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t, openingMost)
		alice := b.alice(ctx, t)
		for round := range openingRounds {
			b.exec(ctx, t, `UPDATE users SET status = 'active' WHERE id = $1`, alice.id)
			// Every second time the suspension waits until the account was read as one that may come in.
			var once sync.Once
			read := make(chan struct{})
			goes := func() { once.Do(func() { close(read) }) }
			b.d.Gates = []Gate{openingGate(func(*identity.User, identity.NewSession) error {
				goes()
				return nil
			})}
			if round%2 == 0 {
				goes()
			}
			var in identity.SignedIn
			var opened, suspended error
			openingAtOnce(
				func() {
					defer goes()
					in, opened = b.tries(ctx, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
				},
				func() {
					<-read
					suspended = b.suspends(ctx, alice.id)
				},
			)

			require.NoError(t, suspended, "round %d", round)
			live, err := storetest.LiveSessions(ctx, b.db, alice.id)
			require.NoError(t, err)
			require.Empty(t, live, "round %d", round)
			if opened != nil {
				require.Equal(t, refusal.AccountNotActive, reasonOf(opened), "round %d", round)
				continue
			}
			openingRefused(t, b.Used(ctx, in.SID, ""), connect.CodeUnauthenticated, refusal.SessionOver)
		}
	})

	t.Run("a second proof opens a company that asks for two steps", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		b.authenticator(ctx, t, alice.id)
		b.asks(ctx, t, alice.acme, `{"two_steps":true}`)
		in, err := b.finishes(ctx, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), TenantID: alice.acme}, nil)
		require.NoError(t, err)
		require.Empty(t, in.TenantID)
		_, err = b.Enter(ctx, in.SID, alice.acme)
		openingRefused(t, err, connect.CodeFailedPrecondition, refusal.EntryMoreProof)

		second := []identity.SessionProof{{AttemptID: "attempt", Way: identity.WayAuthenticator}}
		for range 2 {
			token, err := b.Add(ctx, in.SID, second, alice.acme)
			require.NoError(t, err)
			assert.Equal(t, alice.acme, token.TenantID)
			assert.Equal(t, openingNamed("email_verified", "auth_time", "amr", "opens", "tenant_role"), openingNames(t, token.AccessToken))
			assert.Equal(t, in.SID, b.says(t, token.AccessToken, 300).SID)
			assert.Equal(t, openingKept{Sessions: 1, Proofs: 2, Tokens: 1, In: 1}, b.kept(ctx, t, alice.id),
				"the same proof sent again adds nothing")
		}
		token, err := b.Enter(ctx, in.SID, alice.acme)
		require.NoError(t, err)
		assert.Equal(t, alice.acme, token.TenantID)
	})

	own := []string{"email_verified", "auth_time", "amr", "opens"}
	for name, c := range map[string]struct {
		opens func(ctx context.Context, t *testing.T, b *openingBench) identity.NewSession
		names []string
	}{
		"a token of the own space": {func(ctx context.Context, t *testing.T, b *openingBench) identity.NewSession {
			t.Helper()
			alice := b.alice(ctx, t)
			return identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)}
		}, openingNamed(own...)},
		"a token of an account that was just made": {func(ctx context.Context, t *testing.T, b *openingBench) identity.NewSession {
			t.Helper()
			return identity.NewSession{
				UserID: b.newAccount(ctx, t), Proved: []identity.SessionProof{{AttemptID: "attempt", Way: identity.WayPassword}},
				NewAccount: true,
			}
		}, openingNamed("auth_time", "amr", "opens")},
		"a token of somebody who got their account back": {func(ctx context.Context, t *testing.T, b *openingBench) identity.NewSession {
			t.Helper()
			alice := b.alice(ctx, t)
			recovery := b.address(ctx, t, alice.id, "alice@other.example", identity.ForRecovery)
			return identity.NewSession{UserID: alice.id, Proved: openingCode(recovery), Recovers: true}
		}, openingNamed(append([]string{"recovery_email_id"}, own...)...)},
		"a token of a member": {func(ctx context.Context, t *testing.T, b *openingBench) identity.NewSession {
			t.Helper()
			alice := b.aliceAtAcme(ctx, t)
			return identity.NewSession{UserID: alice.id, Proved: openingCode(alice.work), TenantID: alice.acme}
		}, openingNamed(append([]string{"tenant_role"}, own...)...)},
		"a token of an admin with some duties": {func(ctx context.Context, t *testing.T, b *openingBench) identity.NewSession {
			t.Helper()
			alice := b.aliceAtAcme(ctx, t)
			b.exec(ctx, t, `UPDATE tenant_memberships SET role = 'admin', duties = '{people}' WHERE id = $1`, alice.place)
			return identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), TenantID: alice.acme}
		}, openingNamed(append([]string{"tenant_role", "tenant_duties"}, own...)...)},
		"a token of an account a company made": {func(ctx context.Context, t *testing.T, b *openingBench) identity.NewSession {
			t.Helper()
			alice := b.madeByAcme(ctx, t)
			return identity.NewSession{UserID: alice.id, Proved: openingCode(alice.work), TenantID: alice.acme}
		}, openingNamed(append([]string{"tenant_role", "managed"}, own...)...)},
		"a ticket to pick a company": {func(ctx context.Context, t *testing.T, b *openingBench) identity.NewSession {
			t.Helper()
			alice := b.aliceAtAcme(ctx, t)
			return identity.NewSession{UserID: alice.id, Proved: openingCode(alice.work)}
		}, openingNamed("email_verified", "auth_time", "amr", "purpose")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			n := c.opens(ctx, t, b)
			in, err := b.finishes(ctx, n, nil)
			require.NoError(t, err)
			require.Equal(t, n.TenantID, in.TenantID)
			assert.Equal(t, c.names, openingNames(t, in.AccessToken))
			claims := b.says(t, in.AccessToken, in.ExpiresIn)
			assert.Equal(t, n.UserID, claims.Sub)
			assert.Equal(t, in.SID, claims.SID)
		})
	}
}

// Whoever guesses at the password of somebody locks the account, and must not keep its holder out with that. The lock is
// asked for where a password is checked.
func TestALockKeepsNobodyOut(t *testing.T) {
	t.Parallel()
	b, ctx := newOpeningBench(t)
	b.set.AppBase, b.set.QRSeconds = "https://app.example.com", 75
	alice := b.aliceAtAcme(ctx, t)
	b.exec(ctx, t, `UPDATE users SET locked_until_ms = $2 WHERE id = $1`, alice.id, openingStart+openingDay)

	in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
	caller := b.calls(ctx, alice.id, in.SID)
	_, err := b.Add(caller, in.SID, openingCode(alice.work), alice.acme)
	require.NoError(t, err)
	_, err = b.Again(caller, in.SID)
	require.NoError(t, err)

	started, err := b.StartQR(ctx, "Tablet", "tablet/1")
	require.NoError(t, err)
	_, err = b.DecideQR(caller, started.SessionID, true, started.Number)
	require.NoError(t, err)
	polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, qrApproved, polled.Status)
	assert.NotNil(t, polled.SignedIn)
}

// openingToken is what a refresh token looks like.
var openingToken = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// naming are the tables with a row of the project that has this text anywhere in it.
func (b *openingBench) naming(ctx context.Context, t *testing.T, text string) []string {
	t.Helper()
	rows, err := b.db.Query(ctx, `SELECT c.table_name FROM information_schema.columns AS c
		JOIN information_schema.tables AS t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
		WHERE c.table_schema = current_schema() AND c.column_name = 'project_id' AND t.table_type = 'BASE TABLE'
		ORDER BY c.table_name`)
	require.NoError(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.NotEmpty(t, tables)
	asks := make([]string, len(tables))
	for i, table := range tables {
		asks[i] = `SELECT '` + table + `' WHERE EXISTS (SELECT 1 FROM ` + pgx.Identifier{table}.Sanitize() + ` AS r
			WHERE r.project_id = $1::text AND position($2::text IN to_jsonb(r)::text) > 0)`
	}
	rows, err = b.db.Query(ctx, strings.Join(asks, " UNION ALL "), identity.ProjectOf(ctx).ID, text)
	require.NoError(t, err)
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return found
}

func TestAPretendedSignUpLooksLikeARealOne(t *testing.T) {
	t.Parallel()
	b, ctx := newOpeningBench(t)
	in, err := b.finishes(ctx, identity.NewSession{
		UserID: b.newAccount(ctx, t), Proved: []identity.SessionProof{{AttemptID: "attempt", Way: identity.WayPassword}}, NewAccount: true,
	}, nil)
	require.NoError(t, err)
	pretended, err := b.Pretend(ctx, &identity.User{ID: identity.NewID(), Kind: identity.UserKindHuman, Status: identity.StatusActive})
	require.NoError(t, err)

	// The same fields are set, each to something of the same look.
	for name, of := range map[string]func(in identity.SignedIn) string{
		"the account":       func(in identity.SignedIn) string { return in.UserID },
		"the session":       func(in identity.SignedIn) string { return in.SID },
		"the access token":  func(in identity.SignedIn) string { return in.AccessToken },
		"the refresh token": func(in identity.SignedIn) string { return in.RefreshToken },
	} {
		assert.NotEmpty(t, of(pretended), name)
		assert.Len(t, of(pretended), len(of(in)), name)
		assert.NotEqual(t, of(in), of(pretended), name)
	}
	assert.Regexp(t, openingToken, in.RefreshToken)
	assert.Regexp(t, openingToken, pretended.RefreshToken)
	assert.Equal(t, openingNamed("auth_time", "amr", "opens"), openingNames(t, in.AccessToken))
	assert.Equal(t, openingNamed("auth_time", "amr", "opens"), openingNames(t, pretended.AccessToken))
	answered := func(in identity.SignedIn) identity.SignedIn {
		in.UserID, in.SID, in.AccessToken, in.RefreshToken = "", "", "", ""
		return in
	}
	assert.Equal(t, answered(in), answered(pretended))

	// It opens nothing.
	_, err = b.Renew(ctx, Renewal{Token: pretended.RefreshToken})
	openingRefused(t, err, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	claims := b.says(t, pretended.AccessToken, pretended.ExpiresIn)
	assert.Equal(t, pretended.UserID, claims.Sub)
	openingRefused(t, b.Used(ctx, claims.SID, ""), connect.CodeUnauthenticated, refusal.SessionOver)
	_, err = b.Enter(ctx, claims.SID, "")
	openingRefused(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
	require.NoError(t, b.Used(ctx, in.SID, ""), "and the real one does")

	// Nothing of it is anywhere, where a real one is in all of these.
	assert.Subset(t, b.naming(ctx, t, in.UserID), []string{"users", "identifiers", "sessions", "refresh_tokens", "audit_events"})
	assert.Subset(t, b.naming(ctx, t, in.SID), []string{"sessions", "session_proofs", "refresh_tokens", "audit_events"})
	assert.Empty(t, b.naming(ctx, t, pretended.UserID))
	assert.Empty(t, b.naming(ctx, t, pretended.SID))
}
