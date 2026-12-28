package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// nonHumanSessionBeside is what is kept beside a session that an identity opened a minute before sessionNow, with the
// key "first" and no limits, changed by change. It is not written.
func nonHumanSessionBeside(ctx context.Context, sid, identityID string, change ...func(*store.NonHumanSession)) store.NonHumanSession {
	row := store.NonHumanSession{
		ProjectID: identity.ProjectOf(ctx).ID, SID: sid, IdentityID: identityID, KeyID: "first",
		CreatedAtMs: sessionNow - 60_000, RenewedAtMs: sessionNow - 60_000,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

// nonHumanSessionAdd writes such a session and its row in sessions.
func nonHumanSessionAdd(ctx context.Context, t *testing.T, db *store.DB, sid, identityID string, change ...func(*store.NonHumanSession)) store.NonHumanSession {
	t.Helper()
	sessionAdd(ctx, t, db, sid, identityID)
	row := nonHumanSessionBeside(ctx, sid, identityID, change...)
	require.NoError(t, store.NewNonHumanSessions(db).Insert(ctx, row))
	return row
}

// nonHumanSessionEnd ends a session as the one place that ends sessions does.
func nonHumanSessionEnd(ctx context.Context, db *store.DB, sid string) error {
	_, err := db.Exec(ctx, `UPDATE sessions SET revoked_at_ms = $3, ended_why = 'key_stopped' WHERE project_id = $1 AND sid = $2`,
		identity.ProjectOf(ctx).ID, sid, sessionNow-1)
	return err
}

// nonHumanSessionRead returns what is kept beside a session, or nil.
func nonHumanSessionRead(ctx context.Context, t *testing.T, db *store.DB, sid string) *store.NonHumanSession {
	t.Helper()
	row, err := store.One[store.NonHumanSession](ctx, db, `
		SELECT `+store.Columns[store.NonHumanSession]()+` FROM non_human_identity_sessions WHERE project_id = $1 AND sid = $2`,
		identity.ProjectOf(ctx).ID, sid)
	require.NoError(t, err)
	return row
}

func TestNonHumanSessionsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	reports := adminMachine(ctx, t, db, "reports", storetest.AccountID(ctx, 1), "")
	for _, company := range []string{"acme", "beta", "gamma", "delta"} {
		visitCompany(ctx, t, db, company)
	}
	nonHumanDoorPlace(ctx, t, db, "acme", reports, "member", "active", 0)
	nonHumanDoorPlace(ctx, t, db, "gamma", reports, "member", "suspended", 0)
	nonHumanDoorPlace(ctx, t, db, "delta", reports, "member", "active", 0)
	_, err := db.Exec(ctx, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, visitID(ctx, "delta"))
	require.NoError(t, err)

	for name, change := range map[string]func(*store.NonHumanSession){
		"in no company, without limits": func(*store.NonHumanSession) {},
		"in a company, every column": func(n *store.NonHumanSession) {
			n.KeyID, n.TenantID, n.IPAddress, n.UserAgent = "second", visitID(ctx, "acme"), "192.0.2.7", "reports/2.1"
			n.RenewedAtMs, n.ExpiresAtMs, n.IdleTimeoutMs = sessionNow, sessionNow+3_600_000, 900_000
		},
	} {
		t.Run(name, func(t *testing.T) {
			written := nonHumanSessionAdd(ctx, t, db, name, reports, change)
			assert.Equal(t, &written, nonHumanSessionRead(ctx, t, db, name))
		})
	}
	for name, company := range map[string]string{
		"it has no place": "beta", "its place is suspended": "gamma", "the company is suspended": "delta", "there is no such company": "epsilon",
	} {
		t.Run("the table refuses one where "+name, func(t *testing.T) {
			sessionAdd(ctx, t, db, name, reports)
			err := store.NewNonHumanSessions(db).Insert(ctx, nonHumanSessionBeside(ctx, name, reports, func(n *store.NonHumanSession) {
				n.TenantID = visitID(ctx, company)
			}))
			var refused *pgconn.PgError
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, "NHI01", refused.Code)
			assert.Nil(t, nonHumanSessionRead(ctx, t, db, name))
		})
	}
}

func TestNonHumanSessionsLive(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 2)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	visitCompany(ctx, t, db, "acme")
	acme := visitID(ctx, "acme")
	reports, backup := adminMachine(ctx, t, db, "reports", alice, ""), adminMachine(ctx, t, db, "backup", alice, "")
	bobs, acmes := adminMachine(ctx, t, db, "bobs", bob, ""), adminMachine(ctx, t, db, "acmes", "", acme)
	for _, machine := range []string{reports, acmes} {
		visitPlace(ctx, t, db, "acme", machine)
	}
	// Alice first added the key of the company's own and those of the identity that is Alice's, and Bob one more.
	added := func(keyID, identityID, adderID string, change ...func(*identity.NonHumanKey)) {
		key := identity.NonHumanKey{
			ProjectID: identity.ProjectOf(ctx).ID, ID: keyID, IdentityID: identityID, Name: keyID, Algorithm: "eddsa", PublicKey: []byte(keyID),
			CreatedBy: adderID, FirstAddedBy: adderID, FirstAddedAtMs: 1, CreatedAtMs: 1, ExpiresAtMs: sessionNow + 1,
		}
		for _, c := range change {
			c(&key)
		}
		done, err := store.NewNonHumanKeys(db).Insert(ctx, key)
		require.NoError(t, err)
		require.True(t, done)
	}
	added("k1", reports, alice)
	added("k5", acmes, alice)
	added("k6", acmes, alice, func(k *identity.NonHumanKey) { k.ExpiresAtMs = 2 })
	added("k7", acmes, alice, func(k *identity.NonHumanKey) { k.RevokedAtMs, k.RevocationReason = 2, "revoked" })
	added("k8", acmes, bob)
	// opened sets when a session was opened, by the order the answers have them in, and with which key.
	opened := func(minutesAgo int64, keyID string, change ...func(*store.NonHumanSession)) func(*store.NonHumanSession) {
		return func(n *store.NonHumanSession) {
			n.CreatedAtMs, n.RenewedAtMs, n.KeyID = sessionNow-minutesAgo*60_000, sessionNow-minutesAgo*60_000, keyID
			for _, c := range change {
				c(n)
			}
		}
	}
	inAcme := func(n *store.NonHumanSession) { n.TenantID = acme }
	nonHumanSessionAdd(ctx, t, db, "reports, old", reports, opened(9, "k1"))
	nonHumanSessionAdd(ctx, t, db, "reports, in Acme", reports, opened(8, "k1", inAcme))
	nonHumanSessionAdd(ctx, t, db, "reports, new", reports, opened(1, "k2", func(n *store.NonHumanSession) {
		n.ExpiresAtMs, n.IdleTimeoutMs = sessionNow+1, 60_001
	}))
	nonHumanSessionAdd(ctx, t, db, "backup", backup, opened(5, "k3"))
	nonHumanSessionAdd(ctx, t, db, "Bob's", bobs, opened(4, "k4"))
	nonHumanSessionAdd(ctx, t, db, "Acme's", acmes, opened(3, "k5", inAcme))
	nonHumanSessionAdd(ctx, t, db, "Acme's, ran out", acmes, opened(10, "k6", inAcme))
	nonHumanSessionAdd(ctx, t, db, "Acme's, revoked", acmes, opened(11, "k7", inAcme))
	nonHumanSessionAdd(ctx, t, db, "Acme's, by Bob", acmes, opened(12, "k8", inAcme))
	nonHumanSessionAdd(ctx, t, db, "past its end", reports, opened(2, "k1", func(n *store.NonHumanSession) { n.ExpiresAtMs = sessionNow }))
	nonHumanSessionAdd(ctx, t, db, "idle too long", reports, opened(2, "k1", func(n *store.NonHumanSession) { n.IdleTimeoutMs = 120_000 }))
	nonHumanSessionAdd(ctx, t, db, "ended", reports, opened(2, "k1"))
	require.NoError(t, nonHumanSessionEnd(ctx, db, "ended"))
	sessionAdd(ctx, t, db, "Alice's own", alice)

	live := func(ctx context.Context, which store.NonHumanSessionsOf) ([]string, error) {
		sessions, err := store.NewNonHumanSessions(db).Live(ctx, identity.ProjectOf(ctx).ID, which, sessionNow)
		sids := make([]string, len(sessions))
		for i, session := range sessions {
			sids[i] = session.SID
		}
		return sids, err
	}
	for name, test := range map[string]struct {
		which store.NonHumanSessionsOf
		want  []string
	}{
		"of an identity, newest first": {store.NonHumanSessionsOf{IdentityIDs: []string{reports}}, []string{"reports, new", "reports, in Acme", "reports, old"}},
		"of an identity in Acme":       {store.NonHumanSessionsOf{IdentityIDs: []string{reports}, TenantID: acme}, []string{"reports, in Acme"}},
		"of two identities": {
			store.NonHumanSessionsOf{IdentityIDs: []string{backup, acmes}},
			[]string{"Acme's", "backup", "Acme's, ran out", "Acme's, revoked", "Acme's, by Bob"},
		},
		"of a key":            {store.NonHumanSessionsOf{KeyIDs: []string{"k1"}}, []string{"reports, in Acme", "reports, old"}},
		"of a key in Acme":    {store.NonHumanSessionsOf{KeyIDs: []string{"k1"}, TenantID: acme}, []string{"reports, in Acme"}},
		"of two keys":         {store.NonHumanSessionsOf{KeyIDs: []string{"k2", "k5"}}, []string{"reports, new", "Acme's"}},
		"of an owner":         {store.NonHumanSessionsOf{OwnerUserID: alice}, []string{"reports, new", "backup", "reports, in Acme", "reports, old"}},
		"of an owner in Acme": {store.NonHumanSessionsOf{OwnerUserID: alice, TenantID: acme}, []string{"reports, in Acme"}},
		"of another owner":    {store.NonHumanSessionsOf{OwnerUserID: bob}, []string{"Bob's"}},
		"on what a person first added to a company's own": {
			store.NonHumanSessionsOf{AdderID: alice, TenantID: acme}, []string{"Acme's", "Acme's, ran out", "Acme's, revoked"},
		},
		"on what another first added there": {store.NonHumanSessionsOf{AdderID: bob, TenantID: acme}, []string{"Acme's, by Bob"}},
		"on what a person first added, in another company": {
			store.NonHumanSessionsOf{AdderID: alice, TenantID: visitID(ctx, "beta")}, []string{},
		},
		"of an identity and somebody else": {store.NonHumanSessionsOf{IdentityIDs: []string{reports}, OwnerUserID: bob}, []string{}},
		"of an identity by a key":          {store.NonHumanSessionsOf{IdentityIDs: []string{reports}, KeyIDs: []string{"k2"}}, []string{"reports, new"}},
		"one":                              {store.NonHumanSessionsOf{IdentityIDs: []string{reports}, SID: "reports, old"}, []string{"reports, old"}},
		"one that ended":                   {store.NonHumanSessionsOf{IdentityIDs: []string{reports}, SID: "ended"}, []string{}},
		"one of another identity":          {store.NonHumanSessionsOf{IdentityIDs: []string{reports}, SID: "backup"}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			sids, err := live(ctx, test.which)
			require.NoError(t, err)
			assert.Equal(t, test.want, sids)
		})
	}
	t.Run("every column", func(t *testing.T) {
		sessions, err := store.NewNonHumanSessions(db).Live(ctx, identity.ProjectOf(ctx).ID,
			store.NonHumanSessionsOf{IdentityIDs: []string{backup}}, sessionNow)
		require.NoError(t, err)
		require.Len(t, sessions, 1)
		assert.Equal(t, nonHumanSessionRead(ctx, t, db, "backup"), &sessions[0])
	})
	t.Run("nobody named is an error", func(t *testing.T) {
		for _, which := range []store.NonHumanSessionsOf{{}, {TenantID: acme}, {SID: "backup"}, {IdentityIDs: []string{}, KeyIDs: []string{}}} {
			_, err := live(ctx, which)
			require.Error(t, err)
		}
	})
	t.Run("none of them is another project's", func(t *testing.T) {
		sids, err := live(storetest.Project(t, db), store.NonHumanSessionsOf{KeyIDs: []string{"k1", "k2", "k3"}})
		require.NoError(t, err)
		assert.Empty(t, sids)
	})
}

func TestNonHumanSessionsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 1)
	alice := storetest.AccountID(ctx, 1)
	reports, backup := adminMachine(ctx, t, db, "reports", alice, ""), adminMachine(ctx, t, db, "backup", alice, "")
	open := nonHumanSessionAdd(ctx, t, db, "open", reports)
	ranOut := nonHumanSessionAdd(ctx, t, db, "ran out", reports, func(n *store.NonHumanSession) { n.ExpiresAtMs = sessionNow - 1 })
	nonHumanSessionAdd(ctx, t, db, "ended", reports)
	require.NoError(t, nonHumanSessionEnd(ctx, db, "ended"))
	nonHumanSessionAdd(ctx, t, db, "the other's", backup)
	sessions, projectID := store.NewNonHumanSessions(db), identity.ProjectOf(ctx).ID

	for name, test := range map[string]struct {
		sid  string
		want *store.NonHumanSession
	}{
		"open":                          {"open", &open},
		"one that ran out is given too": {"ran out", &ranOut},
		"ended":                         {"ended", nil},
		"of another identity":           {"the other's", nil},
		"none":                          {"never opened", nil},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				session, err := sessions.Lock(ctx, projectID, reports, test.sid)
				assert.Equal(t, test.want, session)
				return err
			}))
		})
	}
	t.Run("outside a transaction", func(t *testing.T) {
		_, err := sessions.Lock(ctx, projectID, reports, "open")
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("whoever ends it waits for whoever has it", func(t *testing.T) {
		nonHumanSessionAdd(ctx, t, db, "held", reports)
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			session, err := sessions.Lock(ctx, projectID, reports, "held")
			assert.NotNil(t, session)
			return err
		}, func(ctx context.Context) error { return nonHumanSessionEnd(ctx, db, "held") })
	})
	t.Run("ended by somebody while it waited", func(t *testing.T) {
		sessionTurns(ctx, t, db, func(ctx context.Context) error { return nonHumanSessionEnd(ctx, db, "open") }, func(ctx context.Context) error {
			session, err := sessions.Lock(ctx, projectID, reports, "open")
			assert.Nil(t, session)
			return err
		})
	})
}

func TestNonHumanSessionsRenewed(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	alice := storetest.AccountID(ctx, 1)
	reports, backup := adminMachine(ctx, t, db, "reports", alice, ""), adminMachine(ctx, t, db, "backup", alice, "")
	want := nonHumanSessionAdd(ctx, t, db, "one", reports)
	other := nonHumanSessionAdd(ctx, t, db, "two", reports)
	sessions, projectID := store.NewNonHumanSessions(db), identity.ProjectOf(ctx).ID

	for _, renewal := range []struct {
		name, keyID     string
		atMs, renewedMs int64
	}{
		{"later", "first", sessionNow, sessionNow},
		{"earlier leaves the time", "first", sessionNow - 1, sessionNow},
		{"with another key of the identity", "second", sessionNow + 1, sessionNow + 1},
	} {
		require.NoError(t, sessions.Renewed(ctx, projectID, reports, "one", renewal.keyID, renewal.atMs), renewal.name)
		want.KeyID, want.RenewedAtMs = renewal.keyID, renewal.renewedMs
		assert.Equal(t, &want, nonHumanSessionRead(ctx, t, db, "one"), renewal.name)
	}
	require.NoError(t, sessions.Renewed(ctx, projectID, backup, "one", "third", sessionNow+9), "by an identity it is not of")
	assert.Equal(t, &want, nonHumanSessionRead(ctx, t, db, "one"))
	assert.Equal(t, &other, nonHumanSessionRead(ctx, t, db, "two"))
}

func TestNonHumanSessionsDeleteEnded(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	alice := storetest.AccountID(ctx, 1)
	reports := adminMachine(ctx, t, db, "reports", alice, "")
	open := func(n *store.NonHumanSession) { n.ExpiresAtMs, n.IdleTimeoutMs = sessionNow+1, 60_001 }
	expired := func(n *store.NonHumanSession) { n.ExpiresAtMs = sessionNow }
	idle := func(n *store.NonHumanSession) { n.IdleTimeoutMs = 60_000 }
	nonHumanSessionAdd(ctx, t, db, "a, open", reports, open)
	nonHumanSessionAdd(ctx, t, db, "b, open without limits", reports)
	nonHumanSessionAdd(ctx, t, db, "c, ended", reports)
	require.NoError(t, nonHumanSessionEnd(ctx, db, "c, ended"))
	nonHumanSessionAdd(ctx, t, db, "d, past its end", reports, expired)
	nonHumanSessionAdd(ctx, t, db, "e, idle", reports, idle)
	require.NoError(t, store.NewNonHumanSessions(db).Insert(ctx, nonHumanSessionBeside(ctx, "f, without its row", reports)))
	sessionAdd(ctx, t, db, "g, Alice's own, over", alice, sessionOver(sessionNow-1))
	sessionAdd(ctx, t, db, "h, Alice's own", alice)
	nonHumanSessionAdd(ctx, t, db, "i, ended later", reports)
	_, err := db.Exec(ctx, `UPDATE sessions SET revoked_at_ms = $3, ended_why = 'key_stopped' WHERE project_id = $1 AND sid = $2`,
		identity.ProjectOf(ctx).ID, "i, ended later", sessionNow+1)
	require.NoError(t, err)

	elsewhere := storetest.Project(t, db)
	storetest.Accounts(elsewhere, t, db, 1)
	nonHumanSessionAdd(elsewhere, t, db, "theirs", adminMachine(elsewhere, t, db, "reports", storetest.AccountID(elsewhere, 1), ""), expired)

	const people = 2
	for _, sweep := range []struct {
		name   string
		limit  int
		gone   int
		beside []string
	}{
		{"as many as asked for", 3, 3, []string{"a, open", "b, open without limits", "f, without its row", "i, ended later"}},
		{"the rest", 3, 1, []string{"a, open", "b, open without limits", "i, ended later"}},
		{"none", 3, 0, []string{"a, open", "b, open without limits", "i, ended later"}},
	} {
		gone, err := store.NewNonHumanSessions(db).DeleteEnded(ctx, identity.ProjectOf(ctx).ID, sessionNow, sweep.limit)
		require.NoError(t, err, sweep.name)
		assert.Equal(t, sweep.gone, gone, sweep.name)
		assert.Equal(t, sweep.beside, sessionSIDs(ctx, t, db, "non_human_identity_sessions"), sweep.name)
		assert.Len(t, sessionSIDs(ctx, t, db, "sessions"), 3+people, sweep.name)
	}
	assert.Equal(t, []string{
		"a, open", "b, open without limits", "g, Alice's own, over", "h, Alice's own", "i, ended later",
	}, sessionSIDs(ctx, t, db, "sessions"))
	assert.Equal(t, []string{"theirs"}, sessionSIDs(elsewhere, t, db, "non_human_identity_sessions"))
	assert.Equal(t, []string{"theirs"}, sessionSIDs(elsewhere, t, db, "sessions"))
}

func TestNonHumanSessionsRunOut(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	reports := adminMachine(ctx, t, db, "reports", storetest.AccountID(ctx, 1), "")
	expired := func(n *store.NonHumanSession) { n.ExpiresAtMs = sessionNow }
	idle := func(n *store.NonHumanSession) { n.IdleTimeoutMs = 60_000 }
	nonHumanSessionAdd(ctx, t, db, "a, open", reports, func(n *store.NonHumanSession) { n.ExpiresAtMs, n.IdleTimeoutMs = sessionNow+1, 60_001 })
	nonHumanSessionAdd(ctx, t, db, "b, open without limits", reports)
	nonHumanSessionAdd(ctx, t, db, "c, past its end", reports, expired)
	nonHumanSessionAdd(ctx, t, db, "d, idle", reports, idle)
	nonHumanSessionAdd(ctx, t, db, "e, idle and past its end", reports, idle, expired)
	nonHumanSessionAdd(ctx, t, db, "f, past its end and ended", reports, expired)
	require.NoError(t, nonHumanSessionEnd(ctx, db, "f, past its end and ended"))
	elsewhere := storetest.Project(t, db)
	storetest.Accounts(elsewhere, t, db, 1)
	nonHumanSessionAdd(elsewhere, t, db, "theirs", adminMachine(elsewhere, t, db, "reports", storetest.AccountID(elsewhere, 1), ""), expired)

	sessions, projectID := store.NewNonHumanSessions(db), identity.ProjectOf(ctx).ID
	want := []store.NonHumanRunOut{{SID: "c, past its end"}, {SID: "d, idle", Idle: true}, {SID: "e, idle and past its end"}}
	require.NoError(t, db.InTx(ctx, func(first context.Context) error {
		over, err := sessions.RunOut(first, projectID, sessionNow, 1)
		require.NoError(t, err)
		assert.Equal(t, want[:1], over, "no more than asked for")
		return db.InTx(ctx, func(second context.Context) error {
			over, err := sessions.RunOut(second, projectID, sessionNow, 5)
			assert.Equal(t, want[1:], over, "what another sweep has is left to it")
			return err
		})
	}))
	_, err := sessions.RunOut(ctx, projectID, sessionNow, 5)
	require.ErrorIs(t, err, store.ErrNoTransaction)
}
