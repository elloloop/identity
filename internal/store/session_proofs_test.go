package store_test

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// sessionProof is a proof of a session by a code to an address, an attempt of its own, changed by change.
func sessionProof(ctx context.Context, sid string, change ...func(*identity.SessionProof)) identity.SessionProof {
	proof := identity.SessionProof{
		ProjectID: identity.ProjectOf(ctx).ID, SID: sid, AttemptID: identity.NewID(), IdentifierID: identity.NewID(),
		Way: identity.WayEmailCode, ProvedAtMs: sessionNow - 60_000,
	}
	for _, c := range change {
		c(&proof)
	}
	return proof
}

// sessionProofAdd writes a proof of a session, changed by change.
func sessionProofAdd(ctx context.Context, t *testing.T, db *store.DB, sid string, change ...func(*identity.SessionProof)) identity.SessionProof {
	t.Helper()
	proof := sessionProof(ctx, sid, change...)
	require.NoError(t, store.NewSessionProofs(db).Insert(ctx, []identity.SessionProof{proof}))
	return proof
}

// sessionProofsOf returns the proofs of a session.
func sessionProofsOf(ctx context.Context, t *testing.T, db *store.DB, sid string) []identity.SessionProof {
	t.Helper()
	proofs, err := store.NewSessionProofs(db).Of(ctx, sid)
	require.NoError(t, err)
	return proofs
}

func TestSessionProofsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	proofs, alice := store.NewSessionProofs(db), storetest.AccountID(ctx, 1)
	sessionAdd(ctx, t, db, "a", alice)
	sessionAdd(ctx, t, db, "b", alice)

	provider := identity.SessionProof{
		ProjectID: identity.ProjectOf(ctx).ID, SID: "a", AttemptID: "attempt", IdentifierID: "account", CredentialID: "credential",
		Way: identity.WayProvider, Source: "example", TwoSteps: true, ProvedAtMs: sessionNow,
	}
	address := provider
	address.IdentifierID, address.CredentialID, address.TwoSteps = "address", "", false
	require.NoError(t, proofs.Insert(ctx, []identity.SessionProof{provider, address}))
	assert.Equal(t, []identity.SessionProof{provider, address}, sessionProofsOf(ctx, t, db, "a"), "two of one attempt, every column")

	later, more := provider, sessionProof(ctx, "a", func(p *identity.SessionProof) { p.ProvedAtMs = sessionNow + 1 })
	later.ProvedAtMs = sessionNow + 1
	require.NoError(t, proofs.Insert(ctx, []identity.SessionProof{later, more}))
	assert.Equal(t, []identity.SessionProof{provider, address, more}, sessionProofsOf(ctx, t, db, "a"), "the same again keeps its first time")

	require.NoError(t, proofs.Insert(ctx, nil))
	assert.Len(t, sessionProofsOf(ctx, t, db, "a"), 3)

	elsewhere := provider
	elsewhere.SID = "b"
	require.NoError(t, proofs.Insert(ctx, []identity.SessionProof{elsewhere}))
	assert.Equal(t, []identity.SessionProof{elsewhere}, sessionProofsOf(ctx, t, db, "b"), "another session with the same attempt")

	require.Error(t, proofs.Insert(ctx, []identity.SessionProof{sessionProof(ctx, "none")}), "a session that is not there")
}

func TestSessionProofsOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	alice := storetest.AccountID(ctx, 1)
	for _, sid := range []string{"a", "b", "c"} {
		sessionAdd(ctx, t, db, sid, alice)
	}
	later := sessionProofAdd(ctx, t, db, "a", func(p *identity.SessionProof) { p.AttemptID, p.ProvedAtMs = "1", 200 })
	sooner := sessionProofAdd(ctx, t, db, "a", func(p *identity.SessionProof) { p.AttemptID, p.ProvedAtMs = "2", 100 })
	other := sessionProofAdd(ctx, t, db, "b")

	assert.Equal(t, []identity.SessionProof{sooner, later}, sessionProofsOf(ctx, t, db, "a"), "two, the oldest first")
	assert.Equal(t, []identity.SessionProof{other}, sessionProofsOf(ctx, t, db, "b"), "another session's")
	assert.Empty(t, sessionProofsOf(ctx, t, db, "c"), "none")
	assert.Empty(t, sessionProofsOf(storetest.Project(t, db), t, db, "a"), "another project's")
}

func TestSessionProofsMoveTo(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	proofs := store.NewSessionProofs(db)
	storetest.Accounts(ctx, t, db, 1)
	storetest.Accounts(other, t, db, 1)
	by := func(identifierID, attemptID string) func(*identity.SessionProof) {
		return func(p *identity.SessionProof) { p.IdentifierID, p.AttemptID = identifierID, attemptID }
	}
	add := func(ctx context.Context, sid string, made ...func(*identity.SessionProof)) {
		t.Helper()
		sessionAdd(ctx, t, db, sid, storetest.AccountID(ctx, 1))
		for _, one := range made {
			sessionProofAdd(ctx, t, db, sid, one)
		}
	}
	madeBy := func(ctx context.Context, sid string) []string {
		t.Helper()
		var ids []string
		for _, p := range sessionProofsOf(ctx, t, db, sid) {
			ids = append(ids, p.AttemptID+" "+p.IdentifierID)
		}
		slices.Sort(ids)
		return ids
	}
	add(ctx, "old", by("goes", "one"))
	add(ctx, "both", by("goes", "one"), by("stays", "one"), by("goes", "two"))
	add(ctx, "key", by("", "one"), by("phone", "two"))
	add(other, "old", by("goes", "one"))
	moves := func(ctx context.Context, from, to string) error {
		return db.InTx(ctx, func(ctx context.Context) error { return proofs.MoveTo(ctx, from, to) })
	}

	require.ErrorIs(t, proofs.MoveTo(ctx, "goes", "stays"), store.ErrNoTransaction)
	require.NoError(t, moves(ctx, "", "stays"), "no name at all is nobody's")
	require.NoError(t, moves(ctx, "goes", "stays"))
	require.NoError(t, moves(ctx, "goes", "stays"), "twice is once")

	assert.Equal(t, []string{"one stays"}, madeBy(ctx, "old"))
	assert.Equal(t, []string{"one stays", "two stays"}, madeBy(ctx, "both"), "what was proved by both in one attempt counts once")
	assert.Equal(t, []string{"one ", "two phone"}, madeBy(ctx, "key"))
	assert.Equal(t, []string{"one goes"}, madeBy(other, "old"), "another project's")
}

func TestSessionProofsDropMadeWith(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	proofs := store.NewSessionProofs(db)
	type proof struct{ sid, identifierID, credentialID, way string }
	type touched struct {
		sid  string
		left bool
	}
	for _, tc := range []struct {
		name    string
		ended   string // a session that is over
		proofs  []proof
		ids     []string
		touched []touched
		left    int // proofs, over all sessions
	}{
		{
			name:   "the only proof",
			proofs: []proof{{sid: "a", identifierID: "address"}, {sid: "b", identifierID: "other"}},
			ids:    []string{"address"}, touched: []touched{{sid: "a"}}, left: 1,
		},
		{
			name:   "one of two",
			proofs: []proof{{sid: "a", identifierID: "address"}, {sid: "a", identifierID: "phone"}},
			ids:    []string{"address"}, touched: []touched{{sid: "a", left: true}}, left: 1,
		},
		{
			name:   "a password is left",
			proofs: []proof{{sid: "a", identifierID: "address"}, {sid: "a", way: identity.WayPassword}},
			ids:    []string{"address"}, touched: []touched{{sid: "a", left: true}}, left: 1,
		},
		{
			name:   "two identifiers of one session",
			proofs: []proof{{sid: "a", identifierID: "address"}, {sid: "a", identifierID: "phone"}},
			ids:    []string{"phone", "address"}, touched: []touched{{sid: "a"}},
		},
		{
			name:   "a passkey",
			proofs: []proof{{sid: "a", credentialID: "passkey", way: identity.WayPasskey}, {sid: "b", credentialID: "other", way: identity.WayPasskey}},
			ids:    []string{"passkey"}, touched: []touched{{sid: "a"}}, left: 1,
		},
		{
			name:   "an attached login",
			proofs: []proof{{sid: "a", identifierID: "attached", way: identity.WayProvider}},
			ids:    []string{"attached"}, touched: []touched{{sid: "a"}},
		},
		{
			name:   "sessions in the order of their sids",
			proofs: []proof{{sid: "c", identifierID: "address"}, {sid: "a", identifierID: "address"}, {sid: "b", identifierID: "address"}},
			ids:    []string{"address"}, touched: []touched{{sid: "a"}, {sid: "b"}, {sid: "c"}},
		},
		{
			name: "ended sessions are not returned", ended: "b",
			proofs: []proof{{sid: "a", identifierID: "address"}, {sid: "b", identifierID: "address"}},
			ids:    []string{"address"}, touched: []touched{{sid: "a"}},
		},
		{
			name:   "an empty id deletes nothing",
			proofs: []proof{{sid: "a", way: identity.WayPassword}, {sid: "b", identifierID: "address"}},
			ids:    []string{""}, left: 2,
		},
		{
			name:   "an empty id beside another",
			proofs: []proof{{sid: "a", way: identity.WayPassword}, {sid: "b", identifierID: "address"}},
			ids:    []string{"", "address"}, touched: []touched{{sid: "b"}}, left: 1,
		},
		{name: "none named", proofs: []proof{{sid: "a", identifierID: "address"}}, left: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := storetest.Project(t, db)
			storetest.Accounts(ctx, t, db, 1)
			alice := storetest.AccountID(ctx, 1)
			for _, sid := range []string{"a", "b", "c"} {
				sessionAdd(ctx, t, db, sid, alice, func(row *store.SessionRow) {
					if sid == tc.ended {
						row.RevokedAtMs = sessionNow
					}
				})
			}
			for _, p := range tc.proofs {
				sessionProofAdd(ctx, t, db, p.sid, func(row *identity.SessionProof) {
					row.IdentifierID, row.CredentialID = p.identifierID, p.credentialID
					if p.way != "" {
						row.Way = p.way
					}
				})
			}
			var want []store.ProofSession
			for _, one := range tc.touched {
				want = append(want, store.ProofSession{SID: one.sid, UserID: alice, Left: one.left})
			}

			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				got, err := proofs.DropMadeWith(ctx, tc.ids)
				assert.Equal(t, want, got)
				return err
			}))
			left := 0
			for _, sid := range []string{"a", "b", "c"} {
				left += len(sessionProofsOf(ctx, t, db, sid))
			}
			assert.Equal(t, tc.left, left)
		})
	}

	storetest.Accounts(ctx, t, db, 1)
	alice := storetest.AccountID(ctx, 1)
	address := func(id string) func(*identity.SessionProof) {
		return func(p *identity.SessionProof) { p.IdentifierID = id }
	}
	t.Run("another project's", func(t *testing.T) {
		sessionAdd(ctx, t, db, "a", alice)
		sessionProofAdd(ctx, t, db, "a", address("shared"))
		require.NoError(t, db.InTx(storetest.Project(t, db), func(ctx context.Context) error {
			got, err := proofs.DropMadeWith(ctx, []string{"shared"})
			assert.Empty(t, got)
			return err
		}))
		assert.Len(t, sessionProofsOf(ctx, t, db, "a"), 1)
	})
	t.Run("outside a transaction", func(t *testing.T) {
		_, err := proofs.DropMadeWith(ctx, []string{"address"})
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("the last two at once: the second sees that none is left", func(t *testing.T) {
		sessionAdd(ctx, t, db, "b", alice)
		sessionProofAdd(ctx, t, db, "b", address("one"))
		sessionProofAdd(ctx, t, db, "b", address("two"))
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			got, err := proofs.DropMadeWith(ctx, []string{"one"})
			assert.Equal(t, []store.ProofSession{{SID: "b", UserID: alice, Left: true}}, got)
			return err
		}, func(ctx context.Context) error {
			got, err := proofs.DropMadeWith(ctx, []string{"two"})
			assert.Equal(t, []store.ProofSession{{SID: "b", UserID: alice}}, got)
			return err
		})
	})
	t.Run("whoever holds the session keeps its proofs", func(t *testing.T) {
		sessionAdd(ctx, t, db, "c", alice)
		sessionProofAdd(ctx, t, db, "c", address("three"))
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			_, err := store.NewSessions(db).Hold(ctx, "c")
			return err
		}, func(ctx context.Context) error {
			got, err := proofs.DropMadeWith(ctx, []string{"three"})
			assert.Len(t, got, 1)
			return err
		})
		assert.Empty(t, sessionProofsOf(ctx, t, db, "c"))
	})
}
