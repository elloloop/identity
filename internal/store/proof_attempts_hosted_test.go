package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const hostedAnswer = `{"answer": "sealed"}`

// hostedAsked makes a row of begunRow a sign-in at a provider whose page was asked for.
func hostedAsked(a *identity.ProofAttempt) {
	a.Way, a.Kind, a.Source, a.Value = identity.WayProvider, identity.KindProvider, "google", ""
	a.SecretSHA256, a.Challenge = []byte("digest"), json.RawMessage(`{"asked": {"provider": "google"}}`)
}

func TestKeepArrival(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts := store.NewProofAttempts(db)
	keep := func(ctx context.Context, id, answer string) (bool, error) {
		return attempts.KeepArrival(ctx, identity.ProjectOf(ctx).ID, id, json.RawMessage(answer), begunNow)
	}

	t.Run("beside what the way asked", func(t *testing.T) {
		t.Parallel()
		before := begunAdd(ctx, t, db, hostedAsked)
		other := begunAdd(ctx, t, db, hostedAsked)

		kept, err := keep(ctx, before.ID, hostedAnswer)
		require.NoError(t, err)
		assert.True(t, kept)

		after := begunRead(ctx, t, db, before.ID)
		assert.JSONEq(t, `{"asked": {"provider": "google"}, "hosted": {"answer": "sealed"}}`, string(after.Challenge))
		after.Challenge, before.Challenge = nil, nil
		assert.Equal(t, before, after, "nothing else of the proof changes")
		assert.JSONEq(t, string(other.Challenge), string(begunRead(ctx, t, db, other.ID).Challenge), "nor another proof")
	})

	t.Run("once", func(t *testing.T) {
		t.Parallel()
		a := begunAdd(ctx, t, db, hostedAsked)
		first, err := keep(ctx, a.ID, hostedAnswer)
		require.NoError(t, err)
		second, err := keep(ctx, a.ID, `{"answer": "another"}`)
		require.NoError(t, err)
		assert.True(t, first)
		assert.False(t, second)
		assert.JSONEq(t, `{"asked": {"provider": "google"}, "hosted": {"answer": "sealed"}}`,
			string(begunRead(ctx, t, db, a.ID).Challenge))
	})

	t.Run("once of two at the same moment", func(t *testing.T) {
		t.Parallel()
		a := begunAdd(ctx, t, db, hostedAsked)
		var first, second bool
		err := begunBeside(ctx, t, db,
			func(ctx context.Context) (err error) { first, err = keep(ctx, a.ID, hostedAnswer); return err },
			func(ctx context.Context) (err error) {
				second, err = keep(ctx, a.ID, `{"answer": "another"}`)
				return err
			})
		require.NoError(t, err)
		assert.True(t, first)
		assert.False(t, second)
		assert.JSONEq(t, `{"asked": {"provider": "google"}, "hosted": {"answer": "sealed"}}`,
			string(begunRead(ctx, t, db, a.ID).Challenge))
	})

	for name, tc := range map[string]struct {
		change func(a *identity.ProofAttempt)
		want   bool
	}{
		"in its last moment":   {func(a *identity.ProofAttempt) { a.ExpiresAtMs = begunNow + 1 }, true},
		"a proof that is over": {begunOver, false},
		"one that is proved":   {begunProved, false},
		"one that is used":     {begunUsed, false},
		"one by mail":          {func(a *identity.ProofAttempt) { *a = begunRow(ctx, begunAsked) }, false},
		"one at a company":     {func(a *identity.ProofAttempt) { a.Way, a.Kind = identity.WayCompany, identity.KindCompany }, false},
		"one for a session":    {func(a *identity.ProofAttempt) { a.Use, a.UserID, a.SID = identity.ProofSession, "alice", "sid" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := begunAdd(ctx, t, db, hostedAsked, tc.change)
			kept, err := keep(ctx, a.ID, hostedAnswer)
			require.NoError(t, err)
			assert.Equal(t, tc.want, kept)
			if !tc.want {
				assert.JSONEq(t, string(a.Challenge), string(begunRead(ctx, t, db, a.ID).Challenge))
			}
		})
	}

	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		a := begunAdd(ctx, t, db, hostedAsked)
		kept, err := keep(storetest.Project(t, db), a.ID, hostedAnswer)
		require.NoError(t, err)
		assert.False(t, kept)
		assert.JSONEq(t, string(a.Challenge), string(begunRead(ctx, t, db, a.ID).Challenge))
	})

	t.Run("nobody's", func(t *testing.T) {
		t.Parallel()
		kept, err := keep(ctx, identity.NewID(), hostedAnswer)
		require.NoError(t, err)
		assert.False(t, kept)
	})
}
