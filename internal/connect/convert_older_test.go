package connect

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/refusal"
)

func TestOlderProvingFinish(t *testing.T) {
	t.Parallel()
	mailed := func(address string) identity.Start {
		return identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: address}
	}
	code := identity.Answer{Code: proofCallsCode}

	t.Run("a session", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		alice := w.person("alice@beta.example")
		proving := olderProving{proofs: calls.proof}
		asked, err := proving.StartProof(ctx, mailed("alice@beta.example"))
		require.NoError(t, err)

		done, err := proving.FinishProof(ctx, older.Finish{ProofID: asked.Attempt.ID, Answer: code})
		require.NoError(t, err)
		require.NotNil(t, done.SignedIn)
		assert.Equal(t, alice, done.SignedIn.UserID)
		require.NotNil(t, done.User)
		assert.Equal(t, alice, done.User.ID)
		assert.Equal(t, older.Finished{SignedIn: done.SignedIn, User: done.User}, done, "and nothing else")
	})

	t.Run("a next step", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		alice := w.person("alice@beta.example")
		w.passwords[alice] = proofCallsPassword
		w.answers[alice] = []string{identity.WayAuthenticator, identity.WayRecoveryCode}

		done, err := olderProving{proofs: calls.proof}.FinishProof(ctx, older.Finish{
			Start:  &identity.Start{Use: identity.ProofSignIn, Way: identity.WayPassword, Address: "alice@beta.example"},
			Answer: identity.Answer{Password: proofCallsPassword},
		})
		require.NoError(t, err)
		require.NotNil(t, done.Next)
		assert.NotEmpty(t, done.Next.ProofID, "the proof the next one follows")
		ways := make([]string, len(done.Next.AnyOf))
		for i, option := range done.Next.AnyOf {
			ways[i] = option.Way
		}
		assert.ElementsMatch(t, []string{identity.WayAuthenticator, identity.WayRecoveryCode}, ways)
		assert.Equal(t, older.Finished{Next: done.Next}, done, "and nothing else")
	})

	t.Run("nobody holds it", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		w.invited["carol@beta.example"] = true
		proving := olderProving{proofs: calls.proof}
		asked, err := proving.StartProof(ctx, mailed("carol@beta.example"))
		require.NoError(t, err)

		done, err := proving.FinishProof(ctx, older.Finish{ProofID: asked.Attempt.ID, Answer: code})
		require.NoError(t, err)
		assert.Equal(t, older.Finished{Unheld: &older.Unheld{ProofID: asked.Attempt.ID}}, done)

		done, err = proving.FinishProof(ctx, older.Finish{ProofID: asked.Attempt.ID, MakeAccount: true})
		require.NoError(t, err)
		require.NotNil(t, done.SignedIn, "an account is made once it is asked for")
		assert.Equal(t, w.holders["carol@beta.example"].UserID, done.SignedIn.UserID)
	})

	t.Run("held from before", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		w.person("alice@acme.example")
		w.controller = &identity.Controller{TenantID: "tenant-acme", Domain: "acme.example", VerifiedAtMs: 2}
		proving := olderProving{proofs: calls.proof}
		asked, err := proving.StartProof(ctx, mailed("alice@acme.example"))
		require.NoError(t, err)

		done, err := proving.FinishProof(ctx, older.Finish{ProofID: asked.Attempt.ID, Answer: code})
		require.NoError(t, err)
		assert.Equal(t, older.Finished{Unheld: &older.Unheld{ProofID: asked.Attempt.ID, HeldFromBefore: true}}, done)
	})

	for _, tt := range []struct {
		name string
		// accounts are the ones the number opens, with the company that made each, or none.
		accounts map[string]string
		own      string
	}{
		{"two accounts and one is one's own", map[string]string{"alice": "", "alice-at-acme": "tenant-acme"}, "alice"},
		{"two of companies", map[string]string{"alice-at-acme": "tenant-acme", "alice-at-beta": "tenant-beta"}, ""},
		{"two of one's own", map[string]string{"alice": "", "alice-again": ""}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls, w, ctx := newProofCalls(t)
			for id, tenantID := range tt.accounts {
				w.users[id] = identity.User{
					ID: id, Name: "Alice", Status: identity.StatusActive, Kind: identity.UserKindHuman, ManagedByTenantID: tenantID,
				}
				w.attached = append(w.attached, identity.AttachedLogin{
					ID: "login of " + id, TenantID: tenantID, UserID: id, Kind: identity.KindPhone, Value: "+15550100123",
				})
			}
			proving := olderProving{proofs: calls.proof}
			asked, err := proving.StartProof(ctx, identity.Start{
				Use: identity.ProofSignIn, Way: identity.WayPhoneCode, Address: "+1 555 010 0123",
			})
			require.NoError(t, err)

			done, err := proving.FinishProof(ctx, older.Finish{ProofID: asked.Attempt.ID, Answer: code})
			require.NoError(t, err)
			assert.Equal(t, older.Finished{Pick: &older.Pick{ProofID: asked.Attempt.ID, Own: tt.own}}, done)

			done, err = proving.FinishProof(ctx, older.Finish{ProofID: asked.Attempt.ID, PickUserID: "alice-at-acme"})
			if _, offered := tt.accounts["alice-at-acme"]; !offered {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, done.SignedIn)
			assert.Equal(t, "alice-at-acme", done.SignedIn.UserID, "the one that is picked")
		})
	}

	t.Run("an error", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		w.person("alice@beta.example")
		proving := olderProving{proofs: calls.proof}
		asked, err := proving.StartProof(ctx, mailed("alice@beta.example"))
		require.NoError(t, err)
		done, err := proving.FinishProof(ctx, older.Finish{ProofID: asked.Attempt.ID, Answer: identity.Answer{Code: "000000"}})
		proofCallsRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.Equal(t, older.Finished{}, done)

		_, err = proving.StartProof(ctx, mailed("alice@"))
		proofCallsRefused(t, err, connect.CodeInvalidArgument, refusal.IdentifierInvalid)
	})
}

func TestOlderOwn(t *testing.T) {
	t.Parallel()
	mine := proof.Choice{UserID: "alice", Name: "Alice"}
	atAcme := proof.Choice{UserID: "alice-at-acme", Name: "Alice", TenantID: "tenant-acme"}
	atBeta := proof.Choice{UserID: "alice-at-beta", Name: "Alice", TenantID: "tenant-beta"}
	for _, tt := range []struct {
		name     string
		accounts []proof.Choice
		want     string
	}{
		{"one, before the companies' ones", []proof.Choice{mine, atAcme, atBeta}, "alice"},
		{"one, after them", []proof.Choice{atAcme, mine}, "alice"},
		{"none", []proof.Choice{atAcme, atBeta}, ""},
		{"two", []proof.Choice{mine, atAcme, {UserID: "alice-again"}}, ""},
		{"no account at all", nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, olderOwn(tt.accounts))
		})
	}
}

func TestOlderSessionOf(t *testing.T) {
	t.Parallel()
	signedIn := &identity.SignedIn{
		UserID: "alice", SID: "a session", AccessToken: proofCallsAccess, RefreshToken: proofCallsRefresh, ExpiresIn: 900,
	}

	t.Run("a session", func(t *testing.T) {
		t.Parallel()
		alice := &identity.User{ID: "alice", Name: "Alice", Email: "alice@acme.example", EmailVerifiedAt: 7}
		in := olderSessionOf(older.Signed{SignedIn: signedIn, User: alice})
		callsSame(t, accountProto(alice, ""), in.User)
		assert.Equal(t, "alice@acme.example", in.User.GetEmail())
		in.User = nil
		assert.Equal(t, olderSession{AccessToken: proofCallsAccess, RefreshToken: proofCallsRefresh, ExpiresIn: 900}, in)
	})

	t.Run("a second step holds no user and no token", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, olderSession{SecondStep: true, SecondStepFor: "a proof"}, olderSessionOf(older.Signed{ChallengeID: "a proof"}))
		assert.Equal(t, olderSession{SecondStep: true, SecondStepFor: "a proof"},
			olderSessionOf(older.Signed{ChallengeID: "a proof", SignedIn: signedIn, User: &identity.User{ID: "alice"}}),
			"whatever came beside it")
	})

	t.Run("an account without an address", func(t *testing.T) {
		t.Parallel()
		in := olderSessionOf(older.Signed{SignedIn: signedIn, User: &identity.User{ID: "alice", Username: "alice.smith"}})
		assert.Equal(t, "alice.smith", in.User.GetUsername())
		assert.Empty(t, in.User.GetEmail())
		assert.False(t, in.User.GetEmailVerified())
		assert.Equal(t, proofCallsAccess, in.AccessToken)
	})
}

func TestOlderBack(t *testing.T) {
	t.Parallel()
	assert.Equal(t, older.Back{
		Provider: "apple", RedirectURI: "https://example.com/back", ProofID: "a proof", State: "a state", Code: "a code",
		AppleUserJSON: `{"name":{}}`,
	}, olderBack("apple", "https://example.com/back", "a proof", "a state", "a code", `{"name":{}}`))
}

func TestOlderRecoveryProto(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		in   []identity.Identifier
		want []*identitypb.RecoveryEmail
	}{
		{
			"every field, in the order they come",
			[]identity.Identifier{
				{
					ID: "second", Address: "bob@acme.example", Value: "bob@acme.example",
					AddedAtMs: 1, ProvedAtMs: 2, LastUsedAtMs: 3, HoldStartedAtMs: 4,
				},
				{ID: "first", Address: "alice@acme.example", ProvedAtMs: 1, LastUsedAtMs: 5, HoldStartedAtMs: 6},
			},
			[]*identitypb.RecoveryEmail{
				{Email: "bob@acme.example", VerifiedAt: 2, LastSignInAt: 3, HoldStartedAt: 4},
				{Email: "alice@acme.example", VerifiedAt: 1, LastSignInAt: 5, HoldStartedAt: 6},
			},
		},
		{
			"never used",
			[]identity.Identifier{{Address: "alice@acme.example", ProvedAtMs: 2}},
			[]*identitypb.RecoveryEmail{{Email: "alice@acme.example", VerifiedAt: 2}},
		},
		{"none", nil, nil},
		{
			"an address that is not kept",
			[]identity.Identifier{{Value: "a digest", ProvedAtMs: 2}},
			[]*identitypb.RecoveryEmail{{VerifiedAt: 2}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			callsSame(t,
				&identitypb.ListRecoveryEmailsResponse{RecoveryEmails: tt.want},
				&identitypb.ListRecoveryEmailsResponse{RecoveryEmails: olderRecoveryProto(tt.in)})
		})
	}
}

func TestOlderLinkProto(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		in   identity.Identifier
		want *identitypb.LinkedIdentity
	}{
		{
			"every field",
			identity.Identifier{
				ID: "a link", Kind: identity.KindProvider, Source: "google", Value: "their number there",
				Address: "alice@acme.example", AddedAtMs: 1, ProvedAtMs: 2, LastUsedAtMs: 3,
			},
			&identitypb.LinkedIdentity{
				Provider: "google", ProviderUserId: "their number there", EmailAtLinkTime: "alice@acme.example", LinkedAt: 1,
			},
		},
		{
			"a provider that named no address",
			identity.Identifier{Kind: identity.KindProvider, Source: "github", Value: "their number there", AddedAtMs: 1},
			&identitypb.LinkedIdentity{Provider: "github", ProviderUserId: "their number there", LinkedAt: 1},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := olderLinkProto(tt.in)
			callsSame(t, tt.want, got)
		})
	}
}
