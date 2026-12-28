package app

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	otp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store/storetest"
)

// peopleAuthenticator sets an authenticator up for the caller of the context, as their app would.
func peopleAuthenticator(ctx context.Context, t *testing.T, a *areas, clock *atomic.Int64) account.Authenticating {
	t.Helper()
	made, err := a.account.BeginAuthenticator(ctx)
	require.NoError(t, err)
	require.NoError(t, a.account.FinishAuthenticator(ctx, peopleCode(t, made.Secret, clock)))
	return made
}

// peopleCode is what an authenticator with this secret shows now.
func peopleCode(t *testing.T, secret string, clock *atomic.Int64) string {
	t.Helper()
	code, err := otp.GenerateCode(secret, time.UnixMilli(clock.Load()))
	require.NoError(t, err)
	return code
}

// peopleSecondStep proves the second step of an account by one way, and uses up what proved it.
func peopleSecondStep(ctx context.Context, t *testing.T, a *areas, way, userID, code string) error {
	t.Helper()
	for _, prover := range a.ways.Provers() {
		if prover.Way() != way {
			continue
		}
		asked, err := prover.Ask(ctx, identity.ProofAttempt{ID: identity.NewID(), Way: way}, identity.Start{UserID: userID})
		require.NoError(t, err)
		proven, err := prover.Check(ctx, asked.Attempt, identity.Answer{Code: code})
		if err != nil {
			return err
		}
		assert.Equal(t, userID, proven.UserID)
		return proven.Spend(ctx)
	}
	require.Fail(t, "no way has this name", way)
	return nil
}

func TestMakeAccount(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "account", makeAccount)
	})

	// What seals and digests is handed to this area as texts, and to the ways as bytes.
	t.Run("what an account is given here is taken by the ways", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		h, clock := peopleHost(t, db)
		a := peopleAreas(t, h)
		storetest.Accounts(ctx, t, db, 1)
		userID := storetest.AccountID(ctx, 1)
		ctx = peopleIn(ctx, identity.Project{Look: identity.ProjectLook{Name: "Acme"}}, service.ProjectScope{})
		ctx = identity.WithCaller(ctx, identity.Caller{UserID: userID, ProjectID: identity.ProjectOf(ctx).ID})
		made := peopleAuthenticator(ctx, t, a, clock)
		require.NotEmpty(t, made.RecoveryCodes)

		require.NoError(t, peopleSecondStep(ctx, t, a, identity.WayRecoveryCode, userID, made.RecoveryCodes[0]))
		peopleRefused(t, peopleSecondStep(ctx, t, a, identity.WayRecoveryCode, userID, made.RecoveryCodes[0]),
			connect.CodeUnauthenticated, refusal.CodeWrong)

		// The code that finished it signs nobody in, and the next one half a minute later does.
		peopleRefused(t, peopleSecondStep(ctx, t, a, identity.WayAuthenticator, userID, peopleCode(t, made.Secret, clock)),
			connect.CodeUnauthenticated, refusal.CodeWrong)
		clock.Add((30 * time.Second).Milliseconds())
		require.NoError(t, peopleSecondStep(ctx, t, a, identity.WayAuthenticator, userID, peopleCode(t, made.Secret, clock)))
	})
}
