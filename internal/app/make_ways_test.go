package app

import (
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/totp"
)

// peopleWays names the ways in the order they are listed in.
func peopleWays(provers []identity.Prover) []string {
	names := make([]string, 0, len(provers))
	for _, prover := range provers {
		names = append(names, prover.Way())
	}
	return names
}

func TestMakeWays(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "ways", makeWays)
	})

	t.Run("every way there is but the one of a company", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil))
		a := peopleAreas(t, h)
		assert.ElementsMatch(t, []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
			identity.WayAuthenticator, identity.WayRecoveryCode,
		}, peopleWays(a.ways.Provers()))
	})

	t.Run("a recovery code that people have already is taken, once", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		h, clock := peopleHost(t, db)
		a := peopleAreas(t, h)
		storetest.Accounts(ctx, t, db, 1)
		userID := storetest.AccountID(ctx, 1)
		digest := totp.HashRecoveryCode("ABCDE23456", []byte(hostPepper))
		require.NotEmpty(t, digest)
		require.NoError(t, store.NewRecoveryCodes(db).Replace(ctx, userID, []string{digest}, clock.Load()))

		begun, err := json.Marshal(map[string]string{"user_id": userID})
		require.NoError(t, err)
		use := func(code string) error {
			provers := a.ways.Provers()
			proven, err := provers[len(provers)-1].Check(ctx, identity.ProofAttempt{
				ID: identity.NewID(), Way: identity.WayRecoveryCode, Challenge: begun,
			}, identity.Answer{Code: code})
			require.NoError(t, err)
			require.Equal(t, identity.WayRecoveryCode, proven.Way)
			return proven.Spend(ctx)
		}
		peopleRefused(t, use("ZZZZZ23456"), connect.CodeUnauthenticated, refusal.CodeWrong)
		require.NoError(t, use("ABCDE23456"))
		peopleRefused(t, use("ABCDE23456"), connect.CodeUnauthenticated, refusal.CodeWrong)
	})
}
