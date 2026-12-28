package ways

import (
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/oauth"
)

func TestRedeemToken(t *testing.T) {
	t.Parallel()
	site := newProviderSite(t)
	number := hex.EncodeToString(providerDigest("the number of this proof"))
	for _, kit := range []string{"google", "apple", "microsoft"} {
		world := func(token string) (*providerWorld, oauth.NativeVerifyParams) {
			w := newProviderWorld()
			w.Tokens = site.kits()
			return w, oauth.NativeVerifyParams{Provider: kit, IDToken: token, NonceSHA256: number}
		}

		t.Run(kit, func(t *testing.T) {
			t.Parallel()
			w, set := world(providerOfKit(t, kit, map[string]any{"nonce": number}))
			// What the caller says of the audiences counts for nothing.
			set.Provider, set.Audiences = " "+kit+" ", []string{"another client"}
			proven, err := w.RedeemToken(codesContext(t, identity.Caller{}), set)
			require.NoError(t, err)
			assert.Equal(t, identity.WayProvider, proven.Way)
			assert.Equal(t, kit, proven.Source)
			require.Len(t, proven.Names, 2)
			assert.Equal(t, providerAccount, proven.Names[0].Value)
			assert.Equal(t, "alice@example.com", proven.Names[1].Value)
			assert.NotNil(t, proven.Spend)
			assert.Empty(t, w.spent.keys, "the token is not used up before the proof is finished")
		})

		for name, c := range map[string]struct {
			claims map[string]any
			change func(set *oauth.NativeVerifyParams)
		}{
			"ran out":                      {claims: map[string]any{"nonce": number, "exp": providerNow().Add(-time.Hour).Unix()}},
			"without an end":               {claims: map[string]any{"nonce": number, "exp": nil}},
			"the number of another proof":  {claims: map[string]any{"nonce": hex.EncodeToString(providerDigest("another"))}},
			"no number where one is asked": {},
			"no account":                   {claims: map[string]any{"nonce": number, "sub": nil, "oid": nil}},
			"no token":                     {change: func(set *oauth.NativeVerifyParams) { set.IDToken = "" }},
		} {
			t.Run(kit+", "+name, func(t *testing.T) {
				t.Parallel()
				w, set := world(providerOfKit(t, kit, c.claims))
				if c.change != nil {
					c.change(&set)
				}
				proven, err := w.RedeemToken(codesContext(t, identity.Caller{}), set)
				authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
				assert.Empty(t, proven.Names)
				assert.Nil(t, proven.Spend)
			})
		}

		t.Run(kit+", the app of another project", func(t *testing.T) {
			t.Parallel()
			w, set := world(providerOfKit(t, kit, map[string]any{"nonce": number}))
			params := w.offers.kits[kit]
			params.Audiences = []string{"the client of another project"}
			w.offers.kits[kit] = params
			_, err := w.RedeemToken(codesContext(t, identity.Caller{}), set)
			authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
		})

		t.Run(kit+", a project without an app there", func(t *testing.T) {
			t.Parallel()
			w, set := world(providerOfKit(t, kit, map[string]any{"nonce": number}))
			delete(w.offers.kits, kit)
			_, err := w.RedeemToken(codesContext(t, identity.Caller{}), set)
			authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.ProviderNotOffered)
		})
	}

	t.Run("a directory that is not allowed", func(t *testing.T) {
		t.Parallel()
		const other = "99999999-2222-4333-8444-555555555555"
		w := newProviderWorld()
		w.Tokens = site.kits()
		token := providerOfKit(t, "microsoft", map[string]any{"nonce": number, "tid": other, "iss": providerIssuer + "/" + other})
		_, err := w.RedeemToken(codesContext(t, identity.Caller{}), oauth.NativeVerifyParams{Provider: "microsoft", IDToken: token, NonceSHA256: number})
		authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
	})

	t.Run("an address that is not verified", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		w.Tokens = site.kits()
		token := providerOfKit(t, "google", map[string]any{"nonce": number, "email_verified": false})
		proven, err := w.RedeemToken(codesContext(t, identity.Caller{}), oauth.NativeVerifyParams{Provider: "google", IDToken: token, NonceSHA256: number})
		require.NoError(t, err)
		assert.Len(t, proven.Names, 1, "the account alone")
	})

	t.Run("the project's apps cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		w.offers.err = errCodesDown
		_, err := w.RedeemToken(codesContext(t, identity.Caller{}), oauth.NativeVerifyParams{Provider: "google", IDToken: "token"})
		authenticatorFault(t, err)
		require.ErrorIs(t, err, errCodesDown)
		assert.Empty(t, w.tokens.asked)
	})
}

// errProviderUndone ends a transaction that something after the spend refused.
var errProviderUndone = errors.New("the sign-in failed later on")

func TestRedeemTokenSpend(t *testing.T) {
	t.Parallel()
	// redeemed is the token of one kit, read by a project of its own.
	redeemed := func(t *testing.T) (*store.DB, context.Context, func() func(context.Context) error) {
		t.Helper()
		db, ctx := storetest.New(t)
		w := newProviderWorld()
		w.Tokens, w.Redemptions = newProviderSite(t).kits(), store.NewNativeTokenRedemptions(db)
		token := providerOfKit(t, "google", nil)
		return db, ctx, func() func(context.Context) error {
			proven, err := w.RedeemToken(ctx, oauth.NativeVerifyParams{Provider: "google", IDToken: token})
			require.NoError(t, err)
			return proven.Spend
		}
	}

	t.Run("once", func(t *testing.T) {
		t.Parallel()
		db, ctx, read := redeemed(t)
		require.NoError(t, db.InTx(ctx, read()))
		var until, at int64
		require.NoError(t, db.QueryRow(ctx, `SELECT expires_at_ms, created_at_ms FROM native_token_redemptions WHERE project_id = $1`,
			identity.ProjectOf(ctx).ID).Scan(&until, &at))
		assert.Equal(t, providerNow().Add(5*time.Minute).UnixMilli(), until, "it is kept until the token runs out")
		assert.Equal(t, codesNow, at, "the time is the server's own clock")
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		db, ctx, read := redeemed(t)
		require.NoError(t, db.InTx(ctx, read()))
		authenticatorRefusal(t, db.InTx(ctx, read()), connect.CodeUnauthenticated, refusal.NativeTokenUsed)
	})

	t.Run("at once", func(t *testing.T) {
		t.Parallel()
		db, ctx, read := redeemed(t)
		spends := [2]func(context.Context) error{read(), read()}
		var errs [2]error
		var done sync.WaitGroup
		start := make(chan struct{})
		for i, spend := range spends {
			done.Go(func() {
				<-start
				errs[i] = db.InTx(ctx, spend)
			})
		}
		close(start)
		done.Wait()
		if errs[0] == nil {
			errs[0], errs[1] = errs[1], errs[0]
		}
		authenticatorRefusal(t, errs[0], connect.CodeUnauthenticated, refusal.NativeTokenUsed)
		require.NoError(t, errs[1])
	})

	t.Run("a sign-in that failed uses no token up", func(t *testing.T) {
		t.Parallel()
		db, ctx, read := redeemed(t)
		err := db.InTx(ctx, func(ctx context.Context) error {
			if err := read()(ctx); err != nil {
				return err
			}
			return errProviderUndone
		})
		require.ErrorIs(t, err, errProviderUndone)
		require.NoError(t, db.InTx(ctx, read()))
	})

	t.Run("it cannot be written down", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		w.spent.err = errCodesDown
		proven, err := w.RedeemToken(codesContext(t, identity.Caller{}), oauth.NativeVerifyParams{Provider: "google", IDToken: "token"})
		require.NoError(t, err)
		err = proven.Spend(t.Context())
		authenticatorFault(t, err)
		require.ErrorIs(t, err, errCodesDown)
	})
}
