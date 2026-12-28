package ways

import (
	"context"
	"encoding/hex"
	"net/url"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/oauth"
)

func TestAProviderFromAskToCheck(t *testing.T) {
	t.Parallel()
	// begun is a proof whose page was opened, and what came back to the app.
	begun := func(t *testing.T, secret string) (*providerWorld, *providerSite, identity.ProofAttempt, identity.Answer) {
		t.Helper()
		w, site := newProviderWorld(), newProviderSite(t)
		w.offers.clients["google"] = site.client(secret)
		asked, err := w.prover(t, identity.WayProvider).Ask(codesContext(t, identity.Caller{}), providerAttempt("proof-1"),
			identity.Start{Way: identity.WayProvider, Provider: "google", RedirectURI: codesReturn})
		require.NoError(t, err)
		return w, site, asked.Attempt, identity.Answer{Redirect: site.follow(t, asked.RedirectURL)}
	}
	check := func(t *testing.T, w *providerWorld, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
		t.Helper()
		return w.prover(t, identity.WayProvider).Check(codesContext(t, identity.Caller{}), a, answer)
	}

	t.Run("the account comes first and the address second", func(t *testing.T) {
		t.Parallel()
		w, site, attempt, back := begun(t, providerSecret)
		w.rules.companies["acme.example"] = providerAcme("acme.example",
			identity.TenantRule{AddressWays: []string{identity.WayProvider}, AddressProviders: []string{"google"}})
		site.gives(providerSigned(t, map[string]any{"email": "Alice@acme.example", "hd": "acme.example"}))
		proven, err := check(t, w, attempt, back)
		require.NoError(t, err)
		assert.Equal(t, identity.Proven{
			Way: identity.WayProvider, Source: "google", ProviderRunsAccount: true,
			Names: []identity.Name{
				{Kind: identity.KindProvider, Value: providerAccount, Source: "google", Address: "alice@acme.example", Domain: "acme.example"},
				{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"},
			},
			Profile: identity.Profile{Name: "Alice Example"},
		}, proven)
	})

	t.Run("nothing reaches the provider with another proof's state", func(t *testing.T) {
		t.Parallel()
		w, site, _, back := begun(t, providerSecret)
		other, err := w.prover(t, identity.WayProvider).Ask(codesContext(t, identity.Caller{}), providerAttempt("proof-2"),
			identity.Start{Way: identity.WayProvider, Provider: "google", RedirectURI: codesReturn})
		require.NoError(t, err)
		_, err = check(t, w, other.Attempt, back)
		authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
		assert.Zero(t, site.requests())
	})

	t.Run("an address that is not verified gives the account alone", func(t *testing.T) {
		t.Parallel()
		w, site, attempt, back := begun(t, providerSecret)
		site.gives(providerSigned(t, map[string]any{"email_verified": false}))
		proven, err := check(t, w, attempt, back)
		require.NoError(t, err)
		require.Len(t, proven.Names, 1)
		assert.Equal(t, identity.KindProvider, proven.Names[0].Kind)
	})

	t.Run("the provider takes a code once", func(t *testing.T) {
		t.Parallel()
		w, site, attempt, back := begun(t, providerSecret)
		_, err := check(t, w, attempt, back)
		require.NoError(t, err)
		_, err = check(t, w, attempt, back)
		authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
		assert.Equal(t, 2, site.requests())
	})

	t.Run("the provider is down", func(t *testing.T) {
		t.Parallel()
		w, site, attempt, back := begun(t, providerSecret)
		at, err := url.Parse(site.URL)
		require.NoError(t, err)
		site.Close()
		_, err = check(t, w, attempt, back)
		refused := refusedWith(t, err, connect.CodeUnavailable, refusal.ProviderUnreachable)
		assert.NotContains(t, refused.Say, at.Hostname())
		assert.NotContains(t, refused.Say, at.Port())

		lines := w.logs.FilterMessage("provider_unreachable").All()
		require.Len(t, lines, 1)
		assert.Contains(t, lines[0].ContextMap()["error"], at.Host, "the log says who was asked")
		assert.NotContains(t, lines[0].ContextMap()["error"], back.Redirect.Code)
	})

	t.Run("the provider does not take the client", func(t *testing.T) {
		t.Parallel()
		w, _, attempt, back := begun(t, "an older secret")
		_, err := check(t, w, attempt, back)
		authenticatorRefusal(t, err, connect.CodeUnavailable, refusal.ProviderSetUpWrong)
		lines := w.logs.FilterMessage("provider_set_up_wrong").All()
		require.Len(t, lines, 1)
		assert.Equal(t, zapcore.ErrorLevel, lines[0].Level)
		assert.NotContains(t, lines[0].ContextMap()["error"], "an older secret")
	})
}

func TestAKitsTokenServesOnce(t *testing.T) {
	t.Parallel()
	site := newProviderSite(t)
	world := func(t *testing.T) (*providerWorld, *store.DB, context.Context) {
		t.Helper()
		// A test holds two transactions open and looks at them from a third connection.
		db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 4 })
		w := newProviderWorld()
		w.Tokens, w.Redemptions = site.kits(), store.NewNativeTokenRedemptions(db)
		return w, db, ctx
	}

	for _, kit := range []string{"google", "apple", "microsoft"} {
		// begin starts a proof. Its app hands the kit the SHA-256 of the number, which the kit's provider writes into the
		// token.
		begin := func(ctx context.Context, t *testing.T, w *providerWorld, id string) (attempt identity.ProofAttempt, token string) {
			t.Helper()
			asked, err := w.prover(t, identity.WayProvider).Ask(ctx, providerAttempt(id),
				identity.Start{Way: identity.WayProvider, Provider: kit})
			require.NoError(t, err)
			return asked.Attempt, providerOfKit(t, kit, map[string]any{"nonce": hex.EncodeToString(providerDigest(asked.NativeNonce))})
		}

		t.Run(kit, func(t *testing.T) {
			t.Parallel()
			w, db, ctx := world(t)
			attempt, token := begin(ctx, t, w, "proof-1")
			other, _ := begin(ctx, t, w, "proof-2")
			check := func(a identity.ProofAttempt, token string) (identity.Proven, error) {
				return w.prover(t, identity.WayProvider).Check(ctx, a, identity.Answer{IDToken: token})
			}

			proven, err := check(attempt, token)
			require.NoError(t, err)
			require.Len(t, proven.Names, 2)
			assert.Equal(t, identity.Name{
				Kind: identity.KindProvider, Value: providerAccount, Source: kit, Address: "alice@example.com", Domain: "example.com",
			}, proven.Names[0])
			require.NoError(t, db.InTx(ctx, proven.Spend))

			_, err = check(other, token)
			authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)

			again, err := check(attempt, token)
			require.NoError(t, err)
			authenticatorRefusal(t, db.InTx(ctx, again.Spend), connect.CodeUnauthenticated, refusal.NativeTokenUsed)

			_, err = check(other, providerOfKit(t, kit, nil))
			authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
		})

		for name, undo := range map[string]error{
			"at once, and one finishes":       nil,
			"at once, and one is rolled back": errProviderUndone,
		} {
			t.Run(kit+", "+name, func(t *testing.T) {
				t.Parallel()
				w, db, ctx := world(t)
				set := oauth.NativeVerifyParams{Provider: kit, IDToken: providerOfKit(t, kit, nil)}
				first, err := w.RedeemToken(ctx, set)
				require.NoError(t, err)
				second, err := w.RedeemToken(ctx, set)
				require.NoError(t, err)

				err = authenticatorInTurn(ctx, t, db, first.Spend, second.Spend, undo)
				if undo != nil {
					require.NoError(t, err, "the token was not used")
					return
				}
				authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.NativeTokenUsed)
			})
		}
	}
}
