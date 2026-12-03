package conformance

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

func oidcDigest(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// oidcAuthzID is the authorization id a test names, in the shape the
// provider mints: 26 characters of the base32 alphabet.
func oidcAuthzID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return base32.StdEncoding.EncodeToString(sum[:])[:26]
}

func oidcClientRecord(id string) *service.OIDCClient {
	return &service.OIDCClient{
		ID: id, Name: "Acme dashboards", Type: service.OIDCClientConfidential, SecretHash: oidcDigest("secret-" + id),
		RedirectURIs:           []string{"https://dashboards.example.test/login/generic_oauth"},
		PostLogoutRedirectURIs: []string{"https://dashboards.example.test/login"},
		Scopes:                 []string{"openid", "profile", "email", "groups", "roles"},
		RequirePKCE:            true, RequireConsent: true,
		AccessTokenSeconds: 3600, IDTokenSeconds: 300,
		Revision: 1, CreatedAtMs: 100, UpdatedAtMs: 100,
	}
}

func oidcAuthorizationRecord(id, clientID string) *service.OIDCAuthorization {
	return &service.OIDCAuthorization{
		ID: id, ClientID: clientID, ClientRevision: 1,
		RedirectURI: "https://dashboards.example.test/login/generic_oauth",
		State:       "state-1", Nonce: "nonce-1", Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		Scopes: []string{"openid", "email"}, MaxAgeSec: -1, RequesterDigest: oidcDigest("192.0.2.1"),
		CreatedAtMs: 1_000, ExpiresAtMs: 601_000, RetainUntilMs: 601_000,
		Status: service.OIDCAuthorizationPending, Revision: 1,
	}
}

func approveOIDC(code string, revision int64) service.OIDCAuthorizationMutation {
	return service.OIDCAuthorizationMutation{
		Operation: service.OIDCMutationApprove, AtMs: 2_000, ExpectedRevision: revision,
		UserID: "user-1", SessionID: "sid-1", AuthTimeSec: 1, AMR: []string{"pwd"},
		CodeHash: oidcDigest(code), CodeExpiresAtMs: 62_000,
	}
}

func redeemOIDC(code, access string, atMs int64) service.OIDCAuthorizationMutation {
	return service.OIDCAuthorizationMutation{
		Operation: service.OIDCMutationRedeem, AtMs: atMs,
		CodeHash: oidcDigest(code), AccessTokenHash: oidcDigest(access), AccessExpiresAtMs: atMs + 3_600_000,
	}
}

func oidcStore(t *testing.T, repo service.Repository) service.OIDCProviderRepository {
	t.Helper()
	store, ok := repo.(service.OIDCProviderRepository)
	require.True(t, ok, "driver does not implement service.OIDCProviderRepository")
	return store
}

// oidcStoreWithClient is oidcStore holding client oidc_a, which every
// authorization and consent of the suite names.
func oidcStoreWithClient(t *testing.T, repo service.Repository) service.OIDCProviderRepository {
	t.Helper()
	store := oidcStore(t, repo)
	require.NoError(t, store.CreateOIDCClient(context.Background(), oidcClientRecord("oidc_a")))
	return store
}

// oidcRacers is how many writers each OIDC race starts at once.
const oidcRacers = 16

// runOIDCConcurrentClientCAS races updates of one client revision: one wins,
// every other is told the revision changed.
func runOIDCConcurrentClientCAS(t *testing.T, driver Driver) {
	t.Helper()
	ctx := context.Background()
	store := oidcStoreWithClient(t, driver.NewRepo(t))
	var group sync.WaitGroup
	var winners atomic.Int32
	start := make(chan struct{})
	for range oidcRacers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			next := oidcClientRecord("oidc_a")
			next.Revision, next.UpdatedAtMs = 2, 200
			err := store.UpdateOIDCClient(ctx, next, 1)
			if err == nil {
				winners.Add(1)
				return
			}
			if !errors.Is(err, service.ErrOIDCClientRevision) {
				t.Errorf("update: %v", err)
			}
		}()
	}
	close(start)
	group.Wait()
	require.EqualValues(t, 1, winners.Load())
}

// runOIDCConcurrentRedeem races redemptions of one code: one wins, every
// other is a reuse, and the reuse revokes what the winner issued.
func runOIDCConcurrentRedeem(t *testing.T, driver Driver) {
	t.Helper()
	ctx := context.Background()
	store := oidcStoreWithClient(t, driver.NewRepo(t))
	require.NoError(t, store.CreateOIDCAuthorization(ctx, oidcAuthorizationRecord(oidcAuthzID("authz-c"), "oidc_a"), service.DefaultOIDCPendingCaps()))
	_, err := store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-c"), approveOIDC("code-c", 1))
	require.NoError(t, err)
	var group sync.WaitGroup
	var winners, reused atomic.Int32
	start := make(chan struct{})
	for i := range oidcRacers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			_, err := store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-c"), redeemOIDC("code-c", fmt.Sprintf("access-%d", i), 3_000))
			switch {
			case err == nil:
				winners.Add(1)
			case errors.Is(err, service.ErrOIDCCodeReused):
				reused.Add(1)
			default:
				t.Errorf("redeem: %v", err)
			}
		}()
	}
	close(start)
	group.Wait()
	require.EqualValues(t, 1, winners.Load())
	require.EqualValues(t, oidcRacers-1, reused.Load())
	got, err := store.GetOIDCAuthorization(ctx, oidcAuthzID("authz-c"))
	require.NoError(t, err)
	require.NotZero(t, got.RevokedAtMs, "the losers' replay revokes the winner's token")
}

// RunOIDCProviderConformance holds a driver's OpenID Connect provider store
// (service.OIDCProviderRepository) to the memory driver's semantics. The
// store is a capability a driver opts into, as the delegation store is, so
// each driver that provides it runs this suite; its races run on separate
// connections on a driver that has them.
func RunOIDCProviderConformance(t *testing.T, driver Driver) {
	t.Helper()
	t.Run(driver.Name+"/OIDCProvider", func(t *testing.T) {
		t.Run("ClientRoundTripCASAndCopies", func(t *testing.T) {
			ctx := context.Background()
			store := oidcStore(t, driver.NewRepo(t))
			original := oidcClientRecord("oidc_a")
			require.NoError(t, store.CreateOIDCClient(ctx, original))
			require.ErrorIs(t, store.CreateOIDCClient(ctx, original), service.ErrAlreadyExists)
			original.Scopes[0] = "mutated"
			got, err := store.GetOIDCClient(ctx, "oidc_a")
			require.NoError(t, err)
			require.Equal(t, oidcClientRecord("oidc_a"), got)
			got.RedirectURIs[0] = "https://other.example.test/cb"
			stored, err := store.GetOIDCClient(ctx, "oidc_a")
			require.NoError(t, err)
			require.Equal(t, oidcClientRecord("oidc_a"), stored)

			next := oidcClientRecord("oidc_a")
			next.Name, next.Disabled, next.Revision, next.UpdatedAtMs = "Renamed", true, 2, 200
			next.PostLogoutRedirectURIs = nil
			require.NoError(t, store.UpdateOIDCClient(ctx, next, 1))
			got, err = store.GetOIDCClient(ctx, "oidc_a")
			require.NoError(t, err)
			require.Equal(t, "Renamed", got.Name)
			require.True(t, got.Disabled)
			require.EqualValues(t, 2, got.Revision)
			require.EqualValues(t, 100, got.CreatedAtMs)
			require.Nil(t, got.PostLogoutRedirectURIs)
			require.ErrorIs(t, store.UpdateOIDCClient(ctx, next, 1), service.ErrOIDCClientRevision)

			bare := oidcClientRecord("oidc_bare")
			bare.PostLogoutRedirectURIs = []string{}
			require.NoError(t, store.CreateOIDCClient(ctx, bare))
			got, err = store.GetOIDCClient(ctx, "oidc_bare")
			require.NoError(t, err)
			require.Nil(t, got.PostLogoutRedirectURIs, "an empty list reads back as none")

			typeChange := oidcClientRecord("oidc_a")
			typeChange.Type, typeChange.SecretHash, typeChange.Revision, typeChange.UpdatedAtMs = service.OIDCClientPublic, "", 3, 300
			require.ErrorIs(t, store.UpdateOIDCClient(ctx, typeChange, 2), service.ErrInvalidArgument)

			missing := oidcClientRecord("oidc_missing")
			missing.Revision, missing.UpdatedAtMs = 2, 200
			require.ErrorIs(t, store.UpdateOIDCClient(ctx, missing, 1), service.ErrNotFound)
			none, err := store.GetOIDCClient(ctx, "oidc_missing")
			require.NoError(t, err)
			require.Nil(t, none)
			require.ErrorIs(t, store.CreateOIDCClient(ctx, nil), service.ErrInvalidArgument)
		})

		t.Run("ClientRecordRules", func(t *testing.T) {
			ctx := context.Background()
			store := oidcStore(t, driver.NewRepo(t))
			noSecret := oidcClientRecord("oidc_nosecret")
			noSecret.SecretHash = ""
			require.ErrorIs(t, store.CreateOIDCClient(ctx, noSecret), service.ErrInvalidArgument)
			publicWithSecret := oidcClientRecord("oidc_public")
			publicWithSecret.Type = service.OIDCClientPublic
			require.ErrorIs(t, store.CreateOIDCClient(ctx, publicWithSecret), service.ErrInvalidArgument)
			publicNoPKCE := oidcClientRecord("oidc_public")
			publicNoPKCE.Type, publicNoPKCE.SecretHash, publicNoPKCE.RequirePKCE = service.OIDCClientPublic, "", false
			require.ErrorIs(t, store.CreateOIDCClient(ctx, publicNoPKCE), service.ErrInvalidArgument)
			wildcard := oidcClientRecord("oidc_wild")
			wildcard.RedirectURIs = []string{"https://*.example.test/cb"}
			require.ErrorIs(t, store.CreateOIDCClient(ctx, wildcard), service.ErrInvalidArgument)
			fragment := oidcClientRecord("oidc_frag")
			fragment.RedirectURIs = []string{"https://app.example.test/cb#x"}
			require.ErrorIs(t, store.CreateOIDCClient(ctx, fragment), service.ErrInvalidArgument)
			plainHTTP := oidcClientRecord("oidc_http")
			plainHTTP.RedirectURIs = []string{"http://app.example.test/cb"}
			require.ErrorIs(t, store.CreateOIDCClient(ctx, plainHTTP), service.ErrInvalidArgument)
			noOpenID := oidcClientRecord("oidc_noopenid")
			noOpenID.Scopes = []string{"email"}
			require.ErrorIs(t, store.CreateOIDCClient(ctx, noOpenID), service.ErrInvalidArgument)
			offline := oidcClientRecord("oidc_offline")
			offline.Scopes = []string{"openid", "offline_access"}
			require.ErrorIs(t, store.CreateOIDCClient(ctx, offline), service.ErrInvalidArgument)
			badID := oidcClientRecord("not-prefixed")
			require.ErrorIs(t, store.CreateOIDCClient(ctx, badID), service.ErrInvalidArgument)
		})

		t.Run("ClientLimit", func(t *testing.T) {
			ctx := context.Background()
			store := oidcStore(t, driver.NewRepo(t))
			for i := range service.MaxOIDCClientsPerProject {
				require.NoError(t, store.CreateOIDCClient(ctx, oidcClientRecord(fmt.Sprintf("oidc_%03d", i))))
			}
			require.ErrorIs(t, store.CreateOIDCClient(ctx, oidcClientRecord("oidc_over")), service.ErrOIDCClientLimit)
		})

		t.Run("PendingRequestsPerClientAreBounded", func(t *testing.T) {
			caps := service.OIDCPendingCaps{PerClient: 3, PerRequester: 100}
			ctx := context.Background()
			store := oidcStoreWithClient(t, driver.NewRepo(t))
			require.NoError(t, store.CreateOIDCClient(ctx, oidcClientRecord("oidc_b")))
			for i := range caps.PerClient {
				request := oidcAuthorizationRecord(oidcAuthzID(fmt.Sprintf("pending-%d", i)), "oidc_a")
				request.RequesterDigest = oidcDigest(fmt.Sprintf("192.0.2.%d", i))
				require.NoError(t, store.CreateOIDCAuthorization(ctx, request, caps))
			}
			over := oidcAuthorizationRecord(oidcAuthzID("pending-over"), "oidc_a")
			over.RequesterDigest = oidcDigest("198.51.100.1")
			require.ErrorIs(t, store.CreateOIDCAuthorization(ctx, over, caps), service.ErrOIDCPendingLimit, "a requester with none pending is still held to the client's bound")
			got, err := store.GetOIDCAuthorization(ctx, over.ID)
			require.NoError(t, err)
			require.Nil(t, got, "a refused request is not stored")
			require.NoError(t, store.CreateOIDCAuthorization(ctx, oidcAuthorizationRecord(oidcAuthzID("pending-b"), "oidc_b"), caps),
				"each client has its own bound")

			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("pending-0"), service.OIDCAuthorizationMutation{Operation: service.OIDCMutationDeny, AtMs: 2_000})
			require.NoError(t, err)
			require.NoError(t, store.CreateOIDCAuthorization(ctx, over, caps), "a decided request stops counting")

			later := oidcAuthorizationRecord(oidcAuthzID("pending-later"), "oidc_a")
			later.CreatedAtMs, later.ExpiresAtMs, later.RetainUntilMs = 601_000, 1_201_000, 1_201_000
			require.NoError(t, store.CreateOIDCAuthorization(ctx, later, caps), "an expired request stops counting")
		})

		// One requester's share of a client's pending requests is bounded
		// below the client's own bound, so a few addresses cannot fill it
		// and turn away everyone else's sign-in.
		t.Run("PendingRequestsPerRequesterAreBounded", func(t *testing.T) {
			caps := service.OIDCPendingCaps{PerClient: 100, PerRequester: 2}
			ctx := context.Background()
			store := oidcStoreWithClient(t, driver.NewRepo(t))
			require.NoError(t, store.CreateOIDCClient(ctx, oidcClientRecord("oidc_b")))
			from := func(name, clientID, requester string) *service.OIDCAuthorization {
				request := oidcAuthorizationRecord(oidcAuthzID(name), clientID)
				request.RequesterDigest = oidcDigest(requester)
				return request
			}
			for i := range caps.PerRequester {
				require.NoError(t, store.CreateOIDCAuthorization(ctx, from(fmt.Sprintf("flood-%d", i), "oidc_a", "203.0.113.7"), caps))
			}
			over := from("flood-over", "oidc_a", "203.0.113.7")
			require.ErrorIs(t, store.CreateOIDCAuthorization(ctx, over, caps), service.ErrOIDCPendingLimit)
			got, err := store.GetOIDCAuthorization(ctx, over.ID)
			require.NoError(t, err)
			require.Nil(t, got, "a refused request is not stored")
			require.NoError(t, store.CreateOIDCAuthorization(ctx, from("other", "oidc_a", "198.51.100.9"), caps),
				"another requester still signs in")
			require.NoError(t, store.CreateOIDCAuthorization(ctx, from("other-client", "oidc_b", "203.0.113.7"), caps),
				"the share is per client")

			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("flood-0"), service.OIDCAuthorizationMutation{Operation: service.OIDCMutationDeny, AtMs: 2_000})
			require.NoError(t, err)
			require.NoError(t, store.CreateOIDCAuthorization(ctx, over, caps), "a decided request stops counting")

			later := from("flood-later", "oidc_a", "203.0.113.7")
			later.CreatedAtMs, later.ExpiresAtMs, later.RetainUntilMs = 601_000, 1_201_000, 1_201_000
			require.NoError(t, store.CreateOIDCAuthorization(ctx, later, caps), "an expired request stops counting")
		})

		t.Run("SortedBoundedPages", func(t *testing.T) {
			ctx := context.Background()
			store := oidcStore(t, driver.NewRepo(t))
			for _, id := range []string{"oidc_c", "oidc_a", "oidc_b"} {
				require.NoError(t, store.CreateOIDCClient(ctx, oidcClientRecord(id)))
			}
			first, err := store.ListOIDCClients(ctx, "", 2)
			require.NoError(t, err)
			require.Len(t, first, 2)
			require.Equal(t, "oidc_a", first[0].ID)
			require.Equal(t, "oidc_b", first[1].ID)
			second, err := store.ListOIDCClients(ctx, "oidc_b", 2)
			require.NoError(t, err)
			require.Len(t, second, 1)
			require.Equal(t, "oidc_c", second[0].ID)
			for _, limit := range []int{-1, 0, service.MaxOIDCClientPage + 1} {
				_, err = store.ListOIDCClients(ctx, "", limit)
				require.ErrorIs(t, err, service.ErrInvalidArgument)
			}
			_, err = store.ListOIDCClients(ctx, "bad cursor", 2)
			require.ErrorIs(t, err, service.ErrInvalidArgument)
		})

		t.Run("ConcurrentClientCASHasOneWinner", func(t *testing.T) {
			runOIDCConcurrentClientCAS(t, driver)
		})

		t.Run("AuthorizationLifecycle", func(t *testing.T) {
			ctx := context.Background()
			store := oidcStoreWithClient(t, driver.NewRepo(t))
			request := oidcAuthorizationRecord(oidcAuthzID("authz-1"), "oidc_a")
			require.NoError(t, store.CreateOIDCAuthorization(ctx, request, service.DefaultOIDCPendingCaps()))
			require.ErrorIs(t, store.CreateOIDCAuthorization(ctx, request, service.DefaultOIDCPendingCaps()), service.ErrAlreadyExists)
			got, err := store.GetOIDCAuthorization(ctx, oidcAuthzID("authz-1"))
			require.NoError(t, err)
			require.Equal(t, request, got)

			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-1"), approveOIDC("code-1", 7))
			require.ErrorIs(t, err, service.ErrOIDCGrant, "a stale revision does not decide")
			approved, err := store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-1"), approveOIDC("code-1", 1))
			require.NoError(t, err)
			require.Equal(t, service.OIDCAuthorizationApproved, approved.Status)
			require.EqualValues(t, 2, approved.Revision)
			stored, err := store.GetOIDCAuthorization(ctx, oidcAuthzID("authz-1"))
			require.NoError(t, err)
			require.Equal(t, approved, stored)
			require.Equal(t, []string{"pwd"}, stored.AMR)
			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-1"), approveOIDC("code-2", 2))
			require.ErrorIs(t, err, service.ErrOIDCGrant, "a decision is terminal")

			byCode, err := store.FindOIDCAuthorizationByCode(ctx, oidcDigest("code-1"))
			require.NoError(t, err)
			require.Equal(t, oidcAuthzID("authz-1"), byCode.ID)
			none, err := store.FindOIDCAuthorizationByCode(ctx, oidcDigest("code-unknown"))
			require.NoError(t, err)
			require.Nil(t, none)

			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-1"), redeemOIDC("code-wrong", "access-1", 3_000))
			require.ErrorIs(t, err, service.ErrOIDCGrant)
			redeemed, err := store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-1"), redeemOIDC("code-1", "access-1", 3_000))
			require.NoError(t, err)
			require.EqualValues(t, 3_000, redeemed.CodeUsedAtMs)
			require.EqualValues(t, 3_603_000, redeemed.RetainUntilMs)
			byAccess, err := store.FindOIDCAuthorizationByAccessToken(ctx, oidcDigest("access-1"))
			require.NoError(t, err)
			require.Equal(t, oidcAuthzID("authz-1"), byAccess.ID)
			require.Zero(t, byAccess.RevokedAtMs)

			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-1"), redeemOIDC("code-1", "access-2", 4_000))
			require.ErrorIs(t, err, service.ErrOIDCCodeReused)
			reused, err := store.GetOIDCAuthorization(ctx, oidcAuthzID("authz-1"))
			require.NoError(t, err)
			require.EqualValues(t, 4_000, reused.RevokedAtMs, "a reused code revokes what it issued")
			require.Equal(t, oidcDigest("access-1"), reused.AccessTokenHash)
		})

		t.Run("DenyAndExpiry", func(t *testing.T) {
			ctx := context.Background()
			store := oidcStoreWithClient(t, driver.NewRepo(t))
			require.NoError(t, store.CreateOIDCAuthorization(ctx, oidcAuthorizationRecord(oidcAuthzID("authz-deny"), "oidc_a"), service.DefaultOIDCPendingCaps()))
			denied, err := store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-deny"), service.OIDCAuthorizationMutation{Operation: service.OIDCMutationDeny, AtMs: 2_000, ExpectedRevision: 1})
			require.NoError(t, err)
			require.Equal(t, service.OIDCAuthorizationDenied, denied.Status)
			storedDenial, err := store.GetOIDCAuthorization(ctx, oidcAuthzID("authz-deny"))
			require.NoError(t, err)
			require.Empty(t, storedDenial.RequesterDigest, "a decided request keeps no requester: the digest is there only to count the pending bound")

			require.NoError(t, store.CreateOIDCAuthorization(ctx, oidcAuthorizationRecord(oidcAuthzID("authz-late"), "oidc_a"), service.DefaultOIDCPendingCaps()))
			late := approveOIDC("code-late", 1)
			late.AtMs = 601_000
			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-late"), late)
			require.ErrorIs(t, err, service.ErrOIDCGrant, "an expired request cannot be approved")

			require.NoError(t, store.CreateOIDCAuthorization(ctx, oidcAuthorizationRecord(oidcAuthzID("authz-slow"), "oidc_a"), service.DefaultOIDCPendingCaps()))
			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-slow"), approveOIDC("code-slow", 1))
			require.NoError(t, err)
			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-slow"), redeemOIDC("code-slow", "access-slow", 62_000))
			require.ErrorIs(t, err, service.ErrOIDCGrant, "an expired code cannot be redeemed")
			slow, err := store.GetOIDCAuthorization(ctx, oidcAuthzID("authz-slow"))
			require.NoError(t, err)
			require.Zero(t, slow.CodeUsedAtMs)

			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-missing"), approveOIDC("code-x", 1))
			require.ErrorIs(t, err, service.ErrOIDCGrant)
			require.ErrorIs(t, store.CreateOIDCAuthorization(ctx, &service.OIDCAuthorization{ID: "bad"}, service.DefaultOIDCPendingCaps()), service.ErrInvalidArgument)
			anonymous := oidcAuthorizationRecord(oidcAuthzID("authz-no-requester"), "oidc_a")
			anonymous.RequesterDigest = ""
			require.ErrorIs(t, store.CreateOIDCAuthorization(ctx, anonymous, service.DefaultOIDCPendingCaps()), service.ErrInvalidArgument,
				"a request names who made it, so the requester's bound applies")
		})

		t.Run("ConcurrentRedeemHasOneWinner", func(t *testing.T) {
			runOIDCConcurrentRedeem(t, driver)
		})

		t.Run("UnknownClientRefused", func(t *testing.T) {
			ctx := context.Background()
			store := oidcStore(t, driver.NewRepo(t))
			require.ErrorIs(t, store.CreateOIDCAuthorization(ctx, oidcAuthorizationRecord(oidcAuthzID("authz-orphan"), "oidc_missing"), service.DefaultOIDCPendingCaps()), service.ErrNotFound)
			require.ErrorIs(t, store.PutOIDCConsent(ctx, &service.OIDCConsent{UserID: "user-1", ClientID: "oidc_missing", ClientRevision: 1, Scopes: []string{"openid"}, GrantedAtMs: 1}), service.ErrNotFound)
			missing, err := store.GetOIDCAuthorization(ctx, oidcAuthzID("authz-orphan"))
			require.NoError(t, err)
			require.Nil(t, missing)
		})

		t.Run("Consent", func(t *testing.T) {
			ctx := context.Background()
			store := oidcStoreWithClient(t, driver.NewRepo(t))
			none, err := store.GetOIDCConsent(ctx, "user-1", "oidc_a")
			require.NoError(t, err)
			require.Nil(t, none)
			consent := &service.OIDCConsent{UserID: "user-1", ClientID: "oidc_a", ClientRevision: 1, Scopes: []string{"openid", "email"}, GrantedAtMs: 1_000}
			require.NoError(t, store.PutOIDCConsent(ctx, consent))
			consent.Scopes[1] = "mutated"
			got, err := store.GetOIDCConsent(ctx, "user-1", "oidc_a")
			require.NoError(t, err)
			require.Equal(t, []string{"openid", "email"}, got.Scopes)
			wider := &service.OIDCConsent{UserID: "user-1", ClientID: "oidc_a", ClientRevision: 2, Scopes: []string{"openid", "email", "groups"}, GrantedAtMs: 2_000}
			require.NoError(t, store.PutOIDCConsent(ctx, wider))
			got, err = store.GetOIDCConsent(ctx, "user-1", "oidc_a")
			require.NoError(t, err)
			require.Equal(t, wider, got)
			require.ErrorIs(t, store.PutOIDCConsent(ctx, &service.OIDCConsent{UserID: "user-1", ClientID: "oidc_a"}), service.ErrInvalidArgument)
		})

		t.Run("SweepDeletesOnlyWhatCannotBeUsed", func(t *testing.T) {
			ctx := context.Background()
			store := oidcStoreWithClient(t, driver.NewRepo(t))
			require.NoError(t, store.CreateOIDCAuthorization(ctx, oidcAuthorizationRecord(oidcAuthzID("authz-old"), "oidc_a"), service.DefaultOIDCPendingCaps()))
			require.NoError(t, store.CreateOIDCAuthorization(ctx, oidcAuthorizationRecord(oidcAuthzID("authz-live"), "oidc_a"), service.DefaultOIDCPendingCaps()))
			_, err := store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-live"), approveOIDC("code-live", 1))
			require.NoError(t, err)
			_, err = store.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-live"), redeemOIDC("code-live", "access-live", 3_000))
			require.NoError(t, err)
			require.ErrorIs(t, store.DeleteExpiredOIDCAuthorizations(ctx, 700_000, 0), service.ErrInvalidArgument)
			require.NoError(t, store.DeleteExpiredOIDCAuthorizations(ctx, 700_000, 10))
			gone, err := store.GetOIDCAuthorization(ctx, oidcAuthzID("authz-old"))
			require.NoError(t, err)
			require.Nil(t, gone)
			live, err := store.GetOIDCAuthorization(ctx, oidcAuthzID("authz-live"))
			require.NoError(t, err)
			require.NotNil(t, live, "an access token still in date keeps its record")
			require.Empty(t, live.RequesterDigest, "an approved request keeps no requester")
		})

		// A sweep whose limit is smaller than what has expired takes what
		// expired first, then the lower id, in every driver.
		t.Run("SweepTakesTheOldestFirst", func(t *testing.T) {
			ctx := context.Background()
			store := oidcStoreWithClient(t, driver.NewRepo(t))
			for id, retainUntilMs := range map[string]int64{oidcAuthzID("authz-a"): 500_000, oidcAuthzID("authz-b"): 300_000, oidcAuthzID("authz-c"): 400_000, oidcAuthzID("authz-e"): 300_000} {
				record := oidcAuthorizationRecord(id, "oidc_a")
				record.ExpiresAtMs, record.RetainUntilMs = retainUntilMs, retainUntilMs
				require.NoError(t, store.CreateOIDCAuthorization(ctx, record, service.DefaultOIDCPendingCaps()))
			}
			first := min(oidcAuthzID("authz-b"), oidcAuthzID("authz-e"))
			second := max(oidcAuthzID("authz-b"), oidcAuthzID("authz-e"))
			require.NoError(t, store.DeleteExpiredOIDCAuthorizations(ctx, 700_000, 1))
			for id, kept := range map[string]bool{oidcAuthzID("authz-a"): true, first: false, oidcAuthzID("authz-c"): true, second: true} {
				got, err := store.GetOIDCAuthorization(ctx, id)
				require.NoError(t, err)
				require.Equal(t, kept, got != nil, id)
			}
			require.NoError(t, store.DeleteExpiredOIDCAuthorizations(ctx, 700_000, 1))
			for id, kept := range map[string]bool{oidcAuthzID("authz-a"): true, first: false, oidcAuthzID("authz-c"): true, second: false} {
				got, err := store.GetOIDCAuthorization(ctx, id)
				require.NoError(t, err)
				require.Equal(t, kept, got != nil, id)
			}
			require.NoError(t, store.DeleteExpiredOIDCAuthorizations(ctx, 700_000, 1))
			for id, kept := range map[string]bool{oidcAuthzID("authz-a"): true, oidcAuthzID("authz-c"): false} {
				got, err := store.GetOIDCAuthorization(ctx, id)
				require.NoError(t, err)
				require.Equal(t, kept, got != nil, id)
			}
		})

		t.Run("ProjectIsolation", func(t *testing.T) {
			if driver.BindProject == nil {
				t.Skip("driver has no project binding")
			}
			ctx := context.Background()
			base := driver.NewRepo(t)
			one := oidcStore(t, driver.BindProject(t, base, "oidc-project-one"))
			two := oidcStore(t, driver.BindProject(t, base, "oidc-project-two"))
			require.NoError(t, one.CreateOIDCClient(ctx, oidcClientRecord("oidc_same")))
			got, err := two.GetOIDCClient(ctx, "oidc_same")
			require.NoError(t, err)
			require.Nil(t, got)
			list, err := two.ListOIDCClients(ctx, "", 10)
			require.NoError(t, err)
			require.Empty(t, list)
			require.NoError(t, two.CreateOIDCClient(ctx, oidcClientRecord("oidc_same")), "client ids are per project")
			require.NoError(t, one.CreateOIDCClient(ctx, oidcClientRecord("oidc_only_one")))
			require.ErrorIs(t, two.CreateOIDCAuthorization(ctx, oidcAuthorizationRecord(oidcAuthzID("authz-cross"), "oidc_only_one"), service.DefaultOIDCPendingCaps()), service.ErrNotFound,
				"an authorization cannot name another project's client")
			require.ErrorIs(t, two.PutOIDCConsent(ctx, &service.OIDCConsent{UserID: "user-1", ClientID: "oidc_only_one", ClientRevision: 1, Scopes: []string{"openid"}, GrantedAtMs: 1}), service.ErrNotFound,
				"a consent cannot name another project's client")

			require.NoError(t, one.CreateOIDCAuthorization(ctx, oidcAuthorizationRecord(oidcAuthzID("authz-iso"), "oidc_same"), service.DefaultOIDCPendingCaps()))
			_, err = one.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-iso"), approveOIDC("code-iso", 1))
			require.NoError(t, err)
			_, err = one.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-iso"), redeemOIDC("code-iso", "access-iso", 3_000))
			require.NoError(t, err)
			for _, find := range []func() (*service.OIDCAuthorization, error){
				func() (*service.OIDCAuthorization, error) {
					return two.GetOIDCAuthorization(ctx, oidcAuthzID("authz-iso"))
				},
				func() (*service.OIDCAuthorization, error) {
					return two.FindOIDCAuthorizationByCode(ctx, oidcDigest("code-iso"))
				},
				func() (*service.OIDCAuthorization, error) {
					return two.FindOIDCAuthorizationByAccessToken(ctx, oidcDigest("access-iso"))
				},
			} {
				found, err := find()
				require.NoError(t, err)
				require.Nil(t, found)
			}
			_, err = two.MutateOIDCAuthorization(ctx, oidcAuthzID("authz-iso"), redeemOIDC("code-iso", "access-other", 5_000))
			require.ErrorIs(t, err, service.ErrOIDCGrant)
			require.NoError(t, one.PutOIDCConsent(ctx, &service.OIDCConsent{UserID: "user-1", ClientID: "oidc_same", ClientRevision: 1, Scopes: []string{"openid"}, GrantedAtMs: 1}))
			consent, err := two.GetOIDCConsent(ctx, "user-1", "oidc_same")
			require.NoError(t, err)
			require.Nil(t, consent)
			require.NoError(t, two.DeleteExpiredOIDCAuthorizations(ctx, 1<<62, 100))
			kept, err := one.GetOIDCAuthorization(ctx, oidcAuthzID("authz-iso"))
			require.NoError(t, err)
			require.NotNil(t, kept, "a sweep of one project leaves another's records")
		})
	})
}
