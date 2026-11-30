package conformance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/elloloop/identity/pkg/oidcprovider"
)

func runOidcProviderConformance(t *testing.T, driver Driver) {
	t.Run("OidcProvider_ClientCRUDAndRevoke", func(t *testing.T) {
		repo := driver.NewRepo(t)
		store, ok := repo.(oidcprovider.Store)
		if !ok {
			t.Fatal("repository does not implement oidcprovider.Store")
		}
		ctx := context.Background()
		now := time.Now().UnixMilli()

		client := &oidcprovider.Client{
			ClientID:         "grafana-prod",
			Name:             "Grafana",
			ClientType:       oidcprovider.ClientTypeConfidential,
			ClientSecretHash: oidcprovider.HashToken("secret-1"),
			RedirectURIs:     []string{"https://grafana.example.com/login/generic_oauth"},
			PostLogoutURIs:   []string{"https://grafana.example.com/login"},
			AllowedScopes:    []string{"openid", "profile", "email", "groups", "offline_access"},
			RequirePKCE:      true,
			SkipConsent:      true,
			CreatedAtMs:      now,
			UpdatedAtMs:      now,
		}
		if err := store.CreateOidcClient(ctx, client); err != nil {
			t.Fatalf("CreateOidcClient: %v", err)
		}
		if err := store.CreateOidcClient(ctx, client); !errors.Is(err, oidcprovider.ErrClientExists) {
			t.Fatalf("expected ErrClientExists, got %v", err)
		}

		got, err := store.GetOidcClient(ctx, "grafana-prod")
		if err != nil {
			t.Fatalf("GetOidcClient: %v", err)
		}
		if got.Name != "Grafana" || !got.RequirePKCE || !got.SkipConsent || len(got.RedirectURIs) != 1 {
			t.Fatalf("unexpected client round-trip: %+v", got)
		}

		got.Name = "Grafana Production"
		got.UpdatedAtMs = now + 1000
		if err := store.UpdateOidcClient(ctx, got); err != nil {
			t.Fatalf("UpdateOidcClient: %v", err)
		}
		list, err := store.ListOidcClients(ctx)
		if err != nil || len(list) != 1 || list[0].Name != "Grafana Production" {
			t.Fatalf("ListOidcClients: %+v, %v", list, err)
		}

		if err := store.RevokeOidcClient(ctx, "grafana-prod", now+2000); err != nil {
			t.Fatalf("RevokeOidcClient: %v", err)
		}
		revoked, err := store.GetOidcClient(ctx, "grafana-prod")
		if err != nil || !revoked.IsRevoked() {
			t.Fatalf("expected revoked client, got %+v, %v", revoked, err)
		}
	})

	t.Run("OidcProvider_AuthCodeSingleUseAndExpiry", func(t *testing.T) {
		repo := driver.NewRepo(t)
		store := repo.(oidcprovider.Store)
		ctx := context.Background()
		now := time.Now().UnixMilli()

		hash := oidcprovider.HashToken("code-abc")
		if err := store.CreateOidcAuthCode(ctx, &oidcprovider.AuthCode{
			CodeHash:            hash,
			ClientID:            "gitea-prod",
			UserID:              "usr_1",
			RedirectURI:         "https://git.example.com/user/oauth2/Identity/callback",
			Scopes:              []string{"openid", "email", "groups"},
			CodeChallenge:       "chal",
			CodeChallengeMethod: "S256",
			Nonce:               "nonce-1",
			ExpiresAtMs:         now + 60_000,
			CreatedAtMs:         now,
		}); err != nil {
			t.Fatalf("CreateOidcAuthCode: %v", err)
		}

		ac, err := store.ConsumeOidcAuthCode(ctx, hash, now+1000)
		if err != nil || ac.UserID != "usr_1" || ac.Nonce != "nonce-1" {
			t.Fatalf("first ConsumeOidcAuthCode: %+v, %v", ac, err)
		}
		replayed, err := store.ConsumeOidcAuthCode(ctx, hash, now+2000)
		if !errors.Is(err, oidcprovider.ErrCodeAlreadyUsed) || replayed == nil {
			t.Fatalf("expected ErrCodeAlreadyUsed on replay, got %+v, %v", replayed, err)
		}

		expHash := oidcprovider.HashToken("code-expired")
		_ = store.CreateOidcAuthCode(ctx, &oidcprovider.AuthCode{
			CodeHash:    expHash,
			ClientID:    "gitea-prod",
			UserID:      "usr_1",
			RedirectURI: "https://git.example.com/user/oauth2/Identity/callback",
			Scopes:      []string{"openid"},
			ExpiresAtMs: now - 1,
			CreatedAtMs: now - 60_000,
		})
		if _, err := store.ConsumeOidcAuthCode(ctx, expHash, now); !errors.Is(err, oidcprovider.ErrCodeExpired) {
			t.Fatalf("expected ErrCodeExpired, got %v", err)
		}
	})

	t.Run("OidcProvider_ConsentAndRefreshTokenLifecycle", func(t *testing.T) {
		repo := driver.NewRepo(t)
		store := repo.(oidcprovider.Store)
		ctx := context.Background()
		now := time.Now().UnixMilli()

		if err := store.UpsertOidcConsent(ctx, &oidcprovider.Consent{
			UserID: "usr_1", ClientID: "grafana-prod",
			Scopes: []string{"openid", "email"}, GrantedAtMs: now, UpdatedAtMs: now,
		}); err != nil {
			t.Fatalf("UpsertOidcConsent: %v", err)
		}
		got, err := store.GetOidcConsent(ctx, "usr_1", "grafana-prod")
		if err != nil || len(got.Scopes) != 2 {
			t.Fatalf("GetOidcConsent: %+v, %v", got, err)
		}
		if err := store.RevokeOidcConsent(ctx, "usr_1", "grafana-prod"); err != nil {
			t.Fatalf("RevokeOidcConsent: %v", err)
		}
		if _, err := store.GetOidcConsent(ctx, "usr_1", "grafana-prod"); !errors.Is(err, oidcprovider.ErrConsentNotFound) {
			t.Fatalf("expected ErrConsentNotFound after revoke, got %v", err)
		}

		rtHash := oidcprovider.HashToken("rt-1")
		if err := store.CreateOidcRefreshToken(ctx, &oidcprovider.RefreshToken{
			TokenHash: rtHash, ClientID: "grafana-prod", UserID: "usr_1",
			Scopes: []string{"openid", "offline_access"}, AuthCode: "code-hash-1",
			ExpiresAtMs: now + 3600_000, CreatedAtMs: now,
		}); err != nil {
			t.Fatalf("CreateOidcRefreshToken: %v", err)
		}
		if err := store.RevokeOidcTokensByAuthCode(ctx, "code-hash-1", now+500); err != nil {
			t.Fatalf("RevokeOidcTokensByAuthCode: %v", err)
		}
		rt, err := store.GetOidcRefreshToken(ctx, rtHash)
		if err != nil || !rt.IsRevoked() {
			t.Fatalf("expected revoked refresh token, got %+v, %v", rt, err)
		}
	})
}
