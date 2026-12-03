package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/repo/memory"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

// The served chain logs the requests its auth middleware refuses with the
// stable reason, through the logger the app was given.
func TestServedChain_LogsAuthRefusals(t *testing.T) {
	const path = "/identity.v1.IdentityService/ListMySessions"
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Identity Test", Origin: "http://localhost:9002"})
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	signer := jwttest.NewSigner(t, "refusal-chain")
	expired, err := signer.SignAccessToken(context.Background(), jwtpkg.Claims{Sub: "user-1", Tenant: "tenant"}, -time.Second)
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}
	for name, c := range map[string]struct {
		authorization string
		reason        refusal.Reason
	}{
		"no token":      {"", refusal.MissingBearer},
		"not a token":   {"Bearer not-a-token", refusal.TokenInvalid},
		"expired token": {"Bearer " + expired, refusal.TokenExpired},
	} {
		t.Run(name, func(t *testing.T) {
			core, logs := observer.New(zapcore.InfoLevel)
			repo := memory.New()
			built, err := New(Deps{
				Config: newTestConfig(), Logger: zap.New(core), Signer: signer, Repo: repo, DB: repo, Passkeys: pk,
				TOTPKey:            []byte("01234567890123456789012345678901"),
				TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			built.Start()
			t.Cleanup(built.Stop)

			req := httptest.NewRequest(http.MethodPost, path, nil)
			req.Header.Set("Content-Type", "application/json")
			if c.authorization != "" {
				req.Header.Set("Authorization", c.authorization)
			}
			rec := httptest.NewRecorder()
			built.Handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			entries := logs.FilterMessage(refusal.MsgAuth).All()
			if len(entries) != 1 {
				t.Fatalf("auth_refused lines = %d, want 1: %v", len(entries), logs.All())
			}
			fields := entries[0].ContextMap()
			if fields["reason"] != string(c.reason) || fields["path"] != path {
				t.Fatalf("auth_refused fields = %v, want reason %q on %s", fields, c.reason, path)
			}
		})
	}
}
