package jwt_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// Token confusion across the profiles identity signs (ADR-0025 §1, §12,
// guardrail G10): a human's and a non-human identity's access tokens share
// one profile and are told apart by `kind` alone, so `kind` must be covered
// by the signature; and the delegated profile, which carries `act`, never
// passes as a session token, nor a session token as a delegated one.

// withClaims is token with its claims replaced by edit's result and its
// header and signature kept.
func withClaims(t *testing.T, token string, edit func(claims map[string]any)) string {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(raw, &claims))
	edit(claims)
	out, err := json.Marshal(claims)
	require.NoError(t, err)
	parts[1] = base64.RawURLEncoding.EncodeToString(out)
	return strings.Join(parts, ".")
}

func TestAccessToken_KindIsCoveredByTheSignature(t *testing.T) {
	signer := jwttest.NewSigner(t, "server-key")
	ctx := context.Background()
	human, err := signer.SignAccessToken(ctx, jwt.Claims{Sub: "user-1", Project: "proj-acme"}, time.Minute)
	require.NoError(t, err)
	nonHuman, err := signer.SignAccessToken(ctx, jwt.Claims{Sub: "nhi-1", Project: "proj-acme", Kind: "non_human"}, time.Minute)
	require.NoError(t, err)
	for name, forged := range map[string]string{
		"human_relabelled_non_human":          withClaims(t, human, func(c map[string]any) { c["kind"] = "non_human" }),
		"human_relabelled_non_human_identity": withClaims(t, human, func(c map[string]any) { c["kind"] = "agent" }),
		"non_human_kind_removed":              withClaims(t, nonHuman, func(c map[string]any) { delete(c, "kind") }),
		"non_human_relabelled_human":          withClaims(t, nonHuman, func(c map[string]any) { c["kind"] = "human" }),
		"non_human_moved_project":             withClaims(t, nonHuman, func(c map[string]any) { c["project"] = "proj-other" }),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := jwt.VerifyAccessToken(forged, signer, "", "", false)
			require.Error(t, err)
		})
	}
}

func TestDelegatedToken_IsNotASessionToken(t *testing.T) {
	signer := jwttest.NewSigner(t, "server-key")
	now := time.Now().Unix()
	delegated, err := signer.SignDelegatedAccessToken(context.Background(), jwt.DelegatedAccessClaims{
		Sub: "nhi-1", Kind: "non_human", Actor: jwt.DelegatedActor{Sub: "user-1"},
		Issuer: "https://identity.example.test", Project: "proj-acme", Audience: []string{"https://api.example.test"},
		ClientID: "client-1", Scope: "read", GrantID: "grant-1", SID: "sid-1", JWTID: jwttest.NewJTI(),
		IssuedAt: now, ExpiresAt: now + 60,
	})
	require.NoError(t, err)
	_, err = jwt.VerifyAccessToken(delegated, signer, "", "", false)
	require.Error(t, err, "a delegated token passed as a session token, without its act")
}

func TestNonHumanSessionToken_IsNotADelegatedToken(t *testing.T) {
	signer := jwttest.NewSigner(t, "server-key")
	token, err := signer.SignAccessToken(context.Background(), jwt.Claims{
		Sub: "nhi-1", Project: "proj-acme", Kind: "non_human", Issuer: "https://identity.example.test",
		Audience: []string{"https://api.example.test"}, SID: "sid-1",
	}, time.Minute)
	require.NoError(t, err)
	_, err = jwt.VerifyDelegatedAccessToken(token, signer, "https://identity.example.test", "proj-acme", "https://api.example.test")
	require.Error(t, err, "a non-human identity's own session token passed as a token acting for a human")
}
