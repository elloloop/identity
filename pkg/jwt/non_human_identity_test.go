package jwt

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func nonHumanIdentityClaims() NonHumanIdentityAccessClaims {
	now := time.Now().Unix()
	return NonHumanIdentityAccessClaims{Sub: "agent", Kind: "agent", Actor: DelegatedActor{Sub: "approver"}, Issuer: "https://auth.example.test", Project: "project", Audience: []string{"https://api.example.test"}, Key: NonHumanIdentityKeyClaim{ExternalID: "external", Labels: map[string]string{"region": "eu-1"}}, IssuedAt: now, ExpiresAt: now + 300, JWTID: "jti"}
}

func TestNonHumanIdentityTokenProfileAndBindings(t *testing.T) {
	signer := newMemSigner(t, "non-human-identity-key")
	c := nonHumanIdentityClaims()
	raw, err := signer.SignNonHumanIdentityAccessToken(context.Background(), c)
	require.NoError(t, err)
	typ, err := tokenType([]byte(raw))
	require.NoError(t, err)
	require.Equal(t, NonHumanIdentityAccessTokenType, typ)
	require.NotEqual(t, DelegatedAccessTokenType, typ)
	actual, err := VerifyNonHumanIdentityAccessToken(raw, signer, c.Issuer, c.Project, c.Audience[0])
	require.NoError(t, err)
	require.Equal(t, c, *actual)
	_, err = VerifyAccessToken(raw, signer, "", "", false)
	require.Error(t, err)
	_, err = VerifyDelegatedAccessToken(raw, signer, c.Issuer, c.Project, c.Audience[0])
	require.Error(t, err)
	for _, bound := range [][3]string{{"", c.Project, c.Audience[0]}, {"https://other.example.test", c.Project, c.Audience[0]}, {c.Issuer, "other", c.Audience[0]}, {c.Issuer, c.Project, "https://other.example.test"}} {
		_, err = VerifyNonHumanIdentityAccessToken(raw, signer, bound[0], bound[1], bound[2])
		require.Error(t, err)
	}
	delegated, err := signer.SignDelegatedAccessToken(context.Background(), DelegatedAccessClaims{Sub: "agent", Kind: "agent", Actor: DelegatedActor{Sub: "human"}, Issuer: c.Issuer, Project: c.Project, Audience: c.Audience, ClientID: "desktop", Scope: "files:read", GrantID: "grant", SID: "sid", IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt, JWTID: "jti"})
	require.NoError(t, err)
	_, err = VerifyNonHumanIdentityAccessToken(delegated, signer, c.Issuer, c.Project, c.Audience[0])
	require.Error(t, err)
	human, err := signer.SignAccessToken(context.Background(), Claims{Sub: "human", Audience: c.Audience}, time.Minute)
	require.NoError(t, err)
	_, err = VerifyNonHumanIdentityAccessToken(human, signer, c.Issuer, c.Project, c.Audience[0])
	require.Error(t, err)
	split := strings.Split(raw, ".")
	split[2] = "AAAA"
	_, err = VerifyNonHumanIdentityAccessToken(strings.Join(split, "."), signer, c.Issuer, c.Project, c.Audience[0])
	require.Error(t, err)
}

func TestNonHumanIdentityAccessClaimsRejectIncompletePrincipals(t *testing.T) {
	c := nonHumanIdentityClaims()
	m, err := c.ClaimsMap()
	require.NoError(t, err)
	require.Equal(t, DelegatedActor{Sub: "approver"}, m["act"])
	require.NotContains(t, m, "scope")
	for _, mutate := range []func(*NonHumanIdentityAccessClaims){func(c *NonHumanIdentityAccessClaims) { c.Sub = "" }, func(c *NonHumanIdentityAccessClaims) { c.Actor.Sub = "" }, func(c *NonHumanIdentityAccessClaims) { c.Actor.Sub = c.Sub }, func(c *NonHumanIdentityAccessClaims) { c.Kind = "person" }, func(c *NonHumanIdentityAccessClaims) { c.Issuer = "" }, func(c *NonHumanIdentityAccessClaims) { c.Project = "" }, func(c *NonHumanIdentityAccessClaims) { c.Audience = nil }, func(c *NonHumanIdentityAccessClaims) { c.Audience = append(c.Audience, "urn:other") }, func(c *NonHumanIdentityAccessClaims) { c.Audience = []string{""} }, func(c *NonHumanIdentityAccessClaims) { c.Key.ExternalID = "" }, func(c *NonHumanIdentityAccessClaims) { c.Key.Labels = nil }, func(c *NonHumanIdentityAccessClaims) { c.JWTID = "" }, func(c *NonHumanIdentityAccessClaims) { c.IssuedAt = 0 }, func(c *NonHumanIdentityAccessClaims) { c.ExpiresAt = c.IssuedAt }} {
		next := c
		mutate(&next)
		_, err := next.ClaimsMap()
		require.Error(t, err)
	}
}

func TestNonHumanIdentityTokenRefusesPurposeExpiryAndMalformedInput(t *testing.T) {
	signer := newMemSigner(t, "non-human-identity-profile-key")
	c := nonHumanIdentityClaims()
	values, err := c.ClaimsMap()
	require.NoError(t, err)
	values["purpose"] = "dob_completion"
	raw, err := signer.signClaims(context.Background(), values, NonHumanIdentityAccessTokenType)
	require.NoError(t, err)
	_, err = VerifyNonHumanIdentityAccessToken(raw, signer, c.Issuer, c.Project, c.Audience[0])
	require.Error(t, err)
	expired := c
	expired.IssuedAt, expired.ExpiresAt = c.IssuedAt-600, c.IssuedAt-300
	raw, err = signer.SignNonHumanIdentityAccessToken(context.Background(), expired)
	require.NoError(t, err)
	_, err = VerifyNonHumanIdentityAccessToken(raw, signer, c.Issuer, c.Project, c.Audience[0])
	require.Error(t, err)
	future := c
	future.IssuedAt, future.ExpiresAt = c.IssuedAt+120, c.IssuedAt+420
	raw, err = signer.SignNonHumanIdentityAccessToken(context.Background(), future)
	require.NoError(t, err)
	_, err = VerifyNonHumanIdentityAccessToken(raw, signer, c.Issuer, c.Project, c.Audience[0])
	require.Error(t, err)
	for _, raw := range []string{strings.Repeat("a", maxDelegatedAccessTokenBytes+1), "a.b.c.d", "a. b.c"} {
		_, err := VerifyNonHumanIdentityAccessToken(raw, signer, c.Issuer, c.Project, c.Audience[0])
		require.Error(t, err)
	}
	_, err = signer.SignNonHumanIdentityAccessToken(context.Background(), NonHumanIdentityAccessClaims{})
	require.Error(t, err)
}

// The token is told from every other by its typ alone: its own claims under
// another profile's typ, and another profile's claims under its typ, are both
// refused, whichever verifier reads them.
func TestNonHumanIdentityTokenIsToldByItsTypeNotItsClaims(t *testing.T) {
	signer := newMemSigner(t, "non-human-identity-type-key")
	c := nonHumanIdentityClaims()
	values, err := c.ClaimsMap()
	require.NoError(t, err)
	for _, typ := range []string{DelegatedAccessTokenType, "JWT"} {
		raw, err := signer.signClaims(context.Background(), values, typ)
		require.NoError(t, err)
		_, err = VerifyNonHumanIdentityAccessToken(raw, signer, c.Issuer, c.Project, c.Audience[0])
		require.Error(t, err, typ)
	}
	delegated, err := DelegatedAccessClaims{Sub: "agent", Kind: "agent", Actor: DelegatedActor{Sub: "human"}, Issuer: c.Issuer, Project: c.Project, Audience: c.Audience, ClientID: "desktop", Scope: "files:read", GrantID: "grant", SID: "sid", IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt, JWTID: "jti"}.ClaimsMap()
	require.NoError(t, err)
	delegated["non_human_identity_key"] = c.Key
	raw, err := signer.signClaims(context.Background(), delegated, NonHumanIdentityAccessTokenType)
	require.NoError(t, err)
	_, err = VerifyDelegatedAccessToken(raw, signer, c.Issuer, c.Project, c.Audience[0])
	require.Error(t, err)
	_, err = VerifyAccessToken(raw, signer, "", "", false)
	require.Error(t, err)
	actual, err := VerifyNonHumanIdentityAccessToken(raw, signer, c.Issuer, c.Project, c.Audience[0])
	require.NoError(t, err)
	require.Equal(t, c.Key, actual.Key)
}

// The provisioning service's values sit under the one claim named for the
// feature, never beside identity's own.
func TestNonHumanIdentityTokenKeepsTheProvisionersValuesUnderOneClaim(t *testing.T) {
	values, err := nonHumanIdentityClaims().ClaimsMap()
	require.NoError(t, err)
	require.NotContains(t, values, "external_id")
	require.NotContains(t, values, "labels")
	require.Equal(t, NonHumanIdentityKeyClaim{ExternalID: "external", Labels: map[string]string{"region": "eu-1"}}, values["non_human_identity_key"])
}
