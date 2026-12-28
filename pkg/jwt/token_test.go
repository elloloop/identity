package jwt

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	jwtoken "github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateAndVerify(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	claims := Claims{
		Sub:       "user-123",
		Email:     "alice@example.com",
		Name:      "Alice Smith",
		Role:      "admin",
		Tenant:    "tenant-abc",
		Project:   "proj-xyz",
		AvatarURL: "https://example.com/avatar.png",
	}

	tokenStr, err := s.SignAccessToken(context.Background(), claims, 15*time.Minute)
	require.NoError(t, err)
	require.NotEmpty(t, tokenStr)

	got, err := VerifyAccessToken(tokenStr, s, "", "", false)
	require.NoError(t, err)
	assert.Equal(t, "user-123", got.Sub)
	assert.Equal(t, "alice@example.com", got.Email)
	assert.Equal(t, "Alice Smith", got.Name)
	assert.Equal(t, "admin", got.Role)
	assert.Equal(t, "tenant-abc", got.Tenant)
	assert.Equal(t, "proj-xyz", got.Project)
	assert.Equal(t, "https://example.com/avatar.png", got.AvatarURL)
	assert.True(t, got.IssuedAt > 0)
	assert.True(t, got.ExpiresAt > got.IssuedAt)
}

// A purpose token (e.g. a dob_completion ticket) round-trips its purpose
// claim. A token without the claim verifies with Purpose="" — the claim is
// omitted, not forced — so existing access tokens are byte-identical.
func TestCreateAndVerify_PurposeClaim(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	purposeTok, err := s.SignAccessToken(context.Background(), Claims{
		Sub: "user-1", Tenant: "t", Purpose: "dob_completion",
	}, 10*time.Minute)
	require.NoError(t, err)

	// The access-token verifier REFUSES a purpose token. This is the whole
	// point of the claim: a ticket is proof of one interrupted flow, and it
	// must not authenticate a request on ANY transport — identity's own
	// middleware, an embedding host's gRPC interceptor, or a downstream
	// service verifying through the published JWKS.
	_, err = VerifyAccessToken(purposeTok, s, "", "", false)
	require.Error(t, err, "a purpose token must never verify as an access token")

	// The redeeming flow names the purpose it expects...
	gotPurpose, err := VerifyPurposeToken(purposeTok, s, "", "", false, "dob_completion")
	require.NoError(t, err)
	assert.Equal(t, "dob_completion", gotPurpose.Purpose)

	// ...and a ticket minted for a different purpose does not pass it.
	_, err = VerifyPurposeToken(purposeTok, s, "", "", false, "passkey_enrolment")
	require.Error(t, err, "a ticket must not satisfy a different purpose")

	plainTok, err := s.SignAccessToken(context.Background(), Claims{
		Sub: "user-2", Tenant: "t",
	}, 15*time.Minute)
	require.NoError(t, err)
	gotPlain, err := VerifyAccessToken(plainTok, s, "", "", false)
	require.NoError(t, err)
	assert.Empty(t, gotPlain.Purpose, "normal access token verifies with Purpose empty")

	// A plain access token is not a ticket either — the two directions are
	// both closed.
	_, err = VerifyPurposeToken(plainTok, s, "", "", false, "dob_completion")
	require.Error(t, err, "a session token must not pass as a purpose ticket")
	_, err = VerifyPurposeToken(plainTok, s, "", "", false, "")
	require.Error(t, err, "an empty wantPurpose is a programming error, not a wildcard")
}

// A minor's token carries is_minor=true and round-trips. A token without
// the claim verifies with IsMinor=false (the claim is omitted, not forced).
func TestCreateAndVerify_IsMinorClaim(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	minorTok, err := s.SignAccessToken(context.Background(), Claims{
		Sub: "kid", Email: "kid@b.com", Role: "member", Tenant: "t", IsMinor: true,
	}, 15*time.Minute)
	require.NoError(t, err)
	gotMinor, err := VerifyAccessToken(minorTok, s, "", "", false)
	require.NoError(t, err)
	assert.True(t, gotMinor.IsMinor, "minor token must carry is_minor=true")

	adultTok, err := s.SignAccessToken(context.Background(), Claims{
		Sub: "adult", Email: "a@b.com", Role: "member", Tenant: "t",
	}, 15*time.Minute)
	require.NoError(t, err)
	gotAdult, err := VerifyAccessToken(adultTok, s, "", "", false)
	require.NoError(t, err)
	assert.False(t, gotAdult.IsMinor, "non-minor token verifies with IsMinor=false")
}

// A managed account's token carries managed=true, a JSON boolean, and
// round-trips; a personal account's token has no managed claim at all.
func TestCreateAndVerify_ManagedClaim(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	managed := Claims{Sub: "ann", Email: "ann@acme.example.com", Role: "member", Tenant: "t", Managed: true}
	require.Equal(t, true, managed.ClaimsMap(time.Now(), time.Minute)["managed"])
	tok, err := s.SignAccessToken(context.Background(), managed, 15*time.Minute)
	require.NoError(t, err)
	got, err := VerifyAccessToken(tok, s, "", "", false)
	require.NoError(t, err)
	assert.True(t, got.Managed)

	personal := Claims{Sub: "bob", Email: "bob@example.com", Role: "member", Tenant: "t"}
	_, present := personal.ClaimsMap(time.Now(), time.Minute)["managed"]
	require.False(t, present, "a personal account's token has no managed claim")
	tok, err = s.SignAccessToken(context.Background(), personal, 15*time.Minute)
	require.NoError(t, err)
	got, err = VerifyAccessToken(tok, s, "", "", false)
	require.NoError(t, err)
	assert.False(t, got.Managed)
}

// A token minted before the project model (no Project claim) round-trips
// with an empty Project — the claim is omitted, not a forced "".
func TestCreateAndVerify_NoProjectClaim(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	tokenStr, err := s.SignAccessToken(context.Background(), Claims{
		Sub: "u", Email: "a@b.com", Role: "member", Tenant: "t",
	}, 15*time.Minute)
	require.NoError(t, err)

	got, err := VerifyAccessToken(tokenStr, s, "", "", false)
	require.NoError(t, err)
	assert.Empty(t, got.Project, "a token with no project claim verifies with empty Project")
}

func TestVerify_ExpiredToken(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	claims := Claims{
		Sub:    "user-123",
		Email:  "alice@example.com",
		Name:   "Alice",
		Role:   "member",
		Tenant: "t1",
	}

	tokenStr, err := s.SignAccessToken(context.Background(), claims, -1*time.Second)
	require.NoError(t, err)

	_, err = VerifyAccessToken(tokenStr, s, "", "", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "verifying token")
}

func TestVerify_WrongKey(t *testing.T) {
	s1 := newMemSigner(t, "test-kid")

	claims := Claims{
		Sub:    "user-123",
		Email:  "alice@example.com",
		Name:   "Alice",
		Role:   "member",
		Tenant: "t1",
	}
	tokenStr, err := s1.SignAccessToken(context.Background(), claims, 15*time.Minute)
	require.NoError(t, err)

	// Verify against a different signer with the same kid but different key.
	s2 := newMemSigner(t, "test-kid")

	_, err = VerifyAccessToken(tokenStr, s2, "", "", false)
	require.Error(t, err)
}

func TestVerify_MissingKID(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	// Manually build a token without a kid header.
	tok, err := jwtoken.NewBuilder().
		Claim("sub", "user-123").
		IssuedAt(time.Now()).
		Expiration(time.Now().Add(15 * time.Minute)).
		Build()
	require.NoError(t, err)

	// Sign with raw key (no kid set on key).
	mk := s.byKID[s.activeKID]
	key, err := jwk.FromRaw(mk.pub.Key)
	require.NoError(t, err)
	// We need the private key here for signing; reach into the test
	// helper directly since this is a structural negative test.
	priv := mk.jwk
	_ = key
	_ = priv

	// Build a JWK that lacks the kid header.
	stripped, err := priv.Clone()
	require.NoError(t, err)
	require.NoError(t, stripped.Remove(jwk.KeyIDKey))

	signed, err := jwtoken.Sign(tok, jwtoken.WithKey(jwa.RS256, stripped))
	require.NoError(t, err)

	_, err = VerifyAccessToken(string(signed), s, "", "", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing kid")
}

func TestVerify_UnknownKID(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	// Build a separate signer whose kid is not known to s.
	other := newMemSigner(t, "unknown-kid")
	tok, err := other.SignAccessToken(context.Background(), Claims{
		Sub:    "user-123",
		Tenant: "t",
	}, 15*time.Minute)
	require.NoError(t, err)

	_, err = VerifyAccessToken(tok, s, "", "", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown signing key")
}

func TestCreateToken_HasKIDHeader(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	claims := Claims{
		Sub:    "user-123",
		Email:  "a@b.com",
		Name:   "A",
		Role:   "member",
		Tenant: "t1",
	}
	tokenStr, err := s.SignAccessToken(context.Background(), claims, 15*time.Minute)
	require.NoError(t, err)

	kid, err := extractKID([]byte(tokenStr))
	require.NoError(t, err)
	assert.Equal(t, "test-kid", kid)
}

func TestClaims_AllFieldsPresent(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	claims := Claims{
		Sub:       "user-456",
		Email:     "bob@example.com",
		Name:      "Bob Jones",
		Role:      "owner",
		Tenant:    "tenant-xyz",
		AvatarURL: "https://cdn.example.com/bob.jpg",
	}

	tokenStr, err := s.SignAccessToken(context.Background(), claims, 15*time.Minute)
	require.NoError(t, err)

	tok, err := jwtoken.Parse([]byte(tokenStr), jwtoken.WithVerify(false), jwtoken.WithValidate(false))
	require.NoError(t, err)

	payload, err := json.Marshal(tok)
	require.NoError(t, err)

	var m map[string]interface{}
	err = json.Unmarshal(payload, &m)
	require.NoError(t, err)

	assert.Equal(t, "user-456", m["sub"])
	assert.Equal(t, "bob@example.com", m["email"])
	assert.Equal(t, "Bob Jones", m["name"])
	assert.Equal(t, "owner", m["role"])
	assert.Equal(t, "tenant-xyz", m["tenant"])
	assert.Equal(t, "https://cdn.example.com/bob.jpg", m["avatar_url"])
	assert.NotNil(t, m["iat"])
	assert.NotNil(t, m["exp"])
}

// auth_time round-trips: written only when set, read back as epoch seconds.
func TestClaims_AuthTimeRoundTrip(t *testing.T) {
	s := newMemSigner(t, "test-kid")
	tok, err := s.SignAccessToken(context.Background(), Claims{Sub: "u", AuthTime: 1_700_000_000}, 15*time.Minute)
	require.NoError(t, err)
	claims, err := VerifyAccessToken(tok, s, "", "", false)
	require.NoError(t, err)
	assert.Equal(t, int64(1_700_000_000), claims.AuthTime)

	tok, err = s.SignAccessToken(context.Background(), Claims{Sub: "u"}, 15*time.Minute)
	require.NoError(t, err)
	claims, err = VerifyAccessToken(tok, s, "", "", false)
	require.NoError(t, err)
	assert.Zero(t, claims.AuthTime)
	assert.NotContains(t, Claims{Sub: "u"}.ClaimsMap(time.Now(), time.Minute), "auth_time")
}

// amr round-trips as a list of strings and is absent when unset.
func TestClaims_AMRRoundTrip(t *testing.T) {
	s := newMemSigner(t, "test-kid")
	tok, err := s.SignAccessToken(context.Background(), Claims{Sub: "u", AMR: []string{"recovery_email"}}, 15*time.Minute)
	require.NoError(t, err)
	claims, err := VerifyAccessToken(tok, s, "", "", false)
	require.NoError(t, err)
	assert.Equal(t, []string{"recovery_email"}, claims.AMR)

	tok, err = s.SignAccessToken(context.Background(), Claims{Sub: "u"}, 15*time.Minute)
	require.NoError(t, err)
	claims, err = VerifyAccessToken(tok, s, "", "", false)
	require.NoError(t, err)
	assert.Empty(t, claims.AMR)
	assert.NotContains(t, Claims{Sub: "u"}.ClaimsMap(time.Now(), time.Minute), "amr")
	assert.Equal(t, []string{"a", "c"}, stringsClaim([]any{"a", 1, "c"}))
	assert.Nil(t, stringsClaim("a"))
}

// recovery_email_id round-trips on an access token and on a purpose ticket,
// and is absent when unset.
func TestClaims_RecoveryEmailIDRoundTrip(t *testing.T) {
	s := newMemSigner(t, "test-kid")
	tok, err := s.SignAccessToken(context.Background(), Claims{Sub: "u", AMR: []string{"recovery_email"}, RecoveryEmailID: "rid-1"}, time.Minute)
	require.NoError(t, err)
	claims, err := VerifyAccessToken(tok, s, "", "", false)
	require.NoError(t, err)
	assert.Equal(t, "rid-1", claims.RecoveryEmailID)

	tok, err = s.SignAccessToken(context.Background(), Claims{Sub: "u", Purpose: "p", RecoveryEmailID: "rid-2"}, time.Minute)
	require.NoError(t, err)
	claims, err = VerifyPurposeToken(tok, s, "", "", false, "p")
	require.NoError(t, err)
	assert.Equal(t, "rid-2", claims.RecoveryEmailID)

	assert.NotContains(t, Claims{Sub: "u", Purpose: "p"}.ClaimsMap(time.Now(), time.Minute), "recovery_email_id")
}

// bnd round-trips on a purpose ticket and is absent when unset.
func TestClaims_BindingRoundTrip(t *testing.T) {
	s := newMemSigner(t, "test-kid")
	tok, err := s.SignAccessToken(context.Background(), Claims{Sub: "u", Purpose: "p", Binding: "fingerprint"}, time.Minute)
	require.NoError(t, err)
	claims, err := VerifyPurposeToken(tok, s, "", "", false, "p")
	require.NoError(t, err)
	assert.Equal(t, "fingerprint", claims.Binding)

	tok, err = s.SignAccessToken(context.Background(), Claims{Sub: "u", Purpose: "p"}, time.Minute)
	require.NoError(t, err)
	claims, err = VerifyPurposeToken(tok, s, "", "", false, "p")
	require.NoError(t, err)
	assert.Empty(t, claims.Binding)
	assert.NotContains(t, Claims{Sub: "u"}.ClaimsMap(time.Now(), time.Minute), "bnd")
}

// The issuer rides as "iss" when set and round-trips through verification;
// a token minted without one carries no iss claim at all.
func TestCreateAndVerify_IssuerClaim(t *testing.T) {
	s := newMemSigner(t, "test-kid")

	tokenStr, err := s.SignAccessToken(context.Background(), Claims{Sub: "user-1", Issuer: "https://auth.example.org"}, time.Minute)
	require.NoError(t, err)
	got, err := VerifyAccessToken(tokenStr, s, "", "", false)
	require.NoError(t, err)
	assert.Equal(t, "https://auth.example.org", got.Issuer)

	bare, err := s.SignAccessToken(context.Background(), Claims{Sub: "user-1"}, time.Minute)
	require.NoError(t, err)
	tok, err := jwtoken.ParseInsecure([]byte(bare))
	require.NoError(t, err)
	_, has := tok.Get("iss")
	assert.False(t, has, "no issuer configured, no iss claim")
}

// email_verified accompanies the address: present (true or false) whenever
// the token carries an email, absent with it, and round-trips through
// VerifyAccessToken.
func TestCreateAndVerify_EmailVerifiedClaim(t *testing.T) {
	s := newMemSigner(t, "test-kid")
	cases := []struct {
		name        string
		claims      Claims
		wantPresent bool
	}{
		{"proven address", Claims{Sub: "u1", Email: "a@example.com", EmailVerified: true}, true},
		{"unproven address", Claims{Sub: "u2", Email: "b@example.com"}, true},
		{"no address", Claims{Sub: "u3", EmailVerified: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tokenStr, err := s.SignAccessToken(context.Background(), tc.claims, 15*time.Minute)
			require.NoError(t, err)
			parsed, err := jwtoken.ParseInsecure([]byte(tokenStr))
			require.NoError(t, err)
			raw, present := parsed.Get("email_verified")
			assert.Equal(t, tc.wantPresent, present)

			got, err := VerifyAccessToken(tokenStr, s, "", "", false)
			require.NoError(t, err)
			if tc.wantPresent {
				assert.Equal(t, tc.claims.EmailVerified, raw)
				assert.Equal(t, tc.claims.EmailVerified, got.EmailVerified)
			} else {
				assert.False(t, got.EmailVerified)
			}
		})
	}
}

// kind round-trips for a non-human identity and is absent for a human, so a
// human's token is unchanged by the claim's existence.
func TestClaims_KindRoundTrip(t *testing.T) {
	s := newMemSigner(t, "test-kid")
	tok, err := s.SignAccessToken(context.Background(), Claims{Sub: "a", Kind: "non_human"}, time.Minute)
	require.NoError(t, err)
	claims, err := VerifyAccessToken(tok, s, "", "", false)
	require.NoError(t, err)
	assert.Equal(t, "non_human", claims.Kind)

	tok, err = s.SignAccessToken(context.Background(), Claims{Sub: "u"}, time.Minute)
	require.NoError(t, err)
	claims, err = VerifyAccessToken(tok, s, "", "", false)
	require.NoError(t, err)
	assert.Empty(t, claims.Kind)
	assert.NotContains(t, Claims{Sub: "u"}.ClaimsMap(time.Now(), time.Minute), "kind")
}

// openingKinds are the kinds of token this server signs for a session, each with the names of its claims.
func openingKinds() map[string]struct {
	claims Claims
	names  []string
} {
	human := Claims{
		Sub: "user-1", Email: "alice@acme.example", EmailVerified: true, Name: "Alice", Role: "admin", Tenant: "default",
		Project: "proj-1", Kind: "human", SID: "sid-1", Audience: []string{"https://api.example.com"},
		Issuer: "https://identity.example.com", AuthTime: 1_700_000_000, AMR: []string{"email"}, Opens: OpensAccount,
	}
	with := func(change func(c *Claims)) Claims {
		c := human
		change(&c)
		return c
	}
	every := []string{
		"sub", "email", "name", "role", "tenant", "avatar_url", "iat", "exp", "project", "kind", "sid", "aud", "iss",
	}
	and := func(more ...string) []string { return append(append([]string{}, every...), more...) }
	return map[string]struct {
		claims Claims
		names  []string
	}{
		"a human in their own space": {human, and("email_verified", "auth_time", "amr", "opens")},
		"a human in a tenant": {
			with(func(c *Claims) { c.Tenant, c.TenantRole, c.Opens = "acme", "member", OpensTenants }),
			and("email_verified", "auth_time", "amr", "opens", "tenant_role"),
		},
		"an admin with some duties": {
			with(func(c *Claims) { c.Tenant, c.TenantRole, c.TenantDuties = "acme", "admin", []string{"people"} }),
			and("email_verified", "auth_time", "amr", "opens", "tenant_role", "tenant_duties"),
		},
		"an owner past the rule": {
			with(func(c *Claims) { c.Tenant, c.TenantRole, c.BreakGlass = "acme", "owner", true }),
			and("email_verified", "auth_time", "amr", "opens", "tenant_role", "break_glass"),
		},
		"a child": {
			with(func(c *Claims) { c.Child, c.IsMinor = true, true }),
			and("email_verified", "auth_time", "amr", "opens", "child", "is_minor"),
		},
		"an account without a name": {
			with(func(c *Claims) { c.Email, c.EmailVerified, c.Anonymous, c.AMR, c.AuthTime = "", false, true, nil, 0 }),
			and("opens", "anonymous"),
		},
		"a non-human identity": {
			Claims{
				Sub: "robot-1", Name: "Builder", Tenant: "default", Project: "proj-1", Kind: "non_human", SID: "sid-2",
				Audience: []string{"https://api.example.com"}, Issuer: "https://identity.example.com",
				AuthTime: 1_700_000_000, Opens: OpensAccount,
			},
			and("auth_time", "opens"),
		},
		"a ticket": {
			with(func(c *Claims) { c.Purpose, c.Opens = PurposePickTenant, "" }),
			and("email_verified", "auth_time", "amr", "purpose"),
		},
		"a ticket whose fields say what it opens": {
			with(func(c *Claims) {
				c.Purpose, c.TenantRole, c.TenantDuties = PurposePickTenant, "admin", []string{"people"}
				c.BreakGlass, c.Child = true, true
			}),
			and("email_verified", "auth_time", "amr", "purpose"),
		},
		"a ticket that carries something": {
			with(func(c *Claims) { c.Purpose, c.Carried = "dob_completion", []byte(`{"new":true}`) }),
			and("email_verified", "auth_time", "amr", "purpose", "carried"),
		},
		"a token that carries something and has no purpose": {
			with(func(c *Claims) { c.Carried = []byte(`{"new":true}`) }),
			and("email_verified", "auth_time", "amr", "opens"),
		},
	}
}

// The names of the claims of each kind of token are a closed list: a verifier elsewhere may refuse one it does not
// know, so a new name is added here on purpose or not at all.
func TestClaimNames(t *testing.T) {
	t.Parallel()
	for name, kind := range openingKinds() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := make([]string, 0, len(kind.names))
			for claim := range kind.claims.ClaimsMap(time.Now(), time.Minute) {
				got = append(got, claim)
			}
			assert.ElementsMatch(t, kind.names, got)
		})
	}

	t.Run("one that says nothing new is what it always was", func(t *testing.T) {
		t.Parallel()
		now := time.Unix(1_700_000_000, 0)
		got, err := json.Marshal(Claims{
			Sub: "user-1", Email: "alice@acme.example", Name: "Alice", Role: "member", Tenant: "default", Kind: "human",
		}.ClaimsMap(now, time.Minute))
		require.NoError(t, err)
		assert.Equal(t, `{"avatar_url":"","email":"alice@acme.example","email_verified":false,"exp":1700000060,`+
			`"iat":1700000000,"kind":"human","name":"Alice","role":"member","sub":"user-1","tenant":"default"}`, string(got))
	})
}

func TestVerifyReadsWhatATokenOpens(t *testing.T) {
	t.Parallel()
	s := newMemSigner(t, "test-kid")

	t.Run("each of the five is read back", func(t *testing.T) {
		t.Parallel()
		got, err := VerifyAccessToken(signedToken(t, s, Claims{
			Sub: "user-1", Opens: OpensTenants, TenantRole: "admin", TenantDuties: []string{"people", "domains"},
			BreakGlass: true, Child: true,
		}, time.Minute), s, "", "", false)
		require.NoError(t, err)
		assert.Equal(t, OpensTenants, got.Opens)
		assert.Equal(t, "admin", got.TenantRole)
		assert.Equal(t, []string{"people", "domains"}, got.TenantDuties)
		assert.True(t, got.BreakGlass)
		assert.True(t, got.Child)
	})

	t.Run("a token of before has none of them and verifies", func(t *testing.T) {
		t.Parallel()
		got, err := VerifyAccessToken(signedToken(t, s, Claims{Sub: "user-1", Tenant: "default"}, time.Minute), s, "", "", false)
		require.NoError(t, err)
		assert.Empty(t, got.Opens)
		assert.Empty(t, got.TenantRole)
		assert.Nil(t, got.TenantDuties)
		assert.False(t, got.BreakGlass)
		assert.False(t, got.Child)
		assert.Nil(t, got.Carried)
	})

	for name, claim := range map[string]map[string]any{
		"opens with another word":     {"opens": "everything"},
		"opens with no word":          {"opens": ""},
		"opens as a boolean":          {"opens": true},
		"a role that is a number":     {"tenant_role": 1},
		"duties that are no list":     {"tenant_duties": "people"},
		"duties that are not words":   {"tenant_duties": []any{"people", 1}},
		"duties that name none":       {"tenant_duties": []any{}},
		"break_glass as a string":     {"break_glass": "true"},
		"child as a number":           {"child": 1},
		"nothing where a word is":     {"opens": nil},
		"something only tickets have": {"carried": map[string]any{"new": true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claims := Claims{Sub: "user-1"}.ClaimsMap(time.Now(), time.Minute)
			for k, v := range claim {
				claims[k] = v
			}
			token, err := s.SignClaims(context.Background(), claims)
			require.NoError(t, err)
			_, err = VerifyAccessToken(token, s, "", "", false)
			require.Error(t, err)
			_, err = VerifyRequestToken(token, s, "", false)
			require.Error(t, err)
		})
	}

	t.Run("a ticket gives back what it carries, to the last digit", func(t *testing.T) {
		t.Parallel()
		carried := `{"at_ms":1700000000123,"big":9007199254740993,"ids":["a","b"]}`
		ticket := signedToken(t, s, Claims{Sub: "user-1", Purpose: "dob_completion", Carried: []byte(carried)}, time.Minute)
		got, err := VerifyPurposeToken(ticket, s, "", "", false, "dob_completion")
		require.NoError(t, err)
		assert.Equal(t, carried, string(got.Carried))
	})
}
