package middleware

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

// verifiedClaims are those of a token for a tenant, whose session is live in verifiedSessions.
func verifiedClaims(change func(*jwtpkg.Claims)) jwtpkg.Claims {
	claims := jwtpkg.Claims{
		Sub:        "user-1",
		SID:        "sid-1",
		Project:    ttProject,
		Tenant:     "t-claimed",
		TenantRole: "member",
		Opens:      jwtpkg.OpensTenants,
		Audience:   []string{refusalAudience},
	}
	if change != nil {
		change(&claims)
	}
	return claims
}

// verifiedSessions has one live session and one that ended, both in the project ttProject and in no other.
func verifiedSessions() *stubLookup {
	source := newStubLookup()
	in := source.project(ttProject)
	in.put(&service.SessionRecord{SID: "sid-1", UserID: "user-1"})
	in.put(&service.SessionRecord{SID: "sid-ended", UserID: "user-1"})
	in.revoke("sid-ended", 1)
	return source
}

// verifiedProgram are the claims of the token of a program that acts for user-1 in a service of the project.
func verifiedProgram(change map[string]any) map[string]any {
	now := time.Now()
	claims := map[string]any{
		"iss": "https://auth.example.com", "sub": "user-1", "aud": refusalAudience, "project": ttProject, "client_id": "a program",
		"act": map[string]any{"sub": "a program"}, "grant": "a yes", "scope": "files.read", "kind": "human", "tenant": "t-claimed",
		"tenant_role": "member", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "jti": "a token",
	}
	maps.Copy(claims, change)
	return claims
}

func TestTokensVerify(t *testing.T) {
	t.Parallel()
	signer := testSigner(t)
	live := NewSessionCache(verifiedSessions(), 0, time.Now, nil)
	unreadable := newStubLookup()
	unreadable.project(ttProject).err = errors.New("database down")
	signed := func(t *testing.T, change func(*jwtpkg.Claims), lifetime time.Duration) string {
		t.Helper()
		return signRefusalToken(t, signer, verifiedClaims(change), lifetime)
	}
	program := func(change map[string]any) string {
		token, err := signer.SignClaims(t.Context(), verifiedProgram(change))
		require.NoError(t, err)
		return token
	}
	now := time.Now().Unix()
	byItsType, err := signer.SignProgramToken(t.Context(), map[string]any{"sub": "user-1", "aud": refusalAudience, "exp": now + 60})
	require.NoError(t, err)

	for name, c := range map[string]struct {
		change   func(*jwtpkg.Claims)
		lifetime time.Duration
		bearer   string // In place of a token that is signed for the case.
		none     bool
		project  string // The one the request resolved to, if not the token's own.
		sessions *SessionCache
		tenants  *fakeTenantLookup

		refused refusal.Reason
		err     bool
		names   bool // Whether the line of a refusal says whose token it was.
	}{
		"no token":             {none: true},
		"for a tenant":         {},
		"for the person's own": {change: func(c *jwtpkg.Claims) { c.Tenant, c.TenantRole, c.Opens = ttDefault, "", jwtpkg.OpensAccount }},
		"to pick a tenant": {change: func(c *jwtpkg.Claims) {
			c.Tenant, c.TenantRole, c.Opens, c.Purpose = ttDefault, "", "", jwtpkg.PurposePickTenant
		}},
		"of no session":           {change: func(c *jwtpkg.Claims) { c.SID = "" }},
		"no cache":                {change: func(c *jwtpkg.Claims) { c.SID = "sid-ended" }, sessions: nil},
		"not a token":             {bearer: "not-a-token", refused: refusal.TokenInvalid},
		"out of date":             {lifetime: -time.Minute, refused: refusal.TokenExpired},
		"for another audience":    {change: func(c *jwtpkg.Claims) { c.Audience = []string{"https://other.example.com"} }, refused: refusal.TokenAudience},
		"for no audience":         {change: func(c *jwtpkg.Claims) { c.Audience = nil }, refused: refusal.TokenAudience},
		"of another project":      {project: "proj-beta", refused: refusal.TokenProjectMismatch, names: true},
		"with any other purpose":  {change: func(c *jwtpkg.Claims) { c.Opens, c.Purpose = "", "dob_completion" }, refused: refusal.TokenPurpose},
		"says nothing of opening": {change: func(c *jwtpkg.Claims) { c.Opens = "" }, refused: refusal.TokenExpired, names: true},
		"of two kinds at once": {
			change: func(c *jwtpkg.Claims) { c.Kind, c.Child = jwtpkg.SubjectNonHuman, true }, refused: refusal.TokenInvalid, names: true,
		},
		"of a kind nobody knows": {
			change: func(c *jwtpkg.Claims) { c.Kind = "somebody" }, refused: refusal.TokenInvalid, names: true,
		},
		"of a session that ended":  {change: func(c *jwtpkg.Claims) { c.SID = "sid-ended" }, sessions: live, refused: refusal.SessionRevoked, names: true},
		"of a session nobody has":  {change: func(c *jwtpkg.Claims) { c.SID = "sid-made-up" }, sessions: live, refused: refusal.SessionRevoked, names: true},
		"the session cannot be":    {sessions: NewSessionCache(unreadable, 0, time.Now, nil), err: true},
		"for a suspended tenant":   {change: func(c *jwtpkg.Claims) { c.Tenant = "t-suspended" }, refused: refusal.TokenTenantRejected, names: true},
		"for a tenant not there":   {change: func(c *jwtpkg.Claims) { c.Tenant = "t-nowhere" }, refused: refusal.TokenTenantRejected, names: true},
		"the tenant cannot be":     {tenants: &fakeTenantLookup{err: errors.New("database down")}, err: true},
		"live, with the cache":     {sessions: live},
		"another, and out of date": {project: "proj-beta", lifetime: -time.Minute, refused: refusal.TokenExpired},
		"of a program":             {bearer: byItsType, refused: refusal.TokenOfAProgram},
		"of a program, by who acts in it": {
			bearer: program(map[string]any{"opens": "account", "sid": "sid-1"}), sessions: live, refused: refusal.TokenOfAProgram,
		},
		"of a program, for another service": {
			bearer: program(map[string]any{"aud": "https://files.example.com"}), refused: refusal.TokenOfAProgram,
		},
		"of a program, out of date":   {bearer: program(map[string]any{"exp": now - 60}), refused: refusal.TokenOfAProgram},
		"of a program in another one": {bearer: byItsType, project: "proj-beta", refused: refusal.TokenOfAProgram},
		"of an app":                   {bearer: "oidca_c2VjcmV0", refused: refusal.TokenOfAProgram},
		"made by hand for a program":  {bearer: "prog_c2VjcmV0", refused: refusal.TokenOfAProgram},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			core, logs := observer.New(zap.DebugLevel)
			tenants := c.tenants
			if tenants == nil {
				tenants = newTenantLookup()
			}
			tokens := Tokens{
				Keys: signer, Audience: refusalAudience, RequireAudience: true, Sessions: c.sessions,
				Tenants: TokenTenants{Default: ttDefault, Selectable: tenants, Logger: zap.New(core)},
			}
			bearer, project := c.bearer, c.project
			if bearer == "" && !c.none {
				lifetime := c.lifetime
				if lifetime == 0 {
					lifetime = time.Hour
				}
				bearer = signed(t, c.change, lifetime)
			}
			if project == "" {
				project = ttProject
			}

			got := tokens.Verify(context.Background(), bearer, project, "/a/call")

			assert.Equal(t, c.refused, got.Refused)
			if c.err {
				require.Error(t, got.Err)
			} else {
				require.NoError(t, got.Err)
			}
			if c.none || c.err || c.refused != "" {
				assert.Nil(t, got.Claims)
			} else {
				require.NotNil(t, got.Claims)
				assert.Equal(t, "user-1", got.Claims.Sub)
			}
			if c.refused == "" {
				assert.Empty(t, logs.FilterMessage(refusal.MsgAuth).All())
				return
			}
			fields := onlyRefusal(t, logs, refusal.MsgAuth)
			assert.Equal(t, string(c.refused), fields["reason"])
			assert.Equal(t, project, fields["project_id"])
			if c.names {
				assert.Equal(t, "user-1", fields["user_id"])
				assert.Equal(t, ttProject, fields["token_project_id"])
			} else {
				assert.NotContains(t, fields, "user_id")
			}
			for key, value := range fields {
				assert.NotContains(t, fmt.Sprint(value), bearer, "field %s carries the token", key)
			}
		})
	}
}

func TestIsOfProgram(t *testing.T) {
	t.Parallel()
	const plain = `{"alg":"RS256","kid":"a key","typ":"JWT"}`
	token := func(header, payload string) string {
		part := base64.RawURLEncoding.EncodeToString
		return part([]byte(header)) + "." + part([]byte(payload)) + "." + part([]byte("a signature"))
	}
	for name, c := range map[string]struct {
		bearer string
		want   bool
	}{
		"a session's":                {token(plain, `{"sub":"user-1","opens":"account"}`), false},
		"by its type":                {token(`{"alg":"RS256","typ":"at+jwt"}`, `{"sub":"user-1","opens":"account"}`), true},
		"by its type in capitals":    {token(`{"alg":"RS256","typ":"AT+JWT"}`, `{"sub":"user-1"}`), true},
		"by its whole type":          {token(`{"alg":"RS256","typ":"application/at+jwt"}`, `{"sub":"user-1"}`), true},
		"by who acts":                {token(plain, `{"sub":"user-1","act":{"sub":"a program"}}`), true},
		"by who acts, and nobody":    {token(plain, `{"sub":"user-1","act":null}`), true},
		"with no type":               {token(`{"alg":"RS256"}`, `{"sub":"user-1","act":{}}`), true},
		"that only says a like word": {token(plain, `{"sub":"act","ACT":1,"tenant":{"act":1}}`), false},
		"of another shape": {
			`{"payload":"` + base64.RawURLEncoding.EncodeToString([]byte(`{"act":{}}`)) + `","protected":"` +
				base64.RawURLEncoding.EncodeToString([]byte(plain)) + `","signature":"AA"}`, true,
		},
		"an app's":             {"oidca_c2VjcmV0", true},
		"one made by hand":     {"prog_c2VjcmV0", true},
		"what renews one":      {"progr_c2VjcmV0", true},
		"that says nothing":    {token(plain, `null`), false},
		"that is no text":      {token(plain, `act`), false},
		"that is a whole list": {token(plain, `["act"]`), false},
		"nobody's":             {"undefined", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, isOfProgram(c.bearer))
		})
	}
}

// A token that names no project is not one for whichever project the request came to.
func TestTokensVerifyRefusesOneThatNamesNoProject(t *testing.T) {
	t.Parallel()
	signer := testSigner(t)
	core, logs := observer.New(zap.DebugLevel)
	tokens := Tokens{
		Keys: signer, Audience: refusalAudience, RequireAudience: true,
		Tenants: TokenTenants{Default: ttDefault, Selectable: newTenantLookup(), Logger: zap.New(core)},
	}
	// The tenant is the server's own, which is taken without asking whose it is.
	bearer := signRefusalToken(t, signer, verifiedClaims(func(c *jwtpkg.Claims) { c.Project, c.Tenant = "", ttDefault }), time.Hour)

	got := tokens.Verify(context.Background(), bearer, ttProject, "/a/call")

	assert.Equal(t, refusal.TokenProjectMismatch, got.Refused)
	assert.Nil(t, got.Claims)
	assert.Equal(t, "user-1", onlyRefusal(t, logs, refusal.MsgAuth)["user_id"])
}

// The session is looked for in the project of the request, whatever the context says of one.
func TestTokensVerifyLooksInTheProjectItWasGiven(t *testing.T) {
	t.Parallel()
	signer := testSigner(t)
	tokens := Tokens{Keys: signer, Sessions: NewSessionCache(verifiedSessions(), 0, time.Now, nil)}
	bearer := signRefusalToken(t, signer, verifiedClaims(nil), time.Hour)
	ctx := service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: "proj-beta"})

	assert.NotNil(t, tokens.Verify(ctx, bearer, ttProject, "/a/call").Claims)

	elsewhere := signRefusalToken(t, signer, verifiedClaims(func(c *jwtpkg.Claims) { c.Project = "proj-beta" }), time.Hour)
	assert.Equal(t, refusal.SessionRevoked, tokens.Verify(ctx, elsewhere, "proj-beta", "/a/call").Refused, "another project's session is not there")
}

func TestVerifiedOf(t *testing.T) {
	t.Parallel()
	assert.Equal(t, Verified{}, VerifiedOf(context.Background()), "no token was looked at")
	v := Verified{Refused: refusal.TokenExpired}
	assert.Equal(t, v, VerifiedOf(WithVerified(context.Background(), v)))
}
