package grant

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// tokenTold is what an access token of a grant says, as this service would sign it, but for what change makes of it. Its
// signature is good.
func tokenTold(ctx context.Context, t *testing.T, b *bench, g identity.ProgramGrant, change func(claims map[string]any)) string {
	t.Helper()
	f := facts{Grant: g, Subject: g.UserID, Kind: identity.ClaimPerson, Scopes: g.Scopes}
	if g.TenantID != "" {
		f.Role = identity.RoleMember
	}
	if g.ActsAsUserID != "" {
		f.Subject, f.Kind = g.ActsAsUserID, identity.ClaimNonHuman
	}
	claims := accessClaims(benchOrigin, identity.NewID(), f, 300, b.now())
	change(claims)
	token, err := b.d.Signer.SignProgramToken(ctx, claims)
	require.NoError(t, err)
	return token
}

func TestFind(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	acme, beta := b.company(ctx, t, "Acme", nil), b.company(ctx, t, "Beta", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	in := b.signedIn(ctx, t, alice, acme)
	grant, tokens := b.acts(in, t, editor, service.Resource)
	grant = endingRead(ctx, t, b, grant.ID) // As the table has it.
	byHand, byHandToken := b.acts(in, t, "", service.Resource)
	byHand = endingRead(ctx, t, b, byHand.ID)
	builder, asBuilder := b.acts(in, t, editor, service.Resource, func(g *identity.ProgramGrant) {
		g.ActsAsUserID = b.nonHuman(ctx, t, alice, acme)
	})
	unchanged := func(map[string]any) {}

	good := map[string]struct {
		token string
		want  held
	}{
		"an access token": {tokens.Access, held{
			Grant: grant, Scopes: grant.Scopes, IssuedAtMs: benchAt, ExpiresAtMs: benchAt + int64(tokens.Seconds)*1000,
		}},
		"an access token for fewer scopes": {
			tokenTold(ctx, t, b, grant, func(claims map[string]any) { claims["scope"] = "notes:read" }),
			held{Grant: grant, Scopes: []string{"notes:read"}, IssuedAtMs: benchAt, ExpiresAtMs: benchAt + 300_000},
		},
		"an access token of an identity": {asBuilder.Access, held{
			Grant: endingRead(ctx, t, b, builder.ID), Scopes: grant.Scopes,
			IssuedAtMs: benchAt, ExpiresAtMs: benchAt + int64(asBuilder.Seconds)*1000,
		}},
		"a refresh token, which has no end of its own": {tokens.Refresh, held{
			Grant: grant, Kind: identity.ProgramRefresh, Scopes: grant.Scopes, IssuedAtMs: benchAt,
		}},
		"a token made by hand": {byHandToken.Access, held{
			Grant: byHand, Kind: identity.ProgramByHand, Scopes: byHand.Scopes, IssuedAtMs: benchAt, ExpiresAtMs: byHand.EndsAtMs,
		}},
	}
	for name, tc := range good {
		got, err := b.find(ctx, tc.token)
		require.NoError(t, err, name)
		require.NotNil(t, got, name)
		assert.Equal(t, tc.want, *got, name)
	}

	signer, ok := b.d.Signer.(*jwttest.Signer)
	require.True(t, ok)
	session, err := signer.SignAccessToken(ctx, jwt.Claims{Sub: alice, Tenant: acme, Project: grant.ProjectID}, time.Hour)
	require.NoError(t, err)
	signedAs := func(change func(claims map[string]any)) string {
		claims := accessClaims(benchOrigin, "id", facts{Grant: grant, Subject: alice, Kind: identity.ClaimPerson, Scopes: grant.Scopes}, 300, b.now())
		change(claims)
		token, err := signer.SignClaims(ctx, claims)
		require.NoError(t, err)
		return token
	}
	says := func(name string, value any) string {
		return tokenTold(ctx, t, b, grant, func(claims map[string]any) { claims[name] = value })
	}
	head, rest, _ := strings.Cut(tokens.Access, ".")
	body, mark, _ := strings.Cut(rest, ".")
	turned := func(text string) string { // One letter in the middle becomes another one.
		at, letter := len(text)/2, "A"
		if text[at:at+1] == letter {
			letter = "B"
		}
		return text[:at] + letter + text[at+1:]
	}
	behind := func(token, was, is string) string {
		secret, cut := strings.CutPrefix(token, was)
		require.True(t, cut)
		return is + secret
	}
	for name, token := range map[string]string{
		"nothing":                   "",
		"a word":                    "token",
		"a beginning alone":         identity.ProgramRefreshPrefix,
		"the other beginning alone": identity.ProgramTokenPrefix,
		"a session's token":         session,
		"what an access token says, signed as a session's":   signedAs(unchanged),
		"an id token of an app":                              signedAs(func(claims map[string]any) { claims["aud"] = editor }),
		"one that says what a session's token says":          says("opens", []string{acme}),
		"one that names a session":                           says("sid", "session"),
		"one of another project, whose issuer is another":    says("iss", "https://login.other.example"),
		"one of a grant there is none of":                    says("grant", identity.NewID()),
		"one that names another person":                      says("sub", bob),
		"one that names another program":                     tokenTold(ctx, t, b, grant, func(c map[string]any) { c["client_id"], c["act"] = "app", map[string]string{"sub": "app"} }),
		"one for another service":                            says("aud", "https://tasks.example.com"),
		"one for another company":                            says("tenant", beta),
		"one of a person that is an identity's grant":        tokenTold(ctx, t, b, builder, func(c map[string]any) { c["sub"] = alice }),
		"a letter of its head is another":                    turned(head) + "." + body + "." + mark,
		"a letter of what it says is another":                head + "." + turned(body) + "." + mark,
		"a letter of its signature is another":               head + "." + body + "." + turned(mark),
		"no signature":                                       head + "." + body + ".",
		"a refresh token with a letter that is another":      turned(tokens.Refresh),
		"a refresh token that begins like one made by hand":  behind(tokens.Refresh, identity.ProgramRefreshPrefix, identity.ProgramTokenPrefix),
		"one made by hand that begins like a refresh token":  behind(byHandToken.Access, identity.ProgramTokenPrefix, identity.ProgramRefreshPrefix),
		"what is behind the beginning of a refresh token":    behind(tokens.Refresh, identity.ProgramRefreshPrefix, ""),
		"a refresh token with a blank":                       tokens.Refresh + " ",
		"a megabyte":                                         strings.Repeat("a", 1<<20),
		"a megabyte that begins like a refresh token":        identity.ProgramRefreshPrefix + strings.Repeat("a", 1<<20),
		"a megabyte that begins like one made by hand":       identity.ProgramTokenPrefix + strings.Repeat("a", 1<<20),
		"an access token with a megabyte of blanks after it": tokens.Access + strings.Repeat(" ", 1<<20),
	} {
		got, err := b.find(ctx, token)
		require.NoError(t, err, name)
		assert.Nil(t, got, name)
	}

	other := knownOther(ctx, t, b)
	for name, tc := range good {
		got, err := b.find(other, tc.token)
		require.NoError(t, err, name)
		assert.Nil(t, got, "%s, shown in another project", name)
	}

	// An ended grant is still found: whoever asks looks at its end, and says nothing of it.
	_, err = b.EndMine(in, Which{GrantID: grant.ID})
	require.NoError(t, err)
	got, err := b.find(ctx, tokens.Access)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.NotZero(t, got.Grant.EndedAtMs)

	b.clock.Add(int64(tokens.Seconds) * 1000)
	for name, token := range map[string]string{"an access token": tokens.Access, "an identity's": asBuilder.Access} {
		got, err := b.find(ctx, token)
		require.NoError(t, err)
		assert.Nil(t, got, "%s that ran out this moment", name)
	}
	b.clock.Store(byHand.EndsAtMs - 1)
	got, err = b.find(ctx, byHandToken.Access)
	require.NoError(t, err)
	assert.NotNil(t, got, "one made by hand, a moment before its end")
	b.clock.Store(byHand.EndsAtMs)
	got, err = b.find(ctx, byHandToken.Access)
	require.NoError(t, err)
	assert.Nil(t, got, "one made by hand, at its end")
}

func TestFindFails(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	gone, cancel := context.WithCancel(ctx)
	cancel()
	for name, token := range map[string]string{
		"a refresh token":      identity.ProgramRefreshPrefix + benchSecret(),
		"a token made by hand": identity.ProgramTokenPrefix + benchSecret(),
		"an access token":      tokenTold(ctx, t, b, tokenGrant(), func(map[string]any) {}),
	} {
		got, err := b.find(gone, token)
		require.ErrorIs(t, err, context.Canceled, name)
		assert.NotContains(t, err.Error(), token, name)
		assert.Nil(t, got, name)
	}
	deps := b.d
	deps.Origins = tokenOrigins{}
	_, err := New(deps).find(ctx, "token")
	require.ErrorIs(t, err, errTokenOrigins)
}
