package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
)

func TestPageQuery(t *testing.T) {
	t.Parallel()
	const back = provingOrigin + "/company/acme/return"
	ch := challenge{ConnectionID: "connection-1", Version: 1, ReturnTo: provingReturn, Nonce: "a-nonce", Verifier: "a-verifier"}
	for _, tc := range []struct {
		name, hint string
		o          OIDCSettings
		more       url.Values
	}{
		{"every value", "alice@acme.example", OIDCSettings{Issuer: "https://signin.acme.example", ClientID: "acme-client"}, url.Values{"login_hint": {"alice@acme.example"}}},
		{"no hint", "", OIDCSettings{Issuer: "https://signin.acme.example", ClientID: "acme-client"}, nil},
		{
			"Google's organisation", "",
			OIDCSettings{Issuer: "https://accounts.google.com", ClientID: "acme-client", MustMatch: map[string]string{"hd": "acme.example"}},
			url.Values{"hd": {"acme.example"}},
		},
		{
			"another provider's hd is its own business", "",
			OIDCSettings{Issuer: "https://signin.acme.example", ClientID: "acme-client", MustMatch: map[string]string{"hd": "acme.example"}},
			nil,
		},
		{
			"a hint with a plus sign", "alice+work@acme.example",
			OIDCSettings{Issuer: "https://signin.acme.example", ClientID: "acme-client"},
			url.Values{"login_hint": {"alice+work@acme.example"}},
		},
		{
			"a hint that would set another value", "alice&state=another@acme.example",
			OIDCSettings{Issuer: "https://signin.acme.example", ClientID: "acme-client"},
			url.Values{"login_hint": {"alice&state=another@acme.example"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want := url.Values{
				"response_type": {"code"}, "client_id": {"acme-client"}, "redirect_uri": {back}, "scope": {"openid email profile"},
				"state": {"a-state"}, "nonce": {"a-nonce"},
				"code_challenge": {oauth.CodeChallengeS256("a-verifier")}, "code_challenge_method": {"S256"},
			}
			maps.Copy(want, tc.more)
			// What a provider reads is the query after it was written into an address.
			got, err := url.ParseQuery(pageQuery(tc.o, ch, back, "a-state", tc.hint).Encode())
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

func TestAnswerOIDC(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	ch := challenge{Version: 1, ReturnTo: provingReturn, Nonce: "a-nonce", Verifier: "the-verifier-of-this-sign-in"}
	none := func(map[string]any) {}
	nothing := func(*testing.T, *provingProvider) {}

	for _, tc := range []struct {
		name   string
		signed func(claims map[string]any)
		key    jwk.Key // nil for the provider's own
		before func(t *testing.T, p *provingProvider)
		nonce  string
		code   connect.Code // 0 where the answer is right
		reason refusal.Reason
		why    string
	}{
		{name: "a right one", signed: none, before: nothing},
		{
			name: "a nonce of another sign-in", signed: none, before: nothing, nonce: "another-nonce",
			code: connect.CodeUnauthenticated, reason: refusal.ConnectionAnswerInvalid,
		},
		{
			name: "another audience", signed: func(c map[string]any) { c["aud"] = "another-client" }, before: nothing,
			code: connect.CodeUnauthenticated, reason: refusal.ConnectionAnswerInvalid,
		},
		{
			name: "another issuer", signed: func(c map[string]any) { c["iss"] = "https://signin.beta.example" }, before: nothing,
			code: connect.CodeUnauthenticated, reason: refusal.ConnectionAnswerInvalid,
		},
		{
			name: "signed by a key that is not the issuer's", signed: none, key: provingSigningKey(t), before: nothing,
			code: connect.CodeUnauthenticated, reason: refusal.ConnectionAnswerInvalid,
		},
		{
			name: "expired", signed: func(c map[string]any) { c["iat"], c["exp"] = provingNow/1000-3601, provingNow/1000-1 }, before: nothing,
			code: connect.CodeUnauthenticated, reason: refusal.ConnectionAnswerExpired,
		},
		{
			name: "the secret has run out at the provider", signed: none,
			before: func(_ *testing.T, p *provingProvider) { p.refuses.Store(true) },
			code:   connect.CodeUnavailable, reason: refusal.ConnectionBroken, why: whyCredentials,
		},
		{
			name: "the provider does not answer", signed: none,
			before: func(_ *testing.T, p *provingProvider) { p.away.Store(true) },
			code:   connect.CodeUnavailable, reason: refusal.ConnectionBroken, why: whyUnreachable,
		},
		{
			name: "it went away after it was asked for its page", signed: none,
			before: func(t *testing.T, p *provingProvider) {
				t.Helper()
				_, err := b.deps.Issuers.Page(ctx, p.URL, url.Values{})
				require.NoError(t, err)
				p.away.Store(true)
			},
			code: connect.CodeUnavailable, reason: refusal.ConnectionBroken, why: whyUnreachable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProvingProvider(t, b.clock)
			conn := b.connection(ctx, t, b.company(ctx, t, identity.NewID()+".example").TenantID, p.settings())
			key := p.key
			if tc.key != nil {
				key = tc.key
			}
			claims := provingClaims(p.URL)
			tc.signed(claims)
			page := pageQuery(*p.settings().OIDC, ch, returnAddress(provingOrigin, conn.TenantID), "a-state", "")
			code := p.grants(t, page, key, claims)
			tc.before(t, p)
			o, err := b.open(conn)
			require.NoError(t, err)

			asked := ch
			if tc.nonce != "" {
				asked.Nonce = tc.nonce
			}
			got, err := b.answerOIDC(ctx, o, asked, code)
			health := b.health(ctx, t, conn.ID)
			assert.Equal(t, tc.why, health.Why)
			if tc.code != 0 {
				refused := provingRefusal(t, err, tc.code, tc.reason)
				assert.NotContains(t, refused.Say, p.URL)
				assert.Equal(t, said{}, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, said{
				Issuer: p.URL, Subject: "1234", Address: "alice@acme.example", Profile: identity.Profile{Name: "Alice Example"},
			}, got)

			_, err = b.answerOIDC(ctx, o, asked, code)
			provingRefused(t, err, connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid)
			assert.Equal(t, Health{}, b.health(ctx, t, conn.ID), "a code that was used before says nothing of the connection")
		})
	}
}

func TestAnswerOIDCThatEndedFirstIsNoFaultOfTheProvider(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	p := newProvingProvider(t, b.clock)
	conn := b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, p.settings())
	o, err := b.open(conn)
	require.NoError(t, err)
	ch := challenge{ConnectionID: conn.ID, Version: 1, ReturnTo: provingReturn, Nonce: "a-nonce", Verifier: "a-verifier"}

	gone, hangUp := context.WithCancel(ctx)
	hangUp()
	_, err = b.answerOIDC(gone, o, ch, "a-code")
	require.Error(t, err)

	late, done := context.WithDeadline(ctx, time.Unix(1, 0))
	defer done()
	_, err = b.answerOIDC(late, o, ch, "a-code")
	require.Error(t, err)

	assert.Equal(t, Health{}, b.health(ctx, t, conn.ID))
	assert.Empty(t, b.events.written())
	assert.Zero(t, b.logs.FilterMessage("connection_not_noted").Len())
}

func TestOIDCFault(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		err    error
		code   connect.Code // 0 for a fault of this server's or the caller's own end
		reason refusal.Reason
		why    string
	}{
		{"the client is turned down", errors.Join(oauth.ErrCodeExchangeFailed, oauth.ErrClientRefused), connect.CodeUnavailable, refusal.ConnectionBroken, whyCredentials},
		{"the provider is away", oauth.ErrUnreachable, connect.CodeUnavailable, refusal.ConnectionBroken, whyUnreachable},
		{
			"it went away while a code was redeemed", errors.Join(oauth.ErrCodeExchangeFailed, oauth.ErrUnreachable),
			connect.CodeUnavailable, refusal.ConnectionBroken, whyUnreachable,
		},
		{"it takes too long", context.DeadlineExceeded, connect.CodeUnavailable, refusal.ConnectionBroken, whyUnreachable},
		{"its address leads inside", netguard.ErrBlocked, connect.CodeUnavailable, refusal.ConnectionBroken, whyUnreachable},
		{
			"the token is too old", errors.Join(oauth.ErrIdentityVerification, oauth.ErrExpired),
			connect.CodeUnauthenticated, refusal.ConnectionAnswerExpired, "",
		},
		{"the code is not taken", oauth.ErrCodeExchangeFailed, connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid, ""},
		{"the token is not right", oauth.ErrIdentityVerification, connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid, ""},
		{"the caller hung up", errors.Join(oauth.ErrUnreachable, context.Canceled), 0, "", ""},
		{"an unknown one", errProving, 0, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wrapped := fmt.Errorf("asking: %w", fmt.Errorf("reading: %w", tc.err))
			why, refused := oidcFault(wrapped)
			assert.Equal(t, tc.why, why)
			if tc.code == 0 {
				provingFault(t, refused)
				require.ErrorIs(t, refused, tc.err)
				return
			}
			provingRefused(t, refused, tc.code, tc.reason)
			if tc.why != "" {
				assert.Equal(t, refuseBroken(), refused, "the caller is not told in which way it is broken")
			}
		})
	}
}

// provingClaims are what a provider says of alice.
func provingClaims(issuer string) map[string]any {
	return map[string]any{
		"iss": issuer, "sub": "1234", "aud": "acme-client", "nonce": "a-nonce", "iat": provingNow / 1000, "exp": provingNow/1000 + 3600,
		"email": "alice@acme.example", "email_verified": true, "name": "Alice Example",
	}
}

func TestReadClaims(t *testing.T) {
	t.Parallel()
	const issuer = "https://signin.acme.example"
	const directory = "11111111-2222-3333-4444-555555555555"
	alice := said{Issuer: issuer, Subject: "1234", Address: "alice@acme.example", Profile: identity.Profile{Name: "Alice Example"}}
	but := func(change func(*said)) said {
		p := alice
		change(&p)
		return p
	}
	with := func(name string, value any) func(map[string]any) {
		return func(claims map[string]any) { claims[name] = value }
	}
	without := func(name string) func(map[string]any) {
		return func(claims map[string]any) { delete(claims, name) }
	}
	for _, tc := range []struct {
		name   string
		o      OIDCSettings
		change func(claims map[string]any)
		want   said           // the zero one where it is refused
		reason refusal.Reason // with this
	}{
		{
			"a full one",
			OIDCSettings{},
			func(claims map[string]any) {
				claims["given_name"], claims["family_name"] = "Alice", "Example"
				claims["picture"], claims["amr"] = "https://signin.acme.example/alice.png", []any{"pwd", "otp"}
			},
			but(func(p *said) {
				p.TwoSteps = true
				p.Profile = identity.Profile{
					Name: "Alice Example", GivenName: "Alice", FamilyName: "Example", PictureURL: "https://signin.acme.example/alice.png",
				}
			}), "",
		},
		{
			"another claim for the address",
			OIDCSettings{AddressClaim: "upn"},
			with("upn", "alice@acme.test"),
			but(func(p *said) { p.Address = "alice@acme.test" }), "",
		},
		{"another claim, which is not there", OIDCSettings{AddressClaim: "upn"}, with("name", "Alice"), said{}, refusal.ConnectionAddressUnusable},
		{"no address", OIDCSettings{}, without("email"), said{}, refusal.ConnectionAddressUnusable},
		{"an address that is a list", OIDCSettings{}, with("email", []any{"alice@acme.example"}), said{}, refusal.ConnectionAddressUnusable},
		{"not verified", OIDCSettings{}, with("email_verified", false), said{}, refusal.ConnectionAddressUnusable},
		{"not verified, as a text", OIDCSettings{}, with("email_verified", "false"), said{}, refusal.ConnectionAddressUnusable},
		{"not verified, in capitals", OIDCSettings{}, with("email_verified", "False"), said{}, refusal.ConnectionAddressUnusable},
		{"verified, as a text", OIDCSettings{}, with("email_verified", "true"), alice, ""},
		{"nothing said of verified", OIDCSettings{}, without("email_verified"), alice, ""},
		{"no subject", OIDCSettings{}, without("sub"), said{}, refusal.ConnectionAnswerInvalid},
		{"a subject that is a number", OIDCSettings{}, with("sub", json.Number("1234")), said{}, refusal.ConnectionAnswerInvalid},
		{
			"the longest subject there may be",
			OIDCSettings{},
			with("sub", strings.Repeat("a", maxSubjectBytes)),
			but(func(p *said) { p.Subject = strings.Repeat("a", maxSubjectBytes) }), "",
		},
		{"a longer one", OIDCSettings{}, with("sub", strings.Repeat("a", maxSubjectBytes+1)), said{}, refusal.ConnectionAnswerInvalid},
		{"a picture that is no https address", OIDCSettings{}, with("picture", "http://signin.acme.example/alice.png"), alice, ""},
		{"a picture that is a script", OIDCSettings{}, with("picture", "javascript:alert(1)"), alice, ""},
		{
			"a picture whose address is too long",
			OIDCSettings{},
			with("picture", "https://signin.acme.example/"+strings.Repeat("a", longestPicture)), alice, "",
		},
		{"a name on two lines", OIDCSettings{}, with("name", "Alice\nExample"), but(func(p *said) { p.Profile.Name = "" }), ""},
		{"a name that is no text", OIDCSettings{}, with("name", 7), but(func(p *said) { p.Profile.Name = "" }), ""},
		{
			"another organisation",
			OIDCSettings{MustMatch: map[string]string{"organisation": "acme"}},
			with("organisation", "beta"),
			said{},
			refusal.ConnectionOtherOrganisation,
		},
		{
			"an issuer for many organisations",
			OIDCSettings{
				Issuer: "https://login.microsoftonline.com/common/v2.0", MustMatch: map[string]string{"tid": directory},
			},
			with("tid", directory),
			but(func(p *said) { p.Issuer = "https://login.microsoftonline.com/" + directory + "/v2.0" }), "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.o.Issuer == "" {
				tc.o.Issuer = issuer
			}
			claims := provingClaims(issuer)
			tc.change(claims)
			got, err := readClaims(tc.o, claims)
			assert.Equal(t, tc.want, got)
			switch tc.reason {
			case "":
				require.NoError(t, err)
			case refusal.ConnectionAnswerInvalid:
				provingRefused(t, err, connect.CodeUnauthenticated, tc.reason)
			default:
				provingRefused(t, err, connect.CodePermissionDenied, tc.reason)
			}
		})
	}
}

func TestMatches(t *testing.T) {
	t.Parallel()
	one := map[string]string{"organisation": "acme"}
	for _, tc := range []struct {
		name   string
		must   map[string]string
		claims map[string]any
		want   bool
	}{
		{"none asked", nil, map[string]any{"organisation": "acme"}, true},
		{"one right", one, map[string]any{"organisation": "acme", "team": "design"}, true},
		{"two right", map[string]string{"organisation": "acme", "team": "design"}, map[string]any{"organisation": "acme", "team": "design"}, true},
		{"one of two wrong", map[string]string{"organisation": "acme", "team": "design"}, map[string]any{"organisation": "acme", "team": "sales"}, false},
		{"not there", one, map[string]any{}, false},
		{"empty there", one, map[string]any{"organisation": ""}, false},
		{"a list with the value", one, map[string]any{"organisation": []any{"acme"}}, false},
		{"a number", map[string]string{"organisation": "7"}, map[string]any{"organisation": json.Number("7")}, false},
		{"another case", one, map[string]any{"organisation": "Acme"}, false},
		{"another case of the name", one, map[string]any{"Organisation": "acme"}, false},
		{"a space after it", one, map[string]any{"organisation": "acme "}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, matches(tc.must, tc.claims))
		})
	}
}

func TestOIDCTwoSteps(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		claims map[string]any
		want   bool
	}{
		{"mfa", map[string]any{"amr": []any{"mfa"}}, true},
		{"a password and a code", map[string]any{"amr": []any{"pwd", "otp"}}, true},
		{"a password and a pin, both known", map[string]any{"amr": []any{"pwd", "pin"}}, false},
		{"a hardware key alone", map[string]any{"amr": []any{"hwk"}}, false},
		{"a key and a finger", map[string]any{"amr": []any{"swk", "fpt"}}, true},
		{"a password and a method nobody knows", map[string]any{"amr": []any{"pwd", "magic"}}, false},
		{"a method that is no text", map[string]any{"amr": []any{"pwd", json.Number("7")}}, false},
		{"an acr of two factors", map[string]any{"acr": "https://refeds.org/profile/mfa", "amr": []any{"pwd"}}, true},
		{"an acr nobody knows", map[string]any{"acr": "gold"}, false},
		{"an acr that is a list", map[string]any{"acr": []any{"phr"}}, false},
		{"no amr", map[string]any{}, false},
		{"an amr that is a text and no list", map[string]any{"amr": "mfa"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, oidcTwoSteps(tc.claims))
		})
	}
}
