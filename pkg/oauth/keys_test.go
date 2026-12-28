package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// googleClaims are those of a Google token that is right in everything.
func googleClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": googleIssuer, "sub": "s", "aud": "web-client", "iat": now, "exp": now.Add(time.Hour),
		"email": "alice@acme.example", "email_verified": true,
	}
}

func TestKeysOfAKindNobodyKnows(t *testing.T) {
	t.Parallel()
	f := newNativeFixture(t, []string{"web-client"}, nil)
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(f.key.JWKJSON, &set))
	for _, unknown := range []string{
		`{"kty":"AKP","kid":"newer","alg":"ML-DSA-65","pub":"AAAA"}`,
		`{"kty":"EC","kid":"odd","crv":"P-1024","x":"AAAA","y":"AAAA"}`,
		`{"kty":"RSA","kid":"broken"}`,
	} {
		set.Keys = append([]json.RawMessage{json.RawMessage(unknown)}, set.Keys...)
	}
	body, err := json.Marshal(set)
	require.NoError(t, err)
	f.fp.jwksHandler = rawHandler(http.StatusOK, "application/json", body)

	_, err = f.verify(context.Background(), "google", f.key.signIDToken(t, googleClaims(f.now)), "")
	assert.NoError(t, err, "the key that is known still signs people in")

	stray := newTestKey(t, "newer")
	_, err = f.verify(context.Background(), "google", stray.signIDToken(t, googleClaims(f.now)), "")
	assert.ErrorIs(t, err, ErrIdentityVerification)
}

// A token may name any key, so whoever sends made-up ones must neither have the provider asked each time nor take the
// keys away from everybody else.
func TestKeysNobodyHas(t *testing.T) {
	t.Parallel()
	f, ctx := newNativeFixture(t, []string{"web-client"}, nil), context.Background()
	good := f.key.signIDToken(t, googleClaims(f.now))
	stray := newTestKey(t, "key-of-nobody").signIDToken(t, googleClaims(f.now))
	for range 20 {
		_, err := f.verify(ctx, "google", stray, "")
		require.ErrorIs(t, err, ErrIdentityVerification)
		require.NotErrorIs(t, err, ErrUnreachable)
	}
	assert.EqualValues(t, 2, f.fp.jwksCalls.Load(), "once to have them, once for the key that was not there")

	f.fp.jwksHandler = http.NotFound
	f.veri.googleJWKS.askedAt = time.Time{} // A minute has gone by.
	_, err := f.verify(ctx, "google", stray, "")
	require.ErrorIs(t, err, ErrUnreachable, "the key may be a new one, which nobody can say now")
	assert.ErrorIs(t, err, ErrIdentityVerification)
	assert.EqualValues(t, 3, f.fp.jwksCalls.Load())
	_, err = f.verify(ctx, "google", good, "")
	assert.NoError(t, err, "the keys that were known still are")
}

// Somebody who hangs up before the provider answered must not be what keeps the next one from a new key.
func TestKeysAreReadAgainAfterACallerWhoWent(t *testing.T) {
	t.Parallel()
	f := newNativeFixture(t, []string{"web-client"}, nil)
	newer := newTestKey(t, "newer")
	token := newer.signIDToken(t, googleClaims(f.now))
	_, err := f.verify(context.Background(), "google", f.key.signIDToken(t, googleClaims(f.now)), "")
	require.NoError(t, err)

	f.fp.jwksHandler = rawHandler(http.StatusOK, "application/json", newer.JWKJSON)
	gone, leave := context.WithCancel(context.Background())
	leave()
	_, err = f.verify(gone, "google", token, "")
	require.ErrorIs(t, err, ErrUnreachable)
	_, err = f.verify(context.Background(), "google", token, "")
	assert.NoError(t, err, "within the minute")
}

func TestKeysThatCannotBeRead(t *testing.T) {
	t.Parallel()
	for name, answer := range map[string]http.HandlerFunc{
		"trouble of its own":   rawHandler(http.StatusInternalServerError, "text/plain", []byte("boom")),
		"a page, and no keys":  rawHandler(http.StatusOK, "text/html", []byte("<html>")),
		"an answer cut in two": rawHandler(http.StatusOK, "application/json", []byte(`{"keys":[{"kty":`)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newNativeFixture(t, []string{"web-client"}, nil)
			f.fp.jwksHandler = answer
			_, err := f.verify(context.Background(), "google", f.key.signIDToken(t, googleClaims(f.now)), "")
			require.ErrorIs(t, err, ErrIdentityVerification, "nobody is signed in")
			assert.ErrorIs(t, err, ErrUnreachable, "and it says nothing of the token")
		})
	}
}

// Errors are logged, and whoever sends a token writes what is in it.
func TestTokensAreNotRepeatedInErrors(t *testing.T) {
	t.Parallel()
	const marker = "words-of-the-sender"
	ctx := context.Background()
	f := newNativeFixture(t, []string{"web-client"}, []string{"web-client"})
	f.veri.microsoftJWKS = f.veri.googleJWKS
	part := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	claims := func(changes map[string]any) string {
		payload, err := json.Marshal(changes)
		require.NoError(t, err)
		return f.key.signRawJWS(t, payload)
	}
	withHeader := func(name string, value any) string {
		headers := jws.NewHeaders()
		require.NoError(t, headers.Set(name, value))
		signed, err := jws.Sign([]byte(`{}`), jws.WithKey(jwa.HS256, []byte(marker), jws.WithProtectedHeaders(headers)))
		require.NoError(t, err)
		return string(signed)
	}
	good := strings.Split(f.key.signIDToken(t, googleClaims(f.now)), ".")
	for name, token := range map[string]string{
		"no token":                    marker,
		"three parts that are none":   marker + "." + marker + "." + marker,
		"a header that is no JSON":    part(marker) + "." + good[1] + "." + good[2],
		"a header with an odd alg":    part(`{"alg":"`+marker+`","kid":"native-kid-1"}`) + "." + good[1] + "." + good[2],
		"a header with an odd kid":    part(`{"alg":"RS256","kid":"`+marker+`"}`) + "." + good[1] + "." + good[2],
		"a header with a list as kid": part(`{"alg":"RS256","kid":["`+marker+`"]}`) + "." + good[1] + "." + good[2],
		"signed with a secret":        withHeader(jws.KeyIDKey, "native-kid-1"),
		"another payload":             good[0] + "." + part(`{"sub":"`+marker+`"}`) + "." + good[2],
		"another signature":           good[0] + "." + good[1] + "." + part(marker),
		"a payload that is no JSON":   f.key.signRawJWS(t, []byte(marker)),
		"a subject that is a list":    claims(map[string]any{"sub": []string{marker}}),
		"a time that is a word":       claims(map[string]any{"exp": marker}),
		"an address that is a list": claims(map[string]any{
			"iss": googleIssuer, "aud": "web-client", "sub": "s", "iat": f.now.Unix(), "exp": f.now.Add(time.Hour).Unix(),
			"email": []string{marker},
		}),
		"an address that is a number": claims(map[string]any{
			"iss": googleIssuer, "aud": "web-client", "sub": "s", "iat": f.now.Unix(), "exp": f.now.Add(time.Hour).Unix(),
			"email": 15550100,
		}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, provider := range []string{"google", "apple", "microsoft"} {
				_, err := f.veri.Verify(ctx, NativeVerifyParams{
					Provider: provider, IDToken: token, Audiences: []string{"web-client"},
				})
				require.ErrorIs(t, err, ErrIdentityVerification, provider)
				for _, secret := range []string{marker, part(marker), "15550100", good[1], good[2]} {
					assert.NotContains(t, err.Error(), secret, provider)
				}
			}
		})
	}
}

// Each of these tokens is right in everything but one, so nothing else can be why it is refused.
func TestNativeTokensOfAnother(t *testing.T) {
	t.Parallel()
	const app = "web-client"
	issuers := map[string]string{"google": googleIssuer, "apple": appleIssuer, "microsoft": msTestIssuer("acme")}
	for provider, issuer := range issuers {
		for name, c := range map[string]struct {
			claim string
			value any
			apps  []string
			why   string // empty where the token is taken
		}{
			"right":                        {apps: []string{app}},
			"right for one of its apps":    {apps: []string{"another", app}},
			"of another issuer":            {claim: "iss", value: "https://mallory.example", apps: []string{app}, why: "bad iss"},
			"of no issuer":                 {claim: "iss", apps: []string{app}, why: "bad iss"},
			"for another app":              {claim: "aud", value: "another", apps: []string{app}, why: "bad aud"},
			"for no app":                   {claim: "aud", apps: []string{app}, why: "bad aud"},
			"where the project has no app": {why: "not configured"},
			"without an end":               {claim: "exp", apps: []string{app}, why: "missing exp or iat"},
			"that does not say its age":    {claim: "iat", apps: []string{app}, why: "missing exp or iat"},
			"issued tomorrow":              {claim: "iat", value: 24 * time.Hour, apps: []string{app}, why: "iat in the future"},
			"issued by a clock that is two minutes ahead": {claim: "iat", value: 2 * time.Minute, apps: []string{app}},
			"issued by one that is more ahead": {
				claim: "iat", value: 2*time.Minute + time.Second, apps: []string{app}, why: "iat in the future",
			},
		} {
			t.Run(provider+", "+name, func(t *testing.T) {
				t.Parallel()
				f := newNativeFixture(t, nil, nil)
				claims := googleClaims(f.now)
				claims["iss"], claims["aud"], claims["tid"], claims["xms_edov"] = issuer, app, "acme", true
				claims["exp"] = f.now.Add(48 * time.Hour)
				if ahead, ok := c.value.(time.Duration); ok {
					c.value = f.now.Add(ahead)
				}
				if c.claim != "" {
					claims[c.claim] = c.value
				}
				if c.claim != "" && c.value == nil {
					delete(claims, c.claim)
				}
				_, err := f.veri.Verify(context.Background(), NativeVerifyParams{
					Provider: provider, IDToken: f.key.signIDToken(t, claims), Audiences: c.apps,
					MicrosoftIssuerFormat: msTestIssuerFormat,
				})
				if c.why == "" {
					require.NoError(t, err)
					return
				}
				require.ErrorIs(t, err, ErrIdentityVerification)
				require.NotErrorIs(t, err, ErrExpired)
				assert.ErrorContains(t, err, c.why)
				if len(c.apps) == 0 {
					assert.Zero(t, f.fp.jwksCalls.Load(), "nobody is asked for it")
				}
			})
		}
	}
}

// A used token is remembered until ExpiresAtMs. One that is taken after that could be used twice.
func TestNativeTokensGrowOld(t *testing.T) {
	t.Parallel()
	at := func(f *nativeFixture, issued, expires time.Duration) map[string]any {
		c := googleClaims(f.now)
		c["iat"], c["exp"] = f.now.Add(issued), f.now.Add(expires)
		return c
	}
	for name, c := range map[string]struct {
		issued, expires time.Duration
		until           time.Duration
		refused         bool
	}{
		"fresh, for an hour":                 {issued: 0, expires: time.Hour, until: time.Hour},
		"fresh, for a day":                   {issued: 0, expires: 24 * time.Hour, until: time.Hour},
		"half an hour old, for a day":        {issued: -30 * time.Minute, expires: 23 * time.Hour, until: 30 * time.Minute},
		"half an hour old, for five minutes": {issued: -30 * time.Minute, expires: 5 * time.Minute, until: 5 * time.Minute},
		"an hour old, for a day":             {issued: -time.Hour, expires: 23 * time.Hour, until: 0},
		"older than an hour, for a day":      {issued: -time.Hour - time.Second, expires: 23 * time.Hour, refused: true},
		"over":                               {issued: -time.Hour, expires: -time.Second, refused: true},
		"by a clock that is a minute ahead":  {issued: time.Minute, expires: 24 * time.Hour, until: time.Hour + time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newNativeFixture(t, []string{"web-client"}, nil)
			res, err := f.verify(context.Background(), "google", f.key.signIDToken(t, at(f, c.issued, c.expires)), "")
			if c.refused {
				require.ErrorIs(t, err, ErrIdentityVerification)
				assert.ErrorIs(t, err, ErrExpired)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, f.now.Add(c.until).UnixMilli(), res.ExpiresAtMs)
		})
	}

	t.Run("without the time it was issued", func(t *testing.T) {
		t.Parallel()
		f := newNativeFixture(t, []string{"web-client"}, nil)
		c := googleClaims(f.now)
		delete(c, "iat")
		_, err := f.verify(context.Background(), "google", f.key.signIDToken(t, c), "")
		assert.ErrorIs(t, err, ErrIdentityVerification, "nobody can say how old it is")
	})

	t.Run("at the other two", func(t *testing.T) {
		t.Parallel()
		f := newNativeFixture(t, nil, []string{"web-client"})
		f.veri.microsoftJWKS = f.veri.appleJWKS
		c := at(f, -2*time.Hour, 22*time.Hour)
		c["iss"] = appleIssuer
		_, err := f.verify(context.Background(), "apple", f.key.signIDToken(t, c), "")
		assert.ErrorIs(t, err, ErrExpired)
		c["iss"], c["tid"], c["oid"] = msTestIssuer("acme"), "acme", "oid-1"
		_, err = f.veri.Verify(context.Background(), NativeVerifyParams{
			Provider: "microsoft", IDToken: f.key.signIDToken(t, c), Audiences: []string{"web-client"},
			MicrosoftTenantID: "acme", MicrosoftIssuerFormat: msTestIssuerFormat,
		})
		assert.ErrorIs(t, err, ErrExpired)
	})
}
