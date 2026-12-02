package app

import (
	"io"
	"net/http"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	jwxjwt "github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

// Red-team regressions for the OpenID Connect provider (ADR-0026) over the
// whole HTTP stack. Each test states the property the provider must hold and
// fails while it does not.

// downstreamVerifier verifies a token the way the documentation tells a
// downstream service to verify the service's access tokens ("fetch the JWKS
// and verify access tokens locally"): a signature by a key the JWKS
// publishes, an unexpired token of GATEWAY_JWT_ISSUER, the token type the
// service's access tokens carry, and the audience they carry, if any. It is
// any RFC 7519 library configured from what an access token looks like; it
// knows nothing of this service's private purpose claim.
type downstreamVerifier struct {
	keys     jwk.Set
	issuer   string
	typ      string
	audience []string
}

func newDownstreamVerifier(t *testing.T, f *oidcFixture, accessToken string) downstreamVerifier {
	t.Helper()
	resp, err := f.server.Client().Get(f.server.URL + "/.well-known/jwks.json")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	keys, err := jwk.Parse(raw)
	require.NoError(t, err)
	header, err := jws.Parse([]byte(accessToken))
	require.NoError(t, err)
	parsed, err := jwxjwt.ParseInsecure([]byte(accessToken))
	require.NoError(t, err)
	return downstreamVerifier{keys: keys, issuer: f.cfg.JWTIssuer, typ: header.Signatures()[0].ProtectedHeaders().Type(), audience: parsed.Audience()}
}

func (v downstreamVerifier) accepts(token string) error {
	header, err := jws.Parse([]byte(token))
	if err != nil {
		return err
	}
	if got := header.Signatures()[0].ProtectedHeaders().Type(); got != v.typ {
		return &tokenTypeMismatchError{got: got}
	}
	options := []jwxjwt.ParseOption{jwxjwt.WithKeySet(v.keys), jwxjwt.WithValidate(true), jwxjwt.WithIssuer(v.issuer)}
	for _, aud := range v.audience {
		options = append(options, jwxjwt.WithAudience(aud))
	}
	_, err = jwxjwt.Parse([]byte(token), options...)
	return err
}

type tokenTypeMismatchError struct{ got string }

func (e *tokenTypeMismatchError) Error() string { return "token type " + e.got }

// An ID token is handed to every relying party a human signs in to. ADR-0026
// §7 holds that it "never authenticates a request to this service or to one
// that trusts its access tokens". For the default project, whose issuer is
// GATEWAY_JWT_ISSUER, an ID token is signed by the same key, names the same
// issuer, has the same token type and, where the deployment sets no
// audience (the default), meets every check a downstream service makes of an
// access token. A relying party, or anyone an ID token leaks to (it travels
// in the end-session URL), could then call the deployment's APIs as the
// human for the ID token's lifetime, up to an hour. The private purpose claim
// protects only verifiers built on pkg/jwt.
func TestOIDCRedTeam_IDTokenIsNoAccessTokenToADownstreamVerifier(t *testing.T) {
	f := newOIDCFixture(t)
	tokens := f.tokens(t)
	idToken, ok := tokens["id_token"].(string)
	require.True(t, ok)

	verifier := newDownstreamVerifier(t, f, f.token)
	require.NoError(t, verifier.accepts(f.token), "the control: the human's own access token verifies downstream")
	require.Error(t, verifier.accepts(idToken),
		"an ID token a relying party holds verifies downstream as the human's access token: same key, issuer, token type and (absent) audience")
}
