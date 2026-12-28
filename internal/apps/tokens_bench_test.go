package apps

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	// tokensVerifier and tokensChallenge are the pair of RFC 7636, appendix B.
	tokensVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	tokensChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	tokensNonce     = "a nonce of the app"
	// tokensAgo is how far behind the clock on the wall the bench begins, so that a test may move on this much and a
	// client library, which reads that clock, still takes what is signed.
	tokensAgo = 2 * ownersMinute
)

// errTokens is what a part that a test breaks fails with.
var errTokens = errors.New("the test broke this")

// newTokensBench is the bench at the time it is now, as those who check a signature read the clock on the wall.
func newTokensBench(t *testing.T, change ...func(*pgxpool.Config)) *ownersBench {
	t.Helper()
	b := newOwnersBench(t, change...)
	b.clock.Store(identity.NowMs() - tokensAgo)
	return b
}

// tokensCode is a code that an app was given for somebody who is inside it now.
type tokensCode struct {
	app     Registered
	session identity.AppSession
	request store.OIDCRequest
	code    string
}

// codeFor has somebody open an app, which gets a code for it that is good for a minute. The request is changed by
// change.
func (b *ownersBench) codeFor(t *testing.T, app Registered, p ownersHuman, change ...func(*store.OIDCRequest)) tokensCode {
	t.Helper()
	c := tokensCode{app: app, session: b.inside(t, app, p), code: codePrefix + rand.Text() + rand.Text()}
	c.request = b.request(t, app, c.session, append([]func(*store.OIDCRequest){func(row *store.OIDCRequest) {
		row.Challenge, row.Nonce = tokensChallenge, tokensNonce
		row.CodeHash, row.CodeExpiresAtMs = digest(c.code), b.now()+ownersMinute
	}}, change...)...)
	return c
}

// trade has an app trade a code as it should.
func (b *ownersBench) trade(c tokensCode) (Issued, error) {
	return b.Redeem(b.ctx, &c.app, c.code, c.request.RedirectURI, tokensVerifier)
}

// redeems is trade, which must work.
func (b *ownersBench) redeems(t *testing.T, c tokensCode) Issued {
	t.Helper()
	issued, err := b.trade(c)
	require.NoError(t, err)
	return issued
}

// asked reads the request of a code as it is kept now.
func (b *ownersBench) asked(t *testing.T, c tokensCode) store.OIDCRequest {
	t.Helper()
	row, err := b.d.Requests.ByCode(b.ctx, digest(c.code))
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// renewal returns what is kept of a renewal token, which has to be there.
func (b *ownersBench) renewal(t *testing.T, session identity.AppSession, token string) *store.AppRenewal {
	t.Helper()
	kept, err := b.d.Openings.Renewal(b.ctx, session.ID, renewalDigest(token))
	require.NoError(t, err)
	require.NotNil(t, kept)
	return kept
}

// renewals counts the renewal tokens that are kept of an app session.
func (b *ownersBench) renewals(t *testing.T, session identity.AppSession) int {
	t.Helper()
	var n int
	require.NoError(t, b.db.QueryRow(b.ctx, `SELECT count(*) FROM app_renewals WHERE project_id = $1 AND app_session_id = $2`,
		b.project(), session.ID).Scan(&n))
	return n
}

// checksOut has a client library read an id token with the keys of the project, as an app does. The nonce is the one
// the app waits for, or empty for none.
func (b *ownersBench) checksOut(t *testing.T, app Registered, issued Issued, nonce string) *oidc.IDTokenClaims {
	t.Helper()
	keys := rp.NewRemoteKeySet(b.web(), ownersOrigin+KeysPath)
	verifier := rp.NewIDTokenVerifier(ownersOrigin+IssuerPath, app.Client.ID, keys,
		rp.WithNonce(func(context.Context) string { return nonce }))
	claims, err := rp.VerifyTokens[*oidc.IDTokenClaims](b.ctx, issued.AccessToken, issued.IDToken, verifier)
	require.NoError(t, err)
	require.NotEmpty(t, claims.AccessTokenHash, "the library passes over a hash that is not there")
	return claims
}

// profile is what an access token reads, which must work.
func (b *ownersBench) profile(t *testing.T, accessToken string) map[string]any {
	t.Helper()
	says, err := b.UserInfo(b.ctx, accessToken)
	require.NoError(t, err)
	return says
}

// readsNothing says that an access token opens nothing any more.
func (b *ownersBench) readsNothing(t *testing.T, accessToken string) {
	t.Helper()
	says, err := b.UserInfo(b.ctx, accessToken)
	ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
	assert.Nil(t, says)
}

// renamed gives an account another name.
func (b *ownersBench) renamed(t *testing.T, p ownersHuman, name string) {
	t.Helper()
	changed, err := store.NewUsers(b.db).Change(b.ctx, p.id, store.UserChange{Name: &name}, b.now())
	require.NoError(t, err)
	require.True(t, changed)
}

// hasName gives somebody a number or a username beside their addresses.
func (b *ownersBench) hasName(t *testing.T, p ownersHuman, kind, value string) {
	t.Helper()
	added, err := store.NewIdentifiers(b.db).Insert(b.ctx, identity.Identifier{
		ID: b.project() + "-" + value, ProjectID: b.project(), UserID: p.id, Kind: kind, Value: value,
		Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: b.now(), ProvedAtMs: b.now(),
	})
	require.NoError(t, err)
	require.True(t, added)
}

// loses takes somebody's place in a company away, and nothing that hangs on it.
func (b *ownersBench) loses(t *testing.T, placeID string) {
	t.Helper()
	gone, err := store.NewMemberships(b.db).Delete(b.ctx, b.project(), placeID)
	require.NoError(t, err)
	require.True(t, gone)
}

// web is how a client library reaches the project's origin.
func (b *ownersBench) web() *http.Client { return &http.Client{Transport: tokensWeb{b}} }

// tokensWeb answers as the project's origin does, with no server behind it: what the provider says of itself, and its
// public keys.
type tokensWeb struct{ b *ownersBench }

func (w tokensWeb) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := w.at(r)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body)), Request: r,
	}, nil
}

func (w tokensWeb) at(r *http.Request) ([]byte, error) {
	switch r.URL.String() {
	case ownersOrigin + DiscoveryPath:
		says, err := w.b.Discovery(identity.WithProject(r.Context(), identity.ProjectOf(w.b.ctx)))
		if err != nil {
			return nil, err
		}
		return json.Marshal(says)
	case ownersOrigin + KeysPath:
		return jwt.JWKS(w.b.signer)
	default:
		return nil, errors.New("nothing is served at " + r.URL.String())
	}
}

// tokensSigner does something before it signs, or fails instead.
type tokensSigner struct {
	Signer
	before func() error
}

func (s tokensSigner) SignClaims(ctx context.Context, claims map[string]any) (string, error) {
	if err := s.before(); err != nil {
		return "", err
	}
	return s.Signer.SignClaims(ctx, claims)
}

func (s tokensSigner) SignOIDCLogoutTicket(ctx context.Context, ticket jwt.OIDCLogoutTicket) (string, error) {
	if err := s.before(); err != nil {
		return "", err
	}
	return s.Signer.SignOIDCLogoutTicket(ctx, ticket)
}

// signs has something happen before each signature from now on. With nil the key signs as it is.
func (b *ownersBench) signs(before func() error) {
	if before == nil {
		b.d.Signer = b.signer
		return
	}
	b.d.Signer = tokensSigner{Signer: b.signer, before: before}
}

func tokensFails() error { return errTokens }

// tokensOrigin is a project with this origin, or whose settings cannot be read.
type tokensOrigin struct {
	origin string
	fault  error
}

func (o tokensOrigin) Of(context.Context) (string, error) { return o.origin, o.fault }
