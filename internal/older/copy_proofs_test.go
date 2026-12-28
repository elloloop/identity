package older_test

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passwords"
	"github.com/elloloop/identity/pkg/scim"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

// The tests of this file are about an address that somebody proved in the older version, on a domain that a company
// verified before or after that: what the server of this release takes that proof for.
//
// The company verifies its domain at 50 here, as copyCompany says it.
const (
	copyProvedBefore = 40
	copyProvedSince  = 60
)

// copySignsIn is an account with copyPassword whose address was proved at a time. 0 is one nobody proved.
func copySignsIn(t *testing.T, id, address string, provedAtMs int64) copySeed {
	t.Helper()
	hash, err := passwords.Hash(copyPassword("shop-" + id))
	require.NoError(t, err)
	seed := copyHolds(id, address, provedAtMs)
	seed.row["password_hash"] = hash
	return seed
}

// copyAsked is a call of whoever has the access token. An empty one is a call of nobody.
func copyAsked[T any](accessToken string, message *T) *connect.Request[T] {
	request := connect.NewRequest(message)
	if accessToken != "" {
		request.Header().Set("Authorization", "Bearer "+accessToken)
	}
	return request
}

// copySession is somebody's app: what it was given when they signed in.
type copySession struct {
	app identityv1connect.IdentityServiceClient
	in  *identitypb.SignedIn
}

// proves begins a proof and answers it at once, as the app that has the access token. typed is what start says nothing
// of: the password, or the code that a provider or a company's page sends back.
func (s *copyServer) proves(
	t *testing.T, app identityv1connect.IdentityServiceClient, accessToken string, start *identitypb.StartProofRequest, typed string,
) *identitypb.FinishProofResponse {
	t.Helper()
	answer := &identitypb.FinishProofRequest{}
	if start.GetWay() == copyByPassword {
		answer.Start, answer.Answer = start, &identitypb.FinishProofRequest_Password{Password: typed}
	} else {
		if start.GetWay() != copyByCode {
			start.RedirectUri = signinBackTo
		}
		before := s.post.count(typed)
		started, err := app.StartProof(t.Context(), copyAsked(accessToken, start))
		require.NoError(t, err)
		answer.ProofId = started.Msg.GetProofId()
		if start.GetWay() == copyByCode {
			answer.Answer = &identitypb.FinishProofRequest_Code{Code: s.post.code(t, typed, before)}
		} else {
			page := started.Msg.GetRedirectUrl()
			answer.Answer = &identitypb.FinishProofRequest_Redirect{Redirect: &identitypb.RedirectAnswer{
				Code: copyCodeAt(t, page, typed), State: signinStateIn(t, page),
			}}
		}
	}
	finished, err := app.FinishProof(t.Context(), copyAsked(accessToken, answer))
	require.NoError(t, err)
	return finished.Msg
}

// signsIn signs somebody in, who must need nothing more for it.
func (s *copyServer) signsIn(
	t *testing.T, app identityv1connect.IdentityServiceClient, start *identitypb.StartProofRequest, typed string,
) *copySession {
	t.Helper()
	start.Use = identitypb.ProofUse_PROOF_USE_SIGN_IN
	in := s.proves(t, app, "", start, typed).GetSignedIn()
	require.NotNil(t, in, "signed in")
	return &copySession{app: app, in: in}
}

// enters asks for a token of a company with what the session has so far. A refusal leaves the session as it is.
func (c *copySession) enters(t *testing.T, tenantID string) (*identitypb.RefreshTokenResponse, error) {
	t.Helper()
	got, err := c.app.RefreshToken(t.Context(), connect.NewRequest(&identitypb.RefreshTokenRequest{
		RefreshToken: c.in.GetRefreshToken(), TenantId: tenantID, NewerReasons: true,
	}))
	if err != nil {
		return nil, err
	}
	c.in.RefreshToken = got.Msg.GetRefreshToken()
	return got.Msg, nil
}

// copyMissing are the steps a company's door asks for, out of its refusal, and require that it is refused for them.
func copyMissing(t *testing.T, err error) []*identitypb.ProofStep {
	t.Helper()
	var refused *connect.Error
	require.ErrorAs(t, err, &refused)
	require.Equal(t, connect.CodeFailedPrecondition, refused.Code(), "%v", refused)
	for _, detail := range refused.Details() {
		value, err := detail.Value()
		require.NoError(t, err)
		if why, is := value.(*identitypb.TenantSelectionRefusedDetails); is {
			require.Equal(t, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED, why.GetReason())
			return why.GetSteps()
		}
	}
	require.FailNow(t, "the refusal does not say that the refresh token was kept", "%v", refused)
	return nil
}

// TestAnAddressProvedBeforeTheCompanyIsProvedAgain moves two people of one company: Alice, who proved the address
// before the company had its domain, and Bob, who did it after. Whoever has Alice's password or the account at a
// provider is not shown to be the one who reads the company's mail, so the company's door asks for that once.
func TestAnAddressProvedBeforeTheCompanyIsProvedAgain(t *testing.T) {
	t.Parallel()
	const (
		company = "shop-acme"
		alices  = "alice@acme.example"
	)
	for _, again := range []struct {
		name  string
		way   identitypb.Way
		typed string
	}{
		{"by a code to it", copyByCode, alices},
		{"by the account that the company runs at Google", copyByProvider, "at-google-work"},
	} {
		t.Run(again.name, func(t *testing.T) {
			t.Parallel()
			w := copyWorldAt(t, copyBefore-1)
			seeds := append(copyCompany("acme", "acme.example"),
				copySignsIn(t, "alice", alices, copyProvedBefore), copyLink("alice", "alice", signinGoogle, "alice@example.com", 45),
				copyMember("acme", "alice", nil),
				copySignsIn(t, "bob", "bob@acme.example", copyProvedSince), copyMember("acme", "bob", nil),
			)
			shop := w.project(t, "shop", seeds...)

			var named []string
			for _, f := range w.looks(t) {
				if f.Kind == older.FoundEarlier {
					named = append(named, f.ProjectID+" "+f.ID)
				}
			}
			assert.Equal(t, []string{"shop shop-alice"}, named, "the check says who will be asked")

			var passed atomic.Int64
			clock := func() time.Time { return time.Now().Add(time.Duration(passed.Load())) }
			server := newCopyServer(t, w, func(o *identityserver.Options) {
				o.Clock, o.Signer = clock, jwttest.NewSigner(t, "copy", jwttest.Options{Now: clock})
				o.Config.TenantSelectionEnabled = true
				o.OAuthRegistry = copyGoogle(copyProvider{
					"at-google-alice": {Email: "alice@example.com"},
					"at-google-work":  {Email: alices, OrganisationDomain: "acme.example"},
				})
			})
			_, err := w.db.Exec(shop, `
				INSERT INTO tenant_rules (project_id, tenant_id, members, guests, address_ways, address_providers, version, updated_by, updated_at_ms)
				VALUES ($1, $2, '{}', '{}', '{email_code,provider}', '{google}', 1, 'alice', 1)
				ON CONFLICT (project_id, tenant_id) DO UPDATE SET address_ways = excluded.address_ways, address_providers = excluded.address_providers`,
				"shop", company)
			require.NoError(t, err)
			app := server.app(t, "shop")

			bobs := server.signsIn(t, app, &identitypb.StartProofRequest{Way: copyByPassword, Address: "bob@acme.example"}, copyPassword("shop-bob"))
			assert.Equal(t, []string{"acme"}, copyOpened("shop", bobs.in.GetTenants()))
			_, err = bobs.enters(t, company)
			require.NoError(t, err, "Bob is not asked")

			passwordAgain := func() *copySession {
				return server.signsIn(t, app, &identitypb.StartProofRequest{Way: copyByPassword, Address: alices}, copyPassword("shop-alice"))
			}
			byGoogle := server.signsIn(t, app, &identitypb.StartProofRequest{Way: copyByProvider, Provider: signinGoogle}, "at-google-alice")
			var step *identitypb.ProofStep
			var session *copySession
			for _, visit := range []*copySession{byGoogle, passwordAgain()} {
				require.Equal(t, "shop-alice", visit.in.GetUser().GetId())
				assert.Empty(t, copyOpened("shop", visit.in.GetTenants()))
				_, err := visit.enters(t, company)
				steps := copyMissing(t, err)
				require.Len(t, steps, 1)
				var ways []identitypb.Way
				for _, option := range steps[0].GetAnyOf() {
					ways = append(ways, option.GetWay())
					assert.Equal(t, []string{"alice"}, w.lines(shop, t, `
						SELECT user_id FROM identifiers WHERE project_id = $1 AND id = $2 AND address = 'alice@acme.example'`, option.GetIdentifierId()))
				}
				assert.ElementsMatch(t, []identitypb.Way{copyByCode, copyByProvider}, ways, "the ways the company lets its addresses be proved by")
				step, session = steps[0], visit
			}

			start := &identitypb.StartProofRequest{Use: identitypb.ProofUse_PROOF_USE_SESSION, TenantId: company}
			for _, option := range step.GetAnyOf() {
				if option.GetWay() == again.way {
					start.Way, start.Provider, start.IdentifierId = option.GetWay(), option.GetProvider(), option.GetIdentifierId()
				}
			}
			proved := server.proves(t, app, session.in.GetAccessToken(), start, again.typed).GetProved()
			require.NotNil(t, proved)
			assert.Equal(t, company, proved.GetTenantId(), "the token for the company comes with the answer")
			assert.NotEmpty(t, proved.GetAccessToken())
			_, err = session.enters(t, company)
			require.NoError(t, err)

			passed.Store(int64(24 * time.Hour))
			tomorrow := passwordAgain()
			assert.Equal(t, []string{"acme"}, copyOpened("shop", tomorrow.in.GetTenants()))
			_, err = tomorrow.enters(t, company)
			assert.NoError(t, err, "nobody is asked twice")
		})
	}
}

// copyIssuer is a company's own provider, which speaks OpenID Connect. Its code for somebody is copyCodeAt.
type copyIssuer struct {
	*httptest.Server
	signer *jwttest.Signer
}

// copyClient is what the company's provider calls this server.
const copyClient = "client-1"

// copyCodeAt is what a page sends back for whoever signs in there as typed: at a company's own provider the nonce of the
// sign-in goes with it, for the provider to sign.
func copyCodeAt(t *testing.T, page, typed string) string {
	t.Helper()
	at, err := url.Parse(page)
	require.NoError(t, err)
	if nonce := at.Query().Get("nonce"); nonce != "" {
		return nonce + " " + typed
	}
	return typed
}

func newCopyIssuer(t *testing.T) *copyIssuer {
	t.Helper()
	p := &copyIssuer{signer: jwttest.NewSigner(t, "issuer")}
	keys, err := jwt.JWKS(p.signer)
	require.NoError(t, err)
	mux := http.NewServeMux()
	answers := func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body) // One who hung up gets nothing.
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		answers(w, []byte(`{"issuer":"`+p.URL+`","authorization_endpoint":"`+p.URL+`/authorize","token_endpoint":"`+p.URL+`/token","jwks_uri":"`+p.URL+`/keys"}`))
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) { answers(w, keys) })
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		nonce, address, found := strings.Cut(r.FormValue("code"), " ")
		now := time.Now()
		token, err := p.signer.SignClaims(r.Context(), map[string]any{
			"iss": p.URL, "sub": "subject of " + address, "aud": copyClient, "nonce": nonce, "email": address,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		})
		if err != nil || !found {
			http.Error(w, "no such code", http.StatusBadRequest)
			return
		}
		answers(w, []byte(`{"access_token":"unused","token_type":"Bearer","id_token":"`+token+`"}`))
	})
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Close)
	return p
}

// outside lets a server call the issuer, which is at an address of this machine with a certificate of the test's.
func (p *copyIssuer) outside() identityserver.Outside {
	roots := x509.NewCertPool()
	roots.AddCert(p.Certificate())
	return identityserver.Outside{Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Roots: roots}
}

// copyJoin is a company that three ways lead into: its directory, its mail and its own provider.
type copyJoin struct {
	server *copyServer
	app    identityv1connect.IdentityServiceClient
	token  string // Its directory's.
}

const copyConnection = "shop-connection"

func newCopyJoin(t *testing.T, w *copyWorld) *copyJoin {
	t.Helper()
	issuer := newCopyIssuer(t)
	j := &copyJoin{token: "dir_" + strings.Repeat("a", 43)}
	j.server = newCopyServer(t, w, func(o *identityserver.Options) {
		o.Outside = issuer.outside()
		o.Config.TenantSelectionEnabled, o.Config.SCIMEnabled, o.Config.ManagedAccountsEnabled = true, true, true
		o.Config.ProjectWaysJSON = `{"allowed":["email_code","password","company"],"company_sign_in":true}`
	})
	j.app = j.server.app(t, "shop")

	sealed, err := secretcrypto.Encrypt("the secret of "+copyClient, []byte(signinKey))
	require.NoError(t, err)
	settings, err := json.Marshal(map[string]any{"oidc": map[string]any{"issuer": issuer.URL, "client_id": copyClient}, "health": map[string]any{}})
	require.NoError(t, err)
	digest, now := sha256.Sum256([]byte(j.token)), identity.NowMs()
	for _, put := range []struct {
		statement string
		args      []any
	}{
		{`INSERT INTO sign_in_connections (id, project_id, tenant_id, name, protocol, settings, secret_encrypted, state, makes_accounts, version, created_by, created_at_ms)
			VALUES ($2, $1, 'shop-acme', 'Acme', 'oidc', $3, $4, 'on', true, 1, 'alice', $5)`, []any{copyConnection, settings, []byte(sealed), now}},
		{`INSERT INTO directory_tokens (project_id, tenant_id, token_sha256, set_by, set_at_ms) VALUES ($1, 'shop-acme', $2, 'alice', $3)`, []any{digest[:], now}},
	} {
		_, err := w.db.Exec(copyIn(t.Context(), "shop"), put.statement, append([]any{"shop"}, put.args...)...)
		require.NoError(t, err)
	}
	return j
}

// sends is what the company's directory says when somebody joins. It returns what the directory is told.
func (j *copyJoin) sends(t *testing.T, address string) string {
	t.Helper()
	return j.server.hears(t, http.MethodPost, "/scim/v2/tenants/shop-acme/Users", j.token, `{"schemas":["`+scim.SchemaUser+`"],"userName":"`+address+
		`","name":{"givenName":"Jo","familyName":"Adams"},"emails":[{"value":"`+address+`","type":"work","primary":true}],"active":true}`, http.StatusCreated)
}

// TestThreeWaysInMeetAnAddressThatWasCarried has nine accounts with an address on the company's domain. Three nobody
// proved, three were proved before the company had the domain and three since. Each is met by a joiner that the
// company's directory sends, by whoever types a code from the mailbox, or by whoever the company's own provider says it
// is. All three are the company's word of who has the address today, and it is no word of who had it before.
func TestThreeWaysInMeetAnAddressThatWasCarried(t *testing.T) {
	t.Parallel()
	const (
		never   = "never proved"
		before  = "proved before"
		since   = "proved since"
		byList  = "directory"
		byCode  = "code"
		byOwn   = "company"
		company = "shop-acme"
	)
	proved := map[string]int64{never: 0, before: copyProvedBefore, since: copyProvedSince}
	type meeting struct{ state, way, id, address string }
	var meetings []meeting
	w, seeds := copyWorldAt(t, copyBefore-1), copyCompany("acme", "acme.example")
	for state, atMs := range proved {
		for _, way := range []string{byList, byCode, byOwn} {
			id := strings.ReplaceAll(state, " ", "-") + "-by-" + way
			m := meeting{state: state, way: way, id: id, address: id + "@acme.example"}
			meetings, seeds = append(meetings, m), append(seeds, copySignsIn(t, id, m.address, atMs))
		}
	}
	shop := w.project(t, "shop", seeds...)
	join := newCopyJoin(t, w)

	// holder is the account that has an address, and is empty where nobody does.
	holder := func(t *testing.T, address string) string {
		t.Helper()
		return strings.Join(w.lines(shop, t, `
			SELECT user_id FROM identifiers WHERE project_id = $1 AND kind = 'email' AND value = $2 AND state <> 'taken_back'`, address), " ")
	}
	password := func(address string) *identitypb.StartProofRequest {
		return &identitypb.StartProofRequest{Use: identitypb.ProofUse_PROOF_USE_SIGN_IN, Way: copyByPassword, Address: address}
	}
	// joined is the account the company's directory knows by an address, and what it waits for.
	joined := func(t *testing.T, address string) string {
		t.Helper()
		lines := w.lines(shop, t, `SELECT user_id || '|' || waiting FROM directory_people WHERE project_id = $1 AND address = $2`, address)
		require.Len(t, lines, 1)
		return lines[0]
	}

	for _, m := range meetings {
		t.Run(m.state+", met by the "+m.way, func(t *testing.T) {
			arrives := func() *identitypb.FinishProofResponse {
				start := &identitypb.StartProofRequest{Use: identitypb.ProofUse_PROOF_USE_SIGN_IN, Way: copyByCode, Address: m.address}
				if m.way == byOwn {
					start = &identitypb.StartProofRequest{
						Use: identitypb.ProofUse_PROOF_USE_SIGN_IN, Way: identitypb.Way_WAY_COMPANY, ConnectionId: copyConnection,
					}
				}
				return join.server.proves(t, join.app, "", start, m.address)
			}

			switch {
			case m.state == never && m.way == byList:
				join.sends(t, m.address)
				got, waits, _ := strings.Cut(joined(t, m.address), "|")
				assert.Empty(t, waits)
				assert.NotEmpty(t, got)
				assert.NotEqual(t, m.id, got, "the joiner has an account of the company's")
				assert.Equal(t, got, holder(t, m.address))
			case m.state == never:
				in := arrives().GetSignedIn()
				require.NotNil(t, in)
				assert.True(t, in.GetNewAccount())
				assert.NotEqual(t, "shop-"+m.id, in.GetUser().GetId())
				assert.Equal(t, in.GetUser().GetId(), holder(t, m.address))

			case m.state == before && m.way == byList:
				told := join.sends(t, m.address)
				assert.NotContains(t, told, "shop-"+m.id, "the directory is not told whose the address is")
				assert.Equal(t, "|holder", joined(t, m.address), "the joiner waits, and has no account")
				assert.Equal(t, m.id, holder(t, m.address))
				assert.Eventually(t, func() bool { return join.server.post.count(m.address) > 0 }, 10*time.Second, 20*time.Millisecond, "the holder is asked")
			case m.state == before:
				finished := arrives()
				unheld := finished.GetUnheld()
				require.NotNil(t, unheld, "%v", finished)
				assert.True(t, unheld.GetHeldFromBefore())
				assert.False(t, unheld.GetJoinerWaits())
				var ways []identitypb.Way
				for _, step := range unheld.GetOwnSteps() {
					for _, option := range step.GetAnyOf() {
						ways = append(ways, option.GetWay())
						assert.Empty(t, option.GetIdentifierId())
						assert.Empty(t, option.GetShown(), "whoever only reads the mailbox is told nothing of the account")
					}
				}
				assert.Contains(t, ways, copyByPassword)

				anew, err := join.app.FinishProof(t.Context(), connect.NewRequest(&identitypb.FinishProofRequest{
					ProofId: finished.GetProofId(), MakeAccount: true,
				}))
				require.NoError(t, err)
				assert.NotNil(t, anew.Msg.GetUnheld(), "no new account takes the address from its holder")
				assert.Equal(t, m.id, holder(t, m.address))

				start := password(m.address)
				start.AfterProofId = finished.GetProofId()
				in := join.server.proves(t, join.app, "", start, copyPassword("shop-"+m.id)).GetSignedIn()
				require.NotNil(t, in, "the holder goes on with a way of their own")
				assert.Equal(t, "shop-"+m.id, in.GetUser().GetId())
				assert.Equal(t, m.id, holder(t, m.address))

			case m.way == byList:
				join.sends(t, m.address)
				assert.Equal(t, m.id+"|", joined(t, m.address))
				assert.Equal(t, m.id, holder(t, m.address))
			default:
				in := arrives().GetSignedIn()
				require.NotNil(t, in)
				assert.False(t, in.GetNewAccount())
				assert.Equal(t, "shop-"+m.id, in.GetUser().GetId())
				assert.Equal(t, m.id, holder(t, m.address))
			}

			// Whoever came in, the account that was there before is still its owner's, and nobody else's password opens it.
			assert.Equal(t, []string{"active"}, w.lines(shop, t, `SELECT status FROM users WHERE project_id = $1 AND id = $2`, "shop-"+m.id))
			if m.state == never {
				opened, err := join.app.FinishProof(t.Context(), connect.NewRequest(&identitypb.FinishProofRequest{
					Start: password(m.address), Answer: &identitypb.FinishProofRequest_Password{Password: copyPassword("shop-" + m.id)},
				}))
				if m.way == byList {
					// Whoever had an address that a company took back finds their own account by it for some days more.
					require.NoError(t, err)
					assert.Equal(t, "shop-"+m.id, opened.Msg.GetSignedIn().GetUser().GetId(), "their password opens their account, and not the joiner's")
					return
				}
				assert.Error(t, err, "the address was never theirs, so their password opens nothing under it")
				return
			}
			mine := join.server.proves(t, join.app, "", password(m.address), copyPassword("shop-"+m.id)).GetSignedIn()
			require.NotNil(t, mine)
			assert.Equal(t, "shop-"+m.id, mine.GetUser().GetId())
		})
	}

	var accounts []string
	for _, m := range meetings {
		accounts = append(accounts, holder(t, m.address))
	}
	seen := map[string]bool{}
	for i, who := range accounts {
		assert.NotEmpty(t, who, meetings[i].address)
		assert.False(t, seen[who], "%s has two of the nine addresses", who)
		seen[who] = true
	}
	assert.Zero(t, w.count(shop, t, `
		SELECT count(*) FROM tenant_memberships m WHERE m.project_id = $1 AND m.user_id LIKE 'shop-proved-before-%'`), "and the company has no place for somebody it never met")
}
