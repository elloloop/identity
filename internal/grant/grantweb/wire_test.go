package grantweb

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// wireWord is what the standards have a program told for a reason: the status, the word, and at which addresses. tooMany
// says that the service refuses it as one of too many.
type wireWord struct {
	status  int
	word    string
	at      []string
	tooMany bool
}

// The addresses that a program is told no at.
var (
	wireAtToken  = []string{grant.TokenPath}
	wireAtAsk    = []string{grant.DevicePath}
	wireAtClient = []string{grant.TokenPath, grant.DevicePath, grant.RevokePath}
	wireAtGiven  = []string{grant.TokenPath, grant.DevicePath}
	wireAnywhere = []string{grant.TokenPath, grant.DevicePath, grant.RevokePath, grant.RegisterPath, grant.IntrospectPath}
)

// wireNever is a reason that no program can cause. If one is given it all the same, that is a fault of this service.
var wireNever = wireWord{status: http.StatusInternalServerError, word: "server_error", at: wireAnywhere}

// wireWords has a line for each reason that a program may be refused for.
var wireWords = map[refusal.Reason]wireWord{
	// RFC 6749, 5.2, and RFC 8707, 2, for a resource.
	refusal.ProgramAskInvalid:     {status: http.StatusBadRequest, word: "invalid_request", at: wireAtAsk},
	refusal.ProgramAnswerInvalid:  {status: http.StatusBadRequest, word: "invalid_request", at: wireAnywhere},
	refusal.ProgramProofWrong:     {status: http.StatusUnauthorized, word: "invalid_client", at: wireAtClient},
	refusal.ServiceSecretWrong:    {status: http.StatusUnauthorized, word: "invalid_client", at: []string{grant.IntrospectPath}},
	refusal.ProgramCodeDead:       {status: http.StatusBadRequest, word: "invalid_grant", at: wireAtToken},
	refusal.ProgramCodeReused:     {status: http.StatusBadRequest, word: "invalid_grant", at: wireAtToken},
	refusal.ProgramTradeInvalid:   {status: http.StatusBadRequest, word: "invalid_grant", at: wireAtToken},
	refusal.ProgramRenewalDead:    {status: http.StatusBadRequest, word: "invalid_grant", at: wireAtToken},
	refusal.ProgramRenewalReused:  {status: http.StatusBadRequest, word: "invalid_grant", at: wireAtToken},
	refusal.ProgramNotLet:         {status: http.StatusBadRequest, word: "invalid_grant", at: wireAtToken},
	refusal.ProgramNeedsProof:     {status: http.StatusBadRequest, word: "invalid_grant", at: wireAtToken},
	refusal.ProgramNeedsAdmin:     {status: http.StatusBadRequest, word: "invalid_grant", at: wireAtToken},
	refusal.ProgramGrantsTooMany:  {status: http.StatusBadRequest, word: "invalid_grant", at: wireAtToken, tooMany: true},
	refusal.ProgramServiceInvalid: {status: http.StatusBadRequest, word: "invalid_target", at: wireAtGiven},
	refusal.ProgramScopeUnknown:   {status: http.StatusBadRequest, word: "invalid_scope", at: wireAtGiven},
	refusal.ProgramGrantTypeOff:   {status: http.StatusBadRequest, word: "unsupported_grant_type", at: wireAtGiven},
	refusal.ProgramsOff:           {status: http.StatusBadRequest, word: "unauthorized_client", at: wireAtGiven},
	refusal.ProgramUnknown:        {status: http.StatusBadRequest, word: "unauthorized_client", at: wireAtGiven},
	refusal.ProgramAddressInvalid: {status: http.StatusBadRequest, word: "unauthorized_client", at: wireAtGiven},
	refusal.ProgramDocumentInvalid: {
		status: http.StatusBadRequest, word: "unauthorized_client", at: wireAtGiven,
	},

	// Of the words for an address of the standard's section 4.1.2.1, as 5.2 has none for a program that may try again.
	refusal.ProgramSilent:         {status: http.StatusServiceUnavailable, word: "temporarily_unavailable", at: wireAtClient},
	refusal.ProgramRequestChanged: {status: http.StatusServiceUnavailable, word: "temporarily_unavailable", at: wireAtToken},
	refusal.ProgramsWaiting:       {status: http.StatusTooManyRequests, word: "temporarily_unavailable", at: wireAtAsk, tooMany: true},
	refusal.ProgramsAskTooOften:   {status: http.StatusTooManyRequests, word: "temporarily_unavailable", at: wireAnywhere, tooMany: true},
	refusal.ProgramRegistrationsTooMany: {
		status: http.StatusTooManyRequests, word: "temporarily_unavailable", at: []string{grant.RegisterPath}, tooMany: true,
	},

	// RFC 8628, 3.5.
	refusal.ProgramCodeWaits:   {status: http.StatusBadRequest, word: "authorization_pending", at: wireAtToken},
	refusal.ProgramCodeTooSoon: {status: http.StatusBadRequest, word: "slow_down", at: wireAtToken},
	refusal.ProgramCodeOver:    {status: http.StatusBadRequest, word: "expired_token", at: wireAtToken},
	refusal.ProgramCodeDenied:  {status: http.StatusBadRequest, word: "access_denied", at: wireAtToken},

	// RFC 7591, 3.2.2.
	refusal.ProgramRedirectInvalid:     {status: http.StatusBadRequest, word: "invalid_redirect_uri", at: []string{grant.RegisterPath}},
	refusal.ProgramAnswerNotHere:       {status: http.StatusBadRequest, word: "invalid_redirect_uri", at: []string{grant.RegisterPath}},
	refusal.ProgramRegistrationInvalid: {status: http.StatusBadRequest, word: "invalid_client_metadata", at: []string{grant.RegisterPath}},
	refusal.ProgramRegistrationOff:     {status: http.StatusForbidden, word: "access_denied", at: []string{grant.RegisterPath}},

	// What only a person, an admin or a backend is told, by the calls of the service.
	refusal.ProgramRequestUnknown:   wireNever,
	refusal.ProgramRequestAnswered:  wireNever,
	refusal.ProgramScopesInvalid:    wireNever,
	refusal.ProgramActorUnknown:     wireNever,
	refusal.ProgramEndInvalid:       wireNever,
	refusal.ProgramNoteInvalid:      wireNever,
	refusal.ProgramAskNotNeeded:     wireNever,
	refusal.ProgramCodeWrong:        wireNever,
	refusal.ProgramCodeTries:        wireNever,
	refusal.ProgramGrantUnknown:     wireNever,
	refusal.ProgramWhichMissing:     wireNever,
	refusal.ProgramReasonMissing:    wireNever,
	refusal.ProgramWordInvalid:      wireNever,
	refusal.ProgramWordNotByName:    wireNever,
	refusal.ProgramWordStale:        wireNever,
	refusal.ProgramMarkInvalid:      wireNever,
	refusal.ProgramCursorInvalid:    wireNever,
	refusal.ProgramTokenOff:         wireNever,
	refusal.ProgramTokenNameInvalid: wireNever,
	refusal.ServiceUnknown:          wireNever,
	refusal.ServiceInvalid:          wireNever,
	refusal.ServiceTaken:            wireNever,
	refusal.ServicesTooMany:         wireNever,
	refusal.ServiceRevisionStale:    wireNever,
	refusal.ServiceResourceInvalid:  wireNever,
}

// wireAsks builds a request that reaches the service at an address, with a proof in its header where the address takes
// one. What is secret in it begins with "hush".
func wireAsks(t *testing.T, path string) *http.Request {
	t.Helper()
	forms := map[string]string{
		grant.TokenPath:      "grant_type=authorization_code&code=hush-code&code_verifier=hush-verifier",
		grant.DevicePath:     "scope=notes%3Aread",
		grant.RevokePath:     "token=hush-token",
		grant.IntrospectPath: "token=hush-token",
		grant.RegisterPath:   `{"client_secret":"hush-secret"}`,
	}
	form, ok := forms[path]
	require.True(t, ok, path)
	r := webAsk(http.MethodPost, path, form)
	if path == grant.RegisterPath {
		r.Header.Set("Content-Type", jsonType)
		return r
	}
	r.Header.Set("Authorization", webBasic("app1", "hush-secret"))
	return r
}

// It serves s.secret, s.log and uc.agents.
func TestEveryRefusalHasItsWord(t *testing.T) {
	t.Parallel()
	seen := 0
	for _, entry := range refusal.Catalog() {
		name := string(entry.Reason)
		if !strings.HasPrefix(name, "program") && !strings.HasPrefix(name, "service") {
			continue
		}
		seen++
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want, ok := wireWords[entry.Reason]
			require.True(t, ok, "%s has no line in wireWords: what is a program told?", name)
			code := connect.CodeInvalidArgument
			if want.tooMany {
				code = connect.CodeResourceExhausted
			}
			refused := identity.Refuse(code, entry.Reason, entry.Meaning)

			for _, path := range want.at {
				served, lines := webServed(&webPrograms{err: refused})
				w := webDone(served, wireAsks(t, path))
				assert.Equal(t, want.status, w.Code, path)
				says := map[string]any{"error": want.word}
				if want.word != serverError {
					says["error_description"] = entry.Meaning
				}
				assert.Equal(t, says, webRead(t, w), "%s: the sentence of the catalog as it is, and no other field", path)
				assert.Equal(t, want.status == http.StatusTooManyRequests, w.Header().Get("Retry-After") != "", path)
				assert.Equal(t, want.status == http.StatusUnauthorized, w.Header().Get("WWW-Authenticate") != "", path)
				assert.Equal(t, "no-store", w.Header().Get("Cache-Control"), path)
				assert.NotContains(t, webLines(t, lines), "hush", path)
			}

			served, _ := webServed(&webPrograms{err: refused})
			w := webDone(served, webAsk(http.MethodGet, grant.AuthorizePath+"?client_id=app1", ""))
			assert.Equal(t, webPage, w.Body.String(), "a person's browser is shown a page")
			assert.Empty(t, w.Header().Values("Location"))
		})
	}
	assert.Equal(t, len(wireWords), seen, "each line of wireWords is of a reason that there is")

	t.Run("a fault", func(t *testing.T) {
		t.Parallel()
		fault := errors.New("reading a grant of alice@acme.example with hush-secret: connection refused")
		for _, path := range wireAnywhere {
			served, lines := webServed(&webPrograms{err: fault})
			w := webDone(served, wireAsks(t, path))
			assert.Equal(t, http.StatusInternalServerError, w.Code, path)
			assert.Equal(t, map[string]any{"error": "server_error"}, webRead(t, w), path)
			for _, never := range []string{"alice", "acme", "hush", "refused"} {
				assert.NotContains(t, w.Body.String(), never, path)
			}
			require.Equal(t, 1, lines.Len(), "%s: the log has it once", path)
			assert.Equal(t, zapcore.ErrorLevel, lines.All()[0].Level, path)
			assert.Contains(t, webLines(t, lines), "connection refused", path)
		}
	})
}

// wireSent reads a request that is written out as it comes over the wire. Its length is added.
func wireSent(t *testing.T, head, body string) *http.Request {
	t.Helper()
	raw := strings.ReplaceAll(strings.TrimSpace(head), "\n", "\r\n")
	if body != "" {
		raw += fmt.Sprintf("\r\nContent-Length: %d", len(body))
	}
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw + "\r\n\r\n" + body)))
	require.NoError(t, err)
	ctx := identity.WithProject(t.Context(), identity.Project{ID: webProject})
	return r.WithContext(identity.WithCaller(ctx, identity.Caller{Network: webNetwork}))
}

// wireTokens reads an answer with tokens as RFC 6749, 5.1 has it.
func wireTokens(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Cache-Control"), "no-store")
	assert.Equal(t, "no-cache", w.Header().Get("Pragma"))
	var says struct {
		AccessToken  *string `json:"access_token"`
		TokenType    *string `json:"token_type"`
		ExpiresIn    *int    `json:"expires_in"`
		RefreshToken string  `json:"refresh_token"`
		Scope        *string `json:"scope"`
	}
	wireJSON(t, w, &says)
	require.NotNil(t, says.AccessToken, "REQUIRED")
	require.NotNil(t, says.TokenType, "REQUIRED")
	assert.True(t, strings.EqualFold("bearer", *says.TokenType), "a case that nobody minds")
	require.NotNil(t, says.ExpiresIn, "a number, and no text")
	require.NotNil(t, says.Scope, "REQUIRED where it is not what was asked")
	assert.Equal(t, webTokens, grant.Tokens{
		Access: *says.AccessToken, Seconds: *says.ExpiresIn, Refresh: says.RefreshToken, Scopes: strings.Split(*says.Scope, " "),
	})
}

// wireJSON reads an answer that has to be JSON, and nothing after it.
func wireJSON(t *testing.T, w *httptest.ResponseRecorder, into any) {
	t.Helper()
	media, _, _ := strings.Cut(w.Header().Get("Content-Type"), ";")
	require.Equal(t, "application/json", media)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), into))
}

// It serves uc.agents.
func TestWhatRealProgramsSend(t *testing.T) {
	t.Parallel()
	const (
		editor    = "https://editor.example.com/oauth/client.json"
		notes     = "https://notes.example.com/mcp"
		mail      = "https://mail.example.com/mcp"
		page      = "https://id.example.com/oauth/consent?request_id=r1"
		register  = `{ "client_name": "Editor – Desktop", "redirect_uris": ["http://127.0.0.1:4711/callback", "http://localhost/callback", "com.example.editor:/callback"], "token_endpoint_auth_method": "none", "x_fields": {"nobody": ["knows"]}, "software_id": "4NRB1-0XZABZI9E6" }`
		formAsked = `POST /oauth/token HTTP/1.1
Host: id.example.com
Accept: application/json
Content-Type: application/x-www-form-urlencoded;charset=UTF-8`
	)
	document := map[string]any{"issuer": "https://id.example.com/acme", "token_endpoint": "https://id.example.com/acme/oauth/token"}
	service := func() *webPrograms {
		return &webPrograms{
			says: document, to: page, tokens: webTokens,
			codes: grant.Codes{Shown: "WDJB-MJHT", Poll: "d3vice", Page: "https://id.example.com/oauth/device", ExpiresSeconds: 600, EverySeconds: 5},
			kept: grant.Registered{
				ClientID: "reg_1", Name: "Editor – Desktop", AtMs: 1_700_000_000_000, ShowsCodes: true,
				RedirectURIs: []string{"http://127.0.0.1:4711/callback", "http://localhost/callback", "com.example.editor:/callback"},
			},
		}
	}
	readDocument := func(t *testing.T, w *httptest.ResponseRecorder) {
		t.Helper()
		require.Equal(t, http.StatusOK, w.Code)
		var says map[string]any
		wireJSON(t, w, &says)
		assert.Equal(t, document, says)
	}

	for name, tt := range map[string]struct {
		head, body string
		want       []webCall
		read       func(t *testing.T, w *httptest.ResponseRecorder)
	}{
		"the document at the root": {
			head: "GET /.well-known/oauth-authorization-server HTTP/1.1\nHost: id.example.com\nMCP-Protocol-Version: 2025-06-18",
			read: readDocument,
		},
		"the document at the path of the issuer": {
			head: "GET /.well-known/oauth-authorization-server/acme HTTP/1.1\nHost: id.example.com\nAccept: */*",
			read: readDocument,
		},
		"a person's browser": {
			head: "GET /oauth/authorize?response_type=code&client_id=https%3A%2F%2Feditor.example.com%2Foauth%2Fclient.json" +
				"&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256" +
				"&redirect_uri=http%3A%2F%2F127.0.0.1%3A4711%2Fcallback&state=a%2Bb%3D%3D&scope=notes%3Aread%20offline_access" +
				"&resource=https%3A%2F%2Fnotes.example.com%2Fmcp HTTP/1.1\nHost: id.example.com\nSec-Fetch-Mode: navigate",
			want: []webCall{{Name: "Authorize", Ask: grant.Ask{
				ResponseType: "code", ClientID: editor, RedirectURI: "http://127.0.0.1:4711/callback",
				Scope: "notes:read offline_access", State: "a+b==", Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
				Method: "S256", Resources: []string{notes}, Network: webNetwork,
			}}},
			read: func(t *testing.T, w *httptest.ResponseRecorder) {
				t.Helper()
				assert.Equal(t, http.StatusSeeOther, w.Code)
				assert.Equal(t, page, w.Header().Get("Location"))
			},
		},
		"a code, in a form with a charset and two resources": {
			head: formAsked,
			body: "grant_type=authorization_code&code=AbC-_123&redirect_uri=http%3A%2F%2F127.0.0.1%3A4711%2Fcallback" +
				"&client_id=https%3A%2F%2Feditor.example.com%2Foauth%2Fclient.json" +
				"&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" +
				"&resource=https%3A%2F%2Fnotes.example.com%2Fmcp&resource=https%3A%2F%2Fmail.example.com%2Fmcp",
			want: []webCall{{
				Name: "Trade", Who: grant.Credentials{ClientID: editor, Network: webNetwork},
				Sent:      []string{"AbC-_123", "http://127.0.0.1:4711/callback", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"},
				Resources: []string{notes, mail},
			}},
			read: wireTokens,
		},
		"a refresh token, with a header whose secret is empty": {
			head: formAsked + "\nAuthorization: " + webBasic("https%3A%2F%2Feditor.example.com%2Foauth%2Fclient.json", ""),
			body: "grant_type=refresh_token&refresh_token=8xLOxBtZp8&scope=notes%3Aread+offline_access",
			want: []webCall{{
				Name: "Renew", Who: grant.Credentials{ClientID: editor, Network: webNetwork},
				Sent: []string{"8xLOxBtZp8", "notes:read offline_access"},
			}},
			read: wireTokens,
		},
		"a program that registers itself, with fields nobody knows": {
			head: "POST /oauth/register HTTP/1.1\nHost: id.example.com\nContent-Type: application/json; charset=utf-8",
			body: register,
			want: []webCall{{Name: "Register", Sent: []string{register, webNetwork}}},
			read: func(t *testing.T, w *httptest.ResponseRecorder) {
				t.Helper()
				require.Equal(t, http.StatusCreated, w.Code)
				var says struct {
					ClientID     string   `json:"client_id"`
					IssuedAt     int64    `json:"client_id_issued_at"`
					Secret       *string  `json:"client_secret"`
					Name         string   `json:"client_name"`
					RedirectURIs []string `json:"redirect_uris"`
					GrantTypes   []string `json:"grant_types"`
					AuthMethod   string   `json:"token_endpoint_auth_method"`
				}
				wireJSON(t, w, &says)
				assert.Equal(t, "reg_1", says.ClientID)
				assert.Equal(t, int64(1_700_000_000), says.IssuedAt)
				assert.Nil(t, says.Secret)
				assert.Equal(t, "Editor – Desktop", says.Name)
				assert.Equal(t, []string{"http://127.0.0.1:4711/callback", "http://localhost/callback", "com.example.editor:/callback"}, says.RedirectURIs)
				assert.Equal(t, []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"}, says.GrantTypes)
				assert.Equal(t, "none", says.AuthMethod)
			},
		},
		"a terminal that asks for a code to show": {
			head: "POST /oauth/device_authorization HTTP/1.1\nHost: id.example.com\nContent-Type: application/x-www-form-urlencoded",
			body: "client_id=reg_1&scope=offline_access&resource=https%3A%2F%2Fnotes.example.com%2Fmcp",
			want: []webCall{{
				Name: "AskByCode", Who: grant.Credentials{ClientID: "reg_1", Network: webNetwork},
				Ask: grant.Ask{ClientID: "reg_1", Scope: "offline_access", Resources: []string{notes}, Network: webNetwork},
			}},
			read: func(t *testing.T, w *httptest.ResponseRecorder) {
				t.Helper()
				require.Equal(t, http.StatusOK, w.Code)
				var says struct {
					DeviceCode string  `json:"device_code"`
					UserCode   string  `json:"user_code"`
					Page       string  `json:"verification_uri"`
					WithCode   *string `json:"verification_uri_complete"`
					ExpiresIn  int     `json:"expires_in"`
					Interval   int     `json:"interval"`
				}
				wireJSON(t, w, &says)
				assert.Equal(t, "d3vice", says.DeviceCode)
				assert.Equal(t, "WDJB-MJHT", says.UserCode)
				assert.Equal(t, "https://id.example.com/oauth/device", says.Page)
				assert.Nil(t, says.WithCode)
				assert.Equal(t, 600, says.ExpiresIn)
				assert.Equal(t, 5, says.Interval)
			},
		},
		"a terminal that asks again": {
			head: formAsked,
			body: "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=d3vice&client_id=reg_1",
			want: []webCall{{Name: "Poll", Who: grant.Credentials{ClientID: "reg_1", Network: webNetwork}, Sent: []string{"d3vice"}}},
			read: wireTokens,
		},
		"a program that a person signs out of": {
			head: "POST /oauth/revoke HTTP/1.1\nHost: id.example.com\nContent-Type: application/x-www-form-urlencoded",
			body: "token=8xLOxBtZp8&token_type_hint=refresh_token&client_id=reg_1",
			want: []webCall{{Name: "Revoke", Who: grant.Credentials{ClientID: "reg_1", Network: webNetwork}, Sent: []string{"8xLOxBtZp8"}}},
			read: func(t *testing.T, w *httptest.ResponseRecorder) {
				t.Helper()
				assert.Equal(t, http.StatusOK, w.Code)
			},
		},
		"a service that was shown a token": {
			head: "POST /oauth/introspect HTTP/1.1\nHost: id.example.com\nAccept: application/json\n" +
				"Content-Type: application/x-www-form-urlencoded\nAuthorization: " + webBasic("svc1", "s3cret"),
			body: "token=2YotnFZFEjr1zCsicMWpAA&client_address=2001%3Adb8%3A%3A4",
			want: []webCall{{Name: "Introspect", Sent: []string{"svc1", "s3cret", "2YotnFZFEjr1zCsicMWpAA", "2001:db8::4"}}},
			read: func(t *testing.T, w *httptest.ResponseRecorder) {
				t.Helper()
				require.Equal(t, http.StatusOK, w.Code)
				var says struct {
					Active *bool `json:"active"`
				}
				wireJSON(t, w, &says)
				require.NotNil(t, says.Active, "REQUIRED")
				assert.False(t, *says.Active)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := service()
			served, lines := webServed(programs)
			w := webDone(served, wireSent(t, tt.head, tt.body))
			assert.Equal(t, tt.want, programs.calls)
			tt.read(t, w)
			assert.Zero(t, lines.Len())
		})
	}

	t.Run("a browser that asks before a program in a page calls", func(t *testing.T) {
		t.Parallel()
		const origin = "https://program.example.com"
		served, _ := webServed(service())
		for path, sends := range map[string]struct {
			method, media, body string
			headers             []string
		}{
			"/.well-known/oauth-authorization-server": {method: http.MethodGet, headers: []string{"mcp-protocol-version"}},
			"/oauth/token": {
				method: http.MethodPost, media: formType, body: "grant_type=refresh_token&refresh_token=r&client_id=reg_1",
				headers: []string{"authorization"},
			},
			"/oauth/revoke":   {method: http.MethodPost, media: formType, body: "token=r&client_id=reg_1", headers: []string{"authorization"}},
			"/oauth/register": {method: http.MethodPost, media: jsonType, body: register, headers: []string{"content-type"}},
		} {
			asked := webDone(served, wireSent(t, "OPTIONS "+path+" HTTP/1.1\nHost: id.example.com\nOrigin: "+origin+
				"\nAccess-Control-Request-Method: "+sends.method+"\nAccess-Control-Request-Headers: "+strings.Join(sends.headers, ","), ""))
			assert.GreaterOrEqual(t, asked.Code, 200, path)
			assert.Less(t, asked.Code, 300, "%s: a browser stops at any other status", path)
			assert.True(t, wireReadable(asked.Header(), origin), path)
			assert.Contains(t, wireListed(asked.Header(), "Access-Control-Allow-Methods"), strings.ToLower(sends.method), path)
			for _, header := range sends.headers {
				assert.Contains(t, wireListed(asked.Header(), "Access-Control-Allow-Headers"), header, path)
			}

			head := sends.method + " " + path + " HTTP/1.1\nHost: id.example.com\nOrigin: " + origin
			if sends.media != "" {
				head += "\nContent-Type: " + sends.media
			}
			called := webDone(served, wireSent(t, head, sends.body))
			assert.Less(t, called.Code, 300, path)
			assert.True(t, wireReadable(called.Header(), origin), path)
		}
	})
}

// wireReadable says whether a browser lets a page of an origin read an answer that no cookie was sent for (Fetch, the
// CORS check).
func wireReadable(h http.Header, origin string) bool {
	return slices.Contains([]string{"*", origin}, h.Get("Access-Control-Allow-Origin")) &&
		len(h.Values("Access-Control-Allow-Origin")) == 1
}

// wireListed reads a header that is a list, in small letters, as a browser compares it.
func wireListed(h http.Header, name string) []string {
	var listed []string
	for part := range strings.SplitSeq(strings.Join(h.Values(name), ","), ",") {
		listed = append(listed, strings.ToLower(strings.TrimSpace(part)))
	}
	return listed
}
