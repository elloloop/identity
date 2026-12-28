package appweb

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// webAsk builds a request with a form in its body, or none where form is empty.
func webAsk(method, target, form string) *http.Request {
	var body io.Reader
	if form != "" {
		body = strings.NewReader(form)
	}
	r := httptest.NewRequest(method, target, body)
	if form != "" {
		r.Header.Set("Content-Type", formType)
	}
	return r
}

func TestBounds(t *testing.T) {
	t.Parallel()
	served := Bounds(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))

	for path, want := range shapes {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			for name, tt := range map[string]struct {
				method, query, form string
				status              int
			}{
				"read":             {method: http.MethodGet, status: webTaken(want.get)},
				"posted":           {method: http.MethodPost, form: "a=1", status: webTaken(want.post)},
				"asked for a head": {method: http.MethodHead, status: http.StatusMethodNotAllowed},
				"put":              {method: http.MethodPut, form: "a=1", status: http.StatusMethodNotAllowed},
			} {
				w := httptest.NewRecorder()
				served.ServeHTTP(w, webAsk(tt.method, path+tt.query, tt.form))
				assert.Equal(t, tt.status, w.Code, name)
				assert.Equal(t, "no-store", w.Header().Get("Cache-Control"), name)
				assert.Equal(t, "DENY", w.Header().Get("X-Frame-Options"), name)
				assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"), name)
				assert.Equal(t, "no-referrer", w.Header().Get("Referrer-Policy"), name)
				assert.Contains(t, w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'", name)
				if tt.status == http.StatusMethodNotAllowed {
					assert.Equal(t, want.allow(), w.Header().Get("Allow"), name)
				}
			}
		})
	}

	for name, tt := range map[string]struct {
		method, target, form string
		status               int
	}{
		"a parameter twice in the address":        {http.MethodGet, apps.AuthorizePath + "?client_id=a&client_id=b", "", http.StatusBadRequest},
		"a parameter twice in the form":           {http.MethodPost, apps.TokenPath, "code=a&code=b", http.StatusBadRequest},
		"a parameter in the address and the form": {http.MethodPost, apps.AuthorizePath + "?client_id=a", "client_id=b", http.StatusBadRequest},
		"a query that cannot be read":             {http.MethodGet, apps.AuthorizePath + "?a=%zz", "", http.StatusBadRequest},
		"a body as long as it may be":             {http.MethodPost, apps.TokenPath, "a=" + strings.Repeat("x", maxRequestBytes-2), http.StatusTeapot},
		"a body over the bound":                   {http.MethodPost, apps.TokenPath, "a=" + strings.Repeat("x", maxRequestBytes-1), http.StatusBadRequest},
		"a SAML message larger than a token's":    {http.MethodPost, apps.SAMLSSOPath, "a=" + strings.Repeat("x", maxRequestBytes), http.StatusTeapot},
		"a SAML message over the bound":           {http.MethodPost, apps.SAMLSSOPath, "a=" + strings.Repeat("x", maxSAMLRequestBytes), http.StatusBadRequest},
		"a SAML message to a company's app":       {http.MethodPost, apps.SAMLSSOPath + "/oidc_a", "a=" + strings.Repeat("x", maxRequestBytes), http.StatusTeapot},
		"one over the bound to a company's app":   {http.MethodPost, apps.SAMLSLOPath + "/oidc_a", "a=" + strings.Repeat("x", maxSAMLRequestBytes), http.StatusBadRequest},
		"a parameter twice to a company's app":    {http.MethodGet, apps.SAMLSSOPath + "/oidc_a?a=1&a=2", "", http.StatusBadRequest},
		"a company's metadata is read":            {http.MethodGet, apps.SAMLMetaPath + "/oidc_a", "", http.StatusTeapot},
		"a company's metadata posted to":          {http.MethodPost, apps.SAMLMetaPath + "/oidc_a", "a=1", http.StatusMethodNotAllowed},
		"an id with an escaped slash in it":       {http.MethodPost, apps.SAMLMetaPath + "/a%2Fb", "a=1", http.StatusMethodNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := httptest.NewRecorder()
			served.ServeHTTP(w, webAsk(tt.method, tt.target, tt.form))
			assert.Equal(t, tt.status, w.Code)
		})
	}

	t.Run("another address keeps its headers and its body unread", func(t *testing.T) {
		t.Parallel()
		var read string
		other := Bounds(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			assert.Nil(t, r.Form)
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			read = string(body)
		}))
		w := httptest.NewRecorder()
		other.ServeHTTP(w, webAsk(http.MethodPost, "/identity.v1.IdentityService/GetUser?a=1&a=2", "a=1&a=2"))
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "a=1&a=2", read)
		assert.Empty(t, w.Header())
	})
}

// webTaken is the status of a request that got through to webAsk's teapot, or was held back for its method.
func webTaken(taken bool) int {
	if taken {
		return http.StatusTeapot
	}
	return http.StatusMethodNotAllowed
}

func TestWellFormed(t *testing.T) {
	t.Parallel()
	const jsonType = "application/json"
	for name, tt := range map[string]struct {
		method, target string
		media          string
		body           string
		signed         int // how many Authorization headers
		status         int // zero: well formed
	}{
		"the provider is read":               {method: http.MethodGet, target: apps.DiscoveryPath},
		"the provider is posted to":          {method: http.MethodPost, target: apps.DiscoveryPath, status: http.StatusMethodNotAllowed},
		"asked by an address":                {method: http.MethodGet, target: apps.AuthorizePath + "?client_id=a"},
		"asked by a form":                    {method: http.MethodPost, target: apps.AuthorizePath, media: formType, body: "client_id=a"},
		"asked by a form in UTF-8":           {method: http.MethodPost, target: apps.AuthorizePath, media: formType + "; charset=utf-8", body: "client_id=a"},
		"asked in JSON":                      {method: http.MethodPost, target: apps.AuthorizePath, media: jsonType, body: "{}", status: http.StatusUnsupportedMediaType},
		"asked with no type":                 {method: http.MethodPost, target: apps.AuthorizePath, body: "client_id=a", status: http.StatusUnsupportedMediaType},
		"asked with a type no one can read":  {method: http.MethodPost, target: apps.AuthorizePath, media: "/;", body: "client_id=a", status: http.StatusUnsupportedMediaType},
		"posted with an empty body":          {method: http.MethodPost, target: apps.UserInfoPath, signed: 1},
		"a code in a form":                   {method: http.MethodPost, target: apps.TokenPath, media: formType, body: "code=a", signed: 1},
		"a code in an address":               {method: http.MethodGet, target: apps.TokenPath + "?code=a", status: http.StatusMethodNotAllowed},
		"a code in a form and an address":    {method: http.MethodPost, target: apps.TokenPath + "?code=a", media: formType, body: "code=a", status: http.StatusBadRequest},
		"two Authorization headers":          {method: http.MethodPost, target: apps.TokenPath, media: formType, body: "code=a", signed: 2, status: http.StatusBadRequest},
		"the profile by a header":            {method: http.MethodGet, target: apps.UserInfoPath, signed: 1},
		"the profile by a form":              {method: http.MethodPost, target: apps.UserInfoPath, media: formType, body: "access_token=a"},
		"the profile by an address":          {method: http.MethodGet, target: apps.UserInfoPath + "?access_token=a", status: http.StatusBadRequest},
		"signing out by an address":          {method: http.MethodGet, target: apps.EndSessionPath + "?state=a"},
		"signing out by a form":              {method: http.MethodPost, target: apps.EndSessionPath, media: formType, body: "state=a"},
		"the metadata is read":               {method: http.MethodGet, target: apps.SAMLMetaPath},
		"the metadata is posted to":          {method: http.MethodPost, target: apps.SAMLMetaPath, status: http.StatusMethodNotAllowed},
		"a SAML answer is read":              {method: http.MethodGet, target: apps.SAMLAnswerPath + "?code=a"},
		"a SAML answer is posted to":         {method: http.MethodPost, target: apps.SAMLAnswerPath, status: http.StatusMethodNotAllowed},
		"a query as long as it may be":       {method: http.MethodGet, target: apps.AuthorizePath + "?" + strings.Repeat("x", maxRequestBytes)},
		"a query over the bound":             {method: http.MethodGet, target: apps.AuthorizePath + "?" + strings.Repeat("x", maxRequestBytes+1), status: http.StatusBadRequest},
		"a SAML query larger than another's": {method: http.MethodGet, target: apps.SAMLSSOPath + "?" + strings.Repeat("x", maxRequestBytes+1)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var body io.Reader
			if tt.body != "" {
				body = strings.NewReader(tt.body)
			}
			r := httptest.NewRequest(tt.method, tt.target, body)
			if tt.media != "" {
				r.Header.Set("Content-Type", tt.media)
			}
			for range tt.signed {
				r.Header.Add("Authorization", "Basic YTpi")
			}
			status, ok := wellFormed(r, shapes[r.URL.Path])
			assert.Equal(t, tt.status, status)
			assert.Equal(t, tt.status == 0, ok)
		})
	}
}

func TestRefusedHere(t *testing.T) {
	t.Parallel()
	const sent = "what-the-app-sent"
	for name, tt := range map[string]struct {
		form   string
		status int // zero: not refused
		word   string
	}{
		"a code":                         {form: "grant_type=authorization_code&code=" + sent},
		"a renewal token":                {form: "grant_type=refresh_token&refresh_token=" + sent},
		"no grant":                       {form: "code=" + sent, status: http.StatusBadRequest, word: "invalid_request"},
		"an empty grant":                 {form: "grant_type=&code=" + sent, status: http.StatusBadRequest, word: "invalid_request"},
		"a password":                     {form: "grant_type=password&password=" + sent, status: http.StatusBadRequest, word: "unsupported_grant_type"},
		"a grant of nobody's":            {form: "grant_type=" + sent, status: http.StatusBadRequest, word: "unsupported_grant_type"},
		"an assertion":                   {form: "grant_type=authorization_code&client_assertion=" + sent, status: http.StatusUnauthorized, word: "invalid_client"},
		"the type of an assertion":       {form: "grant_type=authorization_code&client_assertion_type=" + sent, status: http.StatusUnauthorized, word: "invalid_client"},
		"an assertion that says nothing": {form: "grant_type=refresh_token&client_assertion=", status: http.StatusUnauthorized, word: "invalid_client"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := webAsk(http.MethodPost, apps.TokenPath, tt.form)
			require.NoError(t, r.ParseForm())
			w := httptest.NewRecorder()
			assert.Equal(t, tt.status != 0, refusedHere(w, r))
			if tt.status == 0 {
				assert.Empty(t, w.Body.String())
				return
			}
			assert.Equal(t, tt.status, w.Code)
			assert.Equal(t, tt.word, webWord(t, w.Body.Bytes()))
			assert.NotContains(t, w.Body.String(), sent)
		})
	}
}

// webWord reads the error code out of an answer of the protocol.
func webWord(t *testing.T, body []byte) string {
	t.Helper()
	var said struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(body, &said), string(body))
	return said.Error
}

func TestWriteProtocolError(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	writeProtocolError(w, http.StatusUnauthorized, oidc.ErrInvalidClient().WithDescription("an app is known by its secret only"))
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
	assert.JSONEq(t, `{"error":"invalid_client","error_description":"an app is known by its secret only"}`, w.Body.String())
}

func TestOIDCError(t *testing.T) {
	t.Parallel()
	const cause = "the row of alice@acme.example is locked"
	for name, tt := range map[string]struct {
		err    error
		word   string
		say    string
		status int // zero: the engine's own for the word
	}{
		"a word of the protocol": {
			err:  &apps.ProtocolError{Code: "invalid_scope", Description: "the app may not ask for that"},
			word: "invalid_scope", say: "the app may not ask for that",
		},
		"nobody is signed in": {
			err:  identity.Refuse(connect.CodeUnauthenticated, refusal.AppSessionEnded, "this code is not valid"),
			word: "invalid_grant", say: "this code is not valid",
		},
		"somebody may not": {
			err:  identity.Refuse(connect.CodePermissionDenied, refusal.AppNotOpened, "you have no access to this app"),
			word: "invalid_grant", say: "you have no access to this app",
		},
		"a request that cannot be taken": {
			err:  identity.Refuse(connect.CodeInvalidArgument, refusal.AppUnknown, "this request does not come from an app"),
			word: "invalid_request", say: "this request does not come from an app",
		},
		"nothing there": {
			err:  identity.Refuse(connect.CodeNotFound, refusal.AppRequestUnknown, "this request is over"),
			word: "invalid_request", say: "not found", status: http.StatusNotFound,
		},
		"the provider is off": {
			err:  identity.Refuse(connect.CodeFailedPrecondition, refusal.AppProviderOff, "this project opens no other apps"),
			word: "invalid_request", say: "not found", status: http.StatusNotFound,
		},
		"too many tries": {
			err:  identity.Refuse(connect.CodeResourceExhausted, refusal.AppSecretTries, "try again in a minute"),
			word: "temporarily_unavailable", say: "try again in a minute", status: http.StatusTooManyRequests,
		},
		"not now": {
			err:  identity.Refuse(connect.CodeUnavailable, refusal.SAMLKeyUnavailable, "try again later"),
			word: "temporarily_unavailable", say: "try again later", status: http.StatusServiceUnavailable,
		},
		"a refusal of a kind that no address here gives": {
			err:  identity.Refuse(connect.CodeInternal, refusal.AppUnknown, cause),
			word: "server_error",
		},
		"a fault": {err: errors.New(cause), word: "server_error"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			said := oidcError(tt.err)
			assert.NotContains(t, said.Error(), cause)
			var protocol *oidc.Error
			require.ErrorAs(t, said, &protocol)
			assert.Equal(t, tt.word, string(protocol.ErrorType))
			assert.Equal(t, tt.say, protocol.Description)

			w := httptest.NewRecorder()
			op.WriteError(w, webAsk(http.MethodPost, apps.TokenPath, ""), said, nil)
			assert.Equal(t, tt.word, webWord(t, w.Body.Bytes()))
			if tt.status != 0 {
				assert.Equal(t, tt.status, w.Code)
			}
		})
	}
}

func TestChallenge(t *testing.T) {
	t.Parallel()
	const says = `Basic realm="oidc"`
	for name, tt := range map[string]struct {
		answer func(http.ResponseWriter)
		has    string
	}{
		"401":                                {func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) }, says},
		"200":                                {func(w http.ResponseWriter) { w.WriteHeader(http.StatusOK) }, ""},
		"400":                                {func(w http.ResponseWriter) { w.WriteHeader(http.StatusBadRequest) }, ""},
		"an answer written without a status": {func(w http.ResponseWriter) { _, _ = w.Write([]byte("{}")) }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := httptest.NewRecorder()
			tt.answer(challenge{ResponseWriter: w, says: says})
			assert.Equal(t, tt.has, w.Header().Get("WWW-Authenticate"))
		})
	}
}
