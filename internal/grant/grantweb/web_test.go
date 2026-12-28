package grantweb

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// webNetwork is where the host read that a request came from, and webProject whose it is.
const (
	webNetwork = "192.0.2.7"
	webProject = "acme"
)

// webCall is one call that reached the made-up service.
type webCall struct {
	Name string
	Who  grant.Credentials
	Ask  grant.Ask
	// Sent are the other parameters, in their order.
	Sent      []string
	Resources []string
}

// webPrograms is a made-up service: it answers what the test says, and keeps what reached it.
type webPrograms struct {
	says   map[string]any
	to     string
	codes  grant.Codes
	tokens grant.Tokens
	kept   grant.Registered
	worth  grant.Worth
	err    error

	calls []webCall
}

var _ Programs = (*webPrograms)(nil)

func (p *webPrograms) Metadata(context.Context) (map[string]any, error) { return p.says, p.err }

func (p *webPrograms) Authorize(_ context.Context, ask grant.Ask) (string, error) {
	p.calls = append(p.calls, webCall{Name: "Authorize", Ask: ask})
	return p.to, p.err
}

func (p *webPrograms) AskByCode(_ context.Context, ask grant.Ask, c grant.Credentials) (grant.Codes, error) {
	p.calls = append(p.calls, webCall{Name: "AskByCode", Who: c, Ask: ask})
	return p.codes, p.err
}

func (p *webPrograms) Poll(_ context.Context, c grant.Credentials, code string) (grant.Tokens, error) {
	p.calls = append(p.calls, webCall{Name: "Poll", Who: c, Sent: []string{code}})
	return p.tokens, p.err
}

func (p *webPrograms) Trade(_ context.Context, c grant.Credentials, code, redirect, verifier string, resources []string) (grant.Tokens, error) {
	p.calls = append(p.calls, webCall{Name: "Trade", Who: c, Sent: []string{code, redirect, verifier}, Resources: resources})
	return p.tokens, p.err
}

func (p *webPrograms) Renew(_ context.Context, c grant.Credentials, refresh, scope string, resources []string) (grant.Tokens, error) {
	p.calls = append(p.calls, webCall{Name: "Renew", Who: c, Sent: []string{refresh, scope}, Resources: resources})
	return p.tokens, p.err
}

func (p *webPrograms) Revoke(_ context.Context, c grant.Credentials, token string) error {
	p.calls = append(p.calls, webCall{Name: "Revoke", Who: c, Sent: []string{token}})
	return p.err
}

func (p *webPrograms) Register(_ context.Context, body []byte, network string) (grant.Registered, error) {
	p.calls = append(p.calls, webCall{Name: "Register", Sent: []string{string(body), network}})
	return p.kept, p.err
}

func (p *webPrograms) Introspect(_ context.Context, serviceID, secret, token, clientAddress string) (grant.Worth, error) {
	p.calls = append(p.calls, webCall{Name: "Introspect", Sent: []string{serviceID, secret, token, clientAddress}})
	return p.worth, p.err
}

// webPages is a page that says that something is wrong.
type webPages struct{}

const webPage = "<!doctype html><title>This does not work</title>"

func (webPages) Problem(w http.ResponseWriter, _ *http.Request, _ error) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, webPage)
}

// webServed is every address over a service, behind Bounds, and the lines that are written.
func webServed(programs Programs) (http.Handler, *observer.ObservedLogs) {
	core, lines := observer.New(zapcore.DebugLevel)
	mux := http.NewServeMux()
	New(programs, webPages{}, zap.New(core)).Mount(mux)
	return Bounds(mux), lines
}

// webAsk builds a request as it comes from the host, with a form in its body, or none where form is empty.
func webAsk(method, target, form string) *http.Request {
	var body io.Reader
	if form != "" {
		body = strings.NewReader(form)
	}
	r := httptest.NewRequest(method, target, body)
	if form != "" {
		r.Header.Set("Content-Type", formType)
	}
	ctx := identity.WithProject(r.Context(), identity.Project{ID: webProject})
	return r.WithContext(identity.WithCaller(ctx, identity.Caller{Network: webNetwork}))
}

// webForm writes names and values as a form, a name as often as it is given.
func webForm(pairs ...string) string {
	form := url.Values{}
	for pair := range slices.Chunk(pairs, 2) {
		form.Add(pair[0], pair[1])
	}
	return form.Encode()
}

// webDone serves a request and returns the answer.
func webDone(served http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	served.ServeHTTP(w, r)
	return w
}

// webRead reads an answer as JSON, whatever is in it.
func webRead(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
	var says map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &says), w.Body.String())
	return says
}

// webLines writes every line out, so that a test can look for what may be in none.
func webLines(t *testing.T, lines *observer.ObservedLogs) string {
	t.Helper()
	var all strings.Builder
	writes := zapcore.NewJSONEncoder(zapcore.EncoderConfig{MessageKey: "message"})
	for _, line := range lines.All() {
		written, err := writes.EncodeEntry(line.Entry, line.Context)
		require.NoError(t, err)
		all.Write(written.Bytes())
	}
	return all.String()
}

// It serves uc.kept and s.log.
func TestMetadata(t *testing.T) {
	t.Parallel()
	atRoot := map[string]any{"issuer": "https://id.example.com", "token_endpoint": "https://id.example.com/oauth/token"}
	atPath := map[string]any{"issuer": "https://example.com/id/"}

	for name, tt := range map[string]struct {
		says   map[string]any
		target string
		status int
	}{
		"at the root":                              {atRoot, grant.MetadataPath, http.StatusOK},
		"a path, where the issuer has none":        {atRoot, grant.MetadataPath + "/id", http.StatusNotFound},
		"a slash, where the issuer has no path":    {atRoot, grant.MetadataPath + "/", http.StatusNotFound},
		"at the root, where the issuer has a path": {atPath, grant.MetadataPath, http.StatusOK},
		"at the issuer's path":                     {atPath, grant.MetadataPath + "/id", http.StatusOK},
		"at another path":                          {atPath, grant.MetadataPath + "/other", http.StatusNotFound},
		"below the issuer's path":                  {atPath, grant.MetadataPath + "/id/more", http.StatusNotFound},
		"off":                                      {nil, grant.MetadataPath, http.StatusNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			served, lines := webServed(&webPrograms{says: tt.says})
			w := webDone(served, webAsk(http.MethodGet, tt.target, ""))
			require.Equal(t, tt.status, w.Code)
			assert.Equal(t, "*", w.Header().Get("Access-Control-Allow-Origin"), "any origin may read it")
			assert.Zero(t, lines.Len())
			if tt.status != http.StatusOK {
				assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
				return
			}
			assert.Equal(t, tt.says, webRead(t, w))
			assert.Equal(t, "public, max-age=300", w.Header().Get("Cache-Control"))
			assert.Empty(t, w.Header().Values("Pragma"))
		})
	}

	for name, programs := range map[string]*webPrograms{
		"a fault":                          {err: errors.New("the database at 10.0.0.4 is away")},
		"a document with no issuer":        {says: map[string]any{"token_endpoint": "x"}},
		"an issuer that cannot be read":    {says: map[string]any{"issuer": "https://id.example.com/%zz"}},
		"a document that is no JSON value": {says: map[string]any{"issuer": "https://id.example.com", "made": func() {}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			served, lines := webServed(programs)
			w := webDone(served, webAsk(http.MethodGet, grant.MetadataPath, ""))
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.Equal(t, map[string]any{"error": "server_error"}, webRead(t, w), "with nothing of the cause")
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"), "nobody keeps a fault")
			assert.Equal(t, 1, lines.FilterLevelExact(zapcore.ErrorLevel).Len())
		})
	}
}

// It serves uc.kept and s.link.
func TestAuthorize(t *testing.T) {
	t.Parallel()
	const page = "https://id.example.com/oauth/consent?request_id=r1"
	asked := webForm("response_type", "code", "client_id", "https://editor.example.com/client.json",
		"redirect_uri", "http://127.0.0.1:4711/back", "scope", "notes:read offline_access", "state", "s+t/a=t e",
		"code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method", "S256",
		"resource", "https://notes.example.com/mcp", "resource", "https://mail.example.com/mcp",
		"login_hint", "alice@acme.example", "prompt", "none", "nobody_knows", "this-one")
	want := grant.Ask{
		ResponseType: "code", ClientID: "https://editor.example.com/client.json", RedirectURI: "http://127.0.0.1:4711/back",
		Scope: "notes:read offline_access", State: "s+t/a=t e", Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		Method: "S256", Resources: []string{"https://notes.example.com/mcp", "https://mail.example.com/mcp"},
		Network: webNetwork,
	}

	for name, r := range map[string]*http.Request{
		"by GET":  webAsk(http.MethodGet, grant.AuthorizePath+"?"+asked, ""),
		"by POST": webAsk(http.MethodPost, grant.AuthorizePath, asked),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := &webPrograms{to: page}
			served, lines := webServed(programs)
			w := webDone(served, r)
			assert.Equal(t, http.StatusSeeOther, w.Code)
			assert.Equal(t, page, w.Header().Get("Location"))
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			assert.Empty(t, w.Body.String())
			assert.Equal(t, []webCall{{Name: "Authorize", Ask: want}}, programs.calls, "and nothing that has no name here")
			assert.Zero(t, lines.Len())
		})
	}

	t.Run("an address of another scheme is handed on as it is", func(t *testing.T) {
		t.Parallel()
		served, _ := webServed(&webPrograms{to: "com.example.editor:/back?code=c&state=s"})
		w := webDone(served, webAsk(http.MethodGet, grant.AuthorizePath+"?"+asked, ""))
		assert.Equal(t, "com.example.editor:/back?code=c&state=s", w.Header().Get("Location"))
	})

	t.Run("a refusal is a page", func(t *testing.T) {
		t.Parallel()
		served, lines := webServed(&webPrograms{
			err: identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramRedirectInvalid, "Not that address."),
		})
		w := webDone(served, webAsk(http.MethodGet, grant.AuthorizePath+"?"+asked, ""))
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, webPage, w.Body.String())
		assert.Empty(t, w.Header().Values("Location"), "no browser is sent to an address nobody checked")
		assert.Empty(t, w.Header().Values("Access-Control-Allow-Origin"), "no web page may read it")

		require.Equal(t, 1, lines.Len())
		assert.Equal(t, string(refusal.ProgramRedirectInvalid), lines.All()[0].ContextMap()["reason"])
		written := webLines(t, lines)
		for _, never := range []string{"alice@acme.example", "this-one", "s+t/a", "4711", "E9Mel"} {
			assert.NotContains(t, written, never)
		}
	})

	t.Run("a fault is a page, which writes it down", func(t *testing.T) {
		t.Parallel()
		served, lines := webServed(&webPrograms{err: errors.New("the database is away")})
		w := webDone(served, webAsk(http.MethodGet, grant.AuthorizePath+"?"+asked, ""))
		assert.Equal(t, webPage, w.Body.String())
		assert.Empty(t, w.Header().Values("Location"))
		assert.Zero(t, lines.Len())
	})
}
