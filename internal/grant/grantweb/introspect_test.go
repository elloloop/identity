package grantweb

import (
	"errors"
	"net/http"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// It serves s.appask and uc.agents.
func TestIntrospect(t *testing.T) {
	t.Parallel()
	good := grant.Worth{
		Active: true, Issuer: "https://id.example.com", Subject: "u1", Audience: "https://notes.example.com/mcp",
		ClientID: "app1", Act: map[string]string{"sub": "app1"}, Scope: "notes:read", Tenant: "t1", IssuedAt: 1_700_000_000,
		ExpiresAt: 1_700_000_300, CacheSeconds: 10,
	}

	for name, tt := range map[string]struct {
		form  string
		worth grant.Worth
		sent  []string
		says  string
	}{
		"good": {
			form: "token=t0ken&client_address=198.51.100.4", worth: good, sent: []string{"svc1", "s3cret", "t0ken", "198.51.100.4"},
			says: `{"active":true,"iss":"https://id.example.com","sub":"u1","aud":"https://notes.example.com/mcp","client_id":"app1",
				"act":{"sub":"app1"},"scope":"notes:read","tenant":"t1","iat":1700000000,"exp":1700000300,"cache_seconds":10}`,
		},
		"with who it is": {
			form: "token=t0ken", sent: []string{"svc1", "s3cret", "t0ken", ""},
			worth: grant.Worth{Active: true, Subject: "u1", Email: "alice@example.com", EmailVerified: true, Name: "Alice"},
			says:  `{"active":true,"sub":"u1","email":"alice@example.com","email_verified":true,"name":"Alice"}`,
		},
		"worth nothing has one field": {
			form: "token=t0ken&client_address=2001:db8::4", sent: []string{"svc1", "s3cret", "t0ken", "2001:db8::4"},
			says: `{"active":false}`,
		},
		"with no address": {form: "token=t0ken", sent: []string{"svc1", "s3cret", "t0ken", ""}, says: `{"active":false}`},
		"a header and a form that says the same of who asks": {
			form: "token=t0ken&client_id=svc1&token_type_hint=access_token", sent: []string{"svc1", "s3cret", "t0ken", ""},
			says: `{"active":false}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := &webPrograms{worth: tt.worth}
			served, lines := webServed(programs)
			r := webAsk(http.MethodPost, grant.IntrospectPath, tt.form)
			r.Header.Set("Authorization", webBasic("svc1", "s3cret"))
			w := webDone(served, r)
			assert.Equal(t, http.StatusOK, w.Code)
			assert.JSONEq(t, tt.says, w.Body.String())
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			assert.Empty(t, w.Header().Values("Access-Control-Allow-Origin"), "no web page may read it")
			assert.Equal(t, []webCall{{Name: "Introspect", Sent: tt.sent}}, programs.calls)
			assert.Zero(t, lines.Len())
		})
	}

	wrongSecret := identity.Refuse(connect.CodeUnauthenticated, refusal.ServiceSecretWrong, "no such service, or not its secret")
	for name, tt := range map[string]struct {
		header, form string
		err          error
		status       int
		word         string
		calls        int
	}{
		"a wrong secret":                    {webBasic("svc1", "s3cret"), "token=t0ken", wrongSecret, http.StatusUnauthorized, "invalid_client", 1},
		"no secret":                         {"", "token=t0ken", nil, http.StatusUnauthorized, "invalid_client", 0},
		"a secret in the form":              {"", "token=t0ken&client_id=svc1&client_secret=s3cret", nil, http.StatusUnauthorized, "invalid_client", 0},
		"a token for a secret":              {"Bearer s3cret", "token=t0ken", nil, http.StatusUnauthorized, "invalid_client", 0},
		"a header that cannot be read":      {"Basic s3cret!", "token=t0ken", nil, http.StatusUnauthorized, "invalid_client", 0},
		"no token":                          {webBasic("svc1", "s3cret"), "client_address=198.51.100.4", nil, http.StatusBadRequest, "invalid_request", 0},
		"an address with a port":            {webBasic("svc1", "s3cret"), "token=t0ken&client_address=198.51.100.4:443", nil, http.StatusBadRequest, "invalid_request", 0},
		"a name for an address":             {webBasic("svc1", "s3cret"), "token=t0ken&client_address=host.example.com", nil, http.StatusBadRequest, "invalid_request", 0},
		"several addresses, as in a header": {webBasic("svc1", "s3cret"), "token=t0ken&client_address=198.51.100.4,%20192.0.2.1", nil, http.StatusBadRequest, "invalid_request", 0},
		"asked too often": {
			webBasic("svc1", "s3cret"), "token=t0ken",
			identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramsAskTooOften, "Wait."), http.StatusTooManyRequests, "temporarily_unavailable", 1,
		},
		"a fault": {webBasic("svc1", "s3cret"), "token=t0ken", errors.New("the database is away"), http.StatusInternalServerError, "server_error", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := &webPrograms{err: tt.err}
			served, lines := webServed(programs)
			r := webAsk(http.MethodPost, grant.IntrospectPath, tt.form)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			w := webDone(served, r)
			assert.Equal(t, tt.status, w.Code)
			says := webRead(t, w)
			assert.Equal(t, tt.word, says["error"])
			assert.NotContains(t, says, "active", "a service would turn everybody away")
			if tt.status == http.StatusUnauthorized {
				assert.Equal(t, `Basic realm="oauth"`, w.Header().Get("WWW-Authenticate"))
			} else {
				assert.Empty(t, w.Header().Values("WWW-Authenticate"))
			}
			assert.Len(t, programs.calls, tt.calls)
			require.Equal(t, 1, lines.Len())
			for _, never := range []string{"t0ken", "s3cret"} {
				assert.NotContains(t, webLines(t, lines), never)
				assert.NotContains(t, w.Body.String(), never)
			}
		})
	}
}

// It serves uc.agents.
func TestAddressOrNone(t *testing.T) {
	t.Parallel()
	for address, want := range map[string]bool{
		"": true, "198.51.100.4": true, "2001:db8::4": true, "::ffff:198.51.100.4": true,
		"198.51.100.4:443": false, "[2001:db8::4]": false, "198.51.100.0/24": false, "host.example.com": false, " ": false,
	} {
		assert.Equal(t, want, addressOrNone(address), "%q", address)
	}
}
