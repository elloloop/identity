package grantweb

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// webRegistering builds a request of a program that registers itself.
func webRegistering(body string) *http.Request {
	r := webAsk(http.MethodPost, grant.RegisterPath, body)
	r.Header.Set("Content-Type", jsonType)
	return r
}

// It serves uc.kept.
func TestRegister(t *testing.T) {
	t.Parallel()
	const says = `{"client_name":"Editor","redirect_uris":["http://127.0.0.1/back"],"client_secret":"s3cret"}`
	kept := grant.Registered{
		ClientID: "reg_1", Name: "Editor", RedirectURIs: []string{"http://127.0.0.1/back"}, AtMs: 1_700_000_000_999,
	}

	t.Run("a good one", func(t *testing.T) {
		t.Parallel()
		programs := &webPrograms{kept: kept}
		served, lines := webServed(programs)
		w := webDone(served, webRegistering(says))
		assert.Equal(t, http.StatusCreated, w.Code)
		assert.JSONEq(t, `{"client_id":"reg_1","client_id_issued_at":1700000000,"client_name":"Editor",
			"redirect_uris":["http://127.0.0.1/back"],"grant_types":["authorization_code","refresh_token"],
			"response_types":["code"],"token_endpoint_auth_method":"none"}`, w.Body.String())
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		assert.Equal(t, "*", w.Header().Get("Access-Control-Allow-Origin"))
		assert.Equal(t, []webCall{{Name: "Register", Sent: []string{says, webNetwork}}}, programs.calls,
			"every byte of it, and the network the host read")
		assert.Zero(t, lines.Len())
	})

	for name, tt := range map[string]struct {
		err    error
		status int
		word   string
		again  string
	}{
		"an address no answer goes to": {
			identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramRedirectInvalid, "Not there."),
			http.StatusBadRequest, "invalid_redirect_uri", "",
		},
		"what cannot be read": {
			identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramRegistrationInvalid, "Not there."),
			http.StatusBadRequest, "invalid_client_metadata", "",
		},
		"off": {
			identity.Refuse(connect.CodePermissionDenied, refusal.ProgramRegistrationOff, "Not there."),
			http.StatusForbidden, "access_denied", "",
		},
		"too many": {
			identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramRegistrationsTooMany, "Not there."),
			http.StatusTooManyRequests, "temporarily_unavailable", "60",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			served, lines := webServed(&webPrograms{err: tt.err})
			w := webDone(served, webRegistering(says))
			assert.Equal(t, tt.status, w.Code)
			assert.Equal(t, map[string]any{"error": tt.word, "error_description": "Not there."}, webRead(t, w))
			assert.Equal(t, tt.again, w.Header().Get("Retry-After"))
			assert.Equal(t, 1, lines.Len())
			assert.NotContains(t, webLines(t, lines), "s3cret")
		})
	}

	t.Run("a fault", func(t *testing.T) {
		t.Parallel()
		served, _ := webServed(&webPrograms{err: errors.New("the database is away")})
		w := webDone(served, webRegistering(says))
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.Equal(t, map[string]any{"error": "server_error"}, webRead(t, w))
	})

	t.Run("one byte too long", func(t *testing.T) {
		t.Parallel()
		programs := &webPrograms{kept: kept}
		served, lines := webServed(programs)
		w := webDone(served, webRegistering(strings.Repeat(" ", maxRegistrationBytes+1)))
		assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
		assert.Equal(t, "invalid_client_metadata", webRead(t, w)["error"])
		assert.Empty(t, programs.calls)
		assert.Equal(t, 1, lines.Len())
	})

	t.Run("one that breaks off", func(t *testing.T) {
		t.Parallel()
		programs := &webPrograms{kept: kept}
		s, _ := webWeb()
		s.programs = programs
		r := webRegistering(says)
		r.Body = io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))
		w := httptest.NewRecorder()
		s.register(w, r)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, "invalid_client_metadata", webRead(t, w)["error"])
		assert.Empty(t, programs.calls, "half a registration is none")
	})
}

// It serves uc.kept.
func TestToldBack(t *testing.T) {
	t.Parallel()
	kept := grant.Registered{ClientID: "reg_1", Name: "Editor", RedirectURIs: []string{"com.example.editor:/back"}, AtMs: 1_700_000_000_000}
	want := registered{
		ClientID: "reg_1", IssuedAt: 1_700_000_000, Name: "Editor", RedirectURIs: []string{"com.example.editor:/back"},
		GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, AuthMethod: "none",
	}
	assert.Equal(t, want, toldBack(kept))

	kept.ShowsCodes = true
	want.GrantTypes = []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"}
	assert.Equal(t, want, toldBack(kept))

	s, _ := webWeb()
	w := httptest.NewRecorder()
	s.writeJSON(w, http.StatusCreated, toldBack(kept))
	says := webRead(t, w)
	require.Len(t, says, 7)
	for _, never := range []string{"client_secret", "client_secret_expires_at", "registration_access_token", "registration_client_uri"} {
		assert.NotContains(t, says, never)
	}
}
