package appweb

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// webProblems keeps the errors a person was told of.
type webProblems struct {
	Pages
	told []error
}

func (p *webProblems) Problem(w http.ResponseWriter, _ *http.Request, err error) {
	p.told = append(p.told, err)
	w.WriteHeader(http.StatusTeapot)
}

func TestAsk(t *testing.T) {
	t.Parallel()
	refused := identity.Refuse(connect.CodeInvalidArgument, refusal.AppUnknown, "this request does not come from an app")
	for name, tt := range map[string]struct {
		engine func(w http.ResponseWriter, a *asked)
		status int
		told   error
		body   string
	}{
		"a redirect goes through": {
			engine: func(w http.ResponseWriter, _ *asked) { w.WriteHeader(http.StatusFound) },
			status: http.StatusFound,
		},
		"an answer without a status goes through": {
			engine: func(w http.ResponseWriter, _ *asked) { _, _ = w.Write([]byte("here")) },
			status: http.StatusOK, body: "here",
		},
		"why it is not taken is told": {
			engine: func(w http.ResponseWriter, a *asked) {
				a.err = refused
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
			},
			status: http.StatusTeapot, told: refused,
		},
		"a refusal of the engine's own is a fault": {
			engine: func(w http.ResponseWriter, _ *asked) { w.WriteHeader(http.StatusBadRequest) },
			status: http.StatusTeapot, told: errRefusedByEngine,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pages := &webProblems{}
			engine := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				a, ok := askedIn(r.Context())
				assert.True(t, ok)
				assert.Equal(t, "S256", a.sent.Get("code_challenge_method"))
				assert.Len(t, r.Form, 2, "the engine is given nothing it could refuse")
				assert.Equal(t, "app-1", r.Form.Get("client_id"))
				tt.engine(w, a)
			})
			r := webAsk(http.MethodGet, apps.AuthorizePath+"?client_id=app-1&redirect_uri=x&code_challenge_method=S256", "")
			require.NoError(t, r.ParseForm())
			w := httptest.NewRecorder()
			New(nil, pages, nil).ask(engine, w, r)

			assert.Equal(t, tt.status, w.Code)
			assert.Equal(t, tt.body, w.Body.String())
			assert.Equal(t, "S256", r.Form.Get("code_challenge_method"), "the caller's request is as it was")
			if tt.told == nil {
				assert.Empty(t, pages.told)
				return
			}
			require.Len(t, pages.told, 1)
			assert.ErrorIs(t, pages.told[0], tt.told)
		})
	}
	_, ok := askedIn(t.Context())
	assert.False(t, ok)
}

func TestInFrame(t *testing.T) {
	t.Parallel()
	for into, framed := range map[string]bool{"iframe": true, "frame": true, "document": false, "empty": false, "": false} {
		r := webAsk(http.MethodGet, apps.AuthorizePath, "")
		r.Header.Set("Sec-Fetch-Dest", into)
		assert.Equal(t, framed, inFrame(r), into)
	}
}
