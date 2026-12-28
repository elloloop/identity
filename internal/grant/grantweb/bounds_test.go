package grantweb

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant"
)

// webBounded is Bounds before a handler that answers a request which came through with a page.
func webBounded() http.Handler {
	return Bounds(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusTeapot)
	}))
}

// webTaken is the status of a request whose method an address takes, or takes not.
func webTaken(taken bool) int {
	if taken {
		return http.StatusTeapot
	}
	return http.StatusMethodNotAllowed
}

// webGuarded says that an answer has every header that keeps it out of caches and frames.
func webGuarded(t *testing.T, h http.Header, name string) {
	t.Helper()
	assert.Equal(t, "no-store", h.Get("Cache-Control"), name)
	assert.Equal(t, "no-cache", h.Get("Pragma"), name)
	assert.Equal(t, "DENY", h.Get("X-Frame-Options"), name)
	assert.Equal(t, "nosniff", h.Get("X-Content-Type-Options"), name)
	assert.Equal(t, "no-referrer", h.Get("Referrer-Policy"), name)
	assert.Equal(t, "default-src 'none'; frame-ancestors 'none'", h.Get("Content-Security-Policy"), name)
}

// It serves s.guess, s.log and s.link.
func TestBounds(t *testing.T) {
	t.Parallel()
	served := webBounded()

	for path, want := range shapes {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			for name, tt := range map[string]struct {
				method, body string
				status       int
			}{
				"read":             {http.MethodGet, "", webTaken(want.get)},
				"posted":           {http.MethodPost, "a=1", webTaken(want.post)},
				"asked for a head": {http.MethodHead, "", http.StatusMethodNotAllowed},
				"put":              {http.MethodPut, "a=1", http.StatusMethodNotAllowed},
				"deleted":          {http.MethodDelete, "", http.StatusMethodNotAllowed},
			} {
				r := webAsk(tt.method, path, tt.body)
				if tt.body != "" && want.media != "" {
					r.Header.Set("Content-Type", want.media)
				}
				w := webDone(served, r)
				assert.Equal(t, tt.status, w.Code, name)
				webGuarded(t, w.Header(), name)
				if tt.status == http.StatusMethodNotAllowed {
					assert.Equal(t, want.allow(), w.Header().Get("Allow"), name)
				}
				if want.anyOrigin {
					assert.Equal(t, "*", w.Header().Get("Access-Control-Allow-Origin"), name)
				} else {
					assert.Empty(t, w.Header().Values("Access-Control-Allow-Origin"), name)
				}
			}
		})
	}

	const form, query = maxFormBytes, maxFormBytes
	for name, tt := range map[string]struct {
		method, target, form string
		status               int
	}{
		"a body as long as it may be":                {http.MethodPost, grant.TokenPath, "a=" + strings.Repeat("x", form-2), http.StatusTeapot},
		"a body one byte too long":                   {http.MethodPost, grant.TokenPath, "a=" + strings.Repeat("x", form-1), http.StatusRequestEntityTooLarge},
		"a query as long as it may be":               {http.MethodGet, grant.AuthorizePath + "?a=" + strings.Repeat("x", query-2), "", http.StatusTeapot},
		"a query one byte too long":                  {http.MethodGet, grant.AuthorizePath + "?a=" + strings.Repeat("x", query-1), "", http.StatusBadRequest},
		"a query that cannot be read":                {http.MethodGet, grant.AuthorizePath + "?a=%zz", "", http.StatusBadRequest},
		"a form that cannot be read":                 {http.MethodPost, grant.TokenPath, "a=%zz", http.StatusBadRequest},
		"a name twice in the query":                  {http.MethodGet, grant.AuthorizePath + "?client_id=a&client_id=b", "", http.StatusBadRequest},
		"a name twice in the form":                   {http.MethodPost, grant.TokenPath, "code=a&code=b", http.StatusBadRequest},
		"a name twice with the same value":           {http.MethodPost, grant.TokenPath, "code=a&code=a", http.StatusBadRequest},
		"a name in the query and in the form":        {http.MethodPost, grant.AuthorizePath + "?client_id=a", "client_id=b", http.StatusBadRequest},
		"a resource twice in the query":              {http.MethodGet, grant.AuthorizePath + "?resource=a&resource=b", "", http.StatusTeapot},
		"a resource twice for a token":               {http.MethodPost, grant.TokenPath, "resource=a&resource=b", http.StatusTeapot},
		"a resource twice for a code to show":        {http.MethodPost, grant.DevicePath, "resource=a&resource=b", http.StatusTeapot},
		"a resource twice where there is none":       {http.MethodPost, grant.RevokePath, "resource=a&resource=b", http.StatusBadRequest},
		"a question for a token's worth, twice over": {http.MethodPost, grant.IntrospectPath, "token=a&token=b", http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := webDone(served, webAsk(tt.method, tt.target, tt.form))
			assert.Equal(t, tt.status, w.Code)
			webGuarded(t, w.Header(), name)
			if tt.status != http.StatusTeapot && tt.method == http.MethodPost && !strings.HasPrefix(tt.target, grant.AuthorizePath) {
				assert.Equal(t, map[string]any{"error": "invalid_request"}, webRead(t, w), "a program reads the standard's word")
			}
		})
	}

	t.Run("a body whose length nobody named is cut all the same", func(t *testing.T) {
		t.Parallel()
		for status, body := range map[int]string{
			http.StatusTeapot:                "a=" + strings.Repeat("x", form-2),
			http.StatusRequestEntityTooLarge: "a=" + strings.Repeat("x", form-1),
		} {
			r := webAsk(http.MethodPost, grant.TokenPath, body)
			r.ContentLength = -1
			assert.Equal(t, status, webDone(served, r).Code)
		}
	})

	t.Run("a registration is left to be read, and no longer than it may be", func(t *testing.T) {
		t.Parallel()
		var read []byte
		var readErr error
		reads := Bounds(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { read, readErr = io.ReadAll(r.Body) }))
		for length, whole := range map[int]bool{maxRegistrationBytes: true, maxRegistrationBytes + 1: false} {
			body := strings.Repeat("x", length)
			r := webAsk(http.MethodPost, grant.RegisterPath, body)
			r.Header.Set("Content-Type", "application/json; charset=utf-8")
			reads.ServeHTTP(httptest.NewRecorder(), r)
			assert.Len(t, read, maxRegistrationBytes)
			if whole {
				require.NoError(t, readErr)
				continue
			}
			var long *http.MaxBytesError
			require.ErrorAs(t, readErr, &long)
		}
	})

	t.Run("a browser asks before a page of any origin calls", func(t *testing.T) {
		t.Parallel()
		for path, want := range shapes {
			r := webAsk(http.MethodOptions, path, "")
			r.Header.Set("Origin", "https://program.example.com")
			r.Header.Set("Access-Control-Request-Method", want.allow())
			w := webDone(served, r)
			webGuarded(t, w.Header(), path)
			if !want.anyOrigin {
				assert.Equal(t, http.StatusMethodNotAllowed, w.Code, path)
				assert.Empty(t, w.Header().Values("Access-Control-Allow-Origin"), path)
				assert.Empty(t, w.Header().Values("Access-Control-Allow-Methods"), path)
				continue
			}
			assert.Equal(t, http.StatusNoContent, w.Code, path)
			assert.Equal(t, "*", w.Header().Get("Access-Control-Allow-Origin"), path)
			assert.Equal(t, want.allow(), w.Header().Get("Access-Control-Allow-Methods"), path)
			assert.Equal(t, "Content-Type, Authorization, MCP-Protocol-Version", w.Header().Get("Access-Control-Allow-Headers"), path)
			assert.Equal(t, "86400", w.Header().Get("Access-Control-Max-Age"), path)
			assert.Empty(t, w.Header().Values("Access-Control-Allow-Credentials"), path)
		}
	})

	t.Run("an address of somebody else is untouched", func(t *testing.T) {
		t.Parallel()
		for _, path := range []string{"/", "/oauth", grant.AskPage, grant.CodePage, "/identity.v1.IdentityService/GetMe"} {
			r := webAsk(http.MethodPut, path+"?a=1&a=2", "a=%zz")
			w := webDone(served, r)
			assert.Equal(t, http.StatusTeapot, w.Code, path)
			assert.Equal(t, http.Header{"Content-Type": {"text/html"}}, w.Header(), path)
			assert.Nil(t, r.Form, "%s is read by whom it is for", path)
		}
	})
}

// It serves s.log.
func TestShapeOf(t *testing.T) {
	t.Parallel()
	for path, want := range shapes {
		got, ours := shapeOf(path)
		assert.True(t, ours, path)
		assert.Equal(t, want, got, path)
	}
	for _, path := range []string{grant.MetadataPath + "/", grant.MetadataPath + "/id", grant.MetadataPath + "/id/more"} {
		got, ours := shapeOf(path)
		assert.True(t, ours, path)
		assert.Equal(t, shapes[grant.MetadataPath], got, path)
	}
	for _, path := range []string{
		"", "/", grant.TokenPath + "/", grant.RegisterPath + "/x", grant.TokenPath + "s", grant.MetadataPath + "s",
		"/OAUTH/TOKEN", grant.AskPage, grant.CodePage,
	} {
		_, ours := shapeOf(path)
		assert.False(t, ours, path)
	}
}

// It serves s.log and s.secret.
func TestWellFormed(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		method, target, body, media string
		change                      func(*http.Request)
		status                      int
	}{
		"a form":                              {method: http.MethodPost, target: grant.TokenPath, body: "a=1", media: formType},
		"a form with a charset":               {method: http.MethodPost, target: grant.TokenPath, body: "a=1", media: formType + "; charset=UTF-8"},
		"a form in capitals":                  {method: http.MethodPost, target: grant.TokenPath, body: "a=1", media: "Application/X-WWW-Form-Urlencoded"},
		"a registration with a charset":       {method: http.MethodPost, target: grant.RegisterPath, body: "{}", media: jsonType + ";charset=utf-8"},
		"no body and no type":                 {method: http.MethodPost, target: grant.TokenPath},
		"read, with a query":                  {method: http.MethodGet, target: grant.AuthorizePath + "?state=s"},
		"a query on a POST that may have one": {method: http.MethodPost, target: grant.AuthorizePath + "?state=s", body: "a=1", media: formType},
		"one Authorization header":            {method: http.MethodPost, target: grant.TokenPath, body: "a=1", media: formType, change: func(r *http.Request) { r.Header.Add("Authorization", "Basic YTpi") }},
		"another method":                      {method: http.MethodPut, target: grant.TokenPath, body: "a=1", media: formType, status: http.StatusMethodNotAllowed},
		"JSON for a form":                     {method: http.MethodPost, target: grant.TokenPath, body: "{}", media: jsonType, status: http.StatusUnsupportedMediaType},
		"a form for JSON":                     {method: http.MethodPost, target: grant.RegisterPath, body: "a=1", media: formType, status: http.StatusUnsupportedMediaType},
		"a form of another kind":              {method: http.MethodPost, target: grant.TokenPath, body: "--x--", media: "multipart/form-data; boundary=x", status: http.StatusUnsupportedMediaType},
		"a body of no type":                   {method: http.MethodPost, target: grant.TokenPath, body: "a=1", status: http.StatusUnsupportedMediaType},
		"a type that cannot be read":          {method: http.MethodPost, target: grant.TokenPath, body: "a=1", media: "/", status: http.StatusUnsupportedMediaType},
		"two Authorization headers":           {method: http.MethodPost, target: grant.TokenPath, body: "a=1", media: formType, change: func(r *http.Request) { r.Header["Authorization"] = []string{"Basic YTpi", "Basic Yzpk"} }, status: http.StatusBadRequest},
		"a token in the query":                {method: http.MethodPost, target: grant.RevokePath + "?token=t", status: http.StatusBadRequest},
		"a client's secret in the query":      {method: http.MethodPost, target: grant.TokenPath + "?client_secret=s", body: "a=1", media: formType, status: http.StatusBadRequest},
		"a query that is too long":            {method: http.MethodGet, target: grant.AuthorizePath + "?" + strings.Repeat("x", maxFormBytes+1), status: http.StatusBadRequest},
		"a query that is too long, on a POST": {method: http.MethodPost, target: grant.AuthorizePath + "?" + strings.Repeat("x", maxFormBytes+1), status: http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := webAsk(tt.method, tt.target, tt.body)
			r.Header.Del("Content-Type")
			if tt.media != "" {
				r.Header.Set("Content-Type", tt.media)
			}
			if tt.change != nil {
				tt.change(r)
			}
			want, ours := shapeOf(r.URL.Path)
			require.True(t, ours)
			status, ok := wellFormed(r, want)
			assert.Equal(t, tt.status, status)
			assert.Equal(t, tt.status == 0, ok)
		})
	}
}
