package app

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/apps"
)

func TestHeadersOnEveryAnswer(t *testing.T) {
	t.Parallel()
	server := routesServe(t, newStartServer(t, routesEverything(t)), nil)
	server.mux.HandleFunc("GET /broken", func(http.ResponseWriter, *http.Request) { panic("a mistake in a page") })
	// A page that a site of Acme may show inside one of its own, and that says so.
	const framed = "default-src 'self'; frame-ancestors https://acme.example"
	server.mux.HandleFunc("GET /framed", func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Del("X-Frame-Options")
		h.Set("Content-Security-Policy", framed)
		h.Set("Referrer-Policy", "origin")
	})

	t.Run("each address", func(t *testing.T) {
		t.Parallel()
		asks := map[string]int{ // Those that are no page of an area, with what they answer.
			"GET /":                       http.StatusOK,
			"GET /livez":                  http.StatusOK,
			"GET /readyz":                 http.StatusOK,
			"GET " + apps.KeysPath:        http.StatusOK,
			"GET /nothing-of-the-kind":    http.StatusNotFound,
			"PUT " + apps.TokenPath:       http.StatusMethodNotAllowed,
			"GET " + apps.UserInfoPath:    http.StatusUnauthorized,
			"POST " + routesCall + "Nope": http.StatusNotFound,
			"GET /broken":                 http.StatusInternalServerError,
		}
		for ask, status := range asks {
			assert.Equal(t, status, routesAsk(server, ask).Code, ask)
		}
		for _, one := range routesNamed {
			asks[one.ask] = 0
		}
		for ask := range asks {
			h := routesAsk(server, ask).Header()
			assert.Equal(t, []string{"max-age=63072000"}, h.Values("Strict-Transport-Security"), ask)
			assert.Equal(t, []string{"nosniff"}, h.Values("X-Content-Type-Options"), ask)
			assert.Equal(t, []string{"DENY"}, h.Values("X-Frame-Options"), ask)
			if policies := h.Values("Content-Security-Policy"); assert.Len(t, policies, 1, ask) {
				assert.Contains(t, policies[0], "frame-ancestors 'none'", ask)
			}
			if tells := h.Values("Referrer-Policy"); assert.Len(t, tells, 1, ask) {
				assert.Contains(t, []string{"no-referrer", "strict-origin"}, tells[0], ask)
			}
		}
	})

	t.Run("what a page says itself", func(t *testing.T) {
		t.Parallel()
		shown := routesAsk(server, "GET /framed").Header()
		assert.Equal(t, []string{framed}, shown.Values("Content-Security-Policy"))
		assert.Equal(t, []string{"origin"}, shown.Values("Referrer-Policy"))
		assert.Empty(t, shown.Values("X-Frame-Options"), "it would shut out the site the policy lets in")
		assert.Equal(t, []string{"max-age=63072000"}, shown.Values("Strict-Transport-Security"))
		assert.Equal(t, []string{"nosniff"}, shown.Values("X-Content-Type-Options"))

		document := routesAsk(server, "GET "+apps.SAMLMetaPath).Header()
		assert.Equal(t, []string{"default-src 'none'; frame-ancestors 'none'"}, document.Values("Content-Security-Policy"))
		assert.Equal(t, []string{"public, max-age=300"}, document.Values("Cache-Control"), "it says the same to everybody")
	})
}
