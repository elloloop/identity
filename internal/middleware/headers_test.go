package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAnswerHeaders(t *testing.T) {
	t.Parallel()
	ours := map[string]string{
		"Strict-Transport-Security": "max-age=63072000",
		"X-Frame-Options":           "DENY",
		"Content-Security-Policy":   "frame-ancestors 'none'",
		"Referrer-Policy":           "no-referrer",
		"X-Content-Type-Options":    "nosniff",
	}
	for name, c := range map[string]struct {
		handler http.HandlerFunc
		status  int
		differ  map[string]string // What the handler says of itself.
	}{
		"a page": {
			handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("a page")) },
			status:  http.StatusOK,
		},
		"an answer with nothing in it": {
			handler: func(http.ResponseWriter, *http.Request) {},
			status:  http.StatusOK,
		},
		"a refusal": {
			handler: func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) },
			status:  http.StatusForbidden,
		},
		"a page not found": {handler: http.NotFound, status: http.StatusNotFound},
		"a page that says it for itself": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Referrer-Policy", "origin")
				w.Header().Set("Content-Security-Policy", "frame-ancestors https://app.example.com")
				w.Header().Del("X-Frame-Options")
				_, _ = w.Write([]byte("a page"))
			},
			status: http.StatusOK,
			differ: map[string]string{
				"Referrer-Policy":         "origin",
				"Content-Security-Policy": "frame-ancestors https://app.example.com",
				"X-Frame-Options":         "",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			answer := httptest.NewRecorder()
			AnswerHeaders(c.handler).ServeHTTP(answer, httptest.NewRequest(http.MethodGet, "/", nil))
			assert.Equal(t, c.status, answer.Code)
			for header, want := range ours {
				if own, says := c.differ[header]; says {
					want = own
				}
				assert.Equal(t, want, answer.Header().Get(header), header)
				assert.LessOrEqual(t, len(answer.Header().Values(header)), 1, "%s is there twice", header)
			}
		})
	}
}
