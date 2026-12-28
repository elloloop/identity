package middleware

import "net/http"

// strictTransport tells a browser to come back by TLS alone, for two years. The names under this one are not in it, as
// they may be another service's.
const strictTransport = "max-age=63072000"

// AnswerHeaders puts on every answer what a browser must know of it: come back by TLS alone, show it in no other page,
// tell no other server that you were here, and do not guess what it is.
//
// They are there before the handler runs, so a page that needs something else says so and wins, as the page of the
// console does that sends its origin on. A server before this one that already ends TLS may send them too: they agree.
func AnswerHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", strictTransport)
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}
