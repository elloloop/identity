package appweb

import (
	"net/http"
	"time"
)

// remember gives a browser a secret that ties what comes next to it. No script and no other host can read it.
func remember(w http.ResponseWriter, name, secret string, lasts time.Duration, site http.SameSite) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: it is Secure and HttpOnly, and each page says how far it goes.
		Name: name, Value: secret, MaxAge: int(lasts.Seconds()),
		Path: "/", Secure: true, HttpOnly: true, SameSite: site,
	})
}

// remembered returns the secret a browser was given, or none.
func remembered(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// forget takes a secret away from a browser.
func forget(w http.ResponseWriter, name string, site http.SameSite) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: it is Secure and HttpOnly, and goes as far as the one it takes away.
		Name: name, MaxAge: -1,
		Path: "/", Secure: true, HttpOnly: true, SameSite: site,
	})
}
