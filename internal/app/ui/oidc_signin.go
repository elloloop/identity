package ui

import (
	"embed"
	"net/http"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

//go:embed oidc_assets/signin.html oidc_assets/signed_out.html
var oidcFS embed.FS

// OIDCSignInHandler serves the page an OpenID Connect authorization request
// lands on (ADR-0026). It signs the human in in page memory, shows the
// application and the scopes it asks for when consent is needed, and hands
// back the redirect the server builds. It holds no session of its own: every
// call it makes is a project-scoped RPC that checks the human's session.
func OIDCSignInHandler(cfg *config.Config, options OptionsSource, returnAllow service.ReturnAllowlist) http.Handler {
	page, err := oidcFS.ReadFile("oidc_assets/signin.html")
	if err != nil {
		panic(err)
	}
	return hostedSignInPage(cfg, options, returnAllow, hostedSignInPageSpec{
		page: page, placeholder: "<!--IDENTITY_OIDC_CONFIG-->", configID: "oidc-config", path: service.OIDCSignInPagePath,
	})
}

// OIDCSignedOutHandler serves the page an RP-initiated logout lands on when
// it has no registered place to return to. It runs no script.
func OIDCSignedOutHandler() http.Handler {
	page, err := oidcFS.ReadFile("oidc_assets/signed_out.html")
	if err != nil {
		panic(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	})
}
