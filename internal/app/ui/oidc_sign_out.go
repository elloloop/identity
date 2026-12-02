package ui

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"

	"github.com/elloloop/identity/internal/service"
)

//go:embed oidc_assets/sign_out_confirm.html
var oidcSignOutFS embed.FS

var oidcSignOutTemplate = template.Must(template.ParseFS(oidcSignOutFS, "oidc_assets/sign_out_confirm.html"))

type oidcSignOutPage struct {
	Action       string
	Confirmation service.OIDCEndSessionConfirmation
}

// WriteOIDCSignOutConfirmation answers an RP-Initiated Logout the human must
// confirm with a page whose one form posts the confirmation ticket back to
// action, on this origin. The page runs no script, submits only to its own
// origin and cannot be framed, so no other site can submit it for the human.
func WriteOIDCSignOutConfirmation(w http.ResponseWriter, action string, confirmation service.OIDCEndSessionConfirmation) {
	var body bytes.Buffer
	if err := oidcSignOutTemplate.Execute(&body, oidcSignOutPage{Action: action, Confirmation: confirmation}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(body.Bytes())
}
