package ui

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/elloloop/identity/internal/service"

	"github.com/elloloop/identity/internal/config"
)

//go:generate pnpm --dir ../../../examples/non-human-identity-delegation/consent build
//go:embed non_human_identity_assets/consent.html
var nonHumanIdentityConsentFS embed.FS

// NonHumanIdentityConsentHandler serves the human review screen.
// Authentication is kept in page memory; project-scoped RPCs independently
// enforce the live session.
func NonHumanIdentityConsentHandler(cfg *config.Config, options OptionsSource, returnAllow service.ReturnAllowlist) http.Handler {
	page, err := nonHumanIdentityConsentFS.ReadFile("non_human_identity_assets/consent.html")
	if err != nil {
		panic(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		opts := options.HostedUIOptions(r.Context(), RequestOrigin(r).String())
		settings := configData{
			PasswordLoginEnabled: opts.PasswordLoginEnabled,
			OAuthProviders:       opts.OAuthProviders,
			HostedOAuthEnabled:   returnAllow.Allows(nonHumanIdentityConsentReturnURL(r)),
			UsernameLoginEnabled: opts.UsernameLoginEnabled,
			CaptchaProvider:      captchaUIProvider(cfg),
			CaptchaSiteKey:       captchaUISiteKey(cfg),
			CaptchaEnforceLogin:  cfg.AssuranceEnabled && cfg.AssuranceEnforcePasswordLogin,
		}
		data, err := json.Marshal(settings)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		nonceBytes := make([]byte, 24)
		if _, err := rand.Read(nonceBytes); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		nonce := base64.RawStdEncoding.EncodeToString(nonceBytes)
		body := strings.Replace(string(page), "<!--IDENTITY_NON_HUMAN_IDENTITY_CONFIG-->", `<script type="application/json" id="non-human-identity-config">`+string(data)+`</script>`, 1)
		body = strings.ReplaceAll(body, "<script", `<script nonce="`+nonce+`"`)
		csp := "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
		if settings.CaptchaProvider == config.AssuranceWebProviderTurnstile && settings.CaptchaEnforceLogin {
			csp = "default-src 'none'; script-src 'nonce-" + nonce + "' https://challenges.cloudflare.com; style-src 'unsafe-inline'; connect-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
		}
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(body))
	})
}

func nonHumanIdentityConsentReturnURL(r *http.Request) string {
	page := RequestOrigin(r)
	page.Path = "/auth/non-human-identity-consent"
	return page.String()
}
