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
	return hostedSignInPage(cfg, options, returnAllow, hostedSignInPageSpec{
		page: page, placeholder: "<!--IDENTITY_NON_HUMAN_IDENTITY_CONFIG-->", configID: "non-human-identity-config",
		path: "/auth/non-human-identity-consent",
	})
}

// hostedSignInPageSpec is one hosted page that signs a human in in page
// memory and then acts for them: its document, where its configuration is
// injected, and the path it is served on, which hosted social sign-in must
// be allowed to return to.
type hostedSignInPageSpec struct {
	page        []byte
	placeholder string
	configID    string
	path        string
}

// hostedSignInPage serves spec's document with the request's sign-in
// options. Every script runs by a per-response nonce; the page connects only
// to its own origin (and the CAPTCHA provider's, when the page must show its
// widget), submits no form, cannot be framed and sends no referrer.
func hostedSignInPage(cfg *config.Config, options OptionsSource, returnAllow service.ReturnAllowlist, spec hostedSignInPageSpec) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		origin := RequestOrigin(r)
		opts := options.HostedUIOptions(r.Context(), origin.String())
		returnURL := *origin
		returnURL.Path = spec.path
		settings := configData{
			PasswordLoginEnabled: opts.PasswordLoginEnabled,
			OAuthProviders:       opts.OAuthProviders,
			HostedOAuthEnabled:   returnAllow.Allows(returnURL.String()),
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
		body := strings.Replace(string(spec.page), spec.placeholder, `<script type="application/json" id="`+spec.configID+`">`+string(data)+`</script>`, 1)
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
