package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/assurance/appattest"
)

// ProjectAssuranceConfig is a project's client assurance: the iOS and
// Android app builds whose hardware attestations it accepts, the web CAPTCHA
// that vouches for its browsers, and which endpoints demand an assurance
// token. Platforms are independent: a project may configure any of them or
// none. The CAPTCHA site belongs to the project like any other of its
// provider accounts (ADR-0027): its Web source says whether browsers are
// checked against the project's own, the host's, or no CAPTCHA at all.
type ProjectAssuranceConfig struct {
	IOS     *ProjectAssuranceIOS     `json:"ios,omitempty"`
	Android *ProjectAssuranceAndroid `json:"android,omitempty"`
	// Web is the project's web CAPTCHA.
	Web ProjectAssuranceWeb `json:"web,omitzero"`
	// Enforce is which endpoints the project requires an assurance token on,
	// on top of what the host requires of every project.
	Enforce ProjectAssuranceEnforce `json:"enforce,omitzero"`
}

// ProjectAssuranceWeb is where the project's web CAPTCHA comes from, and its
// own CAPTCHA site when it has one.
type ProjectAssuranceWeb struct {
	// Source is IntegrationSourceProject (the project's own CAPTCHA site),
	// IntegrationSourceHostDefault (the host's, if it has one) or
	// IntegrationSourceNone. Empty is none: the project has no web CAPTCHA,
	// and a browser cannot obtain an assurance token.
	Source string `json:"source"`
	// Provider is assurance.ProviderTurnstile or assurance.ProviderRecaptchaV3.
	// Read only with Source "project".
	Provider string `json:"provider"`
	// SiteKey is the CAPTCHA site's public key, which the sign-in page
	// renders the widget with. It is not a secret.
	SiteKey string `json:"site_key"`
	// SecretEnc is the site's secret key, sealed (ProjectSecretVault). It is
	// set only through AdminSetProjectSecret and SetProjectSecret, and no read
	// of the config returns it.
	SecretEnc string `json:"secret_enc"`
	// ScoreThresholdPercent is the lowest reCAPTCHA v3 score, in hundredths
	// (0 to 100), a response may have and still pass. 0 selects
	// DefaultWebScoreThresholdPercent. Only valid with provider recaptcha_v3.
	ScoreThresholdPercent int `json:"score_threshold_percent"`
}

// percentOfOne converts a score between 0 and 1 to hundredths.
const percentOfOne = 100

// DefaultWebScoreThresholdPercent is the reCAPTCHA v3 score below which a
// project's response fails when it sets none: the server's own default
// (config.DefaultAssuranceRecaptchaScoreThreshold) in hundredths.
const DefaultWebScoreThresholdPercent = int(config.DefaultAssuranceRecaptchaScoreThreshold * percentOfOne)

// maxWebSiteKeyLen bounds a CAPTCHA site key (config.MaxWebSiteKeyLen).
const maxWebSiteKeyLen = config.MaxWebSiteKeyLen

// webProviders are the CAPTCHA providers a project may bring its own site for.
var webProviders = []string{assurance.ProviderTurnstile, assurance.ProviderRecaptchaV3}

func (w ProjectAssuranceWeb) source() string {
	if w.Source == "" {
		return IntegrationSourceNone
	}
	return w.Source
}

// scoreThreshold is the reCAPTCHA score a response must reach, 0 to 1.
func (w ProjectAssuranceWeb) scoreThreshold() float64 {
	percent := w.ScoreThresholdPercent
	if percent == 0 {
		percent = DefaultWebScoreThresholdPercent
	}
	return float64(percent) / percentOfOne
}

// validate holds the project's own CAPTCHA site to what a check needs, so a
// project cannot be left with one that can never verify a token: with source
// "project" the provider, the site key and the secret must all be there.
func (w ProjectAssuranceWeb) validate() error {
	if err := validateIntegrationSource("assurance.web.source", w.Source); err != nil {
		return err
	}
	if w.Provider != "" && !slices.Contains(webProviders, w.Provider) {
		return fmt.Errorf("%w: assurance.web.provider must be %q or %q, got %q",
			ErrInvalidArgument, assurance.ProviderTurnstile, assurance.ProviderRecaptchaV3, w.Provider)
	}
	if w.ScoreThresholdPercent < 0 || w.ScoreThresholdPercent > percentOfOne {
		return fmt.Errorf("%w: assurance.web.score_threshold_percent must be between 0 and %d", ErrInvalidArgument, percentOfOne)
	}
	if w.ScoreThresholdPercent != 0 && w.Provider != assurance.ProviderRecaptchaV3 {
		return fmt.Errorf("%w: assurance.web.score_threshold_percent applies only to provider %q", ErrInvalidArgument, assurance.ProviderRecaptchaV3)
	}
	// The key is written into the hosted sign-in page, and its owner is not the
	// operator, so it is held to what a provider's key is made of.
	if w.SiteKey != "" && !config.ValidWebSiteKey(w.SiteKey) {
		return fmt.Errorf("%w: assurance.web.site_key must be 1 to %d letters, digits, hyphens or underscores", ErrInvalidArgument, maxWebSiteKeyLen)
	}
	if w.source() != IntegrationSourceProject {
		return nil
	}
	if w.Provider == "" {
		return fmt.Errorf("%w: assurance.web.source %q needs assurance.web.provider", ErrInvalidArgument, IntegrationSourceProject)
	}
	return refuseMissing("assurance.web.source", IntegrationSourceProject, []requiredSetting{
		{"assurance.web.site_key", w.SiteKey, false},
		{ProjectSecretWebCaptchaSecret, w.SecretEnc, true},
	})
}

// ProjectAssuranceEnforce is which endpoints demand an assurance token for
// the project. The server's GATEWAY_ASSURANCE_ENFORCE_* settings are the
// floor: an endpoint the server enforces is enforced for every project, and
// a project can add endpoints but never take one off.
type ProjectAssuranceEnforce struct {
	PasswordLogin  bool `json:"password_login"`
	PasswordSignup bool `json:"password_signup"`
	PasswordReset  bool `json:"password_reset"`
	MagicLink      bool `json:"magic_link"`
	// EmailLoginCode covers requesting a sign-in code by email.
	EmailLoginCode bool `json:"email_login_code"`
	PasskeySignup  bool `json:"passkey_signup"`
	// Anonymous covers anonymous sign-in. The upgrade of an anonymous account
	// to a permanent one is held to PasswordSignup.
	Anonymous bool `json:"anonymous"`
}

// ProjectAssuranceIOS identifies the App Attest app: TeamID.BundleID is
// the App ID every attestation's RP hash must match.
type ProjectAssuranceIOS struct {
	TeamID   string `json:"team_id"`
	BundleID string `json:"bundle_id"`
	// Env selects the App Attest environment AAGUID: "production"
	// (default when empty) or "development".
	Env string `json:"env,omitempty"`
}

// ProjectAssuranceAndroid identifies the Play Integrity app and carries
// the encrypted Google service-account key used to decode verdicts.
type ProjectAssuranceAndroid struct {
	PackageName string `json:"package_name"`
	// CertSHA256Digests are allowed signing-cert digests (unpadded
	// base64url SHA-256, as Play reports them).
	CertSHA256Digests []string `json:"cert_sha256_digests"`
	// ServiceAccountKeyEnc is the service-account JSON key encrypted
	// under GATEWAY_PROJECT_SECRETS_KEY (AES-256-GCM), mirroring the
	// per-project OAuth client_secret_enc handling. Never returned
	// decrypted by any read RPC.
	ServiceAccountKeyEnc string `json:"service_account_key_enc"`
}

// assuranceIOSEnvs are the App Attest environments assurance.ios.env takes.
// An empty env selects the first.
var assuranceIOSEnvs = []string{appattest.EnvProduction, appattest.EnvDevelopment}

// validate rejects present-but-incomplete platform blocks: a half-filled
// block would produce a platform that can never verify an attestation,
// so it fails the config write instead (mirroring the OAuth-block rule).
func (a ProjectAssuranceConfig) validate() error {
	if ios := a.IOS; ios != nil {
		if ios.TeamID == "" || ios.BundleID == "" {
			return fmt.Errorf("%w: assurance.ios requires team_id and bundle_id", ErrInvalidArgument)
		}
		if ios.Env != "" && !slices.Contains(assuranceIOSEnvs, ios.Env) {
			return fmt.Errorf("%w: assurance.ios.env must be production or development, got %q", ErrInvalidArgument, ios.Env)
		}
	}
	if and := a.Android; and != nil {
		if and.PackageName == "" || len(and.CertSHA256Digests) == 0 || and.ServiceAccountKeyEnc == "" {
			return fmt.Errorf("%w: assurance.android requires package_name, cert_sha256_digests, and service_account_key_enc", ErrInvalidArgument)
		}
		for _, d := range and.CertSHA256Digests {
			if d == "" {
				return fmt.Errorf("%w: assurance.android.cert_sha256_digests contains an empty digest", ErrInvalidArgument)
			}
		}
	}
	return a.Web.validate()
}

// isZero reports whether the project configures no assurance at all.
func (a ProjectAssuranceConfig) isZero() bool { return a == ProjectAssuranceConfig{} }

// hasApps reports whether an attestation platform is configured.
func (a ProjectAssuranceConfig) hasApps() bool { return a.IOS != nil || a.Android != nil }

// appsHash pins a resolver cache entry to one exact attestation config; any
// field change to a platform produces a new hash and therefore a rebuild.
// The web CAPTCHA and the enforcement are not part of it: they build and
// change no verifier of an app.
func (a ProjectAssuranceConfig) appsHash() string {
	return hashJSON(ProjectAssuranceConfig{IOS: a.IOS, Android: a.Android})
}

// webHash pins a cached web verifier to one exact CAPTCHA config, the sealed
// secret included, so setting the secret again rebuilds it.
func (a ProjectAssuranceConfig) webHash() string { return hashJSON(a.Web) }

// hashJSON is the digest of v's JSON, which holds only strings, ints, bools
// and pointers to the same, so json.Marshal cannot fail: the error is
// discarded rather than guarded with an unreachable branch.
func hashJSON(v any) string {
	raw, _ := json.Marshal(v) //nolint:errchkjson // only strings, ints and bools; cannot fail
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
