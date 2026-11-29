package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

// ── Comprehensive default tests ────────────────────────────────────────

func TestEnvTest_AllDefaults(t *testing.T) {
	clearGatewayEnv(t)
	cfg := Load()

	checks := []struct {
		field string
		got   interface{}
		want  interface{}
	}{
		{"GRPCPort", cfg.GRPCPort, 50051},
		{"ConnectPort", cfg.ConnectPort, 80},
		{"MetricsPort", cfg.MetricsPort, 9090},
		{"RepoDriver", cfg.RepoDriver, "postgres"},
		{"DefaultTenantID", cfg.DefaultTenantID, "local"},
		{"EmailServiceHost", cfg.EmailServiceHost, "email-service"},
		{"EmailServicePort", cfg.EmailServicePort, 50053},
		{"JWTSigner", cfg.JWTSigner, "file"},
		{"JWTKeysFile", cfg.JWTKeysFile, ""},
		{"JWTKMSKeys", cfg.JWTKMSKeys, ""},
		{"JWTKMSAWSRegion", cfg.JWTKMSAWSRegion, ""},
		{"JWTExpirySeconds", cfg.JWTExpirySeconds, 900},
		{"RefreshExpirySeconds", cfg.RefreshExpirySeconds, 604800},
		{"GoogleClientID", cfg.GoogleClientID, ""},
		{"GoogleClientSecret", cfg.GoogleClientSecret, ""},
		{"GoogleAuthorizationURL", cfg.GoogleAuthorizationURL, ""},
		{"GoogleTokenURL", cfg.GoogleTokenURL, ""},
		{"GoogleJWKSURL", cfg.GoogleJWKSURL, ""},
		{"GoogleDiscoveryURL", cfg.GoogleDiscoveryURL, ""},
		{"GoogleUserinfoURL", cfg.GoogleUserinfoURL, ""},
		{"GoogleIssuer", cfg.GoogleIssuer, ""},
		{"MicrosoftClientID", cfg.MicrosoftClientID, ""},
		{"MicrosoftClientSecret", cfg.MicrosoftClientSecret, ""},
		{"MicrosoftTenantID", cfg.MicrosoftTenantID, ""},
		{"PasswordSignupEnabled", cfg.PasswordSignupEnabled, true},
		{"AccountMergeEnabled", cfg.AccountMergeEnabled, false},
		{"PasswordResetEnabled", cfg.PasswordResetEnabled, true},
		{"PasswordResetExpirySeconds", cfg.PasswordResetExpirySeconds, 900},
		{"PasswordlessSignupEnabled", cfg.PasswordlessSignupEnabled, true},
		{"PasswordlessCodeTTLSeconds", cfg.PasswordlessCodeTTLSeconds, 300},
		{"PasswordlessCodeMaxAttempts", cfg.PasswordlessCodeMaxAttempts, 5},
		{"PasswordlessMagicLinkTTLSeconds", cfg.PasswordlessMagicLinkTTLSeconds, 900},
		{"RateLimitPasswordlessPerIP", cfg.RateLimitPasswordlessPerIP, 5},
		{"TOTPEncryptionKey", cfg.TOTPEncryptionKey, ""},
		{"TOTPIssuer", cfg.TOTPIssuer, "Identity"},
		{"TOTPRecoveryPepper", cfg.TOTPRecoveryPepper, ""},
		{"LoginChallengeExpirySeconds", cfg.LoginChallengeExpirySeconds, 300},
		{"PasskeyRPID", cfg.PasskeyRPID, "localhost"},
		{"PasskeyRPName", cfg.PasskeyRPName, "Identity"},
		{"PasskeyOrigin", cfg.PasskeyOrigin, "http://localhost:9002"},
		{"PasskeyChallengeExpirySeconds", cfg.PasskeyChallengeExpirySeconds, 300},
		{"QRLoginBaseURL", cfg.QRLoginBaseURL, "http://localhost:9002"},
		{"QRLoginExpirySeconds", cfg.QRLoginExpirySeconds, 300},
		{"LoginMaxFailedAttempts", cfg.LoginMaxFailedAttempts, 5},
		{"LoginLockoutSeconds", cfg.LoginLockoutSeconds, 900},
		{"DefaultEmailDomain", cfg.DefaultEmailDomain, ""},
		{"DefaultProjectEmailSignup", cfg.DefaultProjectEmailSignup, ""},
		{"DefaultProjectUsernameSignup", cfg.DefaultProjectUsernameSignup, ""},
		{"AllowedOrigins", cfg.AllowedOrigins, "http://localhost:9002,http://localhost:3000"},
		{"CookieDomain", cfg.CookieDomain, ""},
		{"CookieSecure", cfg.CookieSecure, false},
		{"CookieSameSite", cfg.CookieSameSite, "Lax"},
		{"AuthAllowLocal", cfg.AuthAllowLocal, true},
		{"AuthRequireVerifiedEmail", cfg.AuthRequireVerifiedEmail, true},
		{"SMTPHost", cfg.SMTPHost, ""},
		{"SMTPPort", cfg.SMTPPort, 587},
		{"SMTPUser", cfg.SMTPUser, ""},
		{"SMTPPass", cfg.SMTPPass, ""},
		{"SMTPFrom", cfg.SMTPFrom, ""},
		{"SMTPTLS", cfg.SMTPTLS, true},
		{"SMTPProviders", cfg.SMTPProviders, ""},
		{"AppBaseURL", cfg.AppBaseURL, "http://localhost:9002"},
		{"EmailLinkBaseURL", cfg.EmailLinkBaseURL, ""},
		{"TenantInvitationPageURL", cfg.TenantInvitationPageURL, ""},
		{"EmailTokenExpirySeconds", cfg.EmailTokenExpirySeconds, 86400},
		{"RevocationMode", cfg.RevocationMode, RevocationModeTTL},
		{"SessionCacheTTLSeconds", cfg.SessionCacheTTLSeconds, 60},
	}

	for _, c := range checks {
		t.Run(c.field, func(t *testing.T) {
			if c.got != c.want {
				t.Errorf("%s: got %v, want %v", c.field, c.got, c.want)
			}
		})
	}
}

// ── Per-field override tests ───────────────────────────────────────────

func TestEnvTest_OverrideConnectPort(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_CONNECT_PORT", "8080")
	cfg := Load()
	if cfg.ConnectPort != 8080 {
		t.Errorf("ConnectPort: got %d, want 8080", cfg.ConnectPort)
	}
}

func TestEnvTest_OverrideMetricsPort(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_METRICS_PORT", "9191")
	cfg := Load()
	if cfg.MetricsPort != 9191 {
		t.Errorf("MetricsPort: got %d, want 9191", cfg.MetricsPort)
	}
}

func TestEnvTest_OverrideRefreshExpiry(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_REFRESH_EXPIRY_SECONDS", "86400")
	cfg := Load()
	if cfg.RefreshExpirySeconds != 86400 {
		t.Errorf("RefreshExpirySeconds: got %d, want 86400", cfg.RefreshExpirySeconds)
	}
}

func TestEnvTest_OverridePasswordResetExpiry(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_PASSWORD_RESET_EXPIRY_SECONDS", "7200")
	cfg := Load()
	if cfg.PasswordResetExpirySeconds != 7200 {
		t.Errorf("PasswordResetExpirySeconds: got %d, want 7200", cfg.PasswordResetExpirySeconds)
	}
}

func TestEnvTest_OverridePasswordSignupEnabled(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_PASSWORD_SIGNUP_ENABLED", "false")
	cfg := Load()
	if cfg.PasswordSignupEnabled {
		t.Errorf("PasswordSignupEnabled: got true, want false")
	}
}

func TestEnvTest_OverridePasswordResetEnabled(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_PASSWORD_RESET_ENABLED", "false")
	cfg := Load()
	if cfg.PasswordResetEnabled {
		t.Errorf("PasswordResetEnabled: got true, want false")
	}
}

func TestEnvTest_OverrideGuardianStepUpAllowNoPassword(t *testing.T) {
	clearGatewayEnv(t)
	if cfg := Load(); cfg.GuardianStepUpAllowNoPassword {
		t.Errorf("GuardianStepUpAllowNoPassword: got true, want false by default")
	}
	t.Setenv("GATEWAY_GUARDIAN_STEPUP_ALLOW_NO_PASSWORD", "true")
	if cfg := Load(); !cfg.GuardianStepUpAllowNoPassword {
		t.Errorf("GuardianStepUpAllowNoPassword: got false, want true")
	}
}

func TestEnvTest_OverrideAuthRequireVerifiedEmail(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL", "false")
	cfg := Load()
	if cfg.AuthRequireVerifiedEmail {
		t.Errorf("AuthRequireVerifiedEmail: got true, want false")
	}
}

func TestEnvTest_OverrideCookieSecure(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_COOKIE_SECURE", "true")
	cfg := Load()
	if !cfg.CookieSecure {
		t.Errorf("CookieSecure: got false, want true")
	}
}

func TestEnvTest_OverrideCookieSameSite(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_COOKIE_SAMESITE", "None")
	cfg := Load()
	if cfg.CookieSameSite != "None" {
		t.Errorf("CookieSameSite: got %q, want None", cfg.CookieSameSite)
	}
}

func TestEnvTest_OverrideQRLoginExpiry(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_QR_LOGIN_EXPIRY_SECONDS", "600")
	cfg := Load()
	if cfg.QRLoginExpirySeconds != 600 {
		t.Errorf("QRLoginExpirySeconds: got %d, want 600", cfg.QRLoginExpirySeconds)
	}
}

func TestEnvTest_OverrideSMTPHost(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_SMTP_HOST", "smtp.example.com")
	cfg := Load()
	if cfg.SMTPHost != "smtp.example.com" {
		t.Errorf("SMTPHost: got %q, want smtp.example.com", cfg.SMTPHost)
	}
}

func TestEnvTest_OverrideSMTPPort(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_SMTP_PORT", "465")
	cfg := Load()
	if cfg.SMTPPort != 465 {
		t.Errorf("SMTPPort: got %d, want 465", cfg.SMTPPort)
	}
}

func TestEnvTest_OverrideSMTPTLS(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_SMTP_TLS", "false")
	cfg := Load()
	if cfg.SMTPTLS {
		t.Errorf("SMTPTLS: got true, want false")
	}
}

func TestEnvTest_OverrideAppBaseURL(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_APP_BASE_URL", "https://identity.test")
	cfg := Load()
	if cfg.AppBaseURL != "https://identity.test" {
		t.Errorf("AppBaseURL: got %q, want https://identity.test", cfg.AppBaseURL)
	}
}

func TestEnvTest_OverrideEmailLinkBaseURL(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_EMAIL_LINK_BASE_URL", "https://signin.example.com")
	cfg := Load()
	if cfg.EmailLinkBaseURL != "https://signin.example.com" {
		t.Errorf("EmailLinkBaseURL: got %q, want https://signin.example.com", cfg.EmailLinkBaseURL)
	}
	if err := cfg.validateEmailLinkBaseURL(); err != nil {
		t.Errorf("a loaded https base must validate: %v", err)
	}
}

func TestEnvTest_OverrideTenantInvitationPageURL(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_TENANT_INVITATION_PAGE_URL", "https://app.example.com/invitations/accept/")
	cfg := Load()
	if cfg.TenantInvitationPageURL != "https://app.example.com/invitations/accept/" {
		t.Errorf("TenantInvitationPageURL: got %q, want https://app.example.com/invitations/accept/", cfg.TenantInvitationPageURL)
	}
	if err := cfg.validateTenantInvitationPageURL(); err != nil {
		t.Errorf("a loaded https page must validate: %v", err)
	}
}

func TestEnvTest_OverrideEmailTokenExpiry(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_EMAIL_TOKEN_EXPIRY_SECONDS", "7200")
	cfg := Load()
	if cfg.EmailTokenExpirySeconds != 7200 {
		t.Errorf("EmailTokenExpirySeconds: got %d, want 7200", cfg.EmailTokenExpirySeconds)
	}
}

func TestEnvTest_OverrideSMTPProviders(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_SMTP_PROVIDERS", `[{"Host":"a","Port":25}]`)
	cfg := Load()
	if cfg.SMTPProviders == "" {
		t.Errorf("SMTPProviders: got empty, want non-empty")
	}
}

// ── Invalid int env falls back to default ──────────────────────────────

func TestEnvTest_InvalidIntFallback(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_GRPC_PORT", "not_a_number")
	cfg := Load()
	if cfg.GRPCPort != 50051 {
		t.Errorf("GRPCPort with invalid env: got %d, want 50051 (default)", cfg.GRPCPort)
	}
}

func TestEnvTest_EmptyIntFallback(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_GRPC_PORT", "")
	_ = os.Unsetenv("GATEWAY_GRPC_PORT")
	cfg := Load()
	if cfg.GRPCPort != 50051 {
		t.Errorf("GRPCPort with empty env: got %d, want 50051 (default)", cfg.GRPCPort)
	}
}

// ── Bool variants ──────────────────────────────────────────────────────

func TestEnvTest_BoolVariants_True(t *testing.T) {
	for _, v := range []string{"true", "1", "yes", "TRUE", "True", "YES", "Yes"} {
		t.Run("true="+v, func(t *testing.T) {
			clearGatewayEnv(t)
			t.Setenv("GATEWAY_COOKIE_SECURE", v)
			cfg := Load()
			if !cfg.CookieSecure {
				t.Errorf("CookieSecure with %q: got false, want true", v)
			}
		})
	}
}

func TestEnvTest_BoolVariants_False(t *testing.T) {
	for _, v := range []string{"false", "0", "no", "FALSE", "False", "NO", "No"} {
		t.Run("false="+v, func(t *testing.T) {
			clearGatewayEnv(t)
			t.Setenv("GATEWAY_AUTH_ALLOW_LOCAL", v)
			cfg := Load()
			if cfg.AuthAllowLocal {
				t.Errorf("AuthAllowLocal with %q: got true, want false", v)
			}
		})
	}
}

// ── Helper methods ─────────────────────────────────────────────────────

func TestEnvTest_JWTExpiry(t *testing.T) {
	cfg := &Config{JWTExpirySeconds: 1800}
	if cfg.JWTExpiry() != 30*time.Minute {
		t.Errorf("JWTExpiry: got %v, want 30m", cfg.JWTExpiry())
	}
}

func TestEnvTest_RefreshExpiry(t *testing.T) {
	cfg := &Config{RefreshExpirySeconds: 86400}
	if cfg.RefreshExpiry() != 24*time.Hour {
		t.Errorf("RefreshExpiry: got %v, want 24h", cfg.RefreshExpiry())
	}
}

func TestEnvTest_PasswordResetExpiry(t *testing.T) {
	cfg := &Config{PasswordResetExpirySeconds: 7200}
	if cfg.PasswordResetExpiry() != 2*time.Hour {
		t.Errorf("PasswordResetExpiry: got %v, want 2h", cfg.PasswordResetExpiry())
	}
}

func TestEnvTest_EmailServiceAddress(t *testing.T) {
	cfg := &Config{EmailServiceHost: "mail.internal", EmailServicePort: 50053}
	want := "mail.internal:50053"
	if got := cfg.EmailServiceAddress(); got != want {
		t.Errorf("EmailServiceAddress: got %q, want %q", got, want)
	}
}

func TestEnvTest_EmailServiceAddress_DefaultPorts(t *testing.T) {
	clearGatewayEnv(t)
	cfg := Load()
	expected := "email-service:50053"
	if got := cfg.EmailServiceAddress(); got != expected {
		t.Errorf("EmailServiceAddress default: got %q, want %q", got, expected)
	}
}

func TestValidate_UsernameTakenBudgetNotNegative(t *testing.T) {
	cfg := Load()
	cfg.RateLimitUsernameTakenPerIP = -1
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_RATE_LIMIT_USERNAME_TAKEN_PER_IP") {
		t.Fatalf("Validate = %v, want the negative budget refused", err)
	}
}

func TestAccountMergeReauthMaxAge(t *testing.T) {
	c := &Config{}
	if got := c.AccountMergeReauthMaxAge(); got != DefaultAccountMergeReauthMaxAgeSeconds*time.Second {
		t.Fatalf("unset: got %v, want the default", got)
	}
	c.AccountMergeReauthMaxAgeSeconds = 60
	if got := c.AccountMergeReauthMaxAge(); got != time.Minute {
		t.Fatalf("set: got %v", got)
	}
	c.AccountMergeReauthMaxAgeSeconds = 86400
	if got := c.AccountMergeReauthMaxAge(); got != MaxAccountMergeReauthMaxAgeSeconds*time.Second {
		t.Fatalf("over the cap: got %v, want the cap", got)
	}
	c = Load()
	for _, v := range []int{-1, MaxAccountMergeReauthMaxAgeSeconds + 1} {
		c.AccountMergeReauthMaxAgeSeconds = v
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS") {
			t.Fatalf("%d must be refused, got %v", v, err)
		}
	}
	c.AccountMergeReauthMaxAgeSeconds = MaxAccountMergeReauthMaxAgeSeconds
	if err := c.Validate(); err != nil {
		t.Fatalf("the cap itself is allowed: %v", err)
	}
}

func TestNonHumanIdentitiesPerOwnerLimit(t *testing.T) {
	c := &Config{}
	if got := c.NonHumanIdentitiesPerOwnerLimit(); got != DefaultNonHumanIdentitiesMaxPerOwner {
		t.Fatalf("unset: got %d, want the default", got)
	}
	c.NonHumanIdentitiesMaxPerOwner = 7
	if got := c.NonHumanIdentitiesPerOwnerLimit(); got != 7 {
		t.Fatalf("set: got %d", got)
	}
	c.NonHumanIdentitiesMaxPerOwner = MaxNonHumanIdentitiesMaxPerOwner + 1
	if got := c.NonHumanIdentitiesPerOwnerLimit(); got != MaxNonHumanIdentitiesMaxPerOwner {
		t.Fatalf("over the cap: got %d, want the cap", got)
	}
	c = Load()
	for _, v := range []int{-1, MaxNonHumanIdentitiesMaxPerOwner + 1} {
		c.NonHumanIdentitiesMaxPerOwner = v
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_NON_HUMAN_IDENTITIES_MAX_PER_OWNER") {
			t.Fatalf("%d must be refused, got %v", v, err)
		}
	}
	for _, v := range []int{0, MaxNonHumanIdentitiesMaxPerOwner} {
		c.NonHumanIdentitiesMaxPerOwner = v
		if err := c.Validate(); err != nil {
			t.Fatalf("%d is allowed: %v", v, err)
		}
	}
}

// Non-human identities are opt-in.
func TestNonHumanIdentitiesEnabled_DefaultsOff(t *testing.T) {
	t.Setenv("GATEWAY_NON_HUMAN_IDENTITIES_ENABLED", "")
	if Load().NonHumanIdentitiesEnabled {
		t.Fatal("non-human identities must default off")
	}
	t.Setenv("GATEWAY_NON_HUMAN_IDENTITIES_ENABLED", "true")
	if !Load().NonHumanIdentitiesEnabled {
		t.Fatal("GATEWAY_NON_HUMAN_IDENTITIES_ENABLED=true must turn non-human identities on")
	}
}

func TestSelfServiceTenantsLimits(t *testing.T) {
	c := &Config{}
	if got := c.SelfServiceTenantsLimit(); got != DefaultSelfServiceTenantsMaxPerUser {
		t.Fatalf("unset limit: got %d, want the default", got)
	}
	if got := c.SelfServiceTenantsWindow(); got != DefaultSelfServiceTenantsWindowSeconds*time.Second {
		t.Fatalf("unset window: got %v, want the default", got)
	}
	c.SelfServiceTenantsMaxPerUser, c.SelfServiceTenantsWindowSeconds = 3, 60
	if got := c.SelfServiceTenantsLimit(); got != 3 {
		t.Fatalf("set limit: got %d", got)
	}
	if got := c.SelfServiceTenantsWindow(); got != time.Minute {
		t.Fatalf("set window: got %v", got)
	}
	c.SelfServiceTenantsMaxPerUser, c.SelfServiceTenantsWindowSeconds = MaxSelfServiceTenantsMaxPerUser+1, MaxSelfServiceTenantsWindowSeconds+1
	if got := c.SelfServiceTenantsLimit(); got != MaxSelfServiceTenantsMaxPerUser {
		t.Fatalf("limit over the cap: got %d, want the cap", got)
	}
	if got := c.SelfServiceTenantsWindow(); got != MaxSelfServiceTenantsWindowSeconds*time.Second {
		t.Fatalf("window over the cap: got %v, want the cap", got)
	}

	c = Load()
	for _, v := range []int{-1, MaxSelfServiceTenantsMaxPerUser + 1} {
		c.SelfServiceTenantsMaxPerUser = v
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_SELF_SERVICE_TENANTS_MAX_PER_USER") {
			t.Fatalf("limit %d must be refused, got %v", v, err)
		}
	}
	c.SelfServiceTenantsMaxPerUser = 0
	for _, v := range []int{-1, MaxSelfServiceTenantsWindowSeconds + 1} {
		c.SelfServiceTenantsWindowSeconds = v
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_SELF_SERVICE_TENANTS_WINDOW_SECONDS") {
			t.Fatalf("window %d must be refused, got %v", v, err)
		}
	}
	c.SelfServiceTenantsMaxPerUser, c.SelfServiceTenantsWindowSeconds = MaxSelfServiceTenantsMaxPerUser, MaxSelfServiceTenantsWindowSeconds
	if err := c.Validate(); err != nil {
		t.Fatalf("the caps themselves are allowed: %v", err)
	}
}

func TestTenantInvitationLimits(t *testing.T) {
	c := &Config{}
	if got := c.TenantInvitationLimit(); got != DefaultTenantInvitationMaxPerTenant {
		t.Fatalf("unset limit: got %d, want the default", got)
	}
	if got := c.TenantInvitationWindow(); got != DefaultTenantInvitationWindowSeconds*time.Second {
		t.Fatalf("unset window: got %v, want the default", got)
	}
	if got := c.TenantInvitationResendCooldown(); got != DefaultTenantInvitationResendCooldownSeconds*time.Second {
		t.Fatalf("unset cooldown: got %v, want the default", got)
	}
	c.TenantInvitationMaxPerTenant, c.TenantInvitationWindowSeconds, c.TenantInvitationResendCooldownSeconds = 3, 60, 30
	if got := c.TenantInvitationLimit(); got != 3 {
		t.Fatalf("set limit: got %d", got)
	}
	if got := c.TenantInvitationWindow(); got != time.Minute {
		t.Fatalf("set window: got %v", got)
	}
	if got := c.TenantInvitationResendCooldown(); got != 30*time.Second {
		t.Fatalf("set cooldown: got %v", got)
	}
	c.TenantInvitationMaxPerTenant = MaxTenantInvitationMaxPerTenant + 1
	c.TenantInvitationWindowSeconds = MaxTenantInvitationWindowSeconds + 1
	c.TenantInvitationResendCooldownSeconds = MaxTenantInvitationResendCooldownSeconds + 1
	if got := c.TenantInvitationLimit(); got != MaxTenantInvitationMaxPerTenant {
		t.Fatalf("limit over the cap: got %d, want the cap", got)
	}
	if got := c.TenantInvitationWindow(); got != MaxTenantInvitationWindowSeconds*time.Second {
		t.Fatalf("window over the cap: got %v, want the cap", got)
	}
	if got := c.TenantInvitationResendCooldown(); got != MaxTenantInvitationResendCooldownSeconds*time.Second {
		t.Fatalf("cooldown over the cap: got %v, want the cap", got)
	}

	for _, tc := range []struct {
		env string
		set func(*Config, int)
		max int
	}{
		{"GATEWAY_TENANT_INVITATION_MAX_PER_TENANT", func(c *Config, v int) { c.TenantInvitationMaxPerTenant = v }, MaxTenantInvitationMaxPerTenant},
		{"GATEWAY_TENANT_INVITATION_WINDOW_SECONDS", func(c *Config, v int) { c.TenantInvitationWindowSeconds = v }, MaxTenantInvitationWindowSeconds},
		{"GATEWAY_TENANT_INVITATION_RESEND_COOLDOWN_SECONDS", func(c *Config, v int) { c.TenantInvitationResendCooldownSeconds = v }, MaxTenantInvitationResendCooldownSeconds},
	} {
		for _, v := range []int{-1, tc.max + 1} {
			c := Load()
			tc.set(c, v)
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.env) {
				t.Fatalf("%s=%d must be refused, got %v", tc.env, v, err)
			}
		}
		c := Load()
		tc.set(c, tc.max)
		if err := c.Validate(); err != nil {
			t.Fatalf("%s at its cap is allowed: %v", tc.env, err)
		}
	}

	t.Setenv("GATEWAY_TENANT_INVITATION_MAX_PER_TENANT", "7")
	t.Setenv("GATEWAY_TENANT_INVITATION_WINDOW_SECONDS", "120")
	t.Setenv("GATEWAY_TENANT_INVITATION_RESEND_COOLDOWN_SECONDS", "45")
	t.Setenv("GATEWAY_RATE_LIMIT_INVITATION_PER_IP", "9")
	c = Load()
	if c.TenantInvitationMaxPerTenant != 7 || c.TenantInvitationWindowSeconds != 120 ||
		c.TenantInvitationResendCooldownSeconds != 45 || c.RateLimitInvitationPerIP != 9 {
		t.Fatalf("env not read: %d %d %d %d", c.TenantInvitationMaxPerTenant,
			c.TenantInvitationWindowSeconds, c.TenantInvitationResendCooldownSeconds, c.RateLimitInvitationPerIP)
	}
}

// Self-service tenants are opt-in for the default project.
func TestSelfServiceTenantsEnabled_DefaultsOff(t *testing.T) {
	t.Setenv("GATEWAY_SELF_SERVICE_TENANTS_ENABLED", "")
	if Load().SelfServiceTenantsEnabled {
		t.Fatal("self-service tenants must default off")
	}
	t.Setenv("GATEWAY_SELF_SERVICE_TENANTS_ENABLED", "true")
	if !Load().SelfServiceTenantsEnabled {
		t.Fatal("GATEWAY_SELF_SERVICE_TENANTS_ENABLED=true must turn them on")
	}
}

func TestTenantSenderAndDomainLimits(t *testing.T) {
	c := &Config{}
	if got := c.TenantInvitationInviterLimit(); got != DefaultTenantInvitationMaxPerInviter {
		t.Fatalf("unset inviter limit: got %d, want the default", got)
	}
	if got := c.TenantInvitationRecipientLimit(); got != DefaultTenantInvitationMaxPerRecipient {
		t.Fatalf("unset recipient limit: got %d, want the default", got)
	}
	if got := c.TenantDomainAttemptsLimit(); got != DefaultTenantDomainAttemptsMaxPerTenant {
		t.Fatalf("unset domain-attempt limit: got %d, want the default", got)
	}
	if got := c.TenantDomainAttemptsWindow(); got != DefaultTenantDomainAttemptsWindowSeconds*time.Second {
		t.Fatalf("unset domain-attempt window: got %v, want the default", got)
	}
	if got := c.TenantStatusCacheTTL(); got != 0 {
		t.Fatalf("a Config built in code reads the tenant on every request: got %v", got)
	}
	c.TenantInvitationMaxPerInviter, c.TenantInvitationMaxPerRecipient = 4, 2
	c.TenantDomainAttemptsMaxPerTenant, c.TenantDomainAttemptsWindowSeconds, c.TenantStatusCacheTTLSeconds = 5, 60, 10
	if c.TenantInvitationInviterLimit() != 4 || c.TenantInvitationRecipientLimit() != 2 ||
		c.TenantDomainAttemptsLimit() != 5 || c.TenantDomainAttemptsWindow() != time.Minute ||
		c.TenantStatusCacheTTL() != 10*time.Second {
		t.Fatalf("set values not answered: %+v", c)
	}
	c.TenantInvitationMaxPerInviter = MaxTenantInvitationMaxPerInviter + 1
	c.TenantInvitationMaxPerRecipient = MaxTenantInvitationMaxPerRecipient + 1
	c.TenantDomainAttemptsMaxPerTenant = MaxTenantDomainAttemptsMaxPerTenant + 1
	c.TenantDomainAttemptsWindowSeconds = MaxTenantDomainAttemptsWindowSeconds + 1
	c.TenantStatusCacheTTLSeconds = MaxTenantStatusCacheTTLSeconds + 1
	if c.TenantInvitationInviterLimit() != MaxTenantInvitationMaxPerInviter ||
		c.TenantInvitationRecipientLimit() != MaxTenantInvitationMaxPerRecipient ||
		c.TenantDomainAttemptsLimit() != MaxTenantDomainAttemptsMaxPerTenant ||
		c.TenantDomainAttemptsWindow() != MaxTenantDomainAttemptsWindowSeconds*time.Second ||
		c.TenantStatusCacheTTL() != MaxTenantStatusCacheTTLSeconds*time.Second {
		t.Fatalf("values over the cap are not capped: %+v", c)
	}

	for _, tc := range []struct {
		env string
		set func(*Config, int)
		max int
	}{
		{"GATEWAY_TENANT_INVITATION_MAX_PER_INVITER", func(c *Config, v int) { c.TenantInvitationMaxPerInviter = v }, MaxTenantInvitationMaxPerInviter},
		{"GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT", func(c *Config, v int) { c.TenantInvitationMaxPerRecipient = v }, MaxTenantInvitationMaxPerRecipient},
		{"GATEWAY_TENANT_DOMAIN_ATTEMPTS_MAX_PER_TENANT", func(c *Config, v int) { c.TenantDomainAttemptsMaxPerTenant = v }, MaxTenantDomainAttemptsMaxPerTenant},
		{"GATEWAY_TENANT_DOMAIN_ATTEMPTS_WINDOW_SECONDS", func(c *Config, v int) { c.TenantDomainAttemptsWindowSeconds = v }, MaxTenantDomainAttemptsWindowSeconds},
		{"GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS", func(c *Config, v int) { c.TenantStatusCacheTTLSeconds = v }, MaxTenantStatusCacheTTLSeconds},
	} {
		for _, v := range []int{-1, tc.max + 1} {
			c := Load()
			tc.set(c, v)
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.env) {
				t.Fatalf("%s=%d must be refused, got %v", tc.env, v, err)
			}
		}
		c := Load()
		tc.set(c, tc.max)
		if err := c.Validate(); err != nil {
			t.Fatalf("%s at its cap is allowed: %v", tc.env, err)
		}
	}
	for _, env := range []string{"GATEWAY_RATE_LIMIT_INVITATION_PER_IP", "GATEWAY_RATE_LIMIT_DOMAIN_PER_IP"} {
		c := Load()
		if env == "GATEWAY_RATE_LIMIT_INVITATION_PER_IP" {
			c.RateLimitInvitationPerIP = -1
		} else {
			c.RateLimitDomainPerIP = -1
		}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), env) {
			t.Fatalf("%s=-1 must be refused, got %v", env, err)
		}
	}

	t.Setenv("GATEWAY_TENANT_INVITATION_MAX_PER_INVITER", "11")
	t.Setenv("GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT", "3")
	t.Setenv("GATEWAY_TENANT_DOMAIN_ATTEMPTS_MAX_PER_TENANT", "12")
	t.Setenv("GATEWAY_TENANT_DOMAIN_ATTEMPTS_WINDOW_SECONDS", "600")
	t.Setenv("GATEWAY_RATE_LIMIT_DOMAIN_PER_IP", "0")
	t.Setenv("GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS", "")
	c = Load()
	if c.TenantInvitationMaxPerInviter != 11 || c.TenantInvitationMaxPerRecipient != 3 ||
		c.TenantDomainAttemptsMaxPerTenant != 12 || c.TenantDomainAttemptsWindowSeconds != 600 ||
		c.RateLimitDomainPerIP != 0 || c.TenantStatusCacheTTLSeconds != DefaultTenantStatusCacheTTLSeconds {
		t.Fatalf("env not read: %+v", c)
	}
}

// The postgres-only features are refused at boot on any other driver, where
// their RPCs could only answer UNIMPLEMENTED.
func TestTenantFeaturesNeedPostgres(t *testing.T) {
	for name, set := range map[string]func(*Config){
		"GATEWAY_SELF_SERVICE_TENANTS_ENABLED": func(c *Config) { c.SelfServiceTenantsEnabled = true },
		"GATEWAY_CONSOLE_ENABLED": func(c *Config) {
			c.ConsoleEnabled = true
			c.DeveloperProjectID = "developers"
		},
		"GATEWAY_TENANT_SELECTION_ENABLED": func(c *Config) { c.TenantSelectionEnabled = true },
		"GATEWAY_MANAGED_ACCOUNTS_ENABLED": func(c *Config) {
			c.ManagedAccountsEnabled = true
			c.RevocationMode = RevocationModeSession
		},
	} {
		for _, driver := range []string{"memory", "sqlite"} {
			c := Load()
			c.RepoDriver = driver
			set(c)
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("%s on %s must be refused, got %v", name, driver, err)
			}
		}
	}
}

// The console is opt-in and needs the developer project its accounts belong
// to, which is never the default project.
func TestConsoleSettings(t *testing.T) {
	t.Setenv("GATEWAY_CONSOLE_ENABLED", "")
	t.Setenv("GATEWAY_DEVELOPER_PROJECT_ID", "")
	c := Load()
	if c.ConsoleEnabled || c.DeveloperProjectID != "" {
		t.Fatalf("the console must default off with no developer project, got enabled=%v project=%q", c.ConsoleEnabled, c.DeveloperProjectID)
	}

	t.Setenv("GATEWAY_CONSOLE_ENABLED", "true")
	t.Setenv("GATEWAY_DEVELOPER_PROJECT_ID", " developers ")
	c = Load()
	if !c.ConsoleEnabled || c.DeveloperProjectID != "developers" {
		t.Fatalf("env not read: enabled=%v project=%q", c.ConsoleEnabled, c.DeveloperProjectID)
	}

	c = Load()
	c.RepoDriver = "postgres"
	c.ConsoleEnabled = true
	c.DeveloperProjectID = ""
	if err := c.validateTenantGovernance(); err == nil || !strings.Contains(err.Error(), "GATEWAY_DEVELOPER_PROJECT_ID") {
		t.Fatalf("the console without a developer project must be refused, got %v", err)
	}
	c.DeveloperProjectID = c.DefaultProjectID
	if err := c.validateTenantGovernance(); err == nil || !strings.Contains(err.Error(), "must differ from GATEWAY_DEFAULT_PROJECT_ID") {
		t.Fatalf("the default project as the developer project must be refused, got %v", err)
	}
	c.ConsoleEnabled = false
	if err := c.validateTenantGovernance(); err == nil || !strings.Contains(err.Error(), "must differ from GATEWAY_DEFAULT_PROJECT_ID") {
		t.Fatalf("the default project as the developer project must be refused with the console off too, got %v", err)
	}
	c.DeveloperProjectID = "developers"
	if err := c.validateTenantGovernance(); err != nil {
		t.Fatalf("a developer project without the console: %v", err)
	}
	c.StaffProjectID = "developers"
	if err := c.validateTenantGovernance(); err == nil || !strings.Contains(err.Error(), "must differ from GATEWAY_STAFF_PROJECT_ID") {
		t.Fatalf("the staff project as the developer project must be refused, got %v", err)
	}
	c.StaffProjectID = "staff"
	c.ConsoleEnabled = true
	if err := c.validateTenantGovernance(); err != nil {
		t.Fatalf("the console with a developer project on postgres: %v", err)
	}
}

// Platform admins read a session on every call and live in a project of
// their own, so the staff project needs session revocation, the postgres
// driver, and an id other than the default project's.
func TestStaffSettings(t *testing.T) {
	t.Setenv("GATEWAY_STAFF_PROJECT_ID", "")
	t.Setenv("GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS", "")
	c := Load()
	if c.StaffProjectID != "" {
		t.Fatal("platform admins must default off")
	}
	if got := c.StaffReauthMaxAge(); got != DefaultStaffReauthMaxAgeSeconds*time.Second {
		t.Fatalf("unset reauth window: got %v, want the default", got)
	}

	valid := func() *Config {
		c := Load()
		c.RepoDriver = "postgres"
		c.RevocationMode = RevocationModeSession
		c.StaffProjectID = "staff"
		return c
	}
	if err := valid().validateStaff(); err != nil {
		t.Fatalf("a valid staff project: %v", err)
	}
	for name, tc := range map[string]struct {
		mutate func(*Config)
		want   string
	}{
		"ttl revocation":   {func(c *Config) { c.RevocationMode = RevocationModeTTL }, "GATEWAY_REVOCATION_MODE=session"},
		"memory driver":    {func(c *Config) { c.RepoDriver = "memory" }, "GATEWAY_REPO_DRIVER=postgres"},
		"default project":  {func(c *Config) { c.StaffProjectID = c.DefaultProjectID }, "must not be the default project"},
		"padded id":        {func(c *Config) { c.StaffProjectID = " staff" }, "surrounding spaces"},
		"window too short": {func(c *Config) { c.StaffReauthMaxAgeSeconds = MinStaffReauthMaxAgeSeconds - 1 }, "GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS"},
		"window too long":  {func(c *Config) { c.StaffReauthMaxAgeSeconds = MaxStaffReauthMaxAgeSeconds + 1 }, "GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS"},
	} {
		c := valid()
		tc.mutate(c)
		if err := c.validateStaff(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
	c = valid()
	c.StaffReauthMaxAgeSeconds = MaxStaffReauthMaxAgeSeconds
	if err := c.validateStaff(); err != nil || c.StaffReauthMaxAge() != MaxStaffReauthMaxAgeSeconds*time.Second {
		t.Fatalf("the longest window: err=%v window=%v", err, c.StaffReauthMaxAge())
	}
}

// Selection falls back to the default tenant, so it is refused without one.
func TestTenantSelectionNeedsADefaultTenant(t *testing.T) {
	c := Load()
	c.TenantSelectionEnabled = true
	c.DefaultTenantID = " "
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_DEFAULT_TENANT_ID") {
		t.Fatalf("selection without a default tenant must be refused, got %v", err)
	}
	c.DefaultTenantID = "local"
	if err := c.Validate(); err != nil {
		t.Fatalf("selection with a default tenant: %v", err)
	}
}

// Tenant selection is opt-in.
func TestTenantSelectionEnabled_DefaultsOff(t *testing.T) {
	t.Setenv("GATEWAY_TENANT_SELECTION_ENABLED", "")
	if Load().TenantSelectionEnabled {
		t.Fatal("tenant selection must default off")
	}
	t.Setenv("GATEWAY_TENANT_SELECTION_ENABLED", "true")
	if !Load().TenantSelectionEnabled {
		t.Fatal("GATEWAY_TENANT_SELECTION_ENABLED=true must turn it on")
	}
}

func TestAccountClassificationBudget(t *testing.T) {
	clearGatewayEnv(t)
	c := Load()
	if c.RateLimitAccountClassificationPerIP != DefaultRateLimitAccountClassificationPerIP {
		t.Fatal("missing default classifier budget")
	}
	t.Setenv("GATEWAY_RATE_LIMIT_ACCOUNT_CLASSIFICATION_PER_IP", "7")
	c = Load()
	if c.RateLimitAccountClassificationPerIP != 7 {
		t.Fatal("ignored classifier budget")
	}
	c.RateLimitAccountClassificationPerIP = 0
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.RateLimitAccountClassificationPerIP != DefaultRateLimitAccountClassificationPerIP {
		t.Fatal("zero disabled the budget")
	}
	c.RateLimitAccountClassificationPerIP = -1
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_RATE_LIMIT_ACCOUNT_CLASSIFICATION_PER_IP") {
		t.Fatalf("negative classifier budget: %v", err)
	}
}

// Managed accounts are opt-in.
func TestManagedAccountsEnabled_DefaultsOff(t *testing.T) {
	t.Setenv("GATEWAY_MANAGED_ACCOUNTS_ENABLED", "")
	if Load().ManagedAccountsEnabled {
		t.Fatal("managed accounts must default off")
	}
	t.Setenv("GATEWAY_MANAGED_ACCOUNTS_ENABLED", "true")
	if !Load().ManagedAccountsEnabled {
		t.Fatal("GATEWAY_MANAGED_ACCOUNTS_ENABLED=true must turn them on")
	}
}

// Signing a managed account out must end its sessions at once, which only
// session revocation does.
func TestManagedAccountsNeedSessionRevocation(t *testing.T) {
	c := Load()
	c.ManagedAccountsEnabled = true
	c.RevocationMode = RevocationModeTTL
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_REVOCATION_MODE=session") {
		t.Fatalf("managed accounts under ttl revocation must be refused, got %v", err)
	}
	c.RevocationMode = RevocationModeSession
	if err := c.Validate(); err != nil {
		t.Fatalf("managed accounts under session revocation: %v", err)
	}
}

// A revoked session must stop on every replica soon: with managed accounts on,
// the session cache may hold one for at most a minute.
func TestManagedAccountsBoundTheSessionCache(t *testing.T) {
	c := Load()
	c.ManagedAccountsEnabled = true
	c.RevocationMode = RevocationModeSession
	c.SessionCacheTTLSeconds = MaxManagedAccountsSessionCacheTTLSeconds + 1
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_SESSION_CACHE_TTL_SECONDS") {
		t.Fatalf("a session cache past the bound must be refused, got %v", err)
	}
	c.SessionCacheTTLSeconds = MaxManagedAccountsSessionCacheTTLSeconds
	if err := c.Validate(); err != nil {
		t.Fatalf("a session cache at the bound: %v", err)
	}
	c.ManagedAccountsEnabled = false
	c.SessionCacheTTLSeconds = 3600
	if err := c.Validate(); err != nil {
		t.Fatalf("the bound applies only with managed accounts on: %v", err)
	}
}

// The per-tenant address-check budget cannot be switched off: zero selects
// the default and a negative value is refused.
func TestRateLimitManagedAddressCheckPerTenant(t *testing.T) {
	c := Load()
	c.RateLimitManagedAddressCheckPerTenant = 0
	if err := c.Validate(); err != nil || c.RateLimitManagedAddressCheckPerTenant != DefaultRateLimitManagedAddressCheckPerTenant {
		t.Fatalf("zero = %d %v, want the default", c.RateLimitManagedAddressCheckPerTenant, err)
	}
	c.RateLimitManagedAddressCheckPerTenant = -1
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_RATE_LIMIT_MANAGED_ADDRESS_CHECK_PER_TENANT") {
		t.Fatalf("negative = %v, want refused", err)
	}
	t.Setenv("GATEWAY_RATE_LIMIT_MANAGED_ADDRESS_CHECK_PER_TENANT", "7")
	if got := Load().RateLimitManagedAddressCheckPerTenant; got != 7 {
		t.Fatalf("env = %d, want 7", got)
	}
}

func TestManagedHelpLimits(t *testing.T) {
	c := &Config{}
	if c.ManagedHelpTenantLimit() != DefaultManagedHelpMaxPerTenant || c.ManagedHelpSourceLimit() != DefaultManagedHelpMaxPerSource {
		t.Fatalf("unset limits: got %d and %d, want the defaults", c.ManagedHelpTenantLimit(), c.ManagedHelpSourceLimit())
	}
	c.ManagedHelpMaxPerTenant, c.ManagedHelpMaxPerSource = 7, 2
	if c.ManagedHelpTenantLimit() != 7 || c.ManagedHelpSourceLimit() != 2 {
		t.Fatalf("set limits not answered: %+v", c)
	}
	c.ManagedHelpMaxPerTenant, c.ManagedHelpMaxPerSource = MaxManagedHelpMaxPerTenant+1, MaxManagedHelpMaxPerSource+1
	if c.ManagedHelpTenantLimit() != MaxManagedHelpMaxPerTenant || c.ManagedHelpSourceLimit() != MaxManagedHelpMaxPerSource {
		t.Fatalf("values over the cap are not capped: %+v", c)
	}
	for _, tc := range []struct {
		env string
		set func(*Config, int)
		max int
	}{
		{"GATEWAY_MANAGED_HELP_MAX_PER_TENANT", func(c *Config, v int) { c.ManagedHelpMaxPerTenant = v }, MaxManagedHelpMaxPerTenant},
		{"GATEWAY_MANAGED_HELP_MAX_PER_SOURCE", func(c *Config, v int) { c.ManagedHelpMaxPerSource = v }, MaxManagedHelpMaxPerSource},
	} {
		for _, v := range []int{-1, tc.max + 1} {
			c := Load()
			tc.set(c, v)
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.env) {
				t.Fatalf("%s=%d must be refused, got %v", tc.env, v, err)
			}
		}
	}
	t.Setenv("GATEWAY_MANAGED_HELP_MAX_PER_TENANT", "9")
	t.Setenv("GATEWAY_MANAGED_HELP_MAX_PER_SOURCE", "4")
	if c := Load(); c.ManagedHelpMaxPerTenant != 9 || c.ManagedHelpMaxPerSource != 4 {
		t.Fatalf("env not read: %+v", c)
	}
}

// An access token issued to a managed account lasts a minute at most where
// managed accounts are on, and never longer than any other token.
func TestManagedAccessTokenExpiry(t *testing.T) {
	c := &Config{JWTExpirySeconds: 900}
	if got := c.ManagedAccessTokenExpiry(); got != DefaultManagedAccessTokenExpirySeconds*time.Second {
		t.Fatalf("unset = %v, want the default", got)
	}
	c.ManagedAccessTokenExpirySeconds = 30
	if got := c.ManagedAccessTokenExpiry(); got != 30*time.Second {
		t.Fatalf("set = %v, want 30s", got)
	}
	c.ManagedAccessTokenExpirySeconds = 3600
	if got := c.ManagedAccessTokenExpiry(); got != MaxManagedAccessTokenExpirySeconds*time.Second {
		t.Fatalf("an hour with managed accounts off = %v, want the one-minute ceiling", got)
	}
	c.ManagedAccessTokenExpirySeconds = 30
	c.JWTExpirySeconds = 20
	if got := c.ManagedAccessTokenExpiry(); got != 20*time.Second {
		t.Fatalf("over the access-token expiry = %v, want it capped at 20s", got)
	}

	on := Load()
	on.RepoDriver, on.ManagedAccountsEnabled, on.RevocationMode = "postgres", true, RevocationModeSession
	on.ManagedAccessTokenExpirySeconds = MaxManagedAccessTokenExpirySeconds + 1
	if err := on.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS") {
		t.Fatalf("over a minute with managed accounts on = %v, want refused", err)
	}
	on.ManagedAccessTokenExpirySeconds = MaxManagedAccessTokenExpirySeconds
	if err := on.Validate(); err != nil && strings.Contains(err.Error(), "GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS") {
		t.Fatalf("a minute is allowed: %v", err)
	}
	off := Load()
	off.ManagedAccessTokenExpirySeconds = -1
	if err := off.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS") {
		t.Fatalf("negative = %v, want refused", err)
	}
	t.Setenv("GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS", "45")
	if got := Load().ManagedAccessTokenExpirySeconds; got != 45 {
		t.Fatalf("env = %d, want 45", got)
	}
}
