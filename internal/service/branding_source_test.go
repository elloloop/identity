package service

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// hostBrandedConfig is a server that configured every branding default, so a
// leak of any of them into a project is visible.
func hostBrandedConfig() *config.Config {
	return &config.Config{
		SMTPFrom:               "transport@host.example",
		EmailBrandProductName:  "Host Product",
		EmailBrandFrom:         "brand@host.example",
		EmailBrandFromName:     "Host Name",
		EmailBrandLogoURL:      "https://host.example/logo.png",
		EmailBrandPrimaryColor: "#123456",
		EmailBrandSupportEmail: "support@host.example",
		EmailListUnsubscribe:   "<mailto:unsub@host.example>",
		TOTPIssuer:             "Host Issuer",
	}
}

func inBrandingScope(projectID string, branding ProjectBrandingConfig, products ProjectProductsConfig) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{ProjectID: projectID, Branding: branding, Products: products})
}

// A project that did not choose the host's defaults shows none of them,
// whatever the host configured and whichever way the project spells "none".
func TestResolveBranding_WithoutAChoiceNothingOfTheHostsAppears(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"", IntegrationSourceNone, IntegrationSourceProject} {
		t.Run("source "+source, func(t *testing.T) {
			t.Parallel()
			b := resolveBranding(inBrandingScope("acme", ProjectBrandingConfig{Source: source}, nil), hostBrandedConfig(), "")

			assert.Empty(t, b.productName)
			assert.Empty(t, b.fromName)
			assert.Empty(t, b.logoURL)
			assert.Empty(t, b.primaryColor)
			assert.Empty(t, b.supportEmail)
			assert.Empty(t, b.listUnsubscribe)
			assert.Equal(t, "transport@host.example", b.from, "an unset From is the transport's own, never the host's brand")
			assert.Equal(t, config.DefaultTOTPIssuer, b.totpIssuer, "the issuer is the neutral default, not the host's")
		})
	}
}

func TestResolveBranding_HostDefaultFillsOnlyTheFieldsTheProjectLeavesEmpty(t *testing.T) {
	t.Parallel()
	own := ProjectBrandingConfig{
		Source: IntegrationSourceHostDefault, ProductName: "Acme", ListUnsubscribe: "<mailto:unsub@acme.example>",
	}
	b := resolveBranding(inBrandingScope("acme", own, nil), hostBrandedConfig(), "")

	assert.Equal(t, "Acme", b.productName)
	assert.Equal(t, "<mailto:unsub@acme.example>", b.listUnsubscribe)
	assert.Equal(t, "brand@host.example", b.from)
	assert.Equal(t, "Host Name", b.fromName)
	assert.Equal(t, "https://host.example/logo.png", b.logoURL)
	assert.Equal(t, "#123456", b.primaryColor)
	assert.Equal(t, "support@host.example", b.supportEmail)
}

// A value set for one project never reaches another, and a project's choice
// of the host's defaults is its own.
func TestResolveBranding_ProjectsShareNothing(t *testing.T) {
	t.Parallel()
	cfg := hostBrandedConfig()
	acme := ProjectBrandingConfig{
		ProductName: "Acme", EmailFromName: "Acme Team", LogoURL: "https://acme.example/logo.png", PrimaryColor: "#aa0000",
		SupportEmail: "help@acme.example", ListUnsubscribe: "<mailto:stop@acme.example>", TOTPIssuer: "Acme Auth",
		TermsURL: "https://acme.example/terms", PrivacyURL: "https://acme.example/privacy",
	}
	globex := ProjectBrandingConfig{Source: IntegrationSourceHostDefault}
	initech := ProjectBrandingConfig{}

	gotAcme := resolveBranding(inBrandingScope("acme", acme, nil), cfg, "")
	assert.Equal(t, "Acme", gotAcme.productName)
	assert.Equal(t, "Acme Auth", gotAcme.totpIssuer)
	assert.Equal(t, "https://acme.example/terms", gotAcme.termsURL)

	gotGlobex := resolveBranding(inBrandingScope("globex", globex, nil), cfg, "")
	assert.Equal(t, "Host Product", gotGlobex.productName)
	assert.Equal(t, "Host Issuer", gotGlobex.totpIssuer)

	gotInitech := resolveBranding(inBrandingScope("initech", initech, nil), cfg, "")
	assert.Empty(t, gotInitech.productName)
	assert.Equal(t, config.DefaultTOTPIssuer, gotInitech.totpIssuer)
	for name, got := range map[string]resolvedBranding{"globex": gotGlobex, "initech": gotInitech} {
		for _, acmes := range []string{got.productName, got.fromName, got.logoURL, got.primaryColor, got.supportEmail, got.listUnsubscribe, got.termsURL, got.privacyURL, got.totpIssuer} {
			assert.NotContains(t, acmes, "acme", "%s shows a value of acme's", name)
			assert.NotContains(t, acmes, "Acme", "%s shows a value of acme's", name)
		}
	}
}

// The legal pages have no server default: a project that chose the host's
// defaults still has none unless it set them.
func TestResolveBranding_LegalPagesAreNeverTheHosts(t *testing.T) {
	t.Parallel()
	b := resolveBranding(inBrandingScope("acme", ProjectBrandingConfig{Source: IntegrationSourceHostDefault}, nil), hostBrandedConfig(), "")
	assert.Empty(t, b.termsURL)
	assert.Empty(t, b.privacyURL)

	products := ProjectProductsConfig{"kids": {Branding: ProjectBrandingConfig{PrivacyURL: "https://kids.acme.example/privacy"}}}
	project := ProjectBrandingConfig{TermsURL: "https://acme.example/terms", PrivacyURL: "https://acme.example/privacy"}
	kids := resolveBranding(inBrandingScope("acme", project, products), hostBrandedConfig(), "kids")
	assert.Equal(t, "https://acme.example/terms", kids.termsURL, "a product that sets none takes the project's")
	assert.Equal(t, "https://kids.acme.example/privacy", kids.privacyURL, "a product's own page wins")
}

// A product's block inherits the project's choice: it cannot reach the host's
// defaults on its own.
func TestResolveBranding_AProductFollowsItsProjectsSource(t *testing.T) {
	t.Parallel()
	products := ProjectProductsConfig{"kids": {Branding: ProjectBrandingConfig{ProductName: "Acme Kids"}}}
	optedOut := resolveBranding(inBrandingScope("acme", ProjectBrandingConfig{}, products), hostBrandedConfig(), "kids")
	assert.Equal(t, "Acme Kids", optedOut.productName)
	assert.Empty(t, optedOut.supportEmail)

	optedIn := resolveBranding(inBrandingScope("acme", ProjectBrandingConfig{Source: IntegrationSourceHostDefault}, products), hostBrandedConfig(), "kids")
	assert.Equal(t, "Acme Kids", optedIn.productName)
	assert.Equal(t, "support@host.example", optedIn.supportEmail)
}

// With no project resolved at all there is nothing to share with: the host's
// defaults are the deployment's own.
func TestResolveBranding_NoProjectIsTheHostsOwn(t *testing.T) {
	t.Parallel()
	b := resolveBranding(context.Background(), hostBrandedConfig(), "")
	assert.Equal(t, "Host Product", b.productName)
	assert.Equal(t, "brand@host.example", b.from)
	assert.Equal(t, "Host Issuer", b.totpIssuer)
}

func TestResolveBranding_TOTPIssuerPrecedence(t *testing.T) {
	t.Parallel()
	cfg := hostBrandedConfig()
	products := ProjectProductsConfig{
		"kids":  {Branding: ProjectBrandingConfig{TOTPIssuer: "Acme Kids Auth"}},
		"teens": {Branding: ProjectBrandingConfig{ProductName: "Acme Teens"}},
		"colon": {Branding: ProjectBrandingConfig{ProductName: "Acme: Kids"}},
	}
	for _, tc := range []struct {
		name    string
		project ProjectBrandingConfig
		product string
		want    string
	}{
		{"the product's issuer wins", ProjectBrandingConfig{TOTPIssuer: "Acme Auth", ProductName: "Acme"}, "kids", "Acme Kids Auth"},
		{"then the project's issuer", ProjectBrandingConfig{TOTPIssuer: "Acme Auth", ProductName: "Acme"}, "", "Acme Auth"},
		{"then the host's issuer, if chosen", ProjectBrandingConfig{Source: IntegrationSourceHostDefault}, "", "Host Issuer"},
		{"the host's issuer wins over the product name, so enrolled accounts keep their label", ProjectBrandingConfig{Source: IntegrationSourceHostDefault, ProductName: "Acme"}, "teens", "Host Issuer"},
		{"the project's issuer wins over the host's", ProjectBrandingConfig{Source: IntegrationSourceHostDefault, TOTPIssuer: "Acme Auth"}, "", "Acme Auth"},
		{"then the product's name", ProjectBrandingConfig{ProductName: "Acme"}, "teens", "Acme Teens"},
		{"then the project's name", ProjectBrandingConfig{ProductName: "Acme"}, "", "Acme"},
		{"a name with a colon is no issuer", ProjectBrandingConfig{ProductName: "Acme: Files"}, "", config.DefaultTOTPIssuer},
		{"a name with a colon does not reach the host's issuer without the choice", ProjectBrandingConfig{Source: IntegrationSourceNone, ProductName: "Acme: Files"}, "", config.DefaultTOTPIssuer},
		{"a name too long is no issuer", ProjectBrandingConfig{ProductName: strings.Repeat("a", config.MaxTOTPIssuerLen+1)}, "", config.DefaultTOTPIssuer},
		{"a name with a space at the end is no issuer", ProjectBrandingConfig{ProductName: "Acme "}, "", config.DefaultTOTPIssuer},
		{"a valid project name is used when the product's is not", ProjectBrandingConfig{ProductName: "Acme"}, "colon", "Acme"},
		{"else the neutral default", ProjectBrandingConfig{}, "", config.DefaultTOTPIssuer},
		{"the host's brand is not an issuer", ProjectBrandingConfig{Source: IntegrationSourceNone}, "", config.DefaultTOTPIssuer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, resolveBranding(inBrandingScope("acme", tc.project, products), cfg, tc.product).totpIssuer)
		})
	}
}

// The authenticator label a project's account is enrolled with is the
// project's, and a project that chose nothing never carries the host's.
func TestBeginTotpSetup_IssuerIsTheProjects(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	svc.cfg.TOTPIssuer = "Host Issuer"
	issuerOf := func(ctx context.Context, email string) string {
		t.Helper()
		user := seedUser(repo, email, "", "active")
		_, qrURI, _, err := svc.BeginTotpSetup(ctx, user.ID, SessionSignIn{})
		require.NoError(t, err)
		parsed, err := url.Parse(qrURI)
		require.NoError(t, err)
		return parsed.Query().Get("issuer")
	}

	assert.Equal(t, "Acme Auth", issuerOf(inBrandingScope("acme", ProjectBrandingConfig{TOTPIssuer: "Acme Auth"}, nil), "a@example.com"))
	assert.Equal(t, config.DefaultTOTPIssuer, issuerOf(inBrandingScope("initech", ProjectBrandingConfig{}, nil), "b@example.com"))
	assert.Equal(t, "Host Issuer", issuerOf(inBrandingScope("globex", ProjectBrandingConfig{Source: IntegrationSourceHostDefault}, nil), "c@example.com"))
	assert.Equal(t, "Acme Kids", issuerOf(
		WithProduct(inBrandingScope("acme", ProjectBrandingConfig{}, ProjectProductsConfig{"kids": {Branding: ProjectBrandingConfig{TOTPIssuer: "Acme Kids"}}}), "kids"),
		"d@example.com"))
}

// The same through a send: a reset email of a project that chose nothing
// carries none of the host's branding, and one that chose it carries it.
func TestRequestPasswordReset_HostBrandingOnlyWhereChosen(t *testing.T) {
	for _, tc := range []struct {
		name    string
		project ProjectBrandingConfig
		hosts   bool
	}{
		{"no choice", ProjectBrandingConfig{TermsURL: "https://acme.example/terms"}, false},
		{"host_default", ProjectBrandingConfig{Source: IntegrationSourceHostDefault, TermsURL: "https://acme.example/terms"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, repo, rec := newAuthSvcWithMailer(t)
			host := hostBrandedConfig()
			svc.cfg.EmailBrandProductName, svc.cfg.EmailBrandFrom, svc.cfg.EmailBrandFromName = host.EmailBrandProductName, host.EmailBrandFrom, host.EmailBrandFromName
			svc.cfg.EmailBrandSupportEmail, svc.cfg.EmailListUnsubscribe = host.EmailBrandSupportEmail, host.EmailListUnsubscribe
			ctx := WithProjectScope(context.Background(), &ProjectScope{
				ProjectID: "acme", Access: ProjectAccessConfig{Mode: AccessModeOpen}, Branding: tc.project, EmailDelivery: testHostMail, Links: hostLinksChoice,
			})
			seedUser(repo, "alice@test.com", "x", "active")

			require.NoError(t, svc.RequestPasswordReset(ctx, "alice@test.com", EmailLinkParams{}))
			sent := rec.Sent()
			require.Len(t, sent, 1)
			msg := sent[0]

			assert.Contains(t, msg.HTML, "https://acme.example/terms", "the project's own legal page is linked either way")
			assert.Contains(t, msg.Text, "https://acme.example/terms")
			if tc.hosts {
				assert.Equal(t, `"Host Name" <brand@host.example>`, msg.From)
				assert.Equal(t, "support@host.example", msg.ReplyTo)
				assert.Equal(t, "<mailto:unsub@host.example>", msg.ListUnsubscribe)
				assert.Contains(t, msg.HTML, "Host Product")
				return
			}
			assert.Equal(t, svc.cfg.SMTPFrom, msg.From)
			assert.Empty(t, msg.ReplyTo)
			assert.Empty(t, msg.ListUnsubscribe)
			for _, hosts := range []string{"Host Product", "host.example", "Host Name"} {
				assert.False(t, strings.Contains(msg.HTML, hosts) || strings.Contains(msg.Text, hosts), "the email shows %q of the host's", hosts)
			}
		})
	}
}
