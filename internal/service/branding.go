package service

import (
	"context"
	"strings"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/email"
)

// resolvedBranding is the effective branding for a single send: the branding
// of the product the send is for (config_json products.<slug>.branding), over
// the request's per-project branding (config_json branding.*), over the host's
// defaults (GATEWAY_EMAIL_BRAND_*, GATEWAY_EMAIL_LIST_UNSUBSCRIBE,
// GATEWAY_TOTP_ISSUER), which a project has only when its branding.source is
// host_default. It is the single place that precedence is decided, so every
// email send path stays consistent. The link base is the exception: the
// deployment's is kept apart from the product's or project's, because the
// console sits between them for the developer project's accounts
// (emailLinkURL decides).
type resolvedBranding struct {
	productName     string
	from            string
	fromName        string
	logoURL         string
	primaryColor    string
	supportEmail    string
	listUnsubscribe string
	termsURL        string
	privacyURL      string
	// totpIssuer is the issuer authenticator apps show for the account.
	totpIssuer string
	// linkBaseURL is the base the product or the project names for the
	// pages that redeem its emailed links; deploymentLinkBaseURL is
	// GATEWAY_EMAIL_LINK_BASE_URL. Either may be empty.
	linkBaseURL           string
	deploymentLinkBaseURL string
}

// resolveBranding computes the effective branding for a send for product (a
// normalized slug, or "" when it names no product) in the request in ctx.
//
// Precedence per field: the project's value for product (when set) >
// per-project value > the host's default, which applies only when the
// project's branding.source is host_default, or when no project is resolved
// at all (a single-project deployment with nothing to share with). A field
// none of them sets is empty: never another project's, never the host's
// without that choice. For the From address, an empty result is the
// transport's own (GATEWAY_SMTP_FROM). The link base's host default stays
// apart (see resolvedBranding).
func resolveBranding(ctx context.Context, cfg *config.Config, product string) resolvedBranding {
	var p, prod, host ProjectBrandingConfig
	scope := ProjectScopeFromContext(ctx)
	if scope != nil {
		p = scope.Branding
		prod = scope.Products[product].Branding
	}
	// With no project resolved there is nothing to share with: the host's
	// defaults are the deployment's own.
	if scope == nil || sourceForProject(cfg, scope.ProjectID, p.Source, true) == IntegrationSourceHostDefault {
		host = hostBranding(cfg)
	}
	// pick returns the product value, else the project value, when one is
	// set; otherwise the host's.
	pick := func(product, project, host string) string {
		for _, v := range []string{product, project} {
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
		return host
	}
	from := pick(prod.EmailFrom, p.EmailFrom, host.EmailFrom)
	if strings.TrimSpace(from) == "" {
		from = cfg.SMTPFrom
	}
	productName := pick(prod.ProductName, p.ProductName, host.ProductName)
	totpIssuer := resolveTOTPIssuer(prod, p, host)
	return resolvedBranding{
		productName:     productName,
		from:            from,
		fromName:        pick(prod.EmailFromName, p.EmailFromName, host.EmailFromName),
		logoURL:         pick(prod.LogoURL, p.LogoURL, host.LogoURL),
		primaryColor:    pick(prod.PrimaryColor, p.PrimaryColor, host.PrimaryColor),
		supportEmail:    pick(prod.SupportEmail, p.SupportEmail, host.SupportEmail),
		listUnsubscribe: pick(prod.ListUnsubscribe, p.ListUnsubscribe, host.ListUnsubscribe),
		termsURL:        pick(prod.TermsURL, p.TermsURL, ""),
		privacyURL:      pick(prod.PrivacyURL, p.PrivacyURL, ""),
		totpIssuer:      totpIssuer,
		linkBaseURL:     pick(prod.EmailLinkBaseURL, p.EmailLinkBaseURL, ""),
		// The deployment's base reaches a link only where neither names one.
		deploymentLinkBaseURL: cfg.EmailLinkBaseURL,
	}
}

// resolveTOTPIssuer is the issuer authenticator apps show: the product's or the
// project's own issuer, then the host's where the project chose its defaults,
// then the project's own product name, then the neutral default. The host's
// comes before the name so a project that adopted the host's defaults keeps
// the label its accounts are already enrolled with: before there were
// per-project names, the host's was the only issuer. The name is never the
// host's, which is a brand of its own and not the label GATEWAY_TOTP_ISSUER
// names, and is used only when it is a valid issuer: a colon in a product name
// would split the label in the authenticator.
func resolveTOTPIssuer(prod, project, host ProjectBrandingConfig) string {
	for _, issuer := range []string{prod.TOTPIssuer, project.TOTPIssuer, host.TOTPIssuer} {
		if strings.TrimSpace(issuer) != "" {
			return issuer
		}
	}
	for _, name := range []string{prod.ProductName, project.ProductName} {
		if strings.TrimSpace(name) != "" && config.ValidateTOTPIssuer(name) == nil {
			return name
		}
	}
	return config.DefaultTOTPIssuer
}

// hostBranding is the host's defaults as a branding block.
func hostBranding(cfg *config.Config) ProjectBrandingConfig {
	return ProjectBrandingConfig{
		ProductName:     cfg.EmailBrandProductName,
		EmailFrom:       cfg.EmailBrandFrom,
		EmailFromName:   cfg.EmailBrandFromName,
		LogoURL:         cfg.EmailBrandLogoURL,
		PrimaryColor:    cfg.EmailBrandPrimaryColor,
		SupportEmail:    cfg.EmailBrandSupportEmail,
		ListUnsubscribe: cfg.EmailListUnsubscribe,
		TOTPIssuer:      cfg.TOTPIssuer,
	}
}

// fromHeader builds the From header value. When a display name is configured it
// produces "Name <addr>"; otherwise the bare address (today's output). Returns
// "" when no address is configured, matching today's behaviour of leaving the
// transport's default From in place.
func (b resolvedBranding) fromHeader() string {
	addr := strings.TrimSpace(b.from)
	if addr == "" {
		return ""
	}
	name := strings.TrimSpace(b.fromName)
	if name == "" {
		return addr
	}
	return formatAddress(name, addr)
}

// applyTo fills the branding-driven envelope fields (From, Reply-To,
// List-Unsubscribe) on a message. Body fields are set by the caller.
func (b resolvedBranding) applyTo(m *email.Message) {
	if h := b.fromHeader(); h != "" {
		m.From = h
	}
	if support := strings.TrimSpace(b.supportEmail); support != "" {
		m.ReplyTo = support
	}
	if lu := strings.TrimSpace(b.listUnsubscribe); lu != "" {
		m.ListUnsubscribe = lu
	}
}

// templateData merges the branding fields into a template data map so every
// email template can render product name, logo, colour, support address and
// legal links.
// An unset field is added as an empty string, which templates render as today's
// output (the field simply does not appear). The caller's existing keys are
// preserved.
func (b resolvedBranding) templateData(data map[string]any) map[string]any {
	if data == nil {
		data = map[string]any{}
	}
	data["ProductName"] = b.productName
	data["LogoURL"] = b.logoURL
	data["PrimaryColor"] = b.primaryColor
	data["SupportEmail"] = b.supportEmail
	data["TermsURL"] = b.termsURL
	data["PrivacyURL"] = b.privacyURL
	return data
}

// formatAddress renders a display-name + address pair as an RFC 5322 mailbox.
// The name is quoted so a comma or other special character cannot break the
// header. Mirrors mail.Address.String without allocating the struct per call
// for an empty name (handled by the caller).
func formatAddress(name, addr string) string {
	escaped := strings.ReplaceAll(name, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `" <` + addr + ">"
}
