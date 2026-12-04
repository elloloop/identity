package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/config"
)

// ProjectLinksConfig is the project's "links" section: the addresses of the
// pages the emails and the cross-device login QR code it sends point at. A
// project's links are its own. The server's GATEWAY_APP_BASE_URL,
// GATEWAY_EMAIL_LINK_BASE_URL, GATEWAY_TENANT_INVITATION_PAGE_URL and
// GATEWAY_TENANT_MEMBERS_PAGE_URL are host defaults, used for a project only
// when it chose them with Source "host_default". Where a link has no address,
// the send is refused rather than pointed at someone else's.
type ProjectLinksConfig struct {
	// Source decides whether the host's link defaults are used for a field
	// the project leaves empty (IntegrationSourceHostDefault). Empty is none.
	Source string `json:"source"`

	// AppBaseURL is the public address of the project's app. Emailed links
	// that go to the app (magic link, email change, account setup, tenant
	// invitation by default) and the cross-device login QR code are built on
	// it. Empty uses the project's primary auth domain, then the host's
	// default when the project chose it.
	AppBaseURL string `json:"app_base_url"`

	// TenantInvitationPageURL is the page a tenant-invitation email links to
	// when the project's app accepts invitations somewhere other than
	// /auth/accept-invitation on its app base. Empty uses the host's default
	// when the project chose it, else the app base.
	TenantInvitationPageURL string `json:"tenant_invitation_page_url"`

	// TenantMembersPageURL is the page where a tenant's owners and admins
	// manage its members, for the Open Members button of a help notice.
	// Empty uses the host's default when the project chose it, else the
	// notice has no button.
	TenantMembersPageURL string `json:"tenant_members_page_url"`
}

// source is the project's source for the host's link defaults: none when it
// chose none.
func (l ProjectLinksConfig) source() string {
	if l.Source == "" {
		return IntegrationSourceNone
	}
	return l.Source
}

// linkBases are the addresses of cfg that decide where an emailed token or a
// page the server links to goes, by their path in config_json. A change to
// any of them is a change to where people are sent, so it is held to a
// stricter rule than the rest of the config (checkLinkBaseChange).
func (c ProjectConfig) linkBases() map[string]string {
	bases := map[string]string{
		"links.app_base_url":               c.Links.AppBaseURL,
		"links.tenant_invitation_page_url": c.Links.TenantInvitationPageURL,
		"links.tenant_members_page_url":    c.Links.TenantMembersPageURL,
		"branding.email_link_base_url":     c.Branding.EmailLinkBaseURL,
	}
	for slug, product := range c.Products {
		bases["products."+slug+".branding.email_link_base_url"] = product.Branding.EmailLinkBaseURL
	}
	return bases
}

func (l ProjectLinksConfig) validate() error {
	if err := validateIntegrationSource("links.source", l.Source); err != nil {
		return err
	}
	for field, value := range map[string]string{
		"links.app_base_url":               l.AppBaseURL,
		"links.tenant_invitation_page_url": l.TenantInvitationPageURL,
		"links.tenant_members_page_url":    l.TenantMembersPageURL,
	} {
		if err := validateLinkAddress(field, value); err != nil {
			return err
		}
	}
	return nil
}

// maxLinkAddressLen bounds an address a project's links name.
const maxLinkAddressLen = 2048

// validateLinkAddress holds an address that emailed links are built on to the
// rules every such address obeys (config.ValidateEmailedLinkURL), and to a
// length a mail client will carry.
func validateLinkAddress(field, value string) error {
	if len(value) > maxLinkAddressLen {
		return fmt.Errorf("%s must be at most %d bytes", field, maxLinkAddressLen)
	}
	if err := config.ValidateEmailedLinkURL(value); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	return nil
}

// ErrLinkBaseUnavailable is returned when a link has no address to be built
// on: the project has not set one, has no primary auth domain, and did not
// choose the host's defaults. It is a property of the project, the same for
// every recipient, so it says nothing about any account.
var ErrLinkBaseUnavailable = errors.New("link_base_unavailable: the project has no address to build its links on")

// resolvedLinks are the addresses a request's links are built on, each from
// the product or project that owns it and, only where the project chose the
// host's defaults (or no project is resolved), from the server.
type resolvedLinks struct {
	// appBase is the app address, without a trailing slash; "" when there is
	// none.
	appBase string
	// emailLinkBase is the base the product or the project names for the pages
	// that redeem a password reset or an email verification, and
	// hostEmailLinkBase the host's (only where the project chose the host's
	// link defaults). They are apart because the console's pages come
	// between them. Both "" keeps the pages on appBase.
	emailLinkBase     string
	hostEmailLinkBase string
	// tenantInvitationPage is the tenant-invitation page; "" keeps it on
	// appBase.
	tenantInvitationPage string
	// tenantMembersPage is the members page; "" means there is none.
	tenantMembersPage string
}

// resolveLinks reads the links of the request's project, and of product within
// it. It is the one place a server link default is let into a project's links.
func resolveLinks(ctx context.Context, cfg *config.Config, product string) resolvedLinks {
	var project ProjectLinksConfig
	var projectEmailBase, productEmailBase, primaryAuthDomain string
	useHost := true
	if scope := ProjectScopeFromContext(ctx); scope != nil {
		project = scope.Links
		projectEmailBase = scope.Branding.EmailLinkBaseURL
		productEmailBase = scope.Products[product].Branding.EmailLinkBaseURL
		primaryAuthDomain = scope.PrimaryAuthDomain
		useHost = sourceForProject(cfg, scope.ProjectID, project.Source, true) == IntegrationSourceHostDefault
	}
	var host resolvedLinks
	if useHost && cfg != nil {
		host = resolvedLinks{
			appBase:              cfg.AppBaseURL,
			emailLinkBase:        cfg.EmailLinkBaseURL,
			tenantInvitationPage: cfg.TenantInvitationPageURL,
			tenantMembersPage:    cfg.TenantMembersPageURL,
		}
		if host.appBase == "" {
			host.appBase = config.DefaultAppBaseURL
		}
	}
	appBase := firstNonEmpty(project.AppBaseURL, authDomainOrigin(primaryAuthDomain), host.appBase)
	return resolvedLinks{
		appBase:              strings.TrimRight(appBase, "/"),
		emailLinkBase:        strings.TrimRight(firstNonEmpty(productEmailBase, projectEmailBase), "/"),
		hostEmailLinkBase:    strings.TrimRight(host.emailLinkBase, "/"),
		tenantInvitationPage: firstNonEmpty(project.TenantInvitationPageURL, host.tenantInvitationPage),
		tenantMembersPage:    firstNonEmpty(project.TenantMembersPageURL, host.tenantMembersPage),
	}
}

// firstNonEmpty is the first of values that is not blank.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// appBaseURL is the public address of the request's app, with any trailing
// slash trimmed so callers can concatenate "/auth/foo". It is the project's
// own (links.app_base_url, else its primary auth domain, so a user sees an
// address on the product's own domain), or the host's where the project
// chose the host's defaults. A project with neither has none: the caller
// refuses to send rather than point a link at the host's app.
func appBaseURL(ctx context.Context, cfg *config.Config) (string, error) {
	base := resolveLinks(ctx, cfg, "").appBase
	if base == "" {
		return "", ErrLinkBaseUnavailable
	}
	return base, nil
}
