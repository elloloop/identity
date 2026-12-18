package service

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/elloloop/identity/internal/observability"

	"github.com/elloloop/identity/internal/config"
)

// The pages that redeem an emailed token, and the query parameters of the link
// to them. Together they are the contract with whatever serves those pages: the
// app at the app base URL (under appAuthPathPrefix); for a password reset or an
// email verification, the page emailLinkURL locates; for a tenant invitation,
// the project's tenant-invitation page when it has one.
const (
	emailLinkPageResetPassword = "reset-password"
	emailLinkPageVerifyEmail   = "verify-email"

	// emailLinkPageAcceptInvitation is the page, under appAuthPathPrefix on
	// the app base URL, that both kinds of invitation land on by default: an
	// InviteUser account-setup link always, and a tenant invitation's link
	// when the project has no tenant-invitation page. The two tokens
	// look alike, so a page there that serves both must try both redemptions.
	emailLinkPageAcceptInvitation = "accept-invitation"

	// appAuthPathPrefix is where the pages sit below the app base URL when no
	// other place is configured for them.
	appAuthPathPrefix = "/auth/"

	emailLinkParamToken    = "token"
	emailLinkParamProduct  = "product"
	emailLinkParamRedirect = "redirect"
)

// productSlugPattern is the shape a product slug must have, once normalized
// (normalizeProductSlug), to be put on an emailed link: lower-case letters,
// digits, '-' and '_', starting with a letter or digit, at most 64 long.
var productSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// EmailLinkParams is what a caller may add to the link in a password-reset or
// email-verification email besides the token. Both fields are optional and are
// untrusted until checkEmailLinkParams admits them.
type EmailLinkParams struct {
	// Product is the slug of the product the request is for (e.g.
	// "acme"), with the semantics of the hosted hub's ?product= query.
	Product string
	// ReturnTo is the app URL the landing page sends the user back to.
	ReturnTo string
}

// emailLink is an EmailLinkParams that checkEmailLinkParams admitted: the
// product normalized and well-formed, the return_to on the allowlist. Email
// sends take this type rather than EmailLinkParams so that an unchecked URL
// cannot reach a message. The zero value adds nothing to the link.
type emailLink struct {
	product  string
	returnTo string
}

// checkEmailLinkParams admits the caller's link parameters or fails with
// ErrInvalidArgument. A return_to must match the project's return-URL
// allowlist (ReturnAllowlist) — the one hosted OAuth and magic links check —
// so an email can never carry an attacker's redirect. The check reads only the
// request and the project's allowlist, so its answer is the same for every
// email address and cannot be used to probe for an account.
func (s *AuthService) checkEmailLinkParams(ctx context.Context, p EmailLinkParams) (emailLink, error) {
	product := normalizeProductSlug(p.Product)
	if product != "" && !productSlugPattern.MatchString(product) {
		observability.LoggerFor(ctx, s.logger).Info("email_link_product_rejected")
		return emailLink{}, fmt.Errorf("%w: product is not a valid product slug", ErrInvalidArgument)
	}
	returnTo := strings.TrimSpace(p.ReturnTo)
	if returnTo == "" {
		return emailLink{product: product}, nil
	}
	allow, err := s.ReturnAllowlist(ctx)
	if err != nil {
		return emailLink{}, err
	}
	if !allow.Allows(returnTo) {
		observability.LoggerFor(ctx, s.logger).Info("email_link_return_to_rejected")
		return emailLink{}, fmt.Errorf("%w: return_to is not allowed", ErrInvalidArgument)
	}
	return emailLink{product: product, returnTo: returnTo}, nil
}

// ConsoleEmailLinks locates the console's page for the emailed links of the
// accounts it serves, the developer project's. The project console implements
// it; a server without a console has none.
type ConsoleEmailLinks interface {
	// ConsoleEmailLink is the link to the console page that redeems rawToken
	// for page, or ok=false when ctx's project is not the console's or the
	// console does not redeem page.
	ConsoleEmailLink(ctx context.Context, page, rawToken string) (link string, ok bool, err error)
}

// emailLinkURL is the link a password-reset or email-verification email
// carries to page, with token and the checked link parameters. It points at
// the first of:
//
//  1. the base the product or the project names
//     (branding.email_link_base_url), whose owner serves the pages there;
//  2. the console, for an account of the developer project: the console is
//     that project's app, and a page elsewhere could not name the project to
//     redeem the token in;
//  3. the host's base (GATEWAY_EMAIL_LINK_BASE_URL), where the project chose
//     the host's link defaults;
//  4. /auth/ on the request's app base URL, which a project without one
//     cannot send to (ErrLinkBaseUnavailable).
func (s *AuthService) emailLinkURL(ctx context.Context, page, token string, link emailLink) (string, error) {
	links := resolveLinks(ctx, s.cfg, link.product)
	if links.emailLinkBase == "" && s.consoleLinks != nil {
		consoleLink, ok, err := s.consoleLinks.ConsoleEmailLink(ctx, page, token)
		if err != nil {
			return "", fmt.Errorf("locating the console's %s page: %w", page, err)
		}
		if ok {
			return consoleLink, nil
		}
	}
	pageURL, err := links.emailPageURL(page)
	if err != nil {
		return "", err
	}
	return buildEmailLink(pageURL, token, link), nil
}

// emailPageURL locates page outside the console. A link base, when one is
// set, wins over the app base, because whoever set it serves these pages
// there; otherwise the page is under /auth/ on the app base.
func (l resolvedLinks) emailPageURL(page string) (string, error) {
	if base := firstNonEmpty(l.emailLinkBase, l.hostEmailLinkBase); base != "" {
		return base + "/" + page, nil
	}
	if l.appBase == "" {
		return "", ErrLinkBaseUnavailable
	}
	return l.appBase + appAuthPathPrefix + page, nil
}

// tenantMembersLink is the link to the members page of tenantID, or "" when
// the project has no such page.
func tenantMembersLink(ctx context.Context, cfg *config.Config, tenantID string) string {
	page := resolveLinks(ctx, cfg, "").tenantMembersPage
	if page == "" {
		return ""
	}
	return page + "?tenant_id=" + url.QueryEscape(tenantID)
}

// tenantInvitationLink is the link a tenant-invitation email carries. The
// project's tenant-invitation page (or the host's, where the project chose
// the host's link defaults), when set, wins over its app base, because the
// project accepts its tenant invitations in that one place; otherwise the
// page is /auth/accept-invitation on the app base, which a project without
// one cannot send to (ErrLinkBaseUnavailable).
func tenantInvitationLink(ctx context.Context, cfg *config.Config, token string) (string, error) {
	links := resolveLinks(ctx, cfg, "")
	page := links.tenantInvitationPage
	if page == "" {
		if links.appBase == "" {
			return "", ErrLinkBaseUnavailable
		}
		page = links.appBase + appAuthPathPrefix + emailLinkPageAcceptInvitation
	}
	return buildEmailLink(page, token, emailLink{}), nil
}

// buildEmailLink appends the token, then the product and the return_to (as
// "redirect") when present, each query-escaped. The order is fixed with the
// token first, so a link without either optional parameter is exactly
// "<page>?token=<token>".
func buildEmailLink(pageURL, token string, link emailLink) string {
	var b strings.Builder
	b.WriteString(pageURL)
	b.WriteString("?" + emailLinkParamToken + "=" + url.QueryEscape(token))
	if link.product != "" {
		b.WriteString("&" + emailLinkParamProduct + "=" + url.QueryEscape(link.product))
	}
	if link.returnTo != "" {
		b.WriteString("&" + emailLinkParamRedirect + "=" + url.QueryEscape(link.returnTo))
	}
	return b.String()
}
