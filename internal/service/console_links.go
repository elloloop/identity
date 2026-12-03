package service

import (
	"context"
	"net/url"
)

// The console is the developer project's app, so it redeems the tokens that
// project mails its accounts: an owner invitation's, a password reset's and
// an email verification's. Each link goes to the console's one address
// (ConsolePagePath) with the token in emailLinkParamToken and, for a reset or
// a verification, the page the token is for in ConsoleLinkPageParam; a token
// with no page is an invitation's.

// ConsoleLinkPageParam is the parameter of a console link that names the page
// its token is for.
const ConsoleLinkPageParam = "page"

// consoleRedeems reports whether the console redeems the tokens of page, one
// of the emailLinkPage* pages, besides invitations.
func consoleRedeems(page string) bool {
	return page == emailLinkPageResetPassword || page == emailLinkPageVerifyEmail
}

// ConsoleEmailLink is the link a reset or verification email to a console
// account carries (ConsoleEmailLinks). ok is false for any other project's
// accounts, whose links go to the pages their own app serves.
func (s *ProjectConsoleService) ConsoleEmailLink(ctx context.Context, page, rawToken string) (string, bool, error) {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil || scope.ProjectID != s.developerProjectID || !consoleRedeems(page) {
		return "", false, nil
	}
	link, err := s.consoleLink(ctx, rawToken, page)
	if err != nil {
		return "", false, err
	}
	return link, true, nil
}

// consoleInvitationLink is the link an owner invitation's email carries.
func (s *ProjectConsoleService) consoleInvitationLink(devCtx context.Context, rawToken string) (string, error) {
	return s.consoleLink(devCtx, rawToken, "")
}

// consoleLink is a link to the console page on the developer project's own
// address, carrying rawToken and, unless it is an invitation's, the page it is
// for. It names the developer project by its publishable key, so the page is
// served on a host other projects share too.
func (s *ProjectConsoleService) consoleLink(devCtx context.Context, rawToken, page string) (string, error) {
	key, err := s.PublishableKey(devCtx)
	if err != nil {
		return "", err
	}
	base, err := appBaseURL(devCtx, s.accounts.cfg)
	if err != nil {
		return "", err
	}
	link := buildEmailLink(base+ConsolePagePath, rawToken, emailLink{})
	if page != "" {
		link += "&" + ConsoleLinkPageParam + "=" + url.QueryEscape(page)
	}
	if key != "" {
		link += "&" + ProjectKeyParam + "=" + url.QueryEscape(key)
	}
	return link, nil
}
