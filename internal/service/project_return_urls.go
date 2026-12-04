package service

import (
	"context"
	"fmt"
)

// ProjectReturnURLsConfig is the return_urls section of a project's config:
// the app URLs its hosted OAuth, magic links and emailed links may send a
// browser back to. A project's apps are its own, so a URL one project allows
// is never accepted in another's flows.
type ProjectReturnURLsConfig struct {
	// Source is IntegrationSourceProject (Allowed), IntegrationSourceHostDefault
	// (the server's GATEWAY_OAUTH_ALLOWED_RETURN_URLS, if the host has one) or
	// IntegrationSourceNone. Empty is none: no return URL is allowed.
	Source string `json:"source"`
	// Allowed are the project's own entries: exact origins, path prefixes, or
	// one-label https wildcard origins, each held to ParseProjectReturnAllowlist.
	// Read only with Source "project".
	Allowed []string `json:"allowed"`
}

// source is the project's source for its return URLs: none when it chose
// none.
func (c ProjectReturnURLsConfig) source() string {
	if c.Source == "" {
		return IntegrationSourceNone
	}
	return c.Source
}

// validate holds the section to what the flows can use, so a project cannot
// be left half configured: source "project" needs a list of its own.
func (c ProjectReturnURLsConfig) validate() error {
	if err := validateIntegrationSource("return_urls.source", c.Source); err != nil {
		return err
	}
	allowed, err := ParseProjectReturnAllowlist(c.Allowed)
	if err != nil {
		return fmt.Errorf("%w: return_urls.allowed: %s", ErrInvalidArgument, err.Error())
	}
	if c.source() == IntegrationSourceProject && !allowed.Enabled() {
		return fmt.Errorf("%w: return_urls.source %q needs return_urls.allowed", ErrInvalidArgument, IntegrationSourceProject)
	}
	return nil
}

// Resolve parses the section into the form the flows check, once, when the
// project is resolved. The source stays as stored, empty included, so the
// default project's unset source can still take the host's list
// (ProjectReturnURLs.allowlist).
func (c ProjectReturnURLsConfig) Resolve() (ProjectReturnURLs, error) {
	allowed, err := ParseProjectReturnAllowlist(c.Allowed)
	if err != nil {
		return ProjectReturnURLs{}, fmt.Errorf("return_urls.allowed: %w", err)
	}
	return ProjectReturnURLs{Source: c.Source, Allowed: allowed}, nil
}

// ProjectReturnURLs is a resolved project's return_urls section: its stored
// source, and its own list parsed.
type ProjectReturnURLs struct {
	Source  string
	Allowed ReturnAllowlist
}

// allowlist is the list source chooses, source being what the project's
// stored one resolves to (sourceForProject): its own, the host's, or none.
func (u ProjectReturnURLs) allowlist(source string, host ReturnAllowlist) ReturnAllowlist {
	switch source {
	case IntegrationSourceProject:
		return u.Allowed
	case IntegrationSourceHostDefault:
		return host
	default:
		return ReturnAllowlist{}
	}
}

// ReturnAllowlist is the return_to allowlist of ctx's project, as its source
// chooses: its own list, the host's (GATEWAY_OAUTH_ALLOWED_RETURN_URLS), or
// none. It reads the project's stored config (activeProjectPolicyContext), so
// a request pinned to the default project because its host resolved no
// project checks what that project chose, a stored none included, as a
// host-resolved one does. Every project's sign-ins use return URLs, so a
// project of the host's own takes the host's list while its source is unset
// (sourceForProject). A call with no project scope is the default project's;
// with no control plane, its config is the server's environment.
func (s *AuthService) ReturnAllowlist(ctx context.Context) (ReturnAllowlist, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return ReturnAllowlist{}, err
	}
	var urls ProjectReturnURLs
	if scope := ProjectScopeFromContext(ctx); scope != nil {
		urls = scope.ReturnURLs
	}
	return urls.allowlist(sourceForProject(s.cfg, s.projectID(ctx), urls.Source, true), s.hostReturnAllow), nil
}
