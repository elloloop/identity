package service

import (
	"context"
	"time"
)

// What the tests read of the types of this package and no program does.

func (s *AuthService) nativeAudiences(scope *ProjectScope, provider string) []string {
	return s.oauthResolver.nativeAudiences(scope, provider)
}

func (s *boundedStore[V]) len() int { return len(s.items) }

// size is the number of entries held, expired ones not yet dropped included.
func (c *expiringCache[V]) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// available reports whether ANY OAuth provider is usable for the request's
// project. It drives the ErrOAuthDisabled short-circuit; a specific
// unconfigured provider is still reported by exchangerFor as a miss.
func (r *OAuthResolver) available(ctx context.Context) bool {
	if r == nil {
		return false
	}
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return r.defaultRegistry.Len() > 0
	}
	for _, provider := range r.candidateProviders(scope.OAuth) {
		switch r.sourceFor(scope.ProjectID, provider, scope.OAuth) {
		case IntegrationSourceProject:
			return true
		case IntegrationSourceHostDefault:
			if _, ok := r.defaultRegistry.Get(provider); ok {
				return true
			}
		}
	}
	return false
}

func (c ProjectOIDCProviderConfig) signInMaxAge() time.Duration { return c.SignInMaxAge() }

func (c ProjectOIDCProviderConfig) maxAccessTokenSeconds() int64 { return c.MaxAccessToken() }

// phoneConfig is the request's project's phone policy (projectPhoneConfig).
func (s *AuthService) phoneConfig(ctx context.Context) ProjectPhoneConfig {
	return projectPhoneConfig(ctx, s.cfg)
}

// Entries returns the usable exact and path-prefix entries as configured (for
// startup logging).
func (a ReturnAllowlist) Entries() []string {
	var out []string
	for _, e := range a.entries {
		if e.pattern == nil {
			out = append(out, e.raw)
		}
	}
	return out
}

// Patterns returns the wildcard entries in canonical form — the pattern as
// origin.Pattern.String renders it (the same form the CORS allow-list logs)
// followed by the entry's path prefix — for startup logging.
func (a ReturnAllowlist) Patterns() []string {
	var out []string
	for _, e := range a.entries {
		if e.pattern != nil {
			out = append(out, e.pattern.String()+e.url.EscapedPath())
		}
	}
	return out
}
