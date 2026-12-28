package middleware

import (
	"context"
	"net"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/oauth"
)

// ProjectKeyHeader carries a project's publishable/secret credential
// public id. When present, it is the highest-precedence resolution source
// — an explicit key that does not resolve is an error, not a fallback.
const ProjectKeyHeader = "X-Project-Key"

// ProjectResolver resolves the per-request project ahead of tenant
// resolution and threads it through the request context as a
// service.ProjectScope. Resolution precedence:
//
//  1. the X-Project-Key credential header — or, on the hosted OAuth
//     routes only, the project_key request parameter / the plaintext key
//     prefix of the OAuth state (browser redirects cannot carry headers).
//     An explicit, invalid key is rejected — it is not silently
//     downgraded to the default;
//  2. the request Host, matched against a project auth-domain;
//  3. the configured default project (zero-config single-project pin).
//
// The resolver is the store of projects. With a nil one every request pins
// to the default project (steps 1–2 are skipped). When no default project
// is configured AND nothing resolves, the request passes through with no
// scope rather than being rejected, so non-project deployments are
// untouched.
type ProjectResolver struct {
	def      DefaultProject
	resolver service.ProjectResolver
	logger   *zap.Logger
}

// DefaultProject describes the env-configured default project — the one
// every request pins to when no control-plane project resolves. Its fields
// are stamped onto the pin scope, because that project has no config_json
// to parse them out of. Grouped into a struct rather than passed
// positionally: they are all answers to the same question, and each new
// per-project policy would otherwise add another bare parameter.
type DefaultProject struct {
	// ProjectID and StorageScopeID are GATEWAY_DEFAULT_PROJECT_ID and
	// GATEWAY_DEFAULT_TENANT_ID. An empty ProjectID means no default
	// project is configured at all.
	ProjectID      string
	StorageScopeID string
	// PrimaryAuthDomain is the first GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS
	// entry, carried so branded links work zero-config without a
	// per-request lookup.
	PrimaryAuthDomain string
	// Access is GATEWAY_DEFAULT_PROJECT_ACCESS_MODE (+ allowlist).
	Access service.ProjectAccessConfig
	// Anonymous is the GATEWAY_ANONYMOUS_* policy.
	Anonymous service.ProjectAnonymousConfig
	// Accounts is the GATEWAY_DEFAULT_EMAIL_DOMAIN account-domain policy.
	Accounts service.ProjectAccountsConfig
	// Tenants is the GATEWAY_SELF_SERVICE_TENANTS_ENABLED policy.
	Tenants service.ProjectTenantsConfig
	// Host is the server's configuration, which names the projects that are
	// the host's own (the default, developer and staff projects): a scope for
	// one takes the host's defaults, and no other does. With none, no project
	// is the host's own.
	Host *config.Config
}

// NewProjectResolver builds the middleware. def describes the default
// project every unresolved request pins to; resolver may be nil. With no
// resolver and no default project the returned middleware only records the
// request's host.
func NewProjectResolver(def DefaultProject, resolver service.ProjectResolver, logger *zap.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = zap.NewNop()
	}
	if resolver == nil && def.ProjectID == "" {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(service.WithRequestHost(WithProjectUnnamed(r.Context()), requestHost(r))))
			})
		}
	}
	pr := &ProjectResolver{def: def, resolver: resolver, logger: logger}
	return pr.middleware
}

func (pr *ProjectResolver) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope, ok := pr.named(w, r)
		if !ok {
			return // named already wrote the error response
		}
		ctx := r.Context()
		if scope == nil {
			scope, ctx = pr.pin(), WithProjectUnnamed(ctx)
		}
		ctx = service.WithRequestHost(service.WithProjectScope(ctx, scope), requestHost(r))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// projectUnnamedKey is the context key of WithProjectUnnamed.
type projectUnnamedKey struct{}

// WithProjectUnnamed says that neither the host nor a key of a request
// named a project, so that the one it runs in is only the default.
func WithProjectUnnamed(ctx context.Context) context.Context {
	return context.WithValue(ctx, projectUnnamedKey{}, true)
}

// ProjectUnnamed says whether a request named no project by its host or its
// key. Such a request may still name one by a product. Where nothing says
// how the project was found, it was named.
func ProjectUnnamed(ctx context.Context) bool {
	unnamed, _ := ctx.Value(projectUnnamedKey{}).(bool)
	return unnamed
}

// named returns the scope of the project the request's key or its host
// names, and nil where neither names one. ok is false when it has already
// written an error response.
func (pr *ProjectResolver) named(w http.ResponseWriter, r *http.Request) (scope *service.ProjectScope, ok bool) {
	ctx := r.Context()

	// 1. Explicit credential key — must resolve when present. Browser
	// navigations cannot carry the header, so the hosted OAuth routes also
	// accept the key from the request parameters (see oauthProjectKey) and
	// the hosted auth UI from its query string; an explicit key that does
	// not resolve is rejected either way — it is never silently downgraded
	// to host/default resolution. The console page takes its key the same
	// way.
	key := r.Header.Get(ProjectKeyHeader)
	if key == "" {
		switch {
		case strings.HasPrefix(r.URL.Path, oauthPathPrefix):
			var ok bool
			if key, ok = oauthProjectKey(w, r); !ok {
				writeConnectError(w, r, http.StatusBadRequest, connect.CodeInvalidArgument, "malformed form body")
				return nil, false
			}
		case isOIDCSignInPage(r.URL.Path):
			// The OpenID Connect page belongs to the project of the host it
			// is served on (its issuer's origin): a project_key in its
			// address would show another project's sign-in under this one's
			// name.
		case strings.HasPrefix(r.URL.Path, authUIPathPrefix), strings.HasPrefix(r.URL.Path, ConsolePathPrefix):
			key = r.URL.Query().Get(ProjectKeyParam)
		}
	}
	if key != "" && pr.resolver != nil {
		rp, err := pr.resolver.ResolveByCredential(ctx, key)
		if err != nil {
			pr.logger.Error("project_resolve_by_key_failed", zap.Error(err))
			writeConnectError(w, r, http.StatusServiceUnavailable, connect.CodeUnavailable, "project resolution failed")
			return nil, false
		}
		if rp == nil {
			writeConnectError(w, r, http.StatusUnauthorized, connect.CodeUnauthenticated, "invalid project key")
			return nil, false
		}
		scope := rp.Scope()
		scope.TakeHostDefaults(pr.def.Host)
		scope.ResolvedByCredential = true
		return scope, true
	}

	// 2. Host → auth-domain.
	if pr.resolver != nil {
		if host := requestHost(r); host != "" {
			rp, err := pr.resolver.ResolveByHostname(ctx, host)
			if err != nil {
				pr.logger.Error("project_resolve_by_host_failed", zap.Error(err))
				writeConnectError(w, r, http.StatusServiceUnavailable, connect.CodeUnavailable, "project resolution failed")
				return nil, false
			}
			if rp != nil {
				scope := rp.Scope()
				scope.TakeHostDefaults(pr.def.Host)
				return scope, true
			}
		}
	}

	return nil, true
}

// pin returns the scope of the default project (step 3, zero-config). With
// no default configured it is nil, and the request passes through unscoped.
// RequestProject puts the rest of the project's rules beside it.
func (pr *ProjectResolver) pin() *service.ProjectScope {
	if pr.def.ProjectID == "" {
		return nil
	}
	scope := &service.ProjectScope{
		Pinned:            true,
		ProjectID:         pr.def.ProjectID,
		StorageScopeID:    pr.def.StorageScopeID,
		PrimaryAuthDomain: pr.def.PrimaryAuthDomain,
		// Who may enter the default project is the environment's to say, so
		// that is carried here. Access is
		// GATEWAY_DEFAULT_PROJECT_ACCESS_MODE (default "closed"): stamping it
		// onto the pin means the access guard sees a mode on every
		// default-project request — deny-by-default until an operator sets
		// mode=open/allowlist/invite. Anonymous is likewise off until
		// GATEWAY_ANONYMOUS_ENABLED says otherwise, and is deliberately NOT
		// derived from Access — the two gate different things.
		Access:    pr.def.Access,
		Anonymous: pr.def.Anonymous,
		Accounts:  pr.def.Accounts,
		Tenants:   pr.def.Tenants,
	}
	scope.TakeHostDefaults(pr.def.Host)
	return scope
}

const (
	// ProjectKeyParam is the query/form parameter that carries the same
	// project credential key as ProjectKeyHeader on the hosted OAuth
	// routes, where browser redirects cannot set headers.
	ProjectKeyParam = service.ProjectKeyParam
	// OAuthFormMaxBytes bounds how much of a hosted-OAuth request body is
	// parsed, both here and in the callback handler — the middleware
	// parses first, so a larger limit in either place would defeat the
	// other's.
	OAuthFormMaxBytes = 1 << 20
	// oauthPathPrefix scopes the parameter-based project-key extraction to
	// the browser-facing hosted OAuth routes (/oauth/start, /oauth/callback);
	// authUIPathPrefix extends it (query-only) to the hosted auth UI, so the
	// page can render a non-default project's options when served from the
	// central hub, and ConsolePathPrefix to the console page, which is served
	// for the developer project alone and so is opened by that project's key
	// on a host other projects share. These are the only routes a key arrives
	// without the header.
	oauthPathPrefix  = "/oauth/"
	authUIPathPrefix = "/auth/"
)

// oauthProjectKey extracts the project key a hosted OAuth request carries in
// its parameters: the explicit project_key (start), else the plaintext prefix
// of the composite state (callback — the provider echoes state verbatim, so
// the key BeginHostedOAuth prefixed survives the round-trip; the signed
// project_id claim inside the token is verified by CompleteHostedOAuth).
// ok=false means the form body was malformed or oversized.
//
// Only the URL query and an application/x-www-form-urlencoded body are
// consulted (ParseForm): Apple's form_post callback is urlencoded, and never
// invoking the multipart parser here keeps attacker-controlled bodies from
// spilling to memory or disk beyond the cap.
func oauthProjectKey(w http.ResponseWriter, r *http.Request) (key string, ok bool) {
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, OAuthFormMaxBytes)
	}
	if err := r.ParseForm(); err != nil {
		return "", false
	}
	if key := r.Form.Get(ProjectKeyParam); key != "" {
		return key, true
	}
	key, _ = oauth.SplitProjectKeyState(r.Form.Get("state"))
	return key, true
}

// isOIDCSignInPage reports whether path is the OpenID Connect provider's
// hosted page or one beneath it.
func isOIDCSignInPage(path string) bool {
	return path == identity.AppSignInPath || strings.HasPrefix(path, identity.AppSignInPath+"/")
}

// requestHost returns the lower-cased request host with any port stripped,
// or "" when there is no host.
func requestHost(r *http.Request) string {
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host
}
