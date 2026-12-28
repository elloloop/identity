package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

// OAuthResolver resolves the OAuth Exchanger to use for a request's project and
// provider. Projects share nothing: every project configures its OWN providers
// in config_json, and one project never sees another's. The env-configured
// GATEWAY_OAUTH_* providers are the HOST's providers, held in defaultRegistry,
// and a project uses one only when its own source for the provider says so.
//
// A project's source for provider P (sourceFor) is the one place that decides:
//
//  1. the source its config_json.oauth.P states: project (its own client,
//     built from the block with its secret decrypted, and cached),
//     host_default (the host's provider P, shared with every project that
//     chose it, so hundreds of projects can use one client routed via the
//     central hub) or none (P is unavailable);
//  2. else, with a block that states none, the project's own client, as every
//     block worked before sources existed;
//  3. else, with no block, the host's provider P for the host's own projects
//     (sourceForProject: the default, developer and staff projects, or an
//     unscoped request), and none for every other project.
//
// The host's provider is shared in trust: the provider consent screen shows
// the shared client's branding, and its quota is the host's, so a project gets
// it only by being assigned it (the operator's call), never by default. A
// project's own block always wins over the host's when its source is project,
// including a configured-but-broken one.
//
// Within whichever provider those rules select, a project may name another
// client for one callback host (config_json.oauth.hosts, ADR-0019): a flow
// whose callback is on that host signs in through it, with every other setting
// taken from the selected provider. The override never selects a provider of
// its own, and a broken one leaves the provider unavailable on that host.
//
// Building an Exchanger creates a JWKS/discovery cache, so instances are cached
// keyed by (projectID, provider[, host], configHash): a config change rebuilds,
// steady state reuses the cache.
type OAuthResolver struct {
	// cfg is the server's configuration: whose projects are the host's own
	// (sourceForProject) and which one is the default project.
	cfg             *config.Config
	defaultRegistry *oauth.Registry
	logger          *zap.Logger
	// envProvider rebuilds an env provider of defaultRegistry with another
	// client, for a host override whose base is one (rules 2 and 3). nil when
	// the registry was not built from the env (an embedder supplied it), and
	// such an override is then unavailable.
	envProvider EnvOAuthProviderBuilder

	// outbound is the HTTP client for every call a project-configured provider
	// makes (token, JWKS, userinfo, discovery). The project supplies some of
	// these URLs, so it must not reach loopback, the private network or a
	// metadata service. The default is the strictest policy; withOutboundPolicy
	// widens it by the operator's allow ranges.
	outbound *http.Client

	// now is the clock a project-configured provider judges a token's times
	// by. nil is the provider's own default, the machine's clock.
	now func() time.Time

	// endpoints is where a provider is reached whose addresses the project
	// does not name itself. The zero value is the providers themselves.
	endpoints oauth.Endpoints

	// secretsKey decrypts per-project provider secrets at rest (AES-256-GCM).
	// Empty until wiring calls withSecrets; when empty, a project that stores
	// encrypted provider secrets cannot be built (a clear error is logged).
	secretsKey []byte
	// wrap decorates a freshly-built per-project Exchanger (observability
	// spans). The default project's registry entries are wrapped by app wiring;
	// this wraps the per-project ones identically. nil leaves them unwrapped.
	wrap func(provider string, e oauth.Exchanger) oauth.Exchanger

	mu sync.RWMutex
	// cache holds at most ONE entry per (projectID, provider), and one per
	// (projectID, provider, host) for each host override a request has used: a
	// config change (new hash) overwrites the superseded entry rather than
	// accumulating. An entry with a nil exchanger is a NEGATIVE result (the
	// build failed for that hash), cached so a persistently-misconfigured
	// project neither rebuilds nor re-logs on every login; a genuinely fixed
	// config (new hash) retries.
	cache map[string]oauthCacheEntry
}

// oauthCacheEntry is one resolver cache slot. hash pins it to a specific
// provider config; exchanger is nil when the build failed for that hash.
type oauthCacheEntry struct {
	hash      string
	exchanger oauth.Exchanger
}

// newOAuthResolver builds a resolver over the env-built default-project
// registry. defaultRegistry may be nil/empty (OAuth disabled for the default
// project); per-project providers still work once withSecrets is wired.
func newOAuthResolver(cfg *config.Config, defaultRegistry *oauth.Registry, logger *zap.Logger) *OAuthResolver {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &OAuthResolver{
		cfg:             cfg,
		defaultRegistry: defaultRegistry,
		logger:          logger,
		outbound:        observability.WrapHTTPClient((*netguard.Policy)(nil).NewHTTPClient(projectProviderTimeout)),
		cache:           make(map[string]oauthCacheEntry),
	}
}

// projectProviderTimeout bounds one call to a project's provider endpoint, as
// the oauth package's own client does for the operator's.
const projectProviderTimeout = 10 * time.Second

// withOutboundPolicy replaces the default outbound policy with policy. Called
// once at construction before any request; not concurrency-safe.
func (r *OAuthResolver) withOutboundPolicy(policy *netguard.Policy) *OAuthResolver {
	r.outbound = observability.WrapHTTPClient(policy.NewHTTPClient(projectProviderTimeout))
	return r
}

// withSecrets wires the at-rest decryption key and the per-project Exchanger
// wrapper. Called once at construction before any request; not concurrency-safe.
func (r *OAuthResolver) withSecrets(secretsKey []byte, wrap func(provider string, e oauth.Exchanger) oauth.Exchanger) *OAuthResolver {
	r.secretsKey = secretsKey
	r.wrap = wrap
	return r
}

// WithProviderEndpoints sets where the providers a project configures are
// reached, and returns the service for chaining. An address the project names
// itself wins. Called once at construction, before any request.
func (s *AuthService) WithProviderEndpoints(endpoints oauth.Endpoints) *AuthService {
	s.oauthResolver.endpoints = endpoints
	return s
}

// EnvOAuthProviderBuilder builds the env-configured (GATEWAY_OAUTH_*) provider
// with another client id and secret, keeping every other env setting, or
// reports ok=false when the env does not configure the provider. Apple takes
// no secret: the env key signs for the client. It builds the host overrides
// (ADR-0019) whose base is an env provider.
type EnvOAuthProviderBuilder func(provider, clientID, clientSecret string) (e oauth.Exchanger, ok bool)

// sourceFor is whose client the project uses for provider: see the rules on
// OAuthResolver. Which projects take the host's provider with no source stored
// is sourceForProject's to say. A block that states no source is the project's
// own client, as every block worked before sources existed, so only a provider
// with no block at all is open to the host's.
func (r *OAuthResolver) sourceFor(projectID, provider string, cfg ProjectOAuthConfig) string {
	block, present := cfg.provider(provider)
	if r.cfg.IsDefaultProject(projectID) {
		// A request with no project of its own, or a server with no default
		// project named, resolves to the default project (config.IsDefaultProject).
		projectID = r.cfg.DefaultProjectID
	}
	switch source := sourceForProject(r.cfg, projectID, declaredSource(block), !present); {
	case source != "":
		return source
	case present:
		return IntegrationSourceProject
	default:
		return IntegrationSourceNone
	}
}

// candidateProviders are the provider keys a project could use: the ones its
// config names and the host's, sorted.
func (r *OAuthResolver) candidateProviders(cfg ProjectOAuthConfig) []string {
	keys := append(cfg.providers(), r.defaultRegistry.Providers()...)
	sort.Strings(keys)
	return slices.Compact(keys)
}

// ExchangerFor returns the Exchanger the request's project signs people in with
// through provider, for a flow whose callback is redirectURI, or false where the
// project has none.
func (r *OAuthResolver) ExchangerFor(ctx context.Context, provider, redirectURI string) (oauth.Exchanger, bool) {
	return r.exchangerFor(ctx, provider, redirectURI)
}

// exchangerFor returns the Exchanger for the request's project and provider,
// signing in through the client the project names for redirectURI's host when
// it names one (ADR-0019), or ok=false when the provider is not available for
// that project (its source is none, the host has no such provider, or a build
// failure). provider must already be lower-cased/trimmed by the caller.
// Callers pass the redirect URI the flow is bound to, so a start and its
// callback resolve the same client.
func (r *OAuthResolver) exchangerFor(ctx context.Context, provider, redirectURI string) (oauth.Exchanger, bool) {
	if r == nil {
		return nil, false
	}
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return r.defaultRegistry.Get(provider)
	}
	source := r.sourceFor(scope.ProjectID, provider, scope.OAuth)
	host := callbackHost(redirectURI)
	if client, ok := scope.OAuth.hostClient(host, provider); ok {
		built := r.buildHostClient(scope.ProjectID, provider, host, client, scope.OAuth, source)
		return built, built != nil
	}
	switch source {
	case IntegrationSourceProject:
		// A project's own block that cannot be built (bad secret or config)
		// leaves the provider unavailable: it never falls through to the
		// host's.
		_, built := r.buildProject(scope.ProjectID, provider, scope.OAuth)
		return built, built != nil
	case IntegrationSourceHostDefault:
		return r.defaultRegistry.Get(provider)
	default:
		return nil, false
	}
}

// buildHostClient builds (and caches) the provider for a host override: the
// provider exchangerFor would otherwise select under source, signing in
// through client. It returns nil when there is no such provider or the build
// fails — never the base client, which is not registered for this host's
// callback.
func (r *OAuthResolver) buildHostClient(projectID, provider, host string, client ProjectOAuthHostClient, cfg ProjectOAuthConfig, source string) oauth.Exchanger {
	key := projectID + "\x00" + provider + "\x00" + host
	fields := []zap.Field{zap.String("project_id", projectID), zap.String("provider", provider), zap.String("callback_host", host)}
	switch source {
	case IntegrationSourceProject:
		base, ok := cfg.provider(provider)
		if !ok {
			return nil
		}
		// The project's own base wins, even when it has no hosted client to
		// swap: then the provider stays unavailable here, as it is on every
		// other host.
		swapped := withHostClient(base, client)
		if swapped == nil {
			return nil
		}
		return r.cached(key, providerConfigHash(swapped), provider, fields, func() (oauth.Exchanger, error) {
			return r.build(swapped)
		})
	case IntegrationSourceHostDefault:
		if _, ok := r.defaultRegistry.Get(provider); !ok {
			return nil
		}
		return r.cached(key, "env\x00"+providerConfigHash(client), provider, fields, func() (oauth.Exchanger, error) {
			if r.envProvider == nil {
				return nil, errors.New("the env providers were supplied by the embedder, so none can be rebuilt with a host's client")
			}
			secret := ""
			if client.ClientSecretEnc != "" {
				var err error
				if secret, err = r.decrypt(client.ClientSecretEnc); err != nil {
					return nil, fmt.Errorf("%s client_secret: %w", provider, err)
				}
			}
			e, ok := r.envProvider(provider, client.ClientID, secret)
			if !ok {
				return nil, errors.New("the env does not configure the provider")
			}
			return e, nil
		})
	default:
		return nil
	}
}

// providersFor returns the provider keys CONFIGURED for the request's
// project, split by where their flow must start, mirroring exchangerFor's
// precedence without building any Exchanger. own are the providers whose
// client the flow starts on the request's own origin for: the project's own
// clients, and the host's for the default project (or an unscoped request);
// borrowed are the host's providers a non-default project was assigned, whose
// client is registered for the HUB's callback URL and whose flow must
// therefore start on the hub origin. Both lists are sorted; a key never
// appears in both. A configured but unbuildable provider (bad secret) still
// lists — building every Exchanger per page render would decrypt secrets and
// hit JWKS/discovery each time; the login attempt itself surfaces the
// misconfiguration.
func (r *OAuthResolver) providersFor(ctx context.Context) (own, borrowed []string) {
	if r == nil {
		return nil, nil
	}
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		own = append(own, r.defaultRegistry.Providers()...)
		sort.Strings(own)
		return own, nil
	}
	for _, provider := range r.candidateProviders(scope.OAuth) {
		switch r.sourceFor(scope.ProjectID, provider, scope.OAuth) {
		case IntegrationSourceProject:
			own = append(own, provider)
		case IntegrationSourceHostDefault:
			if _, ok := r.defaultRegistry.Get(provider); !ok {
				continue
			}
			if r.isNonDefaultProject(scope.ProjectID) {
				borrowed = append(borrowed, provider)
			} else {
				own = append(own, provider)
			}
		}
	}
	return own, borrowed
}

// Offered returns the providers the request's project has turned on, for its
// pages or for the kit in its apps, sorted. One whose client cannot be built is
// turned on all the same: the sign-in says what is wrong with it.
func (r *OAuthResolver) Offered(ctx context.Context) ([]string, error) {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return nil, errors.New("reading the sign-in providers of a project: the request has no project")
	}
	if r == nil {
		return []string{}, nil
	}
	own, borrowed := r.providersFor(ctx)
	offered := append([]string{}, own...)
	offered = append(offered, borrowed...)
	for _, provider := range oauthProviderKeys {
		if len(r.nativeAudiences(scope, provider)) > 0 {
			offered = append(offered, provider)
		}
	}
	sort.Strings(offered)
	return slices.Compact(offered), nil
}

// ProviderSources returns, for each provider the request's project signs people
// in through, whose client it uses: IntegrationSourceProject or
// IntegrationSourceHostDefault. A provider that is turned off, or whose client is
// missing or cannot be built, is not in it.
func (s *AuthService) ProviderSources(ctx context.Context) map[string]string {
	return s.oauthResolver.clientSources(ctx)
}

// clientSources is whose client a sign-in finds, by provider. Unlike
// providersFor it builds the clients, which exchangerFor keeps, so that it
// names no provider a sign-in would then be refused at.
func (r *OAuthResolver) clientSources(ctx context.Context) map[string]string {
	sources := map[string]string{}
	if r == nil {
		return sources
	}
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		for _, provider := range r.defaultRegistry.Providers() {
			sources[provider] = IntegrationSourceHostDefault
		}
		return sources
	}
	for _, provider := range r.candidateProviders(scope.OAuth) {
		source := r.sourceFor(scope.ProjectID, provider, scope.OAuth)
		if block, _ := scope.OAuth.provider(provider); source == IntegrationSourceProject && !namesClient(block) {
			// A block of native audiences alone is whole: it has no client on
			// purpose, so there is nothing to build and nothing to warn of.
			continue
		}
		if _, ok := r.exchangerFor(ctx, provider, ""); ok {
			sources[provider] = source
		}
	}
	return sources
}

// isNonDefaultProject reports whether projectID names a project OTHER than the
// default one — the projects that must NOT inherit the env-configured
// (default-project) providers. It is the exact negation of the shared
// config.IsDefaultProject rule (single source of truth), so hosted-provider and
// native-audience resolution stay in lock-step: when no default project is
// configured (a Config built directly without app.New — unit tests / a
// non-project embedding), every request is treated as default and the env
// providers apply as they did before this feature.
func (r *OAuthResolver) isNonDefaultProject(projectID string) bool {
	return !r.cfg.IsDefaultProject(projectID)
}

// buildProject looks up (and lazily builds + caches) the project-configured
// Exchanger for provider. present reports whether the project configured this
// provider at all; when present, the returned Exchanger is nil only if the
// build failed.
func (r *OAuthResolver) buildProject(projectID, provider string, cfg ProjectOAuthConfig) (present bool, exchanger oauth.Exchanger) {
	raw, ok := cfg.provider(provider)
	if !ok {
		return false, nil
	}
	// One slot per (projectID, provider) — a config change overwrites it.
	fields := []zap.Field{zap.String("project_id", projectID), zap.String("provider", provider)}
	return true, r.cached(projectID+"\x00"+provider, providerConfigHash(raw), provider, fields, func() (oauth.Exchanger, error) {
		return r.build(raw)
	})
}

// cached returns provider's Exchanger cached in slot key for hash, building,
// wrapping and storing it on a miss. A failed build is cached too, as nil, and
// logged with fields once, so the same broken config neither rebuilds nor
// re-logs on every login; a fixed config (new hash) misses the entry and
// retries.
func (r *OAuthResolver) cached(key, hash, provider string, fields []zap.Field, build func() (oauth.Exchanger, error)) oauth.Exchanger {
	r.mu.RLock()
	entry, hit := r.cache[key]
	r.mu.RUnlock()
	if hit && entry.hash == hash {
		// Hit for the current config — positive OR negative (nil exchanger).
		return entry.exchanger
	}

	built, err := build()
	if err != nil {
		// Host-client builds log under this event too, env bases included;
		// their callback_host field tells them apart.
		r.logger.Warn("oauth_project_provider_build_failed", append(fields, zap.Error(err))...)
	} else if r.wrap != nil {
		built = r.wrap(provider, built)
	}

	r.mu.Lock()
	// A concurrent builder of the SAME hash wins so callers share one instance;
	// otherwise store (and thereby evict any superseded hash for this key).
	if existing, ok := r.cache[key]; ok && existing.hash == hash {
		built = existing.exchanger
	} else {
		r.cache[key] = oauthCacheEntry{hash: hash, exchanger: built}
	}
	r.mu.Unlock()
	return built
}

// build constructs the concrete Exchanger for a project-configured provider,
// decrypting its at-rest secret. The raw type identifies the provider, so no
// string switch is needed.
func (r *OAuthResolver) build(raw any) (oauth.Exchanger, error) {
	switch c := raw.(type) {
	case *ProjectOAuthGoogle:
		secret, err := r.decrypt(c.ClientSecretEnc)
		if err != nil {
			return nil, fmt.Errorf("google client_secret: %w", err)
		}
		return oauth.NewGoogle(r.endpoints.OnGoogle(oauth.GoogleConfig{
			ClientID:         c.ClientID,
			ClientSecret:     secret,
			AuthorizationURL: c.AuthorizationURL,
			TokenURL:         c.TokenURL,
			JWKSURL:          c.JWKSURL,
			Issuer:           c.Issuer,
			HTTPClient:       r.outbound,
			Now:              r.now,
		})), nil
	case *ProjectOAuthMicrosoft:
		secret, err := r.decrypt(c.ClientSecretEnc)
		if err != nil {
			return nil, fmt.Errorf("microsoft client_secret: %w", err)
		}
		return oauth.NewMicrosoft(r.endpoints.OnMicrosoft(oauth.MicrosoftConfig{
			ClientID:       c.ClientID,
			ClientSecret:   secret,
			TenantID:       c.TenantID,
			AllowedTenants: c.AllowedTenants,
			IssuerFormat:   c.IssuerFormat,
			HTTPClient:     r.outbound,
			Now:            r.now,
		})), nil
	case *ProjectOAuthApple:
		key, err := r.decrypt(c.PrivateKeyEnc)
		if err != nil {
			return nil, fmt.Errorf("apple private_key: %w", err)
		}
		return oauth.NewApple(r.endpoints.OnApple(oauth.AppleConfig{
			ClientID:   c.ClientID,
			TeamID:     c.TeamID,
			KeyID:      c.KeyID,
			PrivateKey: key,
			HTTPClient: r.outbound,
			Now:        r.now,
		})), nil
	case *ProjectOAuthGitHub:
		secret, err := r.decrypt(c.ClientSecretEnc)
		if err != nil {
			return nil, fmt.Errorf("github client_secret: %w", err)
		}
		return oauth.NewGitHub(r.endpoints.OnGitHub(oauth.GitHubConfig{
			ClientID:         c.ClientID,
			ClientSecret:     secret,
			AuthorizationURL: c.AuthorizationURL,
			TokenURL:         c.TokenURL,
			UserURL:          c.UserURL,
			UserMailURL:      c.UserMailURL,
			HTTPClient:       r.outbound,
		})), nil
	case *ProjectOAuthOIDC:
		secret, err := r.decrypt(c.ClientSecretEnc)
		if err != nil {
			return nil, fmt.Errorf("oidc client_secret: %w", err)
		}
		return oauth.NewOIDC(oauth.GenericOIDCConfig{
			ProviderKey:  "oidc",
			IssuerURL:    c.Issuer,
			DiscoveryURL: c.DiscoveryURL,
			ClientID:     c.ClientID,
			ClientSecret: secret,
			Scopes:       strings.Fields(c.Scopes),
			HTTPClient:   r.outbound,
			Now:          r.now,
		}), nil
	case *ProjectOAuthX:
		secret, err := r.decrypt(c.ClientSecretEnc)
		if err != nil {
			return nil, fmt.Errorf("x client_secret: %w", err)
		}
		return oauth.NewX(r.endpoints.OnX(oauth.XConfig{
			ClientID:     c.ClientID,
			ClientSecret: secret,
			AskAddress:   c.AskAddress,
			HTTPClient:   r.outbound,
		})), nil
	default:
		return nil, fmt.Errorf("unsupported oauth provider config %T", raw)
	}
}

// decrypt reverses the at-rest encryption of a per-project secret. A missing
// key is a deployment error: postgres control-plane deployments MUST set
// GATEWAY_PROJECT_SECRETS_KEY (enforced by config.Validate); this guards the
// case a Config was built directly without it.
func (r *OAuthResolver) decrypt(ciphertext string) (string, error) {
	if len(r.secretsKey) == 0 {
		return "", errors.New("GATEWAY_PROJECT_SECRETS_KEY is not configured; cannot decrypt per-project OAuth secrets")
	}
	return secretcrypto.Decrypt(ciphertext, r.secretsKey)
}

// provider returns the configured sub-struct for a provider key (as a pointer,
// so build can type-switch), or ok=false when the project did not configure it.
func (c ProjectOAuthConfig) provider(provider string) (any, bool) {
	switch provider {
	case "google":
		if c.Google != nil {
			return c.Google, true
		}
	case "microsoft":
		if c.Microsoft != nil {
			return c.Microsoft, true
		}
	case "apple":
		if c.Apple != nil {
			return c.Apple, true
		}
	case "github":
		if c.GitHub != nil {
			return c.GitHub, true
		}
	case "oidc":
		if c.OIDC != nil {
			return c.OIDC, true
		}
	case "x":
		if c.X != nil {
			return c.X, true
		}
	}
	return nil, false
}

// hostClient returns the client the project names for provider on host
// (ADR-0019), or ok=false when it names none there. Hosts holds only the
// built-in provider keys, so an env OIDC provider registered under a key of
// its own never matches.
func (c ProjectOAuthConfig) hostClient(host, provider string) (ProjectOAuthHostClient, bool) {
	client, ok := c.Hosts[host][provider]
	return client, ok
}

// withHostClient returns a copy of a configured provider (as provider returns
// it) whose client identity is client's. It returns nil for a base with no
// hosted client of its own, a native-only block (native_audiences alone), since
// an override swaps a client and never adds one (ADR-0019 §3), and for a type
// it does not know. Apple keeps its key: it signs for any Services ID of its
// team, so only the client id changes.
func withHostClient(base any, client ProjectOAuthHostClient) any {
	switch b := base.(type) {
	case *ProjectOAuthGoogle:
		if b.ClientID != "" {
			c := *b
			c.ClientID, c.ClientSecretEnc = client.ClientID, client.ClientSecretEnc
			return &c
		}
	case *ProjectOAuthMicrosoft:
		if b.ClientID != "" {
			c := *b
			c.ClientID, c.ClientSecretEnc = client.ClientID, client.ClientSecretEnc
			return &c
		}
	case *ProjectOAuthApple:
		if b.ClientID != "" {
			c := *b
			c.ClientID = client.ClientID
			return &c
		}
	case *ProjectOAuthGitHub:
		if b.ClientID != "" {
			c := *b
			c.ClientID, c.ClientSecretEnc = client.ClientID, client.ClientSecretEnc
			return &c
		}
	case *ProjectOAuthOIDC:
		if b.ClientID != "" {
			c := *b
			c.ClientID, c.ClientSecretEnc = client.ClientID, client.ClientSecretEnc
			return &c
		}
	case *ProjectOAuthX:
		if b.ClientID != "" {
			c := *b
			c.ClientID, c.ClientSecretEnc = client.ClientID, client.ClientSecretEnc
			return &c
		}
	}
	// Fail closed: the base client is not registered for the host's callback.
	return nil
}

// callbackHost is the host a host override is keyed by: redirectURI's, in the
// form oauth.hosts keys are stored in (lower-cased, no port, no trailing dot),
// or "" when it has none.
func callbackHost(redirectURI string) string {
	u, err := url.Parse(strings.TrimSpace(redirectURI))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// providers returns the provider keys the project configured, in declaration
// order. The keys are the same ones provider() switches on.
func (c ProjectOAuthConfig) providers() []string {
	var out []string
	for _, p := range []struct {
		key string
		set bool
	}{
		{"google", c.Google != nil},
		{"microsoft", c.Microsoft != nil},
		{"apple", c.Apple != nil},
		{"github", c.GitHub != nil},
		{"oidc", c.OIDC != nil},
		{"x", c.X != nil},
	} {
		if p.set {
			out = append(out, p.key)
		}
	}
	return out
}

// providerConfigHash is the cache-key component that changes when a provider's
// config changes, so a config edit rebuilds the Exchanger (and its JWKS cache)
// while steady state reuses it. The encrypted secret is part of the marshalled
// form, so rotating a secret also busts the cache.
func providerConfigHash(raw any) string {
	b, err := json.Marshal(raw)
	if err != nil {
		// Marshalling a plain struct cannot fail; fall back to a constant so a
		// hypothetical failure degrades to "one shared entry" rather than panics.
		return "unhashable"
	}
	return sha256Hex(string(b))
}
