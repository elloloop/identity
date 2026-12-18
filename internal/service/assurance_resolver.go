package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/assurance/appattest"
	"github.com/elloloop/identity/pkg/assurance/playintegrity"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

// AssuranceProviders is the set of attestation verifiers available to
// one project. A nil field means that platform is not configured for
// the project.
type AssuranceProviders struct {
	AppAttest     *appattest.Verifier
	PlayIntegrity *playintegrity.Verifier
}

// AssuranceResolver resolves the attestation verifiers for a request's
// project, mirroring OAuthResolver: per-project verifiers are built
// lazily from the project's config_json assurance block (decrypting the
// Play service-account key with secretsKey) and cached per config hash;
// the default project falls back to the env-built defaults. A failed
// build is cached negatively for its hash so a persistently
// misconfigured project neither rebuilds nor re-logs on every request.
type AssuranceResolver struct {
	defaultProjectID string
	defaults         AssuranceProviders
	secretsKey       []byte
	vault            *ProjectSecretVault
	// outbound is the client every project-built web verifier calls its
	// CAPTCHA provider with: dialled through the outbound address guard.
	outbound *http.Client
	logger   *zap.Logger

	mu sync.RWMutex
	// cache holds at most ONE entry per project id; a config change (new
	// hash) overwrites the superseded entry.
	cache map[string]assuranceCacheEntry
	// webCache holds at most one built web verifier per project id, pinned to
	// the hash of the config it was built from. A verifier holds the project's
	// decrypted CAPTCHA secret, so the cache is bounded in size and in age
	// (WithWebVerifierCache), and an entry goes as soon as the project stops
	// using its own CAPTCHA (ForgetWeb) or its config changes (WebFor).
	webCache *expiringCache[webCacheEntry]
}

// defaultWebVerifierCacheTTL is how long a project's built web verifier is
// kept when the resolver is not given the server's project-resolution cache
// TTL (GATEWAY_PROJECT_RESOLUTION_CACHE_TTL_SECONDS, whose default it matches).
const defaultWebVerifierCacheTTL = 30 * time.Second

// webCacheEntry is one web verifier built from a project's own CAPTCHA site.
type webCacheEntry struct {
	hash     string
	verifier assurance.Verifier
}

// assuranceCacheEntry is one resolver cache slot; providers may hold nil
// fields when that platform's build failed for this hash.
type assuranceCacheEntry struct {
	hash      string
	providers AssuranceProviders
}

// NewAssuranceResolver returns a resolver whose default project serves
// the env-built defaults. secretsKey may be empty; projects storing an
// encrypted service-account key then fail Android builds with a clear
// log line.
func NewAssuranceResolver(defaultProjectID string, defaults AssuranceProviders, secretsKey []byte, logger *zap.Logger) *AssuranceResolver {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &AssuranceResolver{
		defaultProjectID: defaultProjectID,
		defaults:         defaults,
		secretsKey:       secretsKey,
		vault:            NewProjectSecretVault(secretsKey),
		outbound:         observability.TraceProviderClient((*netguard.Policy)(nil).NewHTTPClient(projectProviderTimeout)),
		logger:           logger,
		cache:            make(map[string]assuranceCacheEntry),
		webCache:         newExpiringCache[webCacheEntry](defaultWebVerifierCacheTTL, defaultProjectResolutionCacheMaxEntries),
	}
}

// WithWebVerifierCache bounds the project-built web verifiers the resolver
// keeps: each for ttl, and at most maxEntries of them, which the server sets
// from the project-resolution cache's own settings. A ttl of zero or less keeps
// none. Called once at construction before any request; not concurrency-safe.
func (r *AssuranceResolver) WithWebVerifierCache(ttl time.Duration, maxEntries int) *AssuranceResolver {
	r.webCache = newExpiringCache[webCacheEntry](ttl, maxEntries)
	return r
}

// WithOutboundPolicy makes policy the outbound address policy of the CAPTCHA
// calls the resolver's project-built verifiers make, in place of public
// addresses only. Called once at construction before any request; not
// concurrency-safe.
func (r *AssuranceResolver) WithOutboundPolicy(policy *netguard.Policy) *AssuranceResolver {
	r.outbound = observability.TraceProviderClient(policy.NewHTTPClient(projectProviderTimeout))
	return r
}

// ErrWebAssuranceUnavailable is returned by WebFor when a project's own
// CAPTCHA cannot be built: its secret is not set or cannot be opened, or what
// is stored does not make a verifier. It says nothing of the secret.
var ErrWebAssuranceUnavailable = errors.New("the project's web CAPTCHA is not available")

// WebFor returns the verifier of the project's own CAPTCHA site
// (assurance.web.source "project"), built on first use and cached until its
// config changes. It fails closed: a secret that cannot be opened is
// ErrWebAssuranceUnavailable, never a fallback to the host's CAPTCHA.
func (r *AssuranceResolver) WebFor(projectID string, assuranceCfg ProjectAssuranceConfig) (assurance.Verifier, error) {
	hash := assuranceCfg.webHash()
	if entry, ok := r.webCache.get(projectID); ok {
		if entry.hash == hash {
			return entry.verifier, nil
		}
		// A superseded verifier is dropped before the new one is built, so a
		// config whose build fails (a secret cleared, say) does not leave the
		// old secret in use.
		r.webCache.drop(projectID)
	}
	verifier, err := r.buildWeb(projectID, assuranceCfg)
	if err != nil {
		r.logger.Error("assurance_web_build_failed", zap.String("project_id", projectID), zap.Error(err))
		return nil, ErrWebAssuranceUnavailable
	}
	r.webCache.put(projectID, webCacheEntry{hash: hash, verifier: verifier})
	return verifier, nil
}

// ForgetWeb drops the project's cached web verifier, and with it the CAPTCHA
// secret it holds. It is called for a project whose web source is no longer
// its own CAPTCHA.
func (r *AssuranceResolver) ForgetWeb(projectID string) { r.webCache.drop(projectID) }

// buildWeb makes the verifier of a project's own CAPTCHA site. Its errors are
// logged and never reach a caller, and never carry the secret.
func (r *AssuranceResolver) buildWeb(projectID string, assuranceCfg ProjectAssuranceConfig) (assurance.Verifier, error) {
	web := assuranceCfg.Web
	secret, err := r.vault.Open(projectID, ProjectSecretWebCaptchaSecret, web.SecretEnc, assuranceCfg)
	if err != nil {
		return nil, err
	}
	switch web.Provider {
	case assurance.ProviderTurnstile:
		return assurance.NewTurnstileVerifier(assurance.TurnstileConfig{Secret: secret, HTTPClient: r.outbound})
	case assurance.ProviderRecaptchaV3:
		return assurance.NewRecaptchaV3Verifier(assurance.RecaptchaConfig{
			Secret: secret, ScoreThreshold: web.scoreThreshold(), HTTPClient: r.outbound,
		})
	default:
		return nil, fmt.Errorf("unknown web assurance provider %q", web.Provider)
	}
}

// For returns the providers for the request's resolved project.
//
// Precedence mirrors OAuthResolver.exchangerFor: a project's OWN
// config_json assurance block wins — including for the default project,
// so a stored block is never shadowed. Only when a project configures
// nothing does the default project fall back to the env-configured app
// identity; a non-default project inherits nothing (isolation: one
// product's attestation must not satisfy another's).
//
// Note the scope must actually CARRY the block: the zero-config
// default-project pin (internal/middleware/project.go) stamps no
// config_json, so those requests always take the env defaults. A stored
// block on the default project applies to requests that resolve it
// explicitly (X-Project-Key or a mapped auth-domain host).
func (r *AssuranceResolver) For(ctx context.Context) AssuranceProviders {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil || scope.ProjectID == "" {
		return r.defaults
	}
	if !scope.Assurance.hasApps() {
		if scope.ProjectID == r.defaultProjectID {
			return r.defaults
		}
		return AssuranceProviders{}
	}
	hash := scope.Assurance.appsHash()

	r.mu.RLock()
	entry, ok := r.cache[scope.ProjectID]
	r.mu.RUnlock()
	if ok && entry.hash == hash {
		return entry.providers
	}

	// Build OUTSIDE the lock. The build is pure CPU — a JSON unmarshal and a
	// PKCS#8 parse; the Google service-account exchange happens lazily
	// inside Verify, not here — but it is still a cold-start cost, and
	// holding the write lock across it blocks resolution for every OTHER
	// project, cache hits included. Racing builds for the same project are
	// wasted work, not a correctness problem: the build is deterministic in
	// (projectID, config), so whichever result is published is the same one.
	// Mirrors OAuthResolver.buildProject.
	built := r.build(scope.ProjectID, scope.Assurance)
	// The default project falls back PER PLATFORM to the env identity for an
	// arm its block does not configure. Without this the same project
	// resolves to different arms depending on how the request arrived: the
	// zero-config pin stamps no config_json and yields the full env
	// defaults, while an X-Project-Key-resolved request carrying an
	// iOS-only block would silently lose Android.
	if scope.ProjectID == r.defaultProjectID {
		if built.AppAttest == nil {
			built.AppAttest = r.defaults.AppAttest
		}
		if built.PlayIntegrity == nil {
			built.PlayIntegrity = r.defaults.PlayIntegrity
		}
	}

	// Take the write lock only to publish, and re-check: a racer may have
	// published an entry for this same hash while we were building. Reusing
	// theirs keeps one live verifier set per (project, config) rather than
	// leaving callers holding two.
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry, ok := r.cache[scope.ProjectID]; ok && entry.hash == hash {
		return entry.providers
	}
	r.cache[scope.ProjectID] = assuranceCacheEntry{hash: hash, providers: built}
	return built
}

// build constructs the verifiers for one project's assurance block.
// Platform builds fail independently: a bad Android key does not take
// down a working iOS config.
func (r *AssuranceResolver) build(projectID string, cfg ProjectAssuranceConfig) AssuranceProviders {
	var out AssuranceProviders
	if ios := cfg.IOS; ios != nil {
		v, err := appattest.New(appattest.Config{
			TeamID:   ios.TeamID,
			BundleID: ios.BundleID,
			Env:      ios.Env,
		})
		if err != nil {
			r.logger.Error("assurance_ios_build_failed",
				zap.String("project_id", projectID), zap.Error(err))
		} else {
			out.AppAttest = v
		}
	}
	if and := cfg.Android; and != nil {
		saKey, err := r.decrypt(and.ServiceAccountKeyEnc)
		if err != nil {
			r.logger.Error("assurance_android_key_decrypt_failed",
				zap.String("project_id", projectID), zap.Error(err))
			return out
		}
		v, err := playintegrity.New(playintegrity.Config{
			PackageName:        and.PackageName,
			CertSHA256Digests:  and.CertSHA256Digests,
			ServiceAccountJSON: saKey,
		})
		if err != nil {
			r.logger.Error("assurance_android_build_failed",
				zap.String("project_id", projectID), zap.Error(err))
		} else {
			out.PlayIntegrity = v
		}
	}
	return out
}

// decrypt unwraps a *_enc value with the deployment's project-secrets
// key. An unset key is by far the likeliest misconfiguration, so it is
// named explicitly rather than surfacing as a raw secretcrypto error.
func (r *AssuranceResolver) decrypt(enc string) ([]byte, error) {
	if len(r.secretsKey) == 0 {
		return nil, errors.New("GATEWAY_PROJECT_SECRETS_KEY is not configured; per-project assurance secrets cannot be decrypted")
	}
	plain, err := secretcrypto.Decrypt(enc, r.secretsKey)
	if err != nil {
		return nil, err
	}
	return []byte(plain), nil
}
