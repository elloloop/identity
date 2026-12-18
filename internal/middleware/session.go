package middleware

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

// sessionMetricName is the histogram identifier deployers wire into
// their dashboards / alerts.
const sessionMetricName = "identity_session_lookup_duration_seconds"

// cacheLookupBuckets are the buckets of the hot-path cache histograms
// (sessions, selected-tenant status): warm-cache reads land in
// sub-microsecond territory, repository round-trips at single-digit
// milliseconds.
var cacheLookupBuckets = []float64{
	0.0000005, // 500ns
	0.000001,  // 1µs
	0.000005,  // 5µs
	0.00001,   // 10µs
	0.0001,    // 100µs
	0.001,     // 1ms
	0.005,     // 5ms
	0.01,      // 10ms
	0.05,      // 50ms
	0.1,       // 100ms
}

// SessionMetrics owns the Prometheus handles exposed when the service
// is running in `mode=session`. The histogram measures end-to-end
// session lookup latency on the auth hot path — cache hits land in
// the sub-microsecond bucket; cache misses include the repository
// round-trip.
type SessionMetrics struct {
	lookupDuration     *prometheus.HistogramVec
	otelLookupDuration metric.Float64Histogram
}

// NewSessionMetrics registers the metric handles with reg using the global
// OpenTelemetry MeterProvider for OTLP push.
func NewSessionMetrics(reg prometheus.Registerer) (*SessionMetrics, error) {
	return NewSessionMetricsWithMeter(reg, nil)
}

// NewSessionMetricsWithMeter registers the Prometheus session lookup histogram
// with reg and creates the matching OpenTelemetry histogram on mp.
func NewSessionMetricsWithMeter(reg prometheus.Registerer, mp metric.MeterProvider) (*SessionMetrics, error) {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	hist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    sessionMetricName,
		Help:    "Session lookup duration in seconds (mode=session), labelled by outcome (hit/miss/revoked/missing).",
		Buckets: cacheLookupBuckets,
	}, []string{"outcome"})
	if err := reg.Register(hist); err != nil {
		return nil, err
	}
	otelHist, err := observability.MeterFor(mp).Float64Histogram(sessionMetricName,
		metric.WithUnit("s"),
		metric.WithDescription("Session lookup duration in seconds (mode=session), labelled by outcome (hit/miss/revoked/missing)."),
	)
	if err != nil {
		return nil, err
	}
	return &SessionMetrics{lookupDuration: hist, otelLookupDuration: otelHist}, nil
}

// SessionSource is what the cache reads sessions from: a repository it can
// bind to the project a request resolved to, since a session row lives in
// exactly one project and a repository bound to another never finds it.
type SessionSource interface {
	GetSessionBySid(ctx context.Context, sid string) (*service.SessionRecord, error)
	WithProject(projectID string) service.Repository
}

// SessionCache wraps a SessionSource with an in-process TTL cache. The
// cache is keyed by SID; entries store the project the state was read
// in, the resolved active/revoked state, and the deadline past which the
// entry must be re-read. A request resolved to a different project than
// the entry's re-reads rather than trusting another project's answer.
//
// The cache is invalidated synchronously by every call that ends sessions
// inside the same process (RevokingSessionRepository). Cross-replica
// revocation is bounded by the TTL — a session revoked on replica A is
// invisible to replica B's cached entry for at most TTL seconds.
//
// TTL = 0 means strict mode: every authenticated request reads the
// repository.
//
// Implementation: a plain sync.Map of sid → cacheEntry. We deliberately
// avoid ristretto here — the cardinality is bounded by active
// sessions, eviction is by TTL (not size), and the workload is
// read-heavy with occasional invalidation. ristretto's strengths
// (admission policy, cost-based eviction) don't apply.
type SessionCache struct {
	source  SessionSource
	ttl     time.Duration
	metrics *SessionMetrics
	now     func() time.Time

	entries sync.Map // sid (string) → *cacheEntry
}

type cacheEntry struct {
	mu       sync.Mutex
	project  string
	rec      *service.SessionRecord
	deadline time.Time
	missing  bool // true means "verified missing at deadline time"
}

// NewSessionCache constructs a cache. When ttl <= 0 the cache is in
// strict mode and every lookup goes through to source.
func NewSessionCache(source SessionSource, ttl time.Duration, metrics *SessionMetrics) *SessionCache {
	if source == nil {
		return nil
	}
	return &SessionCache{
		source:  source,
		ttl:     ttl,
		metrics: metrics,
		now:     time.Now,
	}
}

// SessionState is the result of a session lookup. The middleware
// rejects requests whose state is anything other than Active.
type SessionState int

const (
	// SessionStateActive: row exists and revoked_at_ms == 0.
	SessionStateActive SessionState = iota
	// SessionStateRevoked: row exists with revoked_at_ms != 0.
	SessionStateRevoked
	// SessionStateMissing: no row for this sid. Always rejected — an
	// access token carrying a sid the service has never minted (or
	// has GC'd) must be treated as forged or expired-server-side.
	SessionStateMissing
)

// Lookup resolves the session state for sid in the project ctx resolved
// to. TTL=0 always reads the repository; otherwise a cached entry for the
// same project whose deadline hasn't passed is served without I/O. Cache
// misses populate the entry under a per-entry lock so concurrent
// first-readers issue a single repo round-trip.
func (c *SessionCache) Lookup(ctx context.Context, sid string) (SessionState, error) {
	if c == nil {
		return SessionStateActive, nil
	}
	ctx, span := observability.Tracer().Start(ctx, "cache.lookup",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("cache.name", "session")),
	)
	var hit bool
	defer func() {
		span.SetAttributes(attribute.Bool("cache.hit", hit))
		span.End()
	}()
	project := requestProject(ctx)
	start := c.now()
	if c.ttl <= 0 {
		state, err := c.read(ctx, project, sid)
		c.observe(start, state, err)
		return state, err
	}
	now := start

	// Fast path: cache hit served lock-free per sid. The entry's mu
	// protects the project + deadline + payload triple; sync.Map handles
	// the per-key concurrency for the outer map.
	if raw, ok := c.entries.Load(sid); ok {
		entry := raw.(*cacheEntry)
		entry.mu.Lock()
		if entry.fresh(project, now) {
			state := stateFromEntry(entry)
			entry.mu.Unlock()
			hit = true
			c.observeHit(start, state)
			return state, nil
		}
		entry.mu.Unlock()
	}

	// Slow path: take/create the per-sid entry lock and refill it.
	raw, _ := c.entries.LoadOrStore(sid, &cacheEntry{})
	entry := raw.(*cacheEntry)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	// A concurrent refiller may have already won; re-check before issuing
	// the repo call.
	if entry.fresh(project, c.now()) {
		state := stateFromEntry(entry)
		hit = true
		c.observeHit(start, state)
		return state, nil
	}

	state, err := c.read(ctx, project, sid)
	if err != nil {
		// Don't cache transient errors — the next request retries the
		// repo. Cache poisoning would block legitimate users until TTL.
		c.observe(start, state, err)
		return state, err
	}
	// Cache only the minimal state required to answer subsequent reads.
	// The full SessionRecord isn't kept — the hot path never inspects
	// anything other than SID + RevokedAtMs presence.
	entry.project = project
	switch state {
	case SessionStateActive:
		entry.rec = &service.SessionRecord{SID: sid}
		entry.missing = false
	case SessionStateRevoked:
		entry.rec = &service.SessionRecord{SID: sid, RevokedAtMs: 1}
		entry.missing = false
	case SessionStateMissing:
		entry.rec = nil
		entry.missing = true
	}
	entry.deadline = c.now().Add(c.ttl)
	c.observe(start, state, nil)
	return state, nil
}

// requestProject is the project the resolution middleware scoped the
// request to; blank when none ran, which reads the source's own project.
func requestProject(ctx context.Context) string {
	if scope := service.ProjectScopeFromContext(ctx); scope != nil {
		return scope.ProjectID
	}
	return ""
}

// fresh reports whether the entry answers for project at now. The caller
// holds e.mu.
func (e *cacheEntry) fresh(project string, now time.Time) bool {
	return e.project == project && e.deadline.After(now)
}

func (c *SessionCache) read(ctx context.Context, project, sid string) (SessionState, error) {
	getSession := c.source.GetSessionBySid
	if project != "" {
		getSession = c.source.WithProject(project).GetSessionBySid
	}
	rec, err := getSession(ctx, sid)
	if err != nil {
		return SessionStateMissing, err
	}
	if rec == nil {
		return SessionStateMissing, nil
	}
	if rec.RevokedAtMs != 0 {
		return SessionStateRevoked, nil
	}
	return SessionStateActive, nil
}

func stateFromEntry(e *cacheEntry) SessionState {
	if e.missing {
		return SessionStateMissing
	}
	if e.rec != nil && e.rec.RevokedAtMs != 0 {
		return SessionStateRevoked
	}
	return SessionStateActive
}

func (c *SessionCache) observe(start time.Time, state SessionState, err error) {
	c.recordOutcome(start, outcomeLabel(state, err, false))
}

func (c *SessionCache) observeHit(start time.Time, state SessionState) {
	c.recordOutcome(start, outcomeLabel(state, nil, true))
}

func (c *SessionCache) recordOutcome(start time.Time, outcome string) {
	if c.metrics == nil {
		return
	}
	elapsed := time.Since(start).Seconds()
	c.metrics.lookupDuration.WithLabelValues(outcome).Observe(elapsed)
	if c.metrics.otelLookupDuration != nil {
		c.metrics.otelLookupDuration.Record(context.Background(), elapsed, metric.WithAttributes(attribute.String("outcome", outcome)))
	}
}

func outcomeLabel(state SessionState, err error, hit bool) string {
	if err != nil {
		return "error"
	}
	switch state {
	case SessionStateActive:
		if hit {
			return "hit"
		}
		return "miss"
	case SessionStateRevoked:
		if hit {
			return "hit_revoked"
		}
		return "miss_revoked"
	}
	// SessionStateMissing — only ever the result of a fresh repo read,
	// since a confirmed-missing entry isn't worth distinguishing as a
	// "hit" for alerting purposes.
	return "missing"
}

// Invalidate drops cached state for sid, whichever project it was read
// in. Called from RevokingSessionRepository so a same-process revoke is
// visible on the very next request.
func (c *SessionCache) Invalidate(sid string) {
	if c == nil {
		return
	}
	c.entries.Delete(sid)
}

// InvalidateAll clears every cached entry. Used wherever a write ends
// sessions it does not name one by one, because we don't index entries by
// user id — those writes are rare enough that an O(n) Range is cheaper
// than maintaining a second index on the hot path.
func (c *SessionCache) InvalidateAll() {
	if c == nil {
		return
	}
	c.entries.Range(func(k, _ any) bool {
		c.entries.Delete(k)
		return true
	})
}

// RevokingSessionRepository wraps a service.Repository so that every
// call that ends sessions also invalidates the in-process cache. Wiring
// sits in internal/app/app.go so the wrap only happens in `mode=session`.
//
// Each call invalidates after the write returns: a lookup that misses the
// cache while the write is in flight may read the row before the write
// commits, and an entry invalidated before the write would then be
// refilled as active for a whole TTL. A lookup still filling when the
// invalidation lands writes into an entry the map no longer holds, so the
// next request reads the store. A write that failed may still have
// committed, so it invalidates too; one the driver refused before writing
// anything (an address the account does not hold, a merge that conflicts
// or would pass the cap) ended no session and does not. That matters for
// the calls that clear the whole cache: a refusal anyone can repeat must
// not empty it and send every other session to the store.
type RevokingSessionRepository struct {
	service.Repository
	cache *SessionCache
}

// WithProject binds the wrapped repository to projectID and re-wraps it,
// so a project-scoped caller both reads only that project and still
// invalidates the cache when it revokes.
func (r *RevokingSessionRepository) WithProject(projectID string) service.Repository {
	return &RevokingSessionRepository{Repository: r.Repository.WithProject(projectID), cache: r.cache}
}

// WrapSessionRepository returns a Repository that invalidates the
// cache synchronously on session revocation. The wrapped Repository
// keeps all of its other behaviour intact.
func WrapSessionRepository(repo service.Repository, cache *SessionCache) service.Repository {
	if cache == nil {
		return repo
	}
	return &RevokingSessionRepository{Repository: repo, cache: cache}
}

// RevokeSession revokes sid and drops its cache entry.
func (r *RevokingSessionRepository) RevokeSession(ctx context.Context, sid string, atMs int64) error {
	defer r.cache.Invalidate(sid)
	return r.Repository.RevokeSession(ctx, sid, atMs)
}

// RevokeSessionsForUser revokes every session of userID and drops every
// cached entry (see InvalidateAll).
func (r *RevokingSessionRepository) RevokeSessionsForUser(ctx context.Context, userID string, atMs int64) error {
	defer r.cache.InvalidateAll()
	return r.Repository.RevokeSessionsForUser(ctx, userID, atMs)
}

// RemoveRecoveryEmail revokes the sessions the address opened along with
// it, inside the driver's transaction, so it drops every cached entry,
// unless the account holds no such address and nothing was written.
func (r *RevokingSessionRepository) RemoveRecoveryEmail(ctx context.Context, userID, email string, atMs int64) (int, error) {
	ended, err := r.Repository.RemoveRecoveryEmail(ctx, userID, email, atMs)
	if !errors.Is(err, service.ErrNotFound) {
		r.cache.InvalidateAll()
	}
	return ended, err
}

// ApplyAccountMerge revokes the retired account's sessions inside the
// driver's transaction, so it drops every cached entry, unless the driver
// refused the merge (ErrMergeConflict, ErrRecoveryEmailLimit) and nothing
// was written.
func (r *RevokingSessionRepository) ApplyAccountMerge(ctx context.Context, m service.AccountMerge) error {
	err := r.Repository.ApplyAccountMerge(ctx, m)
	if !errors.Is(err, service.ErrMergeConflict) && !errors.Is(err, service.ErrRecoveryEmailLimit) {
		r.cache.InvalidateAll()
	}
	return err
}

// SettleNonHumanIdentityTransfer ends the identity's sessions in the driver's
// transaction when the transfer is accepted, so it drops every cached entry
// unless nothing was written.
func (r *RevokingSessionRepository) SettleNonHumanIdentityTransfer(ctx context.Context, nonHumanIdentityID, pendingOwnerID string, accept bool, atMs int64) (bool, []string, error) {
	settled, revoked, err := r.Repository.SettleNonHumanIdentityTransfer(ctx, nonHumanIdentityID, pendingOwnerID, accept, atMs)
	if settled || err != nil {
		r.cache.InvalidateAll()
	}
	return settled, revoked, err
}

// SetNonHumanIdentityOwnership ends the identity's sessions in the driver's
// transaction when the write changes its owner, so it drops every cached
// entry unless nothing was written.
func (r *RevokingSessionRepository) SetNonHumanIdentityOwnership(ctx context.Context, nonHumanIdentityID, expectedOwnerID, ownerID, pendingOwnerID string, atMs int64) (bool, []string, error) {
	written, revoked, err := r.Repository.SetNonHumanIdentityOwnership(ctx, nonHumanIdentityID, expectedOwnerID, ownerID, pendingOwnerID, atMs)
	if written || err != nil {
		r.cache.InvalidateAll()
	}
	return written, revoked, err
}

// refusedBeforeWriting reports whether a non-human identity store refused a
// call before it wrote anything, so it ended no session.
func refusedBeforeWriting(err error) bool {
	return errors.Is(err, service.ErrNotFound) || errors.Is(err, service.ErrInvalidArgument)
}

// invalidateEnded drops the cached state of the sessions a call ended, or
// every entry when the call failed after it may have written.
func (r *RevokingSessionRepository) invalidateEnded(sids []string, err error) {
	switch {
	case err == nil:
		for _, sid := range sids {
			r.cache.Invalidate(sid)
		}
	case !refusedBeforeWriting(err):
		r.cache.InvalidateAll()
	}
}

// RevokeNonHumanIdentityKey ends the sessions the key opened with it, so it
// drops their cache entries.
func (r *RevokingSessionRepository) RevokeNonHumanIdentityKey(ctx context.Context, identityID, keyID, reason string) (service.NonHumanIdentityKeyRevocation, error) {
	out, err := r.Repository.RevokeNonHumanIdentityKey(ctx, identityID, keyID, reason)
	r.invalidateEnded(out.EndedSessions, err)
	return out, err
}

// RevokeNonHumanIdentitySessions drops the cache entries of the sessions it
// ended.
func (r *RevokingSessionRepository) RevokeNonHumanIdentitySessions(ctx context.Context, identityID, sid string) ([]string, error) {
	ended, err := r.Repository.RevokeNonHumanIdentitySessions(ctx, identityID, sid)
	r.invalidateEnded(ended, err)
	return ended, err
}

// SuspendNonHumanIdentities ends every session of the identities it
// suspends, which it does not name one by one, so it drops every cached
// entry when it suspended any.
func (r *RevokingSessionRepository) SuspendNonHumanIdentities(ctx context.Context, ownerUserID string, by service.NonHumanIdentityAuthority) ([]string, error) {
	ids, err := r.Repository.SuspendNonHumanIdentities(ctx, ownerUserID, by)
	if len(ids) > 0 || err != nil {
		r.cache.InvalidateAll()
	}
	return ids, err
}

// SuspendNonHumanIdentity ends every session of the identity it suspends,
// which it does not name, so it drops every cached entry.
func (r *RevokingSessionRepository) SuspendNonHumanIdentity(ctx context.Context, identityID string, by service.NonHumanIdentityAuthority) (bool, error) {
	changed, err := r.Repository.SuspendNonHumanIdentity(ctx, identityID, by)
	if changed || err != nil {
		r.cache.InvalidateAll()
	}
	return changed, err
}

// SweepNonHumanIdentities ends the sessions of the identities it suspends
// and deletes the session records of ended sessions, neither named one by
// one, so it drops every cached entry unless it refused its arguments.
func (r *RevokingSessionRepository) SweepNonHumanIdentities(ctx context.Context, policy service.NonHumanIdentitySweepPolicy, limit int) (service.NonHumanIdentitySweep, error) {
	swept, err := r.Repository.SweepNonHumanIdentities(ctx, policy, limit)
	if !refusedBeforeWriting(err) {
		r.cache.InvalidateAll()
	}
	return swept, err
}

// SessionAuthMiddleware verifies JWT Bearer tokens AND consults the
// session cache when the token carries a `sid` claim. This is the
// drop-in replacement for AuthMiddleware when mode=session is on.
//
// When the cache is nil (mode=ttl) the behaviour is identical to
// AuthMiddleware. When the cache is non-nil:
//
//   - Tokens without a sid claim are still accepted, so an upgrade
//     deployment that ships verifiers ahead of issuers does not lock
//     out in-flight tokens. The hot path stays the same for these.
//   - Tokens with a sid claim are rejected when the cached/refreshed
//     state is anything other than Active.
func SessionAuthMiddleware(kp jwtpkg.KeyProvider, tenants TokenTenants, expectedAudience string, requireAudience bool, cache *SessionCache) func(http.Handler) http.Handler {
	if cache == nil {
		// mode=ttl path: identical to AuthMiddleware. Returning the
		// same function avoids a wrapper layer on the zero-cost path.
		return AuthMiddleware(kp, tenants, expectedAudience, requireAudience)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			// Strip any client-supplied identity headers so a caller can
			// never spoof the values the middleware injects downstream.
			clearAuthHeaders(r)
			if isAuthExempt(path) {
				// Even on exempt paths we parse a present token so the
				// downstream handler can read X-Authenticated-User-Id.
				// When the token carries a sid claim AND we're in
				// mode=session, the session lookup applies — otherwise
				// a revoked session would still get the "I'm signed in"
				// view on endpoints like GetCurrentUser.
				// A token whose selected tenant could not be read may be
				// good, so the request is answered unavailable rather than
				// served as signed out.
				if token := extractBearerToken(r); token != "" {
					claims, err := verifyRequestToken(r.Context(), token, kp, tenants, expectedAudience, requireAudience)
					if errors.Is(err, errTokenTenantLookup) {
						refuseToken(w, r, tenants.Logger, claims, err)
						return
					}
					if err == nil {
						if claims.SID != "" {
							state, lookupErr := cache.Lookup(r.Context(), claims.SID)
							if lookupErr == nil && state == SessionStateActive {
								setAuthHeaders(r, claims)
								observability.RecordVerifiedJWTCaller(r.Context(), claims)
								r = withVerifiedCaller(r, claims)
							}
							// On lookup error / revoked / missing: do
							// NOT set the user-id header; the handler
							// then treats the request as unauthenticated
							// without the middleware needing to reject
							// (preserves the existing exempt-path contract
							// for unauthenticated callers).
						} else {
							setAuthHeaders(r, claims)
							observability.RecordVerifiedJWTCaller(r.Context(), claims)
							r = withVerifiedCaller(r, claims)
						}
					}
				}
				next.ServeHTTP(w, r)
				return
			}
			token := extractBearerToken(r)
			if token == "" {
				refuseMissingBearer(w, r, tenants.Logger)
				return
			}
			claims, err := verifyRequestToken(r.Context(), token, kp, tenants, expectedAudience, requireAudience)
			if err != nil {
				refuseToken(w, r, tenants.Logger, claims, err)
				return
			}
			// A purpose token never authenticates a request:
			// jwtpkg.VerifyAccessToken refuses one, so it lands in the branch
			// above and is indistinguishable from a bad token.
			if claims.SID != "" {
				state, lookupErr := cache.Lookup(r.Context(), claims.SID)
				if lookupErr != nil {
					logRefused(r, tenants.Logger, refusal.SessionUnavailable, claims)
					w.Header().Set("Content-Type", "application/json")
					http.Error(w, `{"code":"unavailable","message":"Session lookup failed"}`, http.StatusServiceUnavailable)
					return
				}
				if state != SessionStateActive {
					logRefused(r, tenants.Logger, refusal.SessionRevoked, claims)
					w.Header().Set("Content-Type", "application/json")
					http.Error(w, `{"code":"unauthenticated","message":"Session revoked"}`, http.StatusUnauthorized)
					return
				}
			}
			setAuthHeaders(r, claims)
			observability.RecordVerifiedJWTCaller(r.Context(), claims)
			r = withVerifiedCaller(r, claims)
			next.ServeHTTP(w, r)
		})
	}
}
