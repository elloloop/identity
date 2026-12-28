package middleware

import (
	"context"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/service"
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
// strict mode and every lookup goes through to source. now is the clock an
// answer is fresh by.
func NewSessionCache(source SessionSource, ttl time.Duration, now func() time.Time, metrics *SessionMetrics) *SessionCache {
	if source == nil {
		return nil
	}
	return &SessionCache{
		source:  source,
		ttl:     ttl,
		metrics: metrics,
		now:     now,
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
	watch := observability.StartStopwatch()
	if c.ttl <= 0 {
		state, err := c.read(ctx, project, sid)
		c.observe(ctx, watch, state, err)
		return state, err
	}
	now := c.now()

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
			c.observeHit(ctx, watch, state)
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
		c.observeHit(ctx, watch, state)
		return state, nil
	}

	state, err := c.read(ctx, project, sid)
	if err != nil {
		// Don't cache transient errors — the next request retries the
		// repo. Cache poisoning would block legitimate users until TTL.
		c.observe(ctx, watch, state, err)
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
	c.observe(ctx, watch, state, nil)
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

func (c *SessionCache) observe(ctx context.Context, watch observability.Stopwatch, state SessionState, err error) {
	c.recordOutcome(ctx, watch, outcomeLabel(state, err, false))
}

func (c *SessionCache) observeHit(ctx context.Context, watch observability.Stopwatch, state SessionState) {
	c.recordOutcome(ctx, watch, outcomeLabel(state, nil, true))
}

func (c *SessionCache) recordOutcome(ctx context.Context, watch observability.Stopwatch, outcome string) {
	if c.metrics == nil {
		return
	}
	elapsed := watch.Elapsed().Seconds()
	c.metrics.lookupDuration.WithLabelValues(outcome).Observe(elapsed)
	if c.metrics.otelLookupDuration != nil {
		c.metrics.otelLookupDuration.Record(ctx, elapsed, metric.WithAttributes(attribute.String("outcome", outcome)))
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
// in, so that the end of a session shows on this server's very next request.
func (c *SessionCache) Invalidate(sid string) {
	if c == nil {
		return
	}
	c.entries.Delete(sid)
}
