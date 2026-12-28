package middleware

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
)

// RateLimiter gates requests by a string key (typically a client IP plus a
// path bucket). The in-memory implementation is per-replica; a Redis-backed
// variant can replace it without changing call sites.
type RateLimiter interface {
	// AllowWithin is Allow under a tighter limit a caller chose for itself:
	// the stricter of the limiter's own limit, the ceiling the operator set,
	// and limit. A limit of 0 or less chooses none, and a limit above the
	// ceiling cannot loosen it.
	AllowWithin(key string, limit int, now time.Time) bool
	// Window is the length of one quota window: the longest a refused
	// caller waits before its count resets.
	Window() time.Duration
}

// FixedWindowLimiter is a bounded, fixed-window in-memory rate limiter.
// Each key gets `limit` permits per `window`. Window boundaries are aligned
// to wall-clock seconds for simplicity; that's fine for human-scale abuse.
type FixedWindowLimiter struct {
	mu      sync.Mutex
	counts  map[string]windowCount
	window  time.Duration
	limit   int
	maxSize int
}

type windowCount struct {
	startMs int64
	count   int
}

// NewFixedWindowLimiter returns a limiter with the given per-key limit
// per window. limit <= 0 disables the limiter — Allow always returns true.
func NewFixedWindowLimiter(window time.Duration, limit, maxSize int) *FixedWindowLimiter {
	if maxSize <= 0 {
		maxSize = 100_000
	}
	return &FixedWindowLimiter{
		counts:  make(map[string]windowCount),
		window:  window,
		limit:   limit,
		maxSize: maxSize,
	}
}

// Allow returns true if the key has remaining quota in the current window.
func (l *FixedWindowLimiter) Allow(key string, now time.Time) bool {
	return l.AllowWithin(key, 0, now)
}

// AllowWithin returns true if the key has remaining quota in the current
// window under the stricter of the limiter's limit and limit. A limiter the
// operator switched off (limit <= 0) still enforces a limit the caller chose
// for itself.
func (l *FixedWindowLimiter) AllowWithin(key string, limit int, now time.Time) bool {
	if l == nil || key == "" {
		return true
	}
	limit = tighterLimit(l.limit, limit)
	if limit <= 0 {
		return true
	}
	nowMs := now.UnixMilli()
	windowMs := l.window.Milliseconds()
	l.mu.Lock()
	defer l.mu.Unlock()
	wc, ok := l.counts[key]
	if !ok || nowMs-wc.startMs >= windowMs {
		// New window.
		if len(l.counts) >= l.maxSize {
			l.evictLocked(keyOwner(key), nowMs, windowMs)
		}
		l.counts[key] = windowCount{startMs: nowMs, count: 1}
		return true
	}
	if wc.count >= limit {
		return false
	}
	wc.count++
	l.counts[key] = wc
	return true
}

// Limit is the limiter's own limit per key per window: the ceiling the
// operator set. 0 or less means it is off.
func (l *FixedWindowLimiter) Limit() int {
	if l == nil {
		return 0
	}
	return l.limit
}

// tighterLimit is the stricter of two limits, where 0 or less is no limit.
func tighterLimit(ceiling, chosen int) int {
	switch {
	case chosen <= 0:
		return ceiling
	case ceiling <= 0:
		return chosen
	default:
		return min(ceiling, chosen)
	}
}

// Window returns the limiter's window length; zero for a nil limiter.
func (l *FixedWindowLimiter) Window() time.Duration {
	if l == nil {
		return 0
	}
	return l.window
}

// keyOwner is the caller a bucket's key counts: the part after its last
// separator, which is the caller's rate-limit subject for the keys PathLimit
// builds. A key with no separator is its own owner.
func keyOwner(key string) string {
	return key[strings.LastIndex(key, rateLimitKeySeparator)+len(rateLimitKeySeparator):]
}

// evictLocked makes room for a bucket of owner's. It drops the buckets whose
// window has ended and, when the map is still full, one live bucket: the oldest
// of owner's own, so a caller that fills the map does so by replacing its own
// buckets, never other callers' (a caller with a bucket in each of many
// projects cannot push anyone else's out); and, for a caller with none yet, the
// oldest of all, which forgives the least as its window is the nearest to
// ending.
func (l *FixedWindowLimiter) evictLocked(owner string, nowMs, windowMs int64) {
	var oldestOwn, oldestAny string
	oldestOwnMs, oldestAnyMs := int64(math.MaxInt64), int64(math.MaxInt64)
	for k, v := range l.counts {
		if nowMs-v.startMs >= windowMs {
			delete(l.counts, k)
			continue
		}
		if v.startMs < oldestAnyMs {
			oldestAny, oldestAnyMs = k, v.startMs
		}
		if v.startMs < oldestOwnMs && keyOwner(k) == owner {
			oldestOwn, oldestOwnMs = k, v.startMs
		}
	}
	if len(l.counts) < l.maxSize {
		return
	}
	if oldestOwnMs != math.MaxInt64 {
		delete(l.counts, oldestOwn)
		return
	}
	delete(l.counts, oldestAny)
}

// PathLimit binds a path prefix to a RateLimiter. The middleware below
// gates each request by the first matching PathLimit entry.
type PathLimit struct {
	PathPrefix string
	Limiter    RateLimiter
	Tag        string // metric label / log field
	// Header, when set, confines the limit to requests that carry it: the
	// credential whose callers it budgets. A request on the path without it
	// is not counted, so callers authenticated another way keep the budget
	// they had.
	Header string
	// Surface, when set, is the customer-facing surface whose per-address
	// limit the request's project may tighten for itself
	// (rate_limits.<surface>_per_ip). The limiter's own limit is the
	// operator's ceiling. A path with no surface is budgeted by the operator
	// alone.
	Surface service.RateLimitSurface
	// HostWide, when set, is the host-wide per-address ceiling beside the
	// per-project bucket: it counts the address across every project under a
	// multiple of the limit's quota (Config.HostWideRateLimit), so splitting
	// requests across projects cannot multiply what one address makes the host
	// send or hash. It is checked first and needs no project, so a caller can
	// be refused before anything is looked up for it.
	HostWide RateLimiter
}

// Counts reports whether a request whose headers header reads is counted
// against this limit: always, unless the limit names a Header the request
// does not carry.
func (pl PathLimit) Counts(header func(name string) string) bool {
	return pl.Header == "" || header(pl.Header) != ""
}

// Allow reports whether a request from clientIP, made to the project scope
// names, has quota left on this limit. The budget is the caller's within its
// project, as service.RateLimitSubject names the caller: an IPv6 caller's
// whole /64 shares one. Each project has budgets of its own, so one project
// being flooded never spends another's, and a project may tighten the limit
// for its own callers (Surface). Without a resolved client IP the request
// cannot be attributed to a caller, so it is admitted rather than charged to a
// shared bucket every such request would exhaust together.
func (pl PathLimit) Allow(scope *service.ProjectScope, clientIP string, now time.Time) bool {
	return pl.AllowHostWide(clientIP, now) && pl.AllowProject(scope, clientIP, now)
}

// AllowHostWide reports whether clientIP is within its host-wide ceiling,
// counted across every project. It needs no project, so a transport that must
// resolve one calls it first and refuses an address over it before resolving.
func (pl PathLimit) AllowHostWide(clientIP string, now time.Time) bool {
	if pl.HostWide == nil || clientIP == "" {
		return true
	}
	return pl.HostWide.AllowWithin(pl.HostWideKey(clientIP), 0, now)
}

// AllowProject reports whether clientIP has quota left in scope's project on
// this limit, under the project's own tighter limit where it chose one.
func (pl PathLimit) AllowProject(scope *service.ProjectScope, clientIP string, now time.Time) bool {
	if pl.Limiter == nil || clientIP == "" {
		return true
	}
	return pl.Limiter.AllowWithin(pl.Key(scope, clientIP), scope.RateLimitPerIP(pl.Surface), now)
}

// HostWideKey is the bucket a request from clientIP is counted in across every
// project: the limit and the caller.
func (pl PathLimit) HostWideKey(clientIP string) string {
	return pl.Tag + rateLimitKeySeparator + service.RateLimitSubject(clientIP)
}

// Key is the bucket a request from clientIP to scope's project is counted in:
// the limit, the project, and the caller.
func (pl PathLimit) Key(scope *service.ProjectScope, clientIP string) string {
	projectID := ""
	if scope != nil {
		projectID = scope.ProjectID
	}
	return pl.Tag + rateLimitKeySeparator + projectID + rateLimitKeySeparator + service.RateLimitSubject(clientIP)
}

// rateLimitKeySeparator joins the parts of a bucket's key. A project id and a
// tag are never made of it, so two buckets never share a key.
const rateLimitKeySeparator = "\x00"

// RetryAfterSeconds is the Retry-After value, in whole seconds, a caller
// refused by this limit is told to wait: its window rounded up, and never
// less than one second so a sub-second window does not advertise "retry
// now".
func (pl PathLimit) RetryAfterSeconds() int {
	if pl.Limiter == nil {
		return 1
	}
	return max(1, int(math.Ceil(pl.Limiter.Window().Seconds())))
}

// MatchPathLimit returns the first limit whose prefix matches complete path
// segments and which has a limiter. Endpoint names that share a prefix must
// not borrow each other's budgets. Every transport selects through this matcher.
func MatchPathLimit(limits []PathLimit, path string) (PathLimit, bool) {
	for _, pl := range limits {
		if pl.Limiter == nil || pl.PathPrefix == "" {
			continue
		}
		suffix, matches := strings.CutPrefix(path, pl.PathPrefix)
		if matches && (suffix == "" || strings.HasSuffix(pl.PathPrefix, "/") || strings.HasPrefix(suffix, "/")) {
			return pl, true
		}
	}
	return PathLimit{}, false
}

// RateLimitMiddleware enforces per-IP+path quotas using the configured
// PathLimit entries. Requests whose path matches a PathLimit, and which it
// Counts, are checked against its limiter; everything else passes through.
//
// The client IP comes from ClientIPHeader (set by ClientIPMiddleware), so
// this middleware must be installed after it. Rate-limited responses
// return 429 with a Retry-After header of the limit's window, and a call of
// the contract hears RESOURCE_EXHAUSTED in the protocol it came by. now is
// the clock the windows are counted by.
func RateLimitMiddleware(limits []PathLimit, now func() time.Time, logger *zap.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = zap.NewNop()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pl, ok := MatchPathLimit(limits, r.URL.Path)
			clientIP := r.Header.Get(ClientIPHeader)
			if !ok || !pl.Counts(r.Header.Get) || pl.Allow(service.ProjectScopeFromContext(r.Context()), clientIP, now()) {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Retry-After", strconv.Itoa(pl.RetryAfterSeconds()))
			if !refuse(w, r, connect.CodeResourceExhausted, "rate limit exceeded") {
				http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			}
			logger.Info(
				"rate_limit_exceeded",
				zap.String("path", r.URL.Path),
				zap.String("tag", pl.Tag),
				zap.String("client_ip", clientIP),
			)
		})
	}
}
