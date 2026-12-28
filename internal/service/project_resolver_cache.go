package service

import (
	"container/list"
	"context"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/elloloop/identity/internal/observability"
)

// resolutionKind distinguishes the resolution namespaces so a credential
// public id, a hostname and a project id that happen to share their string
// value can never collide.
type resolutionKind uint8

const (
	resolveByCredentialKind resolutionKind = iota
	resolveByHostnameKind
	resolveByIDKind
)

type resolutionKey struct {
	kind resolutionKind
	id   string
}

// cachedResolution is a single memoized resolution. A clean miss is
// represented by a nil project with found=false; both hits and misses are
// cached so a hostile flood of unknown keys cannot bypass the cache and
// hammer the store. errors are never cached — a transient store failure
// must be retried, not pinned for a TTL.
type cachedResolution struct {
	project  *ResolvedProject
	expireAt time.Time
}

// CachingProjectResolver decorates a ProjectResolver with a short-TTL,
// LRU-bounded in-process cache. Project resolution runs on every request
// ahead of the rate limiter (and on every CORS preflight), so without a
// cache each request issues 2-3 uncached control-plane queries — a DoS
// amplification and scaling liability. The cache removes that cost while
// keeping correctness identical within the TTL window: a suspended project
// or revoked credential is re-read from the store once the (short) TTL
// elapses, and a write of a project's settings is seen at once by the server
// that made it (Forget). Resolution semantics are otherwise unchanged — this
// is purely a performance/availability decorator.
type CachingProjectResolver struct {
	inner      ProjectResolver
	ttl        time.Duration
	maxEntries int
	now        func() time.Time

	mu      sync.Mutex
	entries map[resolutionKey]*list.Element // key → *list element holding lruEntry
	lru     *list.List                      // front = most recently used
	epoch   int64                           // counts what was forgotten
}

type lruEntry struct {
	key resolutionKey
	val cachedResolution
}

var _ ProjectResolver = (*CachingProjectResolver)(nil)

// NewCachingProjectResolver wraps inner with a cache of the given TTL and
// max-entries bound. When inner is nil it returns nil (no control plane, so
// nothing to cache). When ttl <= 0 the cache is disabled and inner is
// returned unwrapped so the decorator adds no overhead. maxEntries <= 0
// falls back to defaultProjectResolutionCacheMaxEntries so a misconfigured
// bound can never make the cache unbounded.
func NewCachingProjectResolver(inner ProjectResolver, ttl time.Duration, maxEntries int) ProjectResolver {
	if inner == nil {
		return nil
	}
	if ttl <= 0 {
		return inner
	}
	if maxEntries <= 0 {
		maxEntries = defaultProjectResolutionCacheMaxEntries
	}
	return &CachingProjectResolver{
		inner:      inner,
		ttl:        ttl,
		maxEntries: maxEntries,
		now:        time.Now,
		entries:    make(map[resolutionKey]*list.Element),
		lru:        list.New(),
	}
}

// defaultProjectResolutionCacheMaxEntries bounds the cache when the
// configured bound is non-positive. It is a backstop only; the real bound
// comes from config (GATEWAY_PROJECT_RESOLUTION_CACHE_MAX_ENTRIES).
const defaultProjectResolutionCacheMaxEntries = 10000

// WithClock sets the clock the age of a remembered project is read from. It is
// set before the first project is resolved.
func (c *CachingProjectResolver) WithClock(now func() time.Time) *CachingProjectResolver {
	c.now = now
	return c
}

func (c *CachingProjectResolver) ResolveByCredential(ctx context.Context, publicID string) (*ResolvedProject, error) {
	return c.resolve(ctx, resolutionKey{resolveByCredentialKind, publicID}, c.inner.ResolveByCredential, publicID)
}

func (c *CachingProjectResolver) ResolveByHostname(ctx context.Context, hostname string) (*ResolvedProject, error) {
	return c.resolve(ctx, resolutionKey{resolveByHostnameKind, hostname}, c.inner.ResolveByHostname, hostname)
}

func (c *CachingProjectResolver) ResolveByID(ctx context.Context, projectID string) (*ResolvedProject, error) {
	return c.resolve(ctx, resolutionKey{resolveByIDKind, projectID}, c.inner.ResolveByID, projectID)
}

// resolve serves key from the cache when a non-expired entry exists,
// otherwise calls fetch, caches the (non-error) result, and returns it.
func (c *CachingProjectResolver) resolve(
	ctx context.Context,
	key resolutionKey,
	fetch func(context.Context, string) (*ResolvedProject, error),
	id string,
) (*ResolvedProject, error) {
	ctx, span := observability.Tracer().Start(ctx, "cache.lookup",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("cache.name", "project_resolver")),
	)
	var hitVal bool
	defer func() {
		span.SetAttributes(attribute.Bool("cache.hit", hitVal))
		span.End()
	}()
	now := c.now()
	hit, epoch, ok := c.load(key, now)
	if ok {
		hitVal = true
		return hit.project, nil
	}

	project, err := fetch(ctx, id)
	if err != nil {
		return nil, err
	}
	c.store(key, cachedResolution{project: project, expireAt: now.Add(c.ttl)}, epoch)
	return project, nil
}

// Forget drops what is remembered of a project, by its id, its keys and its
// hosts, once a write of it is committed here. So the server that made a
// change goes by it at once, and the others within the TTL.
func (c *CachingProjectResolver) Forget(projectID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.epoch++
	c.removeElement(c.entries[resolutionKey{resolveByIDKind, projectID}]) // Also where it was not there.
	for _, el := range c.entries {
		if project := el.Value.(*lruEntry).val.project; project != nil && project.ID == projectID {
			c.removeElement(el)
		}
	}
}

// load returns the cached resolution for key when present and unexpired,
// promoting it to most-recently-used, and the epoch that what is fetched
// instead belongs to. An expired entry is dropped.
func (c *CachingProjectResolver) load(key resolutionKey, now time.Time) (cachedResolution, int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		return cachedResolution{}, c.epoch, false
	}
	ent := el.Value.(*lruEntry)
	if !ent.val.expireAt.After(now) {
		c.removeElement(el)
		return cachedResolution{}, c.epoch, false
	}
	c.lru.MoveToFront(el)
	return ent.val, c.epoch, true
}

// store inserts or refreshes key, evicting the least-recently-used entry
// when the bound is exceeded. What was fetched before something was forgotten
// is not kept, as it may be from before that write.
func (c *CachingProjectResolver) store(key resolutionKey, val cachedResolution, epoch int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.epoch != epoch {
		return
	}
	if el, ok := c.entries[key]; ok {
		el.Value.(*lruEntry).val = val
		c.lru.MoveToFront(el)
		return
	}
	el := c.lru.PushFront(&lruEntry{key: key, val: val})
	c.entries[key] = el
	if c.lru.Len() > c.maxEntries {
		c.removeElement(c.lru.Back())
	}
}

// removeElement drops el from both the list and the index. The caller holds
// c.mu.
func (c *CachingProjectResolver) removeElement(el *list.Element) {
	if el == nil {
		return
	}
	c.lru.Remove(el)
	delete(c.entries, el.Value.(*lruEntry).key)
}
