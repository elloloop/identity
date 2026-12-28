package service

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"
)

// countingResolver is a fake ProjectResolver that records how many times
// each method is called and returns canned results keyed by input.
type countingResolver struct {
	mu          sync.Mutex
	byCred      map[string]*ResolvedProject
	byHost      map[string]*ResolvedProject
	byID        map[string]*ResolvedProject
	credCalls   int
	hostCalls   int
	idCalls     int
	credErr     error
	hostErr     error
	lastCredArg string
}

func newCountingResolver() *countingResolver {
	return &countingResolver{
		byCred: map[string]*ResolvedProject{},
		byHost: map[string]*ResolvedProject{},
		byID:   map[string]*ResolvedProject{},
	}
}

func (c *countingResolver) ResolveByCredential(_ context.Context, publicID string) (*ResolvedProject, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.credCalls++
	c.lastCredArg = publicID
	if c.credErr != nil {
		return nil, c.credErr
	}
	return c.byCred[publicID], nil
}

func (c *countingResolver) ResolveByHostname(_ context.Context, hostname string) (*ResolvedProject, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hostCalls++
	if c.hostErr != nil {
		return nil, c.hostErr
	}
	return c.byHost[hostname], nil
}

func (c *countingResolver) ResolveByID(_ context.Context, projectID string) (*ResolvedProject, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.idCalls++
	return c.byID[projectID], nil
}

func newTestCache(inner ProjectResolver, ttl time.Duration, max int, now func() time.Time) *CachingProjectResolver {
	return NewCachingProjectResolver(inner, ttl, max).(*CachingProjectResolver).WithClock(now)
}

func TestCachingResolver_NilInnerReturnsNil(t *testing.T) {
	if got := NewCachingProjectResolver(nil, time.Second, 10); got != nil {
		t.Fatalf("nil inner: want nil decorator, got %T", got)
	}
}

func TestCachingResolver_ZeroTTLReturnsInnerUnwrapped(t *testing.T) {
	inner := newCountingResolver()
	if got := NewCachingProjectResolver(inner, 0, 10); got != ProjectResolver(inner) {
		t.Fatalf("ttl<=0: want inner unwrapped, got %T", got)
	}
}

func TestCachingResolver_HitAvoidsSecondCall(t *testing.T) {
	inner := newCountingResolver()
	inner.byCred["pub_1"] = &ResolvedProject{ID: "proj_1", StorageScopeID: "scope_1"}
	clock := time.Unix(0, 0)
	c := newTestCache(inner, 30*time.Second, 10, func() time.Time { return clock })

	for i := 0; i < 5; i++ {
		rp, err := c.ResolveByCredential(context.Background(), "pub_1")
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if rp == nil || rp.ID != "proj_1" {
			t.Fatalf("call %d: got %+v", i, rp)
		}
	}
	if inner.credCalls != 1 {
		t.Fatalf("want 1 inner call, got %d", inner.credCalls)
	}
}

func TestCachingResolver_CachesMisses(t *testing.T) {
	inner := newCountingResolver() // pub_unknown not present → miss
	clock := time.Unix(0, 0)
	c := newTestCache(inner, 30*time.Second, 10, func() time.Time { return clock })

	for i := 0; i < 3; i++ {
		rp, err := c.ResolveByCredential(context.Background(), "pub_unknown")
		if err != nil {
			t.Fatal(err)
		}
		if rp != nil {
			t.Fatalf("want miss, got %+v", rp)
		}
	}
	if inner.credCalls != 1 {
		t.Fatalf("misses must be cached: want 1 inner call, got %d", inner.credCalls)
	}
}

func TestCachingResolver_ExpiresAfterTTL(t *testing.T) {
	inner := newCountingResolver()
	inner.byHost["app.example.com"] = &ResolvedProject{ID: "proj_h"}
	clock := time.Unix(0, 0)
	c := newTestCache(inner, 30*time.Second, 10, func() time.Time { return clock })

	if _, err := c.ResolveByHostname(context.Background(), "app.example.com"); err != nil {
		t.Fatal(err)
	}
	// Within TTL: served from cache.
	clock = clock.Add(29 * time.Second)
	if _, err := c.ResolveByHostname(context.Background(), "app.example.com"); err != nil {
		t.Fatal(err)
	}
	if inner.hostCalls != 1 {
		t.Fatalf("within TTL: want 1 inner call, got %d", inner.hostCalls)
	}
	// Past TTL: re-read from store.
	clock = clock.Add(2 * time.Second) // now t=31s > 30s deadline
	if _, err := c.ResolveByHostname(context.Background(), "app.example.com"); err != nil {
		t.Fatal(err)
	}
	if inner.hostCalls != 2 {
		t.Fatalf("past TTL: want 2 inner calls, got %d", inner.hostCalls)
	}
}

// A credential revoked (now a miss) at the store re-resolves correctly once
// the TTL elapses — it is never served stale beyond the TTL.
func TestCachingResolver_RevokedReResolvesAfterTTL(t *testing.T) {
	inner := newCountingResolver()
	inner.byCred["pub_live"] = &ResolvedProject{ID: "proj_live"}
	clock := time.Unix(0, 0)
	c := newTestCache(inner, 30*time.Second, 10, func() time.Time { return clock })

	rp, _ := c.ResolveByCredential(context.Background(), "pub_live")
	if rp == nil || rp.ID != "proj_live" {
		t.Fatalf("initial resolve: got %+v", rp)
	}

	// Credential revoked / project suspended at the store → now a miss.
	inner.mu.Lock()
	delete(inner.byCred, "pub_live")
	inner.mu.Unlock()

	// Still within TTL: stale hit is acceptable.
	rp, _ = c.ResolveByCredential(context.Background(), "pub_live")
	if rp == nil {
		t.Fatalf("within TTL: expected stale hit")
	}

	// Past TTL: must reflect revocation (miss).
	clock = clock.Add(31 * time.Second)
	rp, _ = c.ResolveByCredential(context.Background(), "pub_live")
	if rp != nil {
		t.Fatalf("past TTL: revoked credential must be a miss, got %+v", rp)
	}
}

func TestCachingResolver_DoesNotCacheErrors(t *testing.T) {
	inner := newCountingResolver()
	inner.credErr = errors.New("boom")
	clock := time.Unix(0, 0)
	c := newTestCache(inner, 30*time.Second, 10, func() time.Time { return clock })

	for i := 0; i < 3; i++ {
		if _, err := c.ResolveByCredential(context.Background(), "pub_x"); err == nil {
			t.Fatalf("call %d: want error", i)
		}
	}
	if inner.credCalls != 3 {
		t.Fatalf("errors must not be cached: want 3 inner calls, got %d", inner.credCalls)
	}
}

// Credential and hostname namespaces never collide even on identical keys.
func TestCachingResolver_NamespacesDoNotCollide(t *testing.T) {
	inner := newCountingResolver()
	inner.byCred["same"] = &ResolvedProject{ID: "from_cred"}
	inner.byHost["same"] = &ResolvedProject{ID: "from_host"}
	clock := time.Unix(0, 0)
	c := newTestCache(inner, 30*time.Second, 10, func() time.Time { return clock })

	cred, _ := c.ResolveByCredential(context.Background(), "same")
	host, _ := c.ResolveByHostname(context.Background(), "same")
	if cred.ID != "from_cred" || host.ID != "from_host" {
		t.Fatalf("namespace collision: cred=%+v host=%+v", cred, host)
	}
}

func TestResolveByID(t *testing.T) {
	t.Parallel()
	const ttl = 30 * time.Second
	resolve := func(t *testing.T, c ProjectResolver, id string) *ResolvedProject {
		t.Helper()
		rp, err := c.ResolveByID(t.Context(), id)
		if err != nil {
			t.Fatalf("resolving %q: %v", id, err)
		}
		return rp
	}
	t.Run("one that is found is asked for once until the entry is old", func(t *testing.T) {
		t.Parallel()
		inner := newCountingResolver()
		inner.byID["project-acme"] = &ResolvedProject{ID: "project-acme"}
		clock := time.Unix(0, 0)
		c := newTestCache(inner, ttl, 10, func() time.Time { return clock })
		for range 3 {
			if rp := resolve(t, c, "project-acme"); rp == nil || rp.ID != "project-acme" || rp.Suspended {
				t.Fatalf("got %+v", rp)
			}
		}
		if inner.idCalls != 1 {
			t.Fatalf("want 1 inner call, got %d", inner.idCalls)
		}
		clock = clock.Add(ttl + time.Second)
		resolve(t, c, "project-acme")
		if inner.idCalls != 2 {
			t.Fatalf("past the TTL: want 2 inner calls, got %d", inner.idCalls)
		}
	})
	t.Run("one that is not there is remembered as well", func(t *testing.T) {
		t.Parallel()
		inner := newCountingResolver()
		c := newTestCache(inner, ttl, 10, func() time.Time { return time.Unix(0, 0) })
		for range 3 {
			if rp := resolve(t, c, "project-gone"); rp != nil {
				t.Fatalf("want none, got %+v", rp)
			}
		}
		if inner.idCalls != 1 {
			t.Fatalf("want 1 inner call, got %d", inner.idCalls)
		}
	})
	t.Run("a suspended one says so", func(t *testing.T) {
		t.Parallel()
		inner := newCountingResolver()
		inner.byID["project-beta"] = &ResolvedProject{ID: "project-beta", Suspended: true}
		c := newTestCache(inner, ttl, 10, func() time.Time { return time.Unix(0, 0) })
		rp := resolve(t, c, "project-beta")
		if rp == nil || !rp.Suspended || !rp.Scope().Suspended {
			t.Fatalf("got %+v", rp)
		}
	})
	t.Run("an id that is somebody's key or host too", func(t *testing.T) {
		t.Parallel()
		inner := newCountingResolver()
		inner.byCred["same"] = &ResolvedProject{ID: "from-credential"}
		inner.byHost["same"] = &ResolvedProject{ID: "from-host"}
		inner.byID["same"] = &ResolvedProject{ID: "same"}
		c := newTestCache(inner, ttl, 10, func() time.Time { return time.Unix(0, 0) })
		cred, _ := c.ResolveByCredential(t.Context(), "same")
		host, _ := c.ResolveByHostname(t.Context(), "same")
		if rp := resolve(t, c, "same"); rp.ID != "same" || cred.ID != "from-credential" || host.ID != "from-host" {
			t.Fatalf("by id %+v, by credential %+v, by host %+v", rp, cred, host)
		}
	})
}

// The LRU bound evicts the least-recently-used entry; an evicted key
// re-reads the store on its next lookup.
func TestCachingResolver_LRUEviction(t *testing.T) {
	inner := newCountingResolver()
	for i := 0; i < 4; i++ {
		inner.byCred[strconv.Itoa(i)] = &ResolvedProject{ID: fmt.Sprintf("p%d", i)}
	}
	clock := time.Unix(0, 0)
	c := newTestCache(inner, time.Hour, 2, func() time.Time { return clock })

	ctx := context.Background()
	_, _ = c.ResolveByCredential(ctx, "0") // cache: [0]
	_, _ = c.ResolveByCredential(ctx, "1") // cache: [1,0]
	_, _ = c.ResolveByCredential(ctx, "0") // touch 0 -> cache: [0,1]
	_, _ = c.ResolveByCredential(ctx, "2") // inserts 2, evicts LRU=1 -> cache: [2,0]

	// 0,1,2 each hit the store once; the repeat lookup of 0 was a cache hit.
	if inner.credCalls != 3 {
		t.Fatalf("want 3 inner calls so far, got %d", inner.credCalls)
	}
	// 0 still cached (no new call); 1 was evicted (new call).
	_, _ = c.ResolveByCredential(ctx, "0")
	if inner.credCalls != 3 {
		t.Fatalf("0 should be cached, got %d calls", inner.credCalls)
	}
	_, _ = c.ResolveByCredential(ctx, "1")
	if inner.credCalls != 4 {
		t.Fatalf("1 should have been evicted, got %d calls", inner.credCalls)
	}
}

// The cache is a per-replica TTL cache with no invalidation, so a verified
// auth domain that is unverified or removed, and a passkey or CORS change, reach
// a replica's requests at the latest one TTL later. That bound, and no longer,
// is what the passkey relying party's check against AuthDomains rests on.
func TestCachingResolver_AnUnverifiedDomainLeavesTheScopeAfterTheTTL(t *testing.T) {
	inner := newCountingResolver()
	inner.byHost["auth.acme.example"] = &ResolvedProject{ID: "acme", AuthDomains: []string{"auth.acme.example"}}
	clock := time.Unix(0, 0)
	const ttl = 30 * time.Second
	c := newTestCache(inner, ttl, 10, func() time.Time { return clock })

	rp, _ := c.ResolveByHostname(context.Background(), "auth.acme.example")
	if rp == nil || len(rp.AuthDomains) != 1 {
		t.Fatalf("initial resolve: got %+v", rp)
	}

	inner.mu.Lock()
	inner.byHost["auth.acme.example"] = &ResolvedProject{ID: "acme"}
	inner.mu.Unlock()

	clock = clock.Add(ttl - time.Second)
	if rp, _ = c.ResolveByHostname(context.Background(), "auth.acme.example"); len(rp.AuthDomains) != 1 {
		t.Fatalf("within the TTL the earlier domains are served, got %+v", rp.AuthDomains)
	}
	clock = clock.Add(2 * time.Second)
	if rp, _ = c.ResolveByHostname(context.Background(), "auth.acme.example"); len(rp.AuthDomains) != 0 {
		t.Fatalf("past the TTL the project has no verified domains, got %+v", rp.AuthDomains)
	}
}

func TestCachingResolver_ForgetsAProject(t *testing.T) {
	t.Parallel()
	const acme, beta = "project-acme", "project-beta"
	inner := newCountingResolver()
	says := func(suspended bool) {
		for _, id := range []string{acme, beta} {
			inner.byID[id] = &ResolvedProject{ID: id, Suspended: suspended}
			inner.byCred["pk-"+id] = &ResolvedProject{ID: id, Suspended: suspended}
			inner.byHost[id+".example"] = &ResolvedProject{ID: id, Suspended: suspended}
		}
	}
	c := newTestCache(inner, time.Minute, 10, func() time.Time { return time.Unix(0, 0) })
	suspended := func(id string) [3]bool {
		t.Helper()
		var said [3]bool
		for i, ask := range []func() (*ResolvedProject, error){
			func() (*ResolvedProject, error) { return c.ResolveByID(t.Context(), id) },
			func() (*ResolvedProject, error) { return c.ResolveByCredential(t.Context(), "pk-"+id) },
			func() (*ResolvedProject, error) { return c.ResolveByHostname(t.Context(), id+".example") },
		} {
			found, err := ask()
			if err != nil || found == nil {
				t.Fatalf("asked for %s: %+v, %v", id, found, err)
			}
			said[i] = found.Suspended
		}
		return said
	}

	says(false)
	before := [2][3]bool{suspended(acme), suspended(beta)}
	says(true)
	if now := [2][3]bool{suspended(acme), suspended(beta)}; now != before {
		t.Fatalf("what is remembered was read again: %v", now)
	}
	c.Forget(acme)
	if got := suspended(acme); got != [3]bool{true, true, true} {
		t.Errorf("after a write, by its id, a key and a host: %v", got)
	}
	if got := suspended(beta); got != before[1] {
		t.Errorf("another project was forgotten too: %v", got)
	}
}

// writingResolver has something written while a project is read by its id.
type writingResolver struct {
	ProjectResolver
	meanwhile func()
}

func (w *writingResolver) ResolveByID(ctx context.Context, id string) (*ResolvedProject, error) {
	found, err := w.ProjectResolver.ResolveByID(ctx, id)
	w.meanwhile()
	return found, err
}

func TestCachingResolver_WhatWasReadBeforeAWriteIsNotKept(t *testing.T) {
	t.Parallel()
	const acme = "project-acme"
	inner := newCountingResolver()
	inner.byID[acme] = &ResolvedProject{ID: acme}
	writing := &writingResolver{ProjectResolver: inner}
	c := newTestCache(writing, time.Minute, 10, func() time.Time { return time.Unix(0, 0) })
	writing.meanwhile = func() {
		writing.meanwhile = func() {}
		inner.byID[acme] = &ResolvedProject{ID: acme, Suspended: true}
		c.Forget(acme)
	}
	for i, want := range []bool{false, true} {
		found, err := c.ResolveByID(t.Context(), acme)
		if err != nil || found == nil || found.Suspended != want {
			t.Fatalf("asked %d times: %+v, %v", i+1, found, err)
		}
	}
}
