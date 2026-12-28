package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestFixedWindowLimiter_AllowsUpToLimit(t *testing.T) {
	l := NewFixedWindowLimiter(time.Minute, 3, 0)
	now := time.Now()
	for i := 0; i < 3; i++ {
		assert.True(t, l.Allow("a", now), "allow %d", i)
	}
	assert.False(t, l.Allow("a", now), "fourth call must be denied")
}

func TestFixedWindowLimiter_Limit(t *testing.T) {
	t.Parallel()
	assert.Equal(t, 3, NewFixedWindowLimiter(time.Minute, 3, 100).Limit())
	assert.Zero(t, (*FixedWindowLimiter)(nil).Limit(), "no limiter is one that is off")
}

func TestFixedWindowLimiter_DifferentKeysIndependent(t *testing.T) {
	l := NewFixedWindowLimiter(time.Minute, 1, 0)
	now := time.Now()
	assert.True(t, l.Allow("a", now))
	assert.True(t, l.Allow("b", now))
	assert.False(t, l.Allow("a", now))
}

func TestFixedWindowLimiter_NewWindowResets(t *testing.T) {
	l := NewFixedWindowLimiter(50*time.Millisecond, 1, 0)
	t0 := time.Now()
	assert.True(t, l.Allow("a", t0))
	assert.False(t, l.Allow("a", t0))
	assert.True(t, l.Allow("a", t0.Add(60*time.Millisecond)))
}

func TestFixedWindowLimiter_ZeroLimitDisables(t *testing.T) {
	l := NewFixedWindowLimiter(time.Minute, 0, 0)
	for i := 0; i < 1000; i++ {
		assert.True(t, l.Allow("a", time.Now()))
	}
}

func TestRateLimitMiddleware_Returns429_OverLimit(t *testing.T) {
	l := NewFixedWindowLimiter(time.Minute, 2, 0)
	limits := []PathLimit{{
		PathPrefix: "/identity.v1.IdentityService/PasswordSignup",
		Tag:        "signup",
		Limiter:    l,
	}}
	called := 0
	handler := RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	}))

	// Two successful requests then a 429 on the third.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/PasswordSignup", nil)
		req.Header.Set(ClientIPHeader, "1.2.3.4")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if i < 2 {
			assert.Equal(t, http.StatusOK, rec.Code, "i=%d", i)
		} else {
			assert.Equal(t, http.StatusTooManyRequests, rec.Code)
			assert.Equal(t, "60", rec.Header().Get("Retry-After"))
		}
	}
	assert.Equal(t, 2, called)
}

func TestRateLimitMiddleware_DifferentIPsCounted_Separately(t *testing.T) {
	l := NewFixedWindowLimiter(time.Minute, 1, 0)
	limits := []PathLimit{{PathPrefix: "/x", Tag: "x", Limiter: l}}
	handler := RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req1 := httptest.NewRequest(http.MethodPost, "/x/foo", nil)
	req1.Header.Set(ClientIPHeader, "1.1.1.1")
	r1 := httptest.NewRecorder()
	handler.ServeHTTP(r1, req1)
	assert.Equal(t, http.StatusOK, r1.Code)

	req2 := httptest.NewRequest(http.MethodPost, "/x/foo", nil)
	req2.Header.Set(ClientIPHeader, "2.2.2.2")
	r2 := httptest.NewRecorder()
	handler.ServeHTTP(r2, req2)
	assert.Equal(t, http.StatusOK, r2.Code)

	// Both IPs over budget on third call.
	req3 := httptest.NewRequest(http.MethodPost, "/x/foo", nil)
	req3.Header.Set(ClientIPHeader, "1.1.1.1")
	r3 := httptest.NewRecorder()
	handler.ServeHTTP(r3, req3)
	assert.Equal(t, http.StatusTooManyRequests, r3.Code)
}

func TestRateLimitMiddleware_NoClientIPHeader_FailsOpen(t *testing.T) {
	l := NewFixedWindowLimiter(time.Minute, 1, 0)
	limits := []PathLimit{{PathPrefix: "/x", Tag: "x", Limiter: l}}
	handler := RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodPost, "/x/foo", nil)
		// No ClientIPHeader.
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	}
}

func TestRateLimitMiddleware_NonMatchingPath_Bypasses(t *testing.T) {
	l := NewFixedWindowLimiter(time.Minute, 1, 0)
	limits := []PathLimit{{PathPrefix: "/x", Tag: "x", Limiter: l}}
	handler := RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Header.Set(ClientIPHeader, "1.1.1.1")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	}
}

func TestFixedWindowLimiter_EvictsOldEntries(t *testing.T) {
	l := NewFixedWindowLimiter(50*time.Millisecond, 5, 2)
	now := time.Now()
	for _, k := range []string{"a", "b"} {
		assert.True(t, l.Allow(k, now))
	}
	// Now insert "c"; with maxSize=2 the limiter has to evict.
	// First it tries to drop entries whose window expired; advance
	// the clock past the window so "a" and "b" are evictable.
	assert.True(t, l.Allow("c", now.Add(60*time.Millisecond)))
}

func TestFixedWindowLimiter_EvictsArbitraryWhenAllWithinWindow(t *testing.T) {
	l := NewFixedWindowLimiter(time.Minute, 5, 2)
	now := time.Now()
	assert.True(t, l.Allow("a", now))
	assert.True(t, l.Allow("b", now))
	// All entries still within window; eviction has to drop one
	// arbitrary entry to fit "c".
	assert.True(t, l.Allow("c", now))
}

func TestFixedWindowLimiter_NilReceiverAlwaysAllows(t *testing.T) {
	var l *FixedWindowLimiter
	assert.True(t, l.Allow("a", time.Now()))
}

// Retry-After is the limit's own window, so a deployment that changes
// GATEWAY_RATE_LIMIT_WINDOW_SECONDS never tells callers to come back before
// (or long after) their count resets.
func TestRateLimitMiddleware_RetryAfterFollowsWindow(t *testing.T) {
	for _, tc := range []struct {
		window time.Duration
		want   string
	}{
		{time.Minute, "60"},
		{90 * time.Second, "90"},
		{1500 * time.Millisecond, "2"},
		{100 * time.Millisecond, "1"},
	} {
		t.Run(tc.window.String(), func(t *testing.T) {
			limits := []PathLimit{{
				PathPrefix: "/p",
				Tag:        "t",
				Limiter:    NewFixedWindowLimiter(tc.window, 1, 0),
			}}
			handler := RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			var rec *httptest.ResponseRecorder
			for range 2 {
				req := httptest.NewRequest(http.MethodPost, "/p", nil)
				req.Header.Set(ClientIPHeader, "1.2.3.4")
				rec = httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
			}
			assert.Equal(t, http.StatusTooManyRequests, rec.Code)
			assert.Equal(t, tc.want, rec.Header().Get("Retry-After"))
		})
	}
}

// A limit naming a Header counts only the requests that carry it: the same
// path called without it passes through uncounted.
func TestRateLimitMiddleware_HeaderScopedLimit(t *testing.T) {
	const path = "/identity.v1.IdentityService/AdminGetTenant"
	limits := []PathLimit{{
		PathPrefix: path, Tag: "scoped", Header: "X-Scoped-Key",
		Limiter: NewFixedWindowLimiter(time.Minute, 2, 0),
	}}
	handler := RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	serve := func(key string) int {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(ClientIPHeader, "1.2.3.4")
		if key != "" {
			req.Header.Set("X-Scoped-Key", key)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 5; i++ {
		assert.Equal(t, http.StatusOK, serve(""), "a request without the header is not counted (i=%d)", i)
	}
	assert.Equal(t, http.StatusOK, serve("k"))
	assert.Equal(t, http.StatusOK, serve("k"))
	assert.Equal(t, http.StatusTooManyRequests, serve("k"), "the third request carrying the header is over quota")
	assert.Equal(t, http.StatusOK, serve(""), "a request without it still passes")
}

func TestPathLimit_Counts(t *testing.T) {
	none := func(string) string { return "" }
	carries := func(name string) string {
		if name == "X-Scoped-Key" {
			return "k"
		}
		return ""
	}
	assert.True(t, PathLimit{}.Counts(none), "a limit without a Header counts every request")
	assert.False(t, PathLimit{Header: "X-Scoped-Key"}.Counts(none))
	assert.True(t, PathLimit{Header: "X-Scoped-Key"}.Counts(carries))
}

func TestPathLimit_Allow(t *testing.T) {
	pl := PathLimit{Tag: "t", Limiter: NewFixedWindowLimiter(time.Minute, 1, 0)}
	now := time.Now()
	assert.True(t, pl.Allow(nil, "1.2.3.4", now))
	assert.False(t, pl.Allow(nil, "1.2.3.4", now), "second call from the same IP is over quota")
	assert.True(t, pl.Allow(nil, "5.6.7.8", now), "another IP has its own count")
	assert.True(t, pl.Allow(nil, "", now), "an unattributable request is admitted")
	assert.True(t, PathLimit{Tag: "t"}.Allow(nil, "1.2.3.4", now), "no limiter admits")
}

// An IPv6 caller is budgeted by its /64, which one subscriber is routinely
// given whole: another address in it shares the count, another /64 does
// not. An IPv4-mapped address counts as its IPv4 address.
func TestPathLimit_AllowGroupsIPv6ByPrefix(t *testing.T) {
	pl := PathLimit{Tag: "t", Limiter: NewFixedWindowLimiter(time.Minute, 1, 0)}
	now := time.Now()
	assert.True(t, pl.Allow(nil, "2001:db8:1:2::1", now))
	assert.False(t, pl.Allow(nil, "2001:db8:1:2::2", now), "the same /64")
	assert.False(t, pl.Allow(nil, "2001:db8:1:2:ffff:ffff:ffff:ffff", now), "the same /64")
	assert.True(t, pl.Allow(nil, "2001:db8:1:3::1", now), "another /64")
	assert.True(t, pl.Allow(nil, "192.0.2.1", now))
	assert.False(t, pl.Allow(nil, "::ffff:192.0.2.1", now), "a mapped address is its IPv4 address")
}

// The key is tag|ip, so two limits sharing one limiter under different tags
// keep separate counts.
func TestPathLimit_AllowKeysByTag(t *testing.T) {
	shared := NewFixedWindowLimiter(time.Minute, 1, 0)
	now := time.Now()
	assert.True(t, PathLimit{Tag: "a", Limiter: shared}.Allow(nil, "1.2.3.4", now))
	assert.True(t, PathLimit{Tag: "b", Limiter: shared}.Allow(nil, "1.2.3.4", now))
	assert.False(t, PathLimit{Tag: "a", Limiter: shared}.Allow(nil, "1.2.3.4", now))
}

func TestPathLimit_RetryAfterSecondsWithoutLimiter(t *testing.T) {
	assert.Equal(t, 1, PathLimit{}.RetryAfterSeconds())
}

func TestFixedWindowLimiter_Window(t *testing.T) {
	assert.Equal(t, 90*time.Second, NewFixedWindowLimiter(90*time.Second, 1, 0).Window())
	var l *FixedWindowLimiter
	assert.Zero(t, l.Window())
}

func TestMatchPathLimit(t *testing.T) {
	l := NewFixedWindowLimiter(time.Minute, 1, 0)
	limits := []PathLimit{
		{PathPrefix: "/a", Tag: "no-limiter"},
		{PathPrefix: "", Tag: "no-prefix", Limiter: l},
		{PathPrefix: "/a", Tag: "first", Limiter: l},
		{PathPrefix: "/a/b", Tag: "second", Limiter: l},
	}
	pl, ok := MatchPathLimit(limits, "/a/b")
	assert.True(t, ok)
	assert.Equal(t, "first", pl.Tag, "the first matching entry with a limiter wins")

	_, ok = MatchPathLimit(limits, "/c")
	assert.False(t, ok)
}

func TestMatchPathLimitPathBoundaries(t *testing.T) {
	limiter := NewFixedWindowLimiter(time.Minute, 1, 0)
	for _, test := range []struct {
		name, prefix, path string
		matches            bool
	}{
		{"exact endpoint", "/rpc/CreateNonHumanIdentity", "/rpc/CreateNonHumanIdentity", true},
		{"endpoint descendant", "/rpc/CreateNonHumanIdentity", "/rpc/CreateNonHumanIdentity/child", true},
		{"different endpoint", "/rpc/CreateNonHumanIdentity", "/rpc/CreateNonHumanIdentities", false},
		{"shorter path", "/rpc/CreateNonHumanIdentity", "/rpc/Create", false},
		{"directory child", "/scim/v2/", "/scim/v2/Users", true},
		{"directory root", "/scim/v2/", "/scim/v2/", true},
		{"different directory", "/scim/v2/", "/scim/v20/Users", false},
		{"root prefix", "/", "/rpc/CreateNonHumanIdentity", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, matched := MatchPathLimit([]PathLimit{{PathPrefix: test.prefix, Limiter: limiter}}, test.path)
			assert.Equal(t, test.matches, matched)
		})
	}
}
