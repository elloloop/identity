package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// movedClock is a clock that stands still until a test moves it.
type movedClock struct{ at time.Time }

func newMovedClock() *movedClock {
	return &movedClock{at: time.Date(2040, time.March, 4, 5, 6, 7, 0, time.UTC)}
}

func (c *movedClock) now() time.Time { return c.at }

func (c *movedClock) move(by time.Duration) { c.at = c.at.Add(by) }

func TestRateLimitReadsItsClock(t *testing.T) {
	t.Parallel()
	const path = "/identity.v1.IdentityService/PasswordSignup"
	clock := newMovedClock()
	limits := []PathLimit{{PathPrefix: path, Tag: "signup", Limiter: NewFixedWindowLimiter(time.Hour, 1, 0)}}
	handler := RateLimitMiddleware(limits, clock.now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ask := func() int {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(ClientIPHeader, "203.0.113.7")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	assert.Equal(t, http.StatusOK, ask())
	assert.Equal(t, http.StatusTooManyRequests, ask(), "the window's one request is spent")
	clock.move(time.Hour - time.Second)
	assert.Equal(t, http.StatusTooManyRequests, ask(), "the window has not ended")
	clock.move(time.Second)
	assert.Equal(t, http.StatusOK, ask(), "a new window has begun on the clock that was handed over")
}

func TestSessionCacheReadsItsClock(t *testing.T) {
	t.Parallel()
	const life = time.Minute
	source := newStubLookup()
	source.put(&service.SessionRecord{SID: "s1", UserID: "u1"})
	clock := newMovedClock()
	cache := NewSessionCache(source, life, clock.now, nil)
	state := func() SessionState {
		got, err := cache.Lookup(context.Background(), "s1")
		require.NoError(t, err)
		return got
	}

	assert.Equal(t, SessionStateActive, state())
	source.revoke("s1", 1)
	clock.move(life - time.Second)
	assert.Equal(t, SessionStateActive, state(), "an answer that is fresh is not asked for again")
	assert.EqualValues(t, 1, source.reads.Load())

	clock.move(time.Second)
	assert.Equal(t, SessionStateRevoked, state(), "past its time it is")
	assert.EqualValues(t, 2, source.reads.Load())
}

func TestTenantStatusCacheReadsItsClock(t *testing.T) {
	t.Parallel()
	const life = time.Minute
	source := newTenantLookup()
	clock := newMovedClock()
	cache := NewTenantStatusCache(source, life, clock.now, nil)
	status := func() string {
		got, err := cache.GetTenantStatus(context.Background(), ttProject, "t-claimed")
		require.NoError(t, err)
		return got
	}

	assert.Equal(t, service.TenantStatusClaimed, status())
	source.byKey[ttProject+"/t-claimed"] = tenantSuspended
	clock.move(life - time.Second)
	assert.Equal(t, service.TenantStatusClaimed, status(), "an answer that is fresh is not asked for again")
	assert.Equal(t, 1, source.calls)

	clock.move(time.Second)
	assert.Equal(t, tenantSuspended, status(), "past its time it is")
	assert.Equal(t, 2, source.calls)
}
