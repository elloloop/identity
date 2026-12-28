package middleware

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/service"
)

const (
	projectLimitPath   = "/identity.v1.IdentityService/PasswordLogin"
	projectLimitTag    = "login"
	projectLimitClient = "198.51.100.7"
)

// serveAs calls the limited path from client as a request of the project whose
// own choices are scope's, and answers the status.
func serveAs(handler http.Handler, scope *service.ProjectScope, client string) int {
	req := httptest.NewRequest(http.MethodPost, projectLimitPath, nil)
	req.Header.Set(ClientIPHeader, client)
	req = req.WithContext(service.WithProjectScope(req.Context(), scope))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code
}

func projectLimitHandler(ceiling int) http.Handler {
	limits := []PathLimit{{
		PathPrefix: projectLimitPath, Tag: projectLimitTag, Surface: service.RateLimitSurfaceLogin,
		Limiter: NewFixedWindowLimiter(time.Minute, ceiling, 0),
	}}
	return RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
}

// One project being flooded never spends another project's budget, even from
// the same client address.
func TestRateLimitMiddleware_OneProjectsFloodDoesNotThrottleAnother(t *testing.T) {
	const ceiling = 3
	handler := projectLimitHandler(ceiling)
	acme := &service.ProjectScope{ProjectID: "acme"}
	globex := &service.ProjectScope{ProjectID: "globex"}

	for i := 0; i < ceiling; i++ {
		assert.Equal(t, http.StatusOK, serveAs(handler, acme, projectLimitClient), "acme request %d", i+1)
	}
	for range 10 {
		assert.Equal(t, http.StatusTooManyRequests, serveAs(handler, acme, projectLimitClient), "acme is flooded")
	}
	for i := 0; i < ceiling; i++ {
		assert.Equal(t, http.StatusOK, serveAs(handler, globex, projectLimitClient), "globex request %d has its own budget", i+1)
	}
	assert.Equal(t, http.StatusTooManyRequests, serveAs(handler, globex, projectLimitClient), "and spends it on its own")
}

// A project may tighten the limit for its own callers, and no further than
// that: its choice cannot loosen the operator's ceiling or touch a project
// that chose nothing.
func TestRateLimitMiddleware_AProjectMayOnlyTightenTheCeiling(t *testing.T) {
	const ceiling = 4
	handler := projectLimitHandler(ceiling)
	tight := &service.ProjectScope{ProjectID: "tight", RateLimits: service.ProjectRateLimitsConfig{LoginPerIP: 1}}
	loose := &service.ProjectScope{ProjectID: "loose", RateLimits: service.ProjectRateLimitsConfig{LoginPerIP: 100}}
	plain := &service.ProjectScope{ProjectID: "plain"}

	assert.Equal(t, http.StatusOK, serveAs(handler, tight, projectLimitClient))
	assert.Equal(t, http.StatusTooManyRequests, serveAs(handler, tight, projectLimitClient), "the project's own, tighter limit")

	for i := 0; i < ceiling; i++ {
		assert.Equal(t, http.StatusOK, serveAs(handler, loose, projectLimitClient))
	}
	assert.Equal(t, http.StatusTooManyRequests, serveAs(handler, loose, projectLimitClient), "a value above the ceiling loosens nothing")

	for i := 0; i < ceiling; i++ {
		assert.Equal(t, http.StatusOK, serveAs(handler, plain, projectLimitClient), "a project that chose none gets the ceiling")
	}
	assert.Equal(t, http.StatusTooManyRequests, serveAs(handler, plain, projectLimitClient))
}

// A path with no surface is budgeted by the operator alone: a project's
// choice for the surface does not reach it.
func TestRateLimitMiddleware_APathWithoutASurfaceIgnoresProjectChoices(t *testing.T) {
	limits := []PathLimit{{
		PathPrefix: projectLimitPath, Tag: projectLimitTag,
		Limiter: NewFixedWindowLimiter(time.Minute, 3, 0),
	}}
	handler := RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	scope := &service.ProjectScope{ProjectID: "acme", RateLimits: service.ProjectRateLimitsConfig{LoginPerIP: 1}}
	for range 3 {
		assert.Equal(t, http.StatusOK, serveAs(handler, scope, projectLimitClient))
	}
	assert.Equal(t, http.StatusTooManyRequests, serveAs(handler, scope, projectLimitClient))
}

// A limiter the operator switched off still enforces what a project chose for
// itself, and leaves every other project unlimited.
func TestFixedWindowLimiter_AllowWithinOnALimiterThatIsOff(t *testing.T) {
	l := NewFixedWindowLimiter(time.Minute, 0, 0)
	now := time.Now()
	assert.True(t, l.AllowWithin("k", 1, now))
	assert.False(t, l.AllowWithin("k", 1, now))
	for range 20 {
		assert.True(t, l.AllowWithin("other", 0, now))
	}
}

func TestPathLimit_KeyNamesTheProject(t *testing.T) {
	pl := PathLimit{Tag: "t"}
	acme := pl.Key(&service.ProjectScope{ProjectID: "acme"}, projectLimitClient)
	assert.NotEqual(t, acme, pl.Key(&service.ProjectScope{ProjectID: "globex"}, projectLimitClient))
	assert.NotEqual(t, acme, pl.Key(nil, projectLimitClient))
	assert.Equal(t, acme, pl.Key(&service.ProjectScope{ProjectID: "acme"}, projectLimitClient))
}

// One address cannot multiply its requests by spreading them over projects:
// the host-wide ceiling counts it across all of them, while another address
// is untouched.
func TestRateLimitMiddleware_HostWideCeilingHoldsAnAddressAcrossProjects(t *testing.T) {
	const ceiling, hostWide = 3, 7
	limits := []PathLimit{{
		PathPrefix: projectLimitPath, Tag: projectLimitTag, Surface: service.RateLimitSurfaceLogin,
		Limiter:  NewFixedWindowLimiter(time.Minute, ceiling, 0),
		HostWide: NewFixedWindowLimiter(time.Minute, hostWide, 0),
	}}
	handler := RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	admitted := 0
	for _, project := range []string{"a", "b", "c", "d", "e", "f"} {
		for range ceiling {
			if serveAs(handler, &service.ProjectScope{ProjectID: project}, projectLimitClient) == http.StatusOK {
				admitted++
			}
		}
	}
	assert.Equal(t, hostWide, admitted, "six projects at three each would be eighteen without the host-wide ceiling")
	assert.Equal(t, http.StatusOK, serveAs(handler, &service.ProjectScope{ProjectID: "a"}, "198.51.100.99"), "another address is unaffected")
}

// A limit with no host-wide limiter is bounded by its project bucket alone,
// and the host-wide bucket is never the project's.
func TestPathLimit_HostWideIsOptional(t *testing.T) {
	pl := PathLimit{Tag: "t", Limiter: NewFixedWindowLimiter(time.Minute, 1, 0)}
	assert.True(t, pl.AllowHostWide(projectLimitClient, time.Now()))
	assert.True(t, pl.AllowHostWide("", time.Now()))
	assert.NotEqual(t, pl.Key(&service.ProjectScope{ProjectID: "acme"}, projectLimitClient), pl.HostWideKey(projectLimitClient))
}

// One address with a bucket in each of many projects cannot push another
// address's bucket out of a full limiter: it replaces its own buckets, so a
// caller who has used up their quota stays throttled.
func TestFixedWindowLimiter_AnAddressFloodingProjectsCannotEvictAnothersBucket(t *testing.T) {
	const ceiling, capacity, flooded = 3, 8, 200
	l := NewFixedWindowLimiter(time.Minute, ceiling, capacity)
	pl := PathLimit{Tag: projectLimitTag, Limiter: l}
	start := time.Now()
	scope := func(project string) *service.ProjectScope { return &service.ProjectScope{ProjectID: project} }

	for i := range capacity - 1 {
		assert.True(t, pl.Allow(scope("filler"), "203.0.113."+strconv.Itoa(i+1), start), "filler %d", i)
	}
	victim := "198.51.100.7"
	for range ceiling {
		assert.True(t, pl.Allow(scope("acme"), victim, start.Add(time.Second)))
	}
	assert.False(t, pl.Allow(scope("acme"), victim, start.Add(time.Second)), "the victim has used their quota")

	attacker := "192.0.2.99"
	for i := range flooded {
		pl.Allow(scope("project-"+strconv.Itoa(i)), attacker, start.Add(2*time.Second))
	}
	assert.False(t, pl.Allow(scope("acme"), victim, start.Add(3*time.Second)), "the victim is still throttled: the flood evicted only the attacker's own buckets")
	assert.LessOrEqual(t, len(l.counts), capacity)
}

func TestKeyOwner(t *testing.T) {
	pl := PathLimit{Tag: "t"}
	assert.Equal(t, service.RateLimitSubject(projectLimitClient), keyOwner(pl.Key(&service.ProjectScope{ProjectID: "acme"}, projectLimitClient)))
	assert.Equal(t, service.RateLimitSubject(projectLimitClient), keyOwner(pl.HostWideKey(projectLimitClient)))
	assert.Equal(t, "bare", keyOwner("bare"))
}
