package directory

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

func TestTrailRecord(t *testing.T) {
	t.Parallel()

	t.Run("one after the other", func(t *testing.T) {
		t.Parallel()
		kept := &trail{last: map[string]refusedCalls{}}
		const start = int64(1_000)
		for _, c := range []struct {
			name, directory string
			atMs            int64
			before          int
			write           bool
		}{
			{"the first is written at once", "p/acme", start, 0, true},
			{"one within the minute is counted", "p/acme", start + 1, 0, false},
			{"another directory counts apart", "p/beta", start + 2, 0, true},
			{"one at the end of the minute is counted", "p/acme", start + auditedEveryMs - 1, 0, false},
			{"the first after it is written with their number", "p/acme", start + auditedEveryMs, 2, true},
			{"and the minute begins again", "p/acme", start + auditedEveryMs + 1, 0, false},
			{"the other had none to count", "p/beta", start + 2 + auditedEveryMs, 0, true},
			{"each is told once", "p/acme", start + 2*auditedEveryMs, 1, true},
		} {
			before, write := kept.record(c.directory, c.atMs)
			assert.Equal(t, c.before, before, c.name)
			assert.Equal(t, c.write, write, c.name)
		}
		assert.Len(t, kept.last, 2)
	})

	t.Run("many at once", func(t *testing.T) {
		t.Parallel()
		kept := &trail{last: map[string]refusedCalls{}}
		var written atomic.Int64
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() {
				for range 20 {
					if _, write := kept.record("p/acme", 1_000); write {
						written.Add(1)
					}
				}
			})
		}
		wg.Wait()
		assert.EqualValues(t, 1, written.Load())
		before, write := kept.record("p/acme", 1_000+auditedEveryMs)
		assert.True(t, write)
		assert.Equal(t, 999, before)
	})
}

// refusedCall refuses a call to Acme's directory for a reason and returns the answer. change changes the request.
func refusedCall(ctx context.Context, w *leavingWorld, a asked, reason refusal.Reason, change ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/scim/v2/tenants/the-path-as-it-was-typed/Users", http.NoBody)
	r.Header.Set(clientIPHeader, leavingFrom)
	r.Header.Set("User-Agent", leavingUserAgent)
	r.Header.Set("Authorization", "Bearer dir_a-guess")
	for _, c := range change {
		c(r)
	}
	answer := httptest.NewRecorder()
	w.refuse(ctx, answer, r, a, reason)
	return answer
}

// refusedAt is Acme's directory as its own path names it.
func refusedAt(ctx context.Context, w *leavingWorld) asked {
	return asked{projectID: identity.ProjectOf(ctx).ID, tenantID: w.acme, base: leavingAt(w.acme)}
}

func TestRefuse(t *testing.T) {
	t.Parallel()

	t.Run("every reason is answered the same", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		first := refusedCall(ctx, w, refusedAt(ctx, w), refusal.DirectoryTokenMissing)
		assert.Equal(t, http.StatusUnauthorized, first.Code)
		assert.Equal(t, http.Header{
			"Content-Type": {"application/scim+json"}, "Www-Authenticate": {"Bearer"},
		}, first.Header())
		assert.Equal(t, "The token is missing or is not this directory's.", serveFailure(t, first).Detail)
		for _, reason := range []refusal.Reason{
			refusal.DirectoryTokenUnknown, refusal.DirectoryTokenNone, refusal.DirectoryProjectOff,
		} {
			next := refusedCall(ctx, w, refusedAt(ctx, w), reason)
			assert.Equal(t, first.Code, next.Code, reason)
			assert.Equal(t, first.Header(), next.Header(), reason)
			assert.Equal(t, first.Body.String(), next.Body.String(), reason)
		}
	})

	t.Run("the line in the log", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		a := refusedAt(ctx, w)
		refusedCall(ctx, w, a, refusal.DirectoryTokenNone)
		lines := w.logged(refusal.MsgAuth)
		require.Len(t, lines, 1)
		assert.Equal(t, map[string]any{
			"reason": string(refusal.DirectoryTokenNone), "project_id": a.projectID, "tenant_id": w.acme,
			"base_path": a.base, "client_ip": leavingFrom,
		}, lines[0])
	})

	t.Run("a line end in what was sent", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		refusedCall(ctx, w, refusedAt(ctx, w), refusal.DirectoryTokenNone, func(r *http.Request) {
			r.Header.Set(clientIPHeader, "192.0.2.9\nWARN a line of the caller's own")
		})
		refusedCall(ctx, w, refusedAt(ctx, w), refusal.DirectoryTokenUnknown, func(r *http.Request) {
			r.Header.Set("User-Agent", "Directory/1.0\r\nWARN another")
		})
		assert.NotEmpty(t, w.logged(refusal.MsgAuth))
		for _, line := range w.logged(refusal.MsgAuth) {
			for field, value := range line {
				assert.NotContains(t, value, "\n", field)
			}
		}
		lines := w.auditLines(ctx, t, string(audit.EventSCIMAuthFailed))
		require.Len(t, lines, 1)
		assert.NotContains(t, lines[0].UserAgent, "\n")
		assert.NotContains(t, lines[0].UserAgent, "\r")
	})

	t.Run("the line in the audit list", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		a := refusedAt(ctx, w)
		refusedCall(ctx, w, a, refusal.DirectoryTokenUnknown)
		refusedCall(ctx, w, a, refusal.DirectoryTokenMissing)
		refusedCall(ctx, w, a, refusal.DirectoryTokenUnknown)
		w.clock.Add(auditedEveryMs)
		refusedCall(ctx, w, a, refusal.DirectoryTokenMissing)

		lines := w.auditLines(ctx, t, string(audit.EventSCIMAuthFailed))
		require.Len(t, lines, 2)
		for _, line := range lines {
			assert.Equal(t, w.acme, line.TenantID)
			assert.Equal(t, leavingFrom, line.IPAddress)
			assert.Equal(t, leavingUserAgent, line.UserAgent)
			assert.False(t, line.Success)
		}
		assert.JSONEq(t, `{"reason":"directory_token_missing","refusals_not_recorded":2}`, string(lines[0].Details))
		assert.JSONEq(t, `{"reason":"directory_token_unknown","refusals_not_recorded":0}`, string(lines[1].Details))
	})

	t.Run("the project's own directory", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		refusedCall(ctx, w, refusedAt(ctx, w), refusal.DirectoryTokenUnknown)
		refusedCall(ctx, w, asked{projectID: identity.ProjectOf(ctx).ID, base: leavingAt("")}, refusal.DirectoryTokenUnknown)
		lines := w.auditLines(ctx, t, string(audit.EventSCIMAuthFailed))
		require.Len(t, lines, 2, "it counts apart from a company's")
		assert.ElementsMatch(t, []string{w.acme, ""}, []string{lines[0].TenantID, lines[1].TenantID})
	})

	t.Run("where there is nothing to guess", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		refusedCall(ctx, w, refusedAt(ctx, w), refusal.DirectoryTokenNone)
		refusedCall(ctx, w, refusedAt(ctx, w), refusal.DirectoryProjectOff)
		assert.Empty(t, w.auditLines(ctx, t, ""))
		assert.Empty(t, w.refused.last, "nothing is kept of it either")
	})

	t.Run("a token that came is nowhere", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		for _, reason := range []refusal.Reason{
			refusal.DirectoryTokenUnknown, refusal.DirectoryTokenNone, refusal.DirectoryProjectOff,
		} {
			answer := refusedCall(ctx, w, refusedAt(ctx, w), reason)
			assert.NotContains(t, answer.Body.String(), "a-guess")
		}
		written := w.written(ctx, t)
		assert.NotContains(t, written, "a-guess")
		assert.NotContains(t, written, "the-path-as-it-was-typed")
	})

	t.Run("the audit list does not answer", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		w.events.err = errLeavingFault
		answer := refusedCall(ctx, w, refusedAt(ctx, w), refusal.DirectoryTokenUnknown)
		assert.Equal(t, http.StatusUnauthorized, answer.Code)
		serveFailure(t, answer)
		lines := w.logged("directory_refusal_not_audited")
		require.Len(t, lines, 1)
		assert.Equal(t, w.acme, lines[0]["tenant_id"])
		assert.Contains(t, lines[0]["error"], errLeavingFault.Error())
	})
}

func TestUnavailable(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	outcome := &observability.RequestOutcome{}
	ctx = observability.WithRequestOutcome(ctx, outcome)
	answer := httptest.NewRecorder()
	w.unavailable(ctx, answer, refusedAt(ctx, w), errors.New("reading the token of a directory: the host db-1 is gone"))

	assert.Equal(t, http.StatusServiceUnavailable, answer.Code, "a directory that hears 401 gives up its token")
	assert.Equal(t, "30", answer.Header().Get("Retry-After"))
	assert.Empty(t, answer.Header().Get("WWW-Authenticate"))
	assert.Equal(t, "Please try again.", serveFailure(t, answer).Detail)
	assert.NotContains(t, answer.Body.String(), "db-1")

	lines := w.logged("directory_unavailable")
	require.Len(t, lines, 1)
	assert.Equal(t, w.acme, lines[0]["tenant_id"])
	assert.Contains(t, lines[0]["error"], "the host db-1 is gone")
	assert.True(t, outcome.Snapshot().FaultLogged, "the request's own line does not log it again")
}

func TestFailed(t *testing.T) {
	t.Parallel()
	for _, detail := range []string{
		"There is no directory at this address.",
		`It says "no", and {braces} and a \ too.`,
		"",
	} {
		answer := httptest.NewRecorder()
		failed(answer, http.StatusNotFound, detail)
		assert.Equal(t, http.StatusNotFound, answer.Code)
		assert.Equal(t, detail, serveFailure(t, answer).Detail)
		assert.Equal(t, 1, strings.Count(answer.Body.String(), `"status":"404"`))
	}
}
