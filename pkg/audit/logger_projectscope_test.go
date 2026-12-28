package audit

import (
	"context"
	"sync"
	"testing"

	"go.uber.org/zap"
)

// projectCtxKey carries a per-request project id through context in these
// tests, standing in for service.ProjectScope without importing the service
// package (pkg/audit must not depend on internal/service).
type projectCtxKey struct{}

func ctxWithProject(projectID string) context.Context {
	return context.WithValue(context.Background(), projectCtxKey{}, projectID)
}

// partitionedWriter keeps, for each project, the events written to it.
type partitionedWriter struct {
	mu     sync.Mutex
	byProj map[string][]string // projectID -> event types
}

func newPartitionedWriter() *partitionedWriter {
	return &partitionedWriter{byProj: map[string][]string{}}
}

func (w *partitionedWriter) WriteAudit(_ context.Context, record Record) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.byProj[record.ProjectID] = append(w.byProj[record.ProjectID], string(record.Event))
	return nil
}

func (w *partitionedWriter) events(projectID string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.byProj[projectID]...)
}

// scopeOfContext is a ProjectScoper that reads the project from ctx, as
// internal/app reads it from the request's scope.
func scopeOfContext(ctx context.Context) string {
	projectID, _ := ctx.Value(projectCtxKey{}).(string)
	return projectID
}

// TestLog_ScopesWriteToRequestProject is the core regression for issue #21:
// an event logged under a request scoped to project A must land under A and
// NOT under project B. Covers the synchronous write path.
func TestLog_ScopesWriteToRequestProject(t *testing.T) {
	const (
		defaultProj = "default"
		projA       = "project-a"
		projB       = "project-b"
	)
	w := newPartitionedWriter()
	l := NewLogger(w, defaultProj, zap.NewNop()).
		WithProjectScoper(scopeOfContext)

	l.Log(ctxWithProject(projA), EventLoginSuccess, WithActor("user-a"))

	if got := w.events(projA); len(got) != 1 || got[0] != string(EventLoginSuccess) {
		t.Fatalf("project A: expected [login_success], got %v", got)
	}
	if got := w.events(projB); len(got) != 0 {
		t.Errorf("project B: expected no events, got %v", got)
	}
	if got := w.events(defaultProj); len(got) != 0 {
		t.Errorf("default project: expected no events (request resolved to A), got %v", got)
	}
}

// TestLog_AsyncScopesWriteToRequestProject proves the project is captured on
// the request goroutine and carried through the async queue to the flusher,
// so async mode does not regress to the boot-default project.
func TestLog_AsyncScopesWriteToRequestProject(t *testing.T) {
	const (
		defaultProj = "default"
		projA       = "project-a"
		projB       = "project-b"
	)
	w := newPartitionedWriter()
	l := NewLogger(w, defaultProj, zap.NewNop()).
		WithProjectScoper(scopeOfContext)
	stop := l.StartAsync(64)
	defer stop()

	l.Log(ctxWithProject(projA), EventLoginSuccess, WithActor("user-a"))
	l.Log(ctxWithProject(projB), EventLogout, WithActor("user-b"))
	stop() // drain

	if got := w.events(projA); len(got) != 1 || got[0] != string(EventLoginSuccess) {
		t.Fatalf("project A: expected [login_success], got %v", got)
	}
	if got := w.events(projB); len(got) != 1 || got[0] != string(EventLogout) {
		t.Fatalf("project B: expected [logout], got %v", got)
	}
	if got := w.events(defaultProj); len(got) != 0 {
		t.Errorf("default project: expected no events, got %v", got)
	}
}

// TestLog_FallsBackToDefaultProjectWhenUnscoped proves a request that resolved
// no project (no scope in context) still writes — under the boot default.
func TestLog_FallsBackToDefaultProjectWhenUnscoped(t *testing.T) {
	const defaultProj = "default"
	w := newPartitionedWriter()
	l := NewLogger(w, defaultProj, zap.NewNop()).
		WithProjectScoper(scopeOfContext)

	// No project in context: the logger's own project it is.
	l.Log(context.Background(), EventLoginSuccess, WithActor("user-x"))

	if got := w.events(defaultProj); len(got) != 1 || got[0] != string(EventLoginSuccess) {
		t.Fatalf("default project: expected [login_success], got %v", got)
	}
}

// TestLog_NoScoperUsesBootDefault proves that without a ProjectScoper the
// logger behaves as before: writes go to the boot-default project via the
// writer. This preserves the zero-config single-project path.
func TestLog_NoScoperUsesBootDefault(t *testing.T) {
	const defaultProj = "default"
	w := newPartitionedWriter()
	l := NewLogger(w, defaultProj, zap.NewNop())

	// A project IS present in context, but no scoper is installed, so it is
	// ignored and the write lands under the boot default.
	l.Log(ctxWithProject("project-a"), EventLoginSuccess, WithActor("user-x"))

	if got := w.events(defaultProj); len(got) != 1 {
		t.Fatalf("default project: expected 1 event, got %v", got)
	}
	if got := w.events("project-a"); len(got) != 0 {
		t.Errorf("project-a: expected no events without a scoper, got %v", got)
	}
}

// TestResolveProject_PartialResolutionFallsBack proves that a scoper with no
// answer changes nothing: the write still lands in the logger's own project.
func TestResolveProject_PartialResolutionFallsBack(t *testing.T) {
	l := NewLogger(newPartitionedWriter(), "default", zap.NewNop()).
		WithProjectScoper(func(context.Context) string { return "" })
	if got := l.resolveProject(context.Background()); got != "default" {
		t.Errorf("expected the boot default, got %q", got)
	}
}
