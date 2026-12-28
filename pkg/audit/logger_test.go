package audit

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// fakeWriter is a test double for the Writer interface.
type fakeWriter struct {
	mu           sync.Mutex
	records      []Record
	returnErr    error
	beforeReturn func() // optional gate used by async tests
}

func (f *fakeWriter) WriteAudit(_ context.Context, record Record) error {
	f.mu.Lock()
	f.records = append(f.records, record)
	hook := f.beforeReturn
	rerr := f.returnErr
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return rerr
}

func (f *fakeWriter) last() Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.records) == 0 {
		return Record{}
	}
	return f.records[len(f.records)-1]
}

func (f *fakeWriter) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.records)
}

// TestLogWritesOneRecord verifies that Log hands its writer one record, in
// the logger's own project.
func TestLogWritesOneRecord(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "project-1", zap.NewNop())

	l.Log(context.Background(), EventLoginSuccess, WithActor("user-42"))

	if w.callCount() != 1 {
		t.Fatalf("expected 1 record, got %d", w.callCount())
	}
	if got := w.last(); got.ProjectID != "project-1" || got.Event != EventLoginSuccess {
		t.Errorf("expected login_success in project-1, got %+v", got)
	}
}

// TestLog_NeverPanics verifies that passing a nil writer does not panic.
func TestLog_NeverPanics(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	logger := zap.New(core)

	// nil writer — should not panic.
	l := NewLogger(nil, "t", logger)
	l.Log(context.Background(), EventLoginSuccess)

	if logs.Len() == 0 {
		t.Error("expected a warning log for nil client")
	}
	found := false
	for _, entry := range logs.All() {
		if entry.Message == "audit_log_skipped_nil_client" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected audit_log_skipped_nil_client warning")
	}
}

// TestLog_NeverReturnsError verifies that datastore errors are swallowed.
func TestLog_NeverReturnsError(t *testing.T) {
	w := &fakeWriter{returnErr: errors.New("datastore unavailable")}
	core, logs := observer.New(zap.ErrorLevel)
	logger := zap.New(core)
	l := NewLogger(w, "t", logger)

	// This must not panic or propagate the error.
	l.Log(context.Background(), EventLoginFailure, WithActor("user-1"))

	if w.callCount() != 1 {
		t.Fatalf("expected 1 call, got %d", w.callCount())
	}
	if logs.Len() == 0 {
		t.Error("expected an error log for failed write")
	}
	found := false
	for _, entry := range logs.All() {
		if entry.Message == "audit_log_failed" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected audit_log_failed error log")
	}
}

// TestLog_SetsAllFields verifies that all option values are written into the
// record.
func TestLog_SetsAllFields(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "tenant-1", zap.NewNop())
	fixedTime := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	l.nowFunc = func() time.Time { return fixedTime }

	l.Log(
		context.Background(), EventPasswordChanged,
		WithActor("user-10"),
		WithTarget("user-20"),
		WithIP("192.168.1.1"),
		WithUserAgent("TestNonHumanIdentity/1.0"),
		WithSuccess(false),
		WithDetails(map[string]any{"reason": "expired"}),
	)

	want := Record{
		ProjectID: "tenant-1", Event: EventPasswordChanged, ActorUserID: "user-10", TargetUserID: "user-20",
		IPAddress: "192.168.1.1", UserAgent: "TestNonHumanIdentity/1.0", Success: false,
		Details: `{"reason":"expired"}`, AtMs: fixedTime.UnixMilli(),
	}
	if got := w.last(); got != want {
		t.Errorf("record = %+v, want %+v", got, want)
	}
}

// TestWithActor verifies the WithActor option.
func TestWithActor(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", zap.NewNop())

	l.Log(context.Background(), EventLogout, WithActor("user-99"))

	got := w.last()
	if got.ActorUserID != "user-99" {
		t.Errorf("expected actor user-99, got %v", got.ActorUserID)
	}
	// When no target is set, target defaults to actor.
	if got.TargetUserID != "user-99" {
		t.Errorf("expected target to default to actor user-99, got %v", got.TargetUserID)
	}
}

// The context's actor names an event that names none of its own, and never
// becomes its target; an explicit WithActor wins.
func TestContextWithActor(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", zap.NewNop())
	ctx := ContextWithActor(context.Background(), "operator-1")

	l.Log(ctx, EventProjectConfigUpdated)
	got := w.last()
	if got.ActorUserID != "operator-1" {
		t.Errorf("actor = %v, want the context's operator-1", got.ActorUserID)
	}
	if got.TargetUserID != "" {
		t.Errorf("target = %v, want none: the context's actor is not the event's subject", got.TargetUserID)
	}

	l.Log(ctx, EventProjectConfigUpdated, WithActor("user-2"), WithTarget("user-3"))
	got = w.last()
	if got.ActorUserID != "user-2" || got.TargetUserID != "user-3" {
		t.Errorf("explicit actor/target = %v/%v, want user-2/user-3", got.ActorUserID, got.TargetUserID)
	}
}

// TestWithTarget verifies the WithTarget option overrides the default.
func TestWithTarget(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", zap.NewNop())

	l.Log(
		context.Background(), EventAdminResetPassword,
		WithActor("admin-1"),
		WithTarget("user-50"),
	)

	got := w.last()
	if got.ActorUserID != "admin-1" {
		t.Errorf("expected actor admin-1, got %v", got.ActorUserID)
	}
	if got.TargetUserID != "user-50" {
		t.Errorf("expected target user-50, got %v", got.TargetUserID)
	}
}

// TestWithIP verifies the WithIP option.
func TestWithIP(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", zap.NewNop())

	l.Log(context.Background(), EventLoginSuccess, WithIP("10.0.0.1"))

	got := w.last()
	if got.IPAddress != "10.0.0.1" {
		t.Errorf("expected IP 10.0.0.1, got %v", got.IPAddress)
	}
}

// TestWithDetails verifies the WithDetails option encodes as sorted JSON.
func TestWithDetails(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", zap.NewNop())

	l.Log(
		context.Background(), EventOAuthLogin,
		WithDetails(map[string]any{
			"provider": "google",
			"email":    "test@example.com",
		}),
	)

	got := w.last()
	details := got.Details
	// Keys should be sorted: email before provider.
	expected := `{"email":"test@example.com","provider":"google"}`
	if details != expected {
		t.Errorf("expected sorted JSON %q, got %q", expected, details)
	}
}

// TestLog_UnknownEventType verifies that an unknown event type is
// logged as a warning but the write still proceeds.
func TestLog_UnknownEventType(t *testing.T) {
	w := &fakeWriter{}
	core, logs := observer.New(zap.WarnLevel)
	logger := zap.New(core)
	l := NewLogger(w, "t", logger)

	l.Log(context.Background(), EventType("totally_made_up"))

	// Should still write.
	if w.callCount() != 1 {
		t.Fatalf("expected 1 call, got %d", w.callCount())
	}
	// Should warn.
	found := false
	for _, entry := range logs.All() {
		if entry.Message == "audit_unknown_event_type" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected audit_unknown_event_type warning")
	}
}

// TestLog_DefaultSuccessIsTrue verifies that success defaults to true
// when WithSuccess is not called.
func TestLog_DefaultSuccessIsTrue(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", zap.NewNop())

	l.Log(context.Background(), EventLoginSuccess)

	got := w.last()
	if !got.Success {
		t.Errorf("expected success=true by default, got %v", got.Success)
	}
}

// TestLog_EmptyDetailsEncodesAsEmptyJSON verifies that omitting
// WithDetails produces "{}".
func TestLog_EmptyDetailsEncodesAsEmptyJSON(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", zap.NewNop())

	l.Log(context.Background(), EventLogout)

	got := w.last()
	details := got.Details
	if details != "{}" {
		t.Errorf("expected empty JSON object, got %q", details)
	}
}

// TestLog_NilLoggerDoesNotPanic verifies that passing a nil zap.Logger
// to NewLogger does not panic.
func TestLog_NilLoggerDoesNotPanic(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", nil) // nil logger

	// Should not panic.
	l.Log(context.Background(), EventLoginSuccess, WithActor("user-1"))

	if w.callCount() != 1 {
		t.Errorf("expected 1 call, got %d", w.callCount())
	}
}

// TestSortedJSON verifies deterministic key ordering.
func TestSortedJSON(t *testing.T) {
	m := map[string]any{
		"zebra":  1,
		"apple":  "fruit",
		"mango":  true,
		"banana": 3.14,
	}
	got := sortedJSON(m)
	expected := `{"apple":"fruit","banana":3.14,"mango":true,"zebra":1}`
	if got != expected {
		t.Errorf("expected %q, got %q", expected, got)
	}
}

// ── Async mode ─────────────────────────────────────────────────────────

func TestLog_AsyncBuffersAndFlushes(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", nil)
	stop := l.StartAsync(64)
	defer stop()

	for i := 0; i < 5; i++ {
		l.Log(context.Background(), EventLoginSuccess, WithActor("u"))
	}
	// Calling stop drains the queue.
	stop()
	if w.callCount() != 5 {
		t.Fatalf("async flush: expected 5 calls, got %d", w.callCount())
	}
	if l.DroppedCount() != 0 {
		t.Fatalf("unexpected drops: %d", l.DroppedCount())
	}
}

func TestLog_AsyncDropsOnFullQueue(t *testing.T) {
	// Blocking writer ensures the flusher cannot drain — the queue
	// fills and the producer-side drops kick in.
	block := make(chan struct{})
	w := &fakeWriter{}
	w.beforeReturn = func() { <-block }
	l := NewLogger(w, "t", nil)
	stop := l.StartAsync(2) // tiny queue
	defer func() { close(block); stop() }()

	for i := 0; i < 50; i++ {
		l.Log(context.Background(), EventLoginSuccess, WithActor("u"))
	}
	if l.DroppedCount() == 0 {
		t.Fatalf("expected drops when queue is full, got 0")
	}
}

func TestLog_AsyncDoesNotBlockCallerOnSlowWriter(t *testing.T) {
	block := make(chan struct{})
	w := &fakeWriter{}
	w.beforeReturn = func() { <-block }
	l := NewLogger(w, "t", nil)
	stop := l.StartAsync(1024)
	defer func() { close(block); stop() }()

	start := time.Now()
	for i := 0; i < 50; i++ {
		l.Log(context.Background(), EventLoginSuccess, WithActor("u"))
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("async log appeared to block the caller: %v", elapsed)
	}
}

func TestStartAsync_TwiceIsNoOp(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", nil)
	stop1 := l.StartAsync(8)
	stop2 := l.StartAsync(8)
	defer stop1()
	defer stop2()
	l.Log(context.Background(), EventLoginSuccess, WithActor("u"))
	stop1()
	if w.callCount() != 1 {
		t.Fatalf("expected 1 call after drain, got %d", w.callCount())
	}
}

func TestStartAsync_ZeroQueueSize_UsesDefault(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", nil)
	stop := l.StartAsync(0)
	defer stop()
	l.Log(context.Background(), EventLoginSuccess, WithActor("u"))
	stop()
	if w.callCount() != 1 {
		t.Fatalf("expected 1 call, got %d", w.callCount())
	}
}

func TestClose_TwiceIsSafe(t *testing.T) {
	w := &fakeWriter{}
	l := NewLogger(w, "t", nil)
	stop := l.StartAsync(8)
	stop()
	stop() // second call must be safe
}

func TestWriteOne_RecoversFromPanic(t *testing.T) {
	w := &fakeWriter{}
	w.beforeReturn = func() { panic("simulated transport panic") }
	l := NewLogger(w, "t", nil)
	stop := l.StartAsync(8)

	l.Log(context.Background(), EventLoginSuccess, WithActor("u"))
	stop() // drain
	// If the panic propagated, the test would have crashed.
}

func TestWriteOne_LogsTransportError(t *testing.T) {
	w := &fakeWriter{returnErr: errors.New("datastore unreachable")}
	l := NewLogger(w, "t", nil)
	stop := l.StartAsync(8)
	l.Log(context.Background(), EventLoginSuccess, WithActor("u"))
	stop()
	if w.callCount() != 1 {
		t.Fatalf("expected 1 call (writer called even on error), got %d", w.callCount())
	}
}

// An event is written when the host says so: held back until what it tells of
// is kept, with the project and the time of the call, and never where that is
// undone.
func TestWithDeferral(t *testing.T) {
	w := &fakeWriter{}
	var held []func(ctx context.Context)
	at := time.UnixMilli(1_700_000_000_000)
	l := NewLogger(w, "project-1", zap.NewNop()).WithDeferral(
		func(_ context.Context, write func(ctx context.Context)) { held = append(held, write) })
	l.nowFunc = func() time.Time { return at }

	l.Log(context.Background(), EventLoginSuccess, WithActor("user-1"))
	l.Log(context.Background(), EventLogout, WithActor("user-2"))
	if len(held) != 2 || w.callCount() != 0 {
		t.Fatalf("held = %d, written = %d; want both held and none written", len(held), w.callCount())
	}

	at = at.Add(time.Hour)
	held[0](context.Background())
	got := w.last()
	if w.callCount() != 1 || got.ActorUserID != "user-1" || got.AtMs != 1_700_000_000_000 {
		t.Errorf("written = %d, last = %+v; want the first alone, at the time of its call", w.callCount(), got)
	}
}

// A writer that panics once the request is over crashes nobody either.
func TestWithDeferralAPanicStaysInside(t *testing.T) {
	core, logs := observer.New(zap.ErrorLevel)
	w := &fakeWriter{beforeReturn: func() { panic("the store is gone") }}
	var write func(ctx context.Context)
	l := NewLogger(w, "project-1", zap.New(core)).WithDeferral(
		func(_ context.Context, held func(ctx context.Context)) { write = held })

	l.Log(context.Background(), EventLoginSuccess)
	write(context.Background())
	if logs.FilterMessage("audit_log_panic").Len() != 1 {
		t.Errorf("log = %v, want one audit_log_panic", logs.All())
	}
}
