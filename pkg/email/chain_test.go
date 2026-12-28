package email

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest"
	"go.uber.org/zap/zaptest/observer"
)

type mockTransport struct {
	mu     sync.Mutex
	calls  int
	err    error
	delay  func(ctx context.Context) error
	gotMsg Message
}

func (m *mockTransport) Send(ctx context.Context, msg Message) error {
	m.mu.Lock()
	m.calls++
	m.gotMsg = msg
	m.mu.Unlock()
	if m.delay != nil {
		if err := m.delay(ctx); err != nil {
			return err
		}
	}
	return m.err
}

func validMsg() Message {
	return Message{To: "u@example.com", From: "f@example.com", Subject: "s", Text: "t"}
}

func TestChainFirstSucceeds(t *testing.T) {
	t.Parallel()

	a := &mockTransport{}
	b := &mockTransport{}
	c := NewChain(zaptest.NewLogger(t), a, b)
	if err := c.Send(context.Background(), validMsg()); err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if a.calls != 1 {
		t.Errorf("a calls: got %d want 1", a.calls)
	}
	if b.calls != 0 {
		t.Errorf("b calls: got %d want 0", b.calls)
	}
}

func TestChainFallsThroughToSecond(t *testing.T) {
	t.Parallel()

	boom := errors.New("primary down")
	a := &mockTransport{err: boom}
	b := &mockTransport{}
	c := NewChain(zaptest.NewLogger(t), a, b)
	if err := c.Send(context.Background(), validMsg()); err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if a.calls != 1 || b.calls != 1 {
		t.Fatalf("calls: a=%d b=%d want 1,1", a.calls, b.calls)
	}
}

func TestChainAllFailReturnsLast(t *testing.T) {
	t.Parallel()

	first := errors.New("first fail")
	last := errors.New("last fail")
	a := &mockTransport{err: first}
	b := &mockTransport{err: last}
	c := NewChain(zaptest.NewLogger(t), a, b)
	err := c.Send(context.Background(), validMsg())
	if !errors.Is(err, last) {
		t.Fatalf("expected last err, got %v", err)
	}
}

func TestChainOnAttemptHook(t *testing.T) {
	t.Parallel()

	first := errors.New("boom")
	a := &mockTransport{err: first}
	b := &mockTransport{}

	type rec struct {
		idx int
		err error
	}
	var recs []rec
	var mu sync.Mutex

	c := NewChain(zaptest.NewLogger(t), a, b)
	c.OnAttempt = func(idx int, err error) {
		mu.Lock()
		recs = append(recs, rec{idx, err})
		mu.Unlock()
	}

	if err := c.Send(context.Background(), validMsg()); err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 hook fires, got %d", len(recs))
	}
	if recs[0].idx != 0 || !errors.Is(recs[0].err, first) {
		t.Errorf("rec[0]=%+v", recs[0])
	}
	if recs[1].idx != 1 || recs[1].err != nil {
		t.Errorf("rec[1]=%+v", recs[1])
	}
}

func TestChainEmpty(t *testing.T) {
	t.Parallel()
	c := NewChain(zap.NewNop())
	err := c.Send(context.Background(), validMsg())
	if !errors.Is(err, ErrTransport) {
		t.Fatalf("expected ErrTransport, got %v", err)
	}
}

func TestChainValidatesMessage(t *testing.T) {
	t.Parallel()
	a := &mockTransport{}
	c := NewChain(zap.NewNop(), a)
	err := c.Send(context.Background(), Message{})
	if !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage, got %v", err)
	}
	if a.calls != 0 {
		t.Errorf("transport should not be called for invalid msg, calls=%d", a.calls)
	}
}

func TestChainNilLoggerSafe(t *testing.T) {
	t.Parallel()
	a := &mockTransport{}
	c := NewChain(nil, a)
	if err := c.Send(context.Background(), validMsg()); err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	// confirm logger is non-nil and OnAttempt unset (no panic).
	var attempts int32
	c.OnAttempt = func(_ int, _ error) { atomic.AddInt32(&attempts, 1) }
	_ = c.Send(context.Background(), validMsg())
	if atomic.LoadInt32(&attempts) != 1 {
		t.Fatalf("attempts: got %d want 1", attempts)
	}
}

// A project may put the code into the subject, so no line of the chain holds
// it; the message is known by its ID and Kind.
func TestChainLogsNoSubject(t *testing.T) {
	t.Parallel()

	const code = "731904"
	down := errors.New("down")
	for name, tc := range map[string]struct {
		transports []Transport
		wantLines  []string
	}{
		"sent":          {[]Transport{&mockTransport{}}, []string{"email_sent"}},
		"failed once":   {[]Transport{&mockTransport{err: down}, &mockTransport{}}, []string{"email_send_attempt_failed", "email_sent"}},
		"failed by all": {[]Transport{&mockTransport{err: down}}, []string{"email_send_attempt_failed", "email_send_failed"}},
		"no transports": {nil, []string{"email_send_failed"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			core, logs := observer.New(zapcore.DebugLevel)
			m := validMsg()
			m.Subject, m.ID, m.Kind = code+" is your code", "message-1", "sign_in_code"
			_ = NewChain(zap.New(core), tc.transports...).Send(context.Background(), m)

			entries := logs.All()
			require.Len(t, entries, len(tc.wantLines))
			for i, e := range entries {
				assert.Equal(t, tc.wantLines[i], e.Message)
				fields := e.ContextMap()
				assert.Equal(t, "message-1", fields["message_id"], e.Message)
				assert.Equal(t, "sign_in_code", fields["kind"], e.Message)
				assert.Equal(t, Redact(m.To), fields["to"], e.Message)
				assert.NotContains(t, fmt.Sprint(fields), code, e.Message)
			}
		})
	}

	t.Run("a message without an ID and a Kind", func(t *testing.T) {
		t.Parallel()
		core, logs := observer.New(zapcore.DebugLevel)
		require.NoError(t, NewChain(zap.New(core), &mockTransport{}).Send(context.Background(), validMsg()))

		require.Equal(t, 1, logs.Len())
		fields := logs.All()[0].ContextMap()
		assert.NotContains(t, fields, "message_id")
		assert.NotContains(t, fields, "kind")
	})
}

// A server often repeats the address it refuses. The caller gets its words as
// they are, and no line holds the address.
func TestChainLogsNoAddress(t *testing.T) {
	t.Parallel()

	m := validMsg()
	refused := fmt.Errorf("%w: RCPT TO: 450 4.2.1 <%s>: try again later", ErrTransport, m.To)
	core, logs := observer.New(zapcore.DebugLevel)
	err := NewChain(zap.New(core), &mockTransport{err: refused}).Send(context.Background(), m)

	assert.Equal(t, refused, err)
	require.Equal(t, 2, logs.Len())
	for _, e := range logs.All() {
		fields := e.ContextMap()
		assert.Equal(t, ErrTransport.Error()+": RCPT TO: 450 4.2.1 <address>: try again later", fields["error"], e.Message)
		assert.NotContains(t, fmt.Sprint(fields), m.To, e.Message)
	}
}

func TestChainStopsWhereThereIsNoMailbox(t *testing.T) {
	t.Parallel()

	refused := fmt.Errorf("%w: %w: RCPT TO", ErrTransport, ErrNoMailbox)
	first, second := &mockTransport{err: refused}, &mockTransport{}
	core, logs := observer.New(zapcore.DebugLevel)
	err := NewChain(zap.New(core), first, second).Send(context.Background(), validMsg())

	assert.Equal(t, refused, err, "the first one's error")
	assert.Equal(t, 1, first.calls)
	assert.Zero(t, second.calls, "the second provider is not asked")
	failed := logs.FilterMessage("email_send_failed").All()
	require.Len(t, failed, 1)
	assert.Equal(t, int64(1), failed[0].ContextMap()["attempts"], "only the providers that were asked are counted")

	// A provider that only failed says nothing about the address.
	down := &mockTransport{err: ErrTransport}
	err = NewChain(zap.NewNop(), down, first, second).Send(context.Background(), validMsg())
	assert.Equal(t, refused, err)
	assert.Equal(t, 1, down.calls)
	assert.Zero(t, second.calls)
}
