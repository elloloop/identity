package observability

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

type smsSenderFunc func(context.Context, sms.Message) error

func (f smsSenderFunc) Send(ctx context.Context, m sms.Message) error { return f(ctx, m) }

type templateSenderFunc func(context.Context, templatemsg.Message) error

func (f templateSenderFunc) Send(ctx context.Context, m templatemsg.Message) error { return f(ctx, m) }

type eventSenderFunc func(context.Context, *events.Delivery, events.Subscription) error

func (f eventSenderFunc) Deliver(ctx context.Context, d *events.Delivery, s events.Subscription) error {
	return f(ctx, d, s)
}

// What goes on a span of a failed send names no number, and the caller gets the error as it was.
func TestWrapSMSSender(t *testing.T) {
	assert.Nil(t, WrapSMSSender("fake", nil))
	var failure error
	sent := 0
	wrapped := WrapSMSSender("fake", smsSenderFunc(func(context.Context, sms.Message) error {
		sent++
		return failure
	}))
	kinds := []error{nil, sms.ErrInvalidMessage, sms.ErrProviderUnavailable, sms.ErrTransport, errors.New("other")}
	for _, kind := range kinds {
		failure = nil
		if kind != nil {
			failure = fmt.Errorf("to +15555550100: %w", kind)
		}
		assert.Equal(t, failure, wrapped.Send(t.Context(), sms.Message{}))
		onSpan := phoneFreeSMSError(failure)
		switch {
		case kind == nil:
			assert.NoError(t, onSpan)
		case errors.Is(kind, sms.ErrInvalidMessage), errors.Is(kind, sms.ErrProviderUnavailable):
			assert.Equal(t, kind, onSpan)
		default:
			assert.Equal(t, sms.ErrTransport, onSpan)
		}
	}
	assert.Equal(t, 5, sent)
}

func TestWrapTemplateMessageSender(t *testing.T) {
	assert.Nil(t, WrapTemplateMessageSender("fake", nil))
	var failure error
	wrapped := WrapTemplateMessageSender("fake", templateSenderFunc(
		func(context.Context, templatemsg.Message) error { return failure }))
	for _, kind := range []error{nil, templatemsg.ErrInvalidMessage, templatemsg.ErrTransport, errors.New("other")} {
		failure = nil
		if kind != nil {
			failure = fmt.Errorf("to +15555550100: %w", kind)
		}
		assert.Equal(t, failure, wrapped.Send(t.Context(), templatemsg.Message{}))
		onSpan := addressFreeTemplateError(failure)
		switch {
		case kind == nil:
			assert.NoError(t, onSpan)
		case errors.Is(kind, templatemsg.ErrInvalidMessage):
			assert.Equal(t, templatemsg.ErrInvalidMessage, onSpan)
		default:
			assert.Equal(t, templatemsg.ErrTransport, onSpan)
		}
	}
}

func TestWrapEventSender(t *testing.T) {
	assert.Nil(t, WrapEventSender(nil))
	failure := errors.New("not delivered")
	var got []*events.Delivery
	wrapped := WrapEventSender(eventSenderFunc(func(_ context.Context, d *events.Delivery, _ events.Subscription) error {
		got = append(got, d)
		return failure
	}))
	delivery := &events.Delivery{EventID: "event-1"}
	require.ErrorIs(t, wrapped.Deliver(t.Context(), delivery, events.Subscription{}), failure)
	require.ErrorIs(t, wrapped.Deliver(t.Context(), nil, events.Subscription{}), failure)
	assert.Equal(t, []*events.Delivery{delivery, nil}, got)
}

// A client keeps its timeout, is instrumented once, and the caller's own is not changed.
func TestWrapHTTPClient(t *testing.T) {
	assert.Nil(t, WrapHTTPClient(nil))
	own := &http.Client{Timeout: 7}
	wrapped := WrapHTTPClient(own)
	assert.Equal(t, own.Timeout, wrapped.Timeout)
	assert.IsType(t, &otelhttp.Transport{}, wrapped.Transport)
	assert.Nil(t, own.Transport)
	assert.Same(t, wrapped, WrapHTTPClient(wrapped))
}
