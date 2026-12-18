package observability

import (
	"context"
	"crypto/rand"
	"encoding/hex"
)

// The field names a line's correlation ids are logged under, beside
// TraceIDLogField.
const (
	RequestIDLogField = "request_id"
	SpanIDLogField    = "span_id"
)

// requestIDBytes is the length of a minted request id before hex encoding:
// 128 random bits, as unlikely to collide as a trace id.
const requestIDBytes = 16

type requestIDKey struct{}

// WithRequestID returns ctx carrying id as the request's correlation id.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestIDFromContext returns the request id ctx carries, or "" outside a
// request.
func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// NewRequestID mints a request id for a request that brought none it may
// keep: 32 lowercase hex characters.
func NewRequestID() string {
	b := make([]byte, requestIDBytes)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error since Go 1.24.
	return hex.EncodeToString(b)
}
