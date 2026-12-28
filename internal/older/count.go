package older

import (
	"context"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
)

// The counter has one name and one text wherever it is read.
const (
	metricCalls = "identity_older_calls_total"
	helpCalls   = "Total number of calls that are served only until every app has moved to the newer ones, labelled by call and project."
)

// Counter counts the calls that are served only until every app has moved to the newer ones, so whoever runs the
// server sees when nobody makes them any more. It stands outside every check, as a call that is refused is still a
// call of an app that has not moved.
type Counter struct {
	log       *zap.Logger
	calls     *prometheus.CounterVec
	otelCalls metric.Int64Counter
}

// NewCounter registers the counter with reg, and the same one with mp. log gets one line for each call that is
// counted. Without a registry the counter counts for mp alone.
//
// The app is no label, as it is whatever a client says of itself and would make as many series as there are answers.
func NewCounter(log *zap.Logger, reg prometheus.Registerer, mp metric.MeterProvider) (*Counter, error) {
	calls := prometheus.NewCounterVec(prometheus.CounterOpts{Name: metricCalls, Help: helpCalls}, []string{"call", "project"})
	if reg != nil {
		if err := reg.Register(calls); err != nil {
			return nil, fmt.Errorf("registering the count of older calls: %w", err)
		}
	}
	otelCalls, err := observability.MeterFor(mp).Int64Counter(metricCalls, metric.WithDescription(helpCalls))
	if err != nil {
		return nil, fmt.Errorf("making the count of older calls: %w", err)
	}
	return &Counter{log: log, calls: calls, otelCalls: otelCalls}, nil
}

// goes says whether a call is served only until every app has moved. procedure is the full name of the request.
func goes(procedure string) (call string, ok bool) {
	call = procedure[strings.LastIndexByte(procedure, '/')+1:]
	return call, identity.Asks[call].Goes != ""
}

// note counts one call and says in one line that it was made, and how it ended. The line of the request names the app
// that made it, and both lines carry the id of the trace, so nothing of the client is written twice. Neither the
// count nor the line has anything of what was typed or of whose account it is.
func (c *Counter) note(ctx context.Context, procedure string, err error) {
	call, ok := goes(procedure)
	if !ok {
		return
	}
	projectID := identity.ProjectOf(ctx).ID
	c.calls.WithLabelValues(call, projectID).Inc()
	c.otelCalls.Add(ctx, 1, metric.WithAttributes(
		attribute.String("call", call),
		attribute.String("project", projectID),
	))
	code := "ok"
	if err != nil {
		code = connect.CodeOf(err).String()
	}
	observability.LoggerFor(ctx, c.log).Info("older_call", zap.String("call", call), zap.String("code", code))
}

// WrapUnary counts a call after it was answered, whatever the answer was.
func (c *Counter) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		res, err := next(ctx, req)
		c.note(ctx, req.Spec().Procedure, err)
		return res, err
	}
}

// WrapStreamingClient changes nothing: none of these calls is a stream.
func (c *Counter) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

// WrapStreamingHandler changes nothing: none of these calls is a stream.
func (c *Counter) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}
