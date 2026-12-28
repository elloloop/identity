package gate

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Meters counts what the gate did. No number carries an id of anybody.
type Meters struct {
	refused metric.Int64Counter
	secret  metric.Int64Counter
}

// NewMeters makes the two numbers.
func NewMeters(m metric.Meter) (Meters, error) {
	refused, err := m.Int64Counter("identity_gate_refusals_total",
		metric.WithDescription("Calls the gate refused, by the call and the reason."))
	if err != nil {
		return Meters{}, fmt.Errorf("making the number of refused calls: %w", err)
	}
	secret, err := m.Int64Counter("identity_operator_secret_total",
		metric.WithDescription("Calls that came with the server's own secret, by the call and whether the secret opened it."))
	if err != nil {
		return Meters{}, fmt.Errorf("making the number of calls with the server's secret: %w", err)
	}
	return Meters{refused: refused, secret: secret}, nil
}

// Refused counts one refusal. The call and the reason are both words of the contract's and this server's, so the number
// of series is bounded.
func (m Meters) Refused(ctx context.Context, procedure, reason string) {
	m.refused.Add(ctx, 1, metric.WithAttributes(
		attribute.String("procedure", procedure), attribute.String("reason", reason)))
}

// Secret counts one call that came with the server's own secret, and whether the secret opened it. Once there is a
// platform admin, any such call is worth an alert.
func (m Meters) Secret(ctx context.Context, procedure string, served bool) {
	m.secret.Add(ctx, 1, metric.WithAttributes(
		attribute.String("procedure", procedure), attribute.Bool("served", served)))
}
