package apps

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Meters are the numbers of this package. An app is in them by its client id, and nobody by theirs.
type Meters struct {
	refused metric.Int64Counter
	untold  metric.Float64Gauge
	blind   metric.Int64Gauge
}

// NewMeters makes them. A server whose numbers cannot be made does not start.
func NewMeters(m metric.Meter) (Meters, error) {
	refused, err := m.Int64Counter("identity_app_refusals_total",
		metric.WithDescription("Openings of an app that were refused, labelled by the app and the reason."),
	)
	if err != nil {
		return Meters{}, fmt.Errorf("make the number of openings refused: %w", err)
	}
	untold, err := m.Float64Gauge("identity_app_untold_oldest_seconds",
		metric.WithUnit("s"),
		metric.WithDescription("How long ago the oldest app session of a project ended whose app has not taken the word yet, 0 where none waits."),
	)
	if err != nil {
		return Meters{}, fmt.Errorf("make the number of the oldest end an app was not told of: %w", err)
	}
	blind, err := m.Int64Gauge("identity_app_blind",
		metric.WithDescription("How many apps of a project with people inside learned nothing in a day of who left."),
	)
	if err != nil {
		return Meters{}, fmt.Errorf("make the number of apps that learn nothing: %w", err)
	}
	return Meters{refused: refused, untold: untold, blind: blind}, nil
}

// Refused counts one opening that was refused. reason is a word of the door, "no_line", a code of the protocol, or
// "secret". clientID is empty where there is no such app, so that nobody can add names to the number by sending them.
func (m Meters) Refused(ctx context.Context, clientID, reason string) {
	m.refused.Add(ctx, 1, metric.WithAttributes(attribute.String("client_id", clientID), attribute.String("reason", reason)))
}

// Unseen records how long the oldest end of a project has waited to be told, and how many of its apps learn nothing.
// Both are 0 where there is nothing, so an alert ends by itself.
func (m Meters) Unseen(ctx context.Context, projectID string, untoldSeconds float64, blind int64) {
	project := metric.WithAttributes(attribute.String("project_id", projectID))
	m.untold.Record(ctx, untoldSeconds, project)
	m.blind.Record(ctx, blind, project)
}
