package event

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Meters are the numbers of this package.
type Meters struct {
	oldest metric.Float64Gauge
	staff  metric.Int64Counter
}

// NewMeters makes them. A server whose numbers cannot be made does not start.
func NewMeters(m metric.Meter) (Meters, error) {
	oldest, err := m.Float64Gauge("identity_events_oldest_waiting_seconds",
		metric.WithUnit("s"),
		metric.WithDescription("How long the oldest event of a project has waited for a listener to take it, 0 where none waits."),
	)
	if err != nil {
		return Meters{}, fmt.Errorf("make the number of the oldest event that waits: %w", err)
	}
	staff, err := m.Int64Counter("identity_staff_acts_total",
		metric.WithDescription("What the product's staff did to companies, labelled by what it was."),
	)
	if err != nil {
		return Meters{}, fmt.Errorf("make the number of what staff did: %w", err)
	}
	return Meters{oldest: oldest, staff: staff}, nil
}

// Oldest records how long the oldest event of a project has waited. It is 0 where nothing waits, so an alert ends by
// itself.
func (m Meters) Oldest(ctx context.Context, projectID string, seconds float64) {
	m.oldest.Record(ctx, seconds, metric.WithAttributes(attribute.String("project_id", projectID)))
}

// Staff counts one thing the product's staff did to a company. what is a word of ours, such as owner_appointed. An
// alert leads to the line in the audit list, which has the reason: no number carries a text somebody wrote.
func (m Meters) Staff(ctx context.Context, what string) {
	m.staff.Add(ctx, 1, metric.WithAttributes(attribute.String("what", what)))
}
