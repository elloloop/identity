package message

import (
	"context"
	"fmt"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
)

// What identity_messages_total counts a message as.
const (
	messageSent    = "sent"
	messageDropped = "dropped" // it is not sent any more
	messageLost    = "lost"    // no relay took it in the time it had
	messageUnkept  = "unkept"  // it went, and no row says so
)

// hostInstead is whose address a message left under where the project names one of its own and the host's was used.
const hostInstead = "host_instead"

// Meters are the numbers operators watch. They name the project, the kind and what happened, and never a person, an
// address or a company: a company is in the log line beside the count.
type Meters struct {
	messages metric.Int64Counter
	reports  metric.Int64Counter
	unwanted metric.Int64Counter
	help     metric.Int64Counter
	oldest   metric.Int64Gauge
}

// NewMeters registers them with mp, or with the process's own provider where it is nil.
func NewMeters(mp metric.MeterProvider) (*Meters, error) {
	meter := observability.MeterFor(mp)
	var m Meters
	for _, counter := range []struct {
		in         *metric.Int64Counter
		name, says string
	}{
		{&m.messages, "identity_messages_total", "Messages to people, labelled by project, kind, whose address they leave under and what became of them."},
		{&m.reports, "identity_message_reports_total", "Messages that came back or that their reader marked as unwanted, labelled by project and outcome."},
		{&m.unwanted, "identity_invitation_reports_total", "Invitations nobody expected, and companies whose invitations are held for it, labelled by project and what it was."},
		{&m.help, "identity_help_requests_total", "Requests for help of people who cannot sign in, labelled by project and what became of them."},
	} {
		made, err := meter.Int64Counter(counter.name, metric.WithDescription(counter.says))
		if err != nil {
			return nil, fmt.Errorf("message metrics: %w", err)
		}
		*counter.in = made
	}
	oldest, err := meter.Int64Gauge("identity_messages_oldest_waiting_seconds", metric.WithUnit("s"),
		metric.WithDescription("How long the oldest message of a project has waited for a relay to take it, 0 where none waits."))
	if err != nil {
		return nil, fmt.Errorf("message metrics: %w", err)
	}
	m.oldest = oldest
	return &m, nil
}

// sent counts a message the relay took. A project that names an address of its own, and whose mail still leaves under
// the host's, is counted apart, as its people see a name that is not the product's.
func (m *Meters) sent(ctx context.Context, p identity.Project, kind, whose string) {
	m.count(ctx, p.ID, kind, shownAs(p, kind, whose), messageSent)
}

// dropped counts a message that is not sent any more: its reader does not want it, their mailbox refuses mail, or the
// project stopped its kind.
func (m *Meters) dropped(ctx context.Context, p identity.Project, kind, whose string) {
	m.count(ctx, p.ID, kind, shownAs(p, kind, whose), messageDropped)
}

// lost counts a message no relay took in time. Somebody was not told.
func (m *Meters) lost(ctx context.Context, p identity.Project, kind, whose string) {
	m.count(ctx, p.ID, kind, shownAs(p, kind, whose), messageLost)
}

// unkept counts a message that went and has no row that says so. A report about it will find nothing.
func (m *Meters) unkept(ctx context.Context, p identity.Project, kind, whose string) {
	m.count(ctx, p.ID, kind, shownAs(p, kind, whose), messageUnkept)
}

func (m *Meters) count(ctx context.Context, projectID, kind, whose, result string) {
	m.messages.Add(ctx, 1, metric.WithAttributes(attribute.String("project", projectID), attribute.String("kind", kind),
		attribute.String("whose", whose), attribute.String("result", result)))
}

// shownAs is whose address a message is counted under. A text leaves under no address, so whose account pays for it
// says nothing of the project's own.
func shownAs(p identity.Project, kind, whose string) string {
	if whose == FromHost && p.Look.SenderAddress != "" && identity.Kinds[kind].Channel != byText {
		return hostInstead
	}
	return whose
}

// waiting reports how long the oldest message of a project has waited, and 0 where none does, so that an alert ends.
// A message written by a server whose clock is ahead has waited no time.
func (m *Meters) waiting(ctx context.Context, projectID string, oldestMs int64, now time.Time) {
	var seconds int64
	if oldestMs > 0 {
		seconds = max(0, int64(now.Sub(time.UnixMilli(oldestMs))/time.Second))
	}
	m.oldest.Record(ctx, seconds, metric.WithAttributes(attribute.String("project", projectID)))
}
