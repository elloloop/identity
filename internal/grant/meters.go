package grant

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Meters are the numbers of this package. No program, person or company is in them by name, as anybody may add
// programs.
type Meters struct {
	made       metric.Int64Counter
	ended      metric.Int64Counter
	refused    metric.Int64Counter
	decided    metric.Int64Counter
	told       metric.Int64Counter
	documents  metric.Int64Counter
	registered metric.Int64Counter
}

// NewMeters makes them. A server whose numbers cannot be made does not start.
func NewMeters(m metric.Meter) (Meters, error) {
	var out Meters
	for _, number := range []struct {
		into       *metric.Int64Counter
		name, says string
	}{
		{&out.made, "identity_program_grants_made_total", "Grants that programs were given, by how the program is known."},
		{&out.ended, "identity_program_grants_ended_total", "Grants of programs that ended, by the reason."},
		{&out.refused, "identity_program_refusals_total", "Uses of a grant that were refused, by the reason."},
		{&out.decided, "identity_program_answers_total", "Answers of people to a program that asked, by yes and no."},
		{&out.told, "identity_program_questions_total", "Questions of services about a token, by the answer."},
		{&out.documents, "identity_program_documents_total", "Documents of programs that were fetched, by how it went."},
		{&out.registered, "identity_program_registrations_total", "Programs that registered themselves."},
	} {
		counter, err := m.Int64Counter(number.name, metric.WithDescription(number.says))
		if err != nil {
			return Meters{}, fmt.Errorf("making the number %s: %w", number.name, err)
		}
		*number.into = counter
	}
	return out, nil
}

// Made counts one grant. knownBy is one of the ways a program is known, or by_hand.
func (m Meters) Made(ctx context.Context, knownBy string) { count(ctx, m.made, 1, "known_by", knownBy) }

// Ended counts grants that ended for one reason.
func (m Meters) Ended(ctx context.Context, why string, n int) { count(ctx, m.ended, n, "reason", why) }

// Refused counts one use that was refused, by the verdict's word.
func (m Meters) Refused(ctx context.Context, why string) { count(ctx, m.refused, 1, "reason", why) }

// Decided counts one answer of a person: yes or no.
func (m Meters) Decided(ctx context.Context, answer string) {
	count(ctx, m.decided, 1, "answer", answer)
}

// Told counts one question of a service: active, inactive, or remembered.
func (m Meters) Told(ctx context.Context, answer string) { count(ctx, m.told, 1, "answer", answer) }

// Document counts one document or list of keys that was fetched: good, bad, or silent.
func (m Meters) Document(ctx context.Context, result string) {
	count(ctx, m.documents, 1, "result", result)
}

// Registered counts one program that registered itself.
func (m Meters) Registered(ctx context.Context) { m.registered.Add(ctx, 1) }

// count adds to a number under one label.
func count(ctx context.Context, c metric.Int64Counter, n int, label, value string) {
	c.Add(ctx, int64(n), metric.WithAttributes(attribute.String(label, value)))
}
