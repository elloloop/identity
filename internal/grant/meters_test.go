package grant

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/elloloop/identity/internal/identity"
)

// endingNumbers returns meters whose numbers a test can read, and what reads them: each number by its name, and in it
// each count by its labels, as in reason=unused.
func endingNumbers(t *testing.T) (Meters, func() map[string]map[string]int64) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	meters, err := NewMeters(provider.Meter("test"))
	require.NoError(t, err)

	return meters, func() map[string]map[string]int64 {
		t.Helper()
		var all metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &all))
		read := map[string]map[string]int64{}
		for _, scope := range all.ScopeMetrics {
			for _, number := range scope.Metrics {
				sum, ok := number.Data.(metricdata.Sum[int64])
				require.True(t, ok, "%s is a number that only grows", number.Name)
				assert.NotEmpty(t, number.Description, number.Name)
				read[number.Name] = map[string]int64{}
				for _, point := range sum.DataPoints {
					read[number.Name][point.Attributes.Encoded(attribute.DefaultEncoder())] = point.Value
				}
			}
		}
		return read
	}
}

func TestNewMeters(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m, read := endingNumbers(t)

	m.Made(ctx, identity.ProgramByAddress)
	m.Made(ctx, identity.ProgramByAddress)
	m.Made(ctx, identity.ProgramByHand)
	m.Ended(ctx, endedUnused, 3)
	m.Ended(ctx, endedExpired, 1)
	m.Refused(ctx, whyNetwork)
	m.Decided(ctx, identity.ProgramAnswerYes)
	m.Decided(ctx, identity.ProgramAnswerNo)
	m.Told(ctx, "active")
	m.Told(ctx, "remembered")
	m.Document(ctx, "silent")
	m.Registered(ctx)

	assert.Equal(t, map[string]map[string]int64{
		"identity_program_grants_made_total":   {"known_by=" + identity.ProgramByAddress: 2, "known_by=" + identity.ProgramByHand: 1},
		"identity_program_grants_ended_total":  {"reason=unused": 3, "reason=expired": 1},
		"identity_program_refusals_total":      {"reason=" + whyNetwork: 1},
		"identity_program_answers_total":       {"answer=yes": 1, "answer=no": 1},
		"identity_program_questions_total":     {"answer=active": 1, "answer=remembered": 1},
		"identity_program_documents_total":     {"result=silent": 1},
		"identity_program_registrations_total": {"": 1},
	}, read())
}

// endingBrokenMeter cannot make one of the numbers.
type endingBrokenMeter struct {
	metricnoop.Meter
	name string
}

var errEndingNoNumber = errors.New("there is no such number")

// Int64Counter fails for the one name.
func (m endingBrokenMeter) Int64Counter(name string, options ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	if name == m.name {
		return nil, errEndingNoNumber
	}
	return m.Meter.Int64Counter(name, options...)
}

func TestNewMetersThatCannotBeMade(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"identity_program_grants_made_total",
		"identity_program_grants_ended_total",
		"identity_program_refusals_total",
		"identity_program_answers_total",
		"identity_program_questions_total",
		"identity_program_documents_total",
		"identity_program_registrations_total",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m, err := NewMeters(endingBrokenMeter{name: name})
			require.ErrorIs(t, err, errEndingNoNumber)
			require.ErrorContains(t, err, name)
			assert.Equal(t, Meters{}, m, "half of the numbers are no numbers")
		})
	}
}
