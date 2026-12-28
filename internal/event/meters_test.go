package event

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
)

const (
	metersOldestName = "identity_events_oldest_waiting_seconds"
	metersStaffName  = "identity_staff_acts_total"
)

// metersRead returns Meters and a function that reads one of their numbers, by the value of its only label.
func metersRead(t *testing.T) (Meters, func(name string) map[string]float64) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	meters, err := NewMeters(provider.Meter("test"))
	require.NoError(t, err)
	return meters, func(name string) map[string]float64 {
		var all metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &all))
		values := map[string]float64{}
		for _, scope := range all.ScopeMetrics {
			for _, m := range scope.Metrics {
				if m.Name != name {
					continue
				}
				switch data := m.Data.(type) {
				case metricdata.Gauge[float64]:
					for _, p := range data.DataPoints {
						values[metersLabel(t, p.Attributes)] = p.Value
					}
				case metricdata.Sum[int64]:
					for _, p := range data.DataPoints {
						values[metersLabel(t, p.Attributes)] = float64(p.Value)
					}
				default:
					require.Failf(t, "an unexpected kind of number", "%s is a %T", name, data)
				}
			}
		}
		return values
	}
}

func metersLabel(t *testing.T, set attribute.Set) string {
	t.Helper()
	require.Equal(t, 1, set.Len())
	label, ok := set.Get(0)
	require.True(t, ok)
	return label.Value.AsString()
}

// metersFail is a meter that cannot make the number of one name.
type metersFail struct {
	metricnoop.Meter
	name string
}

var errMetersFail = errors.New("no such number")

func (m metersFail) Float64Gauge(name string, options ...metric.Float64GaugeOption) (metric.Float64Gauge, error) {
	if name == m.name {
		return nil, errMetersFail
	}
	return m.Meter.Float64Gauge(name, options...)
}

func (m metersFail) Int64Counter(name string, options ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	if name == m.name {
		return nil, errMetersFail
	}
	return m.Meter.Int64Counter(name, options...)
}

func TestNewMeters(t *testing.T) {
	t.Parallel()
	t.Run("both can be read", func(t *testing.T) {
		t.Parallel()
		meters, read := metersRead(t)
		meters.Oldest(t.Context(), "acme", 3)
		meters.Staff(t.Context(), "owner_appointed")
		assert.Equal(t, map[string]float64{"acme": 3}, read(metersOldestName))
		assert.Equal(t, map[string]float64{"owner_appointed": 1}, read(metersStaffName))
	})
	for _, name := range []string{metersOldestName, metersStaffName} {
		t.Run("a meter that fails at "+name, func(t *testing.T) {
			t.Parallel()
			_, err := NewMeters(metersFail{name: name})
			require.ErrorIs(t, err, errMetersFail)
		})
	}
}

func TestMetersOldest(t *testing.T) {
	t.Parallel()
	meters, read := metersRead(t)
	meters.Oldest(t.Context(), "acme", 90.5)
	meters.Oldest(t.Context(), "beta", 2)
	assert.Equal(t, map[string]float64{"acme": 90.5, "beta": 2}, read(metersOldestName))

	meters.Oldest(t.Context(), "acme", 0)
	assert.Equal(t, map[string]float64{"acme": 0, "beta": 2}, read(metersOldestName))
}

func TestMetersStaff(t *testing.T) {
	t.Parallel()
	meters, read := metersRead(t)
	meters.Staff(t.Context(), "owner_appointed")
	meters.Staff(t.Context(), "owner_appointed")
	meters.Staff(t.Context(), "member_added")
	assert.Equal(t, map[string]float64{"owner_appointed": 2, "member_added": 1}, read(metersStaffName))
}
