package apps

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
	meteringRefused = "identity_app_refusals_total"
	meteringUntold  = "identity_app_untold_oldest_seconds"
	meteringBlind   = "identity_app_blind"
)

// meteringRead returns Meters and a function that reads one of their numbers, by its labels as meteringLabels writes
// them.
func meteringRead(t *testing.T) (Meters, func(name string) map[string]float64) {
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
				if m.Name == name {
					meteringAdd(t, values, m)
				}
			}
		}
		return values
	}
}

// meteringAdd puts every value of a number into values.
func meteringAdd(t *testing.T, values map[string]float64, m metricdata.Metrics) {
	t.Helper()
	switch data := m.Data.(type) {
	case metricdata.Sum[int64]:
		for _, p := range data.DataPoints {
			values[meteringLabels(p.Attributes)] = float64(p.Value)
		}
	case metricdata.Gauge[int64]:
		for _, p := range data.DataPoints {
			values[meteringLabels(p.Attributes)] = float64(p.Value)
		}
	case metricdata.Gauge[float64]:
		for _, p := range data.DataPoints {
			values[meteringLabels(p.Attributes)] = p.Value
		}
	default:
		require.Failf(t, "an unexpected kind of number", "%s is a %T", m.Name, data)
	}
}

// meteringLabels are the labels of a value, "name=value" for each in the order of the names.
func meteringLabels(set attribute.Set) string {
	return set.Encoded(attribute.DefaultEncoder())
}

// meteringFails is a meter that cannot make the number of one name.
type meteringFails struct {
	metricnoop.Meter
	name string
}

var errMetering = errors.New("no such number")

func (m meteringFails) Int64Counter(name string, options ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	if name == m.name {
		return nil, errMetering
	}
	return m.Meter.Int64Counter(name, options...)
}

func (m meteringFails) Float64Gauge(name string, options ...metric.Float64GaugeOption) (metric.Float64Gauge, error) {
	if name == m.name {
		return nil, errMetering
	}
	return m.Meter.Float64Gauge(name, options...)
}

func (m meteringFails) Int64Gauge(name string, options ...metric.Int64GaugeOption) (metric.Int64Gauge, error) {
	if name == m.name {
		return nil, errMetering
	}
	return m.Meter.Int64Gauge(name, options...)
}

func TestNewMeters(t *testing.T) {
	t.Parallel()
	t.Run("all three can be read", func(t *testing.T) {
		t.Parallel()
		meters, read := meteringRead(t)
		meters.Refused(t.Context(), "wiki", "no_line")
		meters.Unseen(t.Context(), "acme", 3.5, 2)
		assert.Equal(t, map[string]float64{"client_id=wiki,reason=no_line": 1}, read(meteringRefused))
		assert.Equal(t, map[string]float64{"project_id=acme": 3.5}, read(meteringUntold))
		assert.Equal(t, map[string]float64{"project_id=acme": 2}, read(meteringBlind))
	})
	for _, name := range []string{meteringRefused, meteringUntold, meteringBlind} {
		t.Run("a meter that fails at "+name, func(t *testing.T) {
			t.Parallel()
			_, err := NewMeters(meteringFails{name: name})
			require.ErrorIs(t, err, errMetering)
		})
	}
}

func TestMetersRefused(t *testing.T) {
	t.Parallel()
	meters, read := meteringRead(t)
	meters.Refused(t.Context(), "wiki", "no_line")
	meters.Refused(t.Context(), "wiki", "no_line")
	meters.Refused(t.Context(), "wiki", "secret")
	meters.Refused(t.Context(), "", "secret")
	assert.Equal(t, map[string]float64{
		"client_id=wiki,reason=no_line": 2,
		"client_id=wiki,reason=secret":  1,
		"client_id=,reason=secret":      1,
	}, read(meteringRefused))
}

func TestMetersUnseen(t *testing.T) {
	t.Parallel()
	meters, read := meteringRead(t)
	meters.Unseen(t.Context(), "acme", 90.5, 1)
	meters.Unseen(t.Context(), "beta", 2, 3)
	assert.Equal(t, map[string]float64{"project_id=acme": 90.5, "project_id=beta": 2}, read(meteringUntold))
	assert.Equal(t, map[string]float64{"project_id=acme": 1, "project_id=beta": 3}, read(meteringBlind))

	meters.Unseen(t.Context(), "acme", 0, 0)
	assert.Equal(t, map[string]float64{"project_id=acme": 0, "project_id=beta": 2}, read(meteringUntold))
	assert.Equal(t, map[string]float64{"project_id=acme": 0, "project_id=beta": 3}, read(meteringBlind))
}
