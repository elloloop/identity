package gate

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/elloloop/identity/internal/refusal"
)

// checkNoMeter makes every number but the one it fails at.
type checkNoMeter struct {
	noop.Meter
	fails string
	err   error
}

func (m checkNoMeter) Int64Counter(name string, options ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	if name == m.fails {
		return nil, m.err
	}
	return m.Meter.Int64Counter(name, options...)
}

func TestNewMeters(t *testing.T) {
	t.Parallel()
	meters, counted := checkMeters(t)
	assert.Empty(t, counted())
	meters.Refused(t.Context(), "SetSomething", string(refusal.CallerInHold))
	meters.Secret(t.Context(), "SetSomething", false)
	assert.Equal(t, map[string]int64{
		"identity_gate_refusals_total procedure=SetSomething reason=recovery_hold": 1,
		"identity_operator_secret_total procedure=SetSomething served=false":       1,
	}, counted())

	failed := errors.New("there is no such meter")
	for _, name := range []string{"identity_gate_refusals_total", "identity_operator_secret_total"} {
		meters, err := NewMeters(checkNoMeter{fails: name, err: failed})
		require.ErrorIs(t, err, failed, name)
		assert.Empty(t, meters, name)
	}
}

func TestMetersRefused(t *testing.T) {
	t.Parallel()
	meters, counted := checkMeters(t)
	for _, call := range []string{"SetSomething", "SetSomething", "GetSomething"} {
		meters.Refused(t.Context(), call, string(refusal.CallerInHold))
	}
	assert.Equal(t, map[string]int64{
		"identity_gate_refusals_total procedure=SetSomething reason=recovery_hold": 2,
		"identity_gate_refusals_total procedure=GetSomething reason=recovery_hold": 1,
	}, counted())
}

func TestMetersSecret(t *testing.T) {
	t.Parallel()
	meters, counted := checkMeters(t)
	for _, served := range []bool{true, false, false} {
		meters.Secret(t.Context(), firstPlatformAdmin, served)
	}
	assert.Equal(t, map[string]int64{
		"identity_operator_secret_total procedure=CreateFirstPlatformAdmin served=true":  1,
		"identity_operator_secret_total procedure=CreateFirstPlatformAdmin served=false": 2,
	}, counted())
}
