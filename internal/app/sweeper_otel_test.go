package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestSweeperOTelMetricsMirrorPrometheus(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	sw := (&sweeper{}).withMeterProvider(mp)
	sw.recordRun(context.Background(), "login_challenges")
	sw.recordError(context.Background(), "login_challenges")

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))

	names := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok && len(sum.DataPoints) > 0 {
				names[m.Name] = sum.DataPoints[0].Value
			}
		}
	}
	assert.Equal(t, int64(1), names["identity_sweeper_runs_total"])
	assert.Equal(t, int64(1), names["identity_sweeper_errors_total"])
}
