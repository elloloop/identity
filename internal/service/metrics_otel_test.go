package service

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestServiceOTelMetricsMirrorPrometheus(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	reg := prometheus.NewRegistry()
	svc := &AuthService{}
	_, err := svc.WithAsyncEmailDispatchWithMeter(reg, mp)
	require.NoError(t, err)
	_, err = svc.WithManagedHelpMetricsWithMeter(reg, mp)
	require.NoError(t, err)

	svc.emailSendsDropped.WithLabelValues("password_reset").Inc()
	svc.emailSendsDroppedOTel.Add(context.Background(), 1, metric.WithAttributes(attribute.String("op", "password_reset")))
	svc.managedHelpLimited.WithLabelValues(ManagedHelpTenantLimited).Inc()
	svc.managedHelpLimitedOTel.Add(context.Background(), 1, metric.WithAttributes(attribute.String("outcome", ManagedHelpTenantLimited)))

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))

	sums := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if s, ok := m.Data.(metricdata.Sum[int64]); ok && len(s.DataPoints) > 0 {
				sums[m.Name] = s.DataPoints[0].Value
			}
		}
	}
	assert.Equal(t, int64(1), sums["identity_email_send_dropped_total"])
	assert.Equal(t, int64(1), sums["identity_managed_help_limited_total"])
}
