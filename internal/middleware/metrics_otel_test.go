package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric"
	metricembedded "go.opentelemetry.io/otel/metric/embedded"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/elloloop/identity/internal/observability"
)

func collectMetrics(t *testing.T, reader *sdkmetric.ManualReader) map[string]metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	out := make(map[string]metricdata.Metrics)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			out[m.Name] = m
		}
	}
	return out
}

func TestOTelMetricsPushMirrorPrometheusNames(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	reg := prometheus.NewRegistry()
	rpcMetrics, err := NewRPCMetricsWithMeter(reg, mp)
	require.NoError(t, err)
	sessMetrics, err := NewSessionMetricsWithMeter(reg, mp)
	require.NoError(t, err)
	tenantMetrics, err := NewTenantStatusMetricsWithMeter(reg, mp)
	require.NoError(t, err)

	h := MetricsMiddleware(rpcMetrics)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/PasswordSignin", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)

	sc := &SessionCache{metrics: sessMetrics}
	sc.observe(t.Context(), observability.StartStopwatch(), SessionStateActive, nil)

	tc := &TenantStatusCache{metrics: tenantMetrics}
	tc.observe(t.Context(), observability.StartStopwatch(), "miss")

	collected := collectMetrics(t, reader)
	for _, name := range []string{
		"identity_rpc_requests_total",
		"identity_rpc_duration_seconds",
		"identity_session_lookup_duration_seconds",
		"identity_token_tenant_lookup_duration_seconds",
	} {
		_, ok := collected[name]
		assert.True(t, ok, "missing metric %s", name)
	}

	reqMetric := collected["identity_rpc_requests_total"].Data.(metricdata.Sum[int64])
	require.Len(t, reqMetric.DataPoints, 1)
	attrs := reqMetric.DataPoints[0].Attributes
	m, _ := attrs.Value("method")
	c, _ := attrs.Value("code")
	assert.Equal(t, "PasswordSignin", m.AsString())
	assert.Equal(t, "ok", c.AsString())

	// Ensure cache nil-metrics guards and OTel meter registration errors behave cleanly.
	(&SessionCache{}).observe(t.Context(), observability.StartStopwatch(), SessionStateActive, nil)
	(&TenantStatusCache{}).observe(t.Context(), observability.StartStopwatch(), "miss")

	_, err = NewRPCMetricsWithMeter(prometheus.NewRegistry(), errMeterProvider{failCounter: true})
	require.Error(t, err)
	_, err = NewRPCMetricsWithMeter(prometheus.NewRegistry(), errMeterProvider{failHist: true})
	require.Error(t, err)
	_, err = NewSessionMetricsWithMeter(prometheus.NewRegistry(), errMeterProvider{failHist: true})
	require.Error(t, err)
	_, err = NewTenantStatusMetricsWithMeter(prometheus.NewRegistry(), errMeterProvider{failHist: true})
	require.Error(t, err)
}

type errMeterProvider struct {
	metricembedded.MeterProvider
	failCounter bool
	failHist    bool
}

func (e errMeterProvider) Meter(name string, opts ...metric.MeterOption) metric.Meter {
	return errMeter{
		Meter:       metricnoop.NewMeterProvider().Meter(name, opts...),
		failCounter: e.failCounter,
		failHist:    e.failHist,
	}
}

type errMeter struct {
	metric.Meter
	failCounter bool
	failHist    bool
}

func (e errMeter) Int64Counter(name string, options ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	if e.failCounter {
		return nil, errors.New("counter init failed")
	}
	return e.Meter.Int64Counter(name, options...)
}

func (e errMeter) Float64Histogram(name string, options ...metric.Float64HistogramOption) (metric.Float64Histogram, error) {
	if e.failHist {
		return nil, errors.New("hist init failed")
	}
	return e.Meter.Float64Histogram(name, options...)
}
