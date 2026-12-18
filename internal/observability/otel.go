package observability

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	prometheusbridge "go.opentelemetry.io/contrib/bridges/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.27.0"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
)

const (
	shutdownTimeout     = 5 * time.Second
	exportErrorInterval = time.Minute
)

// Telemetry holds the OpenTelemetry trace and metric providers configured
// from standard OTEL_* environment variables. With trace export off the
// tracer provider still gives every span a trace id, so logs and responses
// carry one, and records nothing; disabled metrics hold a no-op provider.
type Telemetry struct {
	TracerProvider trace.TracerProvider
	MeterProvider  metric.MeterProvider

	sdkTracer *sdktrace.TracerProvider
	sdkMeter  *sdkmetric.MeterProvider
}

// Setup reads standard OTEL_* variables and configures OTLP trace and metric
// export when enabled. Metric export pushes every series metrics gathers (the
// Prometheus default gatherer when nil), so the push and /metrics carry the
// same series. Invalid OTEL_* settings fail startup naming the setting.
// Collector runtime failures never fail startup or block calls and are reported
// at most once per minute to localLogger (a stdout-only logger).
func Setup(ctx context.Context, localLogger *zap.Logger, metrics prometheus.Gatherer) (*Telemetry, error) {
	if localLogger == nil {
		localLogger = zap.NewNop()
	}
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}

	// Install W3C TraceContext + Baggage unconditionally so incoming traceparent
	// headers can always be extracted for logs and trace links even when export is off.
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	InstallErrorHandler(localLogger)

	t := &Telemetry{MeterProvider: metricnoop.NewMeterProvider()}

	var res *resource.Resource
	if cfg.TracesEnabled() || cfg.MetricsEnabled() {
		res, err = BuildResource(ctx, cfg.ServiceName)
		if err != nil {
			return nil, fmt.Errorf("observability: build resource: %w", err)
		}
	}

	if cfg.TracesEnabled() {
		tp, err := buildTracerProvider(ctx, cfg, res)
		if err != nil {
			localLogger.Warn("otel_trace_export_disabled", zap.Error(err))
		} else {
			t.sdkTracer = tp
		}
	}
	if t.sdkTracer == nil {
		t.sdkTracer = sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.NeverSample()))
	}
	t.TracerProvider = t.sdkTracer
	otel.SetTracerProvider(t.sdkTracer)

	if cfg.MetricsEnabled() {
		mp, err := buildMeterProvider(ctx, cfg, res, metrics)
		if err != nil {
			localLogger.Warn("otel_metric_export_disabled", zap.Error(err))
		} else {
			t.sdkMeter = mp
			t.MeterProvider = mp
			otel.SetMeterProvider(mp)
		}
	}

	return t, nil
}

// Shutdown flushes queued trace and metric batches within a bounded timeout.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if t == nil {
		return nil
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, shutdownTimeout)
		defer cancel()
	}
	var errs []error
	if t.sdkTracer != nil {
		if err := t.sdkTracer.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("observability: shutdown traces: %w", err))
		}
	}
	if t.sdkMeter != nil {
		if err := t.sdkMeter.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("observability: shutdown metrics: %w", err))
		}
	}
	return errors.Join(errs...)
}

// BuildResource constructs an OpenTelemetry Resource defaulting service.name to
// serviceName and service.version to the running release, then applying
// OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES.
func BuildResource(ctx context.Context, serviceName string) (*resource.Resource, error) {
	if serviceName == "" {
		serviceName = ServiceName
	}
	attrs := []attribute.KeyValue{semconv.ServiceName(serviceName)}
	if v := serviceVersion(); v != "" {
		attrs = append(attrs, semconv.ServiceVersion(v))
	}
	res, err := resource.New(
		ctx,
		resource.WithAttributes(attrs...),
		resource.WithTelemetrySDK(),
		resource.WithFromEnv(),
	)
	if errors.Is(err, resource.ErrPartialResource) {
		otel.Handle(fmt.Errorf("observability: build resource: %w", err))
		return res, nil
	}
	return res, err
}

func buildTracerProvider(ctx context.Context, cfg Config, res *resource.Resource) (*sdktrace.TracerProvider, error) {
	var exp *otlptrace.Exporter
	var err error
	switch cfg.TracesProtocol {
	case ProtocolGRPC:
		exp, err = otlptracegrpc.New(ctx)
	default:
		exp, err = otlptracehttp.New(ctx)
	}
	if err != nil {
		return nil, err
	}
	return sdktrace.NewTracerProvider(
		sdktrace.WithResource(res),
		sdktrace.WithSampler(cfg.sampler()),
		sdktrace.WithBatcher(exp),
	), nil
}

func buildMeterProvider(ctx context.Context, cfg Config, res *resource.Resource, metrics prometheus.Gatherer) (*sdkmetric.MeterProvider, error) {
	var exp sdkmetric.Exporter
	var err error
	switch cfg.MetricsProtocol {
	case ProtocolGRPC:
		exp, err = otlpmetricgrpc.New(ctx)
	default:
		exp, err = otlpmetrichttp.New(ctx)
	}
	if err != nil {
		return nil, err
	}
	return sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp, sdkmetric.WithProducer(prometheusMetrics(metrics)))),
	), nil
}

// prometheusMetrics is the producer that hands the metric export the series
// gatherer holds.
func prometheusMetrics(gatherer prometheus.Gatherer) sdkmetric.Producer {
	if gatherer == nil {
		gatherer = prometheus.DefaultGatherer
	}
	return prometheusbridge.NewMetricProducer(prometheusbridge.WithGatherer(gatherer))
}

// InstallErrorHandler configures the global OpenTelemetry ErrorHandler to log
// background export failures at most once per minute via localLogger.
func InstallErrorHandler(localLogger *zap.Logger) {
	otel.SetErrorHandler(&exportErrorReporter{logger: localLogger, now: time.Now})
}

// EndpointDestination returns only the scheme and host of raw (empty if invalid).
func EndpointDestination(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

type exportErrorReporter struct {
	logger *zap.Logger
	now    func() time.Time
	last   atomic.Int64
}

func (r *exportErrorReporter) Handle(err error) {
	if err == nil || r.logger == nil {
		return
	}
	now := time.Now()
	if r.now != nil {
		now = r.now()
	}
	prev := r.last.Load()
	if prev != 0 && now.Sub(time.Unix(0, prev)) < exportErrorInterval {
		return
	}
	if !r.last.CompareAndSwap(prev, now.UnixNano()) {
		return
	}
	r.logger.Warn("otel_export_failed", zap.Error(err))
}
