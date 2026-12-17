package observability

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.opentelemetry.io/contrib/bridges/otelzap"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const logExportShutdownBudget = 5 * time.Second

// LogExport delivers structured zap entries over OTLP to a collector configured
// via standard OTEL_* variables.
type LogExport struct {
	provider    *sdklog.LoggerProvider
	destination string
}

// NewLogExport builds an OTLP log export pipeline from standard OTEL_* config.
// localLogger must be a local-only stdout logger (without an OTLP bridge) so
// export errors never loop back into OTLP.
func NewLogExport(ctx context.Context, cfg Config, localLogger *zap.Logger) (*LogExport, error) {
	if !cfg.LogsEnabled() {
		return nil, errors.New("observability: log export is not enabled")
	}
	if localLogger == nil {
		localLogger = zap.NewNop()
	}
	InstallErrorHandler(localLogger)

	var exp sdklog.Exporter
	var err error
	switch cfg.LogsProtocol {
	case ProtocolGRPC:
		exp, err = otlploggrpc.New(ctx)
	default:
		exp, err = otlploghttp.New(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("observability: build OTLP log exporter: %w", err)
	}

	res, err := BuildResource(ctx, cfg.ServiceName)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("observability: build log resource: %w", err), exp.Shutdown(ctx))
	}

	provider := sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(sdklog.NewBatchProcessor(exp)),
	)
	return &LogExport{
		provider:    provider,
		destination: EndpointDestination(cfg.LogEndpoint()),
	}, nil
}

// Destination returns the scheme and host of the configured collector endpoint.
func (e *LogExport) Destination() string {
	return e.destination
}

// Core returns a zapcore.Core exporting entries at or above level to e's OTLP
// LoggerProvider.
func (e *LogExport) Core(level zapcore.LevelEnabler) (zapcore.Core, error) {
	return zapcore.NewIncreaseLevelCore(
		otelzap.NewCore(InstrumentationName, otelzap.WithLoggerProvider(e.provider)),
		level,
	)
}

// Shutdown flushes queued records within logExportShutdownBudget.
func (e *LogExport) Shutdown(ctx context.Context) error {
	if e == nil || e.provider == nil {
		return nil
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, logExportShutdownBudget)
		defer cancel()
	}
	return e.provider.Shutdown(ctx)
}
