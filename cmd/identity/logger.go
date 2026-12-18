package main

import (
	"context"
	"errors"
	"os"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

const samplingTick = time.Second

// newLogger builds the production JSON logger on stdout, writing entries at
// level and above. When standard OTEL_*
// environment variables configure log export, entries kept after sampling are
// mirrored over OTLP while export errors go only to the stdout local logger
// (at most once per minute) so failures never loop back into the exporter.
func newLogger(ctx context.Context, level zapcore.Level) (logger *zap.Logger, local *zap.Logger, closeFn func(), err error) {
	otelCfg, err := observability.LoadConfig()
	if err != nil {
		return nil, nil, nil, err
	}

	zcfg := zap.NewProductionConfig()
	zcfg.Level = zap.NewAtomicLevelAt(level)
	zcfg.OutputPaths = []string{"stdout"}
	sampling := zcfg.Sampling
	zcfg.Sampling = nil

	wrapLocal := func(c zapcore.Core) zapcore.Core {
		return sampleExceptImportant(c, sampling.Initial, sampling.Thereafter)
	}
	output, err := zcfg.Build(zap.WrapCore(wrapLocal))
	if err != nil {
		return nil, nil, nil, err
	}
	if !otelCfg.LogsEnabled() {
		return output, output, func() { syncLogger(output) }, nil
	}

	export, err := observability.NewLogExport(ctx, otelCfg, output)
	if err != nil {
		return nil, nil, nil, err
	}
	exportCore, err := export.Core(zcfg.Level)
	if err != nil {
		return nil, nil, nil, errors.Join(err, export.Shutdown(ctx))
	}

	closeFn = func() {
		if logger != nil {
			syncLogger(logger)
		}
		if err := export.Shutdown(context.WithoutCancel(ctx)); err != nil {
			output.Warn("log_export_shutdown_failed", zap.Error(err))
			syncLogger(output)
		}
	}
	logger, err = zcfg.Build(
		zap.WrapCore(func(c zapcore.Core) zapcore.Core {
			teed := zapcore.NewTee(c, exportCore)
			return sampleExceptImportant(teed, sampling.Initial, sampling.Thereafter)
		}),
		zap.WithFatalHook(flushThenExit{flush: closeFn, exit: os.Exit}),
	)
	if err != nil {
		return nil, nil, nil, errors.Join(err, export.Shutdown(ctx))
	}
	logger.Info("log_export_enabled", zap.String("collector", export.Destination()))
	return logger, output, closeFn, nil
}

// sampleExceptImportant exempts error and fatal lines, refusals and request
// lines from zap's per-message burst sampler: errors are never thinned, and
// refusals and request lines are sampled where they are written, per reason
// and per code, so a flood of one cannot drop another.
func sampleExceptImportant(core zapcore.Core, initial, thereafter int) zapcore.Core {
	return importantExemptSampler{
		unsampled: core,
		sampled:   zapcore.NewSamplerWithOptions(core, samplingTick, initial, thereafter),
	}
}

type importantExemptSampler struct {
	unsampled zapcore.Core
	sampled   zapcore.Core
}

func (s importantExemptSampler) Enabled(level zapcore.Level) bool {
	return s.unsampled.Enabled(level)
}

func (s importantExemptSampler) With(fields []zapcore.Field) zapcore.Core {
	return importantExemptSampler{
		unsampled: s.unsampled.With(fields),
		sampled:   s.sampled.With(fields),
	}
}

func (s importantExemptSampler) Check(ent zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if ent.Level >= zapcore.ErrorLevel ||
		refusal.IsRefusalMessage(ent.Message) ||
		ent.Message == middleware.RequestLogMessage {
		return s.unsampled.Check(ent, ce)
	}
	return s.sampled.Check(ent, ce)
}

func (s importantExemptSampler) Write(ent zapcore.Entry, fields []zapcore.Field) error {
	return s.unsampled.Write(ent, fields)
}

func (s importantExemptSampler) Sync() error { return s.unsampled.Sync() }

type flushThenExit struct {
	flush func()
	exit  func(int)
}

func (h flushThenExit) OnWrite(*zapcore.CheckedEntry, []zapcore.Field) {
	h.flush()
	h.exit(1)
}
