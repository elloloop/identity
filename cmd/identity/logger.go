package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

const samplingTick = time.Second

// newLogger builds the production JSON logger on stdout. When standard OTEL_*
// environment variables configure log export, entries kept after sampling are
// mirrored over OTLP while export errors go only to the stdout local logger
// (at most once per minute) so failures never loop back into the exporter.
func newLogger(ctx context.Context) (logger *zap.Logger, local *zap.Logger, closeFn func(), err error) {
	otelCfg, err := observability.LoadConfig()
	if err != nil {
		return nil, nil, nil, err
	}

	zcfg := zap.NewProductionConfig()
	zcfg.OutputPaths = []string{"stdout"}
	sampling := zcfg.Sampling
	zcfg.Sampling = nil

	wrapLocal := func(c zapcore.Core) zapcore.Core {
		return sampleExceptImportant(stripContextCore{c}, sampling.Initial, sampling.Thereafter)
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
			teed := zapcore.NewTee(stripContextCore{c}, exportCore)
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

// sampleExceptImportant exempts refusals, request errors, and error/fatal lines
// from zap's per-message burst sampler so critical diagnostic lines are never thinned.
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
		ent.Message == "refusal" ||
		ent.Message == "request_error" {
		return s.unsampled.Check(ent, ce)
	}
	return s.sampled.Check(ent, ce)
}

func (s importantExemptSampler) Write(ent zapcore.Entry, fields []zapcore.Field) error {
	return s.unsampled.Write(ent, fields)
}

func (s importantExemptSampler) Sync() error { return s.unsampled.Sync() }

// stripContextCore drops context.Context fields before writing to stdout JSON so
// otelzap can extract trace/span IDs from zap.Any("context", ctx) without
// rendering empty context objects in local logs.
type stripContextCore struct {
	zapcore.Core
}

func (s stripContextCore) With(fields []zapcore.Field) zapcore.Core {
	return stripContextCore{s.Core.With(filterContextFields(fields))}
}

func (s stripContextCore) Check(ent zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if s.Enabled(ent.Level) {
		return ce.AddCore(ent, s)
	}
	return ce
}

func (s stripContextCore) Write(ent zapcore.Entry, fields []zapcore.Field) error {
	return s.Core.Write(ent, filterContextFields(fields))
}

func filterContextFields(fields []zapcore.Field) []zapcore.Field {
	hasCtx := false
	for _, f := range fields {
		if f.Key == "context" && f.Type == zapcore.ReflectType {
			if _, ok := f.Interface.(context.Context); ok {
				hasCtx = true
				break
			}
		}
	}
	if !hasCtx {
		return fields
	}
	out := make([]zapcore.Field, 0, len(fields)-1)
	for _, f := range fields {
		if f.Key == "context" && f.Type == zapcore.ReflectType {
			if _, ok := f.Interface.(context.Context); ok {
				continue
			}
		}
		if strings.TrimSpace(f.Key) == "" && f.Type == zapcore.SkipType {
			continue
		}
		out = append(out, f)
	}
	return out
}

type flushThenExit struct {
	flush func()
	exit  func(int)
}

func (h flushThenExit) OnWrite(*zapcore.CheckedEntry, []zapcore.Field) {
	h.flush()
	h.exit(1)
}
