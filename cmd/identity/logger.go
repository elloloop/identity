package main

import (
	"context"
	"errors"
	"os"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// samplingTick is the window zap's production sampler counts entries in.
const samplingTick = time.Second

// newLogger builds the production logger. When cfg turns the log export on
// (GATEWAY_OTEL_LOGS_ENABLED), every entry the logger keeps is written both to
// the process output and to the export, through one sampler so the two carry
// the same lines. The returned close flushes both and must run before the
// process exits; a Fatal entry runs it too.
func newLogger(ctx context.Context, cfg *config.Config) (*zap.Logger, func(), error) {
	zcfg := zap.NewProductionConfig()
	sampling := zcfg.Sampling
	zcfg.Sampling = nil
	output, err := zcfg.Build(zap.WrapCore(func(c zapcore.Core) zapcore.Core {
		return sampleExceptRefusals(c, sampling.Initial, sampling.Thereafter)
	}))
	if err != nil {
		return nil, nil, err
	}
	if !cfg.OTelLogsEnabled {
		return output, func() { syncLogger(output) }, nil
	}
	if err := cfg.ValidateLogExport(); err != nil {
		return nil, nil, err
	}
	export, err := observability.NewLogExport(ctx, observability.LogExportFromAppConfig(cfg), output)
	if err != nil {
		return nil, nil, err
	}
	exportCore, err := export.Core(zcfg.Level)
	if err != nil {
		return nil, nil, errors.Join(err, export.Shutdown(ctx))
	}

	var logger *zap.Logger
	closeLogger := func() {
		syncLogger(logger)
		if err := export.Shutdown(context.WithoutCancel(ctx)); err != nil {
			output.Warn("log_export_shutdown_failed", zap.Error(err))
			syncLogger(output)
		}
	}
	logger, err = zcfg.Build(
		zap.WrapCore(func(c zapcore.Core) zapcore.Core {
			return sampleExceptRefusals(zapcore.NewTee(c, exportCore), sampling.Initial, sampling.Thereafter)
		}),
		zap.WithFatalHook(flushThenExit{flush: closeLogger, exit: os.Exit}),
	)
	if err != nil {
		return nil, nil, errors.Join(err, export.Shutdown(ctx))
	}
	logger.Info("log_export_enabled", zap.String("collector", export.Destination()))
	return logger, closeLogger, nil
}

// sampleExceptRefusals is zap's production sampler over core, which counts
// per message, except that the lines a refusal is logged under bypass it: a
// flood of cheap refused requests would otherwise spend the budget of every
// refusal and drop the line of a replayed refresh token or a token issued for
// another project. refusal.Log samples the refusals that a caller with no
// credential can cause at will, per reason, so a flood still cannot fill the
// disk.
func sampleExceptRefusals(core zapcore.Core, initial, thereafter int) zapcore.Core {
	return refusalExemptSampler{
		unsampled: core,
		sampled:   zapcore.NewSamplerWithOptions(core, samplingTick, initial, thereafter),
	}
}

type refusalExemptSampler struct {
	unsampled zapcore.Core
	sampled   zapcore.Core
}

func (s refusalExemptSampler) Enabled(level zapcore.Level) bool { return s.unsampled.Enabled(level) }

func (s refusalExemptSampler) With(fields []zapcore.Field) zapcore.Core {
	return refusalExemptSampler{unsampled: s.unsampled.With(fields), sampled: s.sampled.With(fields)}
}

func (s refusalExemptSampler) Check(ent zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if refusal.IsRefusalMessage(ent.Message) {
		return s.unsampled.Check(ent, ce)
	}
	return s.sampled.Check(ent, ce)
}

func (s refusalExemptSampler) Write(ent zapcore.Entry, fields []zapcore.Field) error {
	return s.unsampled.Write(ent, fields)
}

func (s refusalExemptSampler) Sync() error { return s.unsampled.Sync() }

// flushThenExit is the Fatal hook while the log export is on: os.Exit skips
// deferred calls, so the export is flushed before the process exits.
type flushThenExit struct {
	flush func()
	exit  func(int)
}

func (h flushThenExit) OnWrite(*zapcore.CheckedEntry, []zapcore.Field) {
	h.flush()
	h.exit(1)
}
