package main

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
)

// The process-wide sampler counts per message, so a flood under one message
// must not drop the lines that are sampled where they are written: every
// auth_refused, rpc_refused and request line reaches the output, as does every
// error, while any other message is still sampled.
func TestSampleExceptImportant_AFloodNeverDropsAnExemptLine(t *testing.T) {
	const initial, thereafter, flood = 3, 1000, 500
	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(sampleExceptImportant(core, initial, thereafter)).With(zap.String("scoped", "yes"))

	for range flood {
		logger.Info("ordinary")
		logger.Info(middleware.RequestLogMessage)
		logger.Warn(refusal.MsgAuth, zap.String("reason", string(refusal.MissingBearer)))
	}
	logger.Warn(refusal.MsgRPC, zap.String("reason", string(refusal.RefreshTokenReplay)))
	logger.Warn(refusal.MsgAuth, zap.String("reason", string(refusal.TokenProjectMismatch)))
	for range flood {
		logger.Error("store_failed")
	}

	if got := logs.FilterMessage("ordinary").Len(); got != initial {
		t.Fatalf("ordinary lines written = %d, want %d (sampled)", got, initial)
	}
	for msg, want := range map[string]int{
		middleware.RequestLogMessage: flood,
		refusal.MsgAuth:              flood + 1,
		refusal.MsgRPC:               1,
		"store_failed":               flood,
	} {
		if got := logs.FilterMessage(msg).Len(); got != want {
			t.Fatalf("%s lines written = %d, want all %d", msg, got, want)
		}
	}
	if logs.FilterField(zap.String("scoped", "yes")).Len() != logs.Len() {
		t.Fatalf("fields added with With are lost on some lines")
	}
}
