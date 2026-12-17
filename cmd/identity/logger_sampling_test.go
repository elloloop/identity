package main

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/refusal"
)

// The process-wide sampler counts per message, so a flood under one message
// must not drop the lines of a refusal: every auth_refused and rpc_refused line
// reaches the output, while any other message is still sampled.
func TestSampleExceptRefusals_AFloodNeverDropsARefusalLine(t *testing.T) {
	const initial, thereafter, flood = 3, 1000, 500
	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(sampleExceptImportant(core, initial, thereafter)).With(zap.String("scoped", "yes"))

	for range flood {
		logger.Info("request")
		logger.Warn(refusal.MsgAuth, zap.String("reason", string(refusal.MissingBearer)))
	}
	logger.Warn(refusal.MsgRPC, zap.String("reason", string(refusal.RefreshTokenReplay)))
	logger.Warn(refusal.MsgAuth, zap.String("reason", string(refusal.TokenProjectMismatch)))
	logger.Warn("refusal", zap.String("reason_code", "missing_bearer"))
	logger.Error("request_error", zap.String("cause", "boom"))

	if got := logs.FilterMessage("request").Len(); got != initial {
		t.Fatalf("request lines written = %d, want %d (sampled)", got, initial)
	}
	if got := logs.FilterMessage("refusal").Len(); got != 1 {
		t.Fatalf("refusal lines written = %d, want 1", got)
	}
	if got := logs.FilterMessage("request_error").Len(); got != 1 {
		t.Fatalf("request_error lines written = %d, want 1", got)
	}
	if got := logs.FilterMessage(refusal.MsgAuth).Len(); got != flood+1 {
		t.Fatalf("auth_refused lines written = %d, want all %d", got, flood+1)
	}
	if got := logs.FilterMessage(refusal.MsgRPC).Len(); got != 1 {
		t.Fatalf("rpc_refused lines written = %d, want 1", got)
	}
	if logs.FilterField(zap.String("scoped", "yes")).Len() != logs.Len() {
		t.Fatalf("fields added with With are lost on some lines")
	}
}
