package refusal_test

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/refusal"
)

func TestLog_WritesOneWarnLineWithTheReasonAndTheFieldsKnown(t *testing.T) {
	core, logs := observer.New(zapcore.InfoLevel)

	refusal.Log(context.Background(), zap.New(core), refusal.MsgRPC, refusal.RefreshTokenReplay,
		refusal.ProjectID("proj-1"), refusal.TenantID(""), refusal.UserID("user-1"), refusal.SessionID(""),
		refusal.Gate("refresh"), refusal.Provider("google"), refusal.Path("/x"), refusal.TokenProjectID("proj-2"),
		zap.Int("attempts", 3))

	entries := logs.All()
	require.Len(t, entries, 1)
	assert.Equal(t, zap.WarnLevel, entries[0].Level)
	assert.Equal(t, "rpc_refused", entries[0].Message)
	assert.Equal(t, map[string]any{
		"reason": "refresh_token_replay", "project_id": "proj-1", "user_id": "user-1",
		"gate": "refresh", "provider": "google", "path": "/x", "token_project_id": "proj-2", "attempts": int64(3),
	}, entries[0].ContextMap(), "an empty identifier is left out, not written empty")
}

func TestLog_CarriesTheActiveTrace(t *testing.T) {
	core, logs := observer.New(zapcore.InfoLevel)
	traceID, err := trace.TraceIDFromHex("0102030405060708090a0b0c0d0e0f10")
	require.NoError(t, err)
	spanID, err := trace.SpanIDFromHex("0102030405060708")
	require.NoError(t, err)
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: traceID, SpanID: spanID, TraceFlags: trace.FlagsSampled,
	}))

	refusal.Log(ctx, zap.New(core), refusal.MsgAuth, refusal.MissingBearer)

	assert.Equal(t, "0102030405060708090a0b0c0d0e0f10", logs.All()[0].ContextMap()["trace_id"])
}

func TestLog_NilLoggerRecordsNothing(t *testing.T) {
	assert.NotPanics(t, func() {
		refusal.Log(context.Background(), nil, refusal.MsgAuth, refusal.MissingBearer)
	})
}

var reasonShape = regexp.MustCompile(`^[a-z]+(_[a-z]+)*$`)

// A code is what operators search on, so each is one snake_case word group,
// appears once, and is logged under one of the two messages with a meaning.
func TestCatalog_EveryReasonIsStableAndDescribed(t *testing.T) {
	seen := map[refusal.Reason]bool{}
	for _, e := range refusal.Catalog() {
		assert.Regexp(t, reasonShape, string(e.Reason))
		assert.False(t, seen[e.Reason], "reason %q is listed twice", e.Reason)
		seen[e.Reason] = true
		assert.Contains(t, []string{refusal.MsgAuth, refusal.MsgRPC}, e.Message, "reason %q", e.Reason)
		assert.NotEmpty(t, e.Meaning, "reason %q", e.Reason)
	}
	assert.NotEmpty(t, seen)
}

// The reasons the audit trail already records for a refusal are the ones the
// log carries: these values are in audit events, and so are never changed.
func TestCatalog_KeepsTheReasonsTheAuditTrailRecords(t *testing.T) {
	for _, reason := range []refusal.Reason{
		"refresh_token_replay", "refresh_token_expired", "session_timeout", "email_not_verified", "dob_required",
		"account_locked", "account_not_active", "call_not_allowed", "code_exchange_failed",
		"provider_address_is_a_recovery_email", "provider_address_does_not_prove_account",
		"malformed", "assertion_invalid", "network_not_allowed", "session_claim", "tenant_not_member",
		"tenant_concurrent_change", "identity_not_active", "key_not_live", "session_ended", "rate_limited",
		"new_key_invalid", "self_rotation_off", "key_unknown", "key_stopped", "identity_inactive",
		"outside_window", "replayed", "rotated_recently", "key_limit", "key_exists",
		"admin_roles_off", "non_human_credential", "non_human_domain", "non_human_ownership",
		"non_human_grant", "non_human_target",
	} {
		found := false
		for _, e := range refusal.Catalog() {
			found = found || e.Reason == reason
		}
		assert.True(t, found, "audited reason %q is not in the catalog", reason)
	}
}

var docRowRe = regexp.MustCompile(`<tr><td><code>([a-z_]+)</code></td><td><code>(auth_refused|rpc_refused)</code></td><td>`)

// The observability page documents every reason and no other: a code added
// here without its row, or a row left after its code went, fails.
func TestCatalog_MatchesTheObservabilityPage(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok)
	page := filepath.Join(filepath.Dir(thisFile), "..", "..", "docs-site", "src", "pages", "docs", "operations", "observability.astro")
	text, err := os.ReadFile(page)
	require.NoError(t, err)

	documented := map[string]string{}
	for _, m := range docRowRe.FindAllStringSubmatch(string(text), -1) {
		assert.NotContains(t, documented, m[1], "reason %q is documented twice", m[1])
		documented[m[1]] = m[2]
	}
	want := map[string]string{}
	for _, e := range refusal.Catalog() {
		want[string(e.Reason)] = e.Message
	}
	assert.Equal(t, want, documented)
}
