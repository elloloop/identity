package refusal

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// useSampler runs the test with Log writing through a sampler on a clock the
// test moves.
func useSampler(t *testing.T) *time.Time {
	t.Helper()
	now := time.Unix(1_700_000_000, 0)
	saved := lines
	lines = newSampler(func() time.Time { return now })
	t.Cleanup(func() { lines = saved })
	return &now
}

func count(logs *observer.ObservedLogs, reason Reason) int {
	n := 0
	for _, e := range logs.All() {
		if e.ContextMap()["reason"] == string(reason) {
			n++
		}
	}
	return n
}

// A flood of one high-volume reason is sampled and never spends the budget of
// another: the first line of every other reason is written, and a reason that
// is not high-volume is always written.
func TestLog_AFloodOfOneReasonDropsNoOtherReasonsLine(t *testing.T) {
	useSampler(t)
	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(core)
	ctx := context.Background()

	for range 10 * sampleInitial {
		Log(ctx, logger, MsgAuth, MissingBearer)
	}
	Log(ctx, logger, MsgAuth, TokenInvalid)
	Log(ctx, logger, MsgAuth, TokenExpired)
	for range 5 * sampleInitial {
		Log(ctx, logger, MsgAuth, TokenProjectMismatch)
		Log(ctx, logger, MsgRPC, RefreshTokenReplay)
		Log(ctx, logger, MsgRPC, OAuthCSRFMismatch)
	}

	assert.Equal(t, sampleInitial+(10*sampleInitial-sampleInitial)/sampleThereafter, count(logs, MissingBearer), "the flood is sampled")
	assert.Equal(t, 1, count(logs, TokenInvalid), "another reason's first line is written")
	assert.Equal(t, 1, count(logs, TokenExpired))
	for _, security := range []Reason{TokenProjectMismatch, RefreshTokenReplay, OAuthCSRFMismatch} {
		assert.Equal(t, 5*sampleInitial, count(logs, security), "every %s line is written", security)
	}
}

// The same reason under the two messages is counted apart, and a new window
// starts the budget again.
func TestSampler_CountsPerMessageAndReasonAndPerWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	s := newSampler(func() time.Time { return now })
	written := func(msg string) int {
		n := 0
		for range 3 * sampleInitial {
			if s.admit(msg, TokenInvalid) {
				n++
			}
		}
		return n
	}
	first := written(MsgAuth)
	assert.Equal(t, sampleInitial+2*sampleInitial/sampleThereafter, first)
	assert.Equal(t, first, written(MsgRPC), "the other message has a budget of its own")
	now = now.Add(sampleWindow)
	assert.Equal(t, first, written(MsgAuth), "a new window starts again")
}

// Every reason that is sampled is one the catalog lists, on the auth or rpc
// message, and the security-critical ones are not among them.
func TestSampled_NamesOnlyCatalogedReasonsAndNoSecurityCriticalOne(t *testing.T) {
	cataloged := map[Reason]bool{}
	for _, e := range Catalog() {
		cataloged[e.Reason] = true
	}
	for reason := range highVolume {
		assert.True(t, cataloged[reason], "sampled reason %q is not in the catalog", reason)
	}
	for _, reason := range []Reason{
		RefreshTokenReplay, OAuthCSRFMismatch, OAuthProviderMismatch, OAuthProjectMismatch, TokenProjectMismatch,
		TokenTenantRejected, CallNotAllowed, CallerUnverified, Replayed,
	} {
		assert.False(t, Sampled(reason), "%s must always be written", reason)
	}
}

func TestPath_IsBounded(t *testing.T) {
	long := "/" + strings.Repeat("a", 10_000)
	assert.Len(t, Path(long).String, pathMaxBytes)

	multibyte := "/" + strings.Repeat("é", 1000) // two bytes each: the cut falls inside one
	got := Path(multibyte).String
	assert.LessOrEqual(t, len(got), pathMaxBytes)
	require.True(t, strings.HasPrefix(multibyte, got), "cut at a character boundary, not inside one")

	assert.Equal(t, "/identity.v1.IdentityService/RefreshToken", Path("/identity.v1.IdentityService/RefreshToken").String)
	assert.Equal(t, "/a\ufffdb", Path("/a\xffb").String, "bytes that are not UTF-8 are replaced")
}

// The observability page names every sampled reason in its sampling
// paragraph, so an operator knows which lines a flood can thin.
func TestSampled_AreNamedOnTheObservabilityPage(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok)
	page, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "..", "..", "docs-site", "src", "pages", "docs", "operations", "observability.astro"))
	require.NoError(t, err)
	text := string(page)
	start := strings.Index(text, "Sampling. The process samples")
	require.GreaterOrEqual(t, start, 0, "the sampling paragraph is missing")
	paragraph := text[start : start+strings.Index(text[start:], "</p>")]
	for reason := range highVolume {
		assert.Contains(t, paragraph, "<code>"+string(reason)+"</code>", "sampled reason %q is not named", reason)
	}
}
