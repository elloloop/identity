package refusal

import (
	"context"
	"os"
	"path/filepath"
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
		Log(ctx, logger, MsgRPC, OAuthProviderMismatch)
	}

	assert.Equal(t, sampleInitial+(10*sampleInitial-sampleInitial)/sampleThereafter, count(logs, MissingBearer), "the flood is sampled")
	assert.Equal(t, 1, count(logs, TokenInvalid), "another reason's first line is written")
	assert.Equal(t, 1, count(logs, TokenExpired))
	for _, security := range []Reason{TokenProjectMismatch, RefreshTokenReplay, OAuthProviderMismatch} {
		assert.Equal(t, 5*sampleInitial, count(logs, security), "every %s line is written", security)
	}
}

// A flood of a guarded reason is capped at its own, larger budget, and
// neither spends nor is spent by any other reason, guarded or not.
func TestLog_AFloodOfAGuardedReasonIsCappedAndIsolated(t *testing.T) {
	for _, flooded := range []Reason{OAuthProviderMismatch, TokenProjectMismatch, SessionRevoked} {
		t.Run(string(flooded), func(t *testing.T) {
			useSampler(t)
			core, logs := observer.New(zapcore.InfoLevel)
			logger := zap.New(core)
			ctx := context.Background()
			const flood = 20 * guardedInitial

			for range flood {
				Log(ctx, logger, MsgAuth, flooded)
			}
			for _, other := range []Reason{OAuthProviderMismatch, TokenProjectMismatch, SessionRevoked, MissingBearer, RefreshTokenReplay} {
				if other == flooded {
					continue
				}
				Log(ctx, logger, MsgAuth, other)
				assert.Equal(t, 1, count(logs, other), "%s's line is written after a flood of %s", other, flooded)
			}

			want := guardedInitial + (flood-guardedInitial)/guardedThereafter
			assert.Equal(t, want, count(logs, flooded), "the flood is capped")
			assert.Greater(t, count(logs, flooded), 5*sampleInitial, "and its budget is larger than a high-volume reason's")
		})
	}
}

// A guarded reason's budget is not the high-volume budget: a burst that a
// high-volume reason would thin is written whole.
func TestSampler_GuardedReasonKeepsABurstAHighVolumeReasonLoses(t *testing.T) {
	s := newSampler(func() time.Time { return time.Unix(1_700_000_000, 0) })
	var guardedWritten, highVolumeWritten int
	for range 5 * sampleInitial {
		if s.admit(MsgAuth, TokenProjectMismatch) {
			guardedWritten++
		}
		if s.admit(MsgAuth, TokenInvalid) {
			highVolumeWritten++
		}
	}
	assert.Equal(t, 5*sampleInitial, guardedWritten)
	assert.Less(t, highVolumeWritten, 5*sampleInitial)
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

// Every reason that is sampled is one the catalog lists, no reason is in both
// sets, and the ones that take a credential to cause are not sampled at all.
func TestSampled_NamesOnlyCatalogedReasonsAndNoCredentialedOne(t *testing.T) {
	cataloged := map[Reason]bool{}
	for _, e := range Catalog() {
		cataloged[e.Reason] = true
	}
	for reason := range highVolume {
		assert.True(t, cataloged[reason], "sampled reason %q is not in the catalog", reason)
		assert.False(t, guarded[reason], "%q is both high-volume and guarded", reason)
	}
	for reason := range guarded {
		assert.True(t, cataloged[reason], "guarded reason %q is not in the catalog", reason)
	}
	for _, reason := range []Reason{
		RefreshTokenReplay, TokenTenantRejected, CallerUnverified, Replayed, AppRenewalReused,
	} {
		assert.False(t, Sampled(reason), "%s must always be written", reason)
	}
}

// What the gate refuses on any call there is before it knows who asks is sampled, or a stranger could fill the disk with
// it: no limit by network stands before most of those calls.
func TestSampled_WhatAStrangerCausesOnAnyCall(t *testing.T) {
	for _, reason := range []Reason{
		MissingBearer, TokenInvalid, TokenExpired, TokenAudience, TokenPurpose, TokenOfAProgram, TokenProjectMismatch,
		SessionRevoked, CredentialRefused, NamedTwo,
	} {
		assert.True(t, Sampled(reason), "%s is written without a bound", reason)
	}
}

func TestProvider_IsBounded(t *testing.T) {
	assert.Len(t, Provider(strings.Repeat("p", 10_000)).String, providerMaxBytes)

	multibyte := strings.Repeat("é", 1000)
	got := Provider(multibyte).String
	assert.LessOrEqual(t, len(got), providerMaxBytes)
	require.True(t, strings.HasPrefix(multibyte, got), "cut at a character boundary, not inside one")

	assert.Equal(t, "google", Provider("google").String)
	assert.Equal(t, "a\ufffdb", Provider("a\xffb").String, "bytes that are not UTF-8 are replaced")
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
	// A test runs in the folder of its package.
	page, err := os.ReadFile(filepath.Join("..", "..", "docs-site", "src", "pages", "docs", "operations", "observability.astro"))
	require.NoError(t, err)
	text := string(page)
	start := strings.Index(text, "Sampling. The process samples")
	require.GreaterOrEqual(t, start, 0, "the sampling paragraph is missing")
	paragraph := text[start : start+strings.Index(text[start:], "</p>")]
	for reason := range highVolume {
		assert.Contains(t, paragraph, "<code>"+string(reason)+"</code>", "sampled reason %q is not named", reason)
	}
	for reason := range guarded {
		assert.Contains(t, paragraph, "<code>"+string(reason)+"</code>", "guarded reason %q is not named", reason)
	}
}

// What the gate refuses only once it knows that an owner, an admin or one of the host's staff asks is always written:
// each such line says what somebody who holds a role tried.
func TestSampled_NeverForStaffAndOwners(t *testing.T) {
	cataloged := map[Reason]bool{}
	for _, e := range Catalog() {
		cataloged[e.Reason] = true
	}
	for _, reason := range []Reason{
		NamedAboveCaller, GrantAboveCaller, NamedIdentityAbove, NamedIdentityHeldAbove, CallReasonInvalid,
		PlatformAdminUnknown, PlatformAdminUnsuited, PlatformAdminLast,
	} {
		assert.True(t, cataloged[reason], "%q is not in the catalog", reason)
		assert.False(t, Sampled(reason), "%s must always be written", reason)
	}
}
