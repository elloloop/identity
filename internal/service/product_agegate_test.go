package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ── The policy decision, in isolation ────────────────────────────────────

// ── Config parsing + validation ──────────────────────────────────────────

// A malformed products block is rejected at config-write time (the admin RPC
// validates through ParseProjectConfig) rather than being served as
// "unrestricted" — a typo'd band must fail loudly, not silently drop a guardrail.
func TestParseProjectConfig_Products_Validation(t *testing.T) {
	t.Parallel()
	for name, blob := range map[string]string{
		"unrecognized_band": `{"products":{"product-b":{"minimum_age_band":"grown-up"}}}`,
		"typo_band":         `{"products":{"product-b":{"minimum_age_band":"chid"}}}`,
		"proto_enum_band":   `{"products":{"product-b":{"minimum_age_band":"AGE_BAND_TEEN"}}}`,
		"numeric_band":      `{"products":{"product-b":{"minimum_age_band":"18"}}}`,
		"blank_slug":        `{"products":{"  ":{"minimum_age_band":"teen"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseProjectConfig(blob)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "parse project config")
		})
	}
}

// ── Every session-issuing path × band × policy ───────────────────────────

// ── Account-creating paths ───────────────────────────────────────────────

// ── Native OAuth ─────────────────────────────────────────────────────────

// ── Deployment-wide age-gating off ───────────────────────────────────────

// ── Test fixtures ────────────────────────────────────────────────────────
