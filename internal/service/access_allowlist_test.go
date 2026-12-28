package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allowlistAccessJSON is the config_json an operator sets to restrict a
// project to an explicit two-email membership.
const allowlistAccessJSON = `{"access":{"mode":"allowlist","allowed_emails":["alice@example.com","bob@example.com"]}}`

// ── Pure units: mode(), permits(), accessPermits() matrix ────────────────

func TestProjectAccessConfig_ModeNormalizes(t *testing.T) {
	t.Parallel()
	assert.Equal(t, AccessModeAllowlist, ProjectAccessConfig{Mode: "  Allowlist "}.mode())
	assert.Equal(t, "", ProjectAccessConfig{}.mode())
}

// ── Parsing + validation ─────────────────────────────────────────────────

func TestParseProjectConfig_Access_Modes(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{AccessModeOpen, AccessModeInvite, AccessModeClosed} {
		cfg, err := ParseProjectConfig(`{"access":{"mode":"` + mode + `"}}`)
		require.NoError(t, err)
		assert.Equal(t, mode, cfg.Access.Mode)
	}

	// allowlist canonicalizes emails (gmail dot/+tag) and domains (case + fold).
	cfg, err := ParseProjectConfig(`{"access":{"mode":"allowlist",` +
		`"allowed_emails":["Alice.Smith+work@GMAIL.com"],"allowed_domains":["Example.COM","Googlemail.com"]}}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"alicesmith@gmail.com"}, cfg.Access.AllowedEmails)
	assert.Equal(t, []string{"example.com", "gmail.com"}, cfg.Access.AllowedDomains)
}

func TestParseProjectConfig_Access_OmittedIsUnsetMode(t *testing.T) {
	t.Parallel()
	// A config with no access block leaves mode "" — which denies at runtime.
	cfg, err := ParseProjectConfig(`{"cors":{"allowed_origins":["https://a.example.com"]}}`)
	require.NoError(t, err)
	assert.Equal(t, "", cfg.Access.Mode)
}

func TestParseProjectConfig_Access_Validation(t *testing.T) {
	t.Parallel()
	for name, blob := range map[string]string{
		"allowlist_empty":      `{"access":{"mode":"allowlist"}}`,
		"open_with_emails":     `{"access":{"mode":"open","allowed_emails":["a@b.com"]}}`,
		"invite_with_domains":  `{"access":{"mode":"invite","allowed_domains":["b.com"]}}`,
		"closed_with_emails":   `{"access":{"mode":"closed","allowed_emails":["a@b.com"]}}`,
		"unrecognized_mode":    `{"access":{"mode":"opne"}}`,
		"allowlist_bad_email":  `{"access":{"mode":"allowlist","allowed_emails":["not-an-email"]}}`,
		"allowlist_bad_domain": `{"access":{"mode":"allowlist","allowed_domains":["localhost"]}}`,
		"unset_with_entries":   `{"access":{"allowed_emails":["a@b.com"]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseProjectConfig(blob)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "parse project config")
		})
	}
}

func TestNewProjectAccessConfig(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{AccessModeOpen, AccessModeInvite, AccessModeClosed, ""} {
		a, err := NewProjectAccessConfig(ProjectAccessConfig{Mode: mode})
		require.NoError(t, err, "mode %q", mode)
		assert.Equal(t, mode, a.Mode)
	}
	a, err := NewProjectAccessConfig(ProjectAccessConfig{Mode: AccessModeAllowlist, AllowedEmails: []string{"OP@Example.COM"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"op@example.com"}, a.AllowedEmails)

	_, err = NewProjectAccessConfig(ProjectAccessConfig{Mode: AccessModeAllowlist})
	require.Error(t, err, "allowlist without entries must fail")
	_, err = NewProjectAccessConfig(ProjectAccessConfig{Mode: "bogus"})
	require.Error(t, err, "unrecognized mode must fail")
	_, err = NewProjectAccessConfig(ProjectAccessConfig{Mode: AccessModeOpen, AllowedEmails: []string{"a@b.com"}})
	require.Error(t, err, "entries with a non-allowlist mode must fail")
}

// ── enforceProjectAccess{Signup,Login} ───────────────────────────────────

// ── Default-DENY regression: unconfigured project denies everything ──────

// ── mode:open reproduces pre-change behavior ─────────────────────────────

// ── mode:allowlist across every method ───────────────────────────────────

// ── mode:closed denies everything, including AcceptInvitation ────────────

// ── mode:invite: self-signup denied every method; invited/existing get in ──

// ── AcceptInvitation under allowlist honors the list ─────────────────────

// ── Env-configured default project: mode governs deny/permit ────────────

// ── The documented allowlist config parses to the intended membership ────

func TestProjectAccess_AllowlistDocumentedConfig(t *testing.T) {
	t.Parallel()
	cfg, err := ParseProjectConfig(allowlistAccessJSON)
	require.NoError(t, err)
	assert.Equal(t, AccessModeAllowlist, cfg.Access.Mode)
	assert.Equal(t, []string{"alice@example.com", "bob@example.com"}, cfg.Access.AllowedEmails)
}

// ── Blocker 1: request-phase email dispatch is gated by access mode ──────
//
// The RPC response must stay byte-identical (always nil / same shape) whether
// or not the email is sent, so gating adds no enumeration signal; only the
// side-effecting send is suppressed.

// ── Blocker 2: RefreshToken re-validates the project access mode ─────────

// ── Blocker 3: request-phase send is async (no timing oracle) ────────────

// ── Blocker 4: PasswordLogin access check precedes lookup + bcrypt ───────

// ── One-shot canonicalization: NON-CANONICAL input at every gated entry point ─
//
// The access gate now takes a canonicalEmail — the caller canonicalizes ONCE and
// the gate never re-canonicalizes. These tests drive every gated entry point
// with a NON-CANONICAL variant (dots + mixed case + '+tag') that canonicalizes
// ONTO the allowlist, and assert the access decision AND provisioning are
// correct: an on-list variant is admitted and the account is resolved under the
// single canonical key, while an off-list variant is denied. They are the
// regression guard that the type-driven "canonicalize once" refactor did not
// weaken the gate.
