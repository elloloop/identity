package service

import (
	"testing"
)

// ── Fake governance stores ─────────────────────────────────────────────
//
// The login-policy lookup walks domain → tenant → policy, all read-only, so
// the fakes serve fixtures from maps keyed exactly as the real stores are
// addressed: (projectID, lowercased-name) for domains and (projectID, id)
// for tenants/policies. Each store can also be forced to error so the
// fail-safe paths are exercised.

// TestEmailDomain_SplitsOnLastAt guards the invariant that emailDomain extracts
// the domain exactly as emailaddr.Canonicalize does (LAST '@'). A quoted local part
// containing '@' must not be split on the first '@' — that would mis-resolve the
// tenant LoginPolicy (SSO/2FA bypass) and the access allowlist.
func TestEmailDomain_SplitsOnLastAt(t *testing.T) {
	cases := map[string]string{
		"alice@example.com":       "example.com",
		`"a@b"@example.com`:       "example.com", // quoted local part with '@'
		"no-at-symbol":            "",
		"trailing@":               "",
		"a@b@example.com":         "example.com",
		"user+tag@sub.example.co": "sub.example.co",
	}
	for in, want := range cases {
		if got := emailDomain(in); got != want {
			t.Errorf("emailDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

// ── Project-wide login default (tenant-less users) ───────────────────────

// ── enforceLoginPolicy ──────────────────────────────────────────────────

// ── End-to-end enforcement on the login paths ───────────────────────────

// ── SSORequired ─────────────────────────────────────────────────────────

// ── Require2FA ──────────────────────────────────────────────────────────
