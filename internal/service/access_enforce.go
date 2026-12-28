package service

import (
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// accessPermits applies the mode matrix and then the deny layer to a single
// (email, context) pair. It is
// a pure decision function (no I/O) so it is unit-testable in isolation. The
// email is already canonical (the type enforces it), so it never re-normalizes.
func accessPermits(cfg *config.Config, access ProjectAccessConfig, email canonicalEmail, isSignup bool) bool {
	if !modeAdmits(access, email, isSignup) {
		return false
	}
	// The deny layer subtracts from whatever the mode admitted, and runs on
	// BOTH signup and login. Gating only signup would leave the restriction
	// permanently half-applied: a project that switches to work-email-only
	// keeps authenticating every consumer address that registered before the
	// switch, with no path to convergence. This mirrors the allowlist, which
	// has always gated login as well as signup.
	return !access.denies(cfg, email)
}

// modeAdmits applies the mode matrix alone — the "who may enter" half, before
// the deny layer subtracts from it.
func modeAdmits(access ProjectAccessConfig, email canonicalEmail, isSignup bool) bool {
	switch access.mode() {
	case AccessModeOpen:
		return true
	case AccessModeAllowlist:
		return access.permits(email)
	case AccessModeInvite:
		// Self-signup is the one thing invite-only forbids; login and invitation
		// acceptance (isSignup=false) are how an invited user gets in.
		return !isSignup
	default:
		// AccessModeClosed and any unset/unrecognized mode: default-DENY.
		return false
	}
}

// usernameAccountsAdmitted reports whether the mode admits username accounts
// that are not managed children: open and invite do; allowlist, closed and an
// unset mode, which have no email to judge them by, do not.
func usernameAccountsAdmitted(access ProjectAccessConfig) bool {
	switch access.mode() {
	case AccessModeOpen, AccessModeInvite:
		return true
	}
	return false
}

// canonicalEmail is an email address in the one form its project's lists are
// compared in. The gate takes nothing else, so nobody hands it an address as
// it was typed. canonicalize makes one.
type canonicalEmail string

// canonicalize is the canonical form of an address (emailaddr.Canonicalize).
// One that is canonical already stays as it is.
func canonicalize(raw string) canonicalEmail {
	return canonicalEmail(emailaddr.Canonicalize(raw))
}
