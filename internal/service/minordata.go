package service

import (
	"context"
	"time"

	"github.com/elloloop/identity/pkg/agegate"
)

// MinorDataMinimizer encapsulates the COPPA data-minimization decision: given a
// user's stored date of birth, should the server refuse to collect or persist
// non-essential PII because the account is a COPPA-protected child?
//
// It is a small value type (not an interface) shared by every service that
// touches optional PII — auth signup, profile updates, phone verification, and
// identity verification — so the "is this a minimized child?" rule lives in
// exactly one place. Only the CHILD band triggers minimization; teens and
// adults are unaffected, matching the COPPA scope (issue #257).
//
// Whether minimization applies is the request's project's to say
// (age_gate.minor_data_minimization). The server's
// GATEWAY_MINOR_DATA_MINIMIZATION is a host default: it reaches only a project
// whose age_gate.source is host_default.
type MinorDataMinimizer struct {
	hostDefault bool
	determiner  agegate.Determiner
	now         func() time.Time
}

// NewMinorDataMinimizer builds the minimizer from the resolved age-gate
// determiner and the GATEWAY_MINOR_DATA_MINIMIZATION flag, the host default.
// now supplies the reference instant for age math; when nil it defaults to
// time.Now.
//
// Minimization is only ever active when the age gate itself is enabled — a
// CHILD band can only be derived from a DOB under an enabled gate — so a
// project that asks for minimization without age-gating gets a safe no-op
// rather than a half-wired control.
func NewMinorDataMinimizer(hostDefault bool, determiner agegate.Determiner, now func() time.Time) MinorDataMinimizer {
	if now == nil {
		now = time.Now
	}
	if determiner == nil {
		determiner = agegate.NewNoop()
	}
	return MinorDataMinimizer{hostDefault: hostDefault, determiner: determiner, now: now}
}

// activeFor reports whether minimization applies to the request in ctx: the
// project asks for it, or took the host default and the host asks for it.
// With no project in scope there is no one else for the host's value to reach.
func (m MinorDataMinimizer) activeFor(ctx context.Context) bool {
	if m.determiner == nil || !m.determiner.Enabled() {
		return false
	}
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return m.hostDefault
	}
	return scope.AgeGate.MinorDataMinimization || (usesHostDefault(scope.AgeGate.Source) && m.hostDefault)
}

// BlocksChildFor reports whether u is a COPPA-protected child under the
// thresholds that apply to it on THIS request — the account's market, the
// project's configured jurisdictions, then the project's source for them. It is
// the entry point every call site should use: classifying with one fixed pair
// alone would leave an account the project calls a child un-minimized under a
// stricter jurisdiction, i.e. two definitions of "child" inside one service.
//
// Always false when minimization does not apply to the request's project.
func (m MinorDataMinimizer) BlocksChildFor(ctx context.Context, u *User) bool {
	if u == nil || !m.activeFor(ctx) {
		return false
	}
	return determinerForUserWith(ctx, m.determiner, nil, u).
		Determine(u.DateOfBirthMs, m.now()).Band == agegate.BandChild
}
