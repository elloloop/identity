package service

import (
	"context"
)

// fakeActiveProjects is a stub ActiveProjectStore mapping known ids to
// active projects (with their per-project OAuth config). When err is set,
// ActiveProjectByID returns it (simulating an infrastructure failure).
type fakeActiveProjects struct {
	active map[string]*AdminProject
	err    error
}

func (f *fakeActiveProjects) ActiveProjectByID(_ context.Context, id string) (*AdminProject, error) {
	if f.err != nil {
		return nil, f.err
	}
	p, ok := f.active[id]
	if !ok {
		return nil, nil
	}
	cp := *p
	// These native tests exercise native OAuth, not the access gate, so a fixture
	// that does not set a mode defaults to open — otherwise default-DENY would
	// reject every native login here. Access-mode behavior has its own tests.
	if cp.Access.mode() == "" {
		cp.Access = ProjectAccessConfig{Mode: AccessModeOpen}
	}
	// Likewise a fixture takes the server's policy values unless it names a
	// source, so the configuration a test sets is what the policy reads.
	for _, source := range []*string{&cp.Login.Source, &cp.Sessions.Source, &cp.Lifetimes.Source, &cp.Cooldowns.Source} {
		if *source == "" {
			*source = IntegrationSourceHostDefault
		}
	}
	return &cp, nil
}

// ── Per-project native audience resolution + isolation ───────────────────

// ── Post-verification error branches ─────────────────────────────────────
//
// These drive the branches NativeOAuthLogin reaches AFTER a successful token
// verification and project resolution. They use the fakeNativeVerifier seam to
// return a chosen identity/error and, where the failure is in persistence, an
// errorRepo to fail a specific Repository call.
