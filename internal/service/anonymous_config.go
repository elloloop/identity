package service

// ProjectAnonymousConfig is a project's anonymous-sign-in policy.
//
// It is deliberately ORTHOGONAL to ProjectAccessConfig, matching Firebase:
// `access.mode` (open/allowlist/invite/closed) governs which EMAIL-IDENTIFIED
// humans may sign up and log in, and says nothing about anonymous sessions.
// A project may run mode:closed — admitting no new identified users at all —
// while still handing out anonymous sessions to its app, because the two
// answer different questions. Anonymous sign-in is instead gated by its own
// switch here (default OFF, so the capability never appears without an
// explicit decision) and, when configured, by the assurance layer.
type ProjectAnonymousConfig struct {
	// Enabled turns SignInAnonymously on for the project. Absent/false means
	// the RPC is refused with ErrAnonymousDisabled.
	Enabled bool `json:"enabled"`
}

// validate accepts any value: the block carries a single boolean and both
// states are meaningful. It exists so ProjectConfig.Validate has a uniform
// call for every block.
//
// How long anonymous users are kept is not set here but in the retention
// section (retention.anonymous_days), within the range the host allows
// (GATEWAY_ANONYMOUS_RETENTION_DAYS and its _MIN and _MAX). The sweeper
// reaps each project under its own window.
func (a ProjectAnonymousConfig) validate() error { return nil }
