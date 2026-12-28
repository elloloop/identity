package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// maxConfigWriteAttempts bounds the optimistic-concurrency retries a config_json
// read-modify-write makes before surfacing the conflict. Three attempts absorb
// the realistic operator-concurrency window (a handful of admin writes racing on
// one project) without letting a pathological hot-loop spin unbounded.
const maxConfigWriteAttempts = 3

// mutateProjectConfig performs an optimistic-concurrency read-modify-write on a
// project's config_json — the single shared path every config mutator (admin
// OAuth set/delete, UpsertProjectConfig, and any future branding/passkey/cors
// mutator) routes through. It reads the current blob and version, applies mutate
// to compute the next blob, and writes it back guarded by the version it read.
// A concurrent writer that advanced the version between the read and the write
// loses the compare-and-swap; mutateProjectConfig then re-reads fresh state and
// retries, up to maxConfigWriteAttempts, before surfacing ErrProjectConfigConflict
// (which the Connect layer maps to the retryable CodeAborted).
//
// mutate may be invoked more than once, so it must derive its result purely from
// its current argument and carry no state across calls except through its return
// value. It returns the stored (normalised) blob and its new version on success.
func (s *ControlPlaneAdminService) mutateProjectConfig(ctx context.Context, projectID string, mutate func(current string) (string, error)) (string, int64, error) {
	for attempt := 0; attempt < maxConfigWriteAttempts; attempt++ {
		stored, version, err := s.mutateProjectConfigOnce(ctx, projectID, nil, mutate)
		if errors.Is(err, ErrProjectConfigConflict) {
			continue
		}
		return stored, version, err
	}
	return "", 0, fmt.Errorf("%w: project config write contended after %d attempts", ErrProjectConfigConflict, maxConfigWriteAttempts)
}

// mutateProjectConfigOnce is one attempt of the read-modify-write: it reads
// the config, applies mutate, and writes the result guarded by the version it
// read. With expectedVersion set, that version must also be the one the
// caller last saw, so the write lands only on the config the caller edited.
// Either guard failing is ErrProjectConfigConflict, with nothing written.
func (s *ControlPlaneAdminService) mutateProjectConfigOnce(ctx context.Context, projectID string, expectedVersion *int64, mutate func(current string) (string, error)) (string, int64, error) {
	current, version, err := s.projects.GetProjectConfig(ctx, projectID)
	if err != nil {
		return "", 0, err
	}
	if expectedVersion != nil && *expectedVersion != version {
		return "", 0, fmt.Errorf("%w: project config is at version %d, not %d", ErrProjectConfigConflict, version, *expectedVersion)
	}
	next, err := mutate(current)
	if err != nil {
		return "", 0, err
	}
	return s.projects.UpdateProjectConfig(ctx, projectID, version, next)
}

// This file adds the operator-authored write/read surface for the two pieces
// of governance state the login path already ENFORCES but nothing could
// author: a tenant's LoginPolicy (allowed methods / SSO-required /
// require-2FA) and a project's config_json blob. Both are secret-gated
// platform-operator operations, like the rest of ControlPlaneAdminService,
// and emit an audit event on every mutation so a policy change is visible in
// the trail. They are postgres-only: a build with no governance plane wires a
// nil policies store, which makes the LoginPolicy methods return
// ErrUnimplemented (mirroring the nil-projects → Unimplemented behaviour).

// validateProjectConfigJSON reports, as ErrInvalidArgument, a config blob a
// project may not store: one that does not decode to the typed config, or
// whose CORS allow-list is invalid, or whose policy values are outside the
// bounds the server puts on every project (cfg; nil checks only the compiled
// ones). Every write of a whole config passes it
// before it is persisted, the operator's (UpsertProjectConfig) and a member's
// (ProjectConsoleService.UpdateProjectSettings) alike, so a malformed config
// is a caller error rather than a write the login/resolver path later trips
// over.
func validateProjectConfigJSON(host *config.Config, configJSON string) error {
	_, err := parseValidProjectConfig(host, configJSON)
	return err
}

// validateProjectConfigWithin is validateProjectConfigJSON for a write that
// replaces current with configJSON and may change the project's limits, caps
// or retention: the values it changes must also lie within what the host
// allows (HostBounds), so the operator's ceilings bind every such writer, the
// operator included. A value the write leaves as it is is not checked again, so
// a host that narrows a bound later does not refuse every other write to a
// project that chose within the old one. The lockout is held to how long the
// project keeps its proofs in the same way (validateLockout).
func validateProjectConfigWithin(current, configJSON string, bounds HostBounds) error {
	cfg, err := parseValidProjectConfig(bounds.cfg, configJSON)
	if err != nil {
		return err
	}
	stored, err := ParseProjectConfig(current)
	if err != nil {
		stored = ProjectConfig{}
	}
	if err := cfg.validateAgainst(bounds, stored); err != nil {
		return err
	}
	return cfg.validateLockout(bounds, stored)
}

// proofsKeptPath is the setting that says how long a project keeps its ended
// proofs.
const proofsKeptPath = "ways.times.proof_kept_seconds"

// validateLockout refuses a lockout longer than the project keeps its proofs,
// where the write changes either of the two against stored. Failed tries are
// counted from the proofs that are kept, so a longer lockout would end when
// they are deleted. Two values stored before and left as they are stop nothing.
func (c ProjectConfig) validateLockout(bounds HostBounds, stored ProjectConfig) error {
	lockout, kept := c.lockoutSeconds(bounds), c.Ways.Times.ProofKeptSeconds
	if lockout == stored.lockoutSeconds(bounds) && kept == stored.Ways.Times.ProofKeptSeconds {
		return nil
	}
	if lockout > kept {
		return fmt.Errorf("%w: %s (%d) must not be above %s (%d): failed tries are counted from the proofs that are kept",
			ErrInvalidArgument, config.PolicyLockoutSeconds, lockout, proofsKeptPath, kept)
	}
	return nil
}

// lockoutSeconds is how long a locked account stays locked under this config. A
// config that names no source for its login settings is read as one on the
// server's: which project it belongs to is not known here, and the host's own
// projects run on the server's values.
func (c ProjectConfig) lockoutSeconds(bounds HostBounds) int64 {
	sections := c.policySections()
	if sections.login.Source == "" {
		sections.login.Source = IntegrationSourceHostDefault
	}
	return int64(AuthPolicy{cfg: bounds.config(), sections: &sections}.LoginLockout() / time.Second)
}

func parseValidProjectConfig(host *config.Config, configJSON string) (ProjectConfig, error) {
	if err := refuseAmbiguousKeys(configJSON); err != nil {
		return ProjectConfig{}, err
	}
	cfg, err := ParseProjectConfig(configJSON)
	if err != nil {
		return ProjectConfig{}, fmt.Errorf("%w: %s", ErrInvalidArgument, err.Error())
	}
	if _, err := cfg.CORS.Allowlist(); err != nil {
		return ProjectConfig{}, fmt.Errorf("%w: %s", ErrInvalidArgument, err.Error())
	}
	if err := cfg.validatePolicy(host); err != nil {
		return ProjectConfig{}, err
	}
	return cfg, nil
}

// replacementConfig is the config stored when configJSON replaces current: the
// caller's config, validated, with the stored secrets it leaves out kept. The
// caller's config spells no key two ways and carries no project secret, which
// only the secret RPCs set or clear, and each of those is audited
// (refuseAmbiguousKeys, refuseProjectSecretsIn). A secret whose object the
// config removes is kept with it, and keepConfigSecrets and
// restoreProjectSecrets leave the stored ciphertext as the only one. The
// project's address keys are kept the same way (keepAddressKeys).
func replacementConfig(host *config.Config, current, configJSON string) (string, error) {
	if err := refuseAmbiguousKeys(configJSON); err != nil {
		return "", err
	}
	written, err := decodeJSONObject(configJSON)
	if err != nil {
		return "", fmt.Errorf("%w: config_json: %s", ErrInvalidArgument, err.Error())
	}
	if err := refuseProjectSecretsIn(written); err != nil {
		return "", err
	}
	if err := refuseAddressKeysIn(written); err != nil {
		return "", err
	}
	next, err := keepConfigSecrets(current, configJSON)
	if err != nil {
		return "", err
	}
	if next, err = restoreProjectSecrets(current, next); err != nil {
		return "", err
	}
	if next, err = keepAddressKeys(current, next); err != nil {
		return "", err
	}
	if err := validateProjectConfigJSON(host, next); err != nil {
		return "", err
	}
	if err := refuseBoundSecretChanges(current, next); err != nil {
		return "", err
	}
	return next, nil
}

// UpsertProjectConfig REPLACES a project's config_json blob and returns the
// stored (normalised) value, without its secrets, with its new version. A
// secret value the stored config holds and configJSON leaves out is kept
// where configJSON still has the object it sits in (keepConfigSecrets), so a
// config read with GetProjectConfig, which never returns secrets, can be
// written back unchanged. The blob must be a valid
// JSON object — it is validated by decoding it through ParseProjectConfig so a
// malformed config is rejected (ErrInvalidArgument) before it is persisted,
// never silently stored. Each oauth.hosts key it adds must also be one
// AdminSetProjectOAuthHostClient would store; a key already stored is written
// back as it is (checkNewHostKeys). A platform admin's change to the staff
// project that would end their own sign-in to it is refused
// (refuseStaffLockout). The mutation emits an audit event. project_id is
// required; an unknown project surfaces ErrNotFound from the store.
//
// expectedVersion, when set, is the config version the caller read the config
// at: the write is then one compare-and-swap, ErrProjectConfigConflict once
// any other write has moved the version. Unset, the write replaces whatever
// is stored, retrying past concurrent writers.
func (s *ControlPlaneAdminService) UpsertProjectConfig(ctx context.Context, projectID, configJSON string, expectedVersion *int64) (stored string, version int64, err error) {
	op, err := s.authorize(ctx)
	if err != nil {
		return "", 0, err
	}
	ctx = op.bind(ctx)
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return "", 0, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	if _, err := decodeJSONObject(configJSON); err != nil {
		return "", 0, fmt.Errorf("%w: config_json: %s", ErrInvalidArgument, err.Error())
	}
	// The written config is the caller's with the stored secrets it left out
	// kept (replacementConfig), so the checks run on what will be stored.
	var moved map[string]any
	replace := func(current string) (string, error) {
		next, err := replacementConfig(s.serverConfig, current, configJSON)
		if err != nil {
			return "", err
		}
		if err := checkPasskeyWrite(ctx, s.projects, s.serverConfig, projectID, current, next); err != nil {
			return "", err
		}
		if err := validateProjectConfigWithin(current, next, NewHostBounds(s.serverConfig)); err != nil {
			return "", err
		}
		if projectID == s.staff.ProjectID {
			parsed, err := ParseProjectConfig(next)
			if err != nil {
				return "", fmt.Errorf("%w: %s", ErrInvalidArgument, err.Error())
			}
			if err := s.refuseStaffLockout(ctx, op, parsed); err != nil {
				return "", err
			}
		}
		if err := checkNewHostKeys(current, next); err != nil {
			return "", err
		}
		if moved, err = linkBaseMoved(projectID, current, next); err != nil {
			return "", fmt.Errorf("%w: %s", ErrInvalidArgument, err.Error())
		}
		return next, nil
	}
	// A whole-blob replace still routes through the optimistic-concurrency helper
	// so it is serialized against concurrent config mutators (e.g. an in-flight
	// OAuth-provider write) rather than blindly clobbering under a lost update.
	if expectedVersion != nil {
		stored, version, err = s.mutateProjectConfigOnce(ctx, projectID, expectedVersion, replace)
	} else {
		stored, version, err = s.mutateProjectConfig(ctx, projectID, replace)
	}
	if err != nil {
		return "", 0, err
	}
	s.audit.Log(ctx, audit.EventProjectConfigUpdated, audit.WithSuccess(true), audit.WithDetails(map[string]any{
		"project_id": projectID,
	}))
	auditLinkBaseMoved(ctx, s.audit, projectID, moved)
	stored, err = redactConfigSecrets(stored)
	if err != nil {
		return "", 0, err
	}
	return stored, version, nil
}

// GetProjectConfig returns a project's stored config_json ("{}" when unset)
// without the value of any secret setting (redactConfigSecrets), and its
// config version, the value UpsertProjectConfig compares.
// project_id is required; an unknown project surfaces ErrNotFound.
func (s *ControlPlaneAdminService) GetProjectConfig(ctx context.Context, projectID string) (configJSON string, version int64, err error) {
	op, err := s.authorize(ctx)
	if err != nil {
		return "", 0, err
	}
	ctx = op.bind(ctx)
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return "", 0, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	stored, version, err := s.projects.GetProjectConfig(ctx, projectID)
	if err != nil {
		return "", 0, err
	}
	redacted, err := redactConfigSecrets(stored)
	if err != nil {
		return "", 0, err
	}
	return redacted, version, nil
}
