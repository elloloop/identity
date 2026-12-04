package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/passwords"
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

// maxSessionTimeoutSeconds bounds the idle/absolute session timeouts an
// operator may author. The enforcement path converts these to epoch-ms by
// multiplying by msPerSecond (1000); a value near math.MaxInt64 would overflow
// int64 on that multiply and wrap negative, silently disabling the timeout.
// 100 years is far longer than any real session lifetime yet comfortably below
// math.MaxInt64/1000 (~2.9e8 years), so the *1000 conversion can never
// overflow.
const maxSessionTimeoutSeconds = 100 * 365 * 24 * 60 * 60

// This file adds the operator-authored write/read surface for the two pieces
// of governance state the login path already ENFORCES but nothing could
// author: a tenant's LoginPolicy (allowed methods / SSO-required /
// require-2FA) and a project's config_json blob. Both are secret-gated
// platform-operator operations, like the rest of ControlPlaneAdminService,
// and emit an audit event on every mutation so a policy change is visible in
// the trail. They are postgres-only: a build with no governance plane wires a
// nil policies store, which makes the LoginPolicy methods return
// ErrUnimplemented (mirroring the nil-projects → Unimplemented behaviour).

// normalizeAllowedMethods validates the comma-separated AllowedMethods list,
// rejecting any unknown token and returning the canonical (trimmed,
// deduplicated, lower-cased) list. An empty list is valid and means "no
// restriction" — the login path then falls back to its safe default rather
// than locking the tenant out.
func normalizeAllowedMethods(allowed string) (string, error) {
	if strings.TrimSpace(allowed) == "" {
		return "", nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0)
	for _, raw := range strings.Split(allowed, ",") {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			continue
		}
		if !slices.Contains(loginMethods, tok) {
			return "", fmt.Errorf("%w: unknown login method %q", ErrInvalidArgument, tok)
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return strings.Join(out, ","), nil
}

// UpsertLoginPolicy authors (inserts or replaces) the LoginPolicy the login
// path enforces for a tenant within a project while it governs sign-in
// (governsSignIn). project_id and tenant_id are required; AllowedMethods is
// validated against the known method tokens. The mutation emits an audit
// event. When this build has no governance plane (nil policies store) it
// returns ErrUnimplemented.
func (s *ControlPlaneAdminService) UpsertLoginPolicy(ctx context.Context, caller OperatorCredentials, p *LoginPolicy) (*LoginPolicy, error) {
	op, err := s.authorize(ctx, caller, operatorWrite)
	if err != nil {
		return nil, err
	}
	ctx = op.bind(ctx)
	if s.policies == nil {
		return nil, ErrUnimplemented
	}
	if p == nil {
		return nil, fmt.Errorf("%w: missing policy", ErrInvalidArgument)
	}
	projectID, tenantID, err := requireTenantRef(p.ProjectID, p.TenantID)
	if err != nil {
		return nil, err
	}
	allowed, err := normalizeAllowedMethods(p.AllowedMethods)
	if err != nil {
		return nil, err
	}
	if p.PasswordMinLength < 0 || p.SessionIdleTimeoutSeconds < 0 || p.SessionAbsoluteTimeoutSeconds < 0 {
		return nil, fmt.Errorf("%w: password/session governance values must be non-negative", ErrInvalidArgument)
	}
	// A minimum above bcrypt's max byte length would make every password both
	// too short (vs the floor) and too long (vs the bcrypt cap) at once,
	// locking the tenant out of all password signups/resets. Reject it so the
	// operator learns immediately rather than silently breaking the tenant.
	if p.PasswordMinLength > passwords.MaxPasswordLength {
		return nil, fmt.Errorf("%w: password_min_length must not exceed %d (bcrypt's maximum)", ErrInvalidArgument, passwords.MaxPasswordLength)
	}
	// Bound the timeouts so the seconds→ms (*1000) conversion in the
	// enforcement path can never overflow int64 and wrap negative.
	if p.SessionIdleTimeoutSeconds > maxSessionTimeoutSeconds || p.SessionAbsoluteTimeoutSeconds > maxSessionTimeoutSeconds {
		return nil, fmt.Errorf("%w: session timeout seconds must not exceed %d", ErrInvalidArgument, maxSessionTimeoutSeconds)
	}
	if err := validateCallingCodes("phone_calling_codes", p.PhoneCallingCodes); err != nil {
		return nil, err
	}
	if len(p.PhoneCallingCodes) > 0 && !p.RequireVerifiedPhone {
		return nil, fmt.Errorf("%w: phone_calling_codes needs require_verified_phone", ErrInvalidArgument)
	}
	policy := &LoginPolicy{
		ProjectID:                     projectID,
		TenantID:                      tenantID,
		AllowedMethods:                allowed,
		SSORequired:                   p.SSORequired,
		SSOConnectionJSON:             strings.TrimSpace(p.SSOConnectionJSON),
		Require2FA:                    p.Require2FA,
		PasswordMinLength:             p.PasswordMinLength,
		SessionIdleTimeoutSeconds:     p.SessionIdleTimeoutSeconds,
		SessionAbsoluteTimeoutSeconds: p.SessionAbsoluteTimeoutSeconds,
		RequireVerifiedPhone:          p.RequireVerifiedPhone,
		PhoneCallingCodes:             p.PhoneCallingCodes,
	}
	if _, err := s.policies.UpsertLoginPolicy(ctx, policy); err != nil {
		return nil, err
	}
	s.audit.Log(ctx, audit.EventLoginPolicyUpserted, audit.WithSuccess(true), audit.WithDetails(map[string]any{
		"project_id":                 projectID,
		"tenant_id":                  tenantID,
		"allowed_methods":            allowed,
		"sso_required":               policy.SSORequired,
		"require_2fa":                policy.Require2FA,
		"password_min_length":        policy.PasswordMinLength,
		"session_idle_timeout_s":     policy.SessionIdleTimeoutSeconds,
		"session_absolute_timeout_s": policy.SessionAbsoluteTimeoutSeconds,
		"require_verified_phone":     policy.RequireVerifiedPhone,
		"phone_calling_codes":        policy.PhoneCallingCodes,
	}))
	return policy, nil
}

// GetLoginPolicy returns the LoginPolicy for (projectID, tenantID), or
// (nil, nil) when none is set. project_id and tenant_id are required. caller
// presents the admin secret or a tenant_operator credential of the project.
func (s *ControlPlaneAdminService) GetLoginPolicy(ctx context.Context, caller OperatorCredentials, projectID, tenantID string) (*LoginPolicy, error) {
	if _, err := s.authorizeTenantOperator(ctx, caller, projectID, operatorRead); err != nil {
		return nil, err
	}
	if s.policies == nil {
		return nil, ErrUnimplemented
	}
	projectID, tenantID, err := requireTenantRef(projectID, tenantID)
	if err != nil {
		return nil, err
	}
	return s.policies.GetLoginPolicy(ctx, projectID, tenantID)
}

// DeleteLoginPolicy clears a tenant's LoginPolicy, reverting the login
// path to its safe default for that tenant. It is idempotent (deleting an
// absent policy is a no-op) and emits an audit event.
func (s *ControlPlaneAdminService) DeleteLoginPolicy(ctx context.Context, caller OperatorCredentials, projectID, tenantID string) error {
	op, err := s.authorize(ctx, caller, operatorWrite)
	if err != nil {
		return err
	}
	ctx = op.bind(ctx)
	if s.policies == nil {
		return ErrUnimplemented
	}
	projectID, tenantID, err = requireTenantRef(projectID, tenantID)
	if err != nil {
		return err
	}
	if err := s.policies.DeleteLoginPolicy(ctx, projectID, tenantID); err != nil {
		return err
	}
	s.audit.Log(ctx, audit.EventLoginPolicyDeleted, audit.WithSuccess(true), audit.WithDetails(map[string]any{
		"project_id": projectID,
		"tenant_id":  tenantID,
	}))
	return nil
}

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
// project that chose within the old one.
func validateProjectConfigWithin(current, configJSON string, bounds HostBounds) error {
	cfg, err := parseValidProjectConfig(bounds.cfg, configJSON)
	if err != nil {
		return err
	}
	stored, err := ParseProjectConfig(current)
	if err != nil {
		stored = ProjectConfig{}
	}
	return cfg.validateAgainst(bounds, stored)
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
// restoreProjectSecrets leave the stored ciphertext as the only one.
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
	next, err := keepConfigSecrets(current, configJSON)
	if err != nil {
		return "", err
	}
	if next, err = restoreProjectSecrets(current, next); err != nil {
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
func (s *ControlPlaneAdminService) UpsertProjectConfig(ctx context.Context, caller OperatorCredentials, projectID, configJSON string, expectedVersion *int64) (stored string, version int64, err error) {
	op, err := s.authorize(ctx, caller, operatorWrite)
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
	var movedBases []LinkBaseChange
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
		if op.isPlatformAdmin() && projectID == s.staff.ProjectID {
			parsed, err := ParseProjectConfig(next)
			if err != nil {
				return "", fmt.Errorf("%w: %s", ErrInvalidArgument, err.Error())
			}
			if err := s.refuseStaffLockout(ctx, op, projectID, parsed); err != nil {
				return "", err
			}
		}
		if err := checkNewHostKeys(current, next); err != nil {
			return "", err
		}
		if err := checkNewEmailFromDomains(ctx, s.projects, projectID, current, next); err != nil {
			return "", err
		}
		if movedBases, err = changedLinkBases(current, next); err != nil {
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
	auditLinkBaseChange(ctx, s.audit, projectID, movedBases)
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
func (s *ControlPlaneAdminService) GetProjectConfig(ctx context.Context, caller OperatorCredentials, projectID string) (configJSON string, version int64, err error) {
	op, err := s.authorize(ctx, caller, operatorRead)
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
