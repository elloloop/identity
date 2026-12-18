package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/graph"
	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/passwords"
)

// ProfileService implements self-service profile, session, passkey,
// password, and audit log operations.
type ProfileService struct {
	bootDB           DB
	defaultRepo      Repository
	defaultProjectID string
	audit            *audit.Logger
	logger           *zap.Logger
	// minorData drops non-essential PII (avatar URL) from a CHILD-band
	// account's profile updates (COPPA data-minimization). Zero-value is a
	// safe no-op, so a caller that omits WithMinorDataMinimizer is unchanged.
	minorData MinorDataMinimizer
	// governance, when set (postgres driver only), is the read-side bundle the
	// per-tenant password policy resolves through, so ChangePassword enforces
	// the same tightened complexity rules the login path does. Nil for drivers
	// without a governance plane, in which case the global baseline applies.
	governance *LoginGovernance
	// serverConfig supplies the host's bounds and defaults for the project's
	// own password policy. Nil leaves the compiled minimum.
	serverConfig *config.Config
	// activeProjects reads the stored policy of the project a request the
	// transport pinned to the default project belongs to. Nil for drivers
	// without a control plane.
	activeProjects ActiveProjectStore

	// hostBounds is what the host lets a project choose for how long it
	// keeps what it holds about its people (WithHostBounds): the self-service
	// deletion grace window DeleteMyAccount schedules the purge after, and how
	// many of the caller's own audit events a data export includes. The zero
	// value holds the compiled defaults, so a misconfiguration can never
	// schedule an immediate purge or an unbounded audit scan.
	hostBounds HostBounds

	// standing judges a managed caller's standing in its tenant
	// (WithManagedStanding); its zero value refuses every managed account.
	standing managedStanding

	nowFunc func() time.Time // overridable for testing
}

// WithManagedStanding wires the readers that judge a managed account's
// standing in its tenant, and returns the service for chaining.
func (s *ProfileService) WithManagedStanding(memberships ManagedMembershipReader, tenants ManagedTenantStatusReader) *ProfileService {
	s.standing = managedStanding{memberships: memberships, tenants: tenants, logger: s.logger}
	return s
}

// NewProfileService creates a ProfileService.
//
// The repo argument may be nil — in that case only the DB-backed paths
// work (Sessions, AuditEvents). Profile/password operations need repo
// to be set; nil triggers ErrServiceUnavailable at call time, the same
// shape the no-persistence stub takes.
func NewProfileService(repo Repository, db DB, projectID string, auditLog *audit.Logger, logger *zap.Logger) *ProfileService {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &ProfileService{
		bootDB:           db,
		defaultRepo:      repo,
		defaultProjectID: projectID,
		audit:            auditLog,
		logger:           logger,
		nowFunc:          time.Now,
	}
}

func (s *ProfileService) nowMs() int64 { return s.nowFunc().UnixMilli() }

// WithMinorDataMinimizer wires COPPA data-minimization: when active, a
// CHILD-band account's profile updates drop non-essential PII (avatar URL).
// Returns the service for chaining. Off by default (zero-value is a no-op).
func (s *ProfileService) WithMinorDataMinimizer(m MinorDataMinimizer) *ProfileService {
	s.minorData = m
	return s
}

// WithServerConfig wires the server's configuration, which the project's
// password policy resolves against (AuthService reads the same).
func (s *ProfileService) WithServerConfig(cfg *config.Config) *ProfileService {
	s.serverConfig = cfg
	return s
}

// WithActiveProjects wires authoritative project policy, which a request
// pinned to the default project reads its password policy from.
func (s *ProfileService) WithActiveProjects(projects ActiveProjectStore) *ProfileService {
	s.activeProjects = projects
	return s
}

// WithLoginGovernance wires the optional login-governance bundle so
// ChangePassword enforces the owning tenant's password policy (mirrors
// AuthService.WithLoginGovernance). A nil bundle keeps the global baseline.
func (s *ProfileService) WithLoginGovernance(g *LoginGovernance) *ProfileService {
	s.governance = g
	return s
}

// repo returns the Repository bound to the request's project (ADR-0002),
// falling back to the boot-default project when no scope is present.
func (s *ProfileService) repo(ctx context.Context) Repository {
	return scopedRepository(ctx, s.defaultRepo, s.defaultProjectID)
}

// projectID returns the storage shard (project) the request operates under:
// the per-request ProjectScope when present, else the boot default. It is
// the partition argument the graph DB transport keys on (the postgres DB
// ignores it and filters on its WithProject-bound project instead).
func (s *ProfileService) projectID(ctx context.Context) string {
	return requestProjectID(ctx, s.defaultProjectID)
}

// db returns the DB bound to the request's project.
func (s *ProfileService) db(ctx context.Context) DB {
	return scopedDB(ctx, s.bootDB, s.defaultProjectID)
}

// UpdateProfile updates the authenticated user's name and/or avatar.
// Routes through the Repository interface (which every backend
// implements fully) rather than the low-level DB.GetNode/ExecuteAtomic
// pair (which the memory backend stubs out as ErrServiceUnavailable).
func (s *ProfileService) UpdateProfile(ctx context.Context, userID, name, avatarURL string) (*User, error) {
	if userID == "" {
		return nil, errors.New("user_id is required")
	}

	repo := s.repo(ctx)
	if repo == nil {
		return nil, ErrServiceUnavailable
	}

	user, err := repo.GetUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("fetch user: %w", err)
	}
	if user == nil {
		return nil, errors.New("user not found")
	}
	if user.IsNonHumanIdentity() {
		return nil, ErrNonHumanIdentityCredential
	}

	// Repository.UpdateUser takes field-name keys (matching the canonical
	// Repository.UpdateUser pattern used by AuthService for OAuth upserts
	// and invitation redemption — every backend implements those keys).
	// COPPA data-minimization: an avatar URL is non-essential PII the server
	// refuses to collect/persist for a CHILD-band account. Silently drop it
	// (the rest of the update still applies) when minimization is active.
	// Adults/teens and minimization-off deployments are unaffected.
	minimizeChild := s.minorData.BlocksChildFor(ctx, user)

	patch := map[string]any{"updated_at": s.nowMs()}
	n, err := NormalizeHumanName("name", name)
	if err != nil {
		return nil, err
	}
	if n != "" {
		patch["name"] = n
	}
	if a := strings.TrimSpace(avatarURL); a != "" {
		if minimizeChild {
			observability.LoggerFor(ctx, s.logger).Info("profile_avatar_dropped_minor", zap.String("user_id", userID))
		} else {
			patch["avatar_url"] = a
		}
	}

	if err := repo.UpdateUser(ctx, userID, patch); err != nil {
		return nil, fmt.Errorf("update profile: %w", err)
	}

	updated, err := repo.GetUser(ctx, userID)
	if err != nil || updated == nil {
		// Fallback: apply patch on the pre-update snapshot so callers
		// still see their submitted values even if the re-fetch races.
		if n != "" {
			user.Name = n
		}
		if a := strings.TrimSpace(avatarURL); a != "" && !minimizeChild {
			user.AvatarURL = a
		}
		return user, nil
	}
	return updated, nil
}

// ListMySessions returns all active sessions for the user.
func (s *ProfileService) ListMySessions(ctx context.Context, userID string) ([]*Session, error) {
	if userID == "" {
		return nil, errors.New("user_id is required")
	}
	identity, ok, err := selfNonHumanIdentity(ctx, s.repo(ctx), userID)
	if err != nil {
		return nil, err
	}
	if ok {
		return s.listOwnNonHumanIdentitySessions(ctx, identity, "")
	}

	nodes, err := s.db(ctx).QueryNodes(ctx, s.projectID(ctx), tenantAdminActor, typeRefreshToken,
		map[string]any{rfUserID: userID})
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}

	now := s.nowMs()
	sessions := make([]*Session, 0, len(nodes))
	for _, n := range nodes {
		sess := sessionFromNode(n)
		if sess.ExpiresAt > now {
			sessions = append(sessions, sess)
		}
	}
	return sessions, nil
}

// RevokeSession revokes a specific session. The session must belong
// to the calling user. During a recovery hold a session that may have been
// opened by a recovery email may revoke only itself (RecoveryHoldError
// otherwise), which it can name only under GATEWAY_REVOCATION_MODE=session,
// where its token carries its id; Logout ends it in either mode.
func (s *ProfileService) RevokeSession(ctx context.Context, userID string, signIn SessionSignIn, sessionID string) error {
	if sessionID == "" {
		return errors.New("session_id is required")
	}
	identity, ok, err := selfNonHumanIdentity(ctx, s.repo(ctx), userID)
	if err != nil {
		return err
	}
	if ok {
		ended, err := s.revokeOwnNonHumanIdentitySessions(ctx, identity, sessionID)
		if err == nil && ended == 0 {
			return fmt.Errorf("%w: session not found", ErrNotFound)
		}
		return err
	}

	node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), tenantAdminActor, typeRefreshToken, sessionID)
	if err != nil {
		return fmt.Errorf("fetch session: %w", err)
	}
	if node == nil {
		return fmt.Errorf("%w: session not found", ErrNotFound)
	}
	if pstr(node.Payload, rfUserID) != userID {
		return fmt.Errorf("%w: session not found", ErrNotFound)
	}
	if signIn.SessionID == "" || pstr(node.Payload, rfSID) != signIn.SessionID {
		if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
			return err
		}
	}

	op := graph.Operation{Type: graph.OpDeleteNode, TypeID: typeRefreshToken, NodeID: sessionID}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), tenantAdminActor, []graph.Operation{op}); err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}

	s.audit.Log(
		ctx, audit.EventSessionRevoked,
		audit.WithActor(userID), audit.WithTarget(userID),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"session_id": sessionID}),
	)
	return nil
}

// RevokeAllSessions revokes every session for the user. Requires
// password confirmation. Refused (RecoveryHoldError) to a session a recovery
// hold binds, which may end only itself.
func (s *ProfileService) RevokeAllSessions(ctx context.Context, userID string, signIn SessionSignIn, password string) (int, error) {
	if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
		return 0, err
	}
	userNode, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), actorStr(userID), typeUser, userID)
	if err != nil {
		return 0, fmt.Errorf("fetch user: %w", err)
	}
	if userNode == nil {
		return 0, errors.New("user not found")
	}
	// A non-human identity has no password to confirm with; ending its own
	// sessions gives nobody anything.
	if caller := userFromNode(userNode); caller.IsNonHumanIdentity() {
		return s.revokeOwnNonHumanIdentitySessions(ctx, caller, "")
	}
	if password == "" {
		return 0, errors.New("password confirmation required")
	}
	pwHash := pstr(userNode.Payload, ufPasswordHash)
	if pwHash == "" || !passwords.Verify(password, pwHash) {
		return 0, errors.New("invalid password")
	}

	count, err := s.revokeAllUserSessions(ctx, userID)
	if err != nil {
		return 0, err
	}

	s.audit.Log(
		ctx, audit.EventSessionRevoked,
		audit.WithActor(userID), audit.WithTarget(userID),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"scope": "all", "revoked_count": count}),
	)
	return count, nil
}

// revokeAllUserSessions deletes every refresh-token (session) node owned
// by userID via the graph DB — the same store ListMySessions/RevokeSession
// read and write — and returns the number revoked. Best-effort per
// session: a failed delete is logged and skipped so one bad row does not
// strand the rest. Shared by RevokeAllSessions (explicit sign-out) and
// ChangePassword (credential change forces re-auth everywhere). The
// caller is responsible for any access-control/audit concerns; this
// helper only performs the revocation.
func (s *ProfileService) revokeAllUserSessions(ctx context.Context, userID string) (int, error) {
	nodes, err := s.db(ctx).QueryNodes(ctx, s.projectID(ctx), tenantAdminActor, typeRefreshToken,
		map[string]any{rfUserID: userID})
	if err != nil {
		return 0, fmt.Errorf("list sessions: %w", err)
	}

	count := 0
	for _, n := range nodes {
		op := graph.Operation{Type: graph.OpDeleteNode, TypeID: typeRefreshToken, NodeID: n.NodeID}
		if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), tenantAdminActor, []graph.Operation{op}); err != nil {
			observability.LoggerFor(ctx, s.logger).Warn("revoke_session_delete_failed", zap.String("session_id", n.NodeID))
			continue
		}
		count++
	}
	return count, nil
}

// ListMyPasskeys returns all passkey credentials for the user.
func (s *ProfileService) ListMyPasskeys(ctx context.Context, userID string) ([]*PasskeyInfo, error) {
	if userID == "" {
		return nil, errors.New("user_id is required")
	}

	credentials, err := s.repo(ctx).ListPasskeyCredentials(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}

	passkeys := make([]*PasskeyInfo, 0, len(credentials))
	for _, credential := range credentials {
		passkeys = append(passkeys, passkeyInfoFromCredential(credential))
	}
	return passkeys, nil
}

// DeletePasskey deletes a passkey belonging to the user. Refused
// (RecoveryHoldError) to a session a recovery hold binds: it would take a way
// in from the owner.
func (s *ProfileService) DeletePasskey(ctx context.Context, userID string, signIn SessionSignIn, credentialID string) error {
	if credentialID == "" {
		return errors.New("credential_id is required")
	}
	if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
		return err
	}

	// Find the passkey by credential_id.
	nodes, err := s.db(ctx).QueryNodes(ctx, s.projectID(ctx), actorStr(userID), typePasskeyCredCred,
		map[string]any{pkfCredentialID: credentialID})
	if err != nil {
		return fmt.Errorf("find passkey: %w", err)
	}
	// Another account's passkey reads exactly as one that does not exist,
	// so the answer says nothing about whose a credential is.
	if len(nodes) == 0 || pstr(nodes[0].Payload, pkfUserID) != userID {
		return fmt.Errorf("%w: passkey not found", ErrNotFound)
	}
	cred := nodes[0]

	op := graph.Operation{Type: graph.OpDeleteNode, TypeID: typePasskeyCredCred, NodeID: cred.NodeID}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), actorStr(userID), []graph.Operation{op}); err != nil {
		return fmt.Errorf("delete passkey: %w", err)
	}

	s.audit.Log(
		ctx, audit.EventPasskeyRemoved,
		audit.WithActor(userID),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"credential_id": credentialID}),
	)
	return nil
}
