package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/observability"

	"github.com/elloloop/identity/internal/graph"
	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/passwords"
)

// ChangePassword changes the user's password after verifying the
// current password. On success every one of the user's sessions is
// revoked (their refresh tokens are deleted), forcing re-authentication
// on all devices — the documented credential-change behavior.
//
// The caller's own session is included: the user re-signs in with their
// new password. The session revoke is best-effort — the password is
// already committed when it runs, so a revoke failure is logged rather
// than failing the RPC. A session a recovery hold binds is refused
// (RecoveryHoldError).
func (s *ProfileService) ChangePassword(ctx context.Context, userID string, signIn SessionSignIn, currentPassword, newPassword string) error {
	if currentPassword == "" || newPassword == "" {
		return errors.New("both current and new password are required")
	}
	if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
		return err
	}

	userNode, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), actorStr(userID), typeUser, userID)
	if err != nil {
		return fmt.Errorf("fetch user: %w", err)
	}
	if userNode == nil {
		return errors.New("user not found")
	}
	caller := userFromNode(userNode)
	if caller.IsNonHumanIdentity() {
		return ErrNonHumanIdentityCredential
	}
	if err := fenceManagedSession(ctx, s.repo(ctx), s.logger, caller, signIn, "change_password"); err != nil {
		return err
	}
	if err := s.standing.refuse(ctx, s.projectID(ctx), caller, "change_password"); err != nil {
		return err
	}

	ctx, err = projectPolicyContext(ctx, s.serverConfig, s.activeProjects, s.projectID(ctx), s.logger)
	if err != nil {
		return err
	}
	// Enforce the owning tenant's password policy (an org may tighten the
	// global minimum length) for the account's own email domain — the same
	// resolution signup/reset/passwordless use — so a member of a governed
	// tenant cannot set a password weaker than their org allows.
	if err := s.governance.validatePasswordStrength(
		ctx, s.projectID(ctx), s.logger, pstr(userNode.Payload, ufEmail), newPassword,
		resolveAuthPolicy(s.serverConfig, ProjectScopeFromContext(ctx)).PasswordMinLength(),
	); err != nil {
		return err
	}

	pwHash := pstr(userNode.Payload, ufPasswordHash)
	if pwHash == "" {
		return ErrNoPasswordSet
	}
	if !passwords.Verify(currentPassword, pwHash) {
		return errors.New("current password is incorrect")
	}

	newHash, err := passwords.Hash(newPassword)
	if err != nil {
		return fmt.Errorf("hash new password: %w", err)
	}

	op := graph.Operation{
		Type: graph.OpUpdateNode, TypeID: typeUser, NodeID: userID,
		Patch: map[string]any{ufPasswordHash: newHash, ufPasswordChangeRequired: false, ufUpdatedAt: s.nowMs()},
	}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), actorStr(userID), []graph.Operation{op}); err != nil {
		return fmt.Errorf("update password: %w", err)
	}

	// A credential change must force re-authentication on every device.
	// The password is already committed, so a revoke failure is logged
	// (stale sessions live until their natural expiry) rather than failing
	// the RPC after a successful password change.
	revoked, err := s.revokeAllUserSessions(ctx, userID)
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("change_password_session_revoke_failed",
			zap.String("user_id", userID), zap.Error(err))
	}

	s.audit.Log(
		ctx, audit.EventPasswordChanged,
		audit.WithActor(userID), audit.WithTarget(userID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"sessions_revoked": revoked}),
	)
	return nil
}

// AuditEventFilter narrows ListAuditEvents: each field left empty or zero
// does not filter.
type AuditEventFilter struct {
	ActorUserID  string
	TargetUserID string
	EventType    string
	// StartMs and EndMs bound the event's time, inclusive.
	StartMs, EndMs int64
}

// ListAuditEvents queries audit events for callerID, who must be an admin.
func (s *ProfileService) ListAuditEvents(
	ctx context.Context, callerID string, f AuditEventFilter, cursor string, limit int,
) ([]*AuditEvent, string, error) {
	startTime, endTime := f.StartMs, f.EndMs
	// Admin check.
	node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), actorStr(callerID), typeUser, callerID)
	if err != nil {
		return nil, "", fmt.Errorf("fetch actor: %w", err)
	}
	if node == nil {
		return nil, "", errors.New("actor user not found")
	}
	if !strings.EqualFold(effectiveRole(ctx, userFromNode(node)), RoleAdmin) {
		return nil, "", errors.New("admin role required")
	}

	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	// Build filter from parameters.
	filter := map[string]any{}
	if f.ActorUserID != "" {
		filter[afActorUserID] = f.ActorUserID
	}
	if f.TargetUserID != "" {
		filter[afTargetUserID] = f.TargetUserID
	}
	if f.EventType != "" {
		filter[afEventType] = f.EventType
	}

	nodes, err := s.db(ctx).QueryNodes(ctx, s.projectID(ctx), tenantAdminActor, typeAuditEvent, filter)
	if err != nil {
		return nil, "", fmt.Errorf("list audit events: %w", err)
	}

	// Apply time-range filters in memory.
	var filtered []*graph.Node
	for _, n := range nodes {
		created := pi64(n.Payload, afCreatedAt)
		if startTime > 0 && created < startTime {
			continue
		}
		if endTime > 0 && created > endTime {
			continue
		}
		filtered = append(filtered, n)
	}

	page, nextCursor, err := pageByOffset(filtered, cursor, limit)
	if err != nil {
		return nil, "", err
	}

	events := make([]*AuditEvent, 0, len(page))
	for _, n := range page {
		events = append(events, auditEventFromNode(n))
	}
	return events, nextCursor, nil
}

func auditEventFromNode(n *graph.Node) *AuditEvent {
	if n == nil {
		return nil
	}
	p := n.Payload
	var details map[string]any
	detailsStr := pstr(p, afDetails)
	if detailsStr != "" && detailsStr != "{}" {
		_ = json.Unmarshal([]byte(detailsStr), &details)
	}
	if details == nil {
		details = map[string]any{}
	}
	return &AuditEvent{
		ID:           n.NodeID,
		EventType:    pstr(p, afEventType),
		ActorUserID:  pstr(p, afActorUserID),
		TargetUserID: pstr(p, afTargetUserID),
		IPAddress:    pstr(p, afIPAddress),
		UserAgent:    pstr(p, afUserAgent),
		Success:      pbool(p, afSuccess),
		Details:      details,
		CreatedAt:    pi64(p, afCreatedAt),
		TraceID:      pstr(p, afTraceID),
		RequestID:    pstr(p, afRequestID),
	}
}
