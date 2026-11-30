package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/graph"
	"github.com/elloloop/identity/pkg/audit"
)

// SetUserQuota updates the storage quota for a user.
func (s *AdminService) SetUserQuota(ctx context.Context, actorID, targetUserID string, quotaBytes int64) error {
	if _, err := s.requireAdmin(ctx, actorID); err != nil {
		return err
	}
	if targetUserID == "" {
		return errors.New("user_id is required")
	}
	if quotaBytes < 0 {
		return errors.New("quota_bytes must be non-negative")
	}

	node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), actorStr(targetUserID), typeUser, targetUserID)
	if err != nil {
		return fmt.Errorf("fetch user: %w", err)
	}
	if node == nil {
		return errors.New("user not found")
	}

	op := graph.Operation{
		Type: graph.OpUpdateNode, TypeID: typeUser, NodeID: targetUserID,
		Patch: map[string]any{ufQuotaBytes: quotaBytes, ufUpdatedAt: nowMs()},
	}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), actorStr(actorID), []graph.Operation{op}); err != nil {
		return fmt.Errorf("set quota: %w", err)
	}
	return nil
}

// ListUsers returns a paginated list of users, optionally filtered by
// status and/or search substring. Agent accounts are left out unless
// includeAgents is set.
func (s *AdminService) ListUsers(
	ctx context.Context, actorID, statusFilter, search, cursor string, limit int, includeAgents bool,
) ([]*User, string, int, error) {
	if _, err := s.requireAdmin(ctx, actorID); err != nil {
		return nil, "", 0, err
	}
	kinds := accountsHumans
	if includeAgents {
		kinds = accountsAll
	}
	return s.listAccounts(ctx, statusFilter, search, cursor, limit, kinds)
}

// accountKinds is which of a project's accounts a listing includes.
type accountKinds int

const (
	// accountsHumans lists the people and leaves the non-human identities out.
	accountsHumans accountKinds = iota
	// accountsAll lists both.
	accountsAll
	// accountsNonHuman lists the non-human identities alone.
	accountsNonHuman
)

// includes reports whether a listing of these kinds includes u.
func (k accountKinds) includes(u *User) bool {
	switch k {
	case accountsAll:
		return true
	case accountsNonHuman:
		return u.IsAgent()
	}
	return !u.IsAgent()
}

// listAccounts is one page of the request's project's accounts of the given
// kinds, filtered by status and by a substring of the email, name or
// username, with the cursor of the next page and the number of accounts that
// match.
func (s *AdminService) listAccounts(
	ctx context.Context, statusFilter, search, cursor string, limit int, kinds accountKinds,
) ([]*User, string, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := 0
	if cursor != "" {
		if parsed, err := strconv.Atoi(cursor); err == nil {
			offset = parsed
		}
	}

	nodes, err := s.db(ctx).QueryNodes(ctx, s.projectID(ctx), tenantAdminActor, typeUser, nil)
	if err != nil {
		return nil, "", 0, fmt.Errorf("list users: %w", err)
	}

	searchLower := strings.TrimSpace(strings.ToLower(search))
	var filtered []*graph.Node
	for _, n := range nodes {
		u := userFromNode(n)
		if !kinds.includes(u) {
			continue
		}
		if statusFilter != "" && !strings.EqualFold(u.Status, statusFilter) {
			continue
		}
		if searchLower != "" {
			hay := strings.ToLower(u.Email + " " + u.Name + " " + u.Username)
			if !strings.Contains(hay, searchLower) {
				continue
			}
		}
		filtered = append(filtered, n)
	}

	totalCount := len(filtered)
	end := offset + limit
	if end > totalCount {
		end = totalCount
	}
	var page []*graph.Node
	if offset < totalCount {
		page = filtered[offset:end]
	}
	nextCursor := ""
	if end < totalCount {
		nextCursor = strconv.Itoa(end)
	}

	users := make([]*User, 0, len(page))
	for _, n := range page {
		users = append(users, userFromNode(n))
	}
	return users, nextCursor, totalCount, nil
}

// GetUser returns a single user by ID.
func (s *AdminService) GetUser(ctx context.Context, actorID, userID string) (*User, error) {
	if _, err := s.requireAdmin(ctx, actorID); err != nil {
		return nil, err
	}
	return s.getAccount(ctx, userID)
}

// getAccount returns userID, an account of the request's project, or
// ErrNotFound.
func (s *AdminService) getAccount(ctx context.Context, userID string) (*User, error) {
	node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), actorStr(userID), typeUser, userID)
	if err != nil {
		return nil, fmt.Errorf("get user: %w", err)
	}
	if node == nil {
		return nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}
	return userFromNode(node), nil
}

// DeleteUser physically removes a user and cascades all user-owned
// records (sessions, refresh/login challenges, passkeys, totp,
// recovery codes, oauth identities, qr sessions, one-time codes, idv
// records, invitations, and the password/email-verification/
// email-change tokens), plus the user's group MEMBER_OF edges. After
// it, GetUser returns NotFound and the email is reusable. Audit events
// are retained for accountability.
//
// Active sessions and refresh tokens are revoked BEFORE the cascade so
// any in-flight access token is dead immediately rather than at its
// natural expiry. The cascade itself is purgeUser, shared with the
// self-service account-deletion sweeper.
func (s *AdminService) DeleteUser(ctx context.Context, actorID, targetUserID string) error {
	if _, err := s.requireAdmin(ctx, actorID); err != nil {
		return err
	}
	if targetUserID == actorID {
		return fmt.Errorf("%w: delete your own account with DeleteMyAccount", ErrAdminOwnAccount)
	}
	return s.deleteAccount(ctx, projectAdminActor(actorID), targetUserID)
}

// deleteAccount removes targetUserID, an account of the request's project,
// and everything it owns on behalf of by (purgeUser).
func (s *AdminService) deleteAccount(ctx context.Context, by accountActor, targetUserID string) error {
	if targetUserID == "" {
		return errors.New("user_id is required")
	}
	u, err := s.repo(ctx).GetUser(ctx, targetUserID)
	if err != nil {
		return fmt.Errorf("fetch user: %w", err)
	}
	if u == nil {
		return fmt.Errorf("%w: user not found", ErrNotFound)
	}
	if err := refuseManagedAccountPath(ctx, s.logger, s.projectID(ctx), u, "admin_delete_user"); err != nil {
		return err
	}
	return s.purgeUser(ctx, by.id, u, false)
}

// deleteGroupMembershipsForUser removes every MEMBER_OF edge from the
// user to a group, mirroring RemoveGroupMember. It is a no-op when the
// user belongs to no groups.
func (s *AdminService) deleteGroupMembershipsForUser(ctx context.Context, userID string) error {
	// Both the read and the write are cross-user maintenance on the target's
	// outgoing edges, so both MUST use tenantAdminActor — under the graph
	// backend's actor-scoped visibility a per-user actor silently returns zero
	// rows (read) or is denied (write) for another user's edges. Using the
	// tenant-admin actor for both makes the cleanup work identically whether the
	// caller is a human admin or the background account-deletion sweeper (which
	// has no user actor). The audit trail still records the real principal.
	edges, err := s.db(ctx).GetEdgesFrom(ctx, s.projectID(ctx), tenantAdminActor, userID, edgeMemberOf)
	if err != nil {
		return fmt.Errorf("list group memberships: %w", err)
	}
	if len(edges) == 0 {
		return nil
	}
	ops := make([]graph.Operation, 0, len(edges))
	for _, e := range edges {
		ops = append(ops, graph.Operation{
			Type: graph.OpDeleteEdge, EdgeTypeID: edgeMemberOf,
			FromNodeID: userID, ToNodeID: e.ToNodeID,
		})
	}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), tenantAdminActor, ops); err != nil {
		return fmt.Errorf("clean group memberships: %w", err)
	}
	return nil
}

// UpdateUser patches name, role, and/or avatar_url for a user.
func (s *AdminService) UpdateUser(ctx context.Context, actorID string, signIn SessionSignIn, userID, name, role, avatarURL string) (*User, error) {
	if err := s.requireAdminChange(ctx, actorID, signIn); err != nil {
		return nil, err
	}
	return s.updateAccount(ctx, projectAdminActor(actorID), userID, name, role, avatarURL)
}

// updateAccount patches the name, role and avatar of userID, an account of
// the request's project, on behalf of by; an empty value leaves its field as
// it is.
func (s *AdminService) updateAccount(ctx context.Context, by accountActor, userID, name, role, avatarURL string) (*User, error) {
	if userID == "" {
		return nil, errors.New("user_id is required")
	}

	// An agent is edited through UpdateAgent, which validates its profile,
	// audits and announces the change; its role is fixed at member, since
	// what an agent may do is its owner's application's to decide.
	target, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), actorStr(userID), typeUser, userID)
	if err != nil {
		return nil, fmt.Errorf("fetch user: %w", err)
	}
	if target != nil && userFromNode(target).IsAgent() {
		return nil, fmt.Errorf("%w: an agent account is edited with UpdateAgent", ErrInvalidArgument)
	}
	if target != nil {
		if err := refuseManagedAccountPath(ctx, s.logger, s.projectID(ctx), userFromNode(target), "admin_update_user"); err != nil {
			return nil, err
		}
	}

	patch := map[string]any{ufUpdatedAt: nowMs()}
	if name != "" {
		patch[ufName] = name
	}
	if role != "" {
		patch[ufRole] = strings.ToLower(role)
	}
	if avatarURL != "" {
		patch[ufAvatarURL] = avatarURL
	}

	// Read before the write: a store may hand back the node it then updates.
	previousRole := ""
	if target != nil {
		previousRole = userFromNode(target).Role
	}

	op := graph.Operation{Type: graph.OpUpdateNode, TypeID: typeUser, NodeID: userID, Patch: patch}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), by.graph, []graph.Operation{op}); err != nil {
		return nil, fmt.Errorf("update user: %w", err)
	}
	if newRole, set := patch[ufRole].(string); set && target != nil && previousRole != newRole {
		s.audit.Log(ctx, audit.EventUserRoleChanged,
			audit.WithActor(by.id), audit.WithTarget(userID), audit.WithSuccess(true),
			audit.WithDetails(map[string]any{"from": previousRole, "to": newRole}))
	}

	// Re-fetch to return the updated user.
	node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), actorStr(userID), typeUser, userID)
	if err != nil {
		return nil, fmt.Errorf("re-fetch user: %w", err)
	}
	if node == nil {
		return nil, errors.New("user not found after update")
	}
	return userFromNode(node), nil
}

// ── Helpers ────────────────────────────────────────────────────────

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randomToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func generateTempPassword() string {
	// 16-char password: upper, lower, digit, special + 12 random.
	const (
		upper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		lower   = "abcdefghijklmnopqrstuvwxyz"
		digits  = "0123456789"
		special = "!@#$%^&*_-+="
		all     = upper + lower + digits
	)
	b := make([]byte, 16)
	_, _ = rand.Read(b)

	chars := make([]byte, 16)
	chars[0] = upper[int(b[0])%len(upper)]
	chars[1] = lower[int(b[1])%len(lower)]
	chars[2] = digits[int(b[2])%len(digits)]
	chars[3] = special[int(b[3])%len(special)]
	for i := 4; i < 16; i++ {
		chars[i] = all[int(b[i])%len(all)]
	}

	// Fisher-Yates shuffle.
	rb := make([]byte, 16)
	_, _ = rand.Read(rb)
	for i := len(chars) - 1; i > 0; i-- {
		j := int(rb[i]) % (i + 1)
		chars[i], chars[j] = chars[j], chars[i]
	}
	return string(chars)
}
