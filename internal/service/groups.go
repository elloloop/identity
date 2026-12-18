package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/observability"

	"github.com/elloloop/identity/internal/graph"
	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

// GroupService implements working-group CRUD and membership operations.
// The underlying graph node type is WorkingGroup (type_id 2).
type GroupService struct {
	bootDB           DB
	defaultProjectID string
	audit            *audit.Logger
	logger           *zap.Logger
}

// NewGroupService creates a GroupService.
func NewGroupService(db DB, projectID string, auditLog *audit.Logger, logger *zap.Logger) *GroupService {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &GroupService{bootDB: db, defaultProjectID: projectID, audit: auditLog, logger: logger}
}

// projectID returns the storage shard (project) the request operates under:
// the per-request ProjectScope when present, else the boot default. It is
// the partition argument the graph DB transport keys on (the postgres DB
// ignores it and filters on its WithProject-bound project instead).
func (s *GroupService) projectID(ctx context.Context) string {
	return requestProjectID(ctx, s.defaultProjectID)
}

// db returns the DB bound to the request's project.
func (s *GroupService) db(ctx context.Context) DB {
	return scopedDB(ctx, s.bootDB, s.defaultProjectID)
}

// CreateGroup creates a new working group.
func (s *GroupService) CreateGroup(ctx context.Context, actorID, name, description string) (*Group, error) {
	if _, err := requireAdminActor(ctx, s.db(ctx), s.projectID(ctx), actorID); err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("group name is required")
	}

	now := nowMs()
	data := map[string]any{
		gfName:        name,
		gfDescription: strings.TrimSpace(description),
		gfCreatedBy:   actorID,
		gfCreatedAt:   now,
		gfUpdatedAt:   now,
	}
	op := graph.Operation{Type: graph.OpCreateNode, TypeID: typeWorkingGroup, Data: data}
	result, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), actorStr(actorID), []graph.Operation{op})
	if err != nil {
		return nil, fmt.Errorf("create group: %w", err)
	}

	groupID := ""
	if len(result.CreatedNodeIDs) > 0 {
		groupID = result.CreatedNodeIDs[0]
	}

	observability.LoggerFor(ctx, s.logger).Info("group_created", zap.String("group_id", groupID), zap.String("actor", actorID))

	return &Group{
		ID: groupID, Name: name, Description: strings.TrimSpace(description),
		CreatedAt: now, UpdatedAt: now,
	}, nil
}

// UpdateGroup patches name and/or description of a group.
func (s *GroupService) UpdateGroup(ctx context.Context, actorID, groupID, name, description string) (*Group, error) {
	if _, err := requireAdminActor(ctx, s.db(ctx), s.projectID(ctx), actorID); err != nil {
		return nil, err
	}
	if groupID == "" {
		return nil, errors.New("group_id is required")
	}

	patch := map[string]any{gfUpdatedAt: nowMs()}
	if name != "" {
		patch[gfName] = strings.TrimSpace(name)
	}
	if description != "" {
		patch[gfDescription] = strings.TrimSpace(description)
	}

	op := graph.Operation{Type: graph.OpUpdateNode, TypeID: typeWorkingGroup, NodeID: groupID, Patch: patch}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), actorStr(actorID), []graph.Operation{op}); err != nil {
		return nil, fmt.Errorf("update group: %w", err)
	}

	// Re-fetch.
	node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), tenantAdminActor, typeWorkingGroup, groupID)
	if err != nil {
		return nil, fmt.Errorf("re-fetch group: %w", err)
	}
	if node == nil {
		return nil, errors.New("group not found after update")
	}
	return groupFromNode(node), nil
}

// DeleteGroup deletes a working group.
func (s *GroupService) DeleteGroup(ctx context.Context, actorID, groupID string) error {
	if _, err := requireAdminActor(ctx, s.db(ctx), s.projectID(ctx), actorID); err != nil {
		return err
	}
	if groupID == "" {
		return errors.New("group_id is required")
	}

	// Drain the inbound MEMBER_OF edges in the same atomic op set as the
	// node delete, so deleting a group never leaves dangling memberships on
	// the graph backend (the symmetric counterpart of the DeleteUser drain).
	// The read is a cross-user query — every member's edge — so it MUST use
	// tenantAdminActor: under the graph backend's actor-scoped visibility a per-user
	// actor returns zero rows for another user's edges, which would silently
	// skip the cleanup. This matches ListGroupMembers. The write uses the
	// admin's actor, since the admin is the acting principal.
	edges, err := s.db(ctx).GetEdgesTo(ctx, s.projectID(ctx), tenantAdminActor, groupID, edgeMemberOf)
	if err != nil {
		return fmt.Errorf("delete group: list members: %w", err)
	}
	ops := make([]graph.Operation, 0, len(edges)+1)
	for _, e := range edges {
		ops = append(ops, graph.Operation{
			Type: graph.OpDeleteEdge, EdgeTypeID: edgeMemberOf,
			FromNodeID: e.FromNodeID, ToNodeID: groupID,
		})
	}
	ops = append(ops, graph.Operation{Type: graph.OpDeleteNode, TypeID: typeWorkingGroup, NodeID: groupID})
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), actorStr(actorID), ops); err != nil {
		return fmt.Errorf("delete group: %w", err)
	}

	observability.LoggerFor(ctx, s.logger).Info("group_deleted", zap.String("group_id", groupID), zap.String("actor", actorID))
	return nil
}

// ListGroups returns a paginated list of groups.
func (s *GroupService) ListGroups(ctx context.Context, actorID, cursor string, limit int) ([]*Group, string, error) {
	if _, err := requireAdminActor(ctx, s.db(ctx), s.projectID(ctx), actorID); err != nil {
		return nil, "", err
	}
	if limit <= 0 {
		limit = 20
	}

	nodes, err := s.db(ctx).QueryNodes(ctx, s.projectID(ctx), tenantAdminActor, typeWorkingGroup, nil)
	if err != nil {
		return nil, "", fmt.Errorf("list groups: %w", err)
	}

	page, nextCursor, err := pageByOffset(nodes, cursor, limit)
	if err != nil {
		return nil, "", err
	}

	groups := make([]*Group, 0, len(page))
	for _, n := range page {
		groups = append(groups, groupFromNode(n))
	}
	return groups, nextCursor, nil
}

// AddGroupMember creates a MEMBER_OF edge from user to group.
func (s *GroupService) AddGroupMember(ctx context.Context, actorID, groupID, userID string) error {
	admin, err := requireAdminActor(ctx, s.db(ctx), s.projectID(ctx), actorID)
	if err != nil {
		return err
	}
	if groupID == "" || userID == "" {
		return errors.New("group_id and user_id are required")
	}
	if err := s.refuseNonHumanActorOnNonHuman(ctx, admin, userID, "group_add_member"); err != nil {
		return err
	}

	op := graph.Operation{
		Type: graph.OpCreateEdge, EdgeTypeID: edgeMemberOf,
		FromNodeID: userID, ToNodeID: groupID,
	}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), actorStr(actorID), []graph.Operation{op}); err != nil {
		return fmt.Errorf("add group member: %w", err)
	}

	observability.LoggerFor(ctx, s.logger).Info(
		"group_member_added",
		zap.String("group_id", groupID), zap.String("user_id", userID),
	)
	return nil
}

// refuseNonHumanActorOnNonHuman refuses a non-human identity admin a change
// to another non-human identity's groups. A human admin may place an identity
// in a group: the memberships touch nothing its own controls guard.
func (s *GroupService) refuseNonHumanActorOnNonHuman(ctx context.Context, admin *User, userID, action string) error {
	if !admin.IsNonHumanIdentity() {
		return nil
	}
	node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), tenantAdminActor, typeUser, userID)
	if err != nil {
		return fmt.Errorf("fetch user: %w", err)
	}
	if node == nil {
		return nil
	}
	return refuseNonHumanTarget(ctx, s.audit, projectAdminActor(ctx, admin), userFromNode(node), action, humansMayAct)
}

// RemoveGroupMember deletes the MEMBER_OF edge from user to group.
func (s *GroupService) RemoveGroupMember(ctx context.Context, actorID, groupID, userID string) error {
	admin, err := requireAdminActor(ctx, s.db(ctx), s.projectID(ctx), actorID)
	if err != nil {
		return err
	}
	if groupID == "" || userID == "" {
		return errors.New("group_id and user_id are required")
	}
	if err := s.refuseNonHumanActorOnNonHuman(ctx, admin, userID, "group_remove_member"); err != nil {
		return err
	}

	op := graph.Operation{
		Type: graph.OpDeleteEdge, EdgeTypeID: edgeMemberOf,
		FromNodeID: userID, ToNodeID: groupID,
	}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), actorStr(actorID), []graph.Operation{op}); err != nil {
		return fmt.Errorf("remove group member: %w", err)
	}

	observability.LoggerFor(ctx, s.logger).Info(
		"group_member_removed",
		zap.String("group_id", groupID), zap.String("user_id", userID),
	)
	return nil
}

// ListGroupMembers returns all users that belong to a group via
// MEMBER_OF edges.
func (s *GroupService) ListGroupMembers(ctx context.Context, actorID, groupID string) ([]*User, error) {
	if _, err := requireAdminActor(ctx, s.db(ctx), s.projectID(ctx), actorID); err != nil {
		return nil, err
	}
	if groupID == "" {
		return nil, errors.New("group_id is required")
	}

	edges, err := s.db(ctx).GetEdgesTo(ctx, s.projectID(ctx), tenantAdminActor, groupID, edgeMemberOf)
	if err != nil {
		return nil, fmt.Errorf("list group members: %w", err)
	}

	users := make([]*User, 0, len(edges))
	for _, e := range edges {
		userNode, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), tenantAdminActor, typeUser, e.FromNodeID)
		if err != nil || userNode == nil {
			continue
		}
		users = append(users, userFromNode(userNode))
	}
	return users, nil
}

// ListUserGroupNames returns the sorted names of the groups of the request's
// project that userID belongs to. It reads as the system actor, as every
// cross-user group read does, so its caller decides who may see the answer.
// A failed read is an error, never a shorter list: a relying party maps
// roles from the list, and a group silently missing from it could be the one
// that withholds a role.
func (s *GroupService) ListUserGroupNames(ctx context.Context, userID string) ([]string, error) {
	if userID == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidArgument)
	}
	edges, err := s.db(ctx).GetEdgesFrom(ctx, s.projectID(ctx), tenantAdminActor, userID, edgeMemberOf)
	if err != nil {
		return nil, fmt.Errorf("list user groups: %w", err)
	}
	names := make([]string, 0, len(edges))
	for _, e := range edges {
		node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), tenantAdminActor, typeWorkingGroup, e.ToNodeID)
		if err != nil {
			return nil, fmt.Errorf("read group %s: %w", e.ToNodeID, err)
		}
		if node == nil {
			continue
		}
		if g := groupFromNode(node); g != nil && g.Name != "" {
			names = append(names, g.Name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}
