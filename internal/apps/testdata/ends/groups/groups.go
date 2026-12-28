// Package groups is made up, and nothing runs it. A test reads its source, and has to find what ends nothing here.
package groups

import (
	"context"

	"github.com/elloloop/identity/internal/apps/testdata/ends/store"
)

// Kept is the part of the store that takes people out of groups.
type Kept interface {
	Take(ctx context.Context, projectID, groupID, userID string) error
}

// Apps asks the apps somebody is inside of again.
type Apps interface {
	Recheck(ctx context.Context, projectID, userID, why string) (int, error)
}

// Service changes groups and accounts.
type Service struct {
	groups Kept
	users  *store.Users
	apps   Apps
}

// Forgets takes somebody out of a group and leaves open what the group let them into.
func (s *Service) Forgets(ctx context.Context, projectID, groupID, userID string) error {
	return s.groups.Take(ctx, projectID, groupID, userID)
}

// Asks takes somebody out of a group as it should be.
func (s *Service) Asks(ctx context.Context, projectID, groupID, userID string) error {
	if err := s.takes(ctx, projectID, groupID, userID); err != nil {
		return err
	}
	_, err := s.apps.Recheck(ctx, projectID, userID, "group_changed")
	return err
}

// takes leaves the asking to the one that calls it.
func (s *Service) takes(ctx context.Context, projectID, groupID, userID string) error {
	return s.groups.Take(ctx, projectID, groupID, userID)
}

// Lists hands the writer on without calling it.
func (s *Service) Lists() []func(context.Context, string, string) error {
	return []func(context.Context, string, string) error{s.users.Stop}
}

// Sees writes nothing that an app was opened by.
func (s *Service) Sees(ctx context.Context, projectID, userID string, atMs int64) error {
	return s.users.Seen(ctx, projectID, userID, atMs)
}
