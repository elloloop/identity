package account

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// SayOwnersMayNot begins what an owner hears who may not do this to an account. The console page looks for it.
const SayOwnersMayNot = "the console does not let the owners of projects do this: "

// projectUsersPageMost is the longest page of a project's accounts in the console.
const projectUsersPageMost = 100

// What the owner of a project may do to its accounts from the console, as the server's setting names it.
const (
	ownerDeactivates = "deactivate"
	ownerReactivates = "reactivate"
	ownerSendsReset  = "send_password_reset"
	ownerSetsRole    = "set_role"
	ownerDeletes     = "delete"
)

// ProjectUser is an account as the owner of its project sees it in the console. Child says that a guardian made and
// cares for it, and then only its id, username, role, status and the day it was made are there.
type ProjectUser struct {
	identity.User
	Child bool
}

// ProjectUserPage is one page of a project's accounts. Allowed is what the caller may do to them.
type ProjectUserPage struct {
	Users   []ProjectUser
	Next    string
	Total   int
	Allowed []string
}

// ProjectUsers lists the people of a project for its owner, the newest first. The text finds a child by its username
// alone: a child found by its name or its address is left out, so a page may be shorter than was asked for.
func (s *Service) ProjectUsers(ctx context.Context, text, cursor string, limit int) (ProjectUserPage, error) {
	policy, err := s.policyNow(ctx)
	if err != nil {
		return ProjectUserPage{}, err
	}
	found, err := s.Users(ctx, UserQuery{
		Text:   text,
		Kinds:  []string{identity.UserKindHuman},
		Cursor: cursor,
		Limit:  min(limit, projectUsersPageMost),
	})
	if err != nil {
		return ProjectUserPage{}, err
	}
	ids := make([]string, len(found.Users))
	for i, u := range found.Users {
		ids[i] = u.ID
	}
	children, err := s.d.Family.ManagedAmong(ctx, ids...)
	if err != nil {
		return ProjectUserPage{}, fmt.Errorf("reading which accounts are children's: %w", err)
	}
	page := ProjectUserPage{Next: found.Next, Total: found.Total, Allowed: policy.OwnersMay}
	looked := strings.ToLower(strings.TrimSpace(text))
	for _, u := range found.Users {
		if children[u.ID] && !strings.Contains(strings.ToLower(u.Username), looked) {
			page.Total--
			continue
		}
		page.Users = append(page.Users, seenByOwner(u, children[u.ID]))
	}
	return page, nil
}

// ProjectUserOf returns one account of a project for its owner.
func (s *Service) ProjectUserOf(ctx context.Context, userID string) (ProjectUser, error) {
	u, err := s.UserOf(ctx, userID)
	if err != nil {
		return ProjectUser{}, err
	}
	return s.showOwner(ctx, u)
}

// showOwner returns an account as the owner of its project sees it.
func (s *Service) showOwner(ctx context.Context, u identity.User) (ProjectUser, error) {
	children, err := s.d.Family.ManagedAmong(ctx, u.ID)
	if err != nil {
		return ProjectUser{}, fmt.Errorf("reading whether an account is a child's: %w", err)
	}
	return seenByOwner(u, children[u.ID]), nil
}

// seenByOwner is what the owner of a project sees of an account. Numbers, birthdays and markets are not the console's.
func seenByOwner(u identity.User, child bool) ProjectUser {
	seen := identity.User{ID: u.ID, Username: u.Username, Role: u.Role, Status: u.Status, CreatedAt: u.CreatedAt}
	if !child {
		seen.Email, seen.EmailVerified = u.Email, u.EmailVerified
		seen.Name, seen.Kind, seen.LastLoginAtMs = u.Name, u.Kind, u.LastLoginAtMs
	}
	return ProjectUser{User: seen, Child: child}
}

// ownerActs refuses an action the server does not let the owners of projects take now.
func (s *Service) ownerActs(ctx context.Context, action string) error {
	policy, err := s.policyNow(ctx)
	if err != nil {
		return err
	}
	return ownersMay(policy, action)
}

// ownersMay refuses what the server does not let the owners of projects do from the console.
func ownersMay(p Policy, action string) error {
	if slices.Contains(p.OwnersMay, action) {
		return nil
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountActionOff,
		SayOwnersMayNot+action)
}

// DeactivateProjectUser is DeactivateUser for the owner of a project.
func (s *Service) DeactivateProjectUser(ctx context.Context, userID, reason string) error {
	if err := s.ownerActs(ctx, ownerDeactivates); err != nil {
		return err
	}
	return s.DeactivateUser(ctx, userID, reason)
}

// ReactivateProjectUser is ReactivateUser for the owner of a project.
func (s *Service) ReactivateProjectUser(ctx context.Context, userID string) error {
	if err := s.ownerActs(ctx, ownerReactivates); err != nil {
		return err
	}
	return s.ReactivateUser(ctx, userID)
}

// DeleteProjectUser is DeleteUser for the owner of a project.
func (s *Service) DeleteProjectUser(ctx context.Context, userID string) error {
	if err := s.ownerActs(ctx, ownerDeletes); err != nil {
		return err
	}
	return s.DeleteUser(ctx, userID)
}

// SendProjectUserPasswordReset is ResetUserPassword for the owner of a project.
func (s *Service) SendProjectUserPasswordReset(ctx context.Context, userID string) error {
	if err := s.ownerActs(ctx, ownerSendsReset); err != nil {
		return err
	}
	return s.ResetUserPassword(ctx, userID, false)
}

// SetProjectUserRole gives an account its role in the project, for the project's owner.
func (s *Service) SetProjectUserRole(ctx context.Context, userID, role string) (ProjectUser, error) {
	if err := s.ownerActs(ctx, ownerSetsRole); err != nil {
		return ProjectUser{}, err
	}
	// To UpdateUser an empty role is one that stays as it is.
	if strings.TrimSpace(role) == "" {
		return ProjectUser{}, noSuchRole()
	}
	u, err := s.UpdateUser(ctx, userID, UserPatch{Role: role})
	if err != nil {
		return ProjectUser{}, err
	}
	return s.showOwner(ctx, u)
}
