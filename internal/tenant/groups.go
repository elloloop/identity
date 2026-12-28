package tenant

import (
	"context"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	// mostGroupName and mostGroupDescription are how many characters each may have.
	mostGroupName        = 100
	mostGroupDescription = 500
	// usualGroups and mostGroups are how many groups a page of the list has.
	usualGroups = 20
	mostGroups  = 200
	// mostGroupMembers is how many people a page of a group has at most, and wholeGroup how many are answered to whoever
	// asks for no page.
	mostGroupMembers = 500
	wholeGroup       = 1000
	// whyGroupChanged is why an app session ends that a group had let in.
	whyGroupChanged = "access_changed"
)

// CreateGroup makes a named set of a project's accounts.
func (s *Service) CreateGroup(ctx context.Context, name, description string) (store.Group, error) {
	name, description, err := tidyGroup(name, description)
	if err != nil {
		return store.Group{}, err
	}
	now := s.now()
	group := store.Group{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Name: name, Description: description,
		CreatedBy: identity.CallerOf(ctx).By(), CreatedAtMs: now, UpdatedAtMs: now,
	}
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		added, err := s.d.Groups.Add(ctx, group)
		if err != nil {
			return fmt.Errorf("writing a group: %w", err)
		}
		if !added {
			return groupNameTaken()
		}
		s.logGroup(ctx, "group_created", group.ID)
		return nil
	})
	if err != nil {
		return store.Group{}, err
	}
	return group, nil
}

// ChangeGroup gives a group another name or description. A blank one leaves it as it is. A new name reaches an app with
// its next token or assertion. Who may open an app hangs on the id of the group, so no app session ends.
func (s *Service) ChangeGroup(ctx context.Context, groupID, name, description string) (store.Group, error) {
	var group store.Group
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		was, err := s.lockGroup(ctx, groupID)
		if err != nil {
			return err
		}
		group = *was
		if strings.TrimSpace(name) != "" {
			group.Name = name
		}
		if strings.TrimSpace(description) != "" {
			group.Description = description
		}
		group.Name, group.Description, err = tidyGroup(group.Name, group.Description)
		if err != nil {
			return err
		}
		if group == *was {
			return nil
		}
		group.UpdatedAtMs = s.now()
		changed, err := s.d.Groups.Change(ctx, groupID, group.Name, group.Description, group.UpdatedAtMs)
		if err != nil {
			return fmt.Errorf("writing a group: %w", err)
		}
		if !changed {
			return groupNameTaken()
		}
		s.logGroup(ctx, "group_changed", groupID)
		return nil
	})
	if err != nil {
		return store.Group{}, err
	}
	return group, nil
}

// DeleteGroup deletes a group, with the lines of apps that name it. Whoever could open an app only by it cannot any
// more.
func (s *Service) DeleteGroup(ctx context.Context, groupID string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.lockGroup(ctx, groupID); err != nil {
			return err
		}
		userIDs, err := s.d.Groups.Members(ctx, groupID)
		if err != nil {
			return fmt.Errorf("reading who is in a group: %w", err)
		}
		if err := s.d.AppLines.DropGroup(ctx, groupID); err != nil {
			return fmt.Errorf("deleting the lines of apps that name a group: %w", err)
		}
		if _, err := s.d.Groups.Delete(ctx, groupID); err != nil {
			return fmt.Errorf("deleting a group: %w", err)
		}
		// The apps are asked after the delete, so they read the groups each person is left with.
		for _, userID := range userIDs {
			if err := s.groupsMoved(ctx, userID); err != nil {
				return err
			}
		}
		s.logGroup(ctx, "group_deleted", groupID, zap.Int("members", len(userIDs)))
		return nil
	})
}

// ListGroups returns a page of the groups by name, and the cursor of the next one, empty at the end. name finds those
// that have it in their name, whatever the case.
func (s *Service) ListGroups(ctx context.Context, name, cursor string, limit int) ([]store.Group, string, error) {
	after, _, err := readTextCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	if !storable(name) { // No name of a group is such a text.
		return nil, "", nil
	}
	limit = pageOf(limit, usualGroups, mostGroups)
	groups, err := s.d.Groups.Page(ctx, store.GroupFilter{Name: strings.TrimSpace(name), After: after, Limit: limit + 1})
	if err != nil {
		return nil, "", fmt.Errorf("reading a page of groups: %w", err)
	}
	if len(groups) <= limit {
		return groups, "", nil
	}
	groups = groups[:limit]
	return groups, writeTextCursor(groups[limit-1].Name, ""), nil
}

// AddToGroup puts an account into a group. Twice is once.
func (s *Service) AddToGroup(ctx context.Context, groupID, userID string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		there, err := s.lockGroupMember(ctx, groupID, userID)
		if err != nil {
			return err
		}
		if !there {
			return identity.Refuse(connect.CodeNotFound, refusal.GroupAccountUnknown, noSuchAccount)
		}
		added, err := s.d.Groups.Put(ctx, groupID, userID, s.now())
		if err != nil {
			return fmt.Errorf("putting an account into a group: %w", err)
		}
		if !added {
			return nil
		}
		// A group can give another role in an app they are inside of.
		if err := s.groupsMoved(ctx, userID); err != nil {
			return err
		}
		s.logGroup(ctx, "group_member_added", groupID, refusal.UserID(userID))
		return nil
	})
}

// RemoveFromGroup takes an account out of a group, and out of what only the group opened for it. One that is not in it,
// or that is gone, is no error.
func (s *Service) RemoveFromGroup(ctx context.Context, groupID, userID string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		there, err := s.lockGroupMember(ctx, groupID, userID)
		if err != nil || !there { // What an account that is gone was in went with it.
			return err
		}
		dropped, err := s.d.Groups.Drop(ctx, groupID, userID)
		if err != nil {
			return fmt.Errorf("taking an account out of a group: %w", err)
		}
		if !dropped {
			return nil
		}
		if err := s.groupsMoved(ctx, userID); err != nil {
			return err
		}
		s.logGroup(ctx, "group_member_removed", groupID, refusal.UserID(userID))
		return nil
	})
}

// GroupMembers returns the accounts in a group, in the order of their ids, and the cursor of the next page, empty at the
// end. Without a limit it is everybody, and where that is too many the call is refused, so that nobody takes a part for
// the whole. A read that fails is an error, and never a shorter list.
func (s *Service) GroupMembers(ctx context.Context, groupID, cursor string, limit int) ([]identity.User, string, error) {
	if !soundID(groupID) {
		return nil, "", groupUnnamed()
	}
	after, _, err := readTextCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	group, err := s.d.Groups.ByID(ctx, groupID)
	if err != nil {
		return nil, "", fmt.Errorf("reading a group: %w", err)
	}
	if group == nil || group.TenantID != "" {
		return nil, "", groupUnknown()
	}
	most := pageOf(limit, wholeGroup, mostGroupMembers)
	userIDs, err := s.d.Groups.MembersPage(ctx, groupID, after, most+1)
	if err != nil {
		return nil, "", fmt.Errorf("reading who is in a group: %w", err)
	}
	next := ""
	if len(userIDs) > most {
		if limit <= 0 {
			return nil, "", identity.Refuse(connect.CodeFailedPrecondition, refusal.AskForPages,
				"This list is too long for one answer. Ask for it in pages, with limit and cursor.")
		}
		userIDs = userIDs[:most]
		next = writeTextCursor(userIDs[most-1], "")
	}
	if len(userIDs) == 0 {
		return nil, "", nil
	}
	users, err := s.d.People.Some(ctx, userIDs...)
	if err != nil {
		return nil, "", fmt.Errorf("reading the accounts in a group: %w", err)
	}
	return users, next, nil
}

// lockGroup locks one of the project's own groups until the transaction ends, and refuses one that is not there. A
// company's is another list, and is as unknown here as one that never was.
func (s *Service) lockGroup(ctx context.Context, groupID string) (*store.Group, error) {
	if !soundID(groupID) {
		return nil, groupUnnamed()
	}
	group, err := s.d.Groups.Lock(ctx, groupID)
	if err != nil {
		return nil, fmt.Errorf("locking a group: %w", err)
	}
	if group == nil || group.TenantID != "" {
		return nil, groupUnknown()
	}
	return group, nil
}

// lockGroupMember locks an account and then a group, in the order everybody takes the two, and says whether there is
// such an account. It refuses a group that is not there, and a caller who may not move the account.
func (s *Service) lockGroupMember(ctx context.Context, groupID, userID string) (there bool, err error) {
	if !soundID(groupID) || !soundID(userID) {
		return false, groupUnnamed()
	}
	users, err := s.d.People.Lock(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("locking an account: %w", err)
	}
	if len(users) == 1 {
		if err := mayGroup(identity.CallerOf(ctx), users[0]); err != nil {
			return false, err
		}
	}
	if _, err := s.lockGroup(ctx, groupID); err != nil {
		return false, err
	}
	return len(users) == 1, nil
}

// groupsMoved has the apps somebody is inside of asked again, after a group of theirs changed.
func (s *Service) groupsMoved(ctx context.Context, userID string) error {
	if _, err := s.d.Apps.Recheck(ctx, identity.ProjectOf(ctx).ID, userID, whyGroupChanged); err != nil {
		return fmt.Errorf("asking the apps of an account again: %w", err)
	}
	return nil
}

// logGroup writes one line about a change to a group once the change is kept.
func (s *Service) logGroup(ctx context.Context, what, groupID string, more ...zap.Field) {
	by := identity.CallerOf(ctx).By()
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info(what, append([]zap.Field{
			refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.String("group_id", groupID), zap.String("by", by),
		}, more...)...)
	})
}

// tidyGroup returns a group's name and description as they are kept.
func tidyGroup(name, description string) (tidyName, tidyDescription string, err error) {
	name, description = strings.TrimSpace(name), strings.TrimSpace(description)
	switch {
	case name == "":
		return "", "", groupInvalid("A group needs a name.")
	case utf8.RuneCountInString(name) > mostGroupName:
		return "", "", groupInvalid("The name of a group has at most 100 characters.")
	case utf8.RuneCountInString(description) > mostGroupDescription:
		return "", "", groupInvalid("The description of a group has at most 500 characters.")
	case !utf8.ValidString(name + description), strings.ContainsFunc(name+description, unicode.IsControl):
		return "", "", groupInvalid("The name and the description of a group are each one line of text.")
	}
	return name, description, nil
}

// noSuchAccount is said of an account that is not there, and to a caller who may not know that it is.
const noSuchAccount = "There is no such account to put into a group."

// mayGroup says whether a caller may put an account into a group or take it out. A non-human identity that is an admin
// may do so with people and not with other non-human identities, whose access their own controls guard.
func mayGroup(c identity.Caller, target identity.User) error {
	if c.Claims.Kind == identity.ClaimNonHuman && target.IsNonHumanIdentity() {
		return identity.Refuse(connect.CodePermissionDenied, refusal.GroupAccountUnknown, noSuchAccount)
	}
	return nil
}

// soundID says whether an id a caller sent could be one at all.
func soundID(id string) bool { return id != "" && storable(id) }

func groupInvalid(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.GroupInvalid, say)
}

func groupUnnamed() error {
	return groupInvalid("Say which group, and which account where one is meant.")
}

func groupUnknown() error {
	return identity.Refuse(connect.CodeNotFound, refusal.GroupUnknown, "There is no such group.")
}

func groupNameTaken() error {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.GroupNameTaken, "There is a group of this name already.")
}
