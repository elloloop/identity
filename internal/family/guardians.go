package family

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/agegate"
	"github.com/elloloop/identity/pkg/audit"
)

// How many accounts a page of children or guardians has where the request says nothing, and at most.
const (
	pageUsual = 50
	pageMost  = 200
)

// memberIDMost is how long the id of an account may be, in bytes, where one comes from outside.
const memberIDMost = 128

// ListChildren returns a page of the caller's children, and the cursor of the next one, empty on the last. Each is a
// summary: what a guardian may read in full they read with Child, which asks for a step-up. A child who has reached
// the adult age is not among them, as nothing here is the guardian's to do any more. So a page may be shorter than
// asked for, also empty, and still have a next one.
func (s *Service) ListChildren(ctx context.Context, limit int32, cursor string) ([]identity.User, string, error) {
	size, afterID, err := pageOf(limit, cursor)
	if err != nil {
		return nil, "", err
	}
	ids, err := s.Guardians.Children(ctx, identity.CallerOf(ctx).UserID, afterID, size+1)
	if err != nil {
		return nil, "", fmt.Errorf("listing the children of a guardian: %w", err)
	}
	ids, next := cut(ids, size)
	children, err := s.shown(ctx, ids)
	if err != nil {
		return nil, "", err
	}
	children = slices.DeleteFunc(children, func(u identity.User) bool { return u.AgeBand == string(agegate.BandAdult) })
	return children, next, nil
}

// ListGuardians returns a page of a child's guardians, as summaries: one guardian has not agreed to show another
// their address. The gate lets in a guardian of the child and an admin of the project, and answers alike for a child
// that is not there.
func (s *Service) ListGuardians(ctx context.Context, childID string, limit int32, cursor string) ([]identity.User, string, error) {
	childID, err := childNamed(childID)
	if err != nil {
		return nil, "", err
	}
	size, afterID, err := pageOf(limit, cursor)
	if err != nil {
		return nil, "", err
	}
	ids, err := s.Guardians.Of(ctx, childID, afterID, size+1)
	if err != nil {
		return nil, "", fmt.Errorf("listing the guardians of a child: %w", err)
	}
	ids, next := cut(ids, size)
	guardians, err := s.shown(ctx, ids)
	if err != nil {
		return nil, "", err
	}
	return guardians, next, nil
}

// shown reads accounts for a list, in the order of the ids. One that is gone is passed over.
func (s *Service) shown(ctx context.Context, ids []string) ([]identity.User, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	found, err := s.Users.Some(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("reading the accounts of a list: %w", err)
	}
	// Before the summaries are made, as an age follows from the date of birth, which a summary leaves out.
	aged := make([]*identity.User, len(found))
	for i := range found {
		aged[i] = &found[i]
	}
	if err := s.Fill(ctx, aged...); err != nil {
		return nil, fmt.Errorf("working out the ages of a list: %w", err)
	}
	list := make([]identity.User, 0, len(found))
	for _, id := range ids {
		if u := accountIn(found, id); u != nil {
			list = append(list, summaryOf(*u))
		}
	}
	return list, nil
}

// summaryOf is what a list shows of an account: enough to tell which child or guardian it is, and nothing to reach
// them by. It names what stays, and not what goes, so a field that somebody adds to an account later is not shown.
func summaryOf(u identity.User) identity.User {
	return identity.User{
		ID:        u.ID,
		Username:  u.Username,
		Name:      u.Name,
		AvatarURL: u.AvatarURL,
		Role:      u.Role,
		Status:    u.Status,
		Market:    u.Market,
		CreatedAt: u.CreatedAt,
		UpdatedAt: u.UpdatedAt,
		AgeBand:   u.AgeBand,
		IsMinor:   u.IsMinor,
	}
}

// pageOf reads what a request says of a page. A cursor grants nothing: it only says after which id to go on.
func pageOf(limit int32, cursor string) (size int, afterID string, err error) {
	size = pageUsual
	if limit > 0 {
		size = min(int(limit), pageMost)
	}
	if cursor == "" {
		return size, "", nil
	}
	id, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || !canBeID(string(id)) {
		return 0, "", identity.Refuse(connect.CodeInvalidArgument, refusal.FamilyCursorInvalid, "cursor is not valid")
	}
	return size, string(id), nil
}

// cut makes a page of ids that were read with one more than the page has, and the cursor of the next.
func cut(ids []string, size int) (page []string, next string) {
	if len(ids) <= size {
		return ids, ""
	}
	page = ids[:size]
	return page, base64.RawURLEncoding.EncodeToString([]byte(page[size-1]))
}

// childNamed reads the id of a child from a request, and refuses one that no account can have.
func childNamed(typed string) (string, error) {
	id := strings.TrimSpace(typed)
	switch {
	case id == "":
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.ChildRequestInvalid, "child_user_id is required")
	case !canBeID(id):
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.ChildRequestInvalid, "child_user_id is not the id of an account")
	default:
		return id, nil
	}
}

// canBeID says whether a text from outside can be an id at all, of an account or a row. The database takes neither a
// NUL nor broken UTF-8, and would answer with a fault.
func canBeID(id string) bool {
	return id != "" && len(id) <= memberIDMost && utf8.ValidString(id) && !strings.Contains(id, "\x00")
}

// Authorized says whether somebody is now a guardian who may decide for a child, for another service of the project
// that acts on the answer. It says nothing of either account beside that. A no is written to the audit list as well,
// so whoever asks about children one after the other shows there.
func (s *Service) Authorized(ctx context.Context, childID, guardianID string) (bool, error) {
	childID, guardianID = strings.TrimSpace(childID), strings.TrimSpace(guardianID)
	if !canBeID(childID) || !canBeID(guardianID) {
		return false, identity.Refuse(connect.CodeInvalidArgument, refusal.ChildRequestInvalid,
			"child_user_id and guardian_user_id must be 1..128 bytes")
	}
	yes, err := s.decides(ctx, guardianID, childID)
	if err != nil {
		return false, err
	}
	if err := s.auditAbout(ctx, audit.EventManagedChildAuthorization, childID, yes, nil); err != nil {
		return false, err
	}
	return yes, nil
}

// decides says whether somebody is a guardian of a child, and both accounts are such that it counts.
func (s *Service) decides(ctx context.Context, guardianID, childID string) (bool, error) {
	is, err := s.Guardians.Is(ctx, guardianID, childID)
	if err != nil {
		return false, fmt.Errorf("reading whether somebody is a child's guardian: %w", err)
	}
	if !is {
		return false, nil
	}
	accounts, err := s.Users.Some(ctx, []string{guardianID, childID})
	if err != nil {
		return false, fmt.Errorf("reading a guardian and a child: %w", err)
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return false, err
	}
	return authorized(rules, accountIn(accounts, guardianID), accountIn(accounts, childID), s.now())
}

// authorized says whether the two accounts of a tie are such that the guardian decides: both active people with a
// name, the child known to be a minor, and the guardian known to be an adult. An age nobody knows is a no here, as the
// one who asks cannot see that it is not known. So it is always a no where ages are not told apart.
func authorized(rules AgeRules, guardian, child *identity.User, nowMs int64) (bool, error) {
	if guardian == nil || child == nil || guardian.ID == child.ID || !activeHuman(guardian) || !activeHuman(child) {
		return false, nil
	}
	childs, err := rules.band(child.DateOfBirthMs, child.Market, nowMs)
	if err != nil {
		return false, fmt.Errorf("working out the age of a child: %w", err)
	}
	guardians, err := rules.band(guardian.DateOfBirthMs, guardian.Market, nowMs)
	if err != nil {
		return false, fmt.Errorf("working out the age of a guardian: %w", err)
	}
	return isMinor(childs) && guardians == agegate.BandAdult, nil
}

// activeHuman says whether an account is on, and is a person's own that somebody can be known by.
func activeHuman(u *identity.User) bool {
	return identity.IsActiveStatus(u.Status) && !u.IsAnonymous && !u.IsNonHumanIdentity() && u.MergedIntoUserID == ""
}

// Manages says whether somebody is a guardian of a child who is still in their care.
func (s *Service) Manages(ctx context.Context, parentID, childID string) (bool, error) {
	is, err := s.Guardians.Is(ctx, parentID, childID)
	if err != nil {
		return false, fmt.Errorf("reading whether somebody is a child's guardian: %w", err)
	}
	if !is {
		return false, nil
	}
	return s.inCare(ctx, childID)
}

// Managed says whether an account is in a guardian's care, so that its holder does not change the ways into it, merge
// it, or say which market it is in. It ends by itself on the day the project calls the holder an adult, as the
// guardian's own rights do: from then on somebody has to be able to look after the account, and it is its holder.
func (s *Service) Managed(ctx context.Context, userID string) (bool, error) {
	managed, err := s.ManagedAmong(ctx, userID)
	return managed[userID], err
}

// ManagedAmong returns those of the accounts that Managed says yes to, for a list of them. It asks three times,
// however long the list is.
func (s *Service) ManagedAmong(ctx context.Context, userIDs ...string) (map[string]bool, error) {
	ids, err := s.Guardians.Among(ctx, userIDs...)
	if err != nil {
		return nil, fmt.Errorf("reading which accounts have a guardian: %w", err)
	}
	managed := make(map[string]bool, len(ids))
	if len(ids) == 0 {
		return managed, nil
	}
	accounts, err := s.Users.Some(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("reading the accounts that have a guardian: %w", err)
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	for i := range accounts {
		over, err := grownUp(rules, &accounts[i], now)
		if err != nil {
			return nil, err
		}
		if !over {
			managed[accounts[i].ID] = true
		}
	}
	return managed, nil
}

// HasGuardian says whether anybody is on record as an account's guardian, whatever its holder's age is now. Such an
// account signs in whomever else the project lets in: its guardian was let in, and that settled it.
func (s *Service) HasGuardian(ctx context.Context, userID string) (bool, error) {
	ids, err := s.Guardians.Among(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("reading whether an account has a guardian: %w", err)
	}
	return len(ids) > 0, nil
}

// inCare says whether a child with a guardian is not known to be an adult yet. An account that is not there is in
// nobody's care.
func (s *Service) inCare(ctx context.Context, childID string) (bool, error) {
	child, err := s.Users.Get(ctx, childID)
	if err != nil {
		return false, fmt.Errorf("reading a child: %w", err)
	}
	if child == nil {
		return false, nil
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return false, err
	}
	over, err := grownUp(rules, child, s.now())
	if err != nil {
		return false, err
	}
	return !over, nil
}
