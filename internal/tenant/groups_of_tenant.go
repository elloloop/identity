package tenant

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	// usualTenantGroups and mostTenantGroups are how many groups of a company a page has, or people of one of them.
	usualTenantGroups = 50
	mostTenantGroups  = 100
	// mostGroupMoves is how many people one call puts into a group and takes out of it.
	mostGroupMoves = 200
	// mostAppsNamed is how many of the apps that keep a group a refusal names. It counts the others.
	mostAppsNamed = 5
	// nameMark stands before a name in a cursor, as somebody can have none, and no cursor holds an empty text.
	nameMark = "~"
)

// What was done to a group, as the line in the company's audit list says it. A directory's lines say the same words.
const (
	groupCreated = "created"
	groupChanged = "changed"
	groupDeleted = "deleted"
)

// SettingGroup is a group of a company as it is to be. An empty GroupID makes a new one.
type SettingGroup struct {
	TenantID    string
	GroupID     string
	Name        string
	Description string
	RequestID   string
	Request     proto.Message
}

// SetTenantGroup makes a group of a company, or gives one another name and description. Both are what is sent, so an
// empty description takes away the one there was. Nothing hangs on the name of a group, so nobody loses anything.
func (s *Service) SetTenantGroup(ctx context.Context, g SettingGroup) (store.TenantGroup, error) {
	name, description, err := tidyGroup(g.Name, g.Description)
	if err != nil {
		return store.TenantGroup{}, err
	}
	if !storable(g.GroupID) {
		return store.TenantGroup{}, groupUnnamed()
	}
	g.Name, g.Description = name, description
	groupID := g.GroupID
	err = s.d.Events.Once(ctx, g.RequestID, g.Request, &groupID, func(ctx context.Context) error {
		groupID = g.GroupID
		if _, err := s.Hold(ctx, g.TenantID); err != nil {
			return err
		}
		if g.GroupID != "" {
			return s.changeTenantGroup(ctx, g)
		}
		groupID, err = s.makeTenantGroup(ctx, g)
		return err
	})
	if err != nil {
		return store.TenantGroup{}, err
	}
	return s.tenantGroup(ctx, g.TenantID, groupID)
}

// makeTenantGroup writes a new group and returns its id.
func (s *Service) makeTenantGroup(ctx context.Context, g SettingGroup) (string, error) {
	now := s.now()
	group := store.Group{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: g.TenantID, Name: g.Name, Description: g.Description,
		CreatedBy: identity.CallerOf(ctx).By(), CreatedAtMs: now, UpdatedAtMs: now,
	}
	added, err := s.d.Groups.Add(ctx, group)
	if err != nil {
		return "", fmt.Errorf("writing a group of a company: %w", err)
	}
	if !added {
		return "", groupNameTaken()
	}
	return group.ID, s.tenantGroupKept(ctx, g.TenantID, group.ID, groupDid{What: groupCreated, now: &group})
}

func (s *Service) changeTenantGroup(ctx context.Context, g SettingGroup) error {
	was, err := s.lockTenantGroup(ctx, g.TenantID, g.GroupID)
	if err != nil {
		return err
	}
	if was == nil {
		return groupUnknown()
	}
	if was.ByDirectory {
		return groupOfDirectory()
	}
	if was.Name == g.Name && was.Description == g.Description {
		return nil
	}
	changed, err := s.d.Groups.Change(ctx, g.GroupID, g.Name, g.Description, s.now())
	if err != nil {
		return fmt.Errorf("writing a group of a company: %w", err)
	}
	if !changed {
		return groupNameTaken()
	}
	return s.tenantGroupKept(ctx, g.TenantID, g.GroupID, groupDid{
		What: groupChanged, Renamed: was.Name != g.Name, was: was, now: &store.Group{Name: g.Name, Description: g.Description},
	})
}

// RemoveTenantGroup deletes a group of a company that nothing names. So nobody could open anything by it, and nobody
// comes in by another rule now. One that is not there is no error: it was removed, or never was this company's.
func (s *Service) RemoveTenantGroup(ctx context.Context, tenantID, groupID string) error {
	if !soundID(groupID) {
		return groupUnnamed()
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		rule, err := s.Hold(ctx, tenantID)
		if err != nil {
			return err
		}
		group, err := s.lockTenantGroup(ctx, tenantID, groupID)
		if err != nil || group == nil {
			return err
		}
		if group.ByDirectory {
			return groupOfDirectory()
		}
		names, err := s.whatNames(ctx, rule, groupID)
		if err != nil {
			return err
		}
		if err := names.keepIt(); err != nil {
			return err
		}
		members, err := s.d.Groups.Members(ctx, groupID)
		if err != nil {
			return fmt.Errorf("reading who is in a group: %w", err)
		}
		if _, err := s.d.Groups.Delete(ctx, groupID); err != nil {
			return fmt.Errorf("deleting a group of a company: %w", err)
		}
		return s.tenantGroupKept(ctx, tenantID, groupID, groupDid{What: groupDeleted, Removed: len(members), was: group})
	})
}

// ListTenantGroups returns a page of a company's groups by name, those it made and those its directory sends, and the
// cursor of the next one, empty at the end. userID keeps to those somebody is in.
func (s *Service) ListTenantGroups(ctx context.Context, tenantID, userID, cursor string, limit int) ([]store.TenantGroup, string, error) {
	after, afterID, err := readNameCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	if !storable(userID) { // Nobody has such an id.
		return nil, "", nil
	}
	limit = pageOf(limit, usualTenantGroups, mostTenantGroups)
	groups, err := s.d.Groups.PageOfTenant(ctx, tenantID, store.TenantGroupFilter{
		UserID: userID, After: after, AfterID: afterID, Limit: limit + 1,
	})
	if err != nil {
		return nil, "", fmt.Errorf("reading a page of a company's groups: %w", err)
	}
	if len(groups) <= limit {
		return groups, "", nil
	}
	groups = groups[:limit]
	last := groups[limit-1]
	return groups, writeNameCursor(last.SortedBy, last.ID), nil
}

// ChangeTenantGroupMembers puts people into a group of a company and takes others out, all or nobody. Whoever is in it
// already, or out already, stays so.
//
// Where something names the group, being in it opens something: then it takes a person with the security duty, and the
// apps of everybody who moved are asked again. An app that lets somebody in by the group locks it first, so nobody
// comes in meanwhile by what they lose here. Where the company's rule has one for the group, whoever does it and an owner
// can still come in afterwards, or nobody moves.
func (s *Service) ChangeTenantGroupMembers(ctx context.Context, tenantID, groupID string, add, remove []string) (store.TenantGroup, error) {
	add, remove, err := tidyMoves(groupID, add, remove)
	if err != nil {
		return store.TenantGroup{}, err
	}
	var group store.TenantGroup
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		names, err := s.holdForMoves(ctx, tenantID, groupID, add, remove)
		if err != nil {
			return err
		}
		in, err := s.d.Groups.PutAll(ctx, groupID, add, s.now())
		if err != nil {
			return fmt.Errorf("putting people into a group: %w", err)
		}
		out, err := s.d.Groups.DropAll(ctx, groupID, remove)
		if err != nil {
			return fmt.Errorf("taking people out of a group: %w", err)
		}
		moved := slices.Concat(in, out)
		if names.Rule && len(moved) > 0 {
			if err := s.staysOpen(ctx, tenantID); err != nil {
				return err
			}
		}
		if names.any() {
			for _, userID := range moved {
				if err := s.groupsMoved(ctx, userID); err != nil {
					return err
				}
			}
		}
		if len(moved) > 0 {
			did := groupDid{What: groupChanged, Added: len(in), Removed: len(out)}
			if err := s.tenantGroupKept(ctx, tenantID, groupID, did); err != nil {
				return err
			}
		}
		group, err = s.tenantGroup(ctx, tenantID, groupID)
		return err
	})
	if err != nil {
		return store.TenantGroup{}, err
	}
	return group, nil
}

// holdForMoves locks the people who are to move, their company and the group, in the order everybody takes them, and
// returns what names the group. It refuses a call that may not move them.
func (s *Service) holdForMoves(ctx context.Context, tenantID, groupID string, add, remove []string) (groupNamed, error) {
	users, err := s.d.People.Lock(ctx, slices.Concat(add, remove)...)
	if err != nil {
		return groupNamed{}, fmt.Errorf("locking whoever a group gets or loses: %w", err)
	}
	rule, err := s.Hold(ctx, tenantID)
	if err != nil {
		return groupNamed{}, err
	}
	group, err := s.lockTenantGroup(ctx, tenantID, groupID)
	if err != nil {
		return groupNamed{}, err
	}
	if group == nil {
		return groupNamed{}, groupUnknown()
	}
	if group.ByDirectory {
		return groupNamed{}, groupOfDirectory()
	}
	names, err := s.whatNames(ctx, rule, groupID)
	if err != nil {
		return groupNamed{}, err
	}
	if names.any() {
		if err := s.guardsSecurity(ctx, tenantID); err != nil {
			return groupNamed{}, err
		}
	}
	if err := s.checkMoves(ctx, tenantID, groupID, add, remove); err != nil {
		return groupNamed{}, err
	}
	for _, user := range users {
		if err := mayGroup(identity.CallerOf(ctx), user); err != nil {
			return groupNamed{}, err
		}
	}
	return names, nil
}

// checkMoves refuses to move somebody who has no place in the company. Whoever is in the group without one can still be
// taken out of it.
func (s *Service) checkMoves(ctx context.Context, tenantID, groupID string, add, remove []string) error {
	all := slices.Concat(add, remove)
	placed, err := s.d.Groups.WithPlace(ctx, tenantID, all)
	if err != nil {
		return fmt.Errorf("reading who of some people belongs to a company: %w", err)
	}
	if len(placed) == len(all) {
		return nil
	}
	in, err := s.d.Groups.Members(ctx, groupID)
	if err != nil {
		return fmt.Errorf("reading who is in a group: %w", err)
	}
	for _, userID := range all {
		leaves := slices.Contains(remove, userID) && slices.Contains(in, userID)
		if !leaves && !slices.Contains(placed, userID) {
			return identity.Refuse(connect.CodeInvalidArgument, refusal.GroupAccountUnknown,
				"Everybody named must have a place in the company.")
		}
	}
	return nil
}

// guardsSecurity refuses whoever is no person that owns the company or is an admin of it with the security duty. Where
// being in a group opens something, who is in it is a part of who may open it.
func (s *Service) guardsSecurity(ctx context.Context, tenantID string) error {
	caller := identity.CallerOf(ctx)
	if caller.Claims.Kind == identity.ClaimNonHuman {
		return identity.Refuse(connect.CodePermissionDenied, refusal.CallerIsNonHuman,
			"Something names this group, so only a person changes who is in it.")
	}
	place, err := s.placeIn(ctx, tenantID, caller.UserID)
	if err != nil {
		return err
	}
	if place != nil && place.Status == identity.PlaceActive {
		all := place.Role == identity.RoleAdmin && len(place.Duties) == 0
		if place.Role == identity.RoleOwner || all ||
			place.Role == identity.RoleAdmin && slices.Contains(place.Duties, identity.DutySecurity) {
			return nil
		}
	}
	return identity.Refuse(connect.CodePermissionDenied, refusal.CallerTenantDuty,
		"Something names this group, so changing who is in it takes an owner of the company, or an admin with the duty "+
			identity.DutySecurity+".")
}

// ListTenantGroupMembers returns a page of who is in a group of a company, by name, each as the list of the company
// shows them, and the cursor of the next one, empty at the end.
func (s *Service) ListTenantGroupMembers(ctx context.Context, tenantID, groupID, cursor string, limit int) ([]store.Member, string, error) {
	if !soundID(groupID) {
		return nil, "", groupUnnamed()
	}
	after, afterID, err := readNameCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	if _, err := s.tenantGroup(ctx, tenantID, groupID); err != nil {
		return nil, "", err
	}
	limit = pageOf(limit, usualTenantGroups, mostTenantGroups)
	people, err := s.d.Groups.PeopleInTenant(ctx, tenantID, groupID, after, afterID, limit+1)
	if err != nil {
		return nil, "", fmt.Errorf("reading a page of who is in a group: %w", err)
	}
	next := ""
	if len(people) > limit {
		people = people[:limit]
		next = writeNameCursor(people[limit-1].SortedBy, people[limit-1].UserID)
	}
	listed := identity.ProjectOf(ctx).Ways.AddressesListed
	members := make([]store.Member, 0, len(people))
	for _, person := range people {
		member := person.Member
		if !listed { // The project shows a company nobody's address, here as in the list of its members.
			member.Through, member.AskedThrough = "", ""
		}
		members = append(members, member)
	}
	return members, next, nil
}

// tenantGroup returns a group of a company as its list shows it, and refuses where the company has none of that id.
func (s *Service) tenantGroup(ctx context.Context, tenantID, groupID string) (store.TenantGroup, error) {
	group, err := s.d.Groups.InTenant(ctx, tenantID, groupID)
	if err != nil {
		return store.TenantGroup{}, fmt.Errorf("reading a group of a company: %w", err)
	}
	if group == nil {
		return store.TenantGroup{}, groupUnknown()
	}
	return *group, nil
}

// lockTenantGroup returns a group of a company with its row locked until the transaction ends, or nil. Another
// company's and the project's own are none.
func (s *Service) lockTenantGroup(ctx context.Context, tenantID, groupID string) (*store.Group, error) {
	group, err := s.d.Groups.Lock(ctx, groupID)
	if err != nil {
		return nil, fmt.Errorf("locking a group of a company: %w", err)
	}
	if group == nil || group.TenantID != tenantID {
		return nil, nil //nolint:nilnil // That the company has no such group is an answer.
	}
	return group, nil
}

// groupNamed is what names a group of a company: apps by a line of theirs, the company's rule for programs, and a rule
// of its own.
type groupNamed struct {
	Apps     []string
	Programs bool
	Rule     bool
}

func (n groupNamed) any() bool { return len(n.Apps) > 0 || n.Programs || n.Rule }

// keepIt refuses to remove a group that something names, and says what does. Without a rule of its own its people
// would come in by another, and a list of groups that runs empty lets in everybody.
func (n groupNamed) keepIt() error {
	if n.Rule {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.GroupInRule,
			"The company has a rule for this group. Take that away first.")
	}
	var by []string
	if n.Programs {
		by = append(by, "the rule for programs")
	}
	by = append(by, n.Apps[:min(len(n.Apps), mostAppsNamed)]...)
	if more := len(n.Apps) - mostAppsNamed; more > 0 {
		by = append(by, "and "+strconv.Itoa(more)+" more")
	}
	if len(by) == 0 {
		return nil
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.GroupInUse,
		"The group is still used. Take it out of these first: "+strings.Join(by, ", "))
}

// whatNames reads what names a group. The caller holds the company, whose rule this is, and the group.
func (s *Service) whatNames(ctx context.Context, rule identity.TenantRule, groupID string) (groupNamed, error) {
	apps, err := s.d.Groups.Opens(ctx, groupID)
	if err != nil {
		return groupNamed{}, fmt.Errorf("reading which apps name a group: %w", err)
	}
	programs, err := readPrograms(rule.Programs)
	if err != nil {
		return groupNamed{}, fmt.Errorf("reading what a company says of programs: %w", err)
	}
	ruled, err := door.GroupsRuled(rule)
	if err != nil {
		return groupNamed{}, fmt.Errorf("reading the rules a company has for its groups: %w", err)
	}
	return groupNamed{
		Apps: apps, Programs: programs != nil && slices.Contains(programs.GroupIDs, groupID), Rule: slices.Contains(ruled, groupID),
	}, nil
}

// groupDid is what was done to a group: how many people it got and lost, and never who.
type groupDid struct {
	What    string `json:"what"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	Renamed bool   `json:"renamed"`

	Changes []identity.AuditChange `json:"changes,omitempty"`

	was, now *store.Group // Neither, where only its people changed.
}

// groupSettings are the settings of a group by the names of the contract, and none where there is no group.
func groupSettings(g *store.Group) map[string]any {
	if g == nil {
		return nil
	}
	return map[string]any{"name": g.Name, "description": g.Description}
}

// tenantGroupKept writes the line in the company's audit list about a group, and one in the log once the change is
// kept.
func (s *Service) tenantGroupKept(ctx context.Context, tenantID, groupID string, did groupDid) error {
	var err error
	if did.Changes, err = identity.ChangesBetween(groupSettings(did.was), groupSettings(did.now)); err != nil {
		return fmt.Errorf("listing what changed of a group: %w", err)
	}
	details, err := json.Marshal(did)
	if err != nil {
		return fmt.Errorf("writing what was done to a group as JSON: %w", err)
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: "group_changed", TenantID: tenantID, Target: groupID, Success: true, Details: details,
	})
	if err != nil {
		return fmt.Errorf("writing down what was done to a group: %w", err)
	}
	s.logGroup(ctx, "group_"+did.What, groupID, refusal.TenantID(tenantID),
		zap.Int("added", did.Added), zap.Int("removed", did.Removed), zap.Bool("renamed", did.Renamed))
	return nil
}

// tidyMoves returns who is to go into a group and out of it, each once, and refuses what no group could do.
func tidyMoves(groupID string, add, remove []string) (in, out []string, err error) {
	unsound := func(id string) bool { return !soundID(id) }
	if unsound(groupID) || slices.ContainsFunc(add, unsound) || slices.ContainsFunc(remove, unsound) {
		return nil, nil, groupUnnamed()
	}
	if len(add)+len(remove) > mostGroupMoves {
		return nil, nil, groupInvalid("Put in and take out at most " + strconv.Itoa(mostGroupMoves) + " people at once.")
	}
	in, out = slices.Compact(slices.Sorted(slices.Values(add))), slices.Compact(slices.Sorted(slices.Values(remove)))
	if slices.ContainsFunc(in, func(id string) bool { return slices.Contains(out, id) }) {
		return nil, nil, groupInvalid("One person cannot go into a group and out of it at once.")
	}
	return in, out, nil
}

// writeNameCursor keeps the place in a list that is ordered by a name, which can be empty, and an id. readNameCursor
// reads what it wrote, and refuses everything else.
func writeNameCursor(name, id string) string { return writeTextCursor(nameMark+name, id) }

func readNameCursor(cursor string) (name, id string, err error) {
	if cursor == "" {
		return "", "", nil
	}
	text, id, err := readTextCursor(cursor)
	if err != nil {
		return "", "", err
	}
	name, marked := strings.CutPrefix(text, nameMark)
	if !marked || id == "" {
		return "", "", cursorRefused()
	}
	return name, id, nil
}

func groupOfDirectory() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.GroupByDirectory,
		"The company's directory sends this group, so only the directory changes it.")
}
