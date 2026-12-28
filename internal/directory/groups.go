package directory

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/scim"
)

const (
	// mostGroupWord is how many characters the name of a group has at most, and the id its directory knows it by.
	mostGroupWord = 256
	// whyGroupMoved is why an app session ends that only a group had opened, as the session keeps it.
	whyGroupMoved = "access_changed"
	// lineGroup is the line in a company's audit list for what its directory did to a group.
	lineGroup = "group_changed"
)

// What a directory did to a group, as its audit line says it.
const (
	groupCreated = "created"
	groupChanged = "changed"
	groupDeleted = "deleted"
)

// groupStore is what one company's directory reads and writes of the groups it sends. As with companyStore, the
// company comes from the token that was checked, and nothing in a message can name another.
//
// What it reaches: the groups that directory made, and in them only people it sent. A group the company made by hand
// is not among them, also where it has the same name.
type groupStore struct {
	s        *Service
	tenantID string
}

var _ scim.GroupStore = groupStore{}

// CreateGroup takes a new group with everybody it names.
func (g groupStore) CreateGroup(ctx context.Context, sent scim.Group) (scim.Group, error) {
	var made scim.Group
	err := g.s.write(ctx, g.tenantID, func(ctx context.Context) error {
		var err error
		made, err = g.s.addGroup(ctx, g.tenantID, sent)
		return err
	})
	if err != nil {
		return scim.Group{}, g.s.answered(ctx, g.tenantID, err)
	}
	return made, nil
}

// GetGroup answers one group the directory sent.
func (g groupStore) GetGroup(ctx context.Context, id string, members bool) (scim.Group, error) {
	group, err := g.s.oneGroup(ctx, g.tenantID, id, members)
	if err != nil {
		return scim.Group{}, g.s.answered(ctx, g.tenantID, err)
	}
	return group, nil
}

// ReplaceGroup takes a group sent whole again. It is a patch that names everything.
func (g groupStore) ReplaceGroup(ctx context.Context, id string, sent scim.Group) (scim.Group, error) {
	patch := scim.GroupPatch{DisplayName: &sent.DisplayName, Replace: true, Add: sent.Members}
	if sent.ExternalID != "" {
		patch.ExternalID = &sent.ExternalID
	}
	var group scim.Group
	err := g.s.write(ctx, g.tenantID, func(ctx context.Context) error {
		err := g.s.changeGroup(ctx, g.tenantID, id, patch)
		if err != nil {
			return err
		}
		group, err = g.s.oneGroup(ctx, g.tenantID, id, true)
		return err
	})
	if err != nil {
		return scim.Group{}, g.s.answered(ctx, g.tenantID, err)
	}
	return group, nil
}

// PatchGroup takes a change of some of a group.
func (g groupStore) PatchGroup(ctx context.Context, id string, patch scim.GroupPatch) error {
	return g.s.answered(ctx, g.tenantID, g.s.write(ctx, g.tenantID, func(ctx context.Context) error {
		return g.s.changeGroup(ctx, g.tenantID, id, patch)
	}))
}

// DeleteGroup takes a group the directory deleted. The second time it is a 404, which directories take as done.
func (g groupStore) DeleteGroup(ctx context.Context, id string) error {
	return g.s.answered(ctx, g.tenantID, g.s.write(ctx, g.tenantID, func(ctx context.Context) error {
		return g.s.removeGroup(ctx, g.tenantID, id)
	}))
}

// ListGroups answers the groups the directory sent.
func (g groupStore) ListGroups(ctx context.Context, f scim.GroupFilter) ([]scim.Group, int, error) {
	groups, total, err := g.s.listGroups(ctx, g.tenantID, f)
	if err != nil {
		return nil, 0, g.s.answered(ctx, g.tenantID, err)
	}
	return groups, total, nil
}

// addGroup makes a group. The people it names are held before it is there, as in every other message.
func (s *Service) addGroup(ctx context.Context, tenantID string, sent scim.Group) (scim.Group, error) {
	if err := groupWords(sent.DisplayName, sent.ExternalID); err != nil {
		return scim.Group{}, err
	}
	now := s.now()
	row := store.DirectoryGroup{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, ExternalID: sent.ExternalID,
		Name: sent.DisplayName, CreatedAtMs: now, UpdatedAtMs: now,
	}
	m := moves{in: sent.Members}
	if err := s.holdMoves(ctx, tenantID, &m); err != nil {
		return scim.Group{}, err
	}
	added, err := s.groups.Add(ctx, row)
	switch {
	case err != nil:
		return scim.Group{}, fmt.Errorf("keeping a group a directory sent: %w", err)
	case !added:
		return scim.Group{}, groupTwice()
	}
	if err := s.move(ctx, row, &m); err != nil {
		return scim.Group{}, err
	}
	made := groupAnswered(row)
	made.Members = sent.Members
	return made, s.groupKept(ctx, nil, &row, groupCreated, m)
}

// changeGroup carries out what a message says of a group. One that says nothing new writes nothing.
func (s *Service) changeGroup(ctx context.Context, tenantID, id string, patch scim.GroupPatch) error {
	row, err := s.groupThere(ctx, tenantID, id)
	if err != nil {
		return err
	}
	next := row
	if patch.DisplayName != nil {
		next.Name = *patch.DisplayName
	}
	if patch.ExternalID != nil {
		next.ExternalID = *patch.ExternalID
	}
	if err := groupWords(next.Name, next.ExternalID); err != nil {
		return err
	}
	m, err := s.movesOf(ctx, id, patch)
	if err != nil {
		return err
	}
	if next == row && len(m.in)+len(m.out) == 0 {
		return nil
	}

	if err := s.holdMoves(ctx, tenantID, &m); err != nil {
		return err
	}
	if err := s.holdGroup(ctx, tenantID, id); err != nil {
		return err
	}
	if err := s.move(ctx, row, &m); err != nil {
		return err
	}
	next.UpdatedAtMs = s.now()
	changed, err := s.groups.Change(ctx, next)
	switch {
	case err != nil:
		return fmt.Errorf("writing a group of a directory: %w", err)
	case !changed:
		return groupTwice()
	}
	return s.groupKept(ctx, &row, &next, groupChanged, m)
}

// removeGroup deletes a group with the part of the company's rule and the lines of apps that name it, and closes the
// apps that nothing but it opened.
func (s *Service) removeGroup(ctx context.Context, tenantID, id string) error {
	row, err := s.groupThere(ctx, tenantID, id)
	if err != nil {
		return err
	}
	named, err := s.groups.Named(ctx, id, nil)
	if err != nil {
		return fmt.Errorf("reading whom a directory named in a group: %w", err)
	}
	before, err := s.groups.Members(ctx, id)
	if err != nil {
		return fmt.Errorf("reading who is in a group: %w", err)
	}
	if err := s.groups.HoldAccounts(ctx, before); err != nil {
		return fmt.Errorf("locking who is in a group: %w", err)
	}
	// A directory knows nothing of the company's rule and would send a refused delete for ever, so the rule gives way.
	// This holds the company, which everybody takes before one of its groups.
	if err := s.rules.GroupGone(ctx, tenantID, id); err != nil {
		return fmt.Errorf("taking a group out of its company's rule: %w", err)
	}
	if err := s.holdGroup(ctx, tenantID, id); err != nil {
		return err
	}
	// Somebody who joined since is not held. An app that they are opening by this group would be missed.
	members, err := s.groups.Members(ctx, id)
	switch {
	case err != nil:
		return fmt.Errorf("reading who is in a group: %w", err)
	case !slices.Equal(before, members):
		return errChanged
	}
	if _, err := s.groups.Delete(ctx, tenantID, id); err != nil {
		return fmt.Errorf("deleting a group of a directory: %w", err)
	}
	if err := s.askAppsAgain(ctx, members, id); err != nil {
		return err
	}
	// Only now, as the lines say which apps the group opened.
	if err := s.appLines.DropGroup(ctx, id); err != nil {
		return fmt.Errorf("deleting the lines of apps that name a group: %w", err)
	}
	return s.groupKept(ctx, &row, nil, groupDeleted, moves{out: named})
}

// groupThere returns a group of a company's directory, and refuses where there is none. One of another company's
// directory, and one a company made by hand, are answered as one that never was.
func (s *Service) groupThere(ctx context.Context, tenantID, id string) (store.DirectoryGroup, error) {
	row, err := s.groups.ByID(ctx, tenantID, id)
	switch {
	case err != nil:
		return store.DirectoryGroup{}, fmt.Errorf("reading a group of a directory: %w", err)
	case row == nil:
		return store.DirectoryGroup{}, identity.Refuse(connect.CodeNotFound, refusal.DirectoryGroupUnknown, "There is no group with that id.")
	}
	return *row, nil
}

// holdGroup locks a group that was read before, and is errChanged where it is gone meanwhile. Only messages of its
// directory change it, and those come one after the other.
func (s *Service) holdGroup(ctx context.Context, tenantID, id string) error {
	now, err := s.groups.Lock(ctx, tenantID, id)
	switch {
	case err != nil:
		return fmt.Errorf("locking a group of a directory: %w", err)
	case now == nil:
		return errChanged
	}
	return nil
}

// moves is who comes into a group by a message and who goes out of it, by the ids their directory has for them.
// accounts has the account of each who has one, and entered how many came in at once: whoever else comes in waits for
// an account, or for a place.
type moves struct {
	in, out  []string
	accounts map[string]string
	entered  int
}

// accountsOf are the accounts of those of some people who have one.
func (m moves) accountsOf(people []string) []string {
	var accounts []string
	for _, id := range people {
		if userID := m.accounts[id]; userID != "" {
			accounts = append(accounts, userID)
		}
	}
	return accounts
}

// movesOf compares what a message says of the people in a group with whom the group names now. Whoever is put in
// again, or taken out without being in, does not move.
func (s *Service) movesOf(ctx context.Context, groupID string, patch scim.GroupPatch) (moves, error) {
	if !allStorable(patch.Add) {
		return moves{}, memberUnknown()
	}
	among := slices.DeleteFunc(slices.Concat(patch.Add, patch.Remove), func(id string) bool { return !storable(id) })
	switch {
	case patch.Replace:
		among = nil // Everybody it names.
	case len(among) == 0:
		return moves{}, nil
	}
	named, err := s.groups.Named(ctx, groupID, among)
	if err != nil {
		return moves{}, fmt.Errorf("reading whom a directory named in a group: %w", err)
	}
	isNamed, comes := setOf(named), setOf(patch.Add)
	var m moves
	for _, id := range patch.Add {
		if !isNamed[id] {
			m.in = append(m.in, id)
		}
	}
	for _, id := range named {
		if !comes[id] {
			m.out = append(m.out, id)
		}
	}
	return m, nil
}

// holdMoves holds everybody who moves as they are until the transaction ends, and fills in their accounts. It locks
// the accounts first, as everybody does, so whom to lock is read before it and compared after it.
//
// Whoever comes in must be somebody this directory sent and did not delete. It answers the same of a person of another
// company, of one who never was, and of a group.
func (s *Service) holdMoves(ctx context.Context, tenantID string, m *moves) error {
	if !allStorable(m.in) {
		return memberUnknown()
	}
	moving := slices.Concat(m.in, m.out)
	if len(moving) == 0 {
		return nil
	}
	people, err := s.groups.Accounts(ctx, tenantID, moving)
	if err != nil {
		return fmt.Errorf("reading the people of a group: %w", err)
	}
	there := make(map[string]bool, len(people))
	m.accounts = make(map[string]string, len(people))
	for _, p := range people {
		there[p.ID], m.accounts[p.ID] = !p.Deleted, p.UserID
	}
	for _, id := range m.in {
		if !there[id] {
			return memberUnknown()
		}
	}
	if err := s.groups.HoldAccounts(ctx, m.accountsOf(moving)); err != nil {
		return fmt.Errorf("locking the accounts of a group: %w", err)
	}
	held, err := s.groups.HoldPeople(ctx, tenantID, moving)
	switch {
	case err != nil:
		return fmt.Errorf("locking the people of a group: %w", err)
	case !slices.Equal(people, held):
		return errChanged
	}
	return nil
}

// move writes who comes into a group and who goes out of it. The caller holds them all, and the group. Whoever has an
// account and a place in the company is in at once, and whoever has none yet is named and comes in with their place.
// Whoever goes out loses, in this transaction, what the group opened for them.
func (s *Service) move(ctx context.Context, row store.DirectoryGroup, m *moves) error {
	var moved []string
	if len(m.out) > 0 {
		if err := s.groups.Drop(ctx, row.ID, m.out); err != nil {
			return fmt.Errorf("taking people out of a group: %w", err)
		}
		gone, err := s.groups.TakeOut(ctx, row.ID, m.accountsOf(m.out))
		if err != nil {
			return fmt.Errorf("ending the places in a group: %w", err)
		}
		moved = gone
	}
	if len(m.in) > 0 {
		if err := s.groups.Put(ctx, row.ID, m.in); err != nil {
			return fmt.Errorf("naming people in a group: %w", err)
		}
		sizes, err := s.groups.Sizes(ctx, []string{row.ID})
		switch {
		case err != nil:
			return fmt.Errorf("counting the people in a group: %w", err)
		case sizes[row.ID] > scim.MaxGroupMembers:
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.DirectoryGroupFull,
				fmt.Sprintf("A group has at most %d people.", scim.MaxGroupMembers))
		}
		entered, err := s.groups.LetIn(ctx, row.TenantID, row.ID, m.accountsOf(m.in), s.now())
		if err != nil {
			return fmt.Errorf("letting people into a group: %w", err)
		}
		m.entered = len(entered)
		moved = append(moved, entered...)
	}
	return s.askAppsAgain(ctx, moved, row.ID)
}

// askAppsAgain has whatever some accounts have open asked again whether it still opens, and as what, after they came
// into groups or went out of them. Only those are asked about who are inside something that may hang on the groups: a
// group of thousands that opens nothing moves with one read.
func (s *Service) askAppsAgain(ctx context.Context, userIDs []string, groupIDs ...string) error {
	if len(userIDs) == 0 {
		return nil
	}
	inside, err := s.groups.Inside(ctx, userIDs, groupIDs)
	if err != nil {
		return fmt.Errorf("reading who of a group is inside an app: %w", err)
	}
	for _, userID := range inside {
		if _, err := s.apps.Recheck(ctx, identity.ProjectOf(ctx).ID, userID, whyGroupMoved); err != nil {
			return fmt.Errorf("asking the apps of an account again: %w", err)
		}
	}
	return nil
}

// joinsGroups makes somebody who got an account, or their place back, a member of the groups their directory named
// them in. It is called in the transaction that gave them their place: by takeIn once the row has its account, and by
// Arrived where the row of whoever has the address had one already, as an admin had taken them out and invited them
// back. It does nothing for a row without an account or an account without a place, and a second call changes nothing.
//
// The caller holds the account and has written the row. A message that names them at the same moment waits at one of
// the two, so whichever is second sees what the first wrote.
func (s *Service) joinsGroups(ctx context.Context, row identity.DirectoryHuman) error {
	if row.UserID == "" {
		return nil
	}
	groups, err := s.groups.Join(ctx, row.TenantID, row.ID, row.UserID, s.now())
	if err != nil {
		return fmt.Errorf("letting a joiner into their groups: %w", err)
	}
	if len(groups) == 0 {
		return nil
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.logger).Info("group_joiner_in",
			refusal.ProjectID(row.ProjectID), refusal.TenantID(row.TenantID),
			zap.String("directory_human_id", row.ID), zap.Int("groups", len(groups)))
	})
	return s.askAppsAgain(ctx, []string{row.UserID}, groups...)
}

// leavesGroups takes somebody the directory deleted out of whom it names in its groups. It is called in the transaction
// that takes their row out of the directory: by strike, and by whatever else removes a row, also one that never had an
// account. Their places in the groups themselves end with the one in the company, by whoever ends that.
func (s *Service) leavesGroups(ctx context.Context, humanID string) error {
	if err := s.groups.DropHuman(ctx, humanID); err != nil {
		return fmt.Errorf("taking somebody out of the groups that name them: %w", err)
	}
	return nil
}

// oneGroup answers one group of a directory.
func (s *Service) oneGroup(ctx context.Context, tenantID, id string, members bool) (scim.Group, error) {
	row, err := s.groupThere(ctx, tenantID, id)
	if err != nil {
		return scim.Group{}, err
	}
	groups := []scim.Group{groupAnswered(row)}
	if members {
		if err := s.fillGroups(ctx, groups); err != nil {
			return scim.Group{}, err
		}
	}
	return groups[0], nil
}

// listGroups answers the groups of a directory, oldest id first, or those that match what it looks for, and how many
// there are of them. Where members are asked for, a page ends before it would name more people than one group may
// have; the directory asks for the rest from where it ends.
func (s *Service) listGroups(ctx context.Context, tenantID string, f scim.GroupFilter) ([]scim.Group, int, error) {
	var match *store.GroupsMatch
	if f.Filtered {
		match = &store.GroupsMatch{ID: f.ID, Name: f.DisplayName, ExternalID: f.ExternalID}
		if !allStorable([]string{f.ID, f.DisplayName, f.ExternalID}) {
			return nil, 0, nil
		}
	}
	total, err := s.groups.Count(ctx, tenantID, match)
	if err != nil {
		return nil, 0, fmt.Errorf("counting the groups of a directory: %w", err)
	}
	if f.Count == 0 {
		return nil, total, nil
	}
	rows, err := s.groups.List(ctx, tenantID, match, f.StartIndex-1, f.Count)
	if err != nil {
		return nil, 0, fmt.Errorf("reading the groups of a directory: %w", err)
	}
	groups := make([]scim.Group, len(rows))
	for i, row := range rows {
		groups[i] = groupAnswered(row)
	}
	if !f.Members || len(groups) == 0 {
		return groups, total, nil
	}
	sizes, err := s.groups.Sizes(ctx, idsOf(groups))
	if err != nil {
		return nil, 0, fmt.Errorf("counting the people in groups: %w", err)
	}
	groups = groups[:fitting(groups, sizes)]
	return groups, total, s.fillGroups(ctx, groups)
}

// fitting is how many of some groups, from the first, are answered in one page with everybody in them. It is never
// none, so whoever reads page after page comes to the end.
func fitting(groups []scim.Group, sizes map[string]int) int {
	people := 0
	for i, group := range groups {
		people += sizes[group.ID]
		if i > 0 && people > scim.MaxGroupMembers {
			return i
		}
	}
	return len(groups)
}

// fillGroups reads whom each of some groups names, in one read.
func (s *Service) fillGroups(ctx context.Context, groups []scim.Group) error {
	people, err := s.groups.People(ctx, idsOf(groups))
	if err != nil {
		return fmt.Errorf("reading the people of groups: %w", err)
	}
	in := make(map[string][]string, len(groups))
	for _, p := range people {
		in[p.GroupID] = append(in[p.GroupID], p.HumanID)
	}
	for i := range groups {
		groups[i].Members = in[groups[i].ID]
	}
	return nil
}

// groupSettings are the settings of a group by the names of the contract, and none where there is no group.
func groupSettings(row *store.DirectoryGroup) map[string]any {
	if row == nil {
		return nil
	}
	return map[string]any{"name": row.Name}
}

// groupKept writes the line in the company's audit list about a group, and one in the log once the change is kept.
// was is nil for a new group, and now for one that is gone. Both say how many people moved, and never who. What the
// group is called stands in the list alone.
func (s *Service) groupKept(ctx context.Context, was, now *store.DirectoryGroup, what string, m moves) error {
	row, renamed, waiting := cmp.Or(now, was), was != nil && now != nil && was.Name != now.Name, len(m.in)-m.entered
	said := map[string]any{
		"what": what, "added": len(m.in), "removed": len(m.out), "waiting": waiting, "renamed": renamed,
	}
	changes, err := identity.ChangesBetween(groupSettings(was), groupSettings(now))
	if err != nil {
		return fmt.Errorf("listing what changed in a group: %w", err)
	}
	if len(changes) > 0 {
		said["changes"] = changes
	}
	details, err := json.Marshal(said)
	if err != nil {
		return fmt.Errorf("writing what changed in a group as JSON: %w", err)
	}
	err = s.events.Audit(ctx, identity.AuditEvent{
		EventType: lineGroup, TenantID: row.TenantID, Target: row.ID, Success: true, Details: details,
	})
	if err != nil {
		return fmt.Errorf("writing the audit line of a group: %w", err)
	}
	by := identity.CallerOf(ctx).By()
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.logger).Info("group_"+what,
			refusal.ProjectID(row.ProjectID), refusal.TenantID(row.TenantID), zap.String("group_id", row.ID), zap.String("by", by),
			zap.Int("added", len(m.in)), zap.Int("removed", len(m.out)), zap.Int("waiting", waiting), zap.Bool("renamed", renamed))
	})
	return nil
}

// groupAnswered is a group as its directory is answered, without the people in it.
func groupAnswered(row store.DirectoryGroup) scim.Group {
	return scim.Group{
		ID: row.ID, ExternalID: row.ExternalID, DisplayName: row.Name,
		CreatedAt: time.UnixMilli(row.CreatedAtMs), UpdatedAt: time.UnixMilli(row.UpdatedAtMs),
	}
}

// groupWords refuses a name of a group, or the id its directory knows it by, that cannot be kept or be shown on one
// line. A good one is kept as it was sent, so that the directory finds it again by the same words.
func groupWords(name, externalID string) error {
	for _, word := range []string{name, externalID} {
		if !oneLine(word, mostGroupWord) {
			return groupUnusable("The name or the id of the group is too long or holds characters that cannot be shown.")
		}
	}
	if strings.TrimSpace(name) == "" {
		return groupUnusable("A group needs a name.")
	}
	return nil
}

func groupUnusable(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.DirectoryNameUnusable, say)
}

func groupTwice() error {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.DirectoryGroupTwice, "Another group of your directory already has this id.")
}

func memberUnknown() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.DirectoryGroupMemberUnknown,
		"A member of the group is nobody your directory sent. Send the person first.")
}

func setOf(ids []string) map[string]bool {
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set
}

func idsOf(groups []scim.Group) []string {
	ids := make([]string, len(groups))
	for i, group := range groups {
		ids[i] = group.ID
	}
	return ids
}
