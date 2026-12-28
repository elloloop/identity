package tenant

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// groupsNow is the time in the tests of groups, and groupsHour an hour of it.
const (
	groupsNow  = int64(1_800_000_000_000)
	groupsHour = int64(60 * 60 * 1000)
)

var errGroupsFault = errors.New("the database went away")

// groupsBench is the service on the real tables, with the accounts and the apps of other parts beside it.
type groupsBench struct {
	*Service
	db     *store.DB
	people *groupsPeople
	apps   *groupsApps
	logs   *observer.ObservedLogs
}

// newGroupsBench makes the service in a project of its own, which an admin named alice calls.
func newGroupsBench(t *testing.T, change ...func(*pgxpool.Config)) (*groupsBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zapcore.DebugLevel)
	b := &groupsBench{
		db: db, people: &groupsPeople{users: store.NewUsers(db)}, logs: logs,
		apps: &groupsApps{
			db: db, groups: store.NewGroups(db), holds: store.NewSessions(db), sessions: store.NewAppSessions(db),
			by: map[string]string{},
		},
	}
	b.Service = New(Deps{
		DB: db, Groups: store.NewGroups(db), AppLines: store.NewAppLines(db), People: b.people, Apps: b.apps, Log: zap.New(core),
	})
	b.now = func() int64 { return groupsNow }
	return b, identity.WithCaller(ctx, identity.Caller{UserID: "alice", Claims: identity.Claims{Kind: identity.ClaimPerson}})
}

// made makes a group with these accounts in it.
func (b *groupsBench) made(ctx context.Context, t *testing.T, name string, userIDs ...string) store.Group {
	t.Helper()
	group, err := b.CreateGroup(ctx, name, "About "+name)
	require.NoError(t, err)
	for _, userID := range userIDs {
		require.NoError(t, b.AddToGroup(ctx, group.ID, userID))
	}
	b.apps.asked = nil
	b.logs.TakeAll()
	return group
}

// in returns who is in a group by the table, in the order of their ids.
func (b *groupsBench) in(ctx context.Context, t *testing.T, groupID string) []string {
	t.Helper()
	ids, err := b.d.Groups.Members(ctx, groupID)
	require.NoError(t, err)
	return ids
}

// kept returns what is in the table for a group, or nil.
func (b *groupsBench) kept(ctx context.Context, t *testing.T, groupID string) *store.Group {
	t.Helper()
	group, err := b.d.Groups.ByID(ctx, groupID)
	require.NoError(t, err)
	return group
}

// said returns the lines of the log since it was last asked, by what each says happened.
func (b *groupsBench) said() []string {
	var lines []string
	for _, line := range b.logs.TakeAll() {
		lines = append(lines, line.Message)
	}
	return lines
}

// app adds an app that a line opens to a group, or to everybody where groupID is empty.
func (b *groupsBench) app(ctx context.Context, t *testing.T, clientID, groupID string) {
	t.Helper()
	projectID, kind := identity.ProjectOf(ctx).ID, "group"
	if groupID == "" {
		kind = "everyone"
	}
	for _, add := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent,
			access_token_seconds, id_token_seconds, revision, created_at_ms, updated_at_ms)
			VALUES ($1, $2, 'Books', 'public', '[]', '[]', true, false, 300, 300, 1, 1, 1)`, []any{projectID, clientID}},
		{`INSERT INTO apps (project_id, client_id, updated_by, updated_at_ms) VALUES ($1, $2, 'alice', 1)`, []any{projectID, clientID}},
		{
			`INSERT INTO app_access (project_id, client_id, position, who_kind, who) VALUES ($1, $2, 0, $3, $4)`,
			[]any{projectID, clientID, kind, groupID},
		},
	} {
		_, err := b.db.Exec(ctx, add.sql, add.args...)
		require.NoError(t, err)
	}
	b.apps.by[clientID] = groupID
}

// groupsHuman adds a person to the project of ctx, and groupsNonHuman an identity that alice's account owns.
func groupsHuman(ctx context.Context, t *testing.T, db *store.DB, id string) string {
	t.Helper()
	return groupsAccount(ctx, t, db, id, identity.UserKindHuman)
}

func groupsNonHuman(ctx context.Context, t *testing.T, db *store.DB, id string) string {
	t.Helper()
	return groupsAccount(ctx, t, db, id, identity.UserKindNonHuman)
}

func groupsAccount(ctx context.Context, t *testing.T, db *store.DB, id, kind string) string {
	t.Helper()
	projectID, owner := identity.ProjectOf(ctx).ID, ""
	if kind == identity.UserKindNonHuman {
		owner = "alice"
	}
	id = projectID + "-" + id
	_, err := db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Somebody', $3, $4, 1, 1)`, id, projectID, kind, owner)
	require.NoError(t, err)
	return id
}

// groupsPeople reads the real accounts. With err set it reads none.
type groupsPeople struct {
	People
	users *store.Users
	err   error
}

func (p *groupsPeople) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.users.Lock(ctx, userIDs...)
}

func (p *groupsPeople) Some(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.users.Some(ctx, userIDs)
}

// groupsApps opens apps by the groups people are in. by is the group that opens each app, and is empty for an app that
// opens by something else. It locks and reads in the order the apps part does. With err set it cannot be asked.
type groupsApps struct {
	identity.Apps
	db       *store.DB
	groups   *store.Groups
	holds    *store.Sessions
	sessions *store.AppSessions
	by       map[string]string
	err      error

	mu    sync.Mutex
	asked []string // the accounts it was asked about again, by changes that were kept
}

// open lets somebody into an app, and says whether it did.
func (a *groupsApps) open(ctx context.Context, clientID, userID string) (opened bool, err error) {
	err = a.db.InTx(ctx, func(ctx context.Context) error {
		if may, err := a.holds.HoldAccount(ctx, userID); err != nil || !may {
			return err
		}
		if a.by[clientID] != "" {
			if group, err := a.groups.Lock(ctx, a.by[clientID]); err != nil || group == nil {
				return err
			}
		}
		if opened, err = a.lets(ctx, clientID, userID); err != nil || !opened {
			return err
		}
		return a.sessions.Insert(ctx, store.AppSessionRow{AppSession: identity.AppSession{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, ClientID: clientID, UserID: userID, SID: identity.NewID(),
			BeganAtMs: groupsNow, ExpiresAtMs: groupsNow + groupsHour,
		}})
	})
	return opened && err == nil, err
}

func (a *groupsApps) lets(ctx context.Context, clientID, userID string) (bool, error) {
	if a.by[clientID] == "" {
		return true, nil
	}
	in, err := a.groups.OfUser(ctx, userID)
	return slices.ContainsFunc(in, func(g store.Group) bool { return g.ID == a.by[clientID] }), err
}

// inside returns the apps somebody is inside of, in the order of the alphabet.
func (a *groupsApps) inside(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	live, err := a.sessions.Live(ctx, store.AppSessionsOf{UserID: userID}, groupsNow)
	require.NoError(t, err)
	apps := make([]string, 0, len(live))
	for _, session := range live {
		apps = append(apps, session.ClientID)
	}
	slices.Sort(apps)
	return apps
}

func (a *groupsApps) Recheck(ctx context.Context, projectID, userID, why string) (int, error) {
	if a.err != nil {
		return 0, a.err
	}
	if projectID != identity.ProjectOf(ctx).ID || !slices.Contains(identity.EndReasons, why) {
		return 0, errors.New("asked about another project, or for no reason")
	}
	store.After(ctx, func(context.Context) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.asked = append(a.asked, userID)
	})
	live, err := a.sessions.Live(ctx, store.AppSessionsOf{UserID: userID}, groupsNow)
	if err != nil {
		return 0, err
	}
	ended := 0
	for _, session := range live {
		stays, err := a.lets(ctx, session.ClientID, userID)
		if err != nil {
			return 0, err
		}
		if stays {
			continue
		}
		if _, err := a.sessions.EndOne(ctx, session.ID, why, groupsNow); err != nil {
			return 0, err
		}
		ended++
	}
	return ended, nil
}

// groupsRefused fails unless err is that refusal.
func groupsRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
}

func TestServiceCreateGroup(t *testing.T) {
	t.Parallel()
	b, ctx := newGroupsBench(t)

	made, err := b.CreateGroup(ctx, "  Crew ", " Who sails\t")
	require.NoError(t, err)
	assert.NotEmpty(t, made.ID)
	want := store.Group{
		ID: made.ID, ProjectID: identity.ProjectOf(ctx).ID, Name: "Crew", Description: "Who sails", CreatedBy: "alice",
		CreatedAtMs: groupsNow, UpdatedAtMs: groupsNow,
	}
	assert.Equal(t, want, made)
	assert.Equal(t, &want, b.kept(ctx, t, made.ID))
	lines := b.logs.TakeAll()
	require.Len(t, lines, 1)
	assert.Equal(t, "group_created", lines[0].Message)
	assert.Equal(t, map[string]any{"project_id": want.ProjectID, "group_id": made.ID, "by": "alice"}, lines[0].ContextMap())

	_, err = b.CreateGroup(ctx, " \t", "Who sails")
	groupsRefused(t, err, connect.CodeInvalidArgument, refusal.GroupInvalid)
	_, err = b.CreateGroup(ctx, "Crew", "")
	groupsRefused(t, err, connect.CodeAlreadyExists, refusal.GroupNameTaken)
	groups, _, err := b.ListGroups(ctx, "", "", 0)
	require.NoError(t, err)
	assert.Equal(t, []store.Group{want}, groups)
	assert.Empty(t, b.said(), "what was refused is no change")

	byKey, err := b.CreateGroup(identity.WithCaller(ctx, identity.Caller{Credential: "deploy"}), "Deck", "")
	require.NoError(t, err)
	assert.Equal(t, "credential:deploy", byKey.CreatedBy)
}

func TestServiceChangeGroup(t *testing.T) {
	t.Parallel()
	b, ctx := newGroupsBench(t)
	was := b.made(ctx, t, "Crew")
	b.made(ctx, t, "Deck")
	later := groupsNow + groupsHour
	b.now = func() int64 { return later }

	want := was
	want.Name, want.UpdatedAtMs = "Sailors", later
	got, err := b.ChangeGroup(ctx, was.ID, " Sailors ", "")
	require.NoError(t, err)
	assert.Equal(t, want, got, "the description stays")
	assert.Equal(t, &want, b.kept(ctx, t, was.ID))
	assert.Equal(t, []string{"group_changed"}, b.said())

	want.Description = "Who sails"
	got, err = b.ChangeGroup(ctx, was.ID, "", "Who sails")
	require.NoError(t, err)
	assert.Equal(t, want, got, "the name stays")
	assert.Equal(t, &want, b.kept(ctx, t, was.ID))
	assert.Equal(t, []string{"group_changed"}, b.said())

	b.now = func() int64 { return later + groupsHour }
	for _, same := range [][2]string{{"", ""}, {" ", "\t"}, {"Sailors", "Who sails"}} {
		got, err = b.ChangeGroup(ctx, was.ID, same[0], same[1])
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	assert.Equal(t, &want, b.kept(ctx, t, was.ID), "nothing changed, so nothing is written")

	for name, test := range map[string]struct {
		id, name, description string
		code                  connect.Code
		reason                refusal.Reason
	}{
		"a name another has": {was.ID, "Deck", "", connect.CodeAlreadyExists, refusal.GroupNameTaken},
		"a name of two lines": {
			was.ID, "Crew\nand deck", "", connect.CodeInvalidArgument, refusal.GroupInvalid,
		},
		"unknown":      {identity.NewID(), "Hold", "", connect.CodeNotFound, refusal.GroupUnknown},
		"no id":        {"", "Hold", "", connect.CodeInvalidArgument, refusal.GroupInvalid},
		"no id at all": {"\x00", "Hold", "", connect.CodeInvalidArgument, refusal.GroupInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := b.ChangeGroup(ctx, test.id, test.name, test.description)
			groupsRefused(t, err, test.code, test.reason)
		})
	}
	assert.Equal(t, &want, b.kept(ctx, t, was.ID))
	assert.Empty(t, b.said())
	assert.Empty(t, b.apps.asked, "who may open an app does not hang on a name")
}

func TestServiceDeleteGroup(t *testing.T) {
	t.Parallel()

	t.Run("with two members", func(t *testing.T) {
		t.Parallel()
		b, ctx := newGroupsBench(t)
		ann, bob := groupsHuman(ctx, t, b.db, "ann"), groupsHuman(ctx, t, b.db, "bob")
		crew, deck := b.made(ctx, t, "Crew", ann, bob), b.made(ctx, t, "Deck", ann)
		b.app(ctx, t, "books", crew.ID)
		b.app(ctx, t, "maps", deck.ID)
		b.app(ctx, t, "wiki", "")
		for _, app := range []string{"books", "maps", "wiki"} {
			_, err := b.apps.open(ctx, app, ann)
			require.NoError(t, err)
			_, err = b.apps.open(ctx, app, bob)
			require.NoError(t, err)
		}
		require.Equal(t, []string{"books", "maps", "wiki"}, b.apps.inside(ctx, t, ann))
		require.Equal(t, []string{"books", "wiki"}, b.apps.inside(ctx, t, bob))

		require.NoError(t, b.DeleteGroup(ctx, crew.ID))
		assert.Nil(t, b.kept(ctx, t, crew.ID))
		assert.Empty(t, b.in(ctx, t, crew.ID))
		assert.Equal(t, []string{ann, bob}, b.apps.asked)
		assert.Equal(t, []string{"maps", "wiki"}, b.apps.inside(ctx, t, ann), "what another group or everybody's line opened stays")
		assert.Equal(t, []string{"wiki"}, b.apps.inside(ctx, t, bob))
		lines, err := b.d.AppLines.Of(ctx, "books", "maps", "wiki")
		require.NoError(t, err)
		named := make([]string, 0, len(lines))
		for _, line := range lines {
			named = append(named, line.ClientID)
		}
		assert.Equal(t, []string{"maps", "wiki"}, named, "no app names the group any more")
		said := b.logs.TakeAll()
		require.Len(t, said, 1)
		assert.Equal(t, "group_deleted", said[0].Message)
		assert.Equal(t, map[string]any{
			"project_id": identity.ProjectOf(ctx).ID, "group_id": crew.ID, "by": "alice", "members": int64(2),
		}, said[0].ContextMap())
	})

	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		b, ctx := newGroupsBench(t)
		crew := b.made(ctx, t, "Crew")
		require.NoError(t, b.DeleteGroup(ctx, crew.ID))
		assert.Nil(t, b.kept(ctx, t, crew.ID))
		assert.Empty(t, b.apps.asked)
		groupsRefused(t, b.DeleteGroup(ctx, crew.ID), connect.CodeNotFound, refusal.GroupUnknown)
	})

	t.Run("no id", func(t *testing.T) {
		t.Parallel()
		b, ctx := newGroupsBench(t)
		groupsRefused(t, b.DeleteGroup(ctx, ""), connect.CodeInvalidArgument, refusal.GroupInvalid)
	})

	t.Run("the apps cannot be asked", func(t *testing.T) {
		t.Parallel()
		b, ctx := newGroupsBench(t)
		ann := groupsHuman(ctx, t, b.db, "ann")
		crew := b.made(ctx, t, "Crew", ann)
		b.app(ctx, t, "books", crew.ID)
		b.apps.err = errGroupsFault
		require.ErrorIs(t, b.DeleteGroup(ctx, crew.ID), errGroupsFault)
		assert.Equal(t, &crew, b.kept(ctx, t, crew.ID), "the group stays")
		assert.Equal(t, []string{ann}, b.in(ctx, t, crew.ID))
		lines, err := b.d.AppLines.Of(ctx, "books")
		require.NoError(t, err)
		assert.Len(t, lines, 1)
		assert.Empty(t, b.said())
	})
}

func TestServiceListGroups(t *testing.T) {
	t.Parallel()
	b, ctx := newGroupsBench(t)
	for _, name := range []string{"Deck", "All of 100%", "Crew", "Day crew"} {
		b.made(ctx, t, name)
	}
	listed := func(name, cursor string, limit int) ([]string, string) {
		t.Helper()
		groups, next, err := b.ListGroups(ctx, name, cursor, limit)
		require.NoError(t, err)
		names := make([]string, 0, len(groups))
		for _, group := range groups {
			names = append(names, group.Name)
		}
		return names, next
	}

	for name, test := range map[string]struct {
		name string
		want []string
	}{
		"all":                          {"", []string{"All of 100%", "Crew", "Day crew", "Deck"}},
		"a part of a name in capitals": {" CREW ", []string{"Crew", "Day crew"}},
		"a per cent sign":              {"%", []string{"All of 100%"}},
		"no name has it":               {"Hold", []string{}},
		"no text the database takes":   {"Crew\x00", []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, next := listed(test.name, "", 0)
			assert.Equal(t, test.want, got)
			assert.Empty(t, next)
		})
	}

	t.Run("a page and the next, with one added between", func(t *testing.T) {
		first, next := listed("", "", 2)
		assert.Equal(t, []string{"All of 100%", "Crew"}, first)
		require.NotEmpty(t, next)
		b.made(ctx, t, "Beta")
		second, next := listed("", next, 2)
		assert.Equal(t, []string{"Day crew", "Deck"}, second)
		assert.Empty(t, next, "a last page that is full is the last all the same")
	})

	t.Run("a cursor of no list", func(t *testing.T) {
		_, _, err := b.ListGroups(ctx, "", "%", 2)
		groupsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
	})

	t.Run("how many a page has", func(t *testing.T) {
		b, ctx := newGroupsBench(t)
		for n := range usualGroups + 1 {
			b.made(ctx, t, "Group "+strconv.Itoa(100+n))
		}
		groups, next, err := b.ListGroups(ctx, "", "", 0)
		require.NoError(t, err)
		assert.Len(t, groups, usualGroups)
		assert.NotEmpty(t, next)
		groups, next, err = b.ListGroups(ctx, "", "", 100_000)
		require.NoError(t, err)
		assert.Len(t, groups, usualGroups+1)
		assert.Empty(t, next)
	})
}

func TestServiceAddToGroup(t *testing.T) {
	t.Parallel()
	b, ctx := newGroupsBench(t)
	ann, robot := groupsHuman(ctx, t, b.db, "ann"), groupsNonHuman(ctx, t, b.db, "robot")
	crew := b.made(ctx, t, "Crew")

	require.NoError(t, b.AddToGroup(ctx, crew.ID, ann))
	assert.Equal(t, []string{ann}, b.in(ctx, t, crew.ID))
	assert.Equal(t, []string{ann}, b.apps.asked, "a group can give another role in an app")
	lines := b.logs.TakeAll()
	require.Len(t, lines, 1)
	assert.Equal(t, "group_member_added", lines[0].Message)
	assert.Equal(t, map[string]any{
		"project_id": identity.ProjectOf(ctx).ID, "group_id": crew.ID, "by": "alice", "user_id": ann,
	}, lines[0].ContextMap())

	require.NoError(t, b.AddToGroup(ctx, crew.ID, ann))
	assert.Equal(t, []string{ann}, b.apps.asked, "they are in it, so nothing changed")
	assert.Empty(t, b.said())

	byRobot := identity.WithCaller(ctx, identity.Caller{UserID: "bot", Claims: identity.Claims{Kind: identity.ClaimNonHuman}})
	for name, test := range map[string]struct {
		ctx             context.Context
		groupID, userID string
		code            connect.Code
		reason          refusal.Reason
	}{
		"no such account":                   {ctx, crew.ID, identity.NewID(), connect.CodeNotFound, refusal.GroupAccountUnknown},
		"no such group":                     {ctx, identity.NewID(), ann, connect.CodeNotFound, refusal.GroupUnknown},
		"no group named":                    {ctx, "", ann, connect.CodeInvalidArgument, refusal.GroupInvalid},
		"no account named":                  {ctx, crew.ID, "", connect.CodeInvalidArgument, refusal.GroupInvalid},
		"a non-human identity by another":   {byRobot, crew.ID, robot, connect.CodePermissionDenied, refusal.GroupAccountUnknown},
		"another's, into a group of nobody": {byRobot, identity.NewID(), robot, connect.CodePermissionDenied, refusal.GroupAccountUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			groupsRefused(t, b.AddToGroup(test.ctx, test.groupID, test.userID), test.code, test.reason)
		})
	}
	assert.Equal(t, []string{ann}, b.in(ctx, t, crew.ID))

	require.NoError(t, b.AddToGroup(ctx, crew.ID, robot), "a person puts a non-human identity into a group")
	bob := groupsHuman(ctx, t, b.db, "bob")
	require.NoError(t, b.AddToGroup(byRobot, crew.ID, bob), "a non-human admin puts a person into a group")
	assert.ElementsMatch(t, []string{ann, bob, robot}, b.in(ctx, t, crew.ID))

	carl := groupsHuman(ctx, t, b.db, "carl")
	b.apps.err = errGroupsFault
	require.ErrorIs(t, b.AddToGroup(ctx, crew.ID, carl), errGroupsFault)
	assert.NotContains(t, b.in(ctx, t, crew.ID), carl, "a change that is not whole is not kept")
	b.people.err = errGroupsFault
	require.ErrorIs(t, b.AddToGroup(ctx, crew.ID, carl), errGroupsFault)
}

func TestServiceRemoveFromGroup(t *testing.T) {
	t.Parallel()
	b, ctx := newGroupsBench(t)
	ann, bob := groupsHuman(ctx, t, b.db, "ann"), groupsHuman(ctx, t, b.db, "bob")
	robot := groupsNonHuman(ctx, t, b.db, "robot")
	crew := b.made(ctx, t, "Crew", ann, bob, robot)
	b.app(ctx, t, "books", crew.ID)
	b.app(ctx, t, "wiki", "")
	for _, app := range []string{"books", "wiki"} {
		opened, err := b.apps.open(ctx, app, ann)
		require.NoError(t, err)
		require.True(t, opened)
	}

	require.NoError(t, b.RemoveFromGroup(ctx, crew.ID, ann))
	assert.NotContains(t, b.in(ctx, t, crew.ID), ann)
	assert.Equal(t, []string{ann}, b.apps.asked)
	assert.Equal(t, []string{"wiki"}, b.apps.inside(ctx, t, ann), "the app the group opened is closed")
	assert.Equal(t, []string{"group_member_removed"}, b.said())

	require.NoError(t, b.RemoveFromGroup(ctx, crew.ID, ann), "not in it")
	require.NoError(t, b.RemoveFromGroup(ctx, crew.ID, identity.NewID()), "an account that is gone")
	assert.Equal(t, []string{ann}, b.apps.asked)
	assert.Empty(t, b.said())

	byRobot := identity.WithCaller(ctx, identity.Caller{UserID: "bot", Claims: identity.Claims{Kind: identity.ClaimNonHuman}})
	groupsRefused(t, b.RemoveFromGroup(byRobot, crew.ID, robot), connect.CodePermissionDenied, refusal.GroupAccountUnknown)
	groupsRefused(t, b.RemoveFromGroup(ctx, identity.NewID(), bob), connect.CodeNotFound, refusal.GroupUnknown)
	groupsRefused(t, b.RemoveFromGroup(ctx, identity.NewID(), identity.NewID()), connect.CodeNotFound, refusal.GroupUnknown)
	groupsRefused(t, b.RemoveFromGroup(ctx, crew.ID, ""), connect.CodeInvalidArgument, refusal.GroupInvalid)
	assert.ElementsMatch(t, []string{bob, robot}, b.in(ctx, t, crew.ID))

	b.apps.err = errGroupsFault
	require.ErrorIs(t, b.RemoveFromGroup(ctx, crew.ID, bob), errGroupsFault)
	assert.Contains(t, b.in(ctx, t, crew.ID), bob, "nobody leaves a group while their apps stay open")
	b.apps.err = nil
	require.NoError(t, b.RemoveFromGroup(byRobot, crew.ID, bob), "a non-human admin moves people")
	require.NoError(t, b.RemoveFromGroup(ctx, crew.ID, robot))
	assert.Empty(t, b.in(ctx, t, crew.ID))
}

func TestServiceGroupMembers(t *testing.T) {
	t.Parallel()
	b, ctx := newGroupsBench(t)
	ann, bob := groupsHuman(ctx, t, b.db, "ann"), groupsHuman(ctx, t, b.db, "bob")
	crew, empty := b.made(ctx, t, "Crew", bob, ann), b.made(ctx, t, "Empty")

	users, _, err := b.GroupMembers(ctx, crew.ID, "", 0)
	require.NoError(t, err)
	require.Len(t, users, 2)
	assert.Equal(t, []string{ann, bob}, []string{users[0].ID, users[1].ID}, "in the order of their ids")

	users, _, err = b.GroupMembers(ctx, empty.ID, "", 0)
	require.NoError(t, err)
	assert.Empty(t, users)

	_, _, err = b.GroupMembers(ctx, identity.NewID(), "", 0)
	groupsRefused(t, err, connect.CodeNotFound, refusal.GroupUnknown)
	_, _, err = b.GroupMembers(ctx, "", "", 0)
	groupsRefused(t, err, connect.CodeInvalidArgument, refusal.GroupInvalid)

	b.people.err = errGroupsFault
	users, _, err = b.GroupMembers(ctx, crew.ID, "", 0)
	require.ErrorIs(t, err, errGroupsFault)
	assert.Empty(t, users)
}

// TestServiceKeepsToTheProjectsGroups holds that whoever governs the project's groups neither sees nor changes one of a
// company by these calls, and that both can have one of the same name.
func TestServiceKeepsToTheProjectsGroups(t *testing.T) {
	t.Parallel()
	b, ctx := newGroupsBench(t)
	bob, own := groupsHuman(ctx, t, b.db, "bob"), b.made(ctx, t, "Crew")
	theirs := store.Group{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: "acme", Name: "Crew", CreatedBy: "somebody",
		CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	added, err := b.d.Groups.Add(ctx, theirs)
	require.NoError(t, err)
	require.True(t, added)
	_, err = b.d.Groups.Put(ctx, theirs.ID, bob, 1)
	require.NoError(t, err)

	for name, call := range map[string]func(groupID string) error{
		"it is changed": func(groupID string) error {
			_, err := b.ChangeGroup(ctx, groupID, "Deck", "")
			return err
		},
		"it is deleted":         func(groupID string) error { return b.DeleteGroup(ctx, groupID) },
		"somebody is put in":    func(groupID string) error { return b.AddToGroup(ctx, groupID, bob) },
		"somebody is taken out": func(groupID string) error { return b.RemoveFromGroup(ctx, groupID, bob) },
		"its members are listed": func(groupID string) error {
			_, _, err := b.GroupMembers(ctx, groupID, "", 0)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			groupsRefused(t, call(theirs.ID), connect.CodeNotFound, refusal.GroupUnknown)
			assert.Equal(t, &theirs, b.kept(ctx, t, theirs.ID))
			assert.Equal(t, []string{bob}, b.in(ctx, t, theirs.ID))
			assert.Empty(t, b.said())
			assert.Empty(t, b.apps.asked)
		})
	}

	groups, next, err := b.ListGroups(ctx, "", "", 0)
	require.NoError(t, err)
	assert.Empty(t, next)
	assert.Equal(t, []store.Group{own}, groups)
}

func TestTidyGroup(t *testing.T) {
	t.Parallel()
	longest, long := strings.Repeat("ü", mostGroupName), strings.Repeat("ü", mostGroupDescription)
	for name, test := range map[string]struct {
		name, description         string
		wantName, wantDescription string
		refused                   bool
	}{
		"both":                             {" Crew ", "\tWho sails\n", "Crew", "Who sails", false},
		"no description":                   {"Crew", " ", "Crew", "", false},
		"each as long as it may be":        {longest, long, longest, long, false},
		"a blank name":                     {name: " \t", description: "Who sails", refused: true},
		"no name":                          {refused: true},
		"a name one character too long":    {name: longest + "a", refused: true},
		"a description one too long":       {name: "Crew", description: long + "a", refused: true},
		"a line break in the name":         {name: "Crew\nand deck", refused: true},
		"a line break in the description":  {name: "Crew", description: "Who\nsails", refused: true},
		"a NUL, which no database keeps":   {name: "Cr\x00ew", refused: true},
		"no text at all":                   {name: "Crew", description: "\xff", refused: true},
		"blanks around a name of its most": {" " + longest + " ", "", longest, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			gotName, gotDescription, err := tidyGroup(test.name, test.description)
			assert.Equal(t, test.wantName, gotName)
			assert.Equal(t, test.wantDescription, gotDescription)
			if test.refused {
				groupsRefused(t, err, connect.CodeInvalidArgument, refusal.GroupInvalid)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestMayGroup(t *testing.T) {
	t.Parallel()
	person, robot := identity.User{Kind: identity.UserKindHuman}, identity.User{Kind: identity.UserKindNonHuman}
	for name, test := range map[string]struct {
		caller  string
		target  identity.User
		refused bool
	}{
		"a person and a person":                 {caller: identity.ClaimPerson, target: person},
		"a person and a non-human identity":     {caller: identity.ClaimPerson, target: robot},
		"a non-human identity and a person":     {caller: identity.ClaimNonHuman, target: person},
		"two non-human identities":              {caller: identity.ClaimNonHuman, target: robot, refused: true},
		"a credential and a non-human identity": {target: robot},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := mayGroup(identity.Caller{Claims: identity.Claims{Kind: test.caller}}, test.target)
			if test.refused {
				groupsRefused(t, err, connect.CodePermissionDenied, refusal.GroupAccountUnknown)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestSoundID(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]bool{identity.NewID(): true, "crew": true, "": false, "cr\x00ew": false, "\xff": false} {
		assert.Equal(t, want, soundID(id), "%q", id)
	}
}

func TestLogGroup(t *testing.T) {
	t.Parallel()
	b, ctx := newGroupsBench(t)
	err := b.db.InTx(ctx, func(ctx context.Context) error {
		b.logGroup(ctx, "group_changed", "crew")
		return errGroupsFault
	})
	require.ErrorIs(t, err, errGroupsFault)
	assert.Empty(t, b.said(), "a change that was not kept is not said")

	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		b.logGroup(ctx, "group_changed", "crew")
		assert.Zero(t, b.logs.Len(), "nor before it is kept")
		return nil
	}))
	assert.Equal(t, []string{"group_changed"}, b.said())
}
