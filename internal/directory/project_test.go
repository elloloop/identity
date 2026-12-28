package directory

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/scim"
)

var errOwnGone = errors.New("there is no such account")

// ownBench is the bench of the companies' directories with a token for the project's own directory, and with accounts
// that are made, switched off and closed as that one needs them, in the real tables too.
type ownBench struct {
	*joinerBench
	own      projectStore
	made     *ownAccounts
	keeps    *ownKeeper
	users    *store.Users
	sessions *store.Sessions
	resets   *store.PasswordResetTokens
}

func newOwnBench(t *testing.T) (*ownBench, context.Context) {
	t.Helper()
	joined, ctx := newJoinerBench(t)
	b := &ownBench{
		joinerBench: joined, own: projectStore{s: joined.Service}, users: store.NewUsers(joined.db),
		sessions: store.NewSessions(joined.db), resets: store.NewPasswordResetTokens(joined.db),
	}
	b.made = &ownAccounts{joinerAccounts: joined.accounts, b: b}
	b.keeps = &ownKeeper{joinerKeeper: joined.keeper, b: b}
	b.Service.accounts, b.Service.keeper = b.made, b.keeps
	token := sha256.Sum256([]byte(identity.ProjectOf(ctx).ID))
	require.NoError(t, b.projectTokens.Set(ctx, token[:], 1))
	return b, identity.WithCaller(ctx, identity.Caller{Credential: "directory"})
}

// ownAlice is somebody as a directory sends them whole, with their address as the user name.
func ownAlice(address string) scim.User {
	return scim.User{
		UserName: address, Email: address, GivenName: "Alice", FamilyName: "Adams", Active: true,
		EmailSaid: true, ActiveSaid: true,
	}
}

// sends has the project's directory send somebody, changed by change, and returns what is kept of them.
func (b *ownBench) sends(ctx context.Context, t *testing.T, address string, change ...func(*scim.User)) identity.DirectoryHuman {
	t.Helper()
	u := ownAlice(address)
	for _, c := range change {
		c(&u)
	}
	got, err := b.own.CreateUser(ctx, u)
	require.NoError(t, err)
	return b.ownRow(ctx, t, got.ID)
}

// ownRow is somebody the project's directory sent, as they are now. They have to be there.
func (b *ownBench) ownRow(ctx context.Context, t *testing.T, id string) identity.DirectoryHuman {
	t.Helper()
	row, err := b.people.ByID(ctx, "", id)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// does carries out do in the turn of the project's directory, as a message of it is.
func (b *ownBench) does(ctx context.Context, do func(ctx context.Context) (identity.DirectoryHuman, error)) (identity.DirectoryHuman, error) {
	var row identity.DirectoryHuman
	err := b.write(ctx, "", func(ctx context.Context) error {
		var err error
		row, err = do(ctx)
		return err
	})
	return row, err
}

// tables is every row a message of the project's directory may write, with the transaction that wrote it last. Two of
// them are equal only where nothing at all was written between them.
func (b *ownBench) tables(ctx context.Context, t *testing.T) map[string][]string {
	t.Helper()
	found := map[string][]string{}
	for _, table := range []string{
		"users", "identifiers", "directory_people", "tenant_memberships", "sessions", "password_reset_tokens",
	} {
		rows, err := b.db.Query(ctx, `
			SELECT r.xmin::text || ' ' || to_jsonb(r)::text FROM `+table+` AS r WHERE r.project_id = $1 ORDER BY r.id`,
			identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		found[table], err = pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
	}
	return found
}

// signsIn opens a session of an account.
func (b *ownBench) signsIn(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	require.NoError(t, b.sessions.Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(), UserID: userID, CreatedAtMs: joinerNow,
	}))
}

// live is how many sessions of an account are open.
func (b *ownBench) live(ctx context.Context, t *testing.T, userID string) int {
	t.Helper()
	open, err := storetest.LiveSessions(ctx, b.db, userID)
	require.NoError(t, err)
	return len(open)
}

// resetMailed keeps a link that sets a new password, as if it was just mailed to an address of an account, and returns
// what it is found by.
func (b *ownBench) resetMailed(ctx context.Context, t *testing.T, userID, address string) string {
	t.Helper()
	hash := identity.NewID()
	require.NoError(t, b.resets.Insert(ctx, store.PasswordResetToken{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: hash, UserID: userID, Address: address,
		CreatedAtMs: joinerNow, ExpiresAtMs: joinerNow + 60_000,
	}))
	return hash
}

// opens says whether a link that sets a new password still does.
func (b *ownBench) opens(ctx context.Context, t *testing.T, hash string) bool {
	t.Helper()
	link, err := b.resets.ByHash(ctx, hash)
	require.NoError(t, err)
	return link != nil && link.ConsumedAtMs == 0
}

// turns takes an account from one status to another, as staff, a parent or its holder do.
func (b *ownBench) turns(ctx context.Context, t *testing.T, userID, from, to string) {
	t.Helper()
	turned, err := b.users.SetStatus(ctx, userID, from, to, joinerNow)
	require.NoError(t, err)
	require.True(t, turned)
}

// closes closes an account as its holder does, and leaves nothing of it in what the fakes kept.
func (b *ownBench) closes(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.made.Close(ctx, userID, whyClosed) }))
	b.accounts.taken()
	b.events.taken()
}

// tells writes the event and the line of the audit list about something that happened to an account.
func (b *ownBench) tells(ctx context.Context, userID, event, line string) error {
	if err := b.events.Write(ctx, identity.Event{Type: event, UserID: userID}); err != nil {
		return err
	}
	return b.events.Audit(ctx, identity.AuditEvent{EventType: line, Target: userID})
}

// locked is an account with its row locked, or nil where it is gone.
func (b *ownBench) locked(ctx context.Context, userID string) (*identity.User, error) {
	found, err := b.users.Lock(ctx, userID)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

// ownLines are lines the fakes kept, with "them" in the place of the id of an account.
func ownLines(lines []string, userID string) []string {
	for i, line := range lines {
		lines[i] = strings.Join(strings.Fields(strings.ReplaceAll(line, userID, "them")), " ")
	}
	return lines
}

// ownAccounts makes and closes accounts as the area of accounts does for the project's directory. noEmail is a project
// whose accounts are not known by an address.
type ownAccounts struct {
	*joinerAccounts
	b       *ownBench
	noEmail bool
}

func (a *ownAccounts) Make(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	switch {
	case a.noEmail:
		return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountByAddressOff, "This project has no accounts by address.")
	case !n.ByAdmin && n.TenantID == "":
		return nil, identity.Refuse(connect.CodePermissionDenied, refusal.SignUpByInvitationOnly, "Nobody signs up here by themselves.")
	}
	n.Status = cmp.Or(n.Status, identity.StatusActive)
	user, err := a.joinerAccounts.Make(ctx, n)
	if err != nil {
		return nil, err
	}
	return user, a.b.tells(ctx, user.ID, "user.created", "sign_up")
}

func (a *ownAccounts) Close(ctx context.Context, userID, why string) error {
	user, err := a.b.locked(ctx, userID)
	if err != nil || user == nil {
		return err
	}
	places, projectID := a.b.members.places, identity.ProjectOf(ctx).ID
	companies, err := places.TenantIDs(ctx, projectID, identity.Places{UserID: userID})
	if err != nil {
		return err
	}
	for _, id := range companies {
		owners, err := places.Owners(ctx, projectID, id, joinerNow)
		if err != nil {
			return err
		}
		if slices.Equal(owners, []string{userID}) {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberLastOwner, "This account is the only owner of a company.")
		}
	}
	a.keep(ctx, "close", userID, why)
	if err := a.b.tells(ctx, userID, "user.deleted", "user_deleted"); err != nil {
		return err
	}
	_, err = a.b.users.Delete(ctx, userID, "")
	return err
}

// ownOff is the status of an account that the project's directory took out of use. Staff give another one, which no
// directory undoes.
const ownOff = "suspended"

// ownKeeper changes accounts of the project's directory as the area of accounts does. before runs once, when an
// address is about to be replaced.
type ownKeeper struct {
	*joinerKeeper
	b      *ownBench
	before func()
}

func (k *ownKeeper) Rename(ctx context.Context, userID string, p identity.Profile) error {
	if err := k.joinerKeeper.Rename(ctx, userID, p); err != nil {
		return err
	}
	return k.b.events.Write(ctx, identity.Event{Type: "user.updated", UserID: userID})
}

func (k *ownKeeper) Outside(ctx context.Context, userID, externalID string) error {
	k.keep(ctx, "outside", userID, externalID)
	there, err := k.b.users.Change(ctx, userID, store.UserChange{ExternalID: &externalID}, joinerNow)
	if err == nil && !there {
		return errOwnGone
	}
	return err
}

func (k *ownKeeper) Replace(ctx context.Context, userID, identifierID string, n identity.Name) (identity.Identifier, error) {
	if do := k.before; do != nil {
		k.before = nil
		do()
	}
	old, err := k.accounts.rows.ByID(ctx, userID, identifierID)
	switch {
	case err != nil:
		return identity.Identifier{}, err
	case old == nil:
		return identity.Identifier{}, errors.New("the account has no such address")
	}
	forms, err := k.accounts.names.Values(ctx, n)
	if err != nil || slices.Contains(forms, old.Value) {
		return *old, err
	}
	k.keep(ctx, "replace", userID, n.Value)
	if err := k.b.resets.Void(ctx, userID, []string{old.Value}, joinerNow); err != nil {
		return identity.Identifier{}, err
	}
	if err := k.b.events.Write(ctx, identity.Event{Type: "user.updated", UserID: userID}); err != nil {
		return identity.Identifier{}, err
	}
	has, err := k.accounts.Holder(ctx, n)
	if err != nil {
		return identity.Identifier{}, err
	}
	if has != nil && has.UserID == userID {
		_, err := k.accounts.rows.End(ctx, []string{identifierID}, "", "", joinerNow)
		return *has, err
	}
	return k.joinerKeeper.Replace(ctx, userID, identifierID, n)
}

func (k *ownKeeper) SwitchOff(ctx context.Context, userID, by string) error {
	k.keep(ctx, "off", userID, by)
	user, err := k.b.locked(ctx, userID)
	switch {
	case err != nil:
		return err
	case user == nil:
		return errOwnGone
	case user.Status == identity.StatusPendingDeletion || user.Status == identity.StatusInvited:
		return nil
	}
	if _, err := k.b.sessions.EndOf(ctx, userID, "account_suspended", joinerNow); err != nil {
		return err
	}
	if err := k.b.resets.Void(ctx, userID, nil, joinerNow); err != nil {
		return err
	}
	if user.Status == ownOff || user.Status == identity.StatusDeactivated {
		return nil
	}
	if _, err := k.b.users.SetStatus(ctx, userID, user.Status, ownOff, joinerNow); err != nil {
		return err
	}
	return k.b.tells(ctx, userID, "user.deactivated", "user_deactivated")
}

func (k *ownKeeper) SwitchOn(ctx context.Context, userID, by string) error {
	k.keep(ctx, "on", userID, by)
	turned, err := k.b.users.SetStatus(ctx, userID, ownOff, identity.StatusActive, joinerNow)
	if err != nil || !turned {
		return err
	}
	return k.b.tells(ctx, userID, "user.updated", "user_reactivated")
}

func TestProjectCreateUser(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)

	t.Run("new", func(t *testing.T) {
		u := ownAlice("Alice@Mail.example")
		u.ExternalID = "0001"
		got, err := b.own.CreateUser(ctx, u)
		require.NoError(t, err)
		row := b.ownRow(ctx, t, got.ID)
		assert.Equal(t, resource(row, false), got)
		assert.Equal(t, "Alice@Mail.example", got.UserName, "as it was sent")
		assert.Equal(t, "alice@mail.example", got.Email)
		assert.NotEqual(t, row.UserID, got.ID, "the directory is not told the id of the account")
	})
	t.Run("sent again answers the same id", func(t *testing.T) {
		first, err := b.own.CreateUser(ctx, ownAlice("again@mail.example"))
		require.NoError(t, err)
		before := b.tables(ctx, t)
		second, err := b.own.CreateUser(ctx, ownAlice(" AGAIN@mail.example "))
		require.NoError(t, err)
		assert.Equal(t, first.ID, second.ID)
		assert.Len(t, b.tables(ctx, t)["users"], len(before["users"]))
	})
	t.Run("an address somebody has says nothing of them", func(t *testing.T) {
		b.holds(ctx, t, b.account(ctx, t, "bob"), "bob@mail.example", 1)
		b.holds(ctx, t, b.account(ctx, t, "carol"), "carol@mail.example", 0)
		before := b.tables(ctx, t)
		var says []string
		for _, address := range []string{"bob@mail.example", "carol@mail.example"} {
			_, err := b.own.CreateUser(ctx, ownAlice(address))
			require.ErrorIs(t, err, scim.ErrConflict)
			says = append(says, err.Error())
		}
		assert.Equal(t, says[0], says[1], "whether they proved it is not told either")
		assert.NotContains(t, says[0], "mail.example")
		assert.Equal(t, before, b.tables(ctx, t))
	})
	t.Run("an address on a company's domain", func(t *testing.T) {
		_, err := b.own.CreateUser(ctx, ownAlice("dave@acme.example"))
		require.ErrorIs(t, err, scim.ErrForbidden)
	})
	t.Run("no address", func(t *testing.T) {
		_, err := b.own.CreateUser(ctx, scim.User{UserName: "alice", GivenName: "Alice"})
		require.ErrorIs(t, err, scim.ErrInvalidValue)
	})
}

func TestProjectGetUser(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	row := b.sends(ctx, t, "alice@mail.example")

	got, err := b.own.GetUser(ctx, row.ID)
	require.NoError(t, err)
	assert.Equal(t, resource(row, false), got)

	for name, id := range ownNotIts(ctx, t, b, row) {
		t.Run(name, func(t *testing.T) {
			got, err := b.own.GetUser(ctx, id)
			require.ErrorIs(t, err, scim.ErrNotFound)
			assert.Empty(t, got)
		})
	}

	b.closes(ctx, t, row.UserID)
	_, err = b.own.GetUser(ctx, row.ID)
	require.ErrorIs(t, err, scim.ErrNotFound, "its holder closed the account")
}

// ownNotIts are ids the project's directory finds nobody by, whatever they are to somebody else.
func ownNotIts(ctx context.Context, t *testing.T, b *ownBench, its identity.DirectoryHuman) map[string]string {
	t.Helper()
	person := b.account(ctx, t, "bob")
	b.holds(ctx, t, person, "bob@mail.example", 1)
	return map[string]string{
		"an account a person made":            person,
		"a person of a company's directory":   b.sent(ctx, t, "carol@acme.example").ID,
		"the account of somebody it did make": its.UserID,
		"nobody's":                            identity.NewID(),
		"no id":                               "",
	}
}

func TestProjectReplaceUser(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)

	t.Run("everything the same writes nothing", func(t *testing.T) {
		u := ownAlice("alice@mail.example")
		u.ExternalID = "0001"
		made, err := b.own.CreateUser(ctx, u)
		require.NoError(t, err)
		before := b.tables(ctx, t)
		b.events.taken()
		got, err := b.own.ReplaceUser(ctx, made.ID, u)
		require.NoError(t, err)
		assert.Equal(t, made, got)
		assert.Equal(t, before, b.tables(ctx, t))
		assert.Empty(t, b.events.taken())
	})
	t.Run("without active nobody is switched on", func(t *testing.T) {
		row := b.sends(ctx, t, "off@mail.example", func(u *scim.User) { u.Active = false })
		u := ownAlice("off@mail.example")
		u.GivenName, u.ActiveSaid = "Alicia", false
		got, err := b.own.ReplaceUser(ctx, row.ID, u)
		require.NoError(t, err)
		assert.False(t, got.Active)
		assert.Equal(t, "Alicia", got.GivenName, "the rest of the message is taken")
		assert.Equal(t, ownOff, b.user(ctx, t, row.UserID).Status)
	})
	t.Run("what is left out stays", func(t *testing.T) {
		row := b.sends(ctx, t, "short@mail.example", func(u *scim.User) { u.ExternalID = "0002" })
		_, err := b.own.ReplaceUser(ctx, row.ID, scim.User{UserName: "short@mail.example"})
		require.NoError(t, err)
		assert.Equal(t, row, b.ownRow(ctx, t, row.ID))
	})
	t.Run("an address that is none changes nothing", func(t *testing.T) {
		row := b.sends(ctx, t, "whole@mail.example")
		before := b.tables(ctx, t)
		u := ownAlice("whole")
		u.GivenName = "Alicia"
		_, err := b.own.ReplaceUser(ctx, row.ID, u)
		require.ErrorIs(t, err, scim.ErrInvalidValue)
		assert.Equal(t, before, b.tables(ctx, t))
	})

	row := b.sends(ctx, t, "its@mail.example")
	for name, id := range ownNotIts(ctx, t, b, row) {
		t.Run(name, func(t *testing.T) {
			before := b.tables(ctx, t)
			_, err := b.own.ReplaceUser(ctx, id, ownAlice("other@mail.example"))
			require.ErrorIs(t, err, scim.ErrNotFound)
			assert.Equal(t, before, b.tables(ctx, t))
		})
	}
}

func TestProjectPatchUser(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	for i, c := range []struct {
		name  string
		patch scim.UserPatch
		want  func(row *identity.DirectoryHuman)
	}{
		{"nothing", scim.UserPatch{}, func(*identity.DirectoryHuman) {}},
		{
			"the external id",
			scim.UserPatch{ExternalID: new("another")},
			func(row *identity.DirectoryHuman) { row.ExternalID = "another" },
		},
		{
			"no external id any more",
			scim.UserPatch{ExternalID: new("")},
			func(row *identity.DirectoryHuman) { row.ExternalID = "" },
		},
		{
			"a user name that is no address",
			scim.UserPatch{UserName: new("alice.adams")},
			func(row *identity.DirectoryHuman) { row.UserName = "alice.adams" },
		},
		{
			"the given name",
			scim.UserPatch{GivenName: new("Alicia")},
			func(row *identity.DirectoryHuman) { row.GivenName = "Alicia" },
		},
		{
			"the family name",
			scim.UserPatch{FamilyName: new(" van  Adams ")},
			func(row *identity.DirectoryHuman) { row.FamilyName = "van Adams" },
		},
		{
			"no family name any more",
			scim.UserPatch{FamilyName: new("")},
			func(row *identity.DirectoryHuman) { row.FamilyName = "" },
		},
		{
			"the address",
			scim.UserPatch{Email: new("Moved@home.example")},
			func(row *identity.DirectoryHuman) { row.Address, row.Domain = "moved@home.example", "home.example" },
		},
		{
			"not in use",
			scim.UserPatch{Active: new(false)},
			func(row *identity.DirectoryHuman) { row.Active = false },
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			row := b.sends(ctx, t, fmt.Sprintf("alice%d@mail.example", i), func(u *scim.User) {
				u.UserName, u.ExternalID = fmt.Sprintf("staff-%d", i), fmt.Sprintf("id-%d", i)
			})
			got, err := b.own.PatchUser(ctx, row.ID, c.patch)
			require.NoError(t, err)
			now := b.ownRow(ctx, t, row.ID)
			assert.Equal(t, resource(now, false), got)
			c.want(&row)
			row.IdentifierID = now.IdentifierID // Another one where the address is another.
			assert.Equal(t, row, now)

			user := b.user(ctx, t, now.UserID)
			assert.Equal(t, now.ExternalID, user.ExternalID)
			assert.Equal(t, strings.TrimSpace(now.GivenName+" "+now.FamilyName), user.Name)
			assert.Equal(t, now.Active, user.Status == identity.StatusActive)
			assert.Equal(t, []string{now.Address + " active"}, b.addresses(ctx, t, now.UserID))
		})
	}

	row := b.sends(ctx, t, "its@mail.example")
	for name, id := range ownNotIts(ctx, t, b, row) {
		t.Run(name, func(t *testing.T) {
			before := b.tables(ctx, t)
			_, err := b.own.PatchUser(ctx, id, scim.UserPatch{Active: new(false), GivenName: new("Mallory")})
			require.ErrorIs(t, err, scim.ErrNotFound)
			assert.Equal(t, before, b.tables(ctx, t))
		})
	}
}

// What a row cannot hold is the directory's to put right. A fault of ours would be sent again for ever.
func TestProjectWordsNoRowCanHold(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	row := b.sends(ctx, t, "alice@mail.example")
	before := b.tables(ctx, t)
	for name, word := range map[string]string{"a zero": "0001\x00", "too long": strings.Repeat("0123456789", 300)} {
		t.Run(name, func(t *testing.T) {
			external, user := ownAlice("bob@mail.example"), ownAlice("bob@mail.example")
			external.ExternalID, user.UserName = word, word
			user.Email, user.EmailSaid = "bob@mail.example", true
			for field, u := range map[string]scim.User{"external id": external, "user name": user} {
				_, err := b.own.CreateUser(ctx, u)
				require.ErrorIs(t, err, scim.ErrInvalidValue, field)
				_, err = b.own.ReplaceUser(ctx, row.ID, u)
				require.ErrorIs(t, err, scim.ErrInvalidValue, field)
			}
			for field, patch := range map[string]scim.UserPatch{"external id": {ExternalID: &word}, "user name": {UserName: &word}} {
				_, err := b.own.PatchUser(ctx, row.ID, patch)
				require.ErrorIs(t, err, scim.ErrInvalidValue, field)
			}
			assert.Equal(t, before, b.tables(ctx, t))
		})
	}
}

func TestProjectDeleteUser(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	row := b.sends(ctx, t, "alice@mail.example")
	for name, id := range ownNotIts(ctx, t, b, row) {
		t.Run(name, func(t *testing.T) {
			before := b.tables(ctx, t)
			require.ErrorIs(t, b.own.DeleteUser(ctx, id), scim.ErrNotFound)
			assert.Equal(t, before, b.tables(ctx, t))
		})
	}
	t.Run("once, and again", func(t *testing.T) {
		require.NoError(t, b.own.DeleteUser(ctx, row.ID))
		user, err := b.users.Get(ctx, row.UserID)
		require.NoError(t, err)
		assert.Nil(t, user)
		_, err = b.own.GetUser(ctx, row.ID)
		require.ErrorIs(t, err, scim.ErrNotFound)

		before := b.tables(ctx, t)
		require.ErrorIs(t, b.own.DeleteUser(ctx, row.ID), scim.ErrNotFound)
		assert.Equal(t, before, b.tables(ctx, t))
	})
}

func TestProjectListUsers(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	alice := b.sends(ctx, t, "alice@mail.example", func(u *scim.User) { u.ExternalID = "0001" })
	dave := b.sends(ctx, t, "dave@mail.example", func(u *scim.User) { u.UserName, u.ExternalID = "staff-4", "0004" })
	b.holds(ctx, t, b.account(ctx, t, "bob"), "bob@mail.example", 1)
	b.sent(ctx, t, "carol@acme.example", func(row *identity.DirectoryHuman) { row.ExternalID = "0003" })

	for _, c := range []struct {
		name  string
		f     scim.ListFilter
		want  []string
		total int
	}{
		{"everybody", scim.ListFilter{Count: 100}, []string{alice.ID, dave.ID}, 2},
		{"only how many", scim.ListFilter{}, nil, 2},
		{"past the end", scim.ListFilter{StartIndex: 3, Count: 100}, nil, 2},
		{"by the user name", scim.ListFilter{Filtered: true, UserName: "staff-4", Count: 100}, []string{dave.ID}, 1},
		{"by the address as the user name", scim.ListFilter{Filtered: true, UserName: "dave@mail.example", Count: 100}, []string{dave.ID}, 1},
		{"by the address, typed another way", scim.ListFilter{Filtered: true, Email: "ALICE@mail.example", Count: 100}, []string{alice.ID}, 1},
		{"by its own id", scim.ListFilter{Filtered: true, ExternalID: "0001", Count: 100}, []string{alice.ID}, 1},
		{"by an empty value", scim.ListFilter{Filtered: true, Count: 100}, nil, 0},
		{"by a user name that is no address and nobody's", scim.ListFilter{Filtered: true, UserName: "nobody", Count: 100}, nil, 0},
		{"a person's address", scim.ListFilter{Filtered: true, Email: "bob@mail.example", Count: 100}, nil, 0},
		{"somebody of a company's directory, by the address", scim.ListFilter{Filtered: true, UserName: "carol@acme.example", Count: 100}, nil, 0},
		{"somebody of a company's directory, by its id", scim.ListFilter{Filtered: true, ExternalID: "0003", Count: 100}, nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.f.StartIndex = max(c.f.StartIndex, 1)
			people, total, err := b.own.ListUsers(ctx, c.f)
			require.NoError(t, err)
			var ids []string
			for _, u := range people {
				ids = append(ids, u.ID)
			}
			assert.ElementsMatch(t, c.want, ids)
			assert.Equal(t, c.total, total)
		})
	}
}

func TestAddOwn(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	adds := func(u scim.User) (identity.DirectoryHuman, error) {
		return b.does(ctx, func(ctx context.Context) (identity.DirectoryHuman, error) { return b.addOwn(ctx, saidWhole(u)) })
	}

	t.Run("new", func(t *testing.T) {
		b.events.taken()
		u := ownAlice("Alice@mail.example")
		u.UserName, u.ExternalID = "staff-1", "0001"
		row, err := adds(u)
		require.NoError(t, err)
		assert.Equal(t, b.ownRow(ctx, t, row.ID), row)
		has, err := b.made.Holder(ctx, b.typed(ctx, t, "alice@mail.example"))
		require.NoError(t, err)
		require.NotNil(t, has)
		assert.Equal(t, identity.DirectoryHuman{
			ID: row.ID, ProjectID: identity.ProjectOf(ctx).ID, ExternalID: "0001", UserID: has.UserID, IdentifierID: has.ID,
			UserName: "staff-1", GivenName: "Alice", FamilyName: "Adams", Address: "alice@mail.example", Domain: "mail.example",
			Active: true, UpdatedAtMs: joinerNow,
		}, row)
		assert.Zero(t, has.ProvedAtMs, "only the directory says that it is theirs")

		user := b.user(ctx, t, row.UserID)
		assert.Equal(t, identity.StatusActive, user.Status)
		assert.Equal(t, "Alice Adams", user.Name)
		assert.Equal(t, "0001", user.ExternalID)
		assert.Empty(t, user.ManagedByTenantID, "no company made it")
		assert.Zero(t, b.count(ctx, t, "tenant_memberships"))
		assert.Equal(t, []string{"user.created them", "audit sign_up them"}, ownLines(b.events.taken(), row.UserID))
	})
	t.Run("without a name and without active", func(t *testing.T) {
		row, err := adds(scim.User{UserName: "nameless@mail.example"})
		require.NoError(t, err)
		assert.True(t, row.Active)
		assert.Empty(t, b.user(ctx, t, row.UserID).Name)
	})
	t.Run("sent as inactive, and then as new again", func(t *testing.T) {
		u := ownAlice("early@mail.example")
		u.Active = false
		row, err := adds(u)
		require.NoError(t, err)
		assert.False(t, b.ownRow(ctx, t, row.ID).Active)
		assert.Equal(t, ownOff, b.user(ctx, t, row.UserID).Status)

		u.ActiveSaid = false
		again, err := adds(u)
		require.NoError(t, err)
		assert.Equal(t, row.ID, again.ID)
		assert.True(t, again.Active, "sending somebody as new says that they are in")
		assert.Equal(t, identity.StatusActive, b.user(ctx, t, row.UserID).Status)
	})
	t.Run("sent again", func(t *testing.T) {
		u := ownAlice("known@mail.example")
		u.ExternalID = "known"
		row, err := adds(u)
		require.NoError(t, err)
		accounts := b.count(ctx, t, "users")

		u.ExternalID = ""
		byAddress, err := adds(u)
		require.NoError(t, err)
		assert.Equal(t, row, byAddress, "by the address alone, and the id stays")

		u = ownAlice("known.new@mail.example")
		u.ExternalID = "known"
		byID, err := adds(u)
		require.NoError(t, err)
		assert.Equal(t, row.ID, byID.ID)
		assert.Equal(t, row.UserID, byID.UserID)
		assert.Equal(t, []string{"known.new@mail.example active"}, b.addresses(ctx, t, row.UserID), "by the id, with another address")
		assert.Equal(t, accounts, b.count(ctx, t, "users"))
	})
	t.Run("sent again with an id it had not", func(t *testing.T) {
		row, err := adds(ownAlice("later@mail.example"))
		require.NoError(t, err)
		u := ownAlice("later@mail.example")
		u.ExternalID = "later"
		again, err := adds(u)
		require.NoError(t, err)
		assert.Equal(t, row.ID, again.ID)
		assert.Equal(t, "later", b.user(ctx, t, row.UserID).ExternalID)
	})

	b.holds(ctx, t, b.account(ctx, t, "bob"), "bob@mail.example", 1)
	b.holds(ctx, t, b.account(ctx, t, "carol"), "carol@mail.example", 0)
	b.sends(ctx, t, "twin@mail.example", func(u *scim.User) { u.ExternalID = "twin" })
	for _, c := range []struct {
		name   string
		u      scim.User
		code   connect.Code
		reason refusal.Reason
	}{
		{"an address a person proved", ownAlice("bob@mail.example"), connect.CodeAlreadyExists, refusal.DirectoryAddressHeld},
		{"an address a person only typed", ownAlice("carol@mail.example"), connect.CodeAlreadyExists, refusal.DirectoryAddressHeld},
		{"an address on a company's domain", ownAlice("erin@beta.example"), connect.CodePermissionDenied, refusal.DirectoryAddressOfCompany},
		{"what is no address", ownAlice("erin"), connect.CodeInvalidArgument, refusal.DirectoryAddressUnusable},
		{
			"another person at the same address",
			scim.User{ExternalID: "other", UserName: "twin@mail.example"},
			connect.CodeAlreadyExists, refusal.DirectoryHumanTwice,
		},
		{
			"a name that cannot be shown",
			scim.User{UserName: "odd@mail.example", GivenName: "Alice\nAdams"},
			connect.CodeInvalidArgument, refusal.DirectoryNameUnusable,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := b.tables(ctx, t)
			_, err := adds(c.u)
			saidRefused(t, err, c.code, c.reason)
			assert.Equal(t, before, b.tables(ctx, t))
		})
	}

	t.Run("the project has no accounts by email", func(t *testing.T) {
		b.made.noEmail = true
		defer func() { b.made.noEmail = false }()
		before := b.tables(ctx, t)
		_, err := adds(ownAlice("frank@mail.example"))
		saidRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountByAddressOff)
		assert.Equal(t, before, b.tables(ctx, t))
	})
	t.Run("somebody gets the address meanwhile", func(t *testing.T) {
		accounts := b.count(ctx, t, "users")
		b.accounts.before = func() { b.holds(ctx, t, b.account(ctx, t, "grace"), "grace@mail.example", 1) }
		_, err := adds(ownAlice("grace@mail.example"))
		saidRefused(t, err, connect.CodeAlreadyExists, refusal.DirectoryAddressHeld)
		assert.Equal(t, accounts+1, b.count(ctx, t, "users"), "only the one they made themselves")
	})
	t.Run("whoever closed their account themselves is somebody new", func(t *testing.T) {
		u := ownAlice("heidi@mail.example")
		u.ExternalID = "heidi"
		row, err := adds(u)
		require.NoError(t, err)
		b.closes(ctx, t, row.UserID)
		again, err := adds(u)
		require.NoError(t, err)
		assert.NotEqual(t, row.ID, again.ID)
		assert.NotEqual(t, row.UserID, again.UserID)
		gone, err := b.people.ByID(ctx, "", row.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})
}

func TestAddOwnAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	for _, c := range []struct {
		name string
		has  bool
	}{
		{"one after the other", true},
		{"the token went meanwhile, so there is no turn to wait for", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !c.has {
				_, err := b.projectTokens.End(ctx)
				require.NoError(t, err)
			}
			u := ownAlice(fmt.Sprintf("alice.%t@mail.example", c.has))
			u.ExternalID = u.Email
			accounts, got := b.count(ctx, t, "users"), make([]scim.User, 2)
			tokenAtOnce(t, len(got), func(i int) error {
				var err error
				got[i], err = b.own.CreateUser(ctx, u)
				return err
			})
			assert.Equal(t, got[0].ID, got[1].ID)
			assert.Equal(t, accounts+1, b.count(ctx, t, "users"))
		})
	}
}

func TestChangeOwn(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	changes := func(id string) (identity.DirectoryHuman, error) {
		return b.does(ctx, func(ctx context.Context) (identity.DirectoryHuman, error) {
			return b.changeOwn(ctx, id, said{given: new("Alicia"), active: new(false)})
		})
	}

	t.Run("there", func(t *testing.T) {
		row := b.sends(ctx, t, "alice@mail.example")
		got, err := changes(row.ID)
		require.NoError(t, err)
		assert.Equal(t, b.ownRow(ctx, t, row.ID), got)
		assert.Equal(t, "Alicia Adams", b.user(ctx, t, row.UserID).Name)
	})

	t.Run("its holder closed the account", func(t *testing.T) {
		row := b.sends(ctx, t, "closed@mail.example")
		b.closes(ctx, t, row.UserID)
		got, err := changes(row.ID)
		require.NoError(t, err)
		assert.Empty(t, got, "nobody")
		there, err := b.people.ByID(ctx, "", row.ID)
		require.NoError(t, err)
		assert.Nil(t, there)
	})

	merged, into := b.sends(ctx, t, "merged@mail.example"), b.account(ctx, t, "bob")
	require.NoError(t, b.people.MoveAccount(ctx, merged.UserID, into))
	kept, from := b.sends(ctx, t, "kept@mail.example"), b.account(ctx, t, "carol")
	require.NoError(t, b.people.MoveAccount(ctx, from, kept.UserID))
	for _, c := range []struct{ name, id string }{
		{"none", identity.NewID()},
		{"a row of a company's directory", b.sent(ctx, t, "dave@acme.example").ID},
		{"the account was merged into another", merged.ID},
		{"another account was merged into it", kept.ID},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := b.tables(ctx, t)
			_, err := changes(c.id)
			saidRefused(t, err, connect.CodeNotFound, refusal.DirectoryHumanUnknown)
			assert.Equal(t, before, b.tables(ctx, t))
		})
	}
}

func TestApplyOwn(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	applies := func(row identity.DirectoryHuman, m said) (identity.DirectoryHuman, error) {
		return b.does(ctx, func(ctx context.Context) (identity.DirectoryHuman, error) { return b.applyOwn(ctx, row, m) })
	}

	for i, c := range []struct {
		name string
		off  bool // how the directory left them before
		m    said
		want []string // what is asked of the account, in this order
	}{
		{name: "nothing said"},
		{name: "everything as it was", m: said{
			externalID: new("id-1"), userName: new("staff"), email: new("HOLDER1@mail.example"),
			given: new("Alice"), family: new("Adams"), active: new(true),
		}},
		{name: "off as it was", off: true, m: said{active: new(false)}},
		{name: "another id", m: said{externalID: new("changed")}, want: []string{"outside them changed"}},
		{name: "another user name is only kept", m: said{userName: new("staff-9")}},
		{name: "an empty user name changes nothing", m: said{userName: new("")}},
		{name: "another given name", m: said{given: new("Alicia")}, want: []string{"rename them Alicia Adams"}},
		{name: "another address", m: said{email: new("new6@home.example")}, want: []string{"replace them new6@home.example"}},
		{name: "off", m: said{active: new(false)}, want: []string{"off them credential:directory"}},
		{name: "on", off: true, m: said{active: new(true)}, want: []string{"on them credential:directory"}},
		{
			name: "everything at once, and off",
			m: said{
				externalID: new("changed.9"), userName: new("staff-9"), email: new("new9@home.example"),
				given: new("Alicia"), family: new("Allen"), active: new(false),
			},
			want: []string{
				"outside them changed.9", "rename them Alicia Allen", "replace them new9@home.example",
				"off them credential:directory",
			},
		},
		{
			name: "back and moved in one message", off: true, m: said{email: new("new10@home.example"), active: new(true)},
			want: []string{"on them credential:directory", "replace them new10@home.example"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			row := b.sends(ctx, t, fmt.Sprintf("holder%d@mail.example", i), func(u *scim.User) {
				u.UserName, u.ExternalID, u.Active = "staff", fmt.Sprintf("id-%d", i), !c.off
			})
			before := b.tables(ctx, t)
			b.keeper.taken()
			b.events.taken()
			got, err := applies(row, c.m)
			require.NoError(t, err)
			assert.Equal(t, b.ownRow(ctx, t, row.ID), got)
			assert.Equal(t, c.want, ownLines(b.keeper.taken(), row.UserID))
			if got == row {
				assert.Equal(t, before, b.tables(ctx, t), "nothing new writes nothing")
				assert.Empty(t, b.events.taken())
			}

			after := b.tables(ctx, t)
			_, err = applies(got, c.m)
			require.NoError(t, err)
			assert.Equal(t, after, b.tables(ctx, t), "said again it writes nothing")
		})
	}

	for _, waits := range []string{identity.StatusPendingParentalConsent, identity.StatusPendingDeletion} {
		t.Run("on does not wake an account that is "+waits, func(t *testing.T) {
			row := b.sends(ctx, t, waits+"@mail.example")
			b.turns(ctx, t, row.UserID, identity.StatusActive, waits)
			_, err := applies(row, said{active: new(true)})
			require.NoError(t, err)
			assert.Equal(t, waits, b.user(ctx, t, row.UserID).Status)

			row = b.sends(ctx, t, waits+".off@mail.example", func(u *scim.User) { u.Active = false })
			b.turns(ctx, t, row.UserID, ownOff, waits)
			got, err := applies(row, said{active: new(true)})
			require.NoError(t, err)
			assert.True(t, got.Active, "the directory hears its own word")
			assert.Equal(t, waits, b.user(ctx, t, row.UserID).Status)
		})
	}
	t.Run("staff suspended the account and the directory says active again", func(t *testing.T) {
		row := b.sends(ctx, t, "suspended@mail.example")
		b.turns(ctx, t, row.UserID, identity.StatusActive, identity.StatusDeactivated)
		before := b.tables(ctx, t)
		_, err := applies(row, said{active: new(true)})
		require.NoError(t, err)
		assert.Equal(t, before, b.tables(ctx, t), "it said so before")
	})
	t.Run("staff suspended the account and the directory says off and on", func(t *testing.T) {
		row := b.sends(ctx, t, "kept.out@mail.example")
		b.turns(ctx, t, row.UserID, identity.StatusActive, identity.StatusDeactivated)
		for _, on := range []bool{false, true} {
			var err error
			row, err = applies(row, said{active: &on})
			require.NoError(t, err)
			assert.Equal(t, on, row.Active, "its own word is kept")
			assert.Equal(t, identity.StatusDeactivated, b.user(ctx, t, row.UserID).Status)
			got, err := b.own.GetUser(ctx, row.ID)
			require.NoError(t, err)
			assert.False(t, got.Active, "and it hears that they stay out")
		}
	})
	t.Run("staff brought the account back, and the directory only repeats itself", func(t *testing.T) {
		row := b.sends(ctx, t, "brought.back@mail.example", func(u *scim.User) { u.Active = false })
		b.turns(ctx, t, row.UserID, ownOff, identity.StatusActive)
		before := b.tables(ctx, t)
		_, err := applies(row, said{active: new(false)})
		require.NoError(t, err)
		assert.Equal(t, before, b.tables(ctx, t), "what staff did stays")
		for _, on := range []bool{true, false} {
			row, err = applies(row, said{active: &on})
			require.NoError(t, err)
		}
		assert.Equal(t, ownOff, b.user(ctx, t, row.UserID).Status, "it changed its mind twice, which is news")
	})
	t.Run("off ends the sessions, and said again ends nothing", func(t *testing.T) {
		row := b.sends(ctx, t, "leaver@mail.example")
		b.signsIn(ctx, t, row.UserID)
		b.signsIn(ctx, t, row.UserID)
		link := b.resetMailed(ctx, t, row.UserID, "leaver@mail.example")
		row, err := applies(row, said{active: new(false)})
		require.NoError(t, err)
		assert.Zero(t, b.live(ctx, t, row.UserID))
		assert.False(t, b.opens(ctx, t, link))

		b.keeper.taken()
		_, err = applies(row, said{active: new(false)})
		require.NoError(t, err)
		assert.Empty(t, b.keeper.taken())
	})
	t.Run("who changed their name themselves keeps it until the directory's changes", func(t *testing.T) {
		row := b.sends(ctx, t, "renamed@mail.example")
		_, err := b.db.Exec(ctx, `UPDATE users SET name = 'Al' WHERE id = $1`, row.UserID)
		require.NoError(t, err)
		_, err = applies(row, said{given: new("Alice"), family: new("Adams")})
		require.NoError(t, err)
		assert.Equal(t, "Al", b.user(ctx, t, row.UserID).Name)
		_, err = applies(row, said{family: new("Allen")})
		require.NoError(t, err)
		assert.Equal(t, "Alice Allen", b.user(ctx, t, row.UserID).Name)
	})
	t.Run("somebody else has the id", func(t *testing.T) {
		other := b.sends(ctx, t, "first@mail.example", func(u *scim.User) { u.ExternalID = "taken" })
		row := b.sends(ctx, t, "second@mail.example")
		before := b.tables(ctx, t)
		_, err := applies(row, said{externalID: new("taken")})
		saidRefused(t, err, connect.CodeAlreadyExists, refusal.DirectoryHumanTwice)
		assert.Equal(t, before, b.tables(ctx, t))

		b.closes(ctx, t, other.UserID)
		got, err := applies(row, said{externalID: new("taken")})
		require.NoError(t, err)
		assert.Equal(t, "taken", got.ExternalID, "whoever had it closed their account")
	})
	t.Run("a refusal of one part refuses the message whole", func(t *testing.T) {
		b.holds(ctx, t, b.account(ctx, t, "bob"), "bob@mail.example", 1)
		row := b.sends(ctx, t, "whole@mail.example")
		for name, m := range map[string]said{
			"the address": {given: new("Alicia"), externalID: new("whole"), email: new("bob@mail.example"), active: new(false)},
			"the name":    {given: new("A\tB"), externalID: new("whole"), active: new(false)},
		} {
			before := b.tables(ctx, t)
			b.keeper.taken()
			_, err := applies(row, m)
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused, name)
			assert.Equal(t, before, b.tables(ctx, t), name)
			assert.Empty(t, b.keeper.taken(), name)
		}
	})
	t.Run("changed since it was read", func(t *testing.T) {
		row := b.sends(ctx, t, "since@mail.example")
		_, err := applies(row, said{active: new(false)})
		require.NoError(t, err)
		_, err = applies(row, said{family: new("Allen")})
		saidRefused(t, err, connect.CodeAborted, refusal.DirectoryHumanChangedSince)
		assert.Equal(t, "Adams", b.ownRow(ctx, t, row.ID).FamilyName)
		assert.Equal(t, "Alice Adams", b.user(ctx, t, row.UserID).Name)
	})
}

func TestApplyOwnWithDigests(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	ctx = b.joinerDigests(ctx, "first")
	row := b.sends(ctx, t, "alice@home.example")
	require.NotContains(t, row.Address, "@")
	assert.Equal(t, row.Address, row.UserName, "no address is kept beside the digest of it")

	b.names.keys = []string{"second", "first"}
	b.keeper.taken()
	got, err := b.own.ReplaceUser(ctx, row.ID, ownAlice("alice@home.example"))
	require.NoError(t, err)
	assert.NotContains(t, got.UserName+got.Email, "@", "and none is answered")
	turned := b.ownRow(ctx, t, row.ID)
	assert.NotEqual(t, row.Address, turned.Address, "the row has the digest of the newest key")
	assert.Equal(t, turned.Address, turned.UserName)
	assert.Equal(t, row.IdentifierID, turned.IdentifierID)
	assert.Empty(t, b.keeper.taken(), "the address is the same one")

	_, err = b.own.ReplaceUser(ctx, row.ID, ownAlice("alicia@home.example"))
	require.NoError(t, err)
	moved := b.ownRow(ctx, t, row.ID)
	has, err := b.made.Holder(ctx, b.typed(ctx, t, "alicia@home.example"))
	require.NoError(t, err)
	require.NotNil(t, has)
	assert.Equal(t, row.UserID, has.UserID, "their account still had the digest of the key before")
	assert.Equal(t, has.ID, moved.IdentifierID)
	before, err := b.made.Holder(ctx, b.typed(ctx, t, "alice@home.example"))
	require.NoError(t, err)
	assert.Nil(t, before)
}

func TestMoveOwn(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	moves := func(row identity.DirectoryHuman, address string) (identity.DirectoryHuman, error) {
		return b.does(ctx, func(ctx context.Context) (identity.DirectoryHuman, error) {
			to, err := b.names.Typed(ctx, identity.KindEmail, address)
			if err != nil {
				return row, err
			}
			now, err := b.moveOwn(ctx, row, to)
			if err != nil {
				return row, err
			}
			return b.rewrite(ctx, row, now)
		})
	}
	has := func(t *testing.T, address string) *identity.Identifier {
		t.Helper()
		found, err := b.made.Holder(ctx, b.typed(ctx, t, address))
		require.NoError(t, err)
		return found
	}

	t.Run("moved", func(t *testing.T) {
		row := b.sends(ctx, t, "alice@mail.example")
		proved, err := b.accounts.rows.Prove(ctx, row.IdentifierID, joinerNow, joinerNow)
		require.NoError(t, err)
		require.True(t, proved)
		b.signsIn(ctx, t, row.UserID)
		link := b.resetMailed(ctx, t, row.UserID, "alice@mail.example")
		b.proofs.taken()

		got, err := moves(row, "Alicia@home.example")
		require.NoError(t, err)
		next := has(t, "alicia@home.example")
		require.NotNil(t, next)
		assert.Equal(t, row.UserID, next.UserID)
		assert.Zero(t, next.ProvedAtMs, "the new address is unproved")
		assert.Nil(t, has(t, "alice@mail.example"), "the one before is free")
		assert.Equal(t, []string{"alicia@home.example", "home.example", next.ID}, []string{got.Address, got.Domain, got.IdentifierID})
		assert.False(t, b.opens(ctx, t, link), "a link that was sent before opens nothing")
		assert.Equal(t, []string{"alice@mail.example"}, b.proofs.taken(), "and no code")
		assert.Equal(t, 1, b.live(ctx, t, row.UserID), "the account goes on")
	})
	t.Run("only the case differs", func(t *testing.T) {
		row := b.sends(ctx, t, "case@mail.example")
		link := b.resetMailed(ctx, t, row.UserID, "case@mail.example")
		before := b.tables(ctx, t)
		b.proofs.taken()
		got, err := moves(row, "CASE@Mail.example")
		require.NoError(t, err)
		assert.Equal(t, row, got)
		assert.Equal(t, before, b.tables(ctx, t))
		assert.Empty(t, b.proofs.taken())
		assert.True(t, b.opens(ctx, t, link))
	})
	t.Run("a place that hung on the address is paused", func(t *testing.T) {
		row := b.sends(ctx, t, "guest@mail.example")
		by := has(t, "guest@mail.example")
		require.NotNil(t, by)
		b.place(ctx, t, b.acme, *by, identity.RoleMember, identity.PlaceActive)
		second := b.holds(ctx, t, row.UserID, "guest@home.example", 1)
		b.place(ctx, t, b.beta, second, identity.RoleMember, identity.PlaceActive)
		b.members.taken()
		_, err := moves(row, "guest.new@mail.example")
		require.NoError(t, err)
		assert.Equal(t, []string{"pause " + b.acme + " by nobody named"}, b.members.taken(), "a company does not read who it was")
		assert.Equal(t, "member invited paused address_taken_back", b.placeIn(ctx, t, b.acme, row.UserID))
		assert.Equal(t, "member invited active", b.placeIn(ctx, t, b.beta, row.UserID), "one by another address stays")
	})
	t.Run("to an address the account has already", func(t *testing.T) {
		row := b.sends(ctx, t, "both@mail.example")
		second := b.holds(ctx, t, row.UserID, "both@home.example", 1)
		got, err := moves(row, "both@home.example")
		require.NoError(t, err)
		assert.Equal(t, second.ID, got.IdentifierID)
		assert.Equal(t, []string{"both@home.example active"}, b.addresses(ctx, t, row.UserID))
	})
	t.Run("to the address of somebody who closed their account", func(t *testing.T) {
		gone, row := b.sends(ctx, t, "gone@mail.example"), b.sends(ctx, t, "heir@mail.example")
		b.closes(ctx, t, gone.UserID)
		got, err := moves(row, "gone@mail.example")
		require.NoError(t, err)
		assert.Equal(t, "gone@mail.example", got.Address)
	})

	b.holds(ctx, t, b.account(ctx, t, "bob"), "bob@mail.example", 1)
	b.holds(ctx, t, b.account(ctx, t, "carol"), "carol@mail.example", 0)
	b.sends(ctx, t, "dave@mail.example")
	for i, c := range []struct {
		name, to string
		before   func(t *testing.T, row identity.DirectoryHuman)
		code     connect.Code
		reason   refusal.Reason
	}{
		{name: "to one a person proved", to: "bob@mail.example", code: connect.CodeAlreadyExists, reason: refusal.DirectoryAddressHeld},
		{name: "to one a person only typed", to: "carol@mail.example", code: connect.CodeAlreadyExists, reason: refusal.DirectoryAddressHeld},
		{name: "to one of the directory's own", to: "dave@mail.example", code: connect.CodeAlreadyExists, reason: refusal.DirectoryHumanTwice},
		{name: "to a company's domain", to: "erin@acme.example", code: connect.CodePermissionDenied, reason: refusal.DirectoryAddressOfCompany},
		{
			name: "from a company's domain", to: "free@mail.example",
			before: func(t *testing.T, row identity.DirectoryHuman) {
				t.Helper()
				b.verified(ctx, t, b.acme, row.Domain, "")
			},
			code: connect.CodePermissionDenied, reason: refusal.DirectoryAddressOfCompany,
		},
		{
			name: "they changed it themselves", to: "free@mail.example",
			before: func(t *testing.T, row identity.DirectoryHuman) {
				t.Helper()
				_, err := b.accounts.rows.End(ctx, []string{row.IdentifierID}, "", "", joinerNow)
				require.NoError(t, err)
				b.holds(ctx, t, row.UserID, "their.own@mail.example", 1)
			},
			code: connect.CodePermissionDenied, reason: refusal.DirectoryAccountOfHuman,
		},
		{
			name: "somebody else has theirs since", to: "free@mail.example",
			before: func(t *testing.T, row identity.DirectoryHuman) {
				t.Helper()
				_, err := b.accounts.rows.End(ctx, []string{row.IdentifierID}, "", "", joinerNow)
				require.NoError(t, err)
				b.holds(ctx, t, b.account(ctx, t, "frank"), row.Address, 1)
			},
			code: connect.CodePermissionDenied, reason: refusal.DirectoryAccountOfHuman,
		},
		{
			name: "somebody gets it meanwhile", to: "race@mail.example",
			before: func(t *testing.T, _ identity.DirectoryHuman) {
				t.Helper()
				b.keeps.before = func() { b.holds(ctx, t, b.account(ctx, t, "grace"), "race@mail.example", 1) }
			},
			code: connect.CodeAlreadyExists, reason: refusal.DirectoryAddressHeld,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			row := b.sends(ctx, t, fmt.Sprintf("mover@place%d.example", i))
			if c.before != nil {
				c.before(t, row)
			}
			addresses := b.addresses(ctx, t, row.UserID)
			_, err := moves(row, c.to)
			says := saidRefused(t, err, c.code, c.reason)
			assert.NotContains(t, says, "@")
			assert.Equal(t, row, b.ownRow(ctx, t, row.ID))
			assert.Equal(t, addresses, b.addresses(ctx, t, row.UserID))
		})
	}
}

func TestMayHave(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	person := b.account(ctx, t, "bob")
	b.holds(ctx, t, person, "bob@mail.example", 1)
	b.holds(ctx, t, person, "typed@mail.example", 0)
	domain, err := b.domains.Control(ctx, "acme.example")
	require.NoError(t, err)
	require.NotNil(t, domain)
	b.verified(ctx, t, b.acme, "acme.test", domain.ID)
	b.verified(ctx, t, b.acme, "given-up.example", "")
	b.givesUp(ctx, t, "given-up.example")
	added, err := b.domains.Add(ctx, identity.Domain{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: b.acme, Domain: "claimed.example",
		VerificationMethod: "dns_txt", Status: "pending", CreatedAtMs: 1, UpdatedAtMs: 1,
	})
	require.NoError(t, err)
	require.True(t, added)

	for _, c := range []struct {
		name, address, userID string
		code                  connect.Code // 0 where it may be had
		reason                refusal.Reason
	}{
		{name: "free", address: "alice@mail.example"},
		{name: "free, for an account", address: "alice@mail.example", userID: person},
		{name: "a company's", address: "alice@acme.example", code: connect.CodePermissionDenied, reason: refusal.DirectoryAddressOfCompany},
		{name: "a company's by another name", address: "alice@acme.test", code: connect.CodePermissionDenied, reason: refusal.DirectoryAddressOfCompany},
		{name: "a person's, proved", address: "bob@mail.example", code: connect.CodeAlreadyExists, reason: refusal.DirectoryAddressHeld},
		{name: "a person's, only typed", address: "typed@mail.example", code: connect.CodeAlreadyExists, reason: refusal.DirectoryAddressHeld},
		{
			name: "a person's, for another account", address: "bob@mail.example", userID: "another",
			code: connect.CodeAlreadyExists, reason: refusal.DirectoryAddressHeld,
		},
		{name: "the account's own", address: "Bob@mail.example", userID: person},
		{name: "on a domain a company added and never verified", address: "alice@claimed.example"},
		{name: "on a domain a company gave up", address: "alice@given-up.example"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := b.mayHave(ctx, b.typed(ctx, t, c.address), c.userID)
			if c.code == 0 {
				require.NoError(t, err)
				return
			}
			assert.NotContains(t, saidRefused(t, err, c.code, c.reason), c.address)
		})
	}
}

func TestRemoveOwn(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	removes := func(id string) error {
		return b.write(ctx, "", func(ctx context.Context) error { return b.removeOwn(ctx, id) })
	}
	placed := func(t *testing.T, address, tenantID, role string) identity.DirectoryHuman {
		t.Helper()
		row := b.sends(ctx, t, address)
		by, err := b.made.Holder(ctx, b.typed(ctx, t, address))
		require.NoError(t, err)
		require.NotNil(t, by)
		b.place(ctx, t, tenantID, *by, role, identity.PlaceActive)
		return row
	}

	t.Run("closed, again, and sent as new right after", func(t *testing.T) {
		row := b.sends(ctx, t, "alice@mail.example", func(u *scim.User) { u.ExternalID = "0001" })
		b.signsIn(ctx, t, row.UserID)
		b.accounts.taken()
		require.NoError(t, removes(row.ID))
		assert.Equal(t, []string{"close them account_closed"}, ownLines(b.accounts.taken(), row.UserID))
		assert.Zero(t, b.live(ctx, t, row.UserID))
		saidRefused(t, removes(row.ID), connect.CodeNotFound, refusal.DirectoryHumanUnknown)

		again := b.sends(ctx, t, "alice@mail.example", func(u *scim.User) { u.ExternalID = "0001" })
		assert.NotEqual(t, row.ID, again.ID)
		assert.NotEqual(t, row.UserID, again.UserID)
		saidRefused(t, removes(row.ID), connect.CodeNotFound, refusal.DirectoryHumanUnknown)
		assert.Equal(t, identity.StatusActive, b.user(ctx, t, again.UserID).Status, "the id from before is nobody's")
	})
	t.Run("the account was gone already", func(t *testing.T) {
		row := b.sends(ctx, t, "gone@mail.example")
		b.closes(ctx, t, row.UserID)
		require.NoError(t, removes(row.ID))
		assert.Empty(t, b.accounts.taken())
		gone, err := b.people.ByID(ctx, "", row.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})
	t.Run("the last owner of a company", func(t *testing.T) {
		row := placed(t, "owner@mail.example", b.acme, identity.RoleOwner)
		b.signsIn(ctx, t, row.UserID)
		before := b.tables(ctx, t)
		saidRefused(t, removes(row.ID), connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Equal(t, before, b.tables(ctx, t))

		placed(t, "second@mail.example", b.acme, identity.RoleOwner)
		require.NoError(t, removes(row.ID), "somebody else owns it now")
	})
	t.Run("a member of a company", func(t *testing.T) {
		row := placed(t, "member@mail.example", b.beta, identity.RoleMember)
		require.NoError(t, removes(row.ID))
		assert.Empty(t, b.placeIn(ctx, t, b.beta, row.UserID))
	})
	t.Run("not one of its own", func(t *testing.T) {
		row := b.sent(ctx, t, "bob@acme.example")
		saidRefused(t, removes(row.ID), connect.CodeNotFound, refusal.DirectoryHumanUnknown)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
	})
}
