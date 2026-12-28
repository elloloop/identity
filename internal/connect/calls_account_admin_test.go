package connect

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// adminCallsNowMs is the moment these tests happen at: the first of January 2030.
const adminCallsNowMs = int64(1_893_456_000_000)

// adminCalls is the calls by which an admin, or the owner of a project in the console, looks after accounts, on the
// real tables.
type adminCalls struct {
	accountCalls
	db       *store.DB
	users    *store.Users
	names    *store.Identifiers
	policy   account.Policy
	children map[string]bool
	lines    []identity.AuditEvent
	made     int64
}

// newAdminCalls makes a project with one admin, whose calls the context is of. The owners of projects may do what is
// named.
func newAdminCalls(t *testing.T, ownersMay ...string) (*adminCalls, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	c := &adminCalls{
		db: db, users: store.NewUsers(db), names: store.NewIdentifiers(db), children: map[string]bool{},
		policy: account.Policy{
			PasswordMinLength: 12, WrongMost: 5, LockMs: 60_000, ByEmail: true, ByUsername: true, DeletionWaitMs: 60_000,
			ExportLinesMost: 100, OwnersMay: ownersMay,
		},
	}
	c.accounts = account.New(account.Deps{
		DB:             db,
		Users:          c.users,
		Identifiers:    c.names,
		Marks:          store.NewCredentialsUnderTenant(db),
		Passkeys:       store.NewPasskeys(db),
		Authenticators: store.NewTotpSecrets(db),
		RecoveryCodes:  store.NewRecoveryCodes(db),
		Resets:         store.NewPasswordResetTokens(db),
		Visitors:       store.NewVisitors(db),
		Renewals:       store.NewRefreshTokens(db),
		Proved:         store.NewSessionProofs(db),
		Lines:          store.NewAuditEvents(db),
		Places:         store.NewMemberships(db),
		Companies:      store.NewTenants(db),
		Domains:        store.NewDomains(db),
		Events:         adminCallsEvents{c: c},
		Teller:         authenticatorCallsTeller{},
		Members:        adminCallsMembers{},
		Rules:          adminCallsRules{},
		Waiting:        adminCallsWaiting{},
		Apps:           adminCallsApps{},
		AppPasswords:   adminCallsAppPasswords{},
		Proofs:         authenticatorCallsProofs{},
		Ending:         adminCallsEnding{},
		Attaching:      adminCallsAttaching{},
		Languages:      adminCallsLanguages{},
		Digests:        adminCallsDigests{},
		PublicMail:     authenticatorCallsPublicMail{},
		Access:         adminCallsAccess{},
		Family:         adminCallsFamily{c: c},
		NonHumans:      adminCallsNonHumans{},
		Inviter:        adminCallsInviter{c: c},
		Policies:       func(context.Context) (account.Policy, error) { return c.policy, nil },
		Later:          func(ctx context.Context, do func(context.Context)) bool { do(ctx); return true },
		Now:            func() int64 { return adminCallsNowMs },
		Log:            zap.NewNop(),
	})
	ctx = identity.WithProject(ctx, identity.Project{
		ID: project,
		Ways: identity.ProjectWays{
			MaxEmails: 5, MaxPhones: 5, MaxProviders: 5, OwnAddresses: "any", AddressesKept: "all",
			Times: identity.Times{RecentSeconds: 900, NewAddressDays: 30},
		},
	})
	ada := c.person(ctx, t, func(u *identity.User) { u.Name, u.Role = "Ada", identity.RoleAdmin })
	return c, identity.WithCaller(ctx, identity.Caller{
		UserID: ada.ID, ProjectID: project, Claims: identity.Claims{Role: identity.RoleAdmin, Kind: identity.ClaimPerson},
	})
}

// next is an ordinary account, not added yet, a second younger than the one before.
func (c *adminCalls) next() identity.User {
	c.made++
	at := time.UnixMilli(adminCallsNowMs - 3_600_000 + c.made*1000).UTC()
	return identity.User{
		ID: identity.NewID(), Name: "Alice", Role: identity.RoleMember, Status: identity.StatusActive,
		Kind: identity.UserKindHuman, CreatedAt: at, UpdatedAt: at,
	}
}

// person adds an account.
func (c *adminCalls) person(ctx context.Context, t *testing.T, changes ...func(*identity.User)) identity.User {
	t.Helper()
	u := c.next()
	for _, change := range changes {
		change(&u)
	}
	require.NoError(t, c.users.Insert(ctx, u))
	return u
}

// nonHuman adds a non-human identity of the caller's.
func (c *adminCalls) nonHuman(ctx context.Context, t *testing.T) identity.User {
	t.Helper()
	return c.person(ctx, t, func(u *identity.User) {
		u.Name, u.Kind, u.OwnerUserID = "Reports", identity.UserKindNonHuman, identity.CallerOf(ctx).UserID
	})
}

// known gives an account a name that its holder proved.
func (c *adminCalls) known(ctx context.Context, t *testing.T, userID, kind, value string) {
	t.Helper()
	c.made++
	name := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: kind, Value: value,
		Use: identity.ForSignIn, State: identity.IdentifierActive, IsMain: true, AddedAtMs: c.made, ProvedAtMs: c.made,
	}
	if kind == identity.KindEmail {
		_, name.Domain, _ = strings.Cut(value, "@")
		name.Address = value
	}
	added, err := c.names.Insert(ctx, name)
	require.NoError(t, err)
	require.True(t, added, "the name is free")
}

// now is an account as its row says, or nil for one that is gone.
func (c *adminCalls) now(ctx context.Context, t *testing.T, userID string) *identity.User {
	t.Helper()
	u, err := c.users.Get(ctx, userID)
	require.NoError(t, err)
	return u
}

// elsewhere adds an account to another project.
func (c *adminCalls) elsewhere(t *testing.T) identity.User {
	t.Helper()
	return c.person(storetest.Project(t, c.db), t)
}

// adminCallsEvents keeps the lines of the audit list.
type adminCallsEvents struct {
	identity.Events
	c *adminCalls
}

func (adminCallsEvents) Write(context.Context, ...identity.Event) error { return nil }

func (e adminCallsEvents) Audit(_ context.Context, lines ...identity.AuditEvent) error {
	e.c.lines = append(e.c.lines, lines...)
	return nil
}

type adminCallsMembers struct{ identity.Members }

func (adminCallsMembers) End(context.Context, string, string) error { return nil }

type adminCallsRules struct{ identity.Rules }

func (adminCallsRules) Controller(context.Context, string) (*identity.Controller, error) {
	return nil, nil
}

func (adminCallsRules) Leaves(context.Context, string, string) error { return nil }

type adminCallsWaiting struct{ identity.Waiting }

func (adminCallsWaiting) Arrived(context.Context, string, identity.Name) error { return nil }

type adminCallsApps struct{ identity.Apps }

func (adminCallsApps) Recheck(context.Context, string, string, string) (int, error) { return 0, nil }

func (adminCallsApps) End(context.Context, identity.Which, string) (int, error) { return 0, nil }

type adminCallsAppPasswords struct{ identity.AppPasswords }

func (adminCallsAppPasswords) End(context.Context, string) (int, error) { return 0, nil }

type adminCallsEnding struct{ account.Ending }

func (adminCallsEnding) Sessions(context.Context, string, string, identity.End) (int, error) {
	return 0, nil
}

func (adminCallsEnding) Session(context.Context, string, identity.End) error { return nil }

func (adminCallsEnding) Unproved(context.Context, string, []string, identity.End) (int, error) {
	return 0, nil
}

type adminCallsAttaching struct{ account.Attaching }

func (adminCallsAttaching) Of(context.Context, ...string) ([]identity.AttachedLogin, error) {
	return nil, nil
}

func (adminCallsAttaching) Drop(context.Context, identity.Dropped) (int, error) { return 0, nil }

type adminCallsLanguages struct{ account.Languages }

func (adminCallsLanguages) Heard(context.Context, string, string) error { return nil }

func (adminCallsLanguages) Of(context.Context, string) (string, error) { return "", nil }

func (adminCallsLanguages) Forget(context.Context, string) error { return nil }

// adminCallsDigests is of a project that keeps every address as it is.
type adminCallsDigests struct{}

func (adminCallsDigests) Digests(context.Context, string) ([]string, int32, error) {
	return nil, 0, nil
}

func (adminCallsDigests) EndingKey(context.Context) (int32, error) { return 0, nil }

func (adminCallsDigests) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

type adminCallsAccess struct{ account.Access }

func (adminCallsAccess) SignIn(context.Context, identity.Name) error { return nil }

func (adminCallsAccess) SignUp(context.Context, identity.Name, bool) error { return nil }

func (adminCallsAccess) ProvedFirst(context.Context) (bool, error) { return false, nil }

// adminCallsFamily knows the children of a project by a list.
type adminCallsFamily struct {
	account.Family
	c *adminCalls
}

func (f adminCallsFamily) Managed(_ context.Context, userID string) (bool, error) {
	return f.c.children[userID], nil
}

func (f adminCallsFamily) ManagedAmong(_ context.Context, userIDs ...string) (map[string]bool, error) {
	among := map[string]bool{}
	for _, id := range userIDs {
		if f.c.children[id] {
			among[id] = true
		}
	}
	return among, nil
}

func (adminCallsFamily) Fill(_ context.Context, users ...*identity.User) error {
	for _, u := range users {
		u.AgeBand = "ADULT"
	}
	return nil
}

func (adminCallsFamily) KeepsLess(context.Context, *identity.User) (bool, error) { return false, nil }

func (adminCallsFamily) Regate(context.Context, string) error { return nil }

func (adminCallsFamily) ChildrenOf(context.Context, string) ([]string, error) { return nil, nil }

func (adminCallsFamily) LeaveChildren(context.Context, string) error { return nil }

// adminCallsInviter makes an account that waits for its holder.
type adminCallsInviter struct{ c *adminCalls }

func (i adminCallsInviter) Invite(ctx context.Context, email, name, role string) (identity.User, error) {
	u := i.c.next()
	u.Name, u.Role, u.Status = name, role, identity.StatusInvited
	err := i.c.users.Insert(ctx, u)
	u.Email = email
	return u, err
}

func TestCreateUserCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t)

	t.Run("by address, without a password", func(t *testing.T) {
		answer, err := c.CreateUser(call, connect.NewRequest(&identitypb.CreateUserRequest{
			Email: "alice@example.com", Name: "Alice", AvatarUrl: "https://example.com/alice.png", Role: "guest",
		}))
		require.NoError(t, err)
		u := answer.Msg.GetUser()
		assert.Equal(t, "alice@example.com", u.GetEmail())
		assert.Equal(t, "Alice", u.GetName())
		assert.Equal(t, "https://example.com/alice.png", u.GetAvatarUrl())
		assert.Equal(t, "guest", u.GetRole())
		assert.Equal(t, identitypb.UserStatus_USER_STATUS_INVITED, u.GetStatus())
		assert.Empty(t, answer.Msg.GetTemporaryPassword())
		assert.Empty(t, answer.Header().Get("Cache-Control"))
	})

	t.Run("by username, with one and the header", func(t *testing.T) {
		answer, err := c.CreateUser(call, connect.NewRequest(&identitypb.CreateUserRequest{Username: "bob", Role: "admin"}))
		require.NoError(t, err)
		u := answer.Msg.GetUser()
		assert.Equal(t, "bob", u.GetUsername())
		assert.Equal(t, "admin", u.GetRole())
		assert.True(t, u.GetPasswordChangeRequired())
		assert.Equal(t, "no-store", answer.Header().Get("Cache-Control"))
		right, err := c.accounts.CheckPassword(call, u.GetId(), answer.Msg.GetTemporaryPassword())
		require.NoError(t, err)
		assert.True(t, right)
	})

	t.Run("both", func(t *testing.T) {
		_, err := c.CreateUser(call, connect.NewRequest(&identitypb.CreateUserRequest{
			Email: "carol@example.com", Username: "carol",
		}))
		authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
	})
}

func TestGetUserCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t)
	get := func(userID string) (*identitypb.User, error) {
		answer, err := c.GetUser(call, connect.NewRequest(&identitypb.GetUserRequest{UserId: userID}))
		if err != nil {
			return nil, err
		}
		return answer.Msg.GetUser(), nil
	}

	t.Run("a person", func(t *testing.T) {
		alice := c.person(call, t, func(u *identity.User) { u.QuotaBytes, u.PasswordHash = 7, "a hash" })
		c.known(call, t, alice.ID, identity.KindEmail, "alice@example.com")
		u, err := get(alice.ID)
		require.NoError(t, err)
		assert.Equal(t, alice.ID, u.GetId())
		assert.Equal(t, "Alice", u.GetName())
		assert.Equal(t, "alice@example.com", u.GetEmail())
		assert.True(t, u.GetEmailVerified())
		assert.Equal(t, int64(7), u.GetQuotaBytes())
		assert.Equal(t, identitypb.AgeBand_AGE_BAND_ADULT, u.GetAgeBand())
		assert.Equal(t, identitypb.UserKind_USER_KIND_HUMAN, u.GetKind())
		assert.NotContains(t, u.String(), "a hash")
	})

	t.Run("a non-human identity", func(t *testing.T) {
		u, err := get(c.nonHuman(call, t).ID)
		require.NoError(t, err)
		assert.Equal(t, identitypb.UserKind_USER_KIND_NON_HUMAN, u.GetKind())
		assert.Equal(t, identity.CallerOf(call).UserID, u.GetOwnerUserId())
	})

	t.Run("none", func(t *testing.T) {
		_, err := get(identity.NewID())
		authenticatorCallsRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

// adminCallsIDs are the ids of the accounts of a page, in their order.
func adminCallsIDs(page *identitypb.ListUsersResponse) []string {
	ids := []string{}
	for _, u := range page.GetUsers() {
		ids = append(ids, u.GetId())
	}
	return ids
}

func TestListUsersCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t)
	ada := identity.CallerOf(call).UserID
	alice := c.person(call, t)
	c.known(call, t, alice.ID, identity.KindEmail, "alice@example.com")
	bob := c.person(call, t, func(u *identity.User) { u.Name, u.Status = "Bob", identity.StatusDeactivated })
	reports := c.nonHuman(call, t)
	list := func(ask *identitypb.ListUsersRequest) (*identitypb.ListUsersResponse, error) {
		answer, err := c.ListUsers(call, connect.NewRequest(ask))
		if err != nil {
			return nil, err
		}
		return answer.Msg, nil
	}

	for name, test := range map[string]struct {
		ask  *identitypb.ListUsersRequest
		want []string
	}{
		"every field arrives: the text":   {&identitypb.ListUsersRequest{Search: "alice@"}, []string{alice.ID}},
		"every field arrives: the status": {&identitypb.ListUsersRequest{StatusFilter: identitypb.UserStatus_USER_STATUS_DEACTIVATED}, []string{bob.ID}},
		"every field arrives: all of them": {&identitypb.ListUsersRequest{
			Search: "o", StatusFilter: identitypb.UserStatus_USER_STATUS_ACTIVE, Kind: identitypb.UserKindFilter_USER_KIND_FILTER_ALL, Limit: 5,
		}, []string{reports.ID, alice.ID}},
		"people only when no kind is named": {&identitypb.ListUsersRequest{}, []string{bob.ID, alice.ID, ada}},
		"people":                            {&identitypb.ListUsersRequest{Kind: identitypb.UserKindFilter_USER_KIND_FILTER_HUMAN}, []string{bob.ID, alice.ID, ada}},
		"non-human identities":              {&identitypb.ListUsersRequest{Kind: identitypb.UserKindFilter_USER_KIND_FILTER_NON_HUMAN}, []string{reports.ID}},
		"all": {
			&identitypb.ListUsersRequest{Kind: identitypb.UserKindFilter_USER_KIND_FILTER_ALL},
			[]string{reports.ID, bob.ID, alice.ID, ada},
		},
	} {
		t.Run(name, func(t *testing.T) {
			page, err := list(test.ask)
			require.NoError(t, err)
			assert.Equal(t, test.want, adminCallsIDs(page))
			assert.Equal(t, len(test.want), int(page.GetTotalCount()))
			assert.Empty(t, page.GetNextCursor())
		})
	}

	t.Run("a page and the next", func(t *testing.T) {
		first, err := list(&identitypb.ListUsersRequest{Limit: 2})
		require.NoError(t, err)
		assert.Equal(t, []string{bob.ID, alice.ID}, adminCallsIDs(first))
		assert.Equal(t, int32(3), first.GetTotalCount())
		assert.Equal(t, "alice@example.com", first.GetUsers()[1].GetEmail())
		second, err := list(&identitypb.ListUsersRequest{Limit: 2, Cursor: first.GetNextCursor()})
		require.NoError(t, err)
		assert.Equal(t, []string{ada}, adminCallsIDs(second))
		assert.Empty(t, second.GetNextCursor())
	})

	t.Run("a status and a kind there are none of", func(t *testing.T) {
		for _, ask := range []*identitypb.ListUsersRequest{{StatusFilter: 99}, {Kind: 99}} {
			_, err := list(ask)
			authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
		}
	})
}

func TestStatusAsked(t *testing.T) {
	t.Parallel()
	for status, want := range map[identitypb.UserStatus]string{
		identitypb.UserStatus_USER_STATUS_UNSPECIFIED:              "",
		identitypb.UserStatus_USER_STATUS_ACTIVE:                   identity.StatusActive,
		identitypb.UserStatus_USER_STATUS_INVITED:                  identity.StatusInvited,
		identitypb.UserStatus_USER_STATUS_DEACTIVATED:              identity.StatusDeactivated,
		identitypb.UserStatus_USER_STATUS_SUSPENDED:                "suspended",
		identitypb.UserStatus_USER_STATUS_PENDING_PARENTAL_CONSENT: identity.StatusPendingParentalConsent,
		identitypb.UserStatus_USER_STATUS_PENDING_DELETION:         identity.StatusPendingDeletion,
	} {
		word, err := statusAsked(status)
		require.NoError(t, err, status)
		assert.Equal(t, want, word, status)
	}
	_, err := statusAsked(99)
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
}

func TestKindsAsked(t *testing.T) {
	t.Parallel()
	for kind, want := range map[identitypb.UserKindFilter][]string{
		identitypb.UserKindFilter_USER_KIND_FILTER_UNSPECIFIED: {identity.UserKindHuman},
		identitypb.UserKindFilter_USER_KIND_FILTER_HUMAN:       {identity.UserKindHuman},
		identitypb.UserKindFilter_USER_KIND_FILTER_NON_HUMAN:   {identity.UserKindNonHuman},
		identitypb.UserKindFilter_USER_KIND_FILTER_ALL:         nil,
	} {
		kinds, err := kindsAsked(kind)
		require.NoError(t, err, kind)
		assert.Equal(t, want, kinds, kind)
	}
	_, err := kindsAsked(99)
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
}

func TestUpdateUserCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t)
	alice := c.person(call, t)
	update := func(ask *identitypb.UpdateUserRequest) (*identitypb.User, error) {
		ask.UserId = alice.ID
		answer, err := c.UpdateUser(call, connect.NewRequest(ask))
		if err != nil {
			return nil, err
		}
		return answer.Msg.GetUser(), nil
	}

	t.Run("each field", func(t *testing.T) {
		u, err := update(&identitypb.UpdateUserRequest{Name: "Alice Smith"})
		require.NoError(t, err)
		assert.Equal(t, "Alice Smith", u.GetName())
		u, err = update(&identitypb.UpdateUserRequest{AvatarUrl: "https://example.com/alice.png"})
		require.NoError(t, err)
		assert.Equal(t, "https://example.com/alice.png", u.GetAvatarUrl())
		u, err = update(&identitypb.UpdateUserRequest{Role: "admin"})
		require.NoError(t, err)
		assert.Equal(t, "admin", u.GetRole())
		assert.Equal(t, "Alice Smith", u.GetName(), "what is not sent stays")
	})

	t.Run("none", func(t *testing.T) {
		before := c.now(call, t, alice.ID)
		u, err := update(&identitypb.UpdateUserRequest{})
		require.NoError(t, err)
		assert.Equal(t, alice.ID, u.GetId())
		assert.Equal(t, before, c.now(call, t, alice.ID))
	})

	t.Run("a role that is none", func(t *testing.T) {
		before := c.now(call, t, alice.ID)
		_, err := update(&identitypb.UpdateUserRequest{Role: "owner"})
		authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountRoleInvalid)
		assert.Equal(t, before, c.now(call, t, alice.ID))
	})
}

func TestSetUserQuotaCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t)
	alice := c.person(call, t)
	set := func(quota int64) error {
		_, err := c.SetUserQuota(call, connect.NewRequest(&identitypb.SetUserQuotaRequest{UserId: alice.ID, QuotaBytes: quota}))
		return err
	}

	t.Run("set", func(t *testing.T) {
		require.NoError(t, set(1<<40))
		assert.Equal(t, int64(1<<40), c.now(call, t, alice.ID).QuotaBytes)
	})

	t.Run("below 0", func(t *testing.T) {
		authenticatorCallsRefused(t, set(-1), connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
		assert.Equal(t, int64(1<<40), c.now(call, t, alice.ID).QuotaBytes)
	})
}

func TestDeactivateUserCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t)
	deactivate := func(userID string) error {
		_, err := c.DeactivateUser(call, connect.NewRequest(&identitypb.DeactivateUserRequest{UserId: userID, Reason: "left"}))
		return err
	}

	t.Run("out", func(t *testing.T) {
		alice := c.person(call, t)
		require.NoError(t, deactivate(alice.ID))
		assert.Equal(t, identity.StatusDeactivated, c.now(call, t, alice.ID).Status)
		require.Len(t, c.lines, 1)
		assert.JSONEq(t, `{"reason":"left"}`, string(c.lines[0].Details))
	})

	t.Run("one's own", func(t *testing.T) {
		ada := identity.CallerOf(call).UserID
		authenticatorCallsRefused(t, deactivate(ada), connect.CodePermissionDenied, refusal.AccountIsCaller)
		assert.Equal(t, identity.StatusActive, c.now(call, t, ada).Status)
	})
}

func TestReactivateUserCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t)
	reactivate := func(userID string) error {
		_, err := c.ReactivateUser(call, connect.NewRequest(&identitypb.ReactivateUserRequest{UserId: userID}))
		return err
	}

	t.Run("back", func(t *testing.T) {
		alice := c.person(call, t, func(u *identity.User) { u.Status = identity.StatusDeactivated })
		require.NoError(t, reactivate(alice.ID))
		assert.Equal(t, identity.StatusActive, c.now(call, t, alice.ID).Status)
	})

	t.Run("one that waits for its deletion", func(t *testing.T) {
		bob := c.person(call, t, func(u *identity.User) { u.Status = identity.StatusPendingDeletion })
		authenticatorCallsRefused(t, reactivate(bob.ID), connect.CodeFailedPrecondition, refusal.AccountDeletionWaits)
		assert.Equal(t, identity.StatusPendingDeletion, c.now(call, t, bob.ID).Status)
	})
}

func TestDeleteUserCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t)
	deletes := func(userID string) error {
		_, err := c.DeleteUser(call, connect.NewRequest(&identitypb.DeleteUserRequest{UserId: userID}))
		return err
	}
	alice := c.person(call, t)

	t.Run("gone", func(t *testing.T) {
		require.NoError(t, deletes(alice.ID))
		assert.Nil(t, c.now(call, t, alice.ID))
	})

	t.Run("twice", func(t *testing.T) {
		authenticatorCallsRefused(t, deletes(alice.ID), connect.CodeNotFound, refusal.AccountUnknown)
	})

	t.Run("one's own", func(t *testing.T) {
		ada := identity.CallerOf(call).UserID
		authenticatorCallsRefused(t, deletes(ada), connect.CodePermissionDenied, refusal.AccountIsCaller)
		assert.NotNil(t, c.now(call, t, ada))
	})
}

// adminCallsNonHumans is a project where nobody owns a non-human identity.
type adminCallsNonHumans struct{}

func (adminCallsNonHumans) Erased(context.Context, string) error { return nil }
