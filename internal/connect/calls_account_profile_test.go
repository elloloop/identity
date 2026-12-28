package connect

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/emailaddr"
)

const (
	profileCallsDay  = int64(24 * 60 * 60 * 1000)
	profileCallsYear = 365 * profileCallsDay

	// profileCallsSecret is in everything an account opens with that nobody may ever read back.
	profileCallsSecret = "never-shown"
)

// profileCalls is the calls about somebody's own account, and those that find accounts, on the real tables. What a
// session may read is decided by the real service of sessions.
type profileCalls struct {
	accountCalls
	db        *store.DB
	languages map[string]string
	managed   map[string]bool
}

func newProfileCalls(t *testing.T) (*profileCalls, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	c := &profileCalls{db: db, languages: map[string]string{}, managed: map[string]bool{}}
	reads := profileCallsReads{c: c}
	c.accounts = account.New(account.Deps{
		DB:          db,
		Users:       store.NewUsers(db),
		Identifiers: store.NewIdentifiers(db),
		Marks:       store.NewCredentialsUnderTenant(db),
		Passkeys:    store.NewPasskeys(db),
		Renewals:    store.NewRefreshTokens(db),
		Lines:       store.NewAuditEvents(db),
		Places:      store.NewMemberships(db),
		Companies:   store.NewTenants(db),
		Events:      profileCallsEvents{},
		Teller:      authenticatorCallsTeller{},
		Sessions:    reads,
		Reading:     reads,
		Rules:       passwordsCallsRules{},
		Ending:      passwordsCallsEnding{},
		Languages:   profileCallsLanguages{c: c},
		PublicMail:  authenticatorCallsPublicMail{},
		Access:      profileCallsAccess{},
		Family:      profileCallsFamily{c: c},
		Policies: func(context.Context) (account.Policy, error) {
			return account.Policy{DeletionWaitMs: 30 * profileCallsDay, ExportLinesMost: 100}, nil
		},
		Log: zap.NewNop(),
	})
	c.sessions = session.New(session.Deps{
		DB:         db,
		Visitors:   store.NewVisitors(db),
		People:     c.accounts,
		PublicMail: authenticatorCallsPublicMail{},
		Log:        zap.NewNop(),
	})
	c.identities = nonhuman.New(nonhuman.Deps{
		DB: db, Accounts: store.NewNonHumanAccounts(db), Policies: profileCallsNonHumans{},
	})
	c.lists = &profileCallsLists{}
	return c, identity.WithProject(ctx, identity.Project{
		ID: identity.ProjectOf(ctx).ID,
		Ways: identity.ProjectWays{
			OwnAddresses: "any", AddressesKept: "all", AttachedUnusedDays: 90,
			Times: identity.Times{RecentSeconds: 900, NewAddressDays: 30, RecoveryHoldDays: 7},
		},
	})
}

// profileCallsReads asks the service of sessions, which is made after the one of accounts.
type profileCallsReads struct {
	identity.Sessions
	c *profileCalls
}

func (r profileCallsReads) Own(ctx context.Context, sid string, recent bool) (identity.Missing, error) {
	return r.c.sessions.Own(ctx, sid, recent)
}

func (r profileCallsReads) User(ctx context.Context, sid string) (*identity.User, error) {
	return r.c.sessions.User(ctx, sid)
}

type profileCallsEvents struct{ identity.Events }

func (profileCallsEvents) Write(context.Context, ...identity.Event) error { return nil }

func (profileCallsEvents) Audit(context.Context, ...identity.AuditEvent) error { return nil }

// profileCallsLanguages keeps the language somebody chose, and knows English and German.
type profileCallsLanguages struct {
	account.Languages
	c *profileCalls
}

func (l profileCallsLanguages) Of(_ context.Context, userID string) (string, error) {
	return l.c.languages[userID], nil
}

func (l profileCallsLanguages) Choose(_ context.Context, userID, language string) error {
	if language != "en" && language != "de" {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "language: en or de")
	}
	l.c.languages[userID] = language
	return nil
}

// profileCallsAccess lets nobody sign in by an address that is not proved.
type profileCallsAccess struct{ account.Access }

func (profileCallsAccess) ProvedFirst(context.Context) (bool, error) { return true, nil }

// profileCallsFamily knows the markets IN and US, calls everybody under 13 a child and everybody under 18 a teen, and
// lets nobody wait for a parent.
type profileCallsFamily struct {
	account.Family
	c *profileCalls
}

func (profileCallsFamily) Market(_ context.Context, market string) (string, error) {
	market = strings.ToUpper(market)
	if market != "IN" && market != "US" {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "market: IN or US")
	}
	return market, nil
}

func (profileCallsFamily) Regate(context.Context, string) error { return nil }

func (f profileCallsFamily) Managed(_ context.Context, userID string) (bool, error) {
	return f.c.managed[userID], nil
}

func (profileCallsFamily) KeepsLess(context.Context, *identity.User) (bool, error) { return false, nil }

func (profileCallsFamily) Fill(_ context.Context, users ...*identity.User) error {
	for _, u := range users {
		if u.DateOfBirthMs == nil {
			continue
		}
		switch age := (identity.NowMs() - *u.DateOfBirthMs) / profileCallsYear; {
		case age < 13:
			u.AgeBand = "CHILD"
		case age < 18:
			u.AgeBand = "TEEN"
		default:
			u.AgeBand = "ADULT"
		}
		u.IsMinor = u.AgeBand != "ADULT"
	}
	return nil
}

type profileCallsNonHumans struct{}

func (profileCallsNonHumans) NonHuman(context.Context) (nonhuman.Policy, error) {
	return nonhuman.Policy{On: true}, nil
}

// person adds an account with the names it is known by, the first of which is the main one, and returns its id. What u
// leaves out is what an ordinary active person has.
func (c *profileCalls) person(ctx context.Context, t *testing.T, u identity.User, names ...identity.Identifier) string {
	t.Helper()
	u.ID, u.Role, u.Kind = identity.NewID(), identity.RoleMember, identity.UserKindHuman
	if u.Status == "" {
		u.Status = identity.StatusActive
	}
	u.CreatedAt, u.UpdatedAt = time.UnixMilli(1), time.UnixMilli(2)
	require.NoError(t, store.NewUsers(c.db).Insert(ctx, u))
	for n, name := range names {
		name.ProjectID, name.UserID, name.IsMain = identity.ProjectOf(ctx).ID, u.ID, n == 0
		added, err := store.NewIdentifiers(c.db).Insert(ctx, name)
		require.NoError(t, err)
		require.True(t, added, "somebody has the name already")
	}
	return u.ID
}

// profileCallsEmail is a proved address somebody signs in with.
func profileCallsEmail(address string) identity.Identifier {
	_, domain, _ := strings.Cut(address, "@")
	name := profileCallsName(identity.KindEmail, emailaddr.Canonicalize(address))
	name.Address, name.Domain = address, domain
	return name
}

// profileCallsName is a name somebody signs in with. It has its id already, so that a test can name it.
func profileCallsName(kind, value string) identity.Identifier {
	return identity.Identifier{
		ID: identity.NewID(), Kind: kind, Value: value, Use: identity.ForSignIn, State: identity.IdentifierActive,
		AddedAtMs: 1, ProvedAtMs: 1,
	}
}

// acme adds the company Acme, which verified acme.example, and returns its id.
func (c *profileCalls) acme(ctx context.Context, t *testing.T) string {
	t.Helper()
	tenant := identity.Tenant{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Name: "Acme", PrimaryDomain: "acme.example",
		Status: "claimed", CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	require.NoError(t, store.NewTenants(c.db).Add(ctx, tenant))
	added, err := store.NewDomains(c.db).Add(ctx, identity.Domain{
		ID: identity.NewID(), ProjectID: tenant.ProjectID, TenantID: tenant.ID, Domain: tenant.PrimaryDomain,
		VerificationMethod: "dns_txt", Status: "verified", VerifiedAtMs: 1, CreatedAtMs: 1, UpdatedAtMs: 1,
	})
	require.NoError(t, err)
	require.True(t, added)
	return tenant.ID
}

// place gives an account a place in a company, by one of its names.
func (c *profileCalls) place(ctx context.Context, t *testing.T, tenantID, userID, identifierID, role string) {
	t.Helper()
	added, err := store.NewMemberships(c.db).Insert(ctx, identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID,
		IdentifierID: identifierID, Source: identity.ByAdding, Role: role, Status: identity.PlaceActive,
		CreatedAtMs: 1, UpdatedAtMs: 1,
	})
	require.NoError(t, err)
	require.True(t, added)
}

// signedIn signs an account in by a code to one of its addresses, and returns the context of its calls.
func (c *profileCalls) signedIn(
	ctx context.Context, t *testing.T, userID string, by identity.Identifier,
) context.Context {
	t.Helper()
	project, sid, now := identity.ProjectOf(ctx).ID, "sid-"+identity.NewID(), identity.NowMs()
	require.NoError(t, store.NewSessions(c.db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: project, SID: sid, UserID: userID, CreatedAtMs: now,
	}))
	require.NoError(t, store.NewSessionProofs(c.db).Insert(ctx, []identity.SessionProof{{
		ProjectID: project, SID: sid, AttemptID: identity.NewID(), IdentifierID: by.ID, Way: identity.WayEmailCode,
		ProvedAtMs: now,
	}}))
	require.NoError(t, store.NewRefreshTokens(c.db).Insert(ctx, store.RefreshTokenRow{
		ID: identity.NewID(), ProjectID: project, TokenHash: profileCallsSecret + " token " + sid, UserID: userID, SID: sid,
		DeviceName: "A laptop", IPAddress: "192.0.2.1", UserAgent: "a browser", CreatedAtMs: now, SessionStartedAtMs: now,
		ExpiresAtMs: now + profileCallsYear,
	}))
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: sid, ProjectID: project, Claims: identity.Claims{Kind: identity.ClaimPerson},
	})
}

// alice adds an active person with one address, signs them in, and returns their id with the context of their calls.
func (c *profileCalls) alice(ctx context.Context, t *testing.T, u identity.User) (string, context.Context) {
	t.Helper()
	own := profileCallsEmail("alice@example.com")
	id := c.person(ctx, t, u, own)
	return id, c.signedIn(ctx, t, id, own)
}

// me asks GetCurrentUser.
func (c *profileCalls) me(call context.Context, t *testing.T) *identitypb.User {
	t.Helper()
	answer, err := c.GetCurrentUser(call, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	require.NoError(t, err)
	return answer.Msg.GetUser()
}

func TestGetCurrentUserCall(t *testing.T) {
	t.Parallel()

	t.Run("a person", func(t *testing.T) {
		t.Parallel()
		c, ctx := newProfileCalls(t)
		id, call := c.alice(ctx, t, identity.User{Name: "Alice Smith", PasswordHash: profileCallsSecret})
		c.languages[id] = "de"

		user := c.me(call, t)
		assert.Equal(t, id, user.GetId())
		assert.Equal(t, "Alice Smith", user.GetName())
		assert.Equal(t, "alice@example.com", user.GetEmail())
		assert.True(t, user.GetEmailVerified())
		assert.Equal(t, "de", user.GetLanguage())
		assert.Equal(t, identitypb.UserKind_USER_KIND_HUMAN, user.GetKind())
		assert.Nil(t, user.DateOfBirthUnixMs, "nobody knows a birthday")
	})

	t.Run("a session only a company opened", func(t *testing.T) {
		t.Parallel()
		c, ctx := newProfileCalls(t)
		c.acme(ctx, t)
		own, work := profileCallsEmail("alice@example.com"), profileCallsEmail("alice@acme.example")
		id := c.person(ctx, t, identity.User{
			Name: "Alice Smith", AvatarURL: "https://example.com/alice.png", LastLoginAtMs: 6, Market: "US",
			DateOfBirthMs: new(identity.NowMs() - 15*profileCallsYear),
		}, own, work)
		c.languages[id] = "de"

		want := &identitypb.User{
			Id: id, Name: "Alice Smith", AvatarUrl: "https://example.com/alice.png", Email: "alice@acme.example",
			EmailVerified: true, Status: identitypb.UserStatus_USER_STATUS_ACTIVE, Kind: identitypb.UserKind_USER_KIND_HUMAN,
		}
		user := c.me(c.signedIn(ctx, t, id, work), t)
		assert.True(t, proto.Equal(want, user), "the company reads this and no more: %v", user)
		assert.Equal(t, "alice@example.com", c.me(c.signedIn(ctx, t, id, own), t).GetEmail(), "the person reads all of it")
	})

	t.Run("a non-human identity", func(t *testing.T) {
		t.Parallel()
		c, ctx := newProfileCalls(t)
		owner, project := c.person(ctx, t, identity.User{Name: "Alice Smith"}), identity.ProjectOf(ctx).ID
		reporter := store.NonHumanAccount{
			ID: identity.NewID(), Kind: identity.UserKindNonHuman, Name: "Nightly report", Role: identity.RoleMember,
			Status: identity.StatusActive, OwnerUserID: owner, CreatedAtMs: 1, UpdatedAtMs: 1,
		}
		require.NoError(t, store.NewNonHumanAccounts(c.db).Insert(ctx, project, reporter))

		user := c.me(identity.WithCaller(ctx, identity.Caller{
			UserID: reporter.ID, SID: "a session", ProjectID: project, Claims: identity.Claims{Kind: identity.ClaimNonHuman},
		}), t)
		assert.Equal(t, reporter.ID, user.GetId())
		assert.Equal(t, "Nightly report", user.GetName())
		assert.Equal(t, identitypb.UserKind_USER_KIND_NON_HUMAN, user.GetKind())
		assert.Equal(t, owner, user.GetOwnerUserId())
		assert.Empty(t, user.GetEmail())
	})

	t.Run("every field of the older answer is still there", func(t *testing.T) {
		t.Parallel()
		c, ctx := newProfileCalls(t)
		own := profileCallsEmail("alice@example.com")
		id := c.person(ctx, t, identity.User{
			Name: "Alice Smith", AvatarURL: "https://example.com/alice.png", TotpRequired: true, QuotaBytes: 5,
			LastLoginAtMs: 6, FailedLoginCount: 2, LockedUntil: 7, IDVVerified: true, IDVVerifiedAt: 8,
			DateOfBirthMs: new(identity.NowMs() - 15*profileCallsYear), ExternalID: "employee-1", Market: "US",
			AccountAddress: "alice@accounts.example.com", PasswordChangeRequired: true,
		}, own, profileCallsName(identity.KindPhone, "+15550100"), profileCallsName(identity.KindUsername, "alice"))
		c.languages[id] = "en"

		user := c.me(c.signedIn(ctx, t, id, own), t)
		// These are for other kinds of accounts, and for one that was merged into another.
		others := []protoreflect.Name{
			"is_anonymous", "merged_into_user_id", "owner_user_id", "pending_owner_user_id", "owner_tenant_id",
			"allowed_networks", "unowned_since", "last_active_at",
		}
		message := user.ProtoReflect()
		fields := message.Descriptor().Fields()
		for i := range fields.Len() {
			field := fields.Get(i)
			assert.Equal(t, !slices.Contains(others, field.Name()), message.Has(field), field.Name())
		}
		assert.Equal(t, identitypb.AgeBand_AGE_BAND_TEEN, user.GetAgeBand())
		assert.Equal(t, "+15550100", user.GetPhoneNumber())
		assert.Equal(t, "alice", user.GetUsername())
	})
}

func TestUpdateProfileCall(t *testing.T) {
	t.Parallel()
	c, ctx := newProfileCalls(t)
	id, call := c.alice(ctx, t, identity.User{Name: "Alice", AvatarURL: "https://example.com/1.png"})
	c.languages[id] = "en"

	want := &identitypb.UpdateProfileRequest{Name: "Alice", AvatarUrl: "https://example.com/1.png", Language: "en"}
	for _, step := range []struct {
		name   string
		change *identitypb.UpdateProfileRequest
	}{
		{"nothing", &identitypb.UpdateProfileRequest{}},
		{"the name", &identitypb.UpdateProfileRequest{Name: "Alice Smith"}},
		{"the picture", &identitypb.UpdateProfileRequest{AvatarUrl: "https://example.com/2.png"}},
		{"the language", &identitypb.UpdateProfileRequest{Language: "de"}},
	} {
		answer, err := c.UpdateProfile(call, connect.NewRequest(step.change))
		require.NoError(t, err, step.name)
		proto.Merge(want, step.change)
		user := answer.Msg.GetUser()
		assert.Equal(t, id, user.GetId(), step.name)
		assert.Equal(t, want.GetName(), user.GetName(), step.name)
		assert.Equal(t, want.GetAvatarUrl(), user.GetAvatarUrl(), step.name)
		assert.Equal(t, want.GetLanguage(), user.GetLanguage(), step.name)
		assert.True(t, proto.Equal(user, c.me(call, t)), step.name)
	}

	for name, bad := range map[string]*identitypb.UpdateProfileRequest{
		"a name on two lines":       {Name: "Alice\nSmith"},
		"a picture that is no link": {AvatarUrl: "http://example.com/3.png"},
		"a language nobody knows":   {Language: "tlh"},
	} {
		answer, err := c.UpdateProfile(call, connect.NewRequest(bad))
		authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
		assert.Nil(t, answer, name)
	}
	assert.Equal(t, "Alice Smith", c.me(call, t).GetName(), "what was refused changed nothing")
}

func TestSetAccountMarketCall(t *testing.T) {
	t.Parallel()
	c, ctx := newProfileCalls(t)
	id, call := c.alice(ctx, t, identity.User{Market: "US"})
	c.languages[id] = "de"
	set := func(market string) (*connect.Response[identitypb.SetAccountMarketResponse], error) {
		return c.SetAccountMarket(call, connect.NewRequest(&identitypb.SetAccountMarketRequest{Market: market}))
	}

	answer, err := set("in")
	require.NoError(t, err)
	assert.Equal(t, id, answer.Msg.GetUser().GetId())
	assert.Equal(t, "IN", answer.Msg.GetUser().GetMarket())
	assert.Equal(t, "de", answer.Msg.GetUser().GetLanguage())

	answer, err = set("ZZ")
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
	assert.Nil(t, answer)

	c.managed[id] = true
	answer, err = set("US")
	authenticatorCallsRefused(t, err, connect.CodePermissionDenied, refusal.AccountUnderGuardians)
	assert.Nil(t, answer)
	assert.Equal(t, "IN", c.me(call, t).GetMarket(), "what was refused changed nothing")
}

func TestExportMyDataCall(t *testing.T) {
	t.Parallel()
	c, ctx := newProfileCalls(t)
	own, phone := profileCallsEmail("alice@example.com"), profileCallsName(identity.KindPhone, "+15550100")
	id := c.person(ctx, t, identity.User{Name: "Alice Smith", PasswordHash: profileCallsSecret + " password"}, own, phone)
	c.languages[id] = "de"
	call := c.signedIn(ctx, t, id, own)
	c.arms(ctx, t, id)
	c.lists = &profileCallsLists{
		programs: [][]string{{"program-3", "program-2"}, {"program-1"}}, tenants: []string{"acme"}, apps: []string{"charts"},
		passwords: []string{"The printer"},
	}
	project, admin := identity.ProjectOf(ctx).ID, identity.NewID()
	require.NoError(t, store.NewAuditEvents(c.db).Insert(ctx, []identity.AuditEvent{
		{
			ID: "line-1", ProjectID: project, EventType: "passkey_added", Actor: id, Target: id, IPAddress: "192.0.2.1",
			UserAgent: "a browser", Success: true, Details: json.RawMessage(`{"device": "A phone"}`), OccurredAtMs: 1000,
		},
		{
			ID: "line-2", ProjectID: project, EventType: "user_role_changed", Actor: admin, Target: id,
			IPAddress: "198.51.100.7", UserAgent: "an admin's browser", Success: true, Details: json.RawMessage(`{}`),
			OccurredAtMs: 2000,
		},
	}))

	before := identity.NowMs()
	answer, err := c.ExportMyData(call, connect.NewRequest(&identitypb.ExportMyDataRequest{}))
	require.NoError(t, err)
	assert.Equal(t, "no-store", answer.Header().Get("Cache-Control"))
	export := answer.Msg

	assert.Equal(t, int32(1), export.GetFormatVersion())
	assert.GreaterOrEqual(t, export.GetExportedAtMs(), before)
	assert.LessOrEqual(t, export.GetExportedAtMs(), identity.NowMs())
	assert.True(t, proto.Equal(c.me(call, t), export.GetUser()), "%v", export.GetUser())
	assert.True(t, export.GetTotpEnabled())

	require.Len(t, export.GetSessions(), 1)
	assert.Equal(t, identity.CallerOf(call).SID, export.GetSessions()[0].GetSessionId())
	assert.Equal(t, "A laptop", export.GetSessions()[0].GetDeviceName())
	assert.Equal(t, "192.0.2.1", export.GetSessions()[0].GetIpAddress())

	require.Len(t, export.GetPasskeys(), 1)
	assert.Equal(t, "credential-1", export.GetPasskeys()[0].GetCredentialId())
	assert.Equal(t, "A phone", export.GetPasskeys()[0].GetDeviceName())

	values := map[string]string{}
	for _, name := range export.GetIdentifiers() {
		values[name.GetId()] = name.GetValue()
	}
	assert.Equal(t, map[string]string{own.ID: "alice@example.com", phone.ID: "+15550100"}, values)

	lines := export.GetAuditEvents()
	require.Len(t, lines, 2)
	assert.Equal(t, []string{"line-2", "line-1"}, []string{lines[0].GetId(), lines[1].GetId()})
	assert.Equal(t, admin, lines[0].GetActorUserId())
	assert.Empty(t, lines[0].GetIpAddress(), "where an admin sat is the admin's own")
	assert.Empty(t, lines[0].GetUserAgent())
	assert.Equal(t, "192.0.2.1", lines[1].GetIpAddress())
	assert.JSONEq(t, `{"device": "A phone"}`, lines[1].GetDetails())

	var programs []string
	for _, program := range export.GetPrograms() {
		programs = append(programs, program.GetGrantId())
	}
	assert.Equal(t, []string{"program-3", "program-2", "program-1"}, programs, "every page of them")
	require.Len(t, export.GetTenants(), 1)
	assert.Equal(t, "acme", export.GetTenants()[0].GetTenantId())
	require.Len(t, export.GetApps(), 1)
	assert.Equal(t, "charts", export.GetApps()[0].GetName())
	require.Len(t, export.GetAppPasswords(), 1)
	assert.Equal(t, "The printer", export.GetAppPasswords()[0].GetName())

	written, err := proto.Marshal(export)
	require.NoError(t, err)
	assert.NotContains(t, string(written), profileCallsSecret, "nothing that signs in leaves with it")
}

// A copy that lacks something says so and is not given.
func TestExportMyDataCall_WholeOrNotAtAll(t *testing.T) {
	t.Parallel()
	c, ctx := newProfileCalls(t)
	own := profileCallsEmail("alice@example.com")
	call := c.signedIn(ctx, t, c.person(ctx, t, identity.User{Name: "Alice Smith"}, own), own)
	for _, list := range []string{"programs", "tenants", "apps", "app passwords"} {
		t.Run(list, func(t *testing.T) {
			c.lists = &profileCallsLists{fails: list}
			answer, err := c.ExportMyData(call, connect.NewRequest(&identitypb.ExportMyDataRequest{}))
			require.ErrorIs(t, err, errProfileCallsLists)
			assert.Nil(t, answer)
		})
	}
}

var errProfileCallsLists = errors.New("the list cannot be read")

// profileCallsLists answers for the areas that list what somebody has there. programs are the pages of their programs,
// and fails is the list that cannot be read.
type profileCallsLists struct {
	programs                 [][]string
	tenants, apps, passwords []string
	fails                    string
}

func (l *profileCallsLists) or(list string) error {
	if l.fails == list {
		return errProfileCallsLists
	}
	return nil
}

func (l *profileCallsLists) ListMyPrograms(_ context.Context, req *connect.Request[identitypb.ListMyProgramsRequest]) (*connect.Response[identitypb.ListMyProgramsResponse], error) {
	if err := l.or("programs"); err != nil {
		return nil, err
	}
	answer, at := &identitypb.ListMyProgramsResponse{}, len(req.Msg.GetCursor()) // One letter of the cursor for each page before.
	if at < len(l.programs) {
		for _, id := range l.programs[at] {
			answer.Grants = append(answer.Grants, &identitypb.ProgramGrant{GrantId: id})
		}
	}
	if at+1 < len(l.programs) {
		answer.NextCursor = req.Msg.GetCursor() + "n"
	}
	return connect.NewResponse(answer), nil
}

func (l *profileCallsLists) ListMyTenants(context.Context, *connect.Request[identitypb.ListMyTenantsRequest]) (*connect.Response[identitypb.ListMyTenantsResponse], error) {
	answer := &identitypb.ListMyTenantsResponse{}
	for _, id := range l.tenants {
		answer.Tenants = append(answer.Tenants, &identitypb.UserTenant{TenantId: id})
	}
	return connect.NewResponse(answer), l.or("tenants")
}

func (l *profileCallsLists) ListMyApps(context.Context, *connect.Request[identitypb.ListMyAppsRequest]) (*connect.Response[identitypb.ListMyAppsResponse], error) {
	answer := &identitypb.ListMyAppsResponse{}
	for _, name := range l.apps {
		answer.Apps = append(answer.Apps, &identitypb.MyApp{Name: name})
	}
	return connect.NewResponse(answer), l.or("apps")
}

func (l *profileCallsLists) ListAppPasswords(context.Context, *connect.Request[identitypb.ListAppPasswordsRequest]) (*connect.Response[identitypb.ListAppPasswordsResponse], error) {
	answer := &identitypb.ListAppPasswordsResponse{}
	for _, name := range l.passwords {
		answer.AppPasswords = append(answer.AppPasswords, &identitypb.AppPassword{Name: name})
	}
	return connect.NewResponse(answer), l.or("app passwords")
}

// arms gives an account one of everything that opens one beside its password. Each has profileCallsSecret in what
// nobody may read back.
func (c *profileCalls) arms(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	project := identity.ProjectOf(ctx).ID
	added, err := store.NewPasskeys(c.db).Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: project, CredentialID: "credential-1", UserID: userID,
		PublicKey: profileCallsSecret + " key", DeviceName: "A phone", Transports: "internal", CreatedAtMs: 1,
	})
	require.NoError(t, err)
	require.True(t, added)

	totp, authenticators := identity.NewID(), store.NewTotpSecrets(c.db)
	require.NoError(t, authenticators.Begin(ctx, store.TotpSecret{
		ID: totp, ProjectID: project, UserID: userID, SecretEncrypted: profileCallsSecret + " secret", CreatedAtMs: 1,
	}))
	works, err := authenticators.Finish(ctx, userID, totp, 1)
	require.NoError(t, err)
	require.True(t, works)

	codes := []string{profileCallsSecret + " code 1", profileCallsSecret + " code 2"}
	require.NoError(t, store.NewRecoveryCodes(c.db).Replace(ctx, userID, codes, 1))
	require.NoError(t, store.NewPasswordResetTokens(c.db).Insert(ctx, store.PasswordResetToken{
		ID: identity.NewID(), ProjectID: project, TokenHash: profileCallsSecret + " link", UserID: userID,
		Address: "alice@example.com", CreatedAtMs: 1, ExpiresAtMs: identity.NowMs() + profileCallsDay,
	}))
}

func TestDeleteMyAccountCall(t *testing.T) {
	t.Parallel()

	t.Run("the day", func(t *testing.T) {
		t.Parallel()
		c, ctx := newProfileCalls(t)
		_, call := c.alice(ctx, t, identity.User{})
		ask := func(reason string) (*connect.Response[identitypb.DeleteMyAccountResponse], error) {
			return c.DeleteMyAccount(call, connect.NewRequest(&identitypb.DeleteMyAccountRequest{Reason: reason}))
		}

		answer, err := ask(strings.Repeat("a", identity.MostReason+1))
		authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
		assert.Nil(t, answer)

		before := identity.NowMs()
		answer, err = ask("I have another one.")
		require.NoError(t, err)
		day := answer.Msg.GetDeletionScheduledAtMs()
		assert.GreaterOrEqual(t, day, before+30*profileCallsDay)
		assert.LessOrEqual(t, day, identity.NowMs()+30*profileCallsDay)

		again, err := ask("I have another one.")
		require.NoError(t, err)
		assert.Equal(t, day, again.Msg.GetDeletionScheduledAtMs(), "asked twice it is the same day")
	})

	t.Run("the only owner of a company", func(t *testing.T) {
		t.Parallel()
		c, ctx := newProfileCalls(t)
		own := profileCallsEmail("alice@example.com")
		id := c.person(ctx, t, identity.User{}, own)
		c.place(ctx, t, c.acme(ctx, t), id, own.ID, "owner")
		call := c.signedIn(ctx, t, id, own)

		answer, err := c.DeleteMyAccount(call, connect.NewRequest(&identitypb.DeleteMyAccountRequest{}))
		authenticatorCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Nil(t, answer)
		assert.Equal(t, identitypb.UserStatus_USER_STATUS_ACTIVE, c.me(call, t).GetStatus())
	})
}

func TestCancelAccountDeletionCall(t *testing.T) {
	t.Parallel()
	c, ctx := newProfileCalls(t)
	id, call := c.alice(ctx, t, identity.User{})
	cancel := func(call context.Context) identitypb.UserStatus {
		answer, err := c.CancelAccountDeletion(call, connect.NewRequest(&identitypb.CancelAccountDeletionRequest{}))
		require.NoError(t, err)
		return answer.Msg.GetStatus()
	}

	_, err := c.DeleteMyAccount(call, connect.NewRequest(&identitypb.DeleteMyAccountRequest{}))
	require.NoError(t, err)
	assert.Equal(t, identitypb.UserStatus_USER_STATUS_ACTIVE, cancel(call))
	kept, err := store.NewUsers(c.db).Get(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, kept)
	assert.Equal(t, identity.StatusActive, kept.Status)
	assert.Zero(t, kept.DeletionScheduledAtMs)

	bob := profileCallsEmail("bob@example.com")
	waits := c.person(ctx, t, identity.User{Status: identity.StatusPendingParentalConsent}, bob)
	assert.Equal(t, identitypb.UserStatus_USER_STATUS_PENDING_PARENTAL_CONSENT, cancel(c.signedIn(ctx, t, waits, bob)),
		"one that waits for something else goes on waiting for it")
}
