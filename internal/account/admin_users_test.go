package account

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/passwords"
)

// adminNowMs is the moment these tests happen at: the first of January 2030.
const adminNowMs = int64(1_893_456_000_000)

// adminWorld is one project with its tables, and every other part of the server as far as a call about accounts reaches
// it.
type adminWorld struct {
	t       *testing.T
	db      *store.DB
	ctx     context.Context
	project string
	admin   identity.User
	s       *Service
	policy  Policy
	logged  *observer.ObservedLogs
	made    int64

	events *adminEvents
	mail   *adminMail
	ended  *adminEnding
	apps   *adminApps
	invite *adminInviter
	family *adminFamily
	access *adminAccess
}

// adminWorldOf makes a project with one admin, whose calls the context is of.
func adminWorldOf(t *testing.T) *adminWorld {
	t.Helper()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	log, logged := observer.New(zap.DebugLevel)
	users := store.NewUsers(db)
	w := &adminWorld{
		t: t, db: db, project: project, logged: logged,
		policy: Policy{
			PasswordMinLength: 12, WrongMost: 5, LockMs: 900_000, ByEmail: true, ByUsername: true,
			DeletionWaitMs: 2_592_000_000, ResetMs: 3_600_000, ResetMost: 3, ResetWindowMs: 3_600_000, ExportLinesMost: 1000,
		},
		events: &adminEvents{},
		mail:   &adminMail{},
		ended:  &adminEnding{},
		apps:   &adminApps{users: users, onlyAdmins: map[string]int{}},
		family: &adminFamily{users: users, children: map[string]bool{}, bands: map[string]string{}, lapsed: map[string]bool{}},
		access: &adminAccess{refused: map[string]bool{}},
	}
	w.invite = &adminInviter{w: w}
	w.s = New(Deps{
		DB: db, Users: users, Identifiers: store.NewIdentifiers(db), Marks: store.NewCredentialsUnderTenant(db),
		Passkeys: store.NewPasskeys(db), Authenticators: store.NewTotpSecrets(db), RecoveryCodes: store.NewRecoveryCodes(db),
		Resets: store.NewPasswordResetTokens(db), Visitors: store.NewVisitors(db), Renewals: store.NewRefreshTokens(db),
		Proved: store.NewSessionProofs(db), Lines: store.NewAuditEvents(db), Places: store.NewMemberships(db),
		Companies: store.NewTenants(db), Domains: store.NewDomains(db),

		Events: w.events, Teller: w.mail, Members: adminMembers{}, Rules: adminRules{}, Waiting: adminWaiting{},
		Apps: w.apps, AppPasswords: adminAppPasswords{}, Proofs: adminProofs{}, Ending: w.ended, Attaching: adminAttaching{},
		Languages: adminLanguages{}, Digests: adminDigests{}, PublicMail: adminPublicMail{}, Access: w.access,
		Family: w.family, NonHumans: noNonHumans{}, Inviter: w.invite, Limiter: &adminLimiter{counted: map[string]int{}},

		Policies: func(context.Context) (Policy, error) { return w.policy, nil },
		Later:    func(ctx context.Context, do func(context.Context)) bool { do(ctx); return true },
		Log:      zap.New(log),
	})
	w.s.now = func() int64 { return adminNowMs }
	w.ctx = identity.WithProject(ctx, identity.Project{
		ID: project,
		Ways: identity.ProjectWays{
			MaxEmails: 5, MaxPhones: 5, MaxProviders: 5, OwnAddresses: "any", AddressesKept: "all",
			Times: identity.Times{RecentSeconds: 900, NewAddressDays: 30},
		},
		Look: identity.ProjectLook{LinkBase: "https://app.example.com"},
	})
	w.admin = w.person(func(u *identity.User) { u.Name, u.Role = "Ada", roleAdmin })
	w.ctx = w.as(w.admin)
	return w
}

// as is the context of a call that somebody makes.
func (w *adminWorld) as(u identity.User) context.Context {
	return identity.WithCaller(w.ctx, identity.Caller{
		UserID: u.ID, ProjectID: w.project, Claims: identity.Claims{Role: u.Role, Kind: identity.ClaimPerson},
	})
}

// person adds an account, each a second younger than the one before.
func (w *adminWorld) person(change ...func(*identity.User)) identity.User {
	w.t.Helper()
	w.made++
	at := time.UnixMilli(adminNowMs - 3_600_000 + w.made*1000).UTC()
	u := identity.User{
		ID: identity.NewID(), Name: "Alice", Role: roleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		CreatedAt: at, UpdatedAt: at,
	}
	for _, c := range change {
		c(&u)
	}
	require.NoError(w.t, w.s.d.Users.Insert(w.ctx, u))
	return u
}

// known adds a person with an address that they proved.
func (w *adminWorld) known(address string, change ...func(*identity.User)) identity.User {
	w.t.Helper()
	u := w.person(change...)
	w.address(u.ID, address, true)
	return u
}

// nonHuman adds a non-human identity of the admin's.
func (w *adminWorld) nonHuman() identity.User {
	w.t.Helper()
	return w.person(func(u *identity.User) {
		u.Name, u.Kind, u.OwnerUserID = "Reports", identity.UserKindNonHuman, w.admin.ID
	})
}

func (w *adminWorld) name(row identity.Identifier) identity.Identifier {
	w.t.Helper()
	row.ID, row.ProjectID, row.Use, row.State = identity.NewID(), w.project, identity.ForSignIn, identity.IdentifierActive
	w.made++
	row.AddedAtMs, row.ProvedAtMs = w.made, w.made
	added, err := w.s.d.Identifiers.Insert(w.ctx, row)
	require.NoError(w.t, err)
	require.True(w.t, added, "the name is free")
	return row
}

func (w *adminWorld) address(userID, address string, main bool) identity.Identifier {
	w.t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	return w.name(identity.Identifier{
		UserID: userID, Kind: identity.KindEmail, Value: address, Address: address, Domain: domain, IsMain: main,
	})
}

func (w *adminWorld) number(userID, number string, main bool) identity.Identifier {
	w.t.Helper()
	return w.name(identity.Identifier{UserID: userID, Kind: identity.KindPhone, Value: number, IsMain: main})
}

func (w *adminWorld) username(userID, username string, main bool) identity.Identifier {
	w.t.Helper()
	return w.name(identity.Identifier{UserID: userID, Kind: identity.KindUsername, Value: username, IsMain: main})
}

func (w *adminWorld) exec(sql string, args ...any) {
	w.t.Helper()
	_, err := w.db.Exec(w.ctx, sql, args...)
	require.NoError(w.t, err)
}

// company adds a company, which has verified a domain where one is given.
func (w *adminWorld) company(domain string) string {
	w.t.Helper()
	id := identity.NewID()
	w.exec(`INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Beta', 'claimed', 1, 1)`,
		id, w.project)
	if domain != "" {
		w.exec(`INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', 1, 1, 1)`, identity.NewID(), w.project, id, domain)
	}
	return id
}

// ofCompany adds an account a company made.
func (w *adminWorld) ofCompany() identity.User {
	w.t.Helper()
	company := w.company("")
	return w.person(func(u *identity.User) { u.ManagedByTenantID = company })
}

// owns makes somebody the only owner of a new company.
func (w *adminWorld) owns(userID string) string {
	w.t.Helper()
	company := w.company("")
	by := w.name(identity.Identifier{UserID: userID, Kind: identity.KindUsername, Value: "owner-" + identity.NewID()[:8]})
	w.exec(`INSERT INTO tenant_memberships
			(id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'added', 'owner', 'active', 1, 1)`, identity.NewID(), w.project, company, userID, by.ID)
	return company
}

// now is an account as its row says, or nil for one that is gone.
func (w *adminWorld) now(userID string) *identity.User {
	w.t.Helper()
	u, err := w.s.d.Users.Get(w.ctx, userID)
	require.NoError(w.t, err)
	return u
}

func (w *adminWorld) count(sql string, args ...any) int {
	w.t.Helper()
	var n int
	require.NoError(w.t, w.db.QueryRow(w.ctx, sql, args...).Scan(&n))
	return n
}

func (w *adminWorld) people() int {
	w.t.Helper()
	return w.count(`SELECT count(*) FROM users WHERE project_id = $1`, w.project)
}

func (w *adminWorld) links() int {
	w.t.Helper()
	return w.count(`SELECT count(*) FROM password_reset_tokens WHERE project_id = $1`, w.project)
}

// adminRefused checks that a call was refused, and with what.
func adminRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.NotEmpty(t, refused.Say)
}

// adminEvents keeps what was written, and nothing of a transaction that was undone.
type adminEvents struct {
	identity.Events
	mu    sync.Mutex
	told  []identity.Event
	lines []identity.AuditEvent
}

func (e *adminEvents) Write(ctx context.Context, events ...identity.Event) error {
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.told = append(e.told, events...)
	})
	return nil
}

func (e *adminEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	lines = slices.Clone(lines)
	for i := range lines {
		if lines[i].Actor == "" {
			lines[i].Actor = identity.CallerOf(ctx).By()
		}
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.lines = append(e.lines, lines...)
	})
	return nil
}

// types are the events about one account, in order.
func (e *adminEvents) types(userID string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	types := []string{}
	for _, event := range e.told {
		if event.UserID == userID {
			types = append(types, event.Type)
		}
	}
	return types
}

// of are the audit lines of one type about one account, in order.
func (e *adminEvents) of(eventType, userID string) []identity.AuditEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	var lines []identity.AuditEvent
	for _, line := range e.lines {
		if line.EventType == eventType && line.Target == userID {
			lines = append(lines, line)
		}
	}
	return lines
}

type adminSent struct {
	kind   string
	about  identity.Told
	secret map[string]string
}

// adminMail keeps the messages that would have gone.
type adminMail struct {
	identity.Teller
	mu   sync.Mutex
	sent []adminSent
}

func (m *adminMail) Tell(ctx context.Context, kind string, about identity.Told) error {
	store.After(ctx, func(context.Context) { m.add(adminSent{kind: kind, about: about}) })
	return nil
}

func (m *adminMail) Now(_ context.Context, kind string, about identity.Told, secret map[string]string) (identity.Outgoing, error) {
	m.add(adminSent{kind: kind, about: about, secret: secret})
	return identity.Outgoing{ID: identity.NewID()}, nil
}

func (m *adminMail) add(sent adminSent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sent)
}

// resets are the messages with a link that sets a password.
func (m *adminMail) resets() []adminSent {
	m.mu.Lock()
	defer m.mu.Unlock()
	var resets []adminSent
	for _, sent := range m.sent {
		if sent.kind == tellReset {
			resets = append(resets, sent)
		}
	}
	return resets
}

// adminEnding keeps whose sessions were ended, and why.
type adminEnding struct {
	Ending
	mu  sync.Mutex
	all map[string][]identity.End
}

func (e *adminEnding) Sessions(_ context.Context, _, userID string, end identity.End) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.all == nil {
		e.all = map[string][]identity.End{}
	}
	e.all[userID] = append(e.all[userID], end)
	return 1, nil
}

func (e *adminEnding) Session(context.Context, string, identity.End) error { return nil }

func (e *adminEnding) Unproved(context.Context, string, []string, identity.End) (int, error) {
	return 0, nil
}

func (e *adminEnding) of(userID string) []identity.End {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.all[userID])
}

type adminLooked struct {
	projectID, userID, why string
}

// adminApps has for each person how many apps are open that only an admin may open.
type adminApps struct {
	identity.Apps
	users      *store.Users
	mu         sync.Mutex
	onlyAdmins map[string]int
	looked     []adminLooked
}

func (a *adminApps) Recheck(ctx context.Context, projectID, userID, why string) (int, error) {
	u, err := a.users.Get(ctx, userID)
	if err != nil {
		return 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.looked = append(a.looked, adminLooked{projectID, userID, why})
	if u != nil && u.Role == roleAdmin {
		return 0, nil
	}
	ended := a.onlyAdmins[userID]
	a.onlyAdmins[userID] = 0
	return ended, nil
}

func (a *adminApps) End(context.Context, identity.Which, string) (int, error) { return 0, nil }

// adminFamily knows the children of a project by a list. A child that lapsed has nobody's consent any more.
type adminFamily struct {
	Family
	users    *store.Users
	children map[string]bool
	bands    map[string]string
	lapsed   map[string]bool
	// guards are the children somebody looks after, and leaves is what happens when they leave them.
	guards map[string][]string
	leaves func(ctx context.Context, guardianID string) error
}

func (f *adminFamily) ChildrenOf(_ context.Context, guardianID string) ([]string, error) {
	return slices.Clone(f.guards[guardianID]), nil
}

func (f *adminFamily) LeaveChildren(ctx context.Context, guardianID string) error {
	if f.leaves == nil {
		return nil
	}
	return f.leaves(ctx, guardianID)
}

func (f *adminFamily) Managed(_ context.Context, userID string) (bool, error) {
	return f.children[userID], nil
}

func (f *adminFamily) ManagedAmong(_ context.Context, userIDs ...string) (map[string]bool, error) {
	among := map[string]bool{}
	for _, id := range userIDs {
		if f.children[id] {
			among[id] = true
		}
	}
	return among, nil
}

func (f *adminFamily) Fill(_ context.Context, users ...*identity.User) error {
	for _, u := range users {
		u.AgeBand = f.bands[u.ID]
	}
	return nil
}

func (f *adminFamily) KeepsLess(_ context.Context, u *identity.User) (bool, error) {
	return f.children[u.ID], nil
}

func (f *adminFamily) Market(_ context.Context, market string) (string, error) { return market, nil }

func (f *adminFamily) Regate(ctx context.Context, userID string) error {
	if !f.lapsed[userID] {
		return nil
	}
	_, err := f.users.SetStatus(ctx, userID, identity.StatusActive, identity.StatusPendingParentalConsent, adminNowMs)
	return err
}

// adminAccess keeps some names out of a project.
type adminAccess struct {
	Access
	refused map[string]bool
}

func (a *adminAccess) SignIn(_ context.Context, n identity.Name) error { return a.check(n) }

func (a *adminAccess) SignUp(_ context.Context, n identity.Name, invited bool) error {
	if !invited {
		return errors.New("an account an admin makes is one of somebody who was asked for")
	}
	return a.check(n)
}

func (a *adminAccess) ProvedFirst(context.Context) (bool, error) { return false, nil }

func (a *adminAccess) check(n identity.Name) error {
	if a.refused[n.Value] {
		return identity.Refuse(connect.CodePermissionDenied, refusal.SignUpByInvitationOnly, "the project keeps this name out")
	}
	return nil
}

// adminInviter makes an account that waits for its holder, and keeps whom it mailed.
type adminInviter struct {
	w      *adminWorld
	fails  error
	mailed []string
}

func (i *adminInviter) Invite(_ context.Context, email, name, role string) (identity.User, error) {
	if i.fails != nil {
		return identity.User{}, i.fails
	}
	u := i.w.known(email, func(u *identity.User) { u.Name, u.Role, u.Status = name, role, identity.StatusInvited })
	i.mailed = append(i.mailed, email)
	u.Email = email
	return u, nil
}

// adminLimiter counts, and forgets nothing.
type adminLimiter struct {
	mu      sync.Mutex
	counted map[string]int
}

func (l *adminLimiter) Allow(_ context.Context, key string, most int, _ int64) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counted[key]++
	return l.counted[key] <= most, nil
}

type adminMembers struct{ identity.Members }

func (adminMembers) End(context.Context, string, string) error { return nil }

type adminRules struct{ identity.Rules }

func (adminRules) Controller(context.Context, string) (*identity.Controller, error) { return nil, nil }

func (adminRules) Leaves(context.Context, string, string) error { return nil }

type adminWaiting struct{ identity.Waiting }

func (adminWaiting) Arrived(context.Context, string, identity.Name) error { return nil }

type adminAppPasswords struct{ identity.AppPasswords }

func (adminAppPasswords) End(context.Context, string) (int, error) { return 0, nil }

type adminProofs struct{ Proofs }

func (adminProofs) Void(context.Context, ...identity.Name) (int, error) { return 0, nil }

type adminAttaching struct{ Attaching }

func (adminAttaching) Of(context.Context, ...string) ([]identity.AttachedLogin, error) {
	return nil, nil
}

func (adminAttaching) Drop(context.Context, identity.Dropped) (int, error) { return 0, nil }

type adminLanguages struct{ Languages }

func (adminLanguages) Heard(context.Context, string, string) error { return nil }

func (adminLanguages) Of(context.Context, string) (string, error) { return "", nil }

func (adminLanguages) Forget(context.Context, string) error { return nil }

// adminDigests is of a project that keeps every address as it is.
type adminDigests struct{}

func (adminDigests) Digests(context.Context, string) ([]string, int32, error) { return nil, 0, nil }

func (adminDigests) EndingKey(context.Context) (int32, error) { return 0, nil }

func (adminDigests) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

type adminPublicMail struct{}

func (adminPublicMail) IsPublicEmailDomain(emailOrDomain string) bool {
	return strings.HasSuffix(emailOrDomain, "example.com")
}

func TestUserOf(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)

	t.Run("a person, with the main address and number", func(t *testing.T) {
		alice := w.known("alice@example.com", func(u *identity.User) { u.PasswordHash, u.QuotaBytes = "a hash", 7 })
		w.address(alice.ID, "alice@acme.example", false)
		w.number(alice.ID, "+15550100", false)
		w.family.bands[alice.ID] = "ADULT"

		u, err := w.s.UserOf(w.ctx, alice.ID)
		require.NoError(t, err)
		assert.Equal(t, "Alice", u.Name)
		assert.Equal(t, "alice@example.com", u.Email)
		assert.True(t, u.EmailVerified)
		assert.Equal(t, "+15550100", u.PhoneNumber)
		assert.Equal(t, "ADULT", u.AgeBand)
		assert.Equal(t, int64(7), u.QuotaBytes)
		assert.Empty(t, u.PasswordHash, "nobody is shown what is kept of a password")
	})

	t.Run("a username account", func(t *testing.T) {
		bob := w.person()
		w.username(bob.ID, "bob", true)
		u, err := w.s.UserOf(w.ctx, bob.ID)
		require.NoError(t, err)
		assert.Equal(t, "bob", u.Username)
		assert.Empty(t, u.Email)
	})

	t.Run("a non-human identity", func(t *testing.T) {
		reports := w.nonHuman()
		u, err := w.s.UserOf(w.ctx, reports.ID)
		require.NoError(t, err)
		assert.Equal(t, identity.UserKindNonHuman, u.Kind)
		assert.Equal(t, w.admin.ID, u.OwnerUserID)
	})

	t.Run("one that was merged", func(t *testing.T) {
		stays, went := w.person(), w.person()
		require.NoError(t, w.s.d.Users.SetMerged(w.ctx, went.ID, stays.ID, adminNowMs))
		u, err := w.s.UserOf(w.ctx, went.ID)
		require.NoError(t, err)
		assert.Equal(t, stays.ID, u.MergedIntoUserID)
		assert.Equal(t, identity.StatusDeactivated, u.Status)
	})

	t.Run("none", func(t *testing.T) {
		_, err := w.s.UserOf(w.ctx, identity.NewID())
		adminRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})

	t.Run("nobody named", func(t *testing.T) {
		_, err := w.s.UserOf(w.ctx, "")
		adminRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
	})

	t.Run("another project's", func(t *testing.T) {
		theirs, _ := w.elsewhere()
		_, err := w.s.UserOf(w.ctx, theirs.ID)
		adminRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

// elsewhere adds an account to another project, and returns it with a context of that project: no other reads its row.
func (w *adminWorld) elsewhere() (identity.User, context.Context) {
	w.t.Helper()
	at := time.UnixMilli(adminNowMs).UTC()
	u := identity.User{
		ID: identity.NewID(), Name: "Alice", Role: roleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		CreatedAt: at, UpdatedAt: at,
	}
	there := storetest.Project(w.t, w.db)
	require.NoError(w.t, w.s.d.Users.Insert(there, u))
	return u, there
}

// adminIDs are the ids of some accounts, in their order.
func adminIDs(users []identity.User) []string {
	ids := make([]string, len(users))
	for i, u := range users {
		ids[i] = u.ID
	}
	return ids
}

func TestUsers(t *testing.T) {
	t.Parallel()

	t.Run("three pages have each account once, also where one is made meanwhile", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		want := []string{w.admin.ID}
		for range 6 {
			want = append(want, w.person().ID)
		}
		slices.Reverse(want)

		var got []string
		var sizes []int
		q := UserQuery{Limit: 3}
		for {
			page, err := w.s.Users(w.ctx, q)
			require.NoError(t, err)
			got = append(got, adminIDs(page.Users)...)
			sizes = append(sizes, len(page.Users))
			if page.Next == "" {
				break
			}
			q.Cursor = page.Next
			w.person()
		}
		assert.Equal(t, want, got, "the newest first")
		assert.Equal(t, []int{3, 3, 1}, sizes)
	})

	t.Run("the last page has no cursor", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		w.person()
		page, err := w.s.Users(w.ctx, UserQuery{Limit: 2})
		require.NoError(t, err)
		assert.Len(t, page.Users, 2)
		assert.Empty(t, page.Next, "also where the page is full")
	})

	t.Run("how long a page is", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		storetest.Accounts(w.ctx, t, w.db, usersPageMost)
		for limit, want := range map[int]int{-1: usersPage, 0: usersPage, 7: 7, 10_000: usersPageMost} {
			page, err := w.s.Users(w.ctx, UserQuery{Limit: limit})
			require.NoError(t, err)
			assert.Len(t, page.Users, want, "asked for %d", limit)
			assert.Equal(t, usersPageMost+1, page.Total)
			assert.NotEmpty(t, page.Next)
		}
	})

	t.Run("what is found", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.known("alice@example.com", func(u *identity.User) { u.Name, u.PasswordHash = "Alice Smith", "a hash" })
		w.address(alice.ID, "wonder@acme.example", false)
		bob := w.person(func(u *identity.User) { u.Name, u.Status = "Bob", identity.StatusDeactivated })
		w.username(bob.ID, "builder", true)
		reports := w.nonHuman()
		w.elsewhere()
		w.family.bands[alice.ID] = "ADULT"

		people := []string{identity.UserKindHuman}
		for name, c := range map[string]struct {
			q    UserQuery
			want []string
		}{
			"by status":                      {UserQuery{Status: identity.StatusDeactivated}, []string{bob.ID}},
			"by a piece of a name":           {UserQuery{Text: " smi "}, []string{alice.ID}},
			"by a piece of a second address": {UserQuery{Text: "WONDER@"}, []string{alice.ID}},
			"by a piece of a username":       {UserQuery{Text: "build"}, []string{bob.ID}},
			"by nothing there is":            {UserQuery{Text: "%"}, []string{}},
			"people only":                    {UserQuery{Kinds: people}, []string{bob.ID, alice.ID, w.admin.ID}},
			"non-human identities only":      {UserQuery{Kinds: []string{identity.UserKindNonHuman}}, []string{reports.ID}},
			"both": {
				UserQuery{Kinds: []string{identity.UserKindHuman, identity.UserKindNonHuman}},
				[]string{reports.ID, bob.ID, alice.ID, w.admin.ID},
			},
		} {
			page, err := w.s.Users(w.ctx, c.q)
			require.NoError(t, err, name)
			assert.Equal(t, c.want, adminIDs(page.Users), name)
			assert.Equal(t, len(c.want), page.Total, name)
			for _, u := range page.Users {
				assert.Empty(t, u.PasswordHash, name)
				assert.Equal(t, w.family.bands[u.ID], u.AgeBand, name)
			}
		}
	})

	t.Run("the total is of every page", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		for range 4 {
			w.person()
		}
		page, err := w.s.Users(w.ctx, UserQuery{Text: "alice", Limit: 1})
		require.NoError(t, err)
		assert.Len(t, page.Users, 1)
		assert.Equal(t, 4, page.Total)
	})

	t.Run("a cursor nobody was given", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		_, err := w.s.Users(w.ctx, UserQuery{Cursor: "2"})
		adminRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
	})
}

func TestPageCursor(t *testing.T) {
	t.Parallel()
	for name, id := range map[string]string{"an id": "0193f1a2-alice", "an id with a dot in it": "alice.of.acme"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			afterMs, afterID, err := pageAfter(pageCursor(identity.User{ID: id, CreatedAt: time.UnixMilli(adminNowMs)}))
			require.NoError(t, err)
			assert.Equal(t, adminNowMs, afterMs)
			assert.Equal(t, id, afterID)
		})
	}
}

func TestPageAfter(t *testing.T) {
	t.Parallel()
	coded := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }

	afterMs, afterID, err := pageAfter("")
	require.NoError(t, err)
	assert.Zero(t, afterMs)
	assert.Empty(t, afterID)

	afterMs, afterID, err = pageAfter(coded("12.alice"))
	require.NoError(t, err)
	assert.Equal(t, int64(12), afterMs)
	assert.Equal(t, "alice", afterID)

	for name, cursor := range map[string]string{
		"no base64":                   "!",
		"padded":                      coded("12.alicea") + "=",
		"no number":                   coded("a.alice"),
		"a number written otherwise":  coded("+12.alice"),
		"a number that is too large":  coded("99999999999999999999.alice"),
		"no id":                       coded("12."),
		"no dot":                      coded("12"),
		"a negative time":             coded("-12.alice"),
		"an id no database compares":  coded("12.alice\x00"),
		"an id that is no whole text": coded("12.\xff"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, err := pageAfter(cursor)
			adminRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
		})
	}
}

func TestReadableID(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]bool{"alice": true, "a.b-c": true, "": false, "a\x00": false, "a\nb": false, "a\xff": false} {
		assert.Equal(t, want, readableID(id), "%q", id)
	}
}

func TestAdminRefusals(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err    error
		code   connect.Code
		reason refusal.Reason
	}{
		"no account named":             {noUserNamed(), connect.CodeInvalidArgument, refusal.AccountFieldInvalid},
		"no such account":              {noUserFound(), connect.CodeNotFound, refusal.AccountUnknown},
		"an account of a company":      {accountOfCompany(), connect.CodePermissionDenied, refusal.AccountOfCompany},
		"no such role":                 {noSuchRole(), connect.CodeInvalidArgument, refusal.AccountRoleInvalid},
		"no address for a reset to go": {noResetAddress(), connect.CodeFailedPrecondition, refusal.AccountNoAddress},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adminRefused(t, c.err, c.code, c.reason)
		})
	}
}

func TestLockNamed(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	alice, reports, made := w.known("alice@example.com"), w.nonHuman(), w.ofCompany()

	for _, id := range []string{alice.ID, reports.ID, made.ID} {
		require.NoError(t, w.db.InTx(w.ctx, func(ctx context.Context) error {
			u, err := w.s.lockNamed(ctx, id)
			assert.Equal(t, id, u.ID)
			// Outside this transaction the row is held.
			_, held := w.db.Exec(w.ctx, `SELECT id FROM users WHERE project_id = $1 AND id = $2 FOR UPDATE NOWAIT`, w.project, id)
			assert.Error(t, held)
			return err
		}))
	}

	lock := func(id string) error {
		return w.db.InTx(w.ctx, func(ctx context.Context) error {
			_, err := w.s.lockNamed(ctx, id)
			return err
		})
	}
	adminRefused(t, lock(""), connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
	adminRefused(t, lock(identity.NewID()), connect.CodeNotFound, refusal.AccountUnknown)
	_, err := w.s.lockNamed(w.ctx, alice.ID)
	require.Error(t, err, "outside a transaction the lock would be gone at once")
}

func TestChangeLocked(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	alice := w.person()
	require.NoError(t, w.s.changeLocked(w.ctx, alice.ID, store.UserChange{Name: new("Bob")}))
	u := w.now(alice.ID)
	assert.Equal(t, "Bob", u.Name)
	assert.Equal(t, adminNowMs, u.UpdatedAt.UnixMilli())

	err := w.s.changeLocked(w.ctx, identity.NewID(), store.UserChange{Name: new("Bob")})
	require.Error(t, err)
	var refused *identity.Refusal
	assert.NotErrorAs(t, err, &refused, "the caller saw it there, so this is a fault")
}

func TestAuditOfUser(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	require.NoError(t, w.s.auditOfUser(w.ctx, auditRoleChanged, "alice", map[string]string{"from": "member", "to": "admin"}))
	lines := w.events.of(auditRoleChanged, "alice")
	require.Len(t, lines, 1)
	assert.JSONEq(t, `{"from":"member","to":"admin"}`, string(lines[0].Details))
	assert.True(t, lines[0].Success)
	assert.Equal(t, w.admin.ID, lines[0].Actor)
}

func TestTarget(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	alice := w.known("alice@example.com")
	target := func(id string) (u identity.User, err error) {
		err = w.db.InTx(w.ctx, func(ctx context.Context) error {
			u, err = w.s.target(ctx, id)
			return err
		})
		return u, err
	}

	u, err := target(alice.ID)
	require.NoError(t, err)
	assert.Equal(t, alice.ID, u.ID)
	assert.Equal(t, "alice@example.com", u.Email)

	theirs, _ := w.elsewhere()
	for name, c := range map[string]struct {
		id     string
		code   connect.Code
		reason refusal.Reason
	}{
		"none":                 {identity.NewID(), connect.CodeNotFound, refusal.AccountUnknown},
		"another project's":    {theirs.ID, connect.CodeNotFound, refusal.AccountUnknown},
		"a non-human identity": {w.nonHuman().ID, connect.CodeInvalidArgument, refusal.AccountNotHuman},
		"a company's account":  {w.ofCompany().ID, connect.CodePermissionDenied, refusal.AccountOfCompany},
		"empty":                {"", connect.CodeInvalidArgument, refusal.AccountFieldInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := target(c.id)
			adminRefused(t, err, c.code, c.reason)
		})
	}
}

func TestNotCaller(t *testing.T) {
	t.Parallel()
	ada := identity.WithCaller(t.Context(), identity.Caller{UserID: "ada"})
	require.NoError(t, notCaller(ada, "alice", "not your own"))

	err := notCaller(ada, "ada", "not your own")
	adminRefused(t, err, connect.CodePermissionDenied, refusal.AccountIsCaller)
	assert.EqualError(t, err, "not your own")

	machine := identity.WithCaller(t.Context(), identity.Caller{Credential: "backend"})
	require.NoError(t, notCaller(machine, "alice", "not your own"))
	require.NoError(t, notCaller(machine, "", "not your own"), "no account named is not the account it does not have")
}

func TestRoleOf(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]string{
		"admin": roleAdmin, "member": roleMember, "guest": roleGuest, " ADMIN ": roleAdmin, "": roleMember, "  ": roleMember,
	} {
		role, err := roleOf(typed)
		require.NoError(t, err, "%q", typed)
		assert.Equal(t, want, role, "%q", typed)
	}
	for _, typed := range []string{"owner", "boss", "admin,member"} {
		_, err := roleOf(typed)
		adminRefused(t, err, connect.CodeInvalidArgument, refusal.AccountRoleInvalid)
	}
}

func TestAvatarOf(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]string{
		"": "", "  ": "", " https://example.com/alice.png ": "https://example.com/alice.png",
	} {
		address, err := avatarOf(typed)
		require.NoError(t, err, "%q", typed)
		assert.Equal(t, want, address)
	}
	longest := "https://example.com/" + strings.Repeat("a", avatarMost-len("https://example.com/"))
	address, err := avatarOf(longest)
	require.NoError(t, err)
	assert.Equal(t, longest, address)
	for _, typed := range []string{
		"http://example.com/a.png", "example.com/a.png", "https://", "https:///a.png", "data:image/png;base64,AA==",
		"https://example.com/\x7f", longest + "a",
	} {
		_, err := avatarOf(typed)
		adminRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
	}
}

func TestCreateUser(t *testing.T) {
	t.Parallel()

	t.Run("by address, with a mail and no password", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		u, password, err := w.s.CreateUser(w.ctx, NewUser{Email: " alice@example.com ", Name: " Alice  Smith ", Role: "Admin"})
		require.NoError(t, err)
		assert.Empty(t, password, "the link goes to the person and to nobody else")
		assert.Equal(t, []string{"alice@example.com"}, w.invite.mailed)
		kept := w.now(u.ID)
		require.NotNil(t, kept)
		assert.Equal(t, identity.StatusInvited, kept.Status)
		assert.Equal(t, "Alice Smith", kept.Name)
		assert.Equal(t, roleAdmin, kept.Role)
	})

	t.Run("by username, with a password", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		u, password, err := w.s.CreateUser(w.ctx, NewUser{Username: " alice ", Name: "Alice", AvatarURL: "https://example.com/a.png"})
		require.NoError(t, err)
		assert.Len(t, password, temporaryLength)
		assert.Equal(t, "alice", u.Username)
		assert.Equal(t, "Alice", u.Name)
		assert.Equal(t, roleMember, u.Role)
		assert.Equal(t, "https://example.com/a.png", u.AvatarURL)
		assert.Empty(t, u.PasswordHash)
		assert.Empty(t, w.invite.mailed)
	})

	t.Run("a picture", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		u, _, err := w.s.CreateUser(w.ctx, NewUser{Email: "alice@example.com", AvatarURL: "https://example.com/a.png"})
		require.NoError(t, err)
		assert.Equal(t, "https://example.com/a.png", u.AvatarURL)
		assert.Equal(t, "https://example.com/a.png", w.now(u.ID).AvatarURL)
	})

	for name, c := range map[string]struct {
		n      NewUser
		off    bool
		code   connect.Code
		reason refusal.Reason
	}{
		"both": {
			NewUser{Email: "alice@example.com", Username: "alice"},
			false,
			connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
		},
		"neither": {NewUser{Name: "Alice", Email: " "}, false, connect.CodeInvalidArgument, refusal.AccountFieldInvalid},
		"a role that is none": {
			NewUser{Email: "alice@example.com", Role: "owner"}, false, connect.CodeInvalidArgument, refusal.AccountRoleInvalid,
		},
		"a name on two lines": {
			NewUser{Email: "alice@example.com", Name: "Alice\nSmith"},
			false,
			connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
		},
		"a picture that is none": {
			NewUser{Username: "alice", AvatarURL: "http://example.com/a.png"},
			false,
			connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
		},
		"accounts by address are off": {
			NewUser{Email: "alice@example.com"}, true, connect.CodeFailedPrecondition, refusal.AccountByAddressOff,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := adminWorldOf(t)
			w.policy.ByEmail = !c.off
			_, password, err := w.s.CreateUser(w.ctx, c.n)
			adminRefused(t, err, c.code, c.reason)
			assert.Empty(t, password)
			assert.Empty(t, w.invite.mailed)
			assert.Equal(t, 1, w.people(), "nobody but the admin")
		})
	}

	t.Run("the mail cannot go", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		w.invite.fails = errors.New("the relay does not answer")
		_, _, err := w.s.CreateUser(w.ctx, NewUser{Email: "alice@example.com", AvatarURL: "https://example.com/a.png"})
		require.ErrorIs(t, err, w.invite.fails)
		assert.Equal(t, 1, w.people(), "nobody but the admin")
	})
}

func TestCreateByUsername(t *testing.T) {
	t.Parallel()

	t.Run("signs in only to change the password", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		u, password, err := w.s.createByUsername(w.ctx, "Alice.Smith", NewUser{}, roleMember)
		require.NoError(t, err)
		assert.Equal(t, "alice.smith", u.Username)
		assert.Equal(t, "alice.smith", u.Name, "without a name it is the username")
		assert.True(t, u.PasswordChangeRequired)
		kept := w.now(u.ID)
		require.NotNil(t, kept)
		assert.Equal(t, identity.StatusActive, kept.Status)
		assert.True(t, kept.PasswordChangeRequired)
		assert.True(t, passwords.Verify(password, kept.PasswordHash))
	})

	t.Run("a longer password where the project asks for one", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		w.policy.PasswordMinLength = 24
		_, password, err := w.s.createByUsername(w.ctx, "alice", NewUser{}, roleMember)
		require.NoError(t, err)
		assert.Len(t, password, 24)
	})

	t.Run("taken, in other letters", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		w.username(w.person().ID, "alice", true)
		_, password, err := w.s.createByUsername(w.ctx, "ALICE", NewUser{}, roleMember)
		adminRefused(t, err, connect.CodeAlreadyExists, refusal.UsernameTaken)
		assert.Empty(t, password)
		assert.Equal(t, 2, w.people(), "the admin and who had it")
	})

	t.Run("two at once make one", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		var ready, done sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 2)
		for i := range errs {
			ready.Add(1)
			done.Go(func() {
				ready.Done()
				<-start
				_, _, errs[i] = w.s.createByUsername(w.ctx, "alice", NewUser{}, roleMember)
			})
		}
		ready.Wait()
		close(start)
		done.Wait()
		if errs[0] != nil {
			slices.Reverse(errs)
		}
		require.NoError(t, errs[0])
		adminRefused(t, errs[1], connect.CodeAlreadyExists, refusal.UsernameTaken)
		assert.Equal(t, 2, w.people(), "the admin and one more")
	})

	t.Run("the project makes none", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		w.policy.ByUsername = false
		_, _, err := w.s.createByUsername(w.ctx, "alice", NewUser{}, roleMember)
		adminRefused(t, err, connect.CodeFailedPrecondition, refusal.UsernameOff)
	})

	t.Run("no username", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		for _, typed := range []string{"a b", "support"} {
			_, _, err := w.s.createByUsername(w.ctx, typed, NewUser{}, roleMember)
			adminRefused(t, err, connect.CodeInvalidArgument, refusal.UsernameInvalid)
		}
		assert.Equal(t, 1, w.people(), "nobody but the admin")
	})

	t.Run("a list that keeps it out", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		w.access.refused["alice"] = true
		_, _, err := w.s.createByUsername(w.ctx, "alice", NewUser{}, roleMember)
		adminRefused(t, err, connect.CodePermissionDenied, refusal.SignUpByInvitationOnly)
		assert.Equal(t, 1, w.people(), "nobody but the admin")
	})

	t.Run("a role", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		u, _, err := w.s.createByUsername(w.ctx, "alice", NewUser{}, roleGuest)
		require.NoError(t, err)
		assert.Equal(t, roleGuest, u.Role)
		assert.Equal(t, roleGuest, w.now(u.ID).Role)
		lines := w.events.of(auditInvited, u.ID)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"username":"alice","role":"guest"}`, string(lines[0].Details))
		assert.Equal(t, w.admin.ID, lines[0].Actor)
	})

	t.Run("the password is in no table and no line", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		u, password, err := w.s.createByUsername(w.ctx, "alice", NewUser{}, roleMember)
		require.NoError(t, err)
		var account, names string
		require.NoError(t, w.db.QueryRow(w.ctx, `SELECT row_to_json(u)::text FROM users AS u WHERE u.project_id = $1 AND u.id = $2`,
			w.project, u.ID).Scan(&account))
		require.NoError(t, w.db.QueryRow(w.ctx, `SELECT json_agg(i)::text FROM identifiers AS i WHERE i.project_id = $1 AND i.user_id = $2`,
			w.project, u.ID).Scan(&names))
		var written strings.Builder
		fmt.Fprintf(&written, "%s %s %+v %+v %+v %+v", account, names, u, w.events.lines, w.events.told, w.mail.sent)
		for _, line := range w.events.lines {
			written.Write(line.Details)
		}
		for _, entry := range w.logged.All() {
			fmt.Fprintf(&written, "%s %v", entry.Message, entry.ContextMap())
		}
		assert.NotContains(t, written.String(), password)
	})
}

func TestTakenUsername(t *testing.T) {
	t.Parallel()
	held := identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "somebody has it")
	adminRefused(t, takenUsername(held), connect.CodeAlreadyExists, refusal.UsernameTaken)
	adminRefused(t, takenUsername(fmt.Errorf("making an account: %w", held)), connect.CodeAlreadyExists, refusal.UsernameTaken)

	other := identity.Refuse(connect.CodeInvalidArgument, refusal.UsernameInvalid, "no username")
	require.ErrorIs(t, takenUsername(other), other)
	fault := errors.New("the database is gone")
	require.ErrorIs(t, takenUsername(fault), fault)
}

func TestTemporaryPassword(t *testing.T) {
	t.Parallel()
	kinds := []string{temporaryCapitals, temporarySmall, temporaryDigits, temporarySigns}
	seen := map[string]bool{}
	first, last := map[int]bool{}, map[int]bool{}
	for range 1000 {
		password, err := temporaryPassword(temporaryLength)
		require.NoError(t, err)
		require.Len(t, password, temporaryLength)
		require.Empty(t, passwords.ValidateStrengthWithPolicy(password, passwords.StrengthPolicy{}))
		for i, kind := range kinds {
			require.True(t, strings.ContainsAny(password, kind), "one of each kind")
			first[i] = first[i] || strings.ContainsAny(password[:1], kind)
			last[i] = last[i] || strings.ContainsAny(password[temporaryLength-1:], kind)
		}
		seen[password] = true
	}
	assert.Len(t, seen, 1000, "no two are alike")
	for i, kind := range kinds {
		assert.True(t, first[i], "%q stands first in some", kind)
		assert.True(t, last[i], "%q stands last in some", kind)
	}

	longer, err := temporaryPassword(40)
	require.NoError(t, err)
	assert.Len(t, longer, 40)
}

func TestDrawBelow(t *testing.T) {
	t.Parallel()
	drawn := map[int]bool{}
	for range 1000 {
		n, err := drawBelow(3)
		require.NoError(t, err)
		drawn[n] = true
	}
	assert.Equal(t, map[int]bool{0: true, 1: true, 2: true}, drawn)
	n, err := drawBelow(1)
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestUpdateUser(t *testing.T) {
	t.Parallel()
	const picture = "https://example.com/a.png"
	for name, c := range map[string]struct {
		patch  UserPatch
		want   UserPatch
		events []string
	}{
		"the name":    {UserPatch{Name: " Alice  Smith "}, UserPatch{"Alice Smith", "", roleMember}, []string{eventUpdated}},
		"the picture": {UserPatch{AvatarURL: picture}, UserPatch{"Alice", picture, roleMember}, []string{eventUpdated}},
		"the role":    {UserPatch{Role: "Admin"}, UserPatch{"Alice", "", roleAdmin}, []string{eventUpdated}},
		"all": {
			UserPatch{"Bob", picture, roleGuest}, UserPatch{"Bob", picture, roleGuest}, []string{eventUpdated, eventUpdated},
		},
		"none":                        {UserPatch{Name: " ", Role: " "}, UserPatch{"Alice", "", roleMember}, []string{}},
		"nothing new writes no event": {UserPatch{Name: "Alice", Role: roleMember}, UserPatch{"Alice", "", roleMember}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := adminWorldOf(t)
			alice := w.known("alice@example.com")
			w.family.bands[alice.ID] = "ADULT"
			u, err := w.s.UpdateUser(w.ctx, alice.ID, c.patch)
			require.NoError(t, err)
			assert.Equal(t, c.want, UserPatch{u.Name, u.AvatarURL, u.Role})
			assert.Equal(t, "alice@example.com", u.Email)
			assert.Equal(t, "ADULT", u.AgeBand)
			kept := w.now(alice.ID)
			assert.Equal(t, c.want, UserPatch{kept.Name, kept.AvatarURL, kept.Role})
			assert.Equal(t, c.events, w.events.types(alice.ID))
		})
	}

	t.Run("refused, and all stays", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice, reports, made := w.person(), w.nonHuman(), w.ofCompany()
		for name, c := range map[string]struct {
			id     string
			patch  UserPatch
			code   connect.Code
			reason refusal.Reason
		}{
			"a role that is none and the name stays too": {
				alice.ID, UserPatch{Name: "Bob", Role: "owner"}, connect.CodeInvalidArgument, refusal.AccountRoleInvalid,
			},
			"a name on two lines": {
				alice.ID, UserPatch{Name: "Bob\nSmith", Role: roleAdmin}, connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
			},
			"a picture that is none": {
				alice.ID, UserPatch{Name: "Bob", AvatarURL: "a.png"}, connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
			},
			"a non-human identity": {
				reports.ID, UserPatch{Name: "Bob"}, connect.CodeInvalidArgument, refusal.AccountNotHuman,
			},
			"a company's account": {
				made.ID, UserPatch{Name: "Bob"}, connect.CodePermissionDenied, refusal.AccountOfCompany,
			},
			"none there":                  {identity.NewID(), UserPatch{Name: "Bob"}, connect.CodeNotFound, refusal.AccountUnknown},
			"none there, nothing to do":   {identity.NewID(), UserPatch{}, connect.CodeNotFound, refusal.AccountUnknown},
			"nobody named, nothing to do": {"", UserPatch{}, connect.CodeInvalidArgument, refusal.AccountFieldInvalid},
		} {
			t.Run(name, func(t *testing.T) {
				_, err := w.s.UpdateUser(w.ctx, c.id, c.patch)
				adminRefused(t, err, c.code, c.reason)
			})
		}
		for _, was := range []identity.User{alice, reports, made} {
			kept := w.now(was.ID)
			assert.Equal(t, was.Name, kept.Name)
			assert.Equal(t, was.Role, kept.Role)
			assert.Empty(t, w.events.types(was.ID))
		}
	})
}

func TestSetShown(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	alice := w.person(func(u *identity.User) { u.AvatarURL = "https://example.com/a.png" })

	require.NoError(t, w.s.setShown(w.ctx, alice, "", ""))
	require.NoError(t, w.s.setShown(w.ctx, alice, alice.Name, alice.AvatarURL))
	assert.Empty(t, w.events.types(alice.ID), "nothing is new")
	assert.Equal(t, alice.UpdatedAt, w.now(alice.ID).UpdatedAt)

	require.NoError(t, w.s.setShown(w.ctx, alice, "Bob", "https://example.com/b.png"))
	u := w.now(alice.ID)
	assert.Equal(t, "Bob", u.Name)
	assert.Equal(t, "https://example.com/b.png", u.AvatarURL)
	assert.Equal(t, []string{eventUpdated}, w.events.types(alice.ID))
}

func TestTellUpdated(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	require.NoError(t, w.s.tellUpdated(w.ctx, "alice"))
	assert.Equal(t, []identity.Event{{Type: eventUpdated, UserID: "alice"}}, w.events.told)
}

func TestSetRole(t *testing.T) {
	t.Parallel()
	set := func(w *adminWorld, u identity.User, role string) error {
		return w.db.InTx(w.ctx, func(ctx context.Context) error { return w.s.setRole(ctx, u, role) })
	}

	t.Run("up", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.person()
		require.NoError(t, set(w, alice, roleAdmin))
		assert.Equal(t, roleAdmin, w.now(alice.ID).Role)
		assert.Equal(t, []string{eventUpdated}, w.events.types(alice.ID))
		lines := w.events.of(auditRoleChanged, alice.ID)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"from":"member","to":"admin"}`, string(lines[0].Details))
		assert.Equal(t, w.admin.ID, lines[0].Actor)
		assert.Equal(t, []adminLooked{{w.project, alice.ID, whyRoleChanged}}, w.apps.looked)
	})

	t.Run("down, and an admin's next call is refused", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		bob := w.person(func(u *identity.User) { u.Role = roleAdmin })
		before, err := w.s.Standing(w.ctx, bob.ID)
		require.NoError(t, err)
		require.Equal(t, roleAdmin, before.Role)

		require.NoError(t, set(w, bob, roleMember))
		after, err := w.s.Standing(w.ctx, bob.ID)
		require.NoError(t, err)
		assert.Empty(t, after.Role, "the gate reads this and not the token")
		assert.Empty(t, w.ended.of(bob.ID), "the person stays signed in")
	})

	t.Run("the same writes nothing", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.person()
		require.NoError(t, set(w, alice, roleMember))
		assert.Equal(t, alice.UpdatedAt, w.now(alice.ID).UpdatedAt)
		assert.Empty(t, w.events.types(alice.ID))
		assert.Empty(t, w.events.of(auditRoleChanged, alice.ID))
		assert.Empty(t, w.apps.looked)
	})

	t.Run("an app only for admins ends", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		bob := w.person(func(u *identity.User) { u.Role = roleAdmin })
		w.apps.onlyAdmins[bob.ID] = 2
		require.NoError(t, set(w, bob, roleGuest))
		assert.Zero(t, w.apps.onlyAdmins[bob.ID])
	})
}

func TestSetUserQuota(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	alice, made, reports := w.person(), w.ofCompany(), w.nonHuman()

	for _, quota := range []int64{5_000_000_000, 0} {
		require.NoError(t, w.s.SetUserQuota(w.ctx, alice.ID, quota))
		assert.Equal(t, quota, w.now(alice.ID).QuotaBytes)
	}
	require.NoError(t, w.s.SetUserQuota(w.ctx, made.ID, 7), "one a company made has a quota too")
	assert.Equal(t, int64(7), w.now(made.ID).QuotaBytes)

	for name, c := range map[string]struct {
		id     string
		quota  int64
		code   connect.Code
		reason refusal.Reason
	}{
		"below 0":              {made.ID, -1, connect.CodeInvalidArgument, refusal.AccountFieldInvalid},
		"a non-human identity": {reports.ID, 7, connect.CodeInvalidArgument, refusal.AccountNotHuman},
		"none":                 {identity.NewID(), 7, connect.CodeNotFound, refusal.AccountUnknown},
		"nobody named":         {"", 7, connect.CodeInvalidArgument, refusal.AccountFieldInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			adminRefused(t, w.s.SetUserQuota(w.ctx, c.id, c.quota), c.code, c.reason)
		})
	}
	assert.Equal(t, int64(7), w.now(made.ID).QuotaBytes)
	assert.Zero(t, w.now(reports.ID).QuotaBytes)
}

func TestDeactivateUser(t *testing.T) {
	t.Parallel()

	t.Run("out at once, and the reason is in the audit line", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.known("alice@example.com")
		require.NoError(t, w.s.DeactivateUser(w.ctx, alice.ID, "left the team"))
		assert.Equal(t, identity.StatusDeactivated, w.now(alice.ID).Status)
		assert.Equal(t, []identity.End{{Why: whySuspended, By: w.admin.ID}}, w.ended.of(alice.ID))
		assert.Equal(t, []string{eventDeactivated}, w.events.types(alice.ID))
		lines := w.events.of(auditDeactivated, alice.ID)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"reason":"left the team"}`, string(lines[0].Details))
		assert.Equal(t, w.admin.ID, lines[0].Actor)
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.person()
		require.NoError(t, w.s.DeactivateUser(w.ctx, alice.ID, ""))
		require.NoError(t, w.s.DeactivateUser(w.ctx, alice.ID, ""))
		assert.Equal(t, identity.StatusDeactivated, w.now(alice.ID).Status)
		assert.Len(t, w.events.of(auditDeactivated, alice.ID), 1)
		assert.Equal(t, []string{eventDeactivated}, w.events.types(alice.ID))
	})

	t.Run("waits for a parent", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		child := w.person(func(u *identity.User) { u.Status = identity.StatusPendingParentalConsent })
		require.NoError(t, w.s.DeactivateUser(w.ctx, child.ID, strings.Repeat("ü", identity.MostReason)))
		assert.Equal(t, identity.StatusDeactivated, w.now(child.ID).Status)
	})

	t.Run("refused, and all stays", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		status := func(s string) identity.User {
			return w.person(func(u *identity.User) { u.Status = s })
		}
		alice, leaving, invited := w.person(), status(identity.StatusPendingDeletion), status(identity.StatusInvited)
		made, reports := w.ofCompany(), w.nonHuman()
		for name, c := range map[string]struct {
			u      identity.User
			why    string
			code   connect.Code
			reason refusal.Reason
		}{
			"one's own":              {w.admin, "", connect.CodePermissionDenied, refusal.AccountIsCaller},
			"waits for its deletion": {leaving, "", connect.CodeFailedPrecondition, refusal.AccountDeletionWaits},
			"invited":                {invited, "", connect.CodeFailedPrecondition, refusal.AccountStateUnsuited},
			"a company's account":    {made, "", connect.CodePermissionDenied, refusal.AccountOfCompany},
			"a non-human identity":   {reports, "", connect.CodeInvalidArgument, refusal.AccountNotHuman},
			"a reason that is too long": {
				alice, strings.Repeat("a", identity.MostReason+1), connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
			},
		} {
			t.Run(name, func(t *testing.T) {
				adminRefused(t, w.s.DeactivateUser(w.ctx, c.u.ID, c.why), c.code, c.reason)
				assert.Equal(t, c.u.Status, w.now(c.u.ID).Status)
				assert.Empty(t, w.ended.of(c.u.ID))
				assert.Empty(t, w.events.types(c.u.ID))
			})
		}
		adminRefused(t, w.s.DeactivateUser(w.ctx, identity.NewID(), ""), connect.CodeNotFound, refusal.AccountUnknown)
	})
}

func TestReactivateUser(t *testing.T) {
	t.Parallel()

	t.Run("was off", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.known("alice@example.com", func(u *identity.User) { u.Status, u.PasswordHash = identity.StatusDeactivated, "a hash" })
		require.NoError(t, w.s.ReactivateUser(w.ctx, alice.ID))
		u := w.now(alice.ID)
		assert.Equal(t, identity.StatusActive, u.Status)
		assert.Equal(t, "alice@example.com", u.Email)
		assert.Equal(t, "a hash", u.PasswordHash, "it has what it had")
		lines := w.events.of(auditReactivated, alice.ID)
		require.Len(t, lines, 1)
		assert.Equal(t, w.admin.ID, lines[0].Actor)
		assert.Equal(t, []string{eventUpdated}, w.events.types(alice.ID))
	})

	t.Run("one that a directory switched off", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.person(func(u *identity.User) { u.Status = identity.StatusSuspended })
		require.NoError(t, w.s.ReactivateUser(w.ctx, alice.ID))
		assert.Equal(t, identity.StatusActive, w.now(alice.ID).Status)
	})

	t.Run("a child whose consent is gone waits for one", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		child := w.person(func(u *identity.User) { u.Status = identity.StatusDeactivated })
		w.family.lapsed[child.ID] = true
		require.NoError(t, w.s.ReactivateUser(w.ctx, child.ID))
		assert.Equal(t, identity.StatusPendingParentalConsent, w.now(child.ID).Status)
	})

	t.Run("each other state is refused and stays", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		for status, reason := range map[string]refusal.Reason{
			identity.StatusActive:                 refusal.AccountStateUnsuited,
			identity.StatusPendingParentalConsent: refusal.AccountStateUnsuited,
			identity.StatusInvited:                refusal.AccountStateUnsuited,
			identity.StatusPendingDeletion:        refusal.AccountDeletionWaits,
		} {
			t.Run(status, func(t *testing.T) {
				u := w.person(func(u *identity.User) { u.Status = status })
				adminRefused(t, w.s.ReactivateUser(w.ctx, u.ID), connect.CodeFailedPrecondition, reason)
				assert.Equal(t, status, w.now(u.ID).Status)
				assert.Empty(t, w.events.types(u.ID))
			})
		}
	})

	t.Run("merged", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		stays, went := w.person(), w.person()
		require.NoError(t, w.s.d.Users.SetMerged(w.ctx, went.ID, stays.ID, adminNowMs))
		adminRefused(t, w.s.ReactivateUser(w.ctx, went.ID), connect.CodeFailedPrecondition, refusal.AccountMerged)
		assert.Equal(t, identity.StatusDeactivated, w.now(went.ID).Status)
	})

	t.Run("a company's account", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		company := w.company("")
		made := w.person(func(u *identity.User) { u.ManagedByTenantID, u.Status = company, identity.StatusDeactivated })
		adminRefused(t, w.s.ReactivateUser(w.ctx, made.ID), connect.CodePermissionDenied, refusal.AccountOfCompany)
		assert.Equal(t, identity.StatusDeactivated, w.now(made.ID).Status)
	})
}

func TestWhyNotBack(t *testing.T) {
	t.Parallel()
	require.NoError(t, whyNotBack(identity.StatusDeactivated))
	require.NoError(t, whyNotBack(identity.StatusSuspended))
	for status, c := range map[string]struct {
		reason refusal.Reason
		says   string
	}{
		identity.StatusActive:                 {refusal.AccountStateUnsuited, "active"},
		"":                                    {refusal.AccountStateUnsuited, "active"},
		identity.StatusPendingParentalConsent: {refusal.AccountStateUnsuited, "parent"},
		identity.StatusPendingDeletion:        {refusal.AccountDeletionWaits, "signing in"},
		identity.StatusInvited:                {refusal.AccountStateUnsuited, "invitation"},
		"frozen":                              {refusal.AccountStateUnsuited, "frozen"},
	} {
		t.Run("status "+status, func(t *testing.T) {
			t.Parallel()
			err := whyNotBack(status)
			adminRefused(t, err, connect.CodeFailedPrecondition, c.reason)
			assert.ErrorContains(t, err, c.says, "it says the way out")
		})
	}
}

func TestDeleteUser(t *testing.T) {
	t.Parallel()

	t.Run("gone, and the address is free", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.known("alice@example.com")
		require.NoError(t, w.s.DeleteUser(w.ctx, alice.ID))
		assert.Nil(t, w.now(alice.ID))
		w.known("alice@example.com") // It checks that the name is free.
		assert.Equal(t, []identity.End{{Why: whyClosed, By: w.admin.ID}}, w.ended.of(alice.ID))
		assert.Equal(t, []string{eventDeactivated, eventDeleted}, w.events.types(alice.ID))
		assert.Len(t, w.events.of(auditDeleted, alice.ID), 1)
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.person()
		require.NoError(t, w.s.DeleteUser(w.ctx, alice.ID))
		adminRefused(t, w.s.DeleteUser(w.ctx, alice.ID), connect.CodeNotFound, refusal.AccountUnknown)
	})

	t.Run("one that waits for its deletion goes now", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.person(func(u *identity.User) {
			u.Status, u.DeletionScheduledAtMs = identity.StatusPendingDeletion, adminNowMs+86_400_000
		})
		require.NoError(t, w.s.DeleteUser(w.ctx, alice.ID))
		assert.Nil(t, w.now(alice.ID))
	})

	t.Run("refused, and all stays", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		owner := w.known("bob@example.com")
		w.owns(owner.ID)
		for name, c := range map[string]struct {
			id     string
			code   connect.Code
			reason refusal.Reason
		}{
			"one's own":                   {w.admin.ID, connect.CodePermissionDenied, refusal.AccountIsCaller},
			"the only owner of a company": {owner.ID, connect.CodeFailedPrecondition, refusal.MemberLastOwner},
			"a company's account":         {w.ofCompany().ID, connect.CodePermissionDenied, refusal.AccountOfCompany},
		} {
			t.Run(name, func(t *testing.T) {
				adminRefused(t, w.s.DeleteUser(w.ctx, c.id), c.code, c.reason)
				assert.Equal(t, identity.StatusActive, w.now(c.id).Status)
				assert.Empty(t, w.events.types(c.id))
			})
		}
	})
}

func TestResetUserPassword(t *testing.T) {
	t.Parallel()

	t.Run("the link goes to the person's own address and names the admin", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.known("alice@example.com")
		require.NoError(t, w.s.ResetUserPassword(w.ctx, alice.ID, false))
		sent := w.mail.resets()
		require.Len(t, sent, 1)
		assert.Equal(t, alice.ID, sent[0].about.UserID)
		assert.Equal(t, "alice@example.com", sent[0].about.Typed)
		assert.Equal(t, resetAskedByAdmin, sent[0].about.Fields["asked"], "the person reads that an admin asked")
		assert.NotEmpty(t, sent[0].secret["link"])
		lines := w.events.of(auditAdminReset, alice.ID)
		require.Len(t, lines, 1)
		assert.Equal(t, w.admin.ID, lines[0].Actor, "and the audit list says which one")
	})

	t.Run("to be handed a password is refused", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.known("alice@example.com")
		adminRefused(t, w.s.ResetUserPassword(w.ctx, alice.ID, true), connect.CodeInvalidArgument, refusal.PasswordNotHandedOver)
		assert.Empty(t, w.mail.resets())
		assert.Zero(t, w.links())
	})

	t.Run("one's own", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		w.address(w.admin.ID, "ada@example.com", true)
		adminRefused(t, w.s.ResetUserPassword(w.ctx, w.admin.ID, false), connect.CodePermissionDenied, refusal.AccountIsCaller)
		assert.Empty(t, w.mail.resets())
	})
}

func TestResetFor(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		give func(w *adminWorld) identity.User
		to   string
	}{
		"to the main address": {func(w *adminWorld) identity.User {
			alice := w.person()
			w.address(alice.ID, "first@example.com", false)
			w.address(alice.ID, "alice@example.com", true)
			return alice
		}, "alice@example.com"},
		"the main one is a company's and an own one is there": {func(w *adminWorld) identity.User {
			w.company("acme.example")
			alice := w.known("alice@acme.example")
			w.address(alice.ID, "alice@example.com", false)
			w.address(alice.ID, "later@example.com", false)
			return alice
		}, "alice@example.com"},
		"only a company's": {func(w *adminWorld) identity.User {
			w.company("acme.example")
			return w.known("alice@acme.example")
		}, "alice@acme.example"},
		"one that waits for its deletion": {func(w *adminWorld) identity.User {
			return w.known("alice@example.com", func(u *identity.User) { u.Status = identity.StatusPendingDeletion })
		}, "alice@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := adminWorldOf(t)
			alice := c.give(w)
			require.NoError(t, w.s.resetFor(w.ctx, alice.ID))
			sent := w.mail.resets()
			require.Len(t, sent, 1)
			assert.Equal(t, c.to, sent[0].about.Typed)
			assert.Equal(t, 1, w.links())
		})
	}

	for name, c := range map[string]struct {
		give   func(w *adminWorld) identity.User
		code   connect.Code
		reason refusal.Reason
	}{
		"only a number": {func(w *adminWorld) identity.User {
			alice := w.person()
			w.number(alice.ID, "+15550100", true)
			return alice
		}, connect.CodeFailedPrecondition, refusal.AccountNoAddress},
		"a guest without a name": {func(w *adminWorld) identity.User {
			return w.person(func(u *identity.User) { u.Name, u.IsAnonymous = "", true })
		}, connect.CodeFailedPrecondition, refusal.AccountNoAddress},
		"out of use": {func(w *adminWorld) identity.User {
			return w.known("alice@example.com", func(u *identity.User) { u.Status = identity.StatusDeactivated })
		}, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited},
		"the project sends no mail": {func(w *adminWorld) identity.User {
			w.policy.ResetMs = 0
			return w.known("alice@example.com")
		}, connect.CodeFailedPrecondition, refusal.PasswordResetOff},
		"nobody": {
			func(*adminWorld) identity.User { return identity.User{ID: identity.NewID()} },
			connect.CodeNotFound, refusal.AccountUnknown,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := adminWorldOf(t)
			alice := c.give(w)
			adminRefused(t, w.s.resetFor(w.ctx, alice.ID), c.code, c.reason)
			assert.Empty(t, w.mail.resets())
			assert.Zero(t, w.links())
			assert.Empty(t, w.events.of(auditAdminReset, alice.ID))
		})
	}

	t.Run("too many in a row", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		w.policy.ResetMost = 2
		alice, bob := w.known("alice@example.com"), w.known("bob@example.com")
		require.NoError(t, w.s.resetFor(w.ctx, alice.ID))
		require.NoError(t, w.s.resetFor(w.ctx, alice.ID))
		adminRefused(t, w.s.resetFor(w.ctx, alice.ID), connect.CodeResourceExhausted, refusal.PasswordResetTooMany)
		assert.Len(t, w.mail.resets(), 2)
		require.NoError(t, w.s.resetFor(w.ctx, bob.ID), "each account is counted by itself")
	})

	t.Run("the audit line has no address and no link", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		alice := w.known("alice@example.com", func(u *identity.User) { u.PasswordHash = "a hash" })
		require.NoError(t, w.s.resetFor(w.ctx, alice.ID))
		lines := w.events.of(auditAdminReset, alice.ID)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"method":"email"}`, string(lines[0].Details))
		written := fmt.Sprintf("%+v", w.events.lines)
		assert.NotContains(t, written, "alice@example.com")
		assert.NotContains(t, written, w.mail.resets()[0].secret["link"])
		assert.Equal(t, "a hash", w.now(alice.ID).PasswordHash, "the password of before works until the link is used")
	})
}

func TestMayAdminReset(t *testing.T) {
	t.Parallel()
	person := identity.User{ID: "alice", Status: identity.StatusActive, Kind: identity.UserKindHuman}
	require.NoError(t, mayAdminReset(person))
	for name, c := range map[string]struct {
		change func(*identity.User)
		code   connect.Code
		reason refusal.Reason
	}{
		"a non-human identity": {
			func(u *identity.User) { u.Kind = identity.UserKindNonHuman }, connect.CodeFailedPrecondition, refusal.AccountNotHuman,
		},
		"a company's account": {
			func(u *identity.User) { u.ManagedByTenantID = "acme" }, connect.CodePermissionDenied, refusal.AccountOfCompany,
		},
		"a guest without a name": {
			func(u *identity.User) { u.IsAnonymous = true }, connect.CodeFailedPrecondition, refusal.AccountNoAddress,
		},
		"out of use": {
			func(u *identity.User) { u.Status = identity.StatusDeactivated }, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
		},
		"invited": {
			func(u *identity.User) { u.Status = identity.StatusInvited }, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := person
			c.change(&u)
			adminRefused(t, mayAdminReset(u), c.code, c.reason)
		})
	}
}

func TestAdminResetAddress(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	w.company("acme.example")

	t.Run("the first one added, where the main one may not", func(t *testing.T) {
		alice := w.known("alice@acme.example")
		w.address(alice.ID, "alice1@example.com", false)
		w.address(alice.ID, "alice2@example.com", false)
		n, err := w.s.adminResetAddress(w.ctx, alice.ID)
		require.NoError(t, err)
		assert.Equal(t, "alice1@example.com", n.Address)
	})

	t.Run("one that is kept as a digest", func(t *testing.T) {
		bob := w.person()
		w.name(identity.Identifier{
			UserID: bob.ID, Kind: identity.KindEmail, Value: "a digest", Domain: "beta.example", ValueKeyVersion: 1, IsMain: true,
		})
		_, err := w.s.adminResetAddress(w.ctx, bob.ID)
		adminRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNoAddress)
	})

	t.Run("a mailbox that opens with this login", func(t *testing.T) {
		w.company("boxes.example")
		w.exec(`UPDATE domains SET mailboxes_here = TRUE, mailboxes_said_by = $2 WHERE project_id = $1 AND domain = 'boxes.example'`,
			w.project, identity.MailboxesByTenant)
		dana := w.known("dana@boxes.example")
		_, err := w.s.adminResetAddress(w.ctx, dana.ID)
		adminRefused(t, err, connect.CodeFailedPrecondition, refusal.MailboxBehindLogin)

		w.address(dana.ID, "dana@example.com", false)
		n, err := w.s.adminResetAddress(w.ctx, dana.ID)
		require.NoError(t, err)
		assert.Equal(t, "dana@example.com", n.Address)
	})

	t.Run("nobody", func(t *testing.T) {
		_, err := w.s.adminResetAddress(w.ctx, identity.NewID())
		adminRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

// TestTheLastPlatformAdminStays asks for the end of an account in every way there is. The last person with the role is
// left as they were, and one of two goes.
func TestTheLastPlatformAdminStays(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(w *adminWorld, holder identity.User) error{
		"taken out of use": func(w *adminWorld, holder identity.User) error {
			return w.s.DeactivateUser(w.ctx, holder.ID, "left the team")
		},
		"deleted": func(w *adminWorld, holder identity.User) error {
			return w.s.DeleteUser(w.ctx, holder.ID)
		},
		"deleted by its holder": func(w *adminWorld, holder identity.User) error {
			_, err := w.s.AskDeletion(w.as(holder), "")
			return err
		},
		"left with nothing, as a company took its address back": func(w *adminWorld, holder identity.User) error {
			return w.s.Close(w.ctx, holder.ID, whyTakenBack)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := adminWorldOf(t)
			alice, bob := w.known("alice@example.com"), w.known("bob@example.com")
			admins := store.NewPlatformAdmins(w.db)
			grant := func(userID string) {
				t.Helper()
				require.NoError(t, w.db.InTx(w.ctx, func(ctx context.Context) error {
					_, err := admins.Grant(ctx, userID, "", 1)
					return err
				}))
			}
			grant(alice.ID)

			adminRefused(t, end(w, alice), connect.CodeFailedPrecondition, refusal.PlatformAdminLast)
			assert.Equal(t, identity.StatusActive, w.now(alice.ID).Status)
			assert.Empty(t, w.ended.of(alice.ID), "no session of theirs ends")
			assert.Empty(t, w.events.types(alice.ID))

			require.NoError(t, end(w, bob), "whoever has no such role is no concern of this rule")
			carol := w.known("carol@example.com")
			grant(carol.ID)
			require.NoError(t, end(w, alice))
			adminRefused(t, end(w, carol), connect.CodeFailedPrecondition, refusal.PlatformAdminLast)
		})
	}
}

func TestADirectorySwitchesTheLastPlatformAdminOff(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	alice, bob := w.known("alice@example.com"), w.known("bob@example.com")
	admins := store.NewPlatformAdmins(w.db)
	for _, id := range []string{alice.ID, bob.ID} {
		require.NoError(t, w.db.InTx(w.ctx, func(ctx context.Context) error {
			_, err := admins.Grant(ctx, id, "", 1)
			return err
		}))
	}
	off := func(userID string) {
		t.Helper()
		require.NoError(t, w.db.InTx(w.ctx, func(ctx context.Context) error { return w.s.SwitchOff(ctx, userID, "directory") }))
		assert.Equal(t, identity.StatusSuspended, w.now(userID).Status)
	}
	off(alice.ID)
	assert.Zero(t, w.logged.FilterMessage("platform_admin_last_switched_off").Len())
	off(bob.ID)
	assert.Equal(t, 1, w.logged.FilterMessage("platform_admin_last_switched_off").Len())
}

// noNonHumans is a project where nobody owns a non-human identity.
type noNonHumans struct{}

func (noNonHumans) Erased(context.Context, string) error { return nil }
