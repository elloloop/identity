package family

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/agegate"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	// childrenPassword is the password a guardian chooses for a child.
	childrenPassword = "7 Purple Kites!"
	childrenPicture  = "https://example.com/robin.png"
	// childrenKept is a username that no account is given.
	childrenKept = "admin"
)

// childrenHash is what is kept of a password.
func childrenHash(password string) string { return "hash of " + password }

// childrenCredentials checks and sets passwords, and refuses a weak one. What it sets is in the row of the account.
type childrenCredentials struct {
	*guardCredentials
	users              *store.Users
	hashFails, setFail error
}

func (c *childrenCredentials) Fit(_ context.Context, password string, n identity.Name) error {
	if len(password) < 8 || password == n.Value {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordTooWeak, "Choose a password that is harder to guess.")
	}
	return nil
}

func (c *childrenCredentials) Hash(ctx context.Context, password string) (string, error) {
	if store.Inside(ctx) {
		return "", errors.New("a password was hashed in a transaction")
	}
	return childrenHash(password), c.hashFails
}

func (c *childrenCredentials) SetPassword(ctx context.Context, userID, hash string) error {
	if c.setFail != nil {
		return c.setFail
	}
	return c.users.SetPassword(ctx, userID, hash, false, guardNow)
}

// childrenAccounts keeps accounts and their names in the tables. fails is what a method of a name comes to, and forgets
// makes it find no name.
type childrenAccounts struct {
	identity.Accounts
	users   *store.Users
	rows    *store.Identifiers
	ends    *guardEnding
	fails   map[string]error
	forgets bool
}

func (a *childrenAccounts) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	name := identity.Name{Kind: kind, Value: strings.ToLower(strings.TrimSpace(typed))}
	_, name.Domain, _ = strings.Cut(name.Value, "@")
	if len(name.Value) < 3 || name.Value == childrenKept || strings.Contains(name.Value, " ") {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.UsernameInvalid, "username: nobody can have this one")
	}
	return name, nil
}

func (a *childrenAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	found, err := a.rows.Holders(ctx, []identity.Name{n}, false)
	if err != nil || len(found) == 0 || a.forgets {
		return nil, err
	}
	return &found[0], a.fails["Holder"]
}

func (a *childrenAccounts) Make(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	if a.fails["Make"] != nil {
		return nil, a.fails["Make"]
	}
	if !n.ByAdmin || len(n.Names) != 1 {
		return nil, errors.New("a child's account is made by somebody else, with one name")
	}
	now := time.UnixMilli(guardNow).UTC()
	u := identity.User{
		ID: n.UserID, Name: n.Profile.Name, AvatarURL: n.Profile.PictureURL, Role: identity.RoleMember,
		Status: identity.StatusActive, Kind: identity.UserKindHuman, DateOfBirthMs: n.DateOfBirthMs, Market: n.Market,
		PasswordHash: n.PasswordHash, CreatedAt: now, UpdatedAt: now,
	}
	if err := a.users.Insert(ctx, u); err != nil {
		return nil, err
	}
	if _, err := a.Add(ctx, n.UserID, n.Names[0], identity.ForSignIn); err != nil {
		return nil, err
	}
	return &u, nil
}

func (a *childrenAccounts) Add(ctx context.Context, userID string, n identity.Name, use string) (identity.Identifier, error) {
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: n.Kind, Value: n.Value, Use: use,
		State: identity.IdentifierActive, AddedAtMs: guardNow,
	}
	added, err := a.rows.Insert(ctx, row)
	if err != nil {
		return identity.Identifier{}, err
	}
	if !added {
		return identity.Identifier{}, identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Another account has this name.")
	}
	return row, nil
}

func (a *childrenAccounts) RenameUsername(ctx context.Context, userID, username string) error {
	if a.fails["RenameUsername"] != nil {
		return a.fails["RenameUsername"]
	}
	held, err := a.rows.Of(ctx, userID)
	if err != nil {
		return err
	}
	at := slices.IndexFunc(held, func(i identity.Identifier) bool { return i.Kind == identity.KindUsername })
	if at < 0 {
		return errors.New("the account has no username")
	}
	name := identity.Name{Kind: identity.KindUsername, Value: username}
	if err := a.rows.Hold(ctx, name); err != nil {
		return err
	}
	free, err := a.rows.Rename(ctx, held[at].ID, name)
	if err != nil {
		return err
	}
	if !free {
		return identity.Refuse(connect.CodeAlreadyExists, refusal.UsernameTaken, "This username is taken.")
	}
	return nil
}

func (a *childrenAccounts) Close(ctx context.Context, userID, why string) error {
	end := identity.End{Why: why, By: identity.CallerOf(ctx).By()}
	if _, err := a.ends.Sessions(ctx, identity.ProjectOf(ctx).ID, userID, end); err != nil {
		return err
	}
	deleted, err := a.users.Delete(ctx, userID, "")
	if err != nil {
		return err
	}
	if !deleted {
		return errors.New("there is no account to close")
	}
	return a.fails["Close"]
}

// childrenMembers gives places in companies, unless it is told what to answer.
type childrenMembers struct {
	identity.Members
	rows   *store.Memberships
	answer error
}

func (m *childrenMembers) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	if m.answer != nil {
		return identity.TenantMembership{}, m.answer
	}
	place := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: p.TenantID, UserID: p.UserID,
		IdentifierID: p.IdentifierID, Source: p.Source, Role: p.Role, Status: identity.PlaceActive, Duties: []string{},
		CreatedAtMs: guardNow, UpdatedAtMs: guardNow,
	}
	added, err := m.rows.Insert(ctx, place)
	if err == nil && !added {
		err = errors.New("the place is there already")
	}
	return place, err
}

// childrenEvents remembers what each request came to, and what it was asked to write.
type childrenEvents struct {
	*guardEvents
	db   *store.DB
	mu   sync.Mutex
	done map[string][]byte
}

// Once lets one request in at a time, so of two at once the second finds what the first came to.
func (e *childrenEvents) Once(ctx context.Context, requestID string, _ proto.Message, result any, do func(ctx context.Context) error) error {
	if requestID == "" {
		return e.db.InTx(ctx, do)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	request := identity.CallerOf(ctx).UserID + " " + requestID
	if kept, ok := e.done[request]; ok {
		return json.Unmarshal(kept, result)
	}
	if err := e.db.InTx(ctx, do); err != nil {
		return err
	}
	kept, err := json.Marshal(result)
	e.done[request] = kept
	return err
}

// childrenBench is the guardians' bench with what making and changing a child's account needs beside it. Accounts,
// names and places are rows; the rules for them are the test's.
type childrenBench struct {
	*guardBench
	creds    *childrenCredentials
	accounts *childrenAccounts
	members  *childrenMembers
	requests *childrenEvents
	key      *ageKey
}

func newChildrenBench(t *testing.T, change ...func(*pgxpool.Config)) *childrenBench {
	t.Helper()
	guard := newGuardBench(t, change...)
	b := &childrenBench{
		guardBench: guard,
		creds:      &childrenCredentials{guardCredentials: guard.keys, users: guard.users},
		accounts: &childrenAccounts{
			users: guard.users, rows: store.NewIdentifiers(guard.DB), ends: guard.ends, fails: map[string]error{},
		},
		members:  &childrenMembers{rows: store.NewMemberships(guard.DB)},
		requests: &childrenEvents{guardEvents: guard.audits, db: guard.DB, done: map[string][]byte{}},
		key:      &ageKey{Signer: ageSigner(t)},
	}
	b.Credentials, b.Names, b.Accounts, b.Members = b.creds, b.accounts, b.accounts, b.members
	b.Events, b.Tickets = b.requests, ageTickets(b.key, guard.Log)
	return b
}

// childrenRobin is a request to make a child of nine who signs in with a password.
func childrenRobin(change ...func(*NewChild)) NewChild {
	c := NewChild{
		Username: "robin", DisplayName: "Robin", DateOfBirthMs: guardBorn(9), Password: childrenPassword,
		PolicyVersion: "2026-01", StepUp: guardRight,
	}
	for _, f := range change {
		f(&c)
	}
	return c
}

// childrenByPasskey makes the child one who signs in with a passkey.
func childrenByPasskey(c *NewChild) { c.Password, c.PasskeyEnrolment = "", true }

// send makes the call of a guardian under the id of a request.
func (b *childrenBench) send(guardianID, requestID string, c NewChild) (Made, error) {
	return b.CreateChild(b.as(guardianID), requestID, &identitypb.CreateManagedChildAccountRequest{}, c)
}

// child adds a child of a guardian's who signs in with a username and a password.
func (b *childrenBench) child(guardianID, name string) string {
	b.t.Helper()
	id := b.account(name, 9, identity.StatusActive, func(u *identity.User) { u.PasswordHash = childrenHash(childrenPassword) })
	b.name(id, identity.KindUsername, name)
	b.consent(guardianID, id)
	return id
}

// company adds a company, such as a family.
func (b *childrenBench) company(name string) string {
	b.t.Helper()
	id := b.id(name)
	require.NoError(b.t, store.NewTenants(b.DB).Add(b.ctx, identity.Tenant{
		ID: id, ProjectID: b.project, Name: name, Status: "claimed", CreatedAtMs: guardNow, UpdatedAtMs: guardNow,
	}))
	return id
}

// place returns somebody's place in a company, or nil.
func (b *childrenBench) place(tenantID, userID string) *identity.TenantMembership {
	b.t.Helper()
	place, err := b.members.rows.Get(b.ctx, b.project, tenantID, userID)
	require.NoError(b.t, err)
	return place
}

// username returns the row of the name a child signs in with.
func (b *childrenBench) username(userID string) identity.Identifier {
	b.t.Helper()
	held, err := b.accounts.rows.Of(b.ctx, userID)
	require.NoError(b.t, err)
	held = slices.DeleteFunc(held, func(i identity.Identifier) bool { return i.Kind != identity.KindUsername })
	require.Len(b.t, held, 1)
	return held[0]
}

// lets says whether somebody gets in with a password now.
func (b *childrenBench) lets(userID, password string) bool {
	b.t.Helper()
	u := b.user(userID)
	return u != nil && identity.StatusCanSignIn(u.Status) && u.LockedUntil <= guardNow && u.PasswordHash == childrenHash(password)
}

// opens returns whose account a ticket lets a passkey be put on, or nothing.
func (b *childrenBench) opens(ticket string) string {
	b.t.Helper()
	userID, _, _, err := b.Tickets.Read(b.ctx, ticketEnrolment, ticket)
	require.NoError(b.t, err)
	return userID
}

// childrenRows is how many rows a project has of what is written when a child is made.
type childrenRows struct{ Accounts, Names, Ties, Consents, Places int }

func (b *childrenBench) rows() childrenRows {
	b.t.Helper()
	var n childrenRows
	require.NoError(b.t, b.DB.QueryRow(b.ctx, `
		SELECT (SELECT count(*) FROM users WHERE project_id = $1), (SELECT count(*) FROM identifiers WHERE project_id = $1),
			(SELECT count(*) FROM guardian_edges WHERE project_id = $1), (SELECT count(*) FROM parental_consents WHERE project_id = $1),
			(SELECT count(*) FROM tenant_memberships WHERE project_id = $1)`, b.project).
		Scan(&n.Accounts, &n.Names, &n.Ties, &n.Consents, &n.Places))
	return n
}

// childrenLines are the lines of the audit list that one new child of nine makes, with details in place of the usual
// ones of the account.
func childrenLines(by, childID string, consent store.ParentalConsent, details map[string]any) []guardLine {
	account := map[string]any{"username": "robin", "market": "", "age_band": "CHILD", "credential": "password", "stepped_up": true}
	for key, value := range details {
		account[key] = value
	}
	return []guardLine{
		{Event: audit.EventManagedChildAccountCreated, By: by, Of: childID, Success: true, Details: account},
		{Event: audit.EventGuardianEdgeCreated, By: by, Of: childID, Success: true, Details: map[string]any{"consent_id": consent.ID}},
		{Event: audit.EventParentalConsentGranted, By: by, Of: childID, Success: true, Details: map[string]any{
			"consent_id": consent.ID, "policy_version": "2026-01", "factors": []any{FactorVerifiedPhone},
			"stepped_up": account["stepped_up"],
		}},
	}
}

func TestCreateChild(t *testing.T) {
	t.Parallel()

	t.Run("with a password", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		made, err := b.send(pat, "", childrenRobin())
		require.NoError(t, err)
		assert.Empty(t, made.EnrolmentTicket)

		child := b.user(made.Child.ID)
		require.NotNil(t, child)
		assert.Equal(t, "robin", child.Username)
		assert.Equal(t, "Robin", child.Name)
		assert.Equal(t, identity.StatusActive, child.Status, "nobody waits for a consent that was given")
		assert.Equal(t, guardBorn(9), child.DateOfBirthMs)
		assert.True(t, b.lets(child.ID, childrenPassword))

		shown := *child
		shown.AgeBand, shown.IsMinor = string(agegate.BandChild), true
		assert.Equal(t, shown, made.Child)

		require.Equal(t, []store.ParentalConsent{made.Consent}, b.kept(child.ID))
		assert.Equal(t, store.ParentalConsent{
			ID: made.Consent.ID, ProjectID: b.project, ChildUserID: child.ID, ConsentingUserID: pat, PolicyVersion: "2026-01",
			Factors: FactorVerifiedPhone, SteppedUp: true, ConsentIP: "192.0.2.7", ConsentUserAgent: "an app", GrantedAtMs: guardNow,
		}, made.Consent)
		assert.True(t, b.guards(pat, child.ID))
		assert.Zero(t, b.rows().Places, "a request that names no company gives no place in one")
		assert.ElementsMatch(t, childrenLines(pat, child.ID, made.Consent, nil), b.took())
		assert.Equal(t, 1, b.logs.FilterMessage("child_made").Len())
	})

	t.Run("with a passkey", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		made, err := b.send(pat, "", childrenRobin(childrenByPasskey, func(c *NewChild) { c.StepUp = b.answers.ask(pat, createChild, "") }))
		require.NoError(t, err)
		assert.Equal(t, made.Child.ID, b.opens(made.EnrolmentTicket))
		assert.Empty(t, b.user(made.Child.ID).PasswordHash)
		assert.ElementsMatch(t, childrenLines(pat, made.Child.ID, made.Consent, map[string]any{"credential": "passkey_enrolment"}), b.took())
	})

	t.Run("into a family", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat, family := b.adult("pat"), b.company("family")
		made, err := b.send(pat, "", childrenRobin(func(c *NewChild) { c.TenantID = " " + family + " " }))
		require.NoError(t, err)
		place := b.place(family, made.Child.ID)
		require.NotNil(t, place)
		assert.Equal(t, b.username(made.Child.ID).ID, place.IdentifierID, "the child belongs by the username")
		assert.Equal(t, identity.RoleMember, place.Role)
		assert.Equal(t, identity.ByAdding, place.Source)
	})

	t.Run("in a market with lines of its own", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		b.settings.rules = AgeRules{Bands: true, Markets: ageMarkets(), DefaultMarket: "US"}
		for _, want := range []struct{ typed, kept, under, band string }{
			{" de ", "DE", "DE", "CHILD"}, {"US", "US", "US", "TEEN"}, {"", "", "US", "TEEN"},
		} {
			market := want.typed
			made, err := b.send(pat, "", childrenRobin(func(c *NewChild) {
				c.Username, c.Market, c.DateOfBirthMs = "robin-"+strings.TrimSpace(market), market, guardBorn(14)
			}))
			require.NoError(t, err, market)
			assert.Equal(t, want.kept, made.Child.Market)
			assert.Equal(t, want.band, made.Child.AgeBand)
			assert.Equal(t, want.under, made.Consent.Market, "the consent says whose lines decided")
		}
	})

	t.Run("where ages are not told apart", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		b.settings.rules = AgeRules{KeepLess: true}
		made, err := b.send(pat, "", childrenRobin(func(c *NewChild) { c.DateOfBirthMs, c.PictureURL = guardBorn(30), childrenPicture }))
		require.NoError(t, err, "nobody's age is too high there")
		assert.Equal(t, guardBorn(30), b.user(made.Child.ID).DateOfBirthMs)
		assert.Empty(t, made.Child.AgeBand)
		assert.Equal(t, childrenPicture, made.Child.AvatarURL)
		assert.ElementsMatch(t, childrenLines(pat, made.Child.ID, made.Consent, map[string]any{"age_band": ""}), b.took())
	})

	t.Run("a picture, where less is kept about a child", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		b.settings.rules.KeepLess = true
		child, err := b.send(pat, "", childrenRobin(func(c *NewChild) { c.PictureURL = childrenPicture }))
		require.NoError(t, err)
		assert.Empty(t, b.user(child.Child.ID).AvatarURL)
		dropped := b.logs.FilterMessage("child_picture_dropped").All()
		require.Len(t, dropped, 1)
		assert.Equal(t, map[string]any{"guardian_user_id": pat}, dropped[0].ContextMap())

		teenager, err := b.send(pat, "", childrenRobin(func(c *NewChild) {
			c.Username, c.PictureURL, c.DateOfBirthMs = "alex", " "+childrenPicture, guardBorn(15)
		}))
		require.NoError(t, err)
		assert.Equal(t, childrenPicture, b.user(teenager.Child.ID).AvatarURL)
	})

	t.Run("by a guardian without a password, where the project lets that be", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		b.settings.rules.GuardianUnproved = true
		pat := b.account("pat", 40, identity.StatusActive)
		b.name(pat, identity.KindPhone, b.number())
		made, err := b.send(pat, "", childrenRobin(func(c *NewChild) { c.StepUp = StepUp{} }))
		require.NoError(t, err)
		assert.False(t, made.Consent.SteppedUp, "it is not said to be proved")
		assert.ElementsMatch(t, childrenLines(pat, made.Child.ID, made.Consent, map[string]any{"stepped_up": false}), b.took())
	})

	t.Run("signing fails and nothing is made", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		before := b.rows()
		b.key.fault = errAge
		_, err := b.send(pat, "", childrenRobin(childrenByPasskey))
		guardFault(t, err)
		require.ErrorIs(t, err, errAge)
		assert.Equal(t, before, b.rows())
		assert.Empty(t, b.took())

		_, err = b.send(pat, "", childrenRobin())
		assert.NoError(t, err, "a password needs no signature, and the name is free")
	})
}

func TestCreateChildRefuses(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		// who adds the caller, where it is not a grown-up who may have a child made.
		who    func(b *childrenBench) string
		world  func(b *childrenBench)
		change func(*NewChild)
		code   connect.Code
		reason refusal.Reason
		// step is where the audit line says it was refused. A mistake in the request leaves no line.
		step string
	}{
		"no policy": {
			change: func(c *NewChild) { c.PolicyVersion = " " }, code: connect.CodeInvalidArgument, reason: refusal.ChildRequestInvalid,
		},
		"a date to come": {
			change: func(c *NewChild) { c.DateOfBirthMs = guardBorn(-2) },
			code:   connect.CodeInvalidArgument, reason: refusal.DateOfBirthInvalid,
		},
		"a kept word for a name": {
			change: func(c *NewChild) { c.Username = childrenKept }, code: connect.CodeInvalidArgument, reason: refusal.UsernameInvalid,
		},
		"two lines to be shown": {
			change: func(c *NewChild) { c.DisplayName = "Robin\nPark" },
			code:   connect.CodeInvalidArgument, reason: refusal.ChildRequestInvalid,
		},
		"a market the project does not know": {
			world:  func(b *childrenBench) { b.settings.rules.Markets = ageMarkets() },
			change: func(c *NewChild) { c.Market = "FR" }, code: connect.CodeInvalidArgument, reason: refusal.MarketUnknown,
		},
		"too weak a password": {
			change: func(c *NewChild) { c.Password = "kites" }, code: connect.CodeInvalidArgument, reason: refusal.PasswordTooWeak,
		},
		"the name for a password": {
			change: func(c *NewChild) { c.Username, c.Password = "robin.park", "robin.park" },
			code:   connect.CodeInvalidArgument, reason: refusal.PasswordTooWeak,
		},
		"a guardian whose account is off": {
			who: func(b *childrenBench) string {
				return b.adult("pat", func(u *identity.User) { u.Status = identity.StatusDeactivated })
			},
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive, step: "guardian_inactive",
		},
		"a teenager as the guardian": {
			who: func(b *childrenBench) string {
				return b.adult("pat", func(u *identity.User) { u.DateOfBirthMs = guardBorn(15) })
			},
			code: connect.CodePermissionDenied, reason: refusal.GuardianNotAdult, step: "guardian_minor",
		},
		"a guardian of no known age, where that is asked for": {
			who:   func(b *childrenBench) string { return b.adult("pat", func(u *identity.User) { u.DateOfBirthMs = nil }) },
			world: func(b *childrenBench) { b.settings.rules.GuardianKnownAdult = true },
			code:  connect.CodePermissionDenied, reason: refusal.GuardianNotAdult, step: "adult_profile",
		},
		"a wrong password of the guardian": {
			change: func(c *NewChild) { c.StepUp.Password = "a guess" },
			code:   connect.CodeUnauthenticated, reason: refusal.GuardianStepUpFailed, step: "step_up",
		},
		"a guardian who has shown nothing of who they are": {
			who: func(b *childrenBench) string {
				pat := b.account("pat", 40, identity.StatusActive, func(u *identity.User) { u.PasswordHash = "a hash" })
				b.keys.passwords[pat] = guardPassword
				return pat
			},
			code: connect.CodeFailedPrecondition, reason: refusal.GuardianFactorMissing, step: "verified_factor",
		},
		"an adult's date": {
			change: func(c *NewChild) { c.DateOfBirthMs = guardBorn(18) },
			code:   connect.CodeFailedPrecondition, reason: refusal.ChildNotMinor, step: "band",
		},
		"a name somebody has": {
			world: func(b *childrenBench) {
				b.name(b.account("alex", 9, identity.StatusActive), identity.KindUsername, "robin")
			},
			change: func(c *NewChild) { c.Username = " Robin" },
			code:   connect.CodeAlreadyExists, reason: refusal.UsernameTaken, step: "duplicate_username",
		},
		"a company that takes nobody": {
			world: func(b *childrenBench) {
				b.members.answer = identity.Refuse(connect.CodePermissionDenied, refusal.TenantNotMember, "You are not in this organization.")
			},
			change: func(c *NewChild) { c.TenantID = "closed" },
			code:   connect.CodePermissionDenied, reason: refusal.TenantNotMember, step: string(refusal.TenantNotMember),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newChildrenBench(t)
			who := func(b *childrenBench) string { return b.adult("pat") }
			if tc.who != nil {
				who = tc.who
			}
			pat := who(b)
			if tc.world != nil {
				tc.world(b)
			}
			c := childrenRobin()
			if tc.change != nil {
				tc.change(&c)
			}
			before := b.rows()
			made, err := b.send(pat, "", c)
			guardRefused(t, err, tc.code, tc.reason)
			assert.Zero(t, made)
			assert.Equal(t, before, b.rows())
			if tc.step == "" {
				assert.Empty(t, b.took())
				return
			}
			assert.Equal(t, []guardLine{guardNo(createChild, pat, "", tc.step)}, b.took())
		})
	}

	t.Run("a mistake leaves the passkey's answer unused", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		answer := b.answers.ask(pat, createChild, "")
		for name, change := range map[string]func(*NewChild){
			"no policy":     func(c *NewChild) { c.PolicyVersion = "" },
			"no date":       func(c *NewChild) { c.DateOfBirthMs = nil },
			"no name":       func(c *NewChild) { c.Username = "" },
			"a weak secret": func(c *NewChild) { c.Password = "kites" },
		} {
			_, err := b.send(pat, "", childrenRobin(change, func(c *NewChild) { c.StepUp = answer }))
			require.Error(t, err, name)
			assert.Len(t, b.answers.open, 1, name)
		}
		_, err := b.send(pat, "", childrenRobin(func(c *NewChild) { c.StepUp = answer }))
		assert.NoError(t, err)
	})

	t.Run("faults", func(t *testing.T) {
		t.Parallel()
		for name, world := range map[string]func(b *childrenBench){
			"the rules cannot be read":           func(b *childrenBench) { b.settings.fails = errGuard },
			"the password cannot be checked":     func(b *childrenBench) { b.keys.fails = errGuard },
			"the new one cannot be hashed":       func(b *childrenBench) { b.creds.hashFails = errGuard },
			"the account cannot be made":         func(b *childrenBench) { b.accounts.fails["Make"] = errGuard },
			"the audit list cannot be written":   func(b *childrenBench) { b.audits.fails = errGuard },
			"the place cannot be given":          func(b *childrenBench) { b.members.answer = errGuard },
			"the username cannot be found again": func(b *childrenBench) { b.accounts.fails["Holder"] = errGuard },
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newChildrenBench(t)
				pat, family := b.adult("pat"), b.company("family")
				before := b.rows()
				world(b)
				_, err := b.send(pat, "", childrenRobin(func(c *NewChild) { c.TenantID = family }))
				guardFault(t, err)
				require.ErrorIs(t, err, errGuard)
				assert.Equal(t, before, b.rows())
				assert.Empty(t, b.took())
				assert.Zero(t, b.logs.FilterMessage("child_made").Len())
			})
		}
	})
}

func TestCreateChildAgain(t *testing.T) {
	t.Parallel()

	t.Run("with a step-up of its own", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		first, err := b.send(pat, "request-1", childrenRobin(childrenByPasskey))
		require.NoError(t, err)
		before := b.rows()
		b.took()

		second, err := b.send(pat, "request-1", childrenRobin(childrenByPasskey, func(c *NewChild) { c.StepUp = b.answers.ask(pat, createChild, "") }))
		require.NoError(t, err)
		assert.Equal(t, first.Child, second.Child)
		assert.Equal(t, first.Consent, second.Consent)
		assert.Equal(t, first.Child.ID, b.opens(second.EnrolmentTicket), "the ticket is for the child there is")
		assert.Equal(t, before, b.rows())
		assert.Equal(t, []guardLine{{
			Event: createChild.audit, By: pat, Of: first.Child.ID, Success: true, Details: map[string]any{"repeated": true},
		}}, b.took())
		assert.Equal(t, 1, b.logs.FilterMessage("child_made").Len())
	})

	t.Run("what is remembered of a request", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		for requestID, c := range map[string]NewChild{
			"request-1": childrenRobin(),
			"request-2": childrenRobin(childrenByPasskey, func(c *NewChild) { c.Username = "alex" }),
		} {
			made, err := b.send(pat, requestID, c)
			require.NoError(t, err)
			kept, err := json.Marshal(map[string]string{"child_user_id": made.Child.ID})
			require.NoError(t, err)
			assert.JSONEq(t, string(kept), string(b.requests.done[pat+" "+requestID]),
				"the id of the child alone, and neither a password nor a ticket")
		}
	})

	t.Run("with a step-up that was used", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		c := childrenRobin(childrenByPasskey, func(c *NewChild) { c.StepUp = b.answers.ask(pat, createChild, "") })
		_, err := b.send(pat, "request-1", c)
		require.NoError(t, err)
		b.took()

		again, err := b.send(pat, "request-1", c)
		guardRefused(t, err, connect.CodeUnauthenticated, refusal.GuardianStepUpFailed)
		assert.Empty(t, again.EnrolmentTicket, "a copy of the request opens nothing")
		assert.Equal(t, []guardLine{guardNo(createChild, pat, "", "step_up")}, b.took())
	})

	t.Run("with another password", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		first, err := b.send(pat, "request-1", childrenRobin())
		require.NoError(t, err)
		second, err := b.send(pat, "request-1", childrenRobin(func(c *NewChild) { c.Password = childrenOther }))
		require.NoError(t, err)
		assert.Equal(t, first.Child.ID, second.Child.ID)
		assert.Empty(t, second.EnrolmentTicket)
		assert.True(t, b.lets(first.Child.ID, childrenPassword), "the first password stays")
		assert.False(t, b.lets(first.Child.ID, childrenOther))
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		before := b.rows()
		made := make([]Made, 2)
		send := func(i int) func() error {
			return func() (err error) {
				made[i], err = b.send(pat, "request-1", childrenRobin(childrenByPasskey))
				return err
			}
		}
		for _, err := range guardAtOnce(send(0), send(1)) {
			require.NoError(t, err)
		}
		assert.Equal(t, made[0].Child.ID, made[1].Child.ID)
		for _, m := range made {
			assert.Equal(t, m.Child.ID, b.opens(m.EnrolmentTicket))
		}
		assert.Equal(t, before.Accounts+1, b.rows().Accounts)
	})

	t.Run("under another id", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		_, err := b.send(pat, "request-1", childrenRobin())
		require.NoError(t, err)
		_, err = b.send(pat, "request-2", childrenRobin())
		guardRefused(t, err, connect.CodeAlreadyExists, refusal.UsernameTaken)
	})

	t.Run("when the child has grown up", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		_, err := b.send(pat, "request-1", childrenRobin(childrenByPasskey))
		require.NoError(t, err)
		b.took()
		b.clock.Store(time.UnixMilli(guardNow).UTC().AddDate(9, 0, 0).UnixMilli())
		again, err := b.send(pat, "request-1", childrenRobin(childrenByPasskey))
		guardRefused(t, err, connect.CodeFailedPrecondition, refusal.ChildNotMinor)
		assert.Empty(t, again.EnrolmentTicket)
		assert.Equal(t, []guardLine{guardNo(createChild, pat, "", "band")}, b.took())
	})
}

func TestCheckNewChild(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(*NewChild)
		// reason is empty for a request that is taken.
		reason refusal.Reason
	}{
		"complete":           {func(*NewChild) {}, ""},
		"with a passkey":     {childrenByPasskey, ""},
		"born today":         {func(c *NewChild) { c.DateOfBirthMs = guardBorn(0) }, ""},
		"no policy":          {func(c *NewChild) { c.PolicyVersion = "" }, refusal.ChildRequestInvalid},
		"spaces for policy":  {func(c *NewChild) { c.PolicyVersion = " \t " }, refusal.ChildRequestInvalid},
		"no way in":          {func(c *NewChild) { c.Password = "" }, refusal.ChildRequestInvalid},
		"both ways in":       {func(c *NewChild) { c.PasskeyEnrolment = true }, refusal.ChildRequestInvalid},
		"no date":            {func(c *NewChild) { c.DateOfBirthMs = nil }, refusal.DateOfBirthInvalid},
		"a date to come":     {func(c *NewChild) { c.DateOfBirthMs = new(guardNow + 1) }, refusal.DateOfBirthInvalid},
		"a date long past":   {func(c *NewChild) { c.DateOfBirthMs = guardBorn(200) }, refusal.DateOfBirthInvalid},
		"spaces for a child": {func(c *NewChild) { *c = NewChild{PolicyVersion: " ", TenantID: " "} }, refusal.ChildRequestInvalid},
		"with a picture":     {func(c *NewChild) { c.PictureURL = childrenPicture }, ""},
		"no such picture":    {func(c *NewChild) { c.PictureURL = "robin.png" }, refusal.ChildRequestInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := childrenRobin(tc.change)
			got, err := checkNewChild(c, guardNow)
			if tc.reason == "" {
				require.NoError(t, err)
				assert.Equal(t, c, got)
				return
			}
			guardRefused(t, err, connect.CodeInvalidArgument, tc.reason)
			assert.Zero(t, got)
		})
	}

	t.Run("spaces around", func(t *testing.T) {
		t.Parallel()
		got, err := checkNewChild(childrenRobin(func(c *NewChild) {
			c.PolicyVersion, c.PictureURL, c.TenantID, c.Password = " 2026-01 ", " "+childrenPicture+"\n", " family ", " kept as it is "
		}), guardNow)
		require.NoError(t, err)
		assert.Equal(t, "2026-01", got.PolicyVersion)
		assert.Equal(t, childrenPicture, got.PictureURL)
		assert.Equal(t, "family", got.TenantID)
		assert.Equal(t, " kept as it is ", got.Password, "a space in a password counts")
	})
}

func TestPictureAddress(t *testing.T) {
	t.Parallel()
	longest := "https://example.com/" + strings.Repeat("a", pictureMost-len("https://example.com/"))
	for name, tc := range map[string]struct {
		typed, want string
		refused     bool
	}{
		"none":                {},
		"spaces":              {typed: " \t "},
		"one, spaces around":  {typed: " https://example.com/robin.png?size=64\n", want: "https://example.com/robin.png?size=64"},
		"the longest":         {typed: longest, want: longest},
		"one byte longer":     {typed: longest + "a", refused: true},
		"not encrypted":       {typed: "http://example.com/robin.png", refused: true},
		"a script":            {typed: "javascript:alert(1)", refused: true},
		"the picture itself":  {typed: "data:image/png;base64,AAAA", refused: true},
		"no host":             {typed: "https:///robin.png", refused: true},
		"a port and no host":  {typed: "https://:443/robin.png", refused: true},
		"a path":              {typed: "/robin.png", refused: true},
		"a line break inside": {typed: "https://example.com/ro\nbin.png", refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := pictureAddress(tc.typed)
			assert.Equal(t, tc.want, got)
			if tc.refused {
				guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestNewUsername(t *testing.T) {
	t.Parallel()
	s := New(Deps{Names: &childrenAccounts{}})
	for want, typed := range map[string]string{"robin": "robin", "robin.park": "  Robin.Park "} {
		name, err := s.newUsername(t.Context(), typed)
		require.NoError(t, err, typed)
		assert.Equal(t, identity.Name{Kind: identity.KindUsername, Value: want}, name)
	}
	for name, typed := range map[string]string{
		"nothing": "", "spaces": "   ", "one on a company's domain": "robin@acme.example", "a kept word": childrenKept, "two words": "robin park",
	} {
		got, err := s.newUsername(t.Context(), typed)
		guardRefused(t, err, connect.CodeInvalidArgument, refusal.UsernameInvalid)
		assert.Zero(t, got, name)
	}
}

func TestDisplayName(t *testing.T) {
	t.Parallel()
	hundred := strings.Repeat("ह", identity.MostHumanName)
	for name, tc := range map[string]struct {
		typed, want string
		refused     bool
	}{
		"plain":                   {typed: "Robin Park", want: "Robin Park"},
		"empty":                   {typed: "", want: ""},
		"only spaces":             {typed: "  ", want: ""},
		"spaces around":           {typed: "  Robin  Park ", want: "Robin Park"},
		"a hundred characters":    {typed: hundred, want: hundred},
		"one more":                {typed: hundred + "ह", refused: true},
		"a line break":            {typed: "Robin\nPark", refused: true},
		"a right-to-left mark":    {typed: "Robin\u200fPark", refused: true},
		"a joiner in a word":      {typed: "क्\u200dष", want: "क्\u200dष"},
		"a joiner after nothing":  {typed: "\u200dRobin", refused: true},
		"not text":                {typed: "Robin\xff", refused: true},
		"a control character":     {typed: "Rob\x07in", refused: true},
		"a mark that turns words": {typed: "Robin\u202ekraP", refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := displayName(tc.typed)
			if tc.refused {
				guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// childrenReady is a request that passed every check, with what the checks found.
func childrenReady(b *childrenBench, change ...func(*childToMake)) childToMake {
	c := childToMake{
		NewChild: childrenRobin(), ID: b.id("robin"), Name: identity.Name{Kind: identity.KindUsername, Value: "robin"},
		PasswordHash: childrenHash(childrenPassword), Factors: []string{FactorVerifiedPhone}, SteppedUp: true,
		Band: string(agegate.BandChild),
	}
	for _, f := range change {
		f(&c)
	}
	return c
}

// put runs makeChild in a transaction.
func (b *childrenBench) put(guardianID string, c childToMake) (made madeChild, err error) {
	err = b.DB.InTx(b.as(guardianID), func(ctx context.Context) (err error) {
		made, err = b.makeChild(ctx, b.settings.rules, guardianID, c)
		return err
	})
	return made, err
}

func TestMakeChild(t *testing.T) {
	t.Parallel()

	t.Run("every row", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat, family := b.adult("pat"), b.company("family")
		before := b.rows()
		made, err := b.put(pat, childrenReady(b, func(c *childToMake) { c.TenantID, c.ConsentUnder = family, "DE" }))
		require.NoError(t, err)
		child := b.id("robin")
		assert.Equal(t, madeChild{ChildUserID: child}, made)
		assert.Equal(t, childrenRows{before.Accounts + 1, before.Names + 1, before.Ties + 1, before.Consents + 1, before.Places + 1}, b.rows())
		assert.True(t, b.guards(pat, child))
		place := b.place(family, child)
		require.NotNil(t, place)
		assert.Equal(t, b.username(child).ID, place.IdentifierID)

		kept := b.kept(child)
		require.Len(t, kept, 1)
		assert.Equal(t, pat, kept[0].ConsentingUserID)
		assert.Equal(t, "DE", kept[0].Market)

		lines := b.took()
		assert.ElementsMatch(t, childrenLines(pat, child, kept[0], nil), lines)
		written, err := json.Marshal(lines)
		require.NoError(t, err)
		assert.NotContains(t, string(written), childrenPassword, "neither the password nor its hash is in the audit list")
	})

	for name, tc := range map[string]struct {
		world  func(b *childrenBench, pat string)
		code   connect.Code
		reason refusal.Reason
	}{
		"the guardian was switched off meanwhile": {
			func(b *childrenBench, pat string) { b.turn(pat, identity.StatusDeactivated) },
			connect.CodeFailedPrecondition, refusal.AccountNotActive,
		},
		"the guardian is gone": {
			func(b *childrenBench, pat string) { b.gone(pat) }, connect.CodeFailedPrecondition, refusal.AccountNotActive,
		},
		"somebody took the name": {
			func(b *childrenBench, _ string) {
				b.name(b.account("alex", 9, identity.StatusActive), identity.KindUsername, "robin")
			}, connect.CodeAlreadyExists, refusal.UsernameTaken,
		},
		"the company takes nobody": {
			func(b *childrenBench, _ string) {
				b.members.answer = identity.Refuse(connect.CodePermissionDenied, refusal.TenantNotMember, "You are not in this organization.")
			}, connect.CodePermissionDenied, refusal.TenantNotMember,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newChildrenBench(t)
			pat, family := b.adult("pat"), b.company("family")
			tc.world(b, pat)
			before := b.rows()
			_, err := b.put(pat, childrenReady(b, func(c *childToMake) { c.TenantID = family }))
			guardRefused(t, err, tc.code, tc.reason)
			assert.Equal(t, before, b.rows())
			assert.Empty(t, b.took())
		})
	}

	t.Run("a new child that does not have its name", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat, family := b.adult("pat"), b.company("family")
		before := b.rows()
		b.accounts.forgets = true
		_, err := b.put(pat, childrenReady(b, func(c *childToMake) { c.TenantID = family }))
		guardFault(t, err)
		assert.Equal(t, before, b.rows())
	})
}

func TestUsernameTaken(t *testing.T) {
	t.Parallel()
	guardRefused(t, usernameTaken(identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "held")),
		connect.CodeAlreadyExists, refusal.UsernameTaken)
	for _, err := range []error{nil, errGuard, errAccountInactive} {
		assert.Equal(t, err, usernameTaken(err), "any other error is as it was")
	}
}

func TestEnrolmentTicket(t *testing.T) {
	t.Parallel()
	key := &ageKey{Signer: ageSigner(t)}
	s := New(Deps{Tickets: ageTickets(key, zap.NewNop())})
	ctx := identity.WithCaller(identity.WithProject(t.Context(), identity.Project{ID: "project"}), identity.Caller{UserID: "pat"})
	ticket, err := s.enrolmentTicket(ctx, "robin", 7)
	require.NoError(t, err)

	child, carried, ok, err := s.Tickets.Read(ctx, ticketEnrolment, ticket)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "robin", child)
	assert.JSONEq(t, `{"epoch":7,"by":"pat"}`, string(carried))
	claims := ageClaims(t, ticket)
	assert.InDelta(t, enrolmentTicketLasts.Seconds(), claims["exp"].(float64)-claims["iat"].(float64), 1)

	_, _, ok, err = s.Tickets.Read(ctx, ticketDateOfBirth, ticket)
	require.NoError(t, err)
	assert.False(t, ok, "it gives nobody a date of birth")

	_, _, ok, err = s.Tickets.Read(identity.WithProject(ctx, identity.Project{ID: "another"}), ticketEnrolment, ticket)
	require.NoError(t, err)
	assert.False(t, ok, "it is good in its own project alone")

	late, err := s.Tickets.Mint(ctx, ticketEnrolment, "robin", nil, -time.Hour)
	require.NoError(t, err)
	_, _, ok, err = s.Tickets.Read(ctx, ticketEnrolment, late)
	require.NoError(t, err)
	assert.False(t, ok, "its time is over")

	broken := New(Deps{Tickets: ageTickets(&ageKey{Signer: ageSigner(t), fault: errAge}, zap.NewNop())})
	ticket, err = broken.enrolmentTicket(ctx, "robin", 7)
	guardFault(t, err)
	require.ErrorIs(t, err, errAge)
	assert.Empty(t, ticket)
}

func TestAgain(t *testing.T) {
	t.Parallel()

	t.Run("the child and the consent as they are now", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		newer := consentOf(b.as(pat), robin, pat, "2026-02", "", []string{FactorVerifiedPhone}, true, guardNow)
		require.NoError(t, b.Consents.Insert(b.ctx, newer))
		b.turn(robin, identity.StatusDeactivated)

		made, err := b.again(b.as(pat), guardAges, pat, robin, true)
		require.NoError(t, err)
		assert.Equal(t, robin, made.Child.ID)
		assert.Equal(t, identity.StatusDeactivated, made.Child.Status)
		assert.Equal(t, string(agegate.BandChild), made.Child.AgeBand)
		assert.Equal(t, newer, made.Consent)
		assert.Equal(t, robin, b.opens(made.EnrolmentTicket))
		assert.Equal(t, []guardLine{{
			Event: createChild.audit, By: pat, Of: robin, Success: true, Details: map[string]any{"repeated": true},
		}}, b.took())
	})

	t.Run("no ticket for a child with a password", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		made, err := b.again(b.as(pat), guardAges, pat, b.child(pat, "robin"), false)
		require.NoError(t, err)
		assert.Empty(t, made.EnrolmentTicket)
		assert.Empty(t, b.key.signed)
	})

	for name, world := range map[string]func(b *childrenBench, pat, robin string){
		"the child was deleted": func(b *childrenBench, _, robin string) { b.gone(robin) },
		"the guardian is none any more": func(b *childrenBench, pat, robin string) {
			removed, err := b.Guardians.Remove(b.ctx, pat, robin)
			require.NoError(b.t, err)
			require.True(b.t, removed)
		},
		"the consent was taken back": func(b *childrenBench, pat, robin string) {
			taken, err := b.Consents.Revoke(b.ctx, robin, pat, pat, guardNow)
			require.NoError(b.t, err)
			require.Len(b.t, taken, 1)
		},
		"another guardian looks after the child now": func(b *childrenBench, pat, robin string) {
			b.consent(b.adult("sam"), robin)
			removed, err := b.Guardians.Remove(b.ctx, pat, robin)
			require.NoError(b.t, err)
			require.True(b.t, removed)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newChildrenBench(t)
			pat := b.adult("pat")
			robin := b.child(pat, "robin")
			world(b, pat, robin)
			made, err := b.again(b.as(pat), guardAges, pat, robin, true)
			guardRefused(t, err, connect.CodePermissionDenied, refusal.NotGuardian)
			assert.Zero(t, made)
			assert.Equal(t, []guardLine{guardNo(createChild, pat, robin, "not_guardian")}, b.took())
			assert.Empty(t, b.key.signed)
		})
	}

	t.Run("faults", func(t *testing.T) {
		t.Parallel()
		for name, world := range map[string]func(b *childrenBench){
			"the ticket cannot be signed":      func(b *childrenBench) { b.key.fault = errGuard },
			"the audit list cannot be written": func(b *childrenBench) { b.audits.fails = errGuard },
			"the rules cannot be read":         func(b *childrenBench) { b.settings.fails = errGuard },
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newChildrenBench(t)
				pat := b.adult("pat")
				robin := b.child(pat, "robin")
				world(b)
				made, err := b.again(b.as(pat), guardAges, pat, robin, true)
				guardFault(t, err)
				require.ErrorIs(t, err, errGuard)
				assert.Zero(t, made)
				assert.Empty(t, b.took())
			})
		}
	})
}
