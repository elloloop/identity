package connect

import (
	"context"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// identifierCalls is the calls about what signs in to somebody's own account, on the real tables. Everything happens at
// adminCallsNowMs.
type identifierCalls struct {
	accountCalls
	db     *store.DB
	proofs *identifierCallsProofs
	// rows puts people and companies into the tables.
	rows *profileCalls
	// company is the one that has acme.example, or empty while nobody has it.
	company string
}

func newIdentifierCalls(t *testing.T) (*identifierCalls, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	return identifierCallsOn(db), identity.WithProject(ctx, identifierCallsProject(ctx))
}

// identifierCallsProject is the project of ctx, where an account may have three addresses, two numbers and two accounts
// at providers.
func identifierCallsProject(ctx context.Context) identity.Project {
	return identity.Project{
		ID: identity.ProjectOf(ctx).ID,
		Ways: identity.ProjectWays{
			Allowed:   []string{identity.WayEmailCode, identity.WayPhoneCode, identity.WayPasskey},
			MaxEmails: 3, MaxPhones: 2, MaxProviders: 2, OwnAddresses: "any", AddressesKept: "all", AttachedUnusedDays: 90,
			Times: identity.Times{RecentSeconds: 900, NewAddressDays: 30, RecoveryHoldDays: 7},
		},
	}
}

func identifierCallsOn(db *store.DB) *identifierCalls {
	c := &identifierCalls{
		db: db, rows: &profileCalls{db: db}, proofs: &identifierCallsProofs{all: map[string]*identifierCallsProof{}},
	}
	c.accounts = account.New(account.Deps{
		DB:             db,
		Users:          store.NewUsers(db),
		Identifiers:    store.NewIdentifiers(db),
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
		Events:         profileCallsEvents{},
		Teller:         authenticatorCallsTeller{},
		Members:        adminCallsMembers{},
		Rules:          identifierCallsRules{c: c},
		Waiting:        adminCallsWaiting{},
		Apps:           adminCallsApps{},
		AppPasswords:   adminCallsAppPasswords{},
		Proofs:         c.proofs,
		Ending:         adminCallsEnding{},
		Attaching:      identifierCallsAttaching{c: c, rows: store.NewAttachedLogins(db)},
		Languages:      adminCallsLanguages{},
		Digests:        adminCallsDigests{},
		PublicMail:     authenticatorCallsPublicMail{},
		Access:         adminCallsAccess{},
		Family:         profileCallsFamily{c: c.rows},
		Policies: func(context.Context) (account.Policy, error) {
			return account.Policy{ByEmail: true, RecoveryAddresses: true}, nil
		},
		Now: func() int64 { return adminCallsNowMs },
		Log: zap.NewNop(),
	})
	return c
}

// acme makes Acme the company that has acme.example.
func (c *identifierCalls) acme(ctx context.Context, t *testing.T) string {
	t.Helper()
	c.company = c.rows.acme(ctx, t)
	return c.company
}

// madeHuman adds an account that a company made, with the address the company gave it, and returns the ids of both.
func (c *identifierCalls) madeHuman(ctx context.Context, t *testing.T, address string) (userID, identifierID string) {
	t.Helper()
	given := profileCallsEmail(address)
	given.ProvedAtMs, given.OfferedByTenantID = 0, c.company
	return c.rows.person(ctx, t, identity.User{ManagedByTenantID: c.company}, given), given.ID
}

// session opens one for somebody who proved these identifiers just now, and returns its name.
func (c *identifierCalls) session(ctx context.Context, t *testing.T, userID string, proved ...string) string {
	t.Helper()
	project, sid := identity.ProjectOf(ctx).ID, "sid-"+identity.NewID()
	require.NoError(t, store.NewSessions(c.db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: project, SID: sid, UserID: userID, CreatedAtMs: adminCallsNowMs,
	}))
	proofs := make([]identity.SessionProof, len(proved))
	for i, id := range proved {
		proofs[i] = identity.SessionProof{
			ProjectID: project, SID: sid, AttemptID: identity.NewID(), IdentifierID: id, Way: identity.WayPhoneCode,
			ProvedAtMs: adminCallsNowMs,
		}
	}
	require.NoError(t, store.NewSessionProofs(c.db).Insert(ctx, proofs))
	return sid
}

// by returns the context of a call of somebody's, whose session proved these identifiers just now.
func (c *identifierCalls) by(ctx context.Context, t *testing.T, userID string, proved ...string) context.Context {
	t.Helper()
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: c.session(ctx, t, userID, proved...), ProjectID: identity.ProjectOf(ctx).ID,
		Claims: identity.Claims{Kind: identity.ClaimPerson},
	})
}

// countsAs marks an identifier as a company's way, as one is that was added while only that company opened the account.
func (c *identifierCalls) countsAs(ctx context.Context, t *testing.T, tenantID, userID, identifierID string) {
	t.Helper()
	require.NoError(t, store.NewCredentialsUnderTenant(c.db).Set(ctx, identity.CredentialUnderTenant{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: door.HeldIdentifier, CredentialID: identifierID,
		TenantID: tenantID, AddedAtMs: 1,
	}))
}

// attaches gives an account a company made a login for its holder, last used at a time, and returns its id.
func (c *identifierCalls) attaches(ctx context.Context, t *testing.T, userID, number string, usedAtMs int64) string {
	t.Helper()
	login := identity.AttachedLogin{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: c.company, UserID: userID,
		Kind: identity.KindPhone, Value: number, AddedAtMs: 1000, LastUsedAtMs: usedAtMs,
	}
	added, err := store.NewAttachedLogins(c.db).Insert(ctx, login)
	require.NoError(t, err)
	require.True(t, added)
	return login.ID
}

// listed is what the caller has, in the order the call lists it.
func (c *identifierCalls) listed(call context.Context, t *testing.T) *identitypb.ListIdentifiersResponse {
	t.Helper()
	answer, err := c.ListIdentifiers(call, connect.NewRequest(&identitypb.ListIdentifiersRequest{}))
	require.NoError(t, err)
	return answer.Msg
}

// inList checks that an identifier an answer brought is as the list shows it now.
func (c *identifierCalls) inList(call context.Context, t *testing.T, answered *identitypb.Identifier) {
	t.Helper()
	for _, listed := range c.listed(call, t).GetIdentifiers() {
		if listed.GetId() == answered.GetId() {
			callsSame(t, listed, answered)
			return
		}
	}
	assert.Fail(t, "the list does not have it", answered.GetId())
}

// ids are those of what the caller has.
func (c *identifierCalls) ids(call context.Context, t *testing.T) []string {
	t.Helper()
	ids := []string{}
	for _, listed := range c.listed(call, t).GetIdentifiers() {
		ids = append(ids, listed.GetId())
	}
	return ids
}

// identifierCallsProof is what somebody proved, for one call.
type identifierCallsProof struct {
	userID string
	names  []identity.Name
	used   bool
}

// identifierCallsProofs keeps proofs in memory. One is used up when the transaction that took it ends well.
type identifierCallsProofs struct {
	account.Proofs
	mu  sync.Mutex
	all map[string]*identifierCallsProof
}

// made finishes a proof that somebody holds these names, and returns its id.
func (p *identifierCallsProofs) made(userID string, names ...identity.Identifier) string {
	proof := &identifierCallsProof{userID: userID}
	for _, n := range names {
		proof.names = append(proof.names, identity.Name{
			Kind: n.Kind, Value: n.Value, Source: n.Source, Address: n.Address, Domain: n.Domain,
		})
	}
	id := identity.NewID()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.all[id] = proof
	return id
}

// of returns what a proof of the caller's proves, and whether there is one that is used up or is not, as asked.
func (p *identifierCallsProofs) of(ctx context.Context, proofID string, used bool) ([]identity.Name, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	proof := p.all[proofID]
	if proof == nil || proof.used != used || proof.userID != identity.CallerOf(ctx).UserID {
		return nil, false
	}
	return proof.names, true
}

// open says whether a proof can still be used.
func (p *identifierCallsProofs) open(proofID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.all[proofID].used
}

func (p *identifierCallsProofs) Proves(ctx context.Context, proofID string) ([]identity.Name, error) {
	names, _ := p.of(ctx, proofID, false)
	return names, nil
}

func (p *identifierCallsProofs) Take(ctx context.Context, proofID string) (identity.Proven, error) {
	names, ok := p.of(ctx, proofID, false)
	if !ok {
		return identity.Proven{}, identity.Refuse(connect.CodeNotFound, refusal.ProofNotFound, "There is no such proof.")
	}
	store.After(ctx, func(context.Context) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.all[proofID].used = true
	})
	return identity.Proven{Names: names}, nil
}

func (p *identifierCallsProofs) Taken(ctx context.Context, proofID string) (*identity.Proven, error) {
	names, ok := p.of(ctx, proofID, true)
	if !ok {
		return nil, nil
	}
	return &identity.Proven{Names: names}, nil
}

func (p *identifierCallsProofs) Void(context.Context, ...identity.Name) (int, error) { return 0, nil }

// identifierCallsRules knows whose acme.example is.
type identifierCallsRules struct {
	identity.Rules
	c *identifierCalls
}

func (r identifierCallsRules) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	if r.c.company == "" || domain != "acme.example" {
		return nil, nil
	}
	return &identity.Controller{TenantID: r.c.company, Domain: domain, VerifiedAtMs: 1}, nil
}

// identifierCallsAttaching attaches whatever was proved to an account that the company made.
type identifierCallsAttaching struct {
	account.Attaching
	c    *identifierCalls
	rows *store.AttachedLogins
}

func (a identifierCallsAttaching) Attach(ctx context.Context, userID, proofID string) (identity.AttachedLogin, error) {
	proven, err := a.c.proofs.Take(ctx, proofID)
	if err != nil {
		return identity.AttachedLogin{}, err
	}
	login := identity.AttachedLogin{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: a.c.company, UserID: userID,
		Kind: proven.Names[0].Kind, Value: proven.Names[0].Value, AddedAtMs: adminCallsNowMs, LastUsedAtMs: adminCallsNowMs,
	}
	_, err = a.rows.Insert(ctx, login)
	return login, err
}

func (a identifierCallsAttaching) Of(ctx context.Context, userIDs ...string) ([]identity.AttachedLogin, error) {
	project := identity.ProjectOf(ctx)
	return a.rows.OfAccounts(ctx, project.ID, userIDs, adminCallsNowMs-int64(project.Ways.AttachedUnusedDays)*profileCallsDay)
}

func (a identifierCallsAttaching) Remove(ctx context.Context, tenantID, userID, id, _ string) error {
	_, err := a.rows.DeleteOne(ctx, identity.ProjectOf(ctx).ID, tenantID, userID, id)
	return err
}

// identifierCallsGoogle is an account at a provider that names an address of its holder's.
func identifierCallsGoogle(subject, address string) identity.Identifier {
	name := profileCallsEmail(address)
	name.Kind, name.Source, name.Value = identity.KindProvider, "google", subject
	return name
}

// identifierCallsAt is a time as an answer has it.
func identifierCallsAt(ms int64) *timestamppb.Timestamp { return timestamppb.New(time.UnixMilli(ms)) }

func TestAddIdentifierCall(t *testing.T) {
	t.Parallel()
	const (
		signIn   = identitypb.IdentifierUse_IDENTIFIER_USE_SIGN_IN
		recovery = identitypb.IdentifierUse_IDENTIFIER_USE_RECOVERY
	)
	for name, tt := range map[string]struct {
		proves identity.Identifier
		ask    *identitypb.AddIdentifierRequest
		want   *identitypb.Identifier
	}{
		"an address, and nothing said of it": {
			proves: profileCallsEmail("alice@home.example"),
			ask:    &identitypb.AddIdentifierRequest{},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Value: "alice@home.example", Use: signIn,
			},
		},
		"an address, as the main one": {
			proves: profileCallsEmail("alice@home.example"),
			ask:    &identitypb.AddIdentifierRequest{Use: signIn, Main: true},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Value: "alice@home.example", Use: signIn, Main: true,
			},
		},
		"a number for recovery": {
			proves: profileCallsName(identity.KindPhone, "+15550101"),
			ask:    &identitypb.AddIdentifierRequest{Use: recovery},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_PHONE, Value: "+15550101", Use: recovery,
			},
		},
		"an account at a provider": {
			proves: identifierCallsGoogle("10769", "alice@home.example"),
			ask:    &identitypb.AddIdentifierRequest{},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, Value: "alice@home.example", Provider: "google",
				Use: signIn,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, ctx := newIdentifierCalls(t)
			alice := c.rows.person(ctx, t, identity.User{}, profileCallsEmail("alice@example.com"))
			call := c.by(ctx, t, alice)
			tt.ask.ProofId = c.proofs.made(alice, tt.proves)
			answer, err := c.AddIdentifier(call, connect.NewRequest(tt.ask))
			require.NoError(t, err)
			got := answer.Msg.GetIdentifier()
			require.NotEmpty(t, got.GetId())
			tt.want.Id = got.GetId()
			tt.want.AddedAt, tt.want.LastUsedAt = identifierCallsAt(adminCallsNowMs), identifierCallsAt(adminCallsNowMs)
			callsSame(t, tt.want, got)
			c.inList(call, t, got)
			assert.Len(t, c.ids(call, t), 2)
			assert.False(t, c.proofs.open(tt.ask.GetProofId()))
		})
	}

	t.Run("in the place of another", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		alice := c.rows.person(ctx, t, identity.User{}, profileCallsEmail("alice@example.com"))
		call := c.by(ctx, t, alice)
		before := c.ids(call, t)
		require.Len(t, before, 1)
		answer, err := c.AddIdentifier(call, connect.NewRequest(&identitypb.AddIdentifierRequest{
			ProofId: c.proofs.made(alice, profileCallsEmail("alice@home.example")), ReplacesIdentifierId: before[0],
		}))
		require.NoError(t, err)
		got := answer.Msg.GetIdentifier()
		assert.True(t, got.GetMain(), "as the one it replaces was")
		assert.Equal(t, []string{got.GetId()}, c.ids(call, t))
		c.inList(call, t, got)
	})

	t.Run("to an account a company made", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		acme := c.acme(ctx, t)
		bob, _ := c.madeHuman(ctx, t, "bob@acme.example")
		call := c.by(ctx, t, bob)
		answer, err := c.AddIdentifier(call, connect.NewRequest(&identitypb.AddIdentifierRequest{
			ProofId: c.proofs.made(bob, profileCallsName(identity.KindPhone, "+15550101")),
		}))
		require.NoError(t, err)
		got := answer.Msg.GetIdentifier()
		callsSame(t, &identitypb.Identifier{
			Id: got.GetId(), Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_PHONE, Value: "+15550101", Use: signIn,
			AddedAt: identifierCallsAt(adminCallsNowMs), LastUsedAt: identifierCallsAt(adminCallsNowMs), Attached: true,
			UnderTenantId: acme, StopsAt: identifierCallsAt(adminCallsNowMs + 90*profileCallsDay),
		}, got)
		c.inList(call, t, got)
	})

	t.Run("one that somebody else has", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		c.rows.person(ctx, t, identity.User{}, profileCallsEmail("alice@example.com"))
		bob := c.rows.person(ctx, t, identity.User{}, profileCallsEmail("bob@example.com"))
		call := c.by(ctx, t, bob)
		proof := c.proofs.made(bob, profileCallsEmail("alice@example.com"))
		_, err := c.AddIdentifier(call, connect.NewRequest(&identitypb.AddIdentifierRequest{ProofId: proof}))
		authenticatorCallsRefused(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld)
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		callsSame(t, &identitypb.IdentifierHeldDetails{ProofId: proof}, refused.Detail)
		assert.True(t, c.proofs.open(proof), "it is good for a merge still")
		assert.Len(t, c.ids(call, t), 1)
	})

	t.Run("for something nobody knows", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		alice := c.rows.person(ctx, t, identity.User{}, profileCallsEmail("alice@example.com"))
		proof := c.proofs.made(alice, profileCallsEmail("alice@home.example"))
		_, err := c.AddIdentifier(c.by(ctx, t, alice), connect.NewRequest(&identitypb.AddIdentifierRequest{ProofId: proof, Use: 99}))
		authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid)
		assert.True(t, c.proofs.open(proof))
	})
}

func TestListIdentifiersCall(t *testing.T) {
	t.Parallel()
	const signIn = identitypb.IdentifierUse_IDENTIFIER_USE_SIGN_IN

	t.Run("an address, a number and an account at a provider", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		acme := c.acme(ctx, t)
		address, number := profileCallsEmail("alice@acme.example"), profileCallsName(identity.KindPhone, "+15550101")
		google := identifierCallsGoogle("10769", "alice@example.com")
		address.AddedAtMs, number.AddedAtMs, google.AddedAtMs = 3000, 1000, 2000
		number.LastUsedAtMs, number.Findable = 5000, true
		alice := c.rows.person(ctx, t, identity.User{}, address, number, google)
		callsSame(t, &identitypb.ListIdentifiersResponse{Identifiers: []*identitypb.Identifier{
			{
				Id: address.ID, Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Value: "alice@acme.example", Use: signIn,
				Main: true, TenantId: acme, TenantName: "Acme", AddedAt: identifierCallsAt(3000),
			},
			{
				Id: number.ID, Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_PHONE, Value: "+15550101", Use: signIn,
				AddedAt: identifierCallsAt(1000), LastUsedAt: identifierCallsAt(5000), Findable: true,
			},
			{
				Id: google.ID, Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, Value: "alice@example.com",
				Provider: "google", Use: signIn, AddedAt: identifierCallsAt(2000),
			},
		}}, c.listed(c.by(ctx, t, alice), t))
	})

	t.Run("one a company took back", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		acme := c.acme(ctx, t)
		work, home := profileCallsEmail("alice@acme.example"), profileCallsEmail("alice@example.com")
		alice := c.rows.person(ctx, t, identity.User{}, home, work)
		_, err := store.NewIdentifiers(c.db).End(ctx, []string{work.ID}, "address", acme, 7000)
		require.NoError(t, err)
		listed := c.listed(c.by(ctx, t, alice), t).GetIdentifiers()
		require.Len(t, listed, 2)
		assert.Equal(t, home.ID, listed[0].GetId())
		assert.Nil(t, listed[0].GetTakenBackAt())
		callsSame(t, &identitypb.Identifier{
			Id: work.ID, Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Value: "alice@acme.example", Use: signIn,
			TenantId: acme, TenantName: "Acme", AddedAt: identifierCallsAt(1), TakenBackAt: identifierCallsAt(7000),
		}, listed[1])
	})

	t.Run("a login attached to an account a company made, with the day it stops", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		acme := c.acme(ctx, t)
		bob, given := c.madeHuman(ctx, t, "bob@acme.example")
		used := adminCallsNowMs - 10*profileCallsDay
		login := c.attaches(ctx, t, bob, "+15550101", used)
		c.attaches(ctx, t, bob, "+15550102", adminCallsNowMs-91*profileCallsDay)
		listed := c.listed(c.by(ctx, t, bob), t).GetIdentifiers()
		require.Len(t, listed, 2, "one that was not used for so long is none any more")
		assert.Equal(t, given, listed[0].GetId())
		assert.False(t, listed[0].GetAttached())
		callsSame(t, &identitypb.Identifier{
			Id: login, Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_PHONE, Value: "+15550101", Use: signIn,
			AddedAt: identifierCallsAt(1000), LastUsedAt: identifierCallsAt(used), Attached: true, UnderTenantId: acme,
			StopsAt: identifierCallsAt(used + 90*profileCallsDay),
		}, listed[1])
	})

	t.Run("an account that was got back", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		spare := profileCallsEmail("alice@home.example")
		spare.Use = identity.ForRecovery
		alice := c.rows.person(ctx, t, identity.User{}, profileCallsEmail("alice@example.com"), spare)
		_, err := c.accounts.Recovered(ctx, spare.ID)
		require.NoError(t, err)
		listed := c.listed(c.by(ctx, t, alice), t)
		callsSame(t, identifierCallsAt(adminCallsNowMs+7*profileCallsDay), listed.GetRecoveryHoldUntil())
		require.Len(t, listed.GetIdentifiers(), 2)
		assert.Equal(t, identitypb.IdentifierUse_IDENTIFIER_USE_RECOVERY, listed.GetIdentifiers()[1].GetUse())
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		alice := c.rows.person(ctx, t, identity.User{IsAnonymous: true})
		callsSame(t, &identitypb.ListIdentifiersResponse{}, c.listed(c.by(ctx, t, alice), t))
	})

	t.Run("of no account", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		call := identity.WithCaller(ctx, identity.Caller{UserID: "nobody"})
		_, err := c.ListIdentifiers(call, connect.NewRequest(&identitypb.ListIdentifiersRequest{}))
		authenticatorCallsRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

// change makes one change, and returns the identifier as the answer has it, which is as the list has it.
func (c *identifierCalls) change(
	call context.Context, t *testing.T, ask *identitypb.UpdateIdentifierRequest,
) *identitypb.Identifier {
	t.Helper()
	answer, err := c.UpdateIdentifier(call, connect.NewRequest(ask))
	require.NoError(t, err)
	got := answer.Msg.GetIdentifier()
	assert.Equal(t, ask.GetIdentifierId(), got.GetId())
	c.inList(call, t, got)
	return got
}

func TestUpdateIdentifierCall(t *testing.T) {
	t.Parallel()

	t.Run("the main one", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		first, second := profileCallsEmail("alice@example.com"), profileCallsEmail("alice@home.example")
		call := c.by(ctx, t, c.rows.person(ctx, t, identity.User{}, first, second))
		assert.True(t, c.change(call, t, &identitypb.UpdateIdentifierRequest{IdentifierId: second.ID, Main: new(true)}).GetMain())
		assert.Equal(t, []string{second.ID, first.ID}, c.ids(call, t), "the main one comes first")
		assert.False(t, c.listed(call, t).GetIdentifiers()[1].GetMain())
	})

	t.Run("what it is for", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		spare := profileCallsEmail("alice@home.example")
		call := c.by(ctx, t, c.rows.person(ctx, t, identity.User{}, profileCallsEmail("alice@example.com"), spare))
		for _, use := range []identitypb.IdentifierUse{
			identitypb.IdentifierUse_IDENTIFIER_USE_RECOVERY, identitypb.IdentifierUse_IDENTIFIER_USE_SIGN_IN,
		} {
			assert.Equal(t, use, c.change(call, t, &identitypb.UpdateIdentifierRequest{IdentifierId: spare.ID, Use: &use}).GetUse())
		}
	})

	t.Run("whether people are found by it", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		number := profileCallsName(identity.KindPhone, "+15550101")
		call := c.by(ctx, t, c.rows.person(ctx, t, identity.User{}, profileCallsEmail("alice@example.com"), number))
		ask := func(change func(*identitypb.UpdateIdentifierRequest)) *identitypb.Identifier {
			msg := &identitypb.UpdateIdentifierRequest{IdentifierId: number.ID}
			change(msg)
			return c.change(call, t, msg)
		}
		assert.True(t, ask(func(m *identitypb.UpdateIdentifierRequest) { m.Findable = new(true) }).GetFindable())
		after := ask(func(m *identitypb.UpdateIdentifierRequest) { m.Main = new(true) })
		assert.True(t, after.GetMain())
		assert.True(t, after.GetFindable(), "it was not said, so it stays")
		after = ask(func(m *identitypb.UpdateIdentifierRequest) { m.Findable = new(false) })
		assert.False(t, after.GetFindable())
		assert.True(t, after.GetMain())
	})

	t.Run("one a company offers", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		acme := c.acme(ctx, t)
		offered := profileCallsEmail("alice@acme.example")
		offered.State, offered.ProvedAtMs, offered.OfferedByTenantID = identity.IdentifierOffered, 0, acme
		call := c.by(ctx, t, c.rows.person(ctx, t, identity.User{}, profileCallsEmail("alice@example.com"), offered))
		assert.True(t, c.listed(call, t).GetIdentifiers()[1].GetOffered())
		taken := c.change(call, t, &identitypb.UpdateIdentifierRequest{IdentifierId: offered.ID, Accept: new(true)})
		assert.False(t, taken.GetOffered())
		assert.Equal(t, acme, taken.GetTenantId())
		assert.Equal(t, "Acme", taken.GetTenantName())
	})

	t.Run("asking a company to let the account go by it", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		acme := c.acme(ctx, t)
		number := profileCallsName(identity.KindPhone, "+15550101")
		alice := c.rows.person(ctx, t, identity.User{}, profileCallsEmail("alice@acme.example"), number)
		c.countsAs(ctx, t, acme, alice, number.ID)
		call := c.by(ctx, t, alice, number.ID)
		for _, asks := range []bool{true, false} {
			got := c.change(call, t, &identitypb.UpdateIdentifierRequest{IdentifierId: number.ID, AskRelease: &asks})
			assert.Equal(t, asks, got.GetReleaseAsked())
			assert.Equal(t, acme, got.GetUnderTenantId())
		}
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		c, ctx := newIdentifierCalls(t)
		first := profileCallsEmail("alice@example.com")
		call := c.by(ctx, t, c.rows.person(ctx, t, identity.User{}, first, profileCallsEmail("alice@home.example")))
		before := c.listed(call, t)
		for name, ask := range map[string]*identitypb.UpdateIdentifierRequest{
			"nothing asked":              {},
			"no longer the main one":     {Main: new(false)},
			"for something nobody knows": {Use: new(identitypb.IdentifierUse(99))},
			"declined":                   {Accept: new(false)},
			"two things at once":         {Main: new(true), AskRelease: new(true)},
		} {
			ask.IdentifierId = first.ID
			_, err := c.UpdateIdentifier(call, connect.NewRequest(ask))
			t.Log(name)
			authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid)
		}
		callsSame(t, before, c.listed(call, t))
	})
}

func TestRemoveIdentifierCall(t *testing.T) {
	t.Parallel()
	c, ctx := newIdentifierCalls(t)
	remove := func(call context.Context, id string) error {
		_, err := c.RemoveIdentifier(call, connect.NewRequest(&identitypb.RemoveIdentifierRequest{IdentifierId: id}))
		return err
	}
	first, second := profileCallsEmail("alice@example.com"), profileCallsEmail("alice@home.example")
	ofBob := profileCallsEmail("bob@example.com")
	alice := c.by(ctx, t, c.rows.person(ctx, t, identity.User{}, first, second))
	bob := c.by(ctx, t, c.rows.person(ctx, t, identity.User{}, ofBob, profileCallsEmail("bob@home.example")))

	authenticatorCallsRefused(t, remove(alice, ofBob.ID), connect.CodeNotFound, refusal.IdentifierUnknown)
	assert.Contains(t, c.ids(bob, t), ofBob.ID)

	require.NoError(t, remove(alice, first.ID))
	assert.Equal(t, []string{second.ID}, c.ids(alice, t))
	require.NoError(t, remove(alice, first.ID), "the same call again")

	authenticatorCallsRefused(t, remove(alice, second.ID), connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
	assert.Equal(t, []string{second.ID}, c.ids(alice, t))

	c.acme(ctx, t)
	carolID, given := c.madeHuman(ctx, t, "carol@acme.example")
	login := c.attaches(ctx, t, carolID, "+15550101", adminCallsNowMs)
	carol := c.by(ctx, t, carolID)
	require.NoError(t, remove(carol, login), "one that is attached to an account a company made")
	assert.Equal(t, []string{given}, c.ids(carol, t))
}
