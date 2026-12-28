package connect

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/tenant"
	"github.com/elloloop/identity/pkg/emailaddr"
)

const (
	tenantCallsNow = int64(1_800_000_000_000)
	tenantCallsDay = int64(24 * 60 * 60 * 1000)
	// tenantCallsLongAgo is when the companies of these tests were made and their domains verified.
	tenantCallsLongAgo = tenantCallsNow - 30*tenantCallsDay
)

// tenantCallsBench is the calls about companies over the real service, tables and writer of the audit list. Of the
// other areas it has small parts beside it, each no bigger than what a company asks of it.
type tenantCallsBench struct {
	tenantCalls
	db      *store.DB
	people  *tenantCallsPeople
	records tenantCallsRecords
	limits  tenant.Limits
	// own are the sessions that have their holder's own space open.
	own map[string]bool
}

func newTenantCalls(t *testing.T) *tenantCallsBench {
	t.Helper()
	db, _ := storetest.New(t)
	meters, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	clock := &atomic.Int64{}
	clock.Store(tenantCallsNow)
	now, places, domains := clock.Load, store.NewMemberships(db), store.NewDomains(db)
	b := &tenantCallsBench{
		db: db, records: tenantCallsRecords{}, own: map[string]bool{},
		limits: tenant.Limits{
			MadeMost: 2, MadeWindowMs: tenantCallsDay, AttemptsMost: 100, AttemptsWindowMs: tenantCallsDay, LookupMs: 60_000,
		},
		people: &tenantCallsPeople{db: db, users: store.NewUsers(db), names: store.NewIdentifiers(db), domains: domains},
	}
	events := tenantCallsEvents{event.New(event.Deps{
		DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
		Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Teller: tenantCallsTeller{},
		Meters: meters, Now: now, Log: zap.NewNop(),
	})}
	doors := tenantCallsDoors{rows: store.NewVisitors(db), own: b.own}
	b.tenants = tenant.New(tenant.Deps{
		DB: db, Tenants: store.NewTenants(db), Rules: store.NewTenantRules(db), Domains: domains,
		Attempts: store.NewDomainAttempts(db), Addresses: store.NewTenantAddresses(db), Audit: store.NewTenantAudit(db),
		Groups: store.NewGroups(db), AppLines: store.NewAppLines(db), Places: places,
		Invitations: store.NewTenantInvitations(db),
		Projects:    tenantCallsProjects{}, Accounts: tenantCallsAccounts{names: store.NewIdentifiers(db)},
		Sessions: doors, Visitors: doors,
		Members: tenantCallsMembers{db: db, places: places}, Leaving: tenantCallsLeaving{db: db},
		NonHumans: tenantCallsNonHumans{}, Passes: tenantCallsPasses{}, Apps: tenantCallsApps{},
		Connections: tenantCallsConnections{rows: store.NewSignInConnections(db)},
		Events:      events, Teller: tenantCallsTeller{}, Guardians: tenantCallsGuardians{},
		Attached: tenantCallsAttached{logins: store.NewAttachedLogins(db)}, People: b.people, Waiting: tenantCallsWaiting{},
		Roles: tenantCallsRoles{
			db: db, places: places, people: b.people, events: events,
			leaves: func(ctx context.Context, tenantID, userID string) error {
				return b.tenants.Leaves(ctx, tenantID, userID)
			},
		},
		Passwords: tenantCallsPasswords{}, Names: tenantCallsNames{},
		PublicMail: tenantCallsPublicMail{}, Records: b.records, Providers: tenantCallsProviders{},
		AdminRoles: tenantCallsAdminRoles{}, RepairsOnly: gate.RepairsOnly,
		Limits: func(context.Context) (tenant.Limits, error) { return b.limits, nil },
		Now:    now, Log: zap.NewNop(),
	})
	return b
}

// project returns ctx for a project that has nothing yet, with its settings changed by change. People make companies in
// it, their admins may change every field of a rule, and a domain that more than two outside it use waits for staff.
func (b *tenantCallsBench) project(t *testing.T, change ...func(*identity.ProjectWays)) context.Context {
	t.Helper()
	ctx := storetest.Project(t, b.db)
	project := identity.ProjectOf(ctx)
	project.Ways = identity.ProjectWays{
		Allowed: []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
			identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
		},
		CompanySignIn: true, AppPasswords: true, MaxEmails: 5, MaxPhones: 1, MaxProviders: 1,
		NonHumanKeyMaxAgeSeconds: 90 * 24 * 3600, RuleTriesADay: 100, AttachedUnusedDays: 90,
		AdminsMayChange: settings.RuleNames(), Companies: "people", DomainsVerifiedBy: "companies",
		DomainAddressesBeforeStaff: 2, Times: identity.Times{RecentSeconds: 900, TenantTokenSeconds: 300},
	}
	for _, by := range change {
		by(&project.Ways)
	}
	return identity.WithProject(ctx, project)
}

// tenantCallsHuman is an account with one address and a session.
type tenantCallsHuman struct {
	id, sid string
	address identity.Identifier
}

// tenantCallsBy returns ctx for the calls of somebody from their session, and tenantCallsStaff for those of one of the
// project's staff, who say why.
func tenantCallsBy(ctx context.Context, who tenantCallsHuman) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		Procedure: "a call", UserID: who.id, SID: who.sid, ProjectID: identity.ProjectOf(ctx).ID,
		Claims: identity.Claims{Kind: identity.ClaimPerson}, Network: "192.0.2.1",
	})
}

func tenantCallsStaff(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		Procedure: "a call", UserID: "staff", Staff: true, ProjectID: identity.ProjectOf(ctx).ID, Reason: "they called us",
	})
}

// tenantCallsUnexplained is tenantCallsStaff without a reason.
func tenantCallsUnexplained(ctx context.Context) context.Context {
	caller := identity.CallerOf(tenantCallsStaff(ctx))
	caller.Reason = ""
	return identity.WithCaller(ctx, caller)
}

// company adds a company that somebody claimed, changed by change, and returns its id.
func (b *tenantCallsBench) company(ctx context.Context, t *testing.T, name string, change ...func(*identity.Tenant)) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	row := identity.Tenant{
		ID: projectID + "-" + name, ProjectID: projectID, Name: name, Status: "claimed",
		CreatedAtMs: tenantCallsLongAgo, UpdatedAtMs: tenantCallsLongAgo,
	}
	for _, by := range change {
		by(&row)
	}
	require.NoError(t, store.NewTenants(b.db).Add(ctx, row))
	return row.ID
}

func tenantCallsStatus(status string) func(*identity.Tenant) {
	return func(row *identity.Tenant) { row.Status = status }
}

// domain gives a company a domain that it verified long ago, changed by change, and returns its id.
func (b *tenantCallsBench) domain(ctx context.Context, t *testing.T, tenantID, name string, change ...func(*identity.Domain)) string {
	t.Helper()
	row := identity.Domain{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: name,
		VerificationMethod: "dns_txt", Status: "verified", VerifiedAtMs: tenantCallsLongAgo,
		CreatedAtMs: tenantCallsLongAgo, UpdatedAtMs: tenantCallsLongAgo,
	}
	for _, by := range change {
		by(&row)
	}
	added, err := store.NewDomains(b.db).Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "the company has %s already", name)
	return row.ID
}

// human adds an account with a session and one proved address.
func (b *tenantCallsBench) human(ctx context.Context, t *testing.T, name, address string) tenantCallsHuman {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	who := tenantCallsHuman{id: projectID + "-" + name, sid: projectID + "-" + name + "-session"}
	_, err := b.db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, 'active', 1, 1)`, who.id, projectID, name)
	require.NoError(t, err)
	require.NoError(t, store.NewSessions(b.db).Insert(ctx, store.SessionRow{
		ID: who.sid, ProjectID: projectID, SID: who.sid, UserID: who.id, CreatedAtMs: tenantCallsNow - tenantCallsDay,
	}))
	who.address = b.address(ctx, t, who, address)
	return who
}

// address gives an account an address that it proved yesterday and signs in with.
func (b *tenantCallsBench) address(ctx context.Context, t *testing.T, who tenantCallsHuman, address string) identity.Identifier {
	t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: who.id, Kind: identity.KindEmail,
		Value: address, Address: address, Domain: domain, Use: identity.ForSignIn, State: identity.IdentifierActive,
		AddedAtMs: tenantCallsNow - tenantCallsDay, ProvedAtMs: tenantCallsNow - tenantCallsDay,
	}
	added, err := store.NewIdentifiers(b.db).Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "somebody has %s already", address)
	return row
}

// proves writes that somebody proved an address of theirs in their session a second ago, by a code.
func (b *tenantCallsBench) proves(ctx context.Context, t *testing.T, who tenantCallsHuman, address identity.Identifier) {
	t.Helper()
	require.NoError(t, store.NewSessionProofs(b.db).Insert(ctx, []identity.SessionProof{{
		ProjectID: identity.ProjectOf(ctx).ID, SID: who.sid, AttemptID: identity.NewID(), IdentifierID: address.ID,
		Way: identity.WayEmailCode, ProvedAtMs: tenantCallsNow - 1000,
	}}))
}

// passkey gives an account a passkey, which proved says was used in their session a second ago.
func (b *tenantCallsBench) passkey(ctx context.Context, t *testing.T, who tenantCallsHuman, proved bool) {
	t.Helper()
	projectID, credentialID := identity.ProjectOf(ctx).ID, who.id+"-key"
	added, err := store.NewPasskeys(b.db).Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: projectID, CredentialID: credentialID, UserID: who.id, PublicKey: "key", CreatedAtMs: 1,
	})
	require.NoError(t, err)
	require.True(t, added)
	if !proved {
		return
	}
	require.NoError(t, store.NewSessionProofs(b.db).Insert(ctx, []identity.SessionProof{{
		ProjectID: projectID, SID: who.sid, AttemptID: identity.NewID(), CredentialID: credentialID,
		Way: identity.WayPasskey, TwoSteps: true, ProvedAtMs: tenantCallsNow - 1000,
	}}))
}

// joins gives somebody a place that hangs on their address.
func (b *tenantCallsBench) joins(ctx context.Context, t *testing.T, tenantID string, who tenantCallsHuman, role string) {
	t.Helper()
	added, err := store.NewMemberships(b.db).Insert(ctx, identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: who.id,
		IdentifierID: who.address.ID, Source: identity.ByAdding, Role: role, Status: identity.PlaceActive,
		CreatedAtMs: 1, UpdatedAtMs: 1,
	})
	require.NoError(t, err)
	require.True(t, added, "they have a place in the company already")
}

// belongs adds somebody with this address and a place in a company.
func (b *tenantCallsBench) belongs(ctx context.Context, t *testing.T, tenantID, name, address, role string) tenantCallsHuman {
	t.Helper()
	who := b.human(ctx, t, name, address)
	b.joins(ctx, t, tenantID, who, role)
	return who
}

// acme adds a company with one domain, and alice, who owns it and proved their address in this session. It returns ctx
// for their calls.
func (b *tenantCallsBench) acme(ctx context.Context, t *testing.T) (byAlice context.Context, tenantID string, alice tenantCallsHuman) {
	t.Helper()
	tenantID = b.company(ctx, t, "acme")
	b.domain(ctx, t, tenantID, "acme.example")
	alice = b.belongs(ctx, t, tenantID, "alice", "alice@acme.example", identity.RoleOwner)
	b.proves(ctx, t, alice, alice.address)
	return tenantCallsBy(ctx, alice), tenantID, alice
}

// asks is a request to save the rule a company has now, as somebody sends it who has just read it, changed by change.
func (b *tenantCallsBench) asks(ctx context.Context, t *testing.T, tenantID string, change func(*identitypb.SetTenantRuleRequest)) *connect.Request[identitypb.SetTenantRuleRequest] {
	t.Helper()
	shown, err := b.GetTenantRule(ctx, connect.NewRequest(&identitypb.GetTenantRuleRequest{TenantId: tenantID}))
	require.NoError(t, err)
	rule := shown.Msg.GetRule()
	asked := &identitypb.SetTenantRuleRequest{TenantId: tenantID, Rule: rule, ExpectedVersion: rule.GetVersion()}
	change(asked)
	return connect.NewRequest(asked)
}

// tenantCallsTwoSteps changes a rule so that everybody proves two steps.
func tenantCallsTwoSteps(m *identitypb.SetTenantRuleRequest) {
	m.Rule.Members.TwoSteps, m.Rule.Guests.TwoSteps = true, true
}

// tenantCallsSays checks a refusal as the caller reads it: its code and reason, and its detail, or none where that is
// nil.
func tenantCallsSays(t *testing.T, err error, code connect.Code, reason refusal.Reason, detail proto.Message) {
	t.Helper()
	refused := tenantCallsRefused(t, err, code, reason)
	answer, err := refusedError(&refused, nil)
	require.NoError(t, err)
	if detail == nil {
		assert.Empty(t, answer.Details())
		return
	}
	require.Len(t, answer.Details(), 1)
	said, err := answer.Details()[0].Value()
	require.NoError(t, err)
	callsSame(t, detail, said)
}

// tenantCallsEvents is the real writer of the audit list, and tells no product of anything.
type tenantCallsEvents struct{ *event.Service }

func (tenantCallsEvents) Write(context.Context, ...identity.Event) error { return nil }

type tenantCallsTeller struct{ identity.Teller }

func (tenantCallsTeller) Tell(context.Context, string, identity.Told) error { return nil }

type tenantCallsProjects struct{ identity.Projects }

func (tenantCallsProjects) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

// tenantCallsAccounts says who holds a name.
type tenantCallsAccounts struct {
	identity.Accounts
	names *store.Identifiers
}

func (a tenantCallsAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	held, err := a.names.Holders(ctx, []identity.Name{n}, false)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	return &held[0], nil
}

type tenantCallsNonHumans struct{ identity.NonHumans }

func (tenantCallsNonHumans) TenantSuspended(context.Context, string) error { return nil }

type tenantCallsPasses struct{ identity.AppPasswords }

func (tenantCallsPasses) EndIn(context.Context, string) (int, error) { return 0, nil }

type tenantCallsApps struct{ identity.Apps }

func (tenantCallsApps) End(context.Context, identity.Which, string) (int, error) { return 0, nil }

func (tenantCallsApps) Recheck(context.Context, string, string, string) (int, error) { return 0, nil }

type tenantCallsGuardians struct{ identity.Guardians }

func (tenantCallsGuardians) Managed(context.Context, string) (bool, error) { return false, nil }

type tenantCallsPasswords struct{}

func (tenantCallsPasswords) MinLength(context.Context) (int32, error) { return 8, nil }

type tenantCallsNames struct{}

func (tenantCallsNames) CheckTyped(string, string, int, bool) error { return nil }

type tenantCallsPublicMail struct{}

func (tenantCallsPublicMail) IsPublicEmailDomain(domain string) bool { return domain == "mail.example" }

type tenantCallsProviders struct{}

func (tenantCallsProviders) Offered(context.Context) ([]string, error) {
	return []string{"google"}, nil
}

type tenantCallsAdminRoles struct{}

func (tenantCallsAdminRoles) NonHumans(context.Context) (bool, error) { return false, nil }

// tenantCallsRecords are the records that are published, by the name they are published under.
type tenantCallsRecords map[string][]string

func (r tenantCallsRecords) LookupTXT(_ context.Context, name string) ([]string, error) {
	published, there := r[name]
	if !there {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return published, nil
}

type tenantCallsConnections struct {
	identity.Connections
	rows *store.SignInConnections
}

func (c tenantCallsConnections) Of(ctx context.Context, tenantID string) ([]identity.SignInConnection, error) {
	return c.rows.Of(ctx, tenantID)
}

func (tenantCallsConnections) Dropped(context.Context, string, string) error { return nil }

type tenantCallsAttached struct {
	tenant.Attached
	logins *store.AttachedLogins
}

func (a tenantCallsAttached) Count(ctx context.Context, which identity.Dropped) (int, error) {
	return a.logins.Count(ctx, which, 0)
}

func (a tenantCallsAttached) Drop(ctx context.Context, which identity.Dropped) (int, error) {
	gone, err := a.logins.Delete(ctx, which, 0)
	return len(gone), err
}

func (a tenantCallsAttached) Of(ctx context.Context, userIDs ...string) ([]identity.AttachedLogin, error) {
	return a.logins.OfAccounts(ctx, identity.ProjectOf(ctx).ID, userIDs, 0)
}

// tenantCallsDoors reads who stands at a company's door from the real rows, fills in what no table holds, and lets in
// whoever the real door would.
type tenantCallsDoors struct {
	identity.Sessions
	rows *store.Visitors
	own  map[string]bool
}

func (d tenantCallsDoors) whole(ctx context.Context, rows ...store.Visiting) ([]identity.Visitor, error) {
	ways, visitors := identity.ProjectOf(ctx).Ways, make([]identity.Visitor, 0, len(rows))
	for _, v := range rows {
		v.Project, v.Network, v.NowMs, v.Kind = ways, identity.CallerOf(ctx).Network, tenantCallsNow, identity.ClaimPerson
		if v.Account.Kind == identity.UserKindNonHuman {
			v.Kind = identity.ClaimNonHuman
		}
		var err error
		if v.Tenant.ID != "" && v.Rule.Version == 0 {
			if v.Rule, err = door.Default(ways, v.Tenant.ID); err != nil {
				return nil, err
			}
		}
		controllers := make(map[string]identity.TenantRule, len(v.ControllerRules))
		for tenantID, rule := range v.ControllerRules {
			if rule.Version == 0 {
				if rule, err = door.Default(ways, tenantID); err != nil {
					return nil, err
				}
			}
			controllers[tenantID] = rule
		}
		v.ControllerRules = controllers
		visitors = append(visitors, v.Visitor)
	}
	return visitors, nil
}

func (d tenantCallsDoors) OfTenant(ctx context.Context, tenantID string, on []identity.SignInConnection) ([]identity.Visitor, error) {
	rows, err := d.rows.InTenant(ctx, tenantID, "", 1000)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		v := &rows[i]
		connections := map[string]string{}
		maps.Copy(connections, v.Connections)
		for _, name := range v.Identifiers {
			if v.ControlledBy[name.ID] != tenantID {
				continue
			}
			delete(connections, name.ID)
			for _, connection := range on {
				if connection.DomainID == "" || connection.DomainID == v.DomainIDs[name.ID] {
					connections[name.ID] = connection.ID
				}
			}
		}
		v.Connections = connections
	}
	return d.whole(ctx, rows...)
}

func (d tenantCallsDoors) OfPlaces(ctx context.Context, membershipIDs ...string) ([]identity.Visitor, error) {
	rows, err := d.rows.AtPlaces(ctx, membershipIDs)
	if err != nil {
		return nil, err
	}
	return d.whole(ctx, rows...)
}

func (d tenantCallsDoors) OfSession(ctx context.Context, sid, tenantID string) (*identity.Visitor, error) {
	row, err := d.rows.At(ctx, sid, tenantID)
	if err != nil || row == nil || row.Membership.ID == "" {
		return nil, err
	}
	visitors, err := d.whole(ctx, *row)
	if err != nil {
		return nil, err
	}
	return &visitors[0], nil
}

func (d tenantCallsDoors) Visitor(ctx context.Context, sid, tenantID, network string) (identity.Visitor, error) {
	row, err := d.rows.At(ctx, sid, tenantID)
	if err != nil {
		return identity.Visitor{}, err
	}
	if row == nil {
		return identity.Visitor{}, errors.New("there is no such session")
	}
	visitors, err := d.whole(ctx, *row)
	if err != nil {
		return identity.Visitor{}, err
	}
	visitors[0].Network = network
	return visitors[0], nil
}

func (d tenantCallsDoors) Enter(ctx context.Context, sid, tenantID string) (identity.Token, error) {
	v, err := d.Visitor(ctx, sid, tenantID, identity.CallerOf(ctx).Network)
	if err != nil {
		return identity.Token{}, err
	}
	if v.Membership.Status != identity.PlaceActive {
		return identity.Token{}, identity.Refuse(connect.CodePermissionDenied, refusal.TenantNotMember, "they have no place there")
	}
	if missing := door.New().Company(v); len(missing) > 0 {
		return identity.Token{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.EntryMoreProof, "prove more").Until(missing)
	}
	return identity.Token{AccessToken: "token of " + sid, ExpiresIn: 300, TenantID: tenantID, Opens: identity.OpensAccount}, nil
}

func (d tenantCallsDoors) Own(_ context.Context, sid string, _ bool) (identity.Missing, error) {
	if d.own[sid] {
		return nil, nil
	}
	return identity.Missing{{{Way: identity.WayEmailCode}}}, nil
}

// tenantCallsPeople is the accounts and their addresses on the real tables. Where fault is set no account is read. A
// call that needs more of an account than is here has its tests over the whole service, in tests/ways.
type tenantCallsPeople struct {
	tenant.People
	db      *store.DB
	users   *store.Users
	names   *store.Identifiers
	domains *store.Domains
	fault   error
}

func (p *tenantCallsPeople) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	return p.users.Lock(ctx, userIDs...)
}

func (p *tenantCallsPeople) Some(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if p.fault != nil {
		return nil, p.fault
	}
	return p.users.Some(ctx, userIDs)
}

func (p *tenantCallsPeople) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	return p.names.Of(ctx, userID)
}

func (p *tenantCallsPeople) Typed(ctx context.Context, kind, typed string) (identity.Name, error) {
	address := strings.ToLower(strings.TrimSpace(typed))
	value := emailaddr.Canonicalize(address)
	mailbox, domain, is := strings.Cut(value, "@")
	if !is {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "this is no email address")
	}
	control, err := p.domains.Control(ctx, domain)
	if err != nil {
		return identity.Name{}, err
	}
	if control != nil {
		value = mailbox + "@" + control.Domain.Domain
	}
	return identity.Name{Kind: kind, Value: value, Address: address, Domain: domain}, nil
}

// Offer writes an address that nobody has. One of somebody else's is nil, and one of their own is as it was.
func (p *tenantCallsPeople) Offer(ctx context.Context, userID string, address identity.Name, o tenant.Offering) (given *identity.Identifier, changed bool, err error) {
	projectID := identity.ProjectOf(ctx).ID
	var id, holder string
	err = p.db.QueryRow(ctx, `
		SELECT id, user_id FROM identifiers WHERE project_id = $1 AND kind = $2 AND value = $3 AND state <> 'taken_back'`,
		projectID, address.Kind, address.Value).Scan(&id, &holder)
	switch {
	case err == nil && holder != userID:
		return nil, false, nil
	case err == nil:
		row, err := p.names.ByID(ctx, userID, id)
		return row, false, err
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, false, err
	}
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: projectID, UserID: userID, Kind: address.Kind, Value: address.Value,
		Address: address.Address, Domain: address.Domain, Use: identity.ForSignIn, AddedAtMs: tenantCallsNow,
		State: identity.IdentifierOffered, OfferedByTenantID: o.TenantID, OfferMovesPlace: o.MovesPlace,
	}
	if o.AtOnce {
		row.State, row.ProvedAtMs, row.OfferMovesPlace = identity.IdentifierActive, tenantCallsNow, false
	}
	added, err := p.names.Insert(ctx, row)
	if err != nil || !added {
		return nil, false, err
	}
	return &row, true, nil
}

// tenantCallsWaiting has nobody who waits for an address.
type tenantCallsWaiting struct{ identity.Waiting }

func (tenantCallsWaiting) Arrived(context.Context, string, identity.Name) error { return nil }

func (p *tenantCallsPeople) KeepAddress(ctx context.Context, address identity.Name, also []string, row identity.KeptAddress) (*identity.KeptAddress, bool, error) {
	return store.NewKeptAddresses(p.db).Keep(ctx, tenantCallsKept(row, address.Value), append([]string{address.Value}, also...))
}

func (p *tenantCallsPeople) FreeAddress(ctx context.Context, tenantID string, address identity.Name) (*identity.KeptAddress, error) {
	return store.NewKeptAddresses(p.db).Free(ctx, tenantID, address.Value)
}

func (p *tenantCallsPeople) KeepElsewhere(ctx context.Context, tenantID, from, to string, stay bool) error {
	kept := store.NewKeptAddresses(p.db)
	rows, err := kept.On(ctx, tenantID, from)
	if err != nil {
		return err
	}
	for i, row := range rows {
		rows[i] = tenantCallsKept(row, strings.TrimSuffix(row.Address, from)+to)
	}
	if !stay {
		if _, err := kept.Drop(ctx, tenantID, from); err != nil {
			return err
		}
	}
	return kept.Add(ctx, rows...)
}

func (p *tenantCallsPeople) KeepNone(ctx context.Context, tenantID, domain string) error {
	_, err := store.NewKeptAddresses(p.db).Drop(ctx, tenantID, domain)
	return err
}

func tenantCallsKept(row identity.KeptAddress, address string) identity.KeptAddress {
	_, domain, _ := strings.Cut(address, "@")
	row.Value, row.Address, row.Domain = address, address, domain
	return row
}

func (p *tenantCallsPeople) Rename(ctx context.Context, names []tenant.Renaming) (joined int, err error) {
	for _, name := range names {
		one, err := p.rename(ctx, name)
		if err != nil {
			return 0, err
		}
		if one {
			joined++
		}
	}
	return joined, nil
}

// rename gives a name another value. Where its holder has that value already the two become one, and the one that a
// place hangs on stays.
func (p *tenantCallsPeople) rename(ctx context.Context, name tenant.Renaming) (joined bool, err error) {
	projectID := identity.ProjectOf(ctx).ID
	var other, holder string
	var placed bool
	err = p.db.QueryRow(ctx, `
		SELECT other.id, other.user_id,
			EXISTS (SELECT 1 FROM tenant_memberships WHERE project_id = $1 AND identifier_id = other.id)
		FROM identifiers AS one JOIN identifiers AS other
			ON other.project_id = one.project_id AND other.kind = one.kind AND other.source = one.source
			AND other.id <> one.id AND other.value = $3 AND other.state <> 'taken_back'
		WHERE one.project_id = $1 AND one.id = $2`, projectID, name.IdentifierID, name.Value).Scan(&other, &holder, &placed)
	stays, goes := name.IdentifierID, other
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		_, err = p.db.Exec(ctx, `UPDATE identifiers SET value = $3 WHERE project_id = $1 AND id = $2`, projectID, stays, name.Value)
		return false, err
	case err != nil:
		return false, err
	case holder != name.UserID:
		return false, errors.New("another account has the value")
	case placed:
		stays, goes = goes, stays
	}
	_, err = p.db.Exec(ctx, `UPDATE tenant_memberships SET identifier_id = $2 WHERE project_id = $1 AND identifier_id = $3`,
		projectID, stays, goes)
	if err != nil {
		return false, err
	}
	if _, err = p.db.Exec(ctx, `DELETE FROM identifiers WHERE project_id = $1 AND id = $2`, projectID, goes); err != nil {
		return false, err
	}
	_, err = p.db.Exec(ctx, `UPDATE identifiers SET value = $3 WHERE project_id = $1 AND id = $2`, projectID, stays, name.Value)
	return true, err
}

// tenantCallsMembers gives and moves places in the real table.
type tenantCallsMembers struct {
	identity.Members
	db     *store.DB
	places *store.Memberships
}

func (m tenantCallsMembers) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	row := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: p.TenantID, UserID: p.UserID,
		IdentifierID: p.IdentifierID, Source: p.Source, Role: p.Role, Duties: p.Duties, Status: identity.PlaceActive,
		CreatedAtMs: tenantCallsNow, UpdatedAtMs: tenantCallsNow,
	}
	added, err := m.places.Insert(ctx, row)
	if err == nil && !added {
		err = errors.New("they have a place in the company already")
	}
	return row, err
}

func (m tenantCallsMembers) Move(ctx context.Context, tenantID, userID, identifierID string) error {
	_, err := m.db.Exec(ctx, `
		UPDATE tenant_memberships SET identifier_id = $4 WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID, identifierID)
	return err
}

func (tenantCallsMembers) Pause(context.Context, identity.Places, string) (int, error) { return 0, nil }

func (tenantCallsMembers) Restore(context.Context, identity.Places, string) (int, error) {
	return 0, nil
}

// tenantCallsLeaving takes addresses back in the real table, each name once.
type tenantCallsLeaving struct {
	identity.Leaving
	db *store.DB
}

func (l tenantCallsLeaving) Names(ctx context.Context, tenantID, reason, _ string, names ...identity.Name) (identity.Taken, error) {
	var taken identity.Taken
	for _, name := range names {
		done, err := l.db.Exec(ctx, `
			UPDATE identifiers SET state = 'taken_back', is_main = false, taken_back_at_ms = $4, taken_back_by_tenant_id = $5, taken_back_reason = $6
			WHERE project_id = $1 AND state <> 'taken_back' AND (kind = 'email' AND value = $2 OR kind = 'provider' AND address = $3)`,
			identity.ProjectOf(ctx).ID, name.Value, name.Address, tenantCallsNow, tenantID, reason)
		if err != nil {
			return identity.Taken{}, err
		}
		taken.Addresses += min(1, int(done.RowsAffected()))
	}
	return taken, nil
}

// tenantCallsRoles gives roles in the real rows as the members' part does: it keeps an owner in every company, and says
// when somebody is one no more.
type tenantCallsRoles struct {
	db     *store.DB
	places *store.Memberships
	people *tenantCallsPeople
	events identity.Events
	leaves func(ctx context.Context, tenantID, userID string) error
}

func (r tenantCallsRoles) SetRole(ctx context.Context, tenantID, userID, role string, duties []string) (identity.TenantMembership, error) {
	projectID := identity.ProjectOf(ctx).ID
	rows, err := r.places.Lock(ctx, projectID, identity.Places{TenantID: tenantID, UserID: userID})
	if err != nil {
		return identity.TenantMembership{}, err
	}
	if len(rows) == 0 {
		return identity.TenantMembership{}, identity.Refuse(connect.CodeNotFound, refusal.MemberUnknown, "nobody has this place")
	}
	row := rows[0]
	wasOwner := row.Role == identity.RoleOwner
	if wasOwner {
		owners, err := r.places.Owners(ctx, projectID, tenantID, tenantCallsNow)
		if err != nil {
			return identity.TenantMembership{}, err
		}
		if slices.Equal(owners, []string{userID}) {
			return identity.TenantMembership{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberLastOwner, "they are the last owner")
		}
	}
	row.Role, row.Duties, row.RoleGrantedBy, row.UpdatedAtMs = role, duties, identity.CallerOf(ctx).By(), tenantCallsNow
	if _, err := r.places.Update(ctx, row, row.Status); err != nil {
		return identity.TenantMembership{}, err
	}
	if wasOwner {
		if err := r.leaves(ctx, tenantID, userID); err != nil {
			return identity.TenantMembership{}, err
		}
	}
	return row, r.events.Audit(ctx, identity.AuditEvent{
		EventType: "member_changed", TenantID: tenantID, Target: userID, Success: true,
	})
}

func (r tenantCallsRoles) Member(ctx context.Context, tenantID, userID string) (store.Member, error) {
	members, err := r.places.List(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	if err != nil {
		return store.Member{}, err
	}
	if len(members) == 0 {
		return store.Member{}, identity.Refuse(connect.CodeNotFound, refusal.MemberUnknown, "nobody has this place")
	}
	return members[0], nil
}

func (r tenantCallsRoles) GuestsEnd(ctx context.Context, tenantID string, days int32) (int, error) {
	return r.places.SetGuestEnds(ctx, identity.ProjectOf(ctx).ID, tenantID, days, tenantCallsNow)
}

// AppointOwner gives a place to somebody who has none, by the first address they proved.
func (r tenantCallsRoles) AppointOwner(ctx context.Context, tenantID, userID, reason string, with func(context.Context) error,
) (owner store.Member, err error) {
	err = r.db.InTx(ctx, func(ctx context.Context) error {
		if owner, err = r.appoint(ctx, tenantID, userID, identity.RoleOwner, reason); err != nil {
			return err
		}
		return with(ctx)
	})
	return owner, err
}

func (r tenantCallsRoles) appoint(ctx context.Context, tenantID, userID, role, reason string) (store.Member, error) {
	projectID := identity.ProjectOf(ctx).ID
	accounts, err := r.people.Lock(ctx, userID)
	if err != nil {
		return store.Member{}, err
	}
	if len(accounts) == 0 {
		return store.Member{}, identity.Refuse(connect.CodeNotFound, refusal.StaffTargetUnknown, "there is no such account")
	}
	governors, err := r.places.Governors(ctx, projectID, tenantID, tenantCallsNow)
	if err != nil {
		return store.Member{}, err
	}
	if len(governors) > 0 {
		return store.Member{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.StaffTenantGoverned, "somebody governs the company")
	}
	names, err := r.people.Of(ctx, userID)
	if err != nil {
		return store.Member{}, err
	}
	proved := slices.IndexFunc(names, func(name identity.Identifier) bool { return name.ProvedAtMs > 0 })
	if proved < 0 {
		return store.Member{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.StaffTargetUnsuited, "they proved no address")
	}
	added, err := r.places.Insert(ctx, identity.TenantMembership{
		ID: identity.NewID(), ProjectID: projectID, TenantID: tenantID, UserID: userID, IdentifierID: names[proved].ID,
		Source: identity.ByAdding, Role: role, Status: identity.PlaceActive, RoleGrantedBy: identity.CallerOf(ctx).By(),
		CreatedAtMs: tenantCallsNow, UpdatedAtMs: tenantCallsNow,
	})
	if err == nil && !added {
		err = errors.New("they have a place in the company already")
	}
	if err != nil {
		return store.Member{}, err
	}
	details, err := json.Marshal(map[string]string{"what": "owner_appointed", "role": role, "reason": reason})
	if err != nil {
		return store.Member{}, err
	}
	err = r.events.Audit(ctx, identity.AuditEvent{
		EventType: "owner_appointed", TenantID: tenantID, Target: userID, Success: true, Details: details,
	})
	if err != nil {
		return store.Member{}, err
	}
	return r.Member(ctx, tenantID, userID)
}

func TestCreateTenantCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)

	t.Run("every field reaches the service, and the maker is in", func(t *testing.T) {
		ctx := b.project(t)
		alice := b.human(ctx, t, "alice", "alice@example.com")
		other := b.address(ctx, t, alice, "alice@acme.example")
		b.proves(ctx, t, alice, alice.address)
		ctx = tenantCallsBy(ctx, alice)
		asked := &identitypb.CreateTenantRequest{Name: "Acme", IdentifierId: other.ID, ClientRequestId: "first"}

		answer, err := b.CreateTenant(ctx, connect.NewRequest(asked))
		require.NoError(t, err)
		made := answer.Msg
		assert.NotEmpty(t, made.GetTenantId())
		assert.Equal(t, "Acme", made.GetName())
		assert.Equal(t, made.GetTenantId(), made.GetMembership().GetTenantId())
		assert.Equal(t, alice.id, made.GetMembership().GetUserId())
		assert.Equal(t, identity.RoleOwner, made.GetMembership().GetRole())
		assert.Equal(t, "alice@acme.example", made.GetMembership().GetThrough(), "they belong by the address they named")
		assert.Equal(t, "token of "+alice.sid, made.GetAccessToken())
		assert.Equal(t, int32(300), made.GetExpiresIn())
		assert.Equal(t, "no-store", answer.Header().Get("Cache-Control"))

		again, err := b.CreateTenant(ctx, connect.NewRequest(asked))
		require.NoError(t, err)
		assert.Equal(t, made.GetTenantId(), again.Msg.GetTenantId(), "the same call sent again makes no second company")
	})

	t.Run("no token where the door asks for more", func(t *testing.T) {
		ctx := b.project(t, func(ways *identity.ProjectWays) {
			ways.DefaultRule = json.RawMessage(`{"members":{"two_steps":true}}`)
		})
		alice := b.human(ctx, t, "alice", "alice@example.com")
		b.proves(ctx, t, alice, alice.address)

		answer, err := b.CreateTenant(tenantCallsBy(ctx, alice), connect.NewRequest(&identitypb.CreateTenantRequest{Name: "Acme"}))
		require.NoError(t, err)
		assert.NotEmpty(t, answer.Msg.GetTenantId())
		assert.NotNil(t, answer.Msg.GetMembership())
		assert.Empty(t, answer.Msg.GetAccessToken())
		assert.Zero(t, answer.Msg.GetExpiresIn())
		assert.Equal(t, "no-store", answer.Header().Get("Cache-Control"))
	})
}

func TestCreateTenantCallRefuses(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	for _, tt := range []struct {
		name   string
		change func(*identity.ProjectWays)
		asked  *identitypb.CreateTenantRequest
		proved bool
		before int
		code   connect.Code
		reason refusal.Reason
	}{
		{
			name: "a project whose staff make the companies", proved: true,
			change: func(ways *identity.ProjectWays) { ways.Companies = "staff" },
			asked:  &identitypb.CreateTenantRequest{Name: "Acme"},
			code:   connect.CodePermissionDenied, reason: refusal.TenantNotMadeHere,
		},
		{
			name: "too many", proved: true, before: 2,
			asked: &identitypb.CreateTenantRequest{Name: "Acme"},
			code:  connect.CodeResourceExhausted, reason: refusal.TenantTooManyMade,
		},
		{
			name:  "no address proved in this session",
			asked: &identitypb.CreateTenantRequest{Name: "Acme"},
			code:  connect.CodeFailedPrecondition, reason: refusal.TenantMakerNeedsAddress,
		},
		{
			name: "an address that is not theirs", proved: true,
			asked: &identitypb.CreateTenantRequest{Name: "Acme", IdentifierId: "somebody else's"},
			code:  connect.CodeFailedPrecondition, reason: refusal.TenantMakerNeedsAddress,
		},
		{
			name: "no name", proved: true,
			asked: &identitypb.CreateTenantRequest{Name: " "},
			code:  connect.CodeInvalidArgument, reason: refusal.TenantNameInvalid,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			change := tt.change
			if change == nil {
				change = func(*identity.ProjectWays) {}
			}
			ctx := b.project(t, change)
			alice := b.human(ctx, t, "alice", "alice@example.com")
			if tt.proved {
				b.proves(ctx, t, alice, alice.address)
			}
			ctx = tenantCallsBy(ctx, alice)
			for range tt.before {
				_, err := b.CreateTenant(ctx, connect.NewRequest(tt.asked))
				require.NoError(t, err)
			}
			answer, err := b.CreateTenant(ctx, connect.NewRequest(tt.asked))
			assert.Nil(t, answer)
			tenantCallsRefused(t, err, tt.code, tt.reason)
		})
	}

	t.Run("the same request id for another company", func(t *testing.T) {
		ctx := b.project(t)
		alice := b.human(ctx, t, "alice", "alice@example.com")
		b.proves(ctx, t, alice, alice.address)
		ctx = tenantCallsBy(ctx, alice)
		_, err := b.CreateTenant(ctx, connect.NewRequest(&identitypb.CreateTenantRequest{Name: "Acme", ClientRequestId: "first"}))
		require.NoError(t, err)
		answer, err := b.CreateTenant(ctx, connect.NewRequest(&identitypb.CreateTenantRequest{Name: "Beta", ClientRequestId: "first"}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
	})
}

func TestAdminCreateTenantCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx := tenantCallsStaff(b.project(t))

	t.Run("every field reaches the service", func(t *testing.T) {
		asked := &identitypb.AdminCreateTenantRequest{Name: "Acme", PrimaryDomain: "acme.example", ClientRequestId: "first"}
		answer, err := b.AdminCreateTenant(ctx, connect.NewRequest(asked))
		require.NoError(t, err)
		made, err := b.AdminGetTenant(ctx, connect.NewRequest(&identitypb.AdminGetTenantRequest{TenantId: answer.Msg.GetTenantId()}))
		require.NoError(t, err)
		callsSame(t, &identitypb.Tenant{
			Id: answer.Msg.GetTenantId(), Name: "Acme", PrimaryDomain: "acme.example", Status: "claimed",
			CreatedAt: msToTimestamp(tenantCallsNow), UpdatedAt: msToTimestamp(tenantCallsNow),
		}, made.Msg.GetTenant())

		again, err := b.AdminCreateTenant(ctx, connect.NewRequest(asked))
		require.NoError(t, err)
		assert.Equal(t, answer.Msg.GetTenantId(), again.Msg.GetTenantId(), "the same call sent again makes no second company")
	})

	t.Run("no name", func(t *testing.T) {
		answer, err := b.AdminCreateTenant(ctx, connect.NewRequest(&identitypb.AdminCreateTenantRequest{}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantNameInvalid)
	})
}

func TestAdminGetTenantCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx := tenantCallsStaff(b.project(t))
	acme := b.company(ctx, t, "acme")
	b.company(ctx, t, "beta")

	t.Run("there", func(t *testing.T) {
		answer, err := b.AdminGetTenant(ctx, connect.NewRequest(&identitypb.AdminGetTenantRequest{TenantId: acme}))
		require.NoError(t, err)
		callsSame(t, &identitypb.Tenant{
			Id: acme, Name: "acme", Status: "claimed",
			CreatedAt: msToTimestamp(tenantCallsLongAgo), UpdatedAt: msToTimestamp(tenantCallsLongAgo),
		}, answer.Msg.GetTenant())
	})

	t.Run("unknown", func(t *testing.T) {
		answer, err := b.AdminGetTenant(ctx, connect.NewRequest(&identitypb.AdminGetTenantRequest{TenantId: "nobody's"}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown)
	})
}

func TestAdminListTenantsCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx := tenantCallsStaff(b.project(t))
	for i, name := range []string{"first", "second", "third"} {
		b.company(ctx, t, name, func(row *identity.Tenant) { row.CreatedAtMs += int64(i) })
	}
	page := func(t *testing.T, cursor string) (names []string, next string) {
		t.Helper()
		answer, err := b.AdminListTenants(ctx, connect.NewRequest(&identitypb.AdminListTenantsRequest{Limit: 2, Cursor: cursor}))
		require.NoError(t, err)
		for _, company := range answer.Msg.GetTenants() {
			names = append(names, company.GetName())
		}
		return names, answer.Msg.GetNextCursor()
	}

	t.Run("page by page, the newest first", func(t *testing.T) {
		names, next := page(t, "")
		assert.Equal(t, []string{"third", "second"}, names)
		require.NotEmpty(t, next)
		names, next = page(t, next)
		assert.Equal(t, []string{"first"}, names)
		assert.Empty(t, next, "the last page leads nowhere")
	})

	t.Run("a cursor that is none", func(t *testing.T) {
		answer, err := b.AdminListTenants(ctx, connect.NewRequest(&identitypb.AdminListTenantsRequest{Cursor: "second"}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
	})
}

func TestAdminSuspendTenantCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx := b.project(t)
	acme := b.company(ctx, t, "acme")
	latent := b.company(ctx, t, "latent", tenantCallsStatus("latent"))

	t.Run("no reason", func(t *testing.T) {
		answer, err := b.AdminSuspendTenant(tenantCallsUnexplained(ctx), connect.NewRequest(&identitypb.AdminSuspendTenantRequest{TenantId: acme}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantReasonInvalid)
	})

	t.Run("suspended", func(t *testing.T) {
		answer, err := b.AdminSuspendTenant(tenantCallsStaff(ctx), connect.NewRequest(&identitypb.AdminSuspendTenantRequest{TenantId: acme}))
		require.NoError(t, err)
		assert.Equal(t, acme, answer.Msg.GetTenant().GetId())
		assert.Equal(t, "suspended", answer.Msg.GetTenant().GetStatus())
		assert.Equal(t, msToTimestamp(tenantCallsNow).AsTime(), answer.Msg.GetTenant().GetUpdatedAt().AsTime())
	})

	t.Run("one nobody has claimed", func(t *testing.T) {
		answer, err := b.AdminSuspendTenant(tenantCallsStaff(ctx), connect.NewRequest(&identitypb.AdminSuspendTenantRequest{TenantId: latent}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantLatent)
	})
}

func TestAdminRestoreTenantCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx := b.project(t)
	owned := b.company(ctx, t, "owned", tenantCallsStatus("suspended"))
	b.belongs(ctx, t, owned, "alice", "alice@example.com", identity.RoleOwner)
	empty := b.company(ctx, t, "empty", tenantCallsStatus("suspended"))
	ctx = tenantCallsStaff(ctx)

	t.Run("restored", func(t *testing.T) {
		answer, err := b.AdminRestoreTenant(ctx, connect.NewRequest(&identitypb.AdminRestoreTenantRequest{TenantId: owned}))
		require.NoError(t, err)
		assert.Equal(t, owned, answer.Msg.GetTenant().GetId())
		assert.Equal(t, "claimed", answer.Msg.GetTenant().GetStatus())
	})

	t.Run("nobody answers for it", func(t *testing.T) {
		answer, err := b.AdminRestoreTenant(ctx, connect.NewRequest(&identitypb.AdminRestoreTenantRequest{TenantId: empty}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantUnanswered)
	})
}

func TestAdminRecoverTenantOwnershipCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx := b.project(t)
	acme := b.company(ctx, t, "acme")
	bob := b.human(ctx, t, "bob", "bob@example.com")
	ctx = tenantCallsStaff(ctx)
	asked := &identitypb.AdminRecoverTenantOwnershipRequest{TenantId: acme, UserId: bob.id}

	t.Run("the owner's place", func(t *testing.T) {
		answer, err := b.AdminRecoverTenantOwnership(ctx, connect.NewRequest(asked))
		require.NoError(t, err)
		place := answer.Msg.GetMembership()
		assert.Equal(t, acme, place.GetTenantId())
		assert.Equal(t, bob.id, place.GetUserId())
		assert.Equal(t, identity.RoleOwner, place.GetRole())
		assert.Equal(t, "bob@example.com", place.GetThrough())
	})

	t.Run("somebody governs it", func(t *testing.T) {
		answer, err := b.AdminRecoverTenantOwnership(ctx, connect.NewRequest(asked))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
	})
}

func TestTransferTenantOwnershipCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, acme, alice := b.acme(b.project(t), t)
	bob := b.belongs(ctx, t, acme, "bob", "bob@acme.example", identity.RoleMember)
	stranger := b.human(ctx, t, "carol", "carol@example.com")

	t.Run("to oneself", func(t *testing.T) {
		answer, err := b.TransferTenantOwnership(ctx, connect.NewRequest(&identitypb.TransferTenantOwnershipRequest{TenantId: acme, UserId: alice.id}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantRequestInvalid)
	})

	t.Run("to a stranger", func(t *testing.T) {
		answer, err := b.TransferTenantOwnership(ctx, connect.NewRequest(&identitypb.TransferTenantOwnershipRequest{TenantId: acme, UserId: stranger.id}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeNotFound, refusal.RoleTargetUnknown)
	})

	t.Run("each place is in its own field", func(t *testing.T) {
		answer, err := b.TransferTenantOwnership(ctx, connect.NewRequest(&identitypb.TransferTenantOwnershipRequest{TenantId: acme, UserId: bob.id}))
		require.NoError(t, err)
		assert.Equal(t, bob.id, answer.Msg.GetOwner().GetUserId())
		assert.Equal(t, identity.RoleOwner, answer.Msg.GetOwner().GetRole())
		assert.Equal(t, alice.id, answer.Msg.GetPreviousOwner().GetUserId())
		assert.Equal(t, identity.RoleAdmin, answer.Msg.GetPreviousOwner().GetRole())
	})
}

func TestSetTenantMemberRoleCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, acme, alice := b.acme(b.project(t), t)
	bob := b.belongs(ctx, t, acme, "bob", "bob@acme.example", identity.RoleMember)

	t.Run("the role and the duties reach it", func(t *testing.T) {
		answer, err := b.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{
			TenantId: acme, UserId: bob.id, Role: identity.RoleAdmin, Duties: []string{identity.DutyDomains, identity.DutyPeople},
		}))
		require.NoError(t, err)
		place := answer.Msg.GetMembership()
		assert.Equal(t, acme, place.GetTenantId())
		assert.Equal(t, bob.id, place.GetUserId())
		assert.Equal(t, identity.RoleAdmin, place.GetRole())
		assert.ElementsMatch(t, []string{identity.DutyDomains, identity.DutyPeople}, place.GetDuties())
	})

	t.Run("an owner's place", func(t *testing.T) {
		answer, err := b.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{
			TenantId: acme, UserId: alice.id, Role: identity.RoleMember,
		}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.RoleTargetOwner)
	})

	t.Run("a role there is not", func(t *testing.T) {
		answer, err := b.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{
			TenantId: acme, UserId: bob.id, Role: "chief",
		}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantRequestInvalid)
	})
}

func TestGetTenantRuleCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	reads := func(ctx context.Context, tenantID string) (*connect.Response[identitypb.GetTenantRuleResponse], error) {
		return b.GetTenantRule(ctx, connect.NewRequest(&identitypb.GetTenantRuleRequest{TenantId: tenantID}))
	}

	t.Run("a rule of its own", func(t *testing.T) {
		ctx, acme, alice := b.acme(b.project(t), t)
		_, err := b.SetTenantRule(ctx, b.asks(ctx, t, acme, func(m *identitypb.SetTenantRuleRequest) { m.Rule.PasswordMinLength = 12 }))
		require.NoError(t, err)
		answer, err := reads(ctx, acme)
		require.NoError(t, err)
		rule := answer.Msg.GetRule()
		assert.Equal(t, acme, rule.GetTenantId())
		assert.Equal(t, int64(1), rule.GetVersion())
		assert.Equal(t, int32(12), rule.GetPasswordMinLength())
		assert.Equal(t, alice.id, rule.GetUpdatedBy())
	})

	t.Run("the project's, and what may be chosen", func(t *testing.T) {
		ctx, acme, _ := b.acme(b.project(t, func(ways *identity.ProjectWays) {
			ways.DefaultRule = json.RawMessage(`{"password_min_length":14}`)
			ways.Allowed = []string{identity.WayEmailCode, identity.WayPasskey, identity.WayRecoveryCode}
			ways.AdminsMayChange = []string{"guests.ways"}
		}), t)
		answer, err := reads(ctx, acme)
		require.NoError(t, err)
		assert.Zero(t, answer.Msg.GetRule().GetVersion())
		assert.Equal(t, int32(14), answer.Msg.GetRule().GetPasswordMinLength())
		assert.Equal(t, []identitypb.Way{identitypb.Way_WAY_EMAIL_CODE, identitypb.Way_WAY_PASSKEY}, answer.Msg.GetProjectWays())
		assert.Equal(t, []string{"google"}, answer.Msg.GetProjectProviders())
		assert.Equal(t, []string{"guests.ways"}, answer.Msg.GetAdminsMayChange())
	})

	t.Run("a rule that cannot be read", func(t *testing.T) {
		ctx, acme, _ := b.acme(b.project(t, func(ways *identity.ProjectWays) {
			ways.DefaultRule = json.RawMessage(`{"members":3}`)
		}), t)
		answer, err := reads(ctx, acme)
		require.Error(t, err)
		assert.Nil(t, answer)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused, "a fault of ours is not the caller's")
	})
}

func TestSetTenantRuleCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	// Bob and the guest have an address and nothing else, so neither can prove two steps.
	start := func(t *testing.T) (byAlice context.Context, tenantID string) {
		t.Helper()
		ctx, acme, alice := b.acme(b.project(t), t)
		b.passkey(ctx, t, alice, true)
		b.belongs(ctx, t, acme, "bob", "bob@acme.example", identity.RoleMember)
		b.belongs(ctx, t, acme, "guest", "guest@example.com", identity.RoleGuest)
		return ctx, acme
	}
	version := func(ctx context.Context, t *testing.T, tenantID string) int64 {
		t.Helper()
		answer, err := b.GetTenantRule(ctx, connect.NewRequest(&identitypb.GetTenantRuleRequest{TenantId: tenantID}))
		require.NoError(t, err)
		return answer.Msg.GetRule().GetVersion()
	}
	for _, tt := range []struct {
		name  string
		how   func(*identitypb.SetTenantRuleRequest)
		saved bool
	}{
		{"a try", func(m *identitypb.SetTenantRuleRequest) { m.TryOnly = true }, false},
		{"a save", func(*identitypb.SetTenantRuleRequest) {}, true},
		{"a save unless somebody is shut out", func(m *identitypb.SetTenantRuleRequest) { m.UnlessShutOut = true }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, acme := start(t)
			answer, err := b.SetTenantRule(ctx, b.asks(ctx, t, acme, func(m *identitypb.SetTenantRuleRequest) {
				tenantCallsTwoSteps(m)
				tt.how(m)
			}))
			require.NoError(t, err)
			assert.Equal(t, tt.saved, answer.Msg.GetSaved())
			assert.True(t, answer.Msg.GetRule().GetMembers().GetTwoSteps())
			assert.Equal(t, int32(1), answer.Msg.GetMembersWithoutAWay())
			assert.Equal(t, int32(1), answer.Msg.GetGuestsWithoutAWay())
			if tt.saved {
				assert.Equal(t, int64(1), version(ctx, t, acme))
			} else {
				assert.Zero(t, version(ctx, t, acme), "nothing was saved")
			}
		})
	}

	t.Run("nobody is shut out", func(t *testing.T) {
		ctx, acme := start(t)
		answer, err := b.SetTenantRule(ctx, b.asks(ctx, t, acme, func(m *identitypb.SetTenantRuleRequest) {
			m.Rule.PasswordMinLength, m.UnlessShutOut = 12, true
		}))
		require.NoError(t, err)
		assert.True(t, answer.Msg.GetSaved())
		assert.Zero(t, answer.Msg.GetMembersWithoutAWay())
		assert.Zero(t, answer.Msg.GetGuestsWithoutAWay())
	})
}

func TestSetTenantRuleCallRefuses(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)

	t.Run("somebody saved it meanwhile", func(t *testing.T) {
		ctx, acme, _ := b.acme(b.project(t), t)
		answer, err := b.SetTenantRule(ctx, b.asks(ctx, t, acme, func(m *identitypb.SetTenantRuleRequest) {
			m.Rule.PasswordMinLength, m.ExpectedVersion = 12, 3
		}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeAborted, refusal.RuleStale)
	})

	t.Run("the caller could not come in", func(t *testing.T) {
		ctx, acme, alice := b.acme(b.project(t), t)
		b.passkey(ctx, t, alice, false)
		answer, err := b.SetTenantRule(ctx, b.asks(ctx, t, acme, func(m *identitypb.SetTenantRuleRequest) {
			m.Rule.Members.Ways = []identitypb.Way{identitypb.Way_WAY_PASSKEY}
		}))
		assert.Nil(t, answer)
		refused := tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleCallerShutOut)
		require.Len(t, refused.Missing, 1)
		require.Len(t, refused.Missing[0], 1)
		assert.Equal(t, identity.WayPasskey, refused.Missing[0][0].Way)

		said, err := refusedError(&refused, []identity.Step{{{Need: refused.Missing[0][0]}}})
		require.NoError(t, err)
		require.Len(t, said.Details(), 1)
		detail, err := said.Details()[0].Value()
		require.NoError(t, err)
		steps, is := detail.(*identitypb.MoreProofNeededDetails)
		require.True(t, is, "%T", detail)
		require.Len(t, steps.GetSteps(), 1)
		assert.Equal(t, identitypb.Way_WAY_PASSKEY, steps.GetSteps()[0].GetAnyOf()[0].GetWay())
	})

	t.Run("the tries are used up", func(t *testing.T) {
		ctx, acme, _ := b.acme(b.project(t, func(ways *identity.ProjectWays) { ways.RuleTriesADay = 1 }), t)
		try := b.asks(ctx, t, acme, func(m *identitypb.SetTenantRuleRequest) { m.Rule.PasswordMinLength, m.TryOnly = 12, true })
		_, err := b.SetTenantRule(ctx, try)
		require.NoError(t, err)
		answer, err := b.SetTenantRule(ctx, try)
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeResourceExhausted, refusal.RuleTriedTooOften)
	})

	t.Run("a field that is the staff's", func(t *testing.T) {
		ctx, acme, _ := b.acme(b.project(t, func(ways *identity.ProjectWays) { ways.AdminsMayChange = []string{"guests.ways"} }), t)
		answer, err := b.SetTenantRule(ctx, b.asks(ctx, t, acme, func(m *identitypb.SetTenantRuleRequest) { m.Rule.PasswordMinLength = 12 }))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.RuleFieldFixed)
	})

	t.Run("no rule at all", func(t *testing.T) {
		ctx, acme, _ := b.acme(b.project(t), t)
		answer, err := b.SetTenantRule(ctx, b.asks(ctx, t, acme, func(m *identitypb.SetTenantRuleRequest) { m.Rule = nil }))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantRequestInvalid)
	})
}

func TestCreateDomainCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	project := b.project(t)
	ctx, acme, _ := b.acme(project, t)
	beta := b.company(ctx, t, "beta")
	b.domain(ctx, t, beta, "beta.example", func(row *identity.Domain) { row.VerificationMethod = "staff" })
	adds := func(ctx context.Context, domain, method string) (*connect.Response[identitypb.CreateDomainResponse], error) {
		return b.CreateDomain(ctx, connect.NewRequest(&identitypb.CreateDomainRequest{
			TenantId: acme, Domain: domain, VerificationMethod: method,
		}))
	}

	t.Run("pending, with its record", func(t *testing.T) {
		answer, err := adds(ctx, "first.example", "dns_txt")
		require.NoError(t, err)
		added := answer.Msg.GetDomain()
		assert.NotEmpty(t, added.GetId())
		assert.Equal(t, acme, added.GetTenantId())
		assert.Equal(t, "first.example", added.GetDomain())
		assert.Equal(t, "pending", added.GetStatus())
		assert.Nil(t, added.GetVerifiedAt())
		assert.Equal(t, "first.example", answer.Msg.GetDnsTxtName())
		assert.NotEmpty(t, answer.Msg.GetDnsTxtValue())
	})

	t.Run("verified by staff, with none", func(t *testing.T) {
		answer, err := adds(tenantCallsStaff(project), "second.example", "")
		require.NoError(t, err)
		assert.Equal(t, "verified", answer.Msg.GetDomain().GetStatus())
		assert.Equal(t, msToTimestamp(tenantCallsNow).AsTime(), answer.Msg.GetDomain().GetVerifiedAt().AsTime())
		assert.Empty(t, answer.Msg.GetDnsTxtName())
		assert.Empty(t, answer.Msg.GetDnsTxtValue())
	})

	t.Run("in use elsewhere, and not whose", func(t *testing.T) {
		answer, err := adds(ctx, "beta.example", "dns_txt")
		assert.Nil(t, answer)
		tenantCallsSays(t, err, connect.CodeAlreadyExists, refusal.DomainElsewhere, nil)
		assert.NotContains(t, err.Error(), beta)
		assert.NotContains(t, strings.ToLower(err.Error()), "beta")
	})

	t.Run("by mail", func(t *testing.T) {
		answer, err := adds(ctx, "third.example", "email")
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeUnimplemented, refusal.DomainMethodNotOffered)
	})
}

func TestVerifyDomainCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, acme, _ := b.acme(b.project(t), t)
	// published adds a domain and publishes the record it answers with.
	published := func(t *testing.T, name string) *connect.Request[identitypb.VerifyDomainRequest] {
		t.Helper()
		added, err := b.CreateDomain(ctx, connect.NewRequest(&identitypb.CreateDomainRequest{TenantId: acme, Domain: name}))
		require.NoError(t, err)
		b.records[added.Msg.GetDnsTxtName()] = []string{"something else", added.Msg.GetDnsTxtValue()}
		return connect.NewRequest(&identitypb.VerifyDomainRequest{TenantId: acme, DomainId: added.Msg.GetDomain().GetId()})
	}

	t.Run("verified", func(t *testing.T) {
		asked := published(t, "first.example")
		answer, err := b.VerifyDomain(ctx, asked)
		require.NoError(t, err)
		assert.Equal(t, asked.Msg.GetDomainId(), answer.Msg.GetDomain().GetId())
		assert.Equal(t, "verified", answer.Msg.GetDomain().GetStatus())
		assert.Equal(t, msToTimestamp(tenantCallsNow).AsTime(), answer.Msg.GetDomain().GetVerifiedAt().AsTime())
	})

	t.Run("the record is not there", func(t *testing.T) {
		asked := published(t, "second.example")
		delete(b.records, "second.example")
		answer, err := b.VerifyDomain(ctx, asked)
		assert.Nil(t, answer)
		tenantCallsSays(t, err, connect.CodePermissionDenied, refusal.DomainRecordNotPublished, nil)
	})

	t.Run("many outside the company use it", func(t *testing.T) {
		for _, name := range []string{"dan", "erin", "frank"} {
			b.human(ctx, t, name, name+"@third.example")
		}
		answer, err := b.VerifyDomain(ctx, published(t, "third.example"))
		assert.Nil(t, answer)
		tenantCallsSays(t, err, connect.CodeFailedPrecondition, refusal.DomainWaitsForStaff,
			&identitypb.DomainNeedsStaffDetails{AddressesInUse: 3})
	})
}

func TestRemoveDomainCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, acme, _ := b.acme(b.project(t), t)

	t.Run("the addresses it took back, also when it is sent again", func(t *testing.T) {
		domainID := b.domain(ctx, t, acme, "old.example")
		b.human(ctx, t, "dan", "dan@old.example")
		b.human(ctx, t, "erin", "erin@old.example")
		for range 2 {
			answer, err := b.RemoveDomain(ctx, connect.NewRequest(&identitypb.RemoveDomainRequest{TenantId: acme, DomainId: domainID}))
			require.NoError(t, err)
			assert.Equal(t, int32(2), answer.Msg.GetAddressesTakenBack())
		}
	})

	t.Run("people belong by it", func(t *testing.T) {
		domainID := b.domain(ctx, t, acme, "used.example")
		b.belongs(ctx, t, acme, "frank", "frank@used.example", identity.RoleMember)
		b.belongs(ctx, t, acme, "grace", "grace@used.example", identity.RoleAdmin)
		b.belongs(ctx, t, acme, "heidi", "heidi@used.example", identity.RoleGuest)
		answer, err := b.RemoveDomain(ctx, connect.NewRequest(&identitypb.RemoveDomainRequest{TenantId: acme, DomainId: domainID}))
		assert.Nil(t, answer)
		tenantCallsSays(t, err, connect.CodeFailedPrecondition, refusal.DomainInUse,
			&identitypb.DomainInUseDetails{Members: 2, Guests: 1})
	})

	t.Run("another company's", func(t *testing.T) {
		domainID := b.domain(ctx, t, b.company(ctx, t, "beta"), "beta.example")
		answer, err := b.RemoveDomain(ctx, connect.NewRequest(&identitypb.RemoveDomainRequest{TenantId: acme, DomainId: domainID}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
	})
}

func TestSetDomainAliasCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, acme, _ := b.acme(b.project(t), t)
	// pair adds two domains of the company, and carol, who has the same name on both.
	pair := func(t *testing.T, name string) (main, alias string) {
		t.Helper()
		main, alias = b.domain(ctx, t, acme, name+".example"), b.domain(ctx, t, acme, "old-"+name+".example")
		carol := b.belongs(ctx, t, acme, "carol-"+name, "carol@"+name+".example", identity.RoleMember)
		b.address(ctx, t, carol, "carol@old-"+name+".example")
		return main, alias
	}
	sets := func(alias, main string, swap bool) (*connect.Response[identitypb.SetDomainAliasResponse], error) {
		return b.SetDomainAlias(ctx, connect.NewRequest(&identitypb.SetDomainAliasRequest{
			TenantId: acme, DomainId: alias, AliasOfDomainId: main, Swap: swap,
		}))
	}

	t.Run("made and ended", func(t *testing.T) {
		main, alias := pair(t, "first")
		answer, err := sets(alias, main, false)
		require.NoError(t, err)
		assert.Equal(t, alias, answer.Msg.GetDomain().GetId())
		assert.Equal(t, main, answer.Msg.GetDomain().GetAliasOfDomainId())
		assert.Equal(t, int32(1), answer.Msg.GetJoined(), "carol's two addresses are one now")

		answer, err = sets(alias, "", false)
		require.NoError(t, err)
		assert.Equal(t, alias, answer.Msg.GetDomain().GetId())
		assert.Empty(t, answer.Msg.GetDomain().GetAliasOfDomainId())
	})

	t.Run("swapped", func(t *testing.T) {
		main, alias := pair(t, "second")
		_, err := sets(alias, main, false)
		require.NoError(t, err)
		answer, err := sets(alias, main, true)
		require.NoError(t, err)
		assert.Equal(t, alias, answer.Msg.GetDomain().GetId())
		assert.Empty(t, answer.Msg.GetDomain().GetAliasOfDomainId(), "it is the main one now")

		list, err := b.ListTenantDomains(ctx, connect.NewRequest(&identitypb.ListTenantDomainsRequest{TenantId: acme}))
		require.NoError(t, err)
		for _, domain := range list.Msg.GetDomains() {
			if domain.GetId() == main {
				assert.Equal(t, alias, domain.GetAliasOfDomainId())
			}
		}
	})

	t.Run("two people hold a name", func(t *testing.T) {
		main, alias := pair(t, "third")
		for _, name := range []string{"kim", "lee"} {
			b.human(ctx, t, name, name+"@third.example")
			b.human(ctx, t, name+"-too", name+"@old-third.example")
		}
		answer, err := sets(alias, main, false)
		assert.Nil(t, answer)
		refused := tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainAliasNamesHeld)
		held, is := refused.Detail.(*identitypb.DomainAliasRefusedDetails)
		require.True(t, is, "%T", refused.Detail)
		assert.ElementsMatch(t, []string{"kim@old-third.example", "lee@old-third.example"}, held.GetAddresses())
	})
}

func TestSetDomainJoinCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, acme, _ := b.acme(b.project(t), t)
	domainID := b.domain(ctx, t, acme, "first.example")

	for _, allow := range []bool{true, false} {
		answer, err := b.SetDomainJoin(ctx, connect.NewRequest(&identitypb.SetDomainJoinRequest{
			TenantId: acme, DomainId: domainID, AllowJoin: allow,
		}))
		require.NoError(t, err)
		assert.Equal(t, domainID, answer.Msg.GetDomain().GetId())
		assert.Equal(t, allow, answer.Msg.GetDomain().GetAllowJoin())
	}

	t.Run("unknown", func(t *testing.T) {
		answer, err := b.SetDomainJoin(ctx, connect.NewRequest(&identitypb.SetDomainJoinRequest{TenantId: acme, DomainId: "nobody's"}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
	})
}

func TestSetDomainMailboxesCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	project := b.project(t)
	ctx, acme, alice := b.acme(project, t)
	b.passkey(ctx, t, alice, true)
	// Bob has nothing but the address, so without a code to it they cannot come in.
	b.belongs(ctx, t, acme, "bob", "bob@acme.example", identity.RoleMember)
	list := func(t *testing.T) *identitypb.Domain {
		t.Helper()
		answer, err := b.ListTenantDomains(ctx, connect.NewRequest(&identitypb.ListTenantDomainsRequest{TenantId: acme}))
		require.NoError(t, err)
		require.Len(t, answer.Msg.GetDomains(), 1)
		return answer.Msg.GetDomains()[0]
	}
	before := list(t)
	sets := func(ctx context.Context, here, try bool) (*connect.Response[identitypb.SetDomainMailboxesResponse], error) {
		return b.SetDomainMailboxes(ctx, connect.NewRequest(&identitypb.SetDomainMailboxesRequest{
			TenantId: acme, DomainId: before.GetId(), MailboxesHere: here, TryOnly: try,
		}))
	}

	t.Run("a try", func(t *testing.T) {
		answer, err := sets(ctx, true, true)
		require.NoError(t, err)
		assert.Equal(t, int32(1), answer.Msg.GetWithoutAWay())
		assert.False(t, answer.Msg.GetSaved())
		callsSame(t, before, answer.Msg.GetDomain())
		callsSame(t, before, list(t))
	})

	t.Run("a save", func(t *testing.T) {
		answer, err := sets(ctx, true, false)
		require.NoError(t, err)
		assert.Equal(t, int32(1), answer.Msg.GetWithoutAWay())
		assert.True(t, answer.Msg.GetSaved())
		assert.True(t, answer.Msg.GetDomain().GetMailboxesHere())
		assert.Equal(t, identity.MailboxesByTenant, answer.Msg.GetDomain().GetMailboxesSaidBy())
		callsSame(t, answer.Msg.GetDomain(), list(t))
	})

	t.Run("what the product said, taken back by the company", func(t *testing.T) {
		said, err := sets(tenantCallsStaff(project), true, false)
		require.NoError(t, err)
		assert.Equal(t, identity.MailboxesByProduct, said.Msg.GetDomain().GetMailboxesSaidBy())
		answer, err := sets(ctx, false, false)
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.MailboxesNotYours)
	})
}

func TestListTenantDomainsCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx := b.project(t)
	acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
	for i, name := range []string{"first.example", "second.example", "third.example"} {
		b.domain(ctx, t, acme, name, func(row *identity.Domain) { row.CreatedAtMs += int64(i) })
	}
	list := func(t *testing.T, tenantID string) []string {
		t.Helper()
		answer, err := b.ListTenantDomains(ctx, connect.NewRequest(&identitypb.ListTenantDomainsRequest{TenantId: tenantID}))
		require.NoError(t, err)
		names := []string{}
		for _, domain := range answer.Msg.GetDomains() {
			assert.Equal(t, tenantID, domain.GetTenantId())
			names = append(names, domain.GetDomain())
		}
		return names
	}

	assert.Equal(t, []string{"third.example", "second.example", "first.example"}, list(t, acme))
	assert.Empty(t, list(t, beta))
}

func TestListTenantAddressesCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, acme, alice := b.acme(b.project(t), t)
	b.belongs(ctx, t, acme, "bob", "bob@acme.example", identity.RoleMember)
	b.human(ctx, t, "carol", "carol@acme.example")
	b.company(ctx, t, "beta")

	t.Run("page by page", func(t *testing.T) {
		first, err := b.ListTenantAddresses(ctx, connect.NewRequest(&identitypb.ListTenantAddressesRequest{TenantId: acme, Limit: 2}))
		require.NoError(t, err)
		require.Len(t, first.Msg.GetAddresses(), 2)
		assert.Equal(t, "alice@acme.example", first.Msg.GetAddresses()[0].GetAddress())
		assert.True(t, first.Msg.GetAddresses()[0].GetIsMember())
		assert.Equal(t, alice.id, first.Msg.GetAddresses()[0].GetUserId())
		assert.Equal(t, "bob@acme.example", first.Msg.GetAddresses()[1].GetAddress())
		require.NotEmpty(t, first.Msg.GetNextCursor())

		last, err := b.ListTenantAddresses(ctx, connect.NewRequest(&identitypb.ListTenantAddressesRequest{
			TenantId: acme, Limit: 2, Cursor: first.Msg.GetNextCursor(),
		}))
		require.NoError(t, err)
		require.Len(t, last.Msg.GetAddresses(), 1)
		assert.Equal(t, "carol@acme.example", last.Msg.GetAddresses()[0].GetAddress())
		assert.False(t, last.Msg.GetAddresses()[0].GetIsMember())
		assert.Empty(t, last.Msg.GetAddresses()[0].GetUserId(), "who a stranger is, is not said")
		assert.Empty(t, last.Msg.GetNextCursor())
	})

	t.Run("a cursor of another list", func(t *testing.T) {
		companies, err := b.AdminListTenants(ctx, connect.NewRequest(&identitypb.AdminListTenantsRequest{Limit: 1}))
		require.NoError(t, err)
		require.NotEmpty(t, companies.Msg.GetNextCursor())
		answer, err := b.ListTenantAddresses(ctx, connect.NewRequest(&identitypb.ListTenantAddressesRequest{
			TenantId: acme, Cursor: companies.Msg.GetNextCursor(),
		}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
	})
}

func TestGiveAddressCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, acme, alice := b.acme(b.project(t), t)
	bob := b.belongs(ctx, t, acme, "bob", "bob@example.com", identity.RoleMember)
	stranger := b.human(ctx, t, "carol", "carol@acme.example")
	gives := func(who tenantCallsHuman, address string, movePlace bool) (*connect.Response[identitypb.GiveAddressResponse], error) {
		return b.GiveAddress(ctx, connect.NewRequest(&identitypb.GiveAddressRequest{
			TenantId: acme, UserId: who.id, Address: address, MovePlace: movePlace,
		}))
	}

	t.Run("offered", func(t *testing.T) {
		answer, err := gives(bob, "Robert@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, "robert@acme.example", answer.Msg.GetAddress().GetAddress())
		assert.True(t, answer.Msg.GetAddress().GetOffered())
		assert.True(t, answer.Msg.GetAddress().GetUnproved())
		assert.False(t, answer.Msg.GetAddress().GetIsMember())
	})

	t.Run("at once, and they belong by it", func(t *testing.T) {
		b.own[alice.sid] = true
		answer, err := gives(alice, "a.smith@acme.example", true)
		require.NoError(t, err)
		assert.Equal(t, "a.smith@acme.example", answer.Msg.GetAddress().GetAddress())
		assert.False(t, answer.Msg.GetAddress().GetOffered())
		assert.True(t, answer.Msg.GetAddress().GetIsMember())
		assert.Equal(t, alice.id, answer.Msg.GetAddress().GetUserId())
	})

	t.Run("on a domain that is not the company's", func(t *testing.T) {
		answer, err := gives(bob, "robert@example.com", false)
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.AddressNotOurs)
	})

	t.Run("somebody has it, and not who", func(t *testing.T) {
		answer, err := gives(bob, "carol@acme.example", false)
		assert.Nil(t, answer)
		tenantCallsSays(t, err, connect.CodeAlreadyExists, refusal.AddressHeld, nil)
		assert.NotContains(t, err.Error(), stranger.id)
		assert.NotContains(t, err.Error(), "carol")
	})
}

func TestKeepAndFreeAddressCalls(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	project, acme, alice := b.acme(b.project(t), t)
	ctx := tenantCallsBy(project, alice)
	keeps := func(address string) (*connect.Response[identitypb.KeepAddressResponse], error) {
		return b.KeepAddress(ctx, connect.NewRequest(&identitypb.KeepAddressRequest{TenantId: acme, Address: address, Note: "The desk"}))
	}
	want := &identitypb.TenantAddress{
		Address: "help@acme.example", Since: msToTimestamp(tenantCallsNow), Kept: true, Note: "The desk",
	}

	answer, err := keeps("Help@acme.example")
	require.NoError(t, err)
	assert.True(t, proto.Equal(want, answer.Msg.GetAddress()), "%v", answer.Msg.GetAddress())
	list, err := b.ListTenantAddresses(ctx, connect.NewRequest(&identitypb.ListTenantAddressesRequest{TenantId: acme}))
	require.NoError(t, err)
	require.Len(t, list.Msg.GetAddresses(), 2)
	assert.True(t, proto.Equal(want, list.Msg.GetAddresses()[0]), "%v", list.Msg.GetAddresses()[0])
	assert.False(t, list.Msg.GetAddresses()[1].GetKept())

	refused, err := keeps("alice@acme.example")
	assert.Nil(t, refused)
	tenantCallsRefused(t, err, connect.CodeAlreadyExists, refusal.AddressHeld)

	for range 2 { // The second time it is kept no more, and is answered the same.
		freed, err := b.FreeAddress(ctx, connect.NewRequest(&identitypb.FreeAddressRequest{TenantId: acme, Address: "help@acme.example"}))
		require.NoError(t, err)
		assert.True(t, proto.Equal(&identitypb.FreeAddressResponse{}, freed.Msg), "%v", freed.Msg)
	}
	list, err = b.ListTenantAddresses(ctx, connect.NewRequest(&identitypb.ListTenantAddressesRequest{TenantId: acme}))
	require.NoError(t, err)
	assert.Len(t, list.Msg.GetAddresses(), 1)
	nothing, err := b.FreeAddress(ctx, connect.NewRequest(&identitypb.FreeAddressRequest{TenantId: acme, Address: "help"}))
	assert.Nil(t, nothing)
	tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.IdentifierInvalid)
}

func TestListTenantAuditEventsCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx := b.project(t)
	acme := b.company(ctx, t, "acme")
	// An id is the only one in the whole table, so each has the company's before it.
	line := func(id, what, actor, target, details string, ago int64) identity.AuditEvent {
		return identity.AuditEvent{
			ID: acme + id, ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme, EventType: what, Actor: actor, Target: target,
			Success: true, Details: json.RawMessage(details), OccurredAtMs: tenantCallsNow - ago,
		}
	}
	require.NoError(t, store.NewAuditEvents(b.db).Insert(ctx, []identity.AuditEvent{
		line("-line-1", "member_changed", "alice", "bob", `{}`, 4000),
		line("-line-2", "rule_changed", "alice", acme, `{"reason":"we moved"}`, 3000),
		line("-line-3", "entered", "bob", "bob", `{}`, 2000),
		line("-line-4", "member_changed", "alice", "carol", `{}`, 1000),
	}))
	at := func(ago int64) *timestamppb.Timestamp { return msToTimestamp(tenantCallsNow - ago) }

	for _, tt := range []struct {
		name  string
		asked *identitypb.ListTenantAuditEventsRequest
		want  []string
		more  bool
	}{
		{"no times", &identitypb.ListTenantAuditEventsRequest{}, []string{"-line-4", "-line-3", "-line-2", "-line-1"}, false},
		{"by type", &identitypb.ListTenantAuditEventsRequest{Type: "member_changed"}, []string{"-line-4", "-line-1"}, false},
		{"by account", &identitypb.ListTenantAuditEventsRequest{UserId: "bob"}, []string{"-line-3", "-line-1"}, false},
		{"from", &identitypb.ListTenantAuditEventsRequest{From: at(2500)}, []string{"-line-4", "-line-3"}, false},
		{"to", &identitypb.ListTenantAuditEventsRequest{To: at(2500)}, []string{"-line-2", "-line-1"}, false},
		{"a page", &identitypb.ListTenantAuditEventsRequest{Limit: 3}, []string{"-line-4", "-line-3", "-line-2"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.asked.TenantId = acme
			answer, err := b.ListTenantAuditEvents(ctx, connect.NewRequest(tt.asked))
			require.NoError(t, err)
			var ids []string
			for _, said := range answer.Msg.GetEvents() {
				ids = append(ids, strings.TrimPrefix(said.GetId(), acme))
			}
			assert.Equal(t, tt.want, ids)
			assert.Equal(t, tt.more, answer.Msg.GetNextCursor() != "")
		})
	}

	t.Run("the next page", func(t *testing.T) {
		first, err := b.ListTenantAuditEvents(ctx, connect.NewRequest(&identitypb.ListTenantAuditEventsRequest{TenantId: acme, Limit: 3}))
		require.NoError(t, err)
		last, err := b.ListTenantAuditEvents(ctx, connect.NewRequest(&identitypb.ListTenantAuditEventsRequest{
			TenantId: acme, Limit: 3, Cursor: first.Msg.GetNextCursor(),
		}))
		require.NoError(t, err)
		require.Len(t, last.Msg.GetEvents(), 1)
		assert.Equal(t, acme+"-line-1", last.Msg.GetEvents()[0].GetId())
		assert.Empty(t, last.Msg.GetNextCursor())
	})

	t.Run("to before from", func(t *testing.T) {
		answer, err := b.ListTenantAuditEvents(ctx, connect.NewRequest(&identitypb.ListTenantAuditEventsRequest{
			TenantId: acme, From: at(1000), To: at(2000),
		}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantRequestInvalid)
	})
}

func TestAuditTimeMs(t *testing.T) {
	t.Parallel()
	assert.Zero(t, auditTimeMs(nil))
	assert.Equal(t, int64(5006), auditTimeMs(msToTimestamp(5006)))
}

// group makes a group as alice, a project's admin, and returns its id.
func (b *tenantCallsBench) group(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	answer, err := b.CreateGroup(ctx, connect.NewRequest(&identitypb.CreateGroupRequest{Name: name, Description: "of " + name}))
	require.NoError(t, err)
	return answer.Msg.GetGroup().GetId()
}

func TestCreateGroupCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, acme, alice := b.acme(b.project(t), t)

	t.Run("made, by the caller whoever the request names", func(t *testing.T) {
		answer, err := b.CreateGroup(ctx, connect.NewRequest(&identitypb.CreateGroupRequest{
			Name: "Night shift", Description: "Who works at night", CreatedBy: "somebody else",
		}))
		require.NoError(t, err)
		made := answer.Msg.GetGroup()
		callsSame(t, &identitypb.Group{
			Id: made.GetId(), Name: "Night shift", Description: "Who works at night",
			CreatedAt: msToTimestamp(tenantCallsNow), UpdatedAt: msToTimestamp(tenantCallsNow),
		}, made)
		row, err := store.NewGroups(b.db).ByID(ctx, made.GetId())
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.Equal(t, alice.id, row.CreatedBy)
		assert.Empty(t, row.TenantID, "it is the project's")
	})

	t.Run("a name that is taken", func(t *testing.T) {
		b.group(ctx, t, "Day shift")
		answer, err := b.CreateGroup(ctx, connect.NewRequest(&identitypb.CreateGroupRequest{Name: "Day shift"}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeAlreadyExists, refusal.GroupNameTaken)
	})

	t.Run("a company's is made by another call", func(t *testing.T) {
		answer, err := b.CreateGroup(ctx, connect.NewRequest(&identitypb.CreateGroupRequest{Name: "Late shift", TenantId: acme}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.GroupInvalid)
		list, err := b.ListGroups(ctx, connect.NewRequest(&identitypb.ListGroupsRequest{NameFilter: "Late shift"}))
		require.NoError(t, err)
		assert.Empty(t, list.Msg.GetGroups(), "none was made for the project instead")
	})
}

func TestUpdateGroupCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, _, _ := b.acme(b.project(t), t)
	groupID := b.group(ctx, t, "Night shift")

	t.Run("both", func(t *testing.T) {
		answer, err := b.UpdateGroup(ctx, connect.NewRequest(&identitypb.UpdateGroupRequest{
			GroupId: groupID, Name: "Day shift", Description: "Who works by day",
		}))
		require.NoError(t, err)
		assert.Equal(t, groupID, answer.Msg.GetGroup().GetId())
		assert.Equal(t, "Day shift", answer.Msg.GetGroup().GetName())
		assert.Equal(t, "Who works by day", answer.Msg.GetGroup().GetDescription())
	})

	t.Run("unknown", func(t *testing.T) {
		answer, err := b.UpdateGroup(ctx, connect.NewRequest(&identitypb.UpdateGroupRequest{GroupId: "nobody's", Name: "Day shift"}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeNotFound, refusal.GroupUnknown)
	})
}

func TestDeleteGroupCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, _, _ := b.acme(b.project(t), t)
	groupID := b.group(ctx, t, "Night shift")

	answer, err := b.DeleteGroup(ctx, connect.NewRequest(&identitypb.DeleteGroupRequest{GroupId: groupID}))
	require.NoError(t, err)
	assert.NotNil(t, answer.Msg)
	list, err := b.ListGroups(ctx, connect.NewRequest(&identitypb.ListGroupsRequest{}))
	require.NoError(t, err)
	assert.Empty(t, list.Msg.GetGroups())

	answer, err = b.DeleteGroup(ctx, connect.NewRequest(&identitypb.DeleteGroupRequest{GroupId: groupID}))
	assert.Nil(t, answer)
	tenantCallsRefused(t, err, connect.CodeNotFound, refusal.GroupUnknown)
}

func TestListGroupsCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, acme, _ := b.acme(b.project(t), t)
	for _, name := range []string{"Shift by day", "Shift by night", "Shift on call", "Support"} {
		b.group(ctx, t, name)
	}
	page := func(t *testing.T, cursor string) (names []string, next string) {
		t.Helper()
		answer, err := b.ListGroups(ctx, connect.NewRequest(&identitypb.ListGroupsRequest{NameFilter: "Shift", Limit: 2, Cursor: cursor}))
		require.NoError(t, err)
		for _, group := range answer.Msg.GetGroups() {
			names = append(names, group.GetName())
		}
		return names, answer.Msg.GetNextCursor()
	}

	t.Run("page by page, by the filter", func(t *testing.T) {
		names, next := page(t, "")
		assert.Equal(t, []string{"Shift by day", "Shift by night"}, names)
		require.NotEmpty(t, next)
		names, next = page(t, next)
		assert.Equal(t, []string{"Shift on call"}, names)
		assert.Empty(t, next)
	})

	t.Run("a company's are listed by another call", func(t *testing.T) {
		answer, err := b.ListGroups(ctx, connect.NewRequest(&identitypb.ListGroupsRequest{TenantId: acme}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.GroupInvalid)
	})
}

// inGroup returns the ids of the accounts in a group, as the call lists them.
func (b *tenantCallsBench) inGroup(ctx context.Context, t *testing.T, groupID string) []string {
	t.Helper()
	answer, err := b.ListGroupMembers(ctx, connect.NewRequest(&identitypb.ListGroupMembersRequest{GroupId: groupID}))
	require.NoError(t, err)
	ids := []string{}
	for _, user := range answer.Msg.GetMembers() {
		ids = append(ids, user.GetId())
	}
	return ids
}

func TestAddGroupMemberCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, _, alice := b.acme(b.project(t), t)
	groupID := b.group(ctx, t, "Night shift")

	for _, when := range []string{"added", "again"} {
		t.Run(when, func(t *testing.T) {
			answer, err := b.AddGroupMember(ctx, connect.NewRequest(&identitypb.AddGroupMemberRequest{GroupId: groupID, UserId: alice.id}))
			require.NoError(t, err)
			assert.NotNil(t, answer.Msg)
			assert.Equal(t, []string{alice.id}, b.inGroup(ctx, t, groupID))
		})
	}

	t.Run("an account there is not", func(t *testing.T) {
		answer, err := b.AddGroupMember(ctx, connect.NewRequest(&identitypb.AddGroupMemberRequest{GroupId: groupID, UserId: "nobody"}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeNotFound, refusal.GroupAccountUnknown)
	})
}

func TestRemoveGroupMemberCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, _, alice := b.acme(b.project(t), t)
	groupID := b.group(ctx, t, "Night shift")
	_, err := b.AddGroupMember(ctx, connect.NewRequest(&identitypb.AddGroupMemberRequest{GroupId: groupID, UserId: alice.id}))
	require.NoError(t, err)

	for _, when := range []string{"removed", "not in it any more"} {
		t.Run(when, func(t *testing.T) {
			answer, err := b.RemoveGroupMember(ctx, connect.NewRequest(&identitypb.RemoveGroupMemberRequest{GroupId: groupID, UserId: alice.id}))
			require.NoError(t, err)
			assert.NotNil(t, answer.Msg)
			assert.Empty(t, b.inGroup(ctx, t, groupID))
		})
	}

	t.Run("an unknown group", func(t *testing.T) {
		answer, err := b.RemoveGroupMember(ctx, connect.NewRequest(&identitypb.RemoveGroupMemberRequest{GroupId: "nobody's", UserId: alice.id}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeNotFound, refusal.GroupUnknown)
	})
}

func TestListGroupMembersCall(t *testing.T) {
	t.Parallel()
	b := newTenantCalls(t)
	ctx, _, alice := b.acme(b.project(t), t)
	bob := b.human(ctx, t, "bob", "bob@example.com")
	full, empty := b.group(ctx, t, "Night shift"), b.group(ctx, t, "Day shift")
	for _, who := range []tenantCallsHuman{bob, alice} {
		_, err := b.AddGroupMember(ctx, connect.NewRequest(&identitypb.AddGroupMemberRequest{GroupId: full, UserId: who.id}))
		require.NoError(t, err)
	}

	t.Run("two", func(t *testing.T) {
		assert.Equal(t, []string{alice.id, bob.id}, b.inGroup(ctx, t, full))
	})

	t.Run("none", func(t *testing.T) {
		assert.Empty(t, b.inGroup(ctx, t, empty))
	})

	t.Run("an unknown group", func(t *testing.T) {
		answer, err := b.ListGroupMembers(ctx, connect.NewRequest(&identitypb.ListGroupMembersRequest{GroupId: "nobody's"}))
		assert.Nil(t, answer)
		tenantCallsRefused(t, err, connect.CodeNotFound, refusal.GroupUnknown)
	})

	t.Run("a fault is not an answer", func(t *testing.T) {
		b.people.fault = errors.New("the database went away")
		defer func() { b.people.fault = nil }()
		answer, err := b.ListGroupMembers(ctx, connect.NewRequest(&identitypb.ListGroupMembersRequest{GroupId: full}))
		assert.Nil(t, answer)
		require.ErrorIs(t, err, b.people.fault)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
		assert.Equal(t, connect.CodeUnknown, connect.CodeOf(err), "the boundary hides what it is")
	})
}
