package member

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	placesNow = int64(1_767_312_000_000)
	placesDay = int64(24 * 60 * 60 * 1000)
)

// errPlaces is what an area answers that a test makes fail.
var errPlaces = errors.New("the area is out of order")

// placesBench is the Service over a project of its own. Companies, their domains and rules, accounts and their
// addresses are rows there. What the other areas are asked is kept, once the transaction that asked is there to stay.
//
// Every id begins with the project's, so that no two tests have the same, and each text a test compares leaves that
// off.
type placesBench struct {
	t       *testing.T
	ctx     context.Context
	db      *store.DB
	project string
	s       *Service
	logs    *observer.ObservedLogs

	users   *store.Users
	ids     *store.Identifiers
	tenants *store.Tenants
	domains *store.Domains
	rules   *store.TenantRules
	clock   atomic.Int64

	// fails is what an area answers, by the word its question is kept under.
	fails map[string]error
	// between runs once, after the first time somebody asked who controls a domain.
	between func()

	mu   sync.Mutex
	told placesTold
	// signed says of each audit line in whose name it was written, beside its company.
	signed []string
	// moved is what those lines say was changed of the places.
	moved []string
}

// placesTold is what a change told the other areas: what they were asked to do, the events and the audit lines.
type placesTold struct {
	asked  []string
	events []string
	lines  []string
}

// placesConns is for a test in which one transaction waits for another: it takes no connection from the other tests.
func placesConns(c *pgxpool.Config) { c.MaxConns = 6 }

func newPlacesBench(t *testing.T, change ...func(*pgxpool.Config)) *placesBench {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zapcore.InfoLevel)
	b := &placesBench{
		t: t, ctx: ctx, db: db, project: identity.ProjectOf(ctx).ID, logs: logs, fails: map[string]error{},
		users: store.NewUsers(db), ids: store.NewIdentifiers(db), tenants: store.NewTenants(db), domains: store.NewDomains(db),
		rules: store.NewTenantRules(db),
	}
	b.clock.Store(placesNow)
	b.s = New(Deps{
		DB: db, Memberships: store.NewMemberships(db), MemberRemovals: store.NewMemberRemovals(db),
		Companies: b.tenants, Domains: b.domains, People: placesPeople{b: b}, Rules: placesRules{b: b}, Apps: placesApps{b: b},
		Visits: placesVisits{b: b}, NonHumans: placesNonHumans{b: b}, AppLines: placesAppLines{b: b}, Groups: placesGroups{b: b},
		Asks: placesAsks{b: b}, Events: placesEvents{b: b}, StandsOver: gate.StandsOver, Log: zap.New(core),
	})
	b.s.now = b.clock.Load
	return b
}

func (b *placesBench) id(name string) string { return b.project + "-" + name }

func (b *placesBench) short(text string) string { return strings.ReplaceAll(text, b.project+"-", "") }

// as is the context of a call that somebody makes.
func (b *placesBench) as(userID string) context.Context {
	return identity.WithCaller(b.ctx, identity.Caller{UserID: userID, ProjectID: b.project})
}

// ask keeps that an area was asked something, or fails as the test wants it to.
func (b *placesBench) ask(ctx context.Context, what string, ids ...string) error {
	if !store.Inside(ctx) {
		return fmt.Errorf("%s was asked outside the transaction of the change", what)
	}
	if err := b.fails[what]; err != nil {
		return err
	}
	store.After(ctx, func(context.Context) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.told.asked = append(b.told.asked, b.short(strings.Join(append([]string{what}, ids...), " ")))
	})
	return nil
}

// took returns what was told since it was called last.
func (b *placesBench) took() placesTold {
	b.mu.Lock()
	defer b.mu.Unlock()
	told := b.told
	b.told = placesTold{}
	return told
}

// signs returns in whose name the audit lines were written since it was called last, each as its company, who called, from
// where and why.
func (b *placesBench) signs() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	signed := b.signed
	b.signed = nil
	return signed
}

// fromHere is the context of a call that somebody makes from a place, with a browser and a reason, all of which only
// their own company may read.
func (b *placesBench) fromHere(userID string) context.Context {
	return identity.WithCaller(b.ctx, identity.Caller{
		UserID: userID, ProjectID: b.project, Network: "192.0.2.7", UserAgent: "a browser", Reason: "a reason",
	})
}

// company adds a company that is claimed and follows the project's rule: guests are taken, and its addresses can be
// used anywhere.
func (b *placesBench) company(name string) string {
	b.t.Helper()
	row := identity.Tenant{
		ID: b.id(name), ProjectID: b.project, Name: name, Status: "claimed", CreatedAtMs: placesNow, UpdatedAtMs: placesNow,
	}
	require.NoError(b.t, b.tenants.Add(b.ctx, row))
	return row.ID
}

// turn gives a company another status.
func (b *placesBench) turn(tenantID, to string) {
	b.t.Helper()
	company, err := b.tenants.Move(b.ctx, tenantID, "claimed", to, placesNow)
	require.NoError(b.t, err)
	require.NotNil(b.t, company)
}

// rule changes the rule of a company, as somebody who saves it does.
func (b *placesBench) rule(ctx context.Context, tenantID string, change func(*identity.TenantRule)) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		rule, err := placesRules{b: b}.Hold(ctx, tenantID)
		if err != nil {
			return err
		}
		was := rule.Version
		change(&rule)
		rule.Version++
		saved, err := b.rules.Save(ctx, rule, was)
		if err == nil && !saved {
			err = errors.New("the rule was saved meanwhile")
		}
		return err
	})
}

// ruled is rule for a test that only needs it so.
func (b *placesBench) ruled(tenantID string, change func(*identity.TenantRule)) {
	b.t.Helper()
	require.NoError(b.t, b.rule(b.ctx, tenantID, change))
}

// domain gives a company a domain it has verified, changed by change.
func (b *placesBench) domain(tenantID, domain string, change ...func(*identity.Domain)) string {
	b.t.Helper()
	row := identity.Domain{
		ID: b.id(domain), ProjectID: b.project, TenantID: tenantID, Domain: domain, VerificationMethod: "dns_txt", Status: "verified",
		VerifiedAtMs: placesNow - placesDay, CreatedAtMs: placesNow - placesDay, UpdatedAtMs: placesNow - placesDay,
	}
	for _, c := range change {
		c(&row)
	}
	added, err := b.domains.Add(b.ctx, row)
	require.NoError(b.t, err)
	require.True(b.t, added)
	return row.ID
}

// person adds somebody who can sign in, by addresses they have proved.
func (b *placesBench) person(name string, addresses ...string) string {
	b.t.Helper()
	b.account(identity.User{ID: b.id(name), Name: name, Kind: identity.UserKindHuman})
	for _, address := range addresses {
		b.address(b.id(name), address, identity.IdentifierActive)
	}
	return b.id(name)
}

// robot adds a non-human identity that somebody owns.
func (b *placesBench) robot(name, ownerID string) string {
	b.t.Helper()
	b.account(identity.User{ID: b.id(name), Name: name, Kind: identity.UserKindNonHuman, OwnerUserID: ownerID})
	return b.id(name)
}

func (b *placesBench) account(u identity.User) {
	b.t.Helper()
	u.Role, u.Status = "member", identity.StatusActive
	u.CreatedAt, u.UpdatedAt = time.UnixMilli(placesNow), time.UnixMilli(placesNow)
	require.NoError(b.t, b.users.Insert(b.ctx, u))
}

// close makes an account one that can sign in no more.
func (b *placesBench) close(userID string) {
	b.t.Helper()
	b.leaves(userID, identity.StatusDeactivated)
}

// leaves gives an active account another status.
func (b *placesBench) leaves(userID, status string) {
	b.t.Helper()
	done, err := b.users.SetStatus(b.ctx, userID, identity.StatusActive, status, placesNow)
	require.NoError(b.t, err)
	require.True(b.t, done)
}

// address adds an address in a state to an account, and returns its id.
func (b *placesBench) address(userID, address, state string) string {
	b.t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	row := identity.Identifier{
		ID: b.id(address), ProjectID: b.project, UserID: userID, Kind: identity.KindEmail, Value: address, Address: address,
		Domain: domain, Use: identity.ForSignIn, State: state, AddedAtMs: placesNow, ProvedAtMs: placesNow,
	}
	if state == identity.IdentifierUnproved {
		row.ProvedAtMs = 0
	}
	added, err := b.ids.Insert(b.ctx, row)
	require.NoError(b.t, err)
	require.True(b.t, added)
	return row.ID
}

// state gives an identifier another state.
func (b *placesBench) state(identifierID, state string) {
	b.t.Helper()
	done, err := b.db.Exec(b.ctx, `UPDATE identifiers SET state = $3 WHERE project_id = $1 AND id = $2`, b.project, identifierID, state)
	require.NoError(b.t, err)
	require.EqualValues(b.t, 1, done.RowsAffected())
}

// namesOf returns the names of an account, and first gives a person without any a username, as no person belongs to a
// company by nothing. A non-human identity does.
func (b *placesBench) namesOf(userID string) []identity.Identifier {
	b.t.Helper()
	ids, err := b.ids.Of(b.ctx, userID)
	require.NoError(b.t, err)
	u, err := b.users.Get(b.ctx, userID)
	require.NoError(b.t, err)
	if len(ids) > 0 || u == nil || u.IsNonHumanIdentity() {
		return ids
	}
	row := identity.Identifier{
		ID: b.id(b.short(userID) + "-name"), ProjectID: b.project, UserID: userID, Kind: identity.KindUsername, Value: userID,
		Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: placesNow, ProvedAtMs: placesNow,
	}
	added, err := b.ids.Insert(b.ctx, row)
	require.NoError(b.t, err)
	require.True(b.t, added)
	return []identity.Identifier{row}
}

// gave writes that a company gave an address to its holder, who never proved it.
func (b *placesBench) gave(tenantID, identifierID string) {
	b.t.Helper()
	done, err := b.db.Exec(b.ctx, `UPDATE identifiers SET offered_by_tenant_id = $3, proved_at_ms = 0 WHERE project_id = $1 AND id = $2`,
		b.project, identifierID, tenantID)
	require.NoError(b.t, err)
	require.EqualValues(b.t, 1, done.RowsAffected())
}

// place gives somebody a place an admin added, by the first address of theirs, changed by change.
func (b *placesBench) place(tenantID, userID, role string, change ...func(*identity.TenantMembership)) identity.TenantMembership {
	b.t.Helper()
	ids := b.namesOf(userID)
	row := identity.TenantMembership{
		ID: tenantID + "/" + b.short(userID), ProjectID: b.project, TenantID: tenantID, UserID: userID, Source: identity.ByAdding,
		Role: role, Status: identity.PlaceActive, Duties: []string{}, CreatedAtMs: placesNow - placesDay, UpdatedAtMs: placesNow - placesDay,
	}
	if len(ids) > 0 {
		row.IdentifierID = ids[0].ID
	}
	for _, c := range change {
		c(&row)
	}
	added, err := b.s.d.Memberships.Insert(b.ctx, row)
	require.NoError(b.t, err)
	require.True(b.t, added)
	return row
}

// placesIn puts a place into a state, with the reason a paused one has.
func placesIn(status, reason string) func(*identity.TenantMembership) {
	return func(place *identity.TenantMembership) { place.Status, place.PausedReason = status, reason }
}

// placesOff suspends a place on the word of a person or of the company's directory.
func placesOff(by string) func(*identity.TenantMembership) {
	return func(place *identity.TenantMembership) { place.Status, place.SuspendedBy = identity.PlaceSuspended, by }
}

func placesDuties(duties ...string) func(*identity.TenantMembership) {
	return func(place *identity.TenantMembership) { place.Duties = duties }
}

func placesEnd(endsAtMs, countsFromMs int64) func(*identity.TenantMembership) {
	return func(place *identity.TenantMembership) {
		place.EndsAtMs, place.EndCountsFromMs = endsAtMs, countsFromMs
	}
}

// read returns somebody's place in a company, or nil.
func (b *placesBench) read(tenantID, userID string) *identity.TenantMembership {
	b.t.Helper()
	place, err := b.s.d.Memberships.Get(b.ctx, b.project, tenantID, userID)
	require.NoError(b.t, err)
	return place
}

// is checks the whole row of a place.
func (b *placesBench) is(want identity.TenantMembership) {
	b.t.Helper()
	got := b.read(want.TenantID, want.UserID)
	if assert.NotNil(b.t, got) {
		assert.Equal(b.t, want, *got)
	}
}

// removed says whether a company keeps that it removed somebody.
func (b *placesBench) removed(tenantID, userID string) bool {
	b.t.Helper()
	removed, err := b.s.Removed(b.ctx, tenantID, userID)
	require.NoError(b.t, err)
	return removed
}

// placesRefused checks what the caller hears.
func placesRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	if assert.ErrorAs(t, err, &refused) {
		assert.Equal(t, reason, refused.Reason)
		assert.Equal(t, code, refused.Code)
	}
}

// placesFault checks that something went wrong that is not the caller's doing.
func placesFault(t *testing.T, err error) {
	t.Helper()
	var refused *identity.Refusal
	require.Error(t, err)
	assert.NotErrorAs(t, err, &refused)
}

// placesAtOnce starts the calls at the same moment, and returns what each came to.
func placesAtOnce(calls ...func() error) []error {
	errs := make([]error, len(calls))
	start := make(chan struct{})
	var done sync.WaitGroup
	for i, call := range calls {
		done.Add(1)
		go func() {
			defer done.Done()
			<-start
			errs[i] = call()
		}()
	}
	close(start)
	done.Wait()
	return errs
}

// inOrder runs first in a transaction, starts second beside it, and commits the first only once the second waits for
// it. It returns what the second came to.
func (b *placesBench) inOrder(first, second func(ctx context.Context) error) error {
	b.t.Helper()
	after := make(chan error, 1)
	require.NoError(b.t, b.db.InTx(b.ctx, func(ctx context.Context) error {
		if err := first(ctx); err != nil {
			return err
		}
		var pid int32
		if err := b.db.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { after <- second(b.ctx) }()
		for waits := false; !waits; {
			if len(after) > 0 {
				return errors.New("the second did not wait for the first")
			}
			err := b.db.QueryRow(b.ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
			if err != nil {
				return err
			}
		}
		return nil
	}))
	return <-after
}

// placesPeople plays the accounts area over its rows.
type placesPeople struct {
	People
	b *placesBench
}

func (p placesPeople) KeptForNobody(ctx context.Context, n identity.Name) (*identity.KeptAddress, error) {
	return store.NewKeptAddresses(p.b.db).Find(ctx, n.Value)
}

func (p placesPeople) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if !store.Inside(ctx) {
		return nil, errors.New("accounts were locked outside a transaction")
	}
	return p.b.users.Lock(ctx, userIDs...)
}

func (p placesPeople) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	return p.b.ids.Of(ctx, userID)
}

// placesRules plays the rules of companies over their rows.
type placesRules struct {
	identity.Rules
	b *placesBench
}

func (r placesRules) Of(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	kept, err := r.b.rules.Of(ctx, tenantID)
	if err != nil {
		return identity.TenantRule{}, err
	}
	if kept != nil {
		return *kept, nil
	}
	return identity.TenantRule{
		ProjectID: r.b.project, TenantID: tenantID, Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{}`), GuestsAllowed: true,
		GuestsElsewhere: identity.GuestsElsewhereAnywhere, GuestsElsewhereTenantIDs: []string{}, BreakGlassUserIDs: []string{},
		AddressWays: []string{"email_code"}, AddressProviders: []string{}, NonHuman: json.RawMessage(`{}`), AdminsMayChange: []string{},
	}, nil
}

func (r placesRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	locked, err := r.b.tenants.Lock(ctx, tenantID)
	if err != nil {
		return identity.TenantRule{}, err
	}
	if len(locked) == 0 {
		return identity.TenantRule{}, fmt.Errorf("there is no company %s", tenantID)
	}
	return r.Of(ctx, tenantID)
}

func (r placesRules) Controller(ctx context.Context, domain string) (*identity.Controller, error) {
	control, err := r.b.domains.Control(ctx, domain)
	if then := r.b.between; then != nil {
		r.b.between = nil
		then()
	}
	if err != nil || control == nil {
		return nil, err
	}
	rule, err := r.Of(ctx, control.TenantID)
	if err != nil {
		return nil, err
	}
	return &identity.Controller{
		TenantID: control.TenantID, DomainID: control.ID, Domain: control.Domain.Domain, VerifiedAtMs: control.NameVerifiedAtMs, Rule: rule,
		MailboxesHere: control.NameMailboxesHere,
	}, nil
}

func (r placesRules) Leaves(ctx context.Context, tenantID, userID string) error {
	return r.b.ask(ctx, "leaves", tenantID, userID)
}

type placesApps struct {
	identity.Apps
	b *placesBench
}

func (a placesApps) End(ctx context.Context, which identity.Which, why string) (int, error) {
	if which.ProjectID != a.b.project || which.SID != "" {
		return 0, errors.New("the app sessions of more or less than one place were to end")
	}
	return 1, a.b.ask(ctx, "apps", which.TenantID, which.UserID, why)
}

func (a placesApps) Recheck(ctx context.Context, projectID, userID, why string) (int, error) {
	if projectID != a.b.project {
		return 0, errors.New("the apps of another project were asked")
	}
	return 1, a.b.ask(ctx, "recheck", userID, why)
}

// placesVisits ends visits, and refuses for a place that still lets its holder in: a new visit could begin right after.
type placesVisits struct {
	Visits
	b *placesBench
}

func (v placesVisits) EndPlace(ctx context.Context, membershipID string) (int, error) {
	var open bool
	err := v.b.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM tenant_memberships WHERE project_id = $1 AND id = $2 AND status = 'active')`,
		v.b.project, membershipID).Scan(&open)
	if err != nil {
		return 0, err
	}
	if open {
		return 0, errors.New("visits were ended before their place was")
	}
	return 1, v.b.ask(ctx, "visits", membershipID)
}

type placesNonHumans struct {
	identity.NonHumans
	b *placesBench
}

func (n placesNonHumans) Left(ctx context.Context, tenantID, userID string) (int, error) {
	return 1, n.b.ask(ctx, "keys", tenantID, userID)
}

func (n placesNonHumans) Stopped(ctx context.Context, tenantID, userID string) error {
	return n.b.ask(ctx, "stopped", tenantID, userID)
}

func (n placesNonHumans) TenantSuspended(ctx context.Context, tenantID string) error {
	return n.b.ask(ctx, "tenant suspended", tenantID)
}

func (n placesNonHumans) Owned(ctx context.Context, tenantID, userID string) error {
	return n.b.ask(ctx, "owned", tenantID, userID)
}

type placesAppLines struct {
	AppLines
	b *placesBench
}

func (a placesAppLines) DropHuman(ctx context.Context, tenantID, userID string) error {
	return a.b.ask(ctx, "lines", tenantID, userID)
}

type placesGroups struct {
	Groups
	b *placesBench
}

func (g placesGroups) LeaveAll(ctx context.Context, tenantID, userID string) error {
	return g.b.ask(ctx, "groups", tenantID, userID)
}

type placesAsks struct {
	Asks
	b *placesBench
}

func (a placesAsks) TakeBack(ctx context.Context, userID, tenantID string) error {
	return a.b.ask(ctx, "asks", tenantID, userID)
}

// placesEvents keeps events and audit lines. It refuses an event of a place that is gone, as whom it is told to is read
// from there.
type placesEvents struct {
	identity.Events
	b *placesBench
}

func (e placesEvents) Write(ctx context.Context, events ...identity.Event) error {
	if err := e.b.fails["write"]; err != nil {
		return err
	}
	for _, event := range events {
		place, err := e.b.s.d.Memberships.Get(ctx, event.ProjectID, event.TenantID, event.UserID)
		if err != nil {
			return err
		}
		if place == nil || !store.Inside(ctx) {
			return errors.New("an event was written of a place that is not there")
		}
		store.After(ctx, func(context.Context) {
			e.b.mu.Lock()
			defer e.b.mu.Unlock()
			text := strings.Join([]string{event.Type, event.TenantID, event.UserID, event.Role}, " ")
			e.b.told.events = append(e.b.told.events, e.b.short(text))
		})
	}
	return nil
}

func (e placesEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if err := e.b.fails["audit"]; err != nil {
		return err
	}
	for _, line := range lines {
		said, moved, err := placesSaid(line.Details)
		if err != nil {
			return err
		}
		if line.EventType != "member_changed" || !line.Success || !store.Inside(ctx) {
			return errors.New("the audit line is none of a changed place")
		}
		text := []string{line.TenantID, line.Target, said["change"], said["role"], said["status"]}
		for _, name := range slices.Sorted(maps.Keys(said)) {
			if name != "change" && name != "role" && name != "status" {
				text = append(text, name+"="+said[name])
			}
		}
		by := identity.CallerOf(ctx)
		signed := strings.TrimSpace(strings.Join([]string{line.TenantID, by.By(), by.Network, by.UserAgent, by.Reason}, " "))
		store.After(ctx, func(context.Context) {
			e.b.mu.Lock()
			defer e.b.mu.Unlock()
			e.b.signed = append(e.b.signed, e.b.short(signed))
			e.b.moved = append(e.b.moved, moved...)
			e.b.told.lines = append(e.b.told.lines, e.b.short(strings.Join(text, " ")))
		})
	}
	return nil
}

// placesSaid is what the line of a place says beside its changes, and those, each as "field: was -> now".
func placesSaid(details json.RawMessage) (said map[string]string, moved []string, err error) {
	var line map[string]json.RawMessage
	if err := json.Unmarshal(details, &line); err != nil {
		return nil, nil, err
	}
	var changes []identity.AuditChange
	if listed, there := line["changes"]; there {
		if err := json.Unmarshal(listed, &changes); err != nil {
			return nil, nil, err
		}
		delete(line, "changes")
	}
	for _, c := range changes {
		moved = append(moved, c.Field+": "+string(c.Was)+" -> "+string(c.Now))
	}
	said = make(map[string]string, len(line))
	for name, value := range line {
		var word string
		if err := json.Unmarshal(value, &word); err != nil {
			return nil, nil, err
		}
		said[name] = word
	}
	return said, moved, nil
}

// changes returns what the lines since it was called last say was changed.
func (b *placesBench) changes() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	moved := b.moved
	b.moved = nil
	return moved
}

func TestJoin(t *testing.T) {
	t.Parallel()

	for _, role := range []string{identity.RoleGuest, identity.RoleMember, identity.RoleAdmin} {
		t.Run("a new "+role, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme, alice := b.company("acme"), b.person("alice", "alice@example.com")
			b.ruled(acme, func(r *identity.TenantRule) { r.GuestsEndAfterDays = 30 })
			p := identity.NewPlace{
				TenantID: acme, UserID: alice, IdentifierID: b.id("alice@example.com"), Source: identity.ByInvitation, Role: role,
			}
			want := identity.TenantMembership{
				ProjectID: b.project, TenantID: acme, UserID: alice, IdentifierID: p.IdentifierID, Source: identity.ByInvitation, Role: role,
				Status: identity.PlaceActive, RoleGrantedBy: b.id("bob"), Duties: []string{}, CreatedAtMs: placesNow, UpdatedAtMs: placesNow,
			}
			switch role {
			case identity.RoleGuest:
				want.EndsAtMs, want.EndCountsFromMs = placesNow+30*placesDay, placesNow
			case identity.RoleAdmin:
				p.Duties = []string{identity.DutyPeople}
				want.Duties = []string{identity.DutyPeople}
			}

			got, err := b.s.Join(b.as(b.id("bob")), p)
			require.NoError(t, err)
			require.NotEmpty(t, got.ID)
			want.ID = got.ID
			assert.Equal(t, want, got)
			b.is(want)
			assert.Equal(t, placesTold{
				events: []string{"member.joined acme alice " + role}, lines: []string{"acme alice joined " + role + " active"},
			}, b.took())
		})
	}

	invited := func(b *placesBench, role string) identity.NewPlace {
		return identity.NewPlace{
			TenantID: b.id("acme"), UserID: b.id("alice"), IdentifierID: b.id("alice@example.com"), Source: identity.ByInvitation, Role: role,
		}
	}

	t.Run("again, and again with a lower role", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		b.company("acme")
		b.person("alice", "alice@example.com")
		first, err := b.s.Join(b.ctx, invited(b, identity.RoleMember))
		require.NoError(t, err)
		b.took()

		b.clock.Add(placesDay)
		for _, role := range []string{identity.RoleMember, identity.RoleGuest} {
			again, err := b.s.Join(b.ctx, invited(b, role))
			require.NoError(t, err)
			assert.Equal(t, first, again)
		}
		b.is(first)
		assert.Empty(t, b.took())
	})

	t.Run("again with a higher role", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, alice := b.company("acme"), b.person("alice", "alice@example.com")
		want := b.place(acme, alice, identity.RoleGuest, placesEnd(placesNow+placesDay, placesNow-placesDay))

		got, err := b.s.Join(b.as(b.id("bob")), invited(b, identity.RoleMember))
		require.NoError(t, err)
		want.Role, want.RoleGrantedBy, want.UpdatedAtMs = identity.RoleMember, b.id("bob"), placesNow
		want.EndsAtMs, want.EndCountsFromMs = 0, 0
		assert.Equal(t, want, got)
		b.is(want)
		assert.Equal(t, placesTold{
			asked: []string{"recheck alice access_changed"},
			lines: []string{"acme alice role_changed member active duties= from=guest to=member"},
		}, b.took())
	})

	t.Run("an active place invited by another address moves there", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, alice := b.company("acme"), b.person("alice", "alice@old.example", "alice@example.com")
		b.place(acme, alice, identity.RoleMember, func(m *identity.TenantMembership) { m.IdentifierID = b.id("alice@old.example") })

		got, err := b.s.Join(b.ctx, invited(b, identity.RoleMember))
		require.NoError(t, err)
		assert.Equal(t, b.id("alice@example.com"), got.IdentifierID)
		b.is(got)
		assert.Equal(t, placesTold{
			lines: []string{"acme alice moved member active from=alice@old.example to=alice@example.com"},
		}, b.took())
	})

	t.Run("a paused place comes back with its role and duties", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, alice := b.company("acme"), b.person("alice", "alice@example.com")
		want := b.place(acme, alice, identity.RoleAdmin, placesIn(identity.PlacePaused, identity.PausedTakenBack),
			placesDuties(identity.DutyDomains), func(m *identity.TenantMembership) {
				m.IdentifierID, m.AskedIdentifierID = b.id("gone"), b.id("asked")
			})

		got, err := b.s.Join(b.ctx, invited(b, identity.RoleGuest))
		require.NoError(t, err)
		want.Status, want.PausedReason, want.UpdatedAtMs = identity.PlaceActive, "", placesNow
		want.IdentifierID, want.AskedIdentifierID = b.id("alice@example.com"), ""
		assert.Equal(t, want, got)
		b.is(want)
		assert.Equal(t, placesTold{
			events: []string{"member.restored acme alice admin"}, lines: []string{"acme alice restored admin active"},
		}, b.took())
	})

	t.Run("one that lapsed begins anew", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, alice := b.company("acme"), b.person("alice", "alice@example.com")
		was := b.place(acme, alice, identity.RoleOwner, placesIn(identity.PlaceInactive, ""))

		got, err := b.s.Join(b.ctx, invited(b, identity.RoleGuest))
		require.NoError(t, err)
		assert.Equal(t, was.ID, got.ID)
		assert.Equal(t, was.CreatedAtMs, got.CreatedAtMs)
		assert.Equal(t, identity.RoleGuest, got.Role)
		assert.Equal(t, "system", got.RoleGrantedBy)
		b.is(got)
		assert.Equal(t, []string{"member.joined acme alice guest"}, b.took().events)
	})

	t.Run("a suspended one stays suspended", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, alice := b.company("acme"), b.person("alice", "alice@example.com")
		was := b.place(acme, alice, identity.RoleMember, placesIn(identity.PlaceSuspended, ""))

		got, err := b.s.Join(b.ctx, invited(b, identity.RoleAdmin))
		placesRefused(t, err, connect.CodePermissionDenied, refusal.MemberSuspended)
		assert.Zero(t, got)
		b.is(was)
		assert.Empty(t, b.took())
	})

	t.Run("somebody the company removed", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, alice := b.company("acme"), b.person("alice", "alice@acme.example")
		b.domain(acme, "acme.example")
		require.NoError(t, b.s.d.MemberRemovals.Record(b.ctx, b.project, acme, alice, placesNow))
		p := invited(b, identity.RoleMember)
		p.IdentifierID, p.Source = b.id("alice@acme.example"), identity.ByDomain

		_, err := b.s.Join(b.ctx, p)
		placesRefused(t, err, connect.CodePermissionDenied, refusal.MemberRemoved)
		assert.Nil(t, b.read(acme, alice))
		assert.True(t, b.removed(acme, alice))

		p.Source = identity.ByInvitation
		_, err = b.s.Join(b.ctx, p)
		require.NoError(t, err)
		assert.False(t, b.removed(acme, alice), "an invitation lets them in again for good")
	})

	t.Run("a non-human identity has no address", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, alice := b.company("acme"), b.person("alice")
		got, err := b.s.Join(b.ctx, identity.NewPlace{
			TenantID: acme, UserID: b.robot("builds", alice), Source: identity.ByAdding, Role: identity.RoleMember,
		})
		require.NoError(t, err)
		assert.Empty(t, got.IdentifierID)
		b.is(got)
	})

	t.Run("an address nobody proved yet", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, alice := b.company("acme"), b.person("alice")
		got, err := b.s.Join(b.ctx, identity.NewPlace{
			TenantID: acme, UserID: alice, IdentifierID: b.address(alice, "alice@example.com", identity.IdentifierUnproved),
			Source: identity.ByCreating, Role: identity.RoleMember,
		})
		require.NoError(t, err)
		assert.Equal(t, b.id("alice@example.com"), got.IdentifierID)
	})
}

func TestJoinIsRefused(t *testing.T) {
	t.Parallel()

	elsewhere := func(word string, tenants ...string) func(b *placesBench, p *identity.NewPlace) {
		return func(b *placesBench, _ *identity.NewPlace) {
			acme := b.company("acme")
			b.domain(acme, "acme.example")
			b.ruled(acme, func(r *identity.TenantRule) {
				r.GuestsElsewhere = word
				for _, name := range tenants {
					r.GuestsElsewhereTenantIDs = append(r.GuestsElsewhereTenantIDs, b.id(name))
				}
			})
		}
	}
	state := func(state string) func(b *placesBench, p *identity.NewPlace) {
		return func(b *placesBench, p *identity.NewPlace) { b.state(p.IdentifierID, state) }
	}
	// Each case joins Beta as a guest, by an address on acme.example. A case without a reason and not taken is a fault.
	cases := map[string]struct {
		change func(b *placesBench, p *identity.NewPlace)
		code   connect.Code
		reason refusal.Reason
		taken  bool
	}{
		"nothing is in the way": {change: func(*placesBench, *identity.NewPlace) {}, taken: true},
		"guests are not taken": {
			change: func(b *placesBench, p *identity.NewPlace) {
				b.ruled(p.TenantID, func(r *identity.TenantRule) { r.GuestsAllowed = false })
			},
			code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotTaken,
		},
		"guests are not taken, and a member comes": {
			change: func(b *placesBench, p *identity.NewPlace) {
				b.ruled(p.TenantID, func(r *identity.TenantRule) { r.GuestsAllowed = false })
				p.Role = identity.RoleMember
			},
			taken: true,
		},
		"the address is used nowhere else": {
			change: elsewhere(identity.GuestsElsewhereNowhere), code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotLetElsewhere,
		},
		"the address is used in another company named": {
			change: elsewhere(identity.GuestsElsewhereNamed, "gamma"), code: connect.CodeFailedPrecondition,
			reason: refusal.GuestsNotLetElsewhere,
		},
		"the address is used in this company, named": {change: elsewhere(identity.GuestsElsewhereNamed, "gamma", "beta"), taken: true},
		"the address is used anywhere":               {change: elsewhere(identity.GuestsElsewhereAnywhere), taken: true},
		"the company of the address is suspended": {
			change: func(b *placesBench, p *identity.NewPlace) {
				elsewhere(identity.GuestsElsewhereNowhere)(b, p)
				b.turn(b.id("acme"), "suspended")
			},
			code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotLetElsewhere,
		},
		"the company is suspended": {
			change: func(b *placesBench, p *identity.NewPlace) { b.turn(p.TenantID, "suspended") },
			code:   connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"there is no such company": {
			change: func(b *placesBench, p *identity.NewPlace) { p.TenantID = b.id("none") },
			code:   connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"the account was merged into another": {
			change: func(b *placesBench, p *identity.NewPlace) {
				require.NoError(b.t, b.users.SetMerged(b.ctx, p.UserID, b.person("bob"), placesNow))
			},
			code: connect.CodeFailedPrecondition, reason: refusal.AccountMerged,
		},
		"somebody else's identifier": {change: func(b *placesBench, p *identity.NewPlace) {
			b.person("bob", "bob@example.com")
			p.IdentifierID = b.id("bob@example.com")
		}},
		"an identifier that is switched off": {change: state(identity.IdentifierSuspended)},
		"an identifier only offered":         {change: state(identity.IdentifierOffered)},
		"an identifier taken back":           {change: state(identity.IdentifierTakenBack)},
		"there is no such account":           {change: func(b *placesBench, p *identity.NewPlace) { p.UserID = b.id("nobody") }},
		"no company":                         {change: func(_ *placesBench, p *identity.NewPlace) { p.TenantID = "" }},
		"no account":                         {change: func(_ *placesBench, p *identity.NewPlace) { p.UserID = "" }},
		"no source":                          {change: func(_ *placesBench, p *identity.NewPlace) { p.Source = "" }},
		"no role":                            {change: func(_ *placesBench, p *identity.NewPlace) { p.Role = "" }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			p := identity.NewPlace{
				TenantID: b.company("beta"), UserID: b.person("alice", "alice@acme.example"), IdentifierID: b.id("alice@acme.example"),
				Source: identity.ByInvitation, Role: identity.RoleGuest,
			}
			tc.change(b, &p)
			_, err := b.s.Join(b.ctx, p)
			switch {
			case tc.taken:
				require.NoError(t, err)
				assert.NotNil(t, b.read(p.TenantID, p.UserID))
				return
			case tc.reason == "":
				placesFault(t, err)
			default:
				placesRefused(t, err, tc.code, tc.reason)
			}
			assert.Nil(t, b.read(b.id("beta"), b.id("alice")))
			assert.Empty(t, b.took())
		})
	}

	t.Run("staff put somebody into a company that is suspended", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		p := identity.NewPlace{
			TenantID: b.company("acme"), UserID: b.person("alice", "alice@example.com"), IdentifierID: b.id("alice@example.com"),
			Source: identity.ByAdding, Role: identity.RoleOwner,
		}
		b.turn(p.TenantID, "suspended")
		got, err := b.s.give(b.ctx, p, true)
		require.NoError(t, err)
		b.is(got)
	})
}

func TestJoinAtOnce(t *testing.T) {
	t.Parallel()

	// guest makes Alice a guest of Beta, by an address that Acme controls.
	guest := func(t *testing.T) (*placesBench, func(ctx context.Context) error) {
		t.Helper()
		b := newPlacesBench(t, placesConns)
		b.domain(b.company("acme"), "acme.example")
		p := identity.NewPlace{
			TenantID: b.company("beta"), UserID: b.person("alice", "alice@acme.example"), IdentifierID: b.id("alice@acme.example"),
			Source: identity.ByInvitation, Role: identity.RoleGuest,
		}
		return b, func(ctx context.Context) error {
			_, err := b.s.Join(ctx, p)
			return err
		}
	}
	saves := func(b *placesBench, company string, change func(*identity.TenantRule)) func(ctx context.Context) error {
		return func(ctx context.Context) error { return b.rule(ctx, b.id(company), change) }
	}
	noGuests := func(r *identity.TenantRule) { r.GuestsAllowed = false }
	nowhere := func(r *identity.TenantRule) { r.GuestsElsewhere = identity.GuestsElsewhereNowhere }

	t.Run("twice at the same moment", func(t *testing.T) {
		t.Parallel()
		b, join := guest(t)
		call := func() error { return join(b.ctx) }
		for _, err := range placesAtOnce(call, call) {
			require.NoError(t, err)
		}
		assert.Equal(t, placesTold{
			events: []string{"member.joined beta alice guest"}, lines: []string{"beta alice joined guest active"},
		}, b.took())
	})
	t.Run("the company stops taking guests first", func(t *testing.T) {
		t.Parallel()
		b, join := guest(t)
		placesRefused(t, b.inOrder(saves(b, "beta", noGuests), join), connect.CodeFailedPrecondition, refusal.GuestsNotTaken)
		assert.Nil(t, b.read(b.id("beta"), b.id("alice")))
	})
	t.Run("the company stops taking guests after", func(t *testing.T) {
		t.Parallel()
		b, join := guest(t)
		require.NoError(t, b.inOrder(join, saves(b, "beta", noGuests)))
		assert.NotNil(t, b.read(b.id("beta"), b.id("alice")))
	})
	t.Run("the address is let nowhere else first", func(t *testing.T) {
		t.Parallel()
		b, join := guest(t)
		placesRefused(t, b.inOrder(saves(b, "acme", nowhere), join), connect.CodeFailedPrecondition, refusal.GuestsNotLetElsewhere)
		assert.Nil(t, b.read(b.id("beta"), b.id("alice")))
	})
	t.Run("the address is let nowhere else after, and finds the place", func(t *testing.T) {
		t.Parallel()
		b, join := guest(t)
		require.NoError(t, b.inOrder(join, func(ctx context.Context) error {
			return b.db.InTx(ctx, func(ctx context.Context) error {
				if err := b.rule(ctx, b.id("acme"), nowhere); err != nil {
					return err
				}
				if paused, err := b.s.Pause(ctx, identity.Places{UserID: b.id("alice")}, pausedNotTaken); err != nil || paused != 1 {
					return fmt.Errorf("%d places were paused: %w", paused, err)
				}
				return nil
			})
		}))
		assert.Equal(t, identity.PlacePaused, b.read(b.id("beta"), b.id("alice")).Status)
	})
}

func TestMove(t *testing.T) {
	t.Parallel()

	const old, next = "alice@old.example", "alice@acme.example"
	// Each case moves the place at Beta to the address on acme.example. The one it hangs on is on old.example.
	cases := map[string]struct {
		place  []func(*identity.TenantMembership)
		change func(b *placesBench)
		to     string
		none   bool
		code   connect.Code
		reason refusal.Reason
		line   string
	}{
		"to another address":              {to: next, line: "beta alice moved member active from=" + old + " to=" + next},
		"to the same":                     {to: old},
		"to the same, and asked by other": {to: old, place: []func(*identity.TenantMembership){func(m *identity.TenantMembership) { m.AskedIdentifierID = "asked" }}, line: "beta alice moved member active from=" + old + " to=" + old},
		"asked by another":                {to: next, place: []func(*identity.TenantMembership){func(m *identity.TenantMembership) { m.AskedIdentifierID = "asked" }}, line: "beta alice moved member active from=" + old + " to=" + next},
		"a paused place": {
			to: next, place: []func(*identity.TenantMembership){placesIn(identity.PlacePaused, identity.PausedTakenBack)},
			code: connect.CodeNotFound, reason: refusal.MemberUnknown,
		},
		"a suspended place stays suspended, by whoever suspended it": {
			to: next, place: []func(*identity.TenantMembership){placesOff(identity.SuspendedByDirectory)},
			line: "beta alice moved member suspended from=" + old + " to=" + next,
		},
		"a suspended place to an address that is switched off with it": {
			to: next, place: []func(*identity.TenantMembership){placesOff(identity.SuspendedByDirectory)},
			change: func(b *placesBench) { b.state(b.id(next), identity.IdentifierSuspended) },
			line:   "beta alice moved member suspended from=" + old + " to=" + next,
		},
		"a suspended place to an address that nobody proved": {
			to: "alice@example.com", place: []func(*identity.TenantMembership){placesOff(identity.SuspendedByDirectory)},
			change: func(b *placesBench) { b.address(b.id("alice"), "alice@example.com", identity.IdentifierUnproved) },
			code:   connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn,
		},
		"an address that its company gave": {
			change: func(b *placesBench) { b.gave(b.id("acme"), b.id(next)) },
			to:     next, line: "beta alice moved member active from=" + old + " to=" + next,
		},
		"one that a company gave whose domain it is not any more": {
			change: func(b *placesBench) { b.gave(b.id("beta"), b.id(next)) },
			to:     next, code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn,
		},
		"no place": {to: next, none: true, code: connect.CodeNotFound, reason: refusal.MemberUnknown},
		"another person's identifier": {
			change: func(b *placesBench) { b.person("bob", "bob@example.com") }, to: "bob@example.com",
			code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn,
		},
		"an unproved one": {
			change: func(b *placesBench) { b.address(b.id("alice"), "alice@example.com", identity.IdentifierUnproved) },
			to:     "alice@example.com", code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn,
		},
		"one switched off": {
			change: func(b *placesBench) { b.state(b.id(next), identity.IdentifierSuspended) },
			to:     next, code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn,
		},
		"one whose company lets it be used nowhere else": {
			change: func(b *placesBench) {
				b.ruled(b.id("acme"), func(r *identity.TenantRule) { r.GuestsElsewhere = identity.GuestsElsewhereNowhere })
			},
			to: next, code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotLetElsewhere,
		},
		"the company is suspended": {
			change: func(b *placesBench) { b.turn(b.id("beta"), "suspended") },
			to:     next, code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			b.domain(b.company("acme"), "acme.example")
			beta, alice := b.company("beta"), b.person("alice", old, next)
			hangs := func(m *identity.TenantMembership) { m.IdentifierID = b.id(old) }
			var want identity.TenantMembership
			if !tc.none {
				want = b.place(beta, alice, identity.RoleMember, append(tc.place, hangs)...)
			}
			if tc.change != nil {
				tc.change(b)
			}
			err := b.s.Move(b.ctx, beta, alice, b.id(tc.to))
			if tc.reason != "" {
				placesRefused(t, err, tc.code, tc.reason)
				assert.Empty(t, b.took())
			} else {
				require.NoError(t, err)
			}
			if tc.none {
				assert.Nil(t, b.read(beta, alice))
				return
			}
			if tc.line != "" {
				want.IdentifierID, want.AskedIdentifierID, want.UpdatedAtMs = b.id(tc.to), "", placesNow
				assert.Equal(t, placesTold{lines: []string{tc.line}}, b.took())
			}
			b.is(want)
			assert.Empty(t, b.took())
		})
	}
}

func TestPause(t *testing.T) {
	t.Parallel()

	const address = "alice@example.com"
	// Alice is a member of Acme and Beta by one address, and Bob of Acme by another.
	cases := map[string]struct {
		change func(m *identity.TenantMembership)
		which  func(b *placesBench) identity.Places
		reason string
		paused []string
		fault  bool
	}{
		"by an identifier in two companies": {
			which:  func(b *placesBench) identity.Places { return identity.Places{IdentifierID: b.id(address)} },
			reason: identity.PausedTakenBack, paused: []string{"acme", "beta"},
		},
		"in all but one company": {
			which: func(b *placesBench) identity.Places {
				return identity.Places{IdentifierID: b.id(address), NotTenantID: b.id("acme")}
			},
			reason: identity.PausedNotTaken, paused: []string{"beta"},
		},
		"one person in one company": {
			which: func(b *placesBench) identity.Places {
				return identity.Places{TenantID: b.id("acme"), UserID: b.id("alice")}
			},
			reason: identity.PausedEnded, paused: []string{"acme"},
		},
		"one that is paused keeps its reason": {
			change: placesIn(identity.PlacePaused, identity.PausedEnded),
			which:  func(b *placesBench) identity.Places { return identity.Places{IdentifierID: b.id(address)} },
			reason: identity.PausedTakenBack, paused: []string{"beta"},
		},
		"a suspended one stays": {
			change: placesOff(identity.SuspendedByPerson),
			which:  func(b *placesBench) identity.Places { return identity.Places{IdentifierID: b.id(address)} },
			reason: identity.PausedSwitchedOff, paused: []string{"beta"},
		},
		"somebody without a place": {
			which:  func(b *placesBench) identity.Places { return identity.Places{UserID: b.id("nobody")} },
			reason: identity.PausedTakenBack,
		},
		"nothing is named": {
			which:  func(*placesBench) identity.Places { return identity.Places{} },
			reason: identity.PausedTakenBack, fault: true,
		},
		"a reason nobody knows": {
			which:  func(b *placesBench) identity.Places { return identity.Places{IdentifierID: b.id(address)} },
			reason: "bored", fault: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme, beta, alice, bob := b.company("acme"), b.company("beta"), b.person("alice", address), b.person("bob", "bob@example.com")
			change := tc.change
			if change == nil {
				change = func(*identity.TenantMembership) {}
			}
			rows := map[string]identity.TenantMembership{
				"acme": b.place(acme, alice, identity.RoleAdmin, placesDuties(identity.DutyPeople), change),
				"beta": b.place(beta, alice, identity.RoleGuest, placesEnd(placesNow+placesDay, 0)),
			}
			other := b.place(acme, bob, identity.RoleMember)

			n, err := b.s.Pause(b.ctx, tc.which(b), tc.reason)
			if tc.fault {
				placesFault(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, len(tc.paused), n)

			var told placesTold
			for _, company := range tc.paused {
				row := rows[company]
				row.Status, row.PausedReason, row.UpdatedAtMs = identity.PlacePaused, tc.reason, placesNow
				rows[company] = row
				told.asked = append(told.asked, "apps "+company+" alice paused", "visits "+company+"/alice", "stopped "+company+" alice")
				kind := "member.paused"
				if tc.reason == identity.PausedEnded {
					kind = "member.ended"
				}
				told.events = append(told.events, kind+" "+company+" alice "+row.Role)
				told.lines = append(told.lines, company+" alice paused "+row.Role+" paused reason="+tc.reason)
			}
			for _, row := range rows {
				b.is(row)
			}
			b.is(other)
			assert.Equal(t, told, b.took())
		})
	}

	t.Run("another company does not read who did it", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, beta, alice := b.company("acme"), b.company("beta"), b.person("alice", address)
		b.place(acme, alice, identity.RoleMember)
		b.place(beta, alice, identity.RoleMember)
		n, err := b.s.pauseGone(b.fromHere(b.id("bob")), acme, b.id(address))
		require.NoError(t, err)
		assert.Equal(t, 2, n)
		assert.Equal(t, []string{"acme bob 192.0.2.7 a browser a reason", "beta system"}, b.signs())
		n, err = b.s.Restore(b.fromHere(b.id("bob")), identity.Places{IdentifierID: b.id(address), NotTenantID: acme}, identity.PausedTakenBack)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Equal(t, []string{"beta system"}, b.signs())
	})
	t.Run("a second time", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		b.place(b.company("acme"), b.person("alice", address), identity.RoleMember)
		which := identity.Places{IdentifierID: b.id(address)}
		n, err := b.s.Pause(b.ctx, which, identity.PausedTakenBack)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		b.took()
		n, err = b.s.Pause(b.ctx, which, identity.PausedSwitchedOff)
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.Empty(t, b.took())
	})
}

func TestPauseKeepsTheLastOwner(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		other func(b *placesBench, acme string)
		stays bool
	}{
		"the only owner": {other: func(*placesBench, string) {}, stays: true},
		"one of two": {other: func(b *placesBench, acme string) {
			b.place(acme, b.person("bob"), identity.RoleOwner)
		}},
		"beside an admin": {other: func(b *placesBench, acme string) {
			b.place(acme, b.person("bob"), identity.RoleAdmin)
		}, stays: true},
		"the other is suspended": {other: func(b *placesBench, acme string) {
			b.place(acme, b.person("bob"), identity.RoleOwner, placesIn(identity.PlaceSuspended, ""))
		}, stays: true},
		"the other waits to be deleted": {other: func(b *placesBench, acme string) {
			b.place(acme, b.person("bob"), identity.RoleOwner)
			b.leaves(b.id("bob"), identity.StatusPendingDeletion)
		}, stays: true},
		"the other's account is deactivated": {other: func(b *placesBench, acme string) {
			b.place(acme, b.person("bob"), identity.RoleOwner)
			b.close(b.id("bob"))
		}, stays: true},
		"the other's day has passed": {other: func(b *placesBench, acme string) {
			b.place(acme, b.person("bob"), identity.RoleOwner, placesEnd(placesNow-1, 0))
		}, stays: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme := b.company("acme")
			was := b.place(acme, b.person("alice", "alice@example.com"), identity.RoleOwner)
			tc.other(b, acme)

			n, err := b.s.Pause(b.ctx, identity.Places{IdentifierID: was.IdentifierID}, identity.PausedTakenBack)
			require.NoError(t, err)
			kept := b.logs.FilterMessage("last_owner_not_paused").All()
			if !tc.stays {
				assert.Equal(t, 1, n)
				assert.Empty(t, kept)
				assert.Equal(t, []string{"apps acme alice paused", "visits acme/alice", "leaves acme alice", "stopped acme alice"}, b.took().asked)
				return
			}
			assert.Zero(t, n)
			b.is(was)
			assert.Empty(t, b.took())
			if assert.Len(t, kept, 1) {
				said := kept[0].ContextMap()
				assert.Equal(t, was.UserID, said["user_id"])
				assert.Equal(t, acme, said["tenant_id"])
				assert.Equal(t, identity.PausedTakenBack, said["reason"])
			}
		})
	}

	t.Run("both owners at once by two calls", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme := b.company("acme")
		pause := func(name string) func() error {
			place := b.place(acme, b.person(name, name+"@example.com"), identity.RoleOwner)
			return func() error {
				_, err := b.s.Pause(b.ctx, identity.Places{IdentifierID: place.IdentifierID}, identity.PausedTakenBack)
				return err
			}
		}
		for _, err := range placesAtOnce(pause("alice"), pause("bob")) {
			require.NoError(t, err)
		}
		owners, err := b.s.d.Memberships.Owners(b.ctx, b.project, acme, placesNow)
		require.NoError(t, err)
		assert.Len(t, owners, 1)
	})
}

func TestRestore(t *testing.T) {
	t.Parallel()

	const address = "alice@example.com"
	paused := placesIn(identity.PlacePaused, identity.PausedSwitchedOff)
	cases := map[string]struct {
		place    []func(*identity.TenantMembership)
		address  string
		restored bool
		// over says that the place stays paused, as its day came meanwhile.
		over bool
	}{
		"paused for the reason":  {place: []func(*identity.TenantMembership){paused}, restored: true},
		"what they asked by":     {place: []func(*identity.TenantMembership){paused, func(m *identity.TenantMembership) { m.AskedIdentifierID = "asked" }}, restored: true},
		"its day is still ahead": {place: []func(*identity.TenantMembership){paused, placesEnd(placesNow+1, placesNow-placesDay)}, restored: true},
		"paused for another":     {place: []func(*identity.TenantMembership){placesIn(identity.PlacePaused, identity.PausedTakenBack)}},
		"active":                 {},
		"suspended":              {place: []func(*identity.TenantMembership){placesIn(identity.PlaceSuspended, identity.PausedSwitchedOff)}},
		"the identifier is switched off": {
			place: []func(*identity.TenantMembership){paused}, address: identity.IdentifierSuspended,
		},
		"the identifier is taken back": {
			place: []func(*identity.TenantMembership){paused}, address: identity.IdentifierTakenBack,
		},
		"its day passed meanwhile": {place: []func(*identity.TenantMembership){paused, placesEnd(placesNow, placesNow-placesDay)}, over: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme, alice := b.company("acme"), b.person("alice", address)
			want := b.place(acme, alice, identity.RoleMember, tc.place...)
			if tc.address != "" {
				b.state(b.id(address), tc.address)
			}
			which := identity.Places{UserID: alice}

			n, err := b.s.Restore(b.ctx, which, identity.PausedSwitchedOff)
			require.NoError(t, err)
			var told placesTold
			switch {
			case tc.restored:
				assert.Equal(t, 1, n)
				want.Status, want.PausedReason, want.UpdatedAtMs = identity.PlaceActive, "", placesNow
				told.events, told.lines = []string{"member.restored acme alice member"}, []string{"acme alice restored member active"}
			case tc.over:
				assert.Zero(t, n)
				want.PausedReason, want.UpdatedAtMs = identity.PausedEnded, placesNow
				told.events, told.lines = []string{"member.ended acme alice member"}, []string{"acme alice paused member paused reason=ended"}
			default:
				assert.Zero(t, n)
			}
			b.is(want)
			assert.Equal(t, told, b.took())

			n, err = b.s.Restore(b.ctx, which, identity.PausedSwitchedOff)
			require.NoError(t, err)
			assert.Zero(t, n, "a second time there is nothing to open")
			b.is(want)
			assert.Empty(t, b.took())
		})
	}

	t.Run("in two companies", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, beta, alice := b.company("acme"), b.company("beta"), b.person("alice", address)
		b.place(acme, alice, identity.RoleMember, paused)
		b.place(beta, alice, identity.RoleGuest, paused)
		n, err := b.s.Restore(b.ctx, identity.Places{IdentifierID: b.id(address)}, identity.PausedSwitchedOff)
		require.NoError(t, err)
		assert.Equal(t, 2, n)
		assert.Equal(t, []string{"member.restored acme alice member", "member.restored beta alice guest"}, b.took().events)
	})
	t.Run("one paused as its day came stays so", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		want := b.place(b.company("acme"), b.person("alice", address), identity.RoleGuest,
			placesIn(identity.PlacePaused, identity.PausedEnded), placesEnd(placesNow-placesDay, 0))
		n, err := b.s.Restore(b.ctx, identity.Places{UserID: want.UserID}, identity.PausedEnded)
		require.NoError(t, err)
		assert.Zero(t, n)
		b.is(want)
		assert.Empty(t, b.took())
	})
	t.Run("a reason nobody knows", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		_, err := b.s.Restore(b.ctx, identity.Places{UserID: b.id("alice")}, "")
		placesFault(t, err)
	})
}

func TestEnd(t *testing.T) {
	t.Parallel()

	gone := []string{"lines acme alice", "groups acme alice", "asks acme alice", "recheck alice access_changed", "owned acme alice"}
	left := append([]string{"apps acme alice left", "visits acme/alice"}, gone...)
	leftAsOwner := append([]string{"apps acme alice left", "visits acme/alice", "leaves acme alice"}, gone...)
	owner := func(b *placesBench) { b.place(b.id("acme"), b.person("bob"), identity.RoleOwner) }
	closed := func(b *placesBench) { b.close(b.id("alice")) }
	cases := map[string]struct {
		role    string
		place   []func(*identity.TenantMembership)
		change  func(b *placesBench)
		by      string
		stays   bool
		asked   []string
		event   string
		line    string
		removed bool
	}{
		"a guest": {
			role: identity.RoleGuest, by: "bob", asked: left, event: "member.removed acme alice guest",
			line: "acme alice removed guest active", removed: true,
		},
		"by themselves": {
			role: identity.RoleMember, by: "alice", asked: left, event: "member.removed acme alice member",
			line: "acme alice left member active", removed: true,
		},
		"a paused one": {
			role: identity.RoleMember, place: []func(*identity.TenantMembership){placesIn(identity.PlacePaused, identity.PausedTakenBack)},
			by: "bob", asked: left, event: "member.removed acme alice member", line: "acme alice removed member paused", removed: true,
		},
		"a suspended one": {
			role: identity.RoleMember, place: []func(*identity.TenantMembership){placesIn(identity.PlaceSuspended, "")},
			by: "bob", asked: left, event: "member.removed acme alice member", line: "acme alice removed member suspended", removed: true,
		},
		"the only owner": {role: identity.RoleOwner, by: "alice", stays: true},
		"one of two owners": {
			role: identity.RoleOwner, change: owner, by: "bob", asked: leftAsOwner,
			event: "member.removed acme alice owner", line: "acme alice removed owner active", removed: true,
		},
		"a suspended owner is not the last one": {
			role: identity.RoleOwner, place: []func(*identity.TenantMembership){placesIn(identity.PlaceSuspended, "")}, change: owner, by: "bob",
			asked: leftAsOwner, event: "member.removed acme alice owner", line: "acme alice removed owner suspended", removed: true,
		},
		"the only owner, whose account is closed": {
			role: identity.RoleOwner, change: closed, asked: append(slices.Clone(leftAsOwner), "keys acme alice"),
			event: "member.ended acme alice owner", line: "acme alice account_closed owner active",
		},
		"a member whose account is closed": {
			role: identity.RoleMember, change: closed, asked: append(slices.Clone(left), "keys acme alice"),
			event: "member.ended acme alice member", line: "acme alice account_closed member active",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme, alice := b.company("acme"), b.person("alice", "alice@example.com")
			was := b.place(acme, alice, tc.role, tc.place...)
			elsewhere := b.place(b.company("beta"), alice, identity.RoleMember)
			if tc.change != nil {
				tc.change(b)
			}
			ctx := b.ctx
			if tc.by != "" {
				ctx = b.as(b.id(tc.by))
			}

			err := b.s.End(ctx, acme, alice)
			b.is(elsewhere)
			assert.Equal(t, tc.removed, b.removed(acme, alice))
			if tc.stays {
				placesRefused(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
				b.is(was)
				assert.Empty(t, b.took())
				return
			}
			require.NoError(t, err)
			assert.Nil(t, b.read(acme, alice))
			assert.Equal(t, placesTold{asked: tc.asked, events: []string{tc.event}, lines: []string{tc.line}}, b.took())

			require.NoError(t, b.s.End(ctx, acme, alice), "ending one that is not there is no error")
			assert.Empty(t, b.took())
		})
	}

	t.Run("nobody has heard of the account or the company", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		require.NoError(t, b.s.End(b.ctx, b.company("acme"), b.id("nobody")))
		require.NoError(t, b.s.End(b.ctx, b.id("none"), b.person("alice")))
		assert.Empty(t, b.took())
	})
	t.Run("twice at once", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		place := b.place(b.company("acme"), b.person("alice", "alice@example.com"), identity.RoleGuest)
		end := func() error { return b.s.End(b.ctx, place.TenantID, place.UserID) }
		for _, err := range placesAtOnce(end, end) {
			require.NoError(t, err)
		}
		assert.Equal(t, []string{"member.removed acme alice guest"}, b.took().events)
	})
	t.Run("a company does not read who closed an account", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		place := b.place(b.company("acme"), b.person("alice", "alice@example.com"), identity.RoleMember)
		b.close(place.UserID)
		require.NoError(t, b.s.End(b.fromHere(b.id("bob")), place.TenantID, place.UserID))
		assert.Equal(t, []string{"acme system"}, b.signs())
	})
	t.Run("a non-human identity", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		place := b.place(b.company("acme"), b.robot("builds", b.person("alice")), identity.RoleMember)
		require.NoError(t, b.s.End(b.ctx, place.TenantID, place.UserID))
		assert.Nil(t, b.read(place.TenantID, place.UserID))
		assert.True(t, b.removed(place.TenantID, place.UserID))
		assert.Equal(t, []string{
			"apps acme builds left", "visits acme/builds", "lines acme builds", "groups acme builds", "asks acme builds",
			"recheck builds access_changed", "stopped acme builds",
		}, b.took().asked)
	})
	t.Run("an area that fails keeps the place", func(t *testing.T) {
		t.Parallel()
		for _, area := range []string{"write", "audit", "apps", "visits", "lines", "groups", "asks", "recheck", "owned"} {
			b := newPlacesBench(t)
			place := b.place(b.company("acme"), b.person("alice", "alice@example.com"), identity.RoleMember)
			b.fails[area] = errPlaces
			require.ErrorIs(t, b.s.End(b.ctx, place.TenantID, place.UserID), errPlaces, area)
			b.is(place)
			assert.False(t, b.removed(place.TenantID, place.UserID), area)
			assert.Empty(t, b.took(), area)
		}
	})
}

// Whoever leaves while a person has them suspended stays out until a person lets them in. Whom only the directory had
// switched off, it brings back.
func TestLeavingDoesNotEndASuspension(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		place func(*identity.TenantMembership)
		by    string
		out   bool
	}{
		"suspended by a person, and left":          {placesOff(identity.SuspendedByPerson), "alice", true},
		"suspended by a person, and removed":       {placesOff(identity.SuspendedByPerson), "bob", true},
		"suspended before it was kept who did it":  {placesOff(""), "alice", true},
		"suspended by a person, and paused before": {placesPausedAndOff, "alice", true},
		"suspended by the directory, and removed":  {placesOff(identity.SuspendedByDirectory), "bob", false},
		"paused, which is no suspension, and left": {placesIn(identity.PlacePaused, identity.PausedTakenBack), "alice", false},
		"in until then, and removed":               {func(*identity.TenantMembership) {}, "bob", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme, alice := b.company("acme"), b.person("alice", "alice@acme.example")
			b.domain(acme, "acme.example")
			b.place(acme, alice, identity.RoleMember, tc.place)
			joins := func(source string) error {
				_, err := b.s.Join(b.ctx, identity.NewPlace{
					TenantID: acme, UserID: alice, IdentifierID: b.id("alice@acme.example"), Source: source, Role: identity.RoleMember,
				})
				return err
			}
			require.NoError(t, b.s.End(b.as(b.id(tc.by)), acme, alice))

			placesRefused(t, joins(identity.ByDomain), connect.CodePermissionDenied, refusal.MemberRemoved)
			if tc.out {
				b.took()
				for _, source := range []string{identity.ByDirectory, identity.BySignIn} {
					placesRefused(t, joins(source), connect.CodePermissionDenied, refusal.MemberSuspended)
				}
				assert.Nil(t, b.read(acme, alice))
				assert.True(t, b.removed(acme, alice))
				assert.Empty(t, b.took())
				require.NoError(t, joins(identity.ByAdding), "a person lets them in")
				require.NoError(t, b.s.End(b.as(b.id(tc.by)), acme, alice))
			}
			require.NoError(t, joins(identity.ByDirectory), "the directory lets in whom no person has suspended")
			assert.False(t, b.removed(acme, alice))
		})
	}
}

// placesPausedAndOff is a place that was paused when a person suspended it.
func placesPausedAndOff(place *identity.TenantMembership) {
	placesOff(identity.SuspendedByPerson)(place)
	place.PausedReason = identity.PausedTakenBack
}

func TestStop(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		role   string
		place  func(*identity.TenantMembership)
		owners bool
		reason refusal.Reason
		code   connect.Code
		same   bool
	}{
		"active":                     {role: identity.RoleMember, place: placesIn(identity.PlaceActive, "")},
		"paused, and keeps why":      {role: identity.RoleMember, place: placesIn(identity.PlacePaused, identity.PausedTakenBack)},
		"suspended already":          {role: identity.RoleMember, place: placesOff(identity.SuspendedByPerson), same: true},
		"one of two owners":          {role: identity.RoleOwner, place: placesIn(identity.PlaceActive, ""), owners: true},
		"a paused owner":             {role: identity.RoleOwner, place: placesIn(identity.PlacePaused, identity.PausedTakenBack), owners: true},
		"the only owner":             {role: identity.RoleOwner, place: placesIn(identity.PlaceActive, ""), code: connect.CodeFailedPrecondition, reason: refusal.MemberLastOwner},
		"one that waits":             {role: identity.RoleMember, place: placesIn(identity.PlacePending, ""), code: connect.CodeNotFound, reason: refusal.MemberUnknown},
		"one that lapsed":            {role: identity.RoleMember, place: placesIn(identity.PlaceInactive, ""), code: connect.CodeNotFound, reason: refusal.MemberUnknown},
		"an owner whose day is past": {role: identity.RoleOwner, place: placesEnd(placesNow-1, 0)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme, alice := b.company("acme"), b.person("alice", "alice@example.com")
			want := b.place(acme, alice, tc.role, tc.place)
			if tc.owners {
				b.place(acme, b.person("bob"), identity.RoleOwner)
			}
			err := b.s.Stop(b.ctx, acme, alice)
			switch {
			case tc.reason != "":
				placesRefused(t, err, tc.code, tc.reason)
			case tc.same:
				require.NoError(t, err)
			default:
				require.NoError(t, err)
				want.Status, want.SuspendedBy, want.UpdatedAtMs = identity.PlaceSuspended, identity.SuspendedByPerson, placesNow
				asked := []string{"apps acme alice suspended", "visits acme/alice", "stopped acme alice"}
				if tc.role == identity.RoleOwner {
					asked = slices.Insert(asked, 2, "leaves acme alice")
				}
				assert.Equal(t, placesTold{
					asked: asked, events: []string{"member.suspended acme alice " + tc.role},
					lines: []string{"acme alice suspended " + tc.role + " suspended"},
				}, b.took())
			}
			b.is(want)
			assert.Empty(t, b.took())
		})
	}

	t.Run("one that the directory suspended is a person's from then on", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		want := b.place(b.company("acme"), b.person("alice", "alice@example.com"), identity.RoleMember, placesOff(identity.SuspendedByDirectory))
		require.NoError(t, b.s.Stop(b.ctx, want.TenantID, want.UserID))
		want.SuspendedBy, want.UpdatedAtMs = identity.SuspendedByPerson, placesNow
		b.is(want)
		assert.Equal(t, placesTold{lines: []string{"acme alice suspended_by_person member suspended"}}, b.took())
		require.NoError(t, b.s.Stop(b.ctx, want.TenantID, want.UserID))
		b.is(want)
		assert.Empty(t, b.took())
	})
	t.Run("the directory takes nothing over from a person", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		want := b.place(b.company("acme"), b.person("alice", "alice@example.com"), identity.RoleMember, placesOff(identity.SuspendedByPerson))
		require.NoError(t, b.s.stop(b.ctx, want.TenantID, want.UserID, identity.SuspendedByDirectory))
		b.is(want)
		assert.Empty(t, b.took())
	})
	t.Run("no place", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		placesRefused(t, b.s.Stop(b.ctx, b.company("acme"), b.person("alice")), connect.CodeNotFound, refusal.MemberUnknown)
	})
	t.Run("a non-human identity, whose sessions there end", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		place := b.place(b.company("acme"), b.robot("builds", b.person("alice")), identity.RoleMember)
		require.NoError(t, b.s.Stop(b.ctx, place.TenantID, place.UserID))
		assert.Equal(t, []string{"apps acme builds suspended", "visits acme/builds", "stopped acme builds"}, b.took().asked)
	})
	t.Run("it is undone with the transaction it joined", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		place := b.place(b.company("acme"), b.person("alice", "alice@example.com"), identity.RoleMember)
		err := b.db.InTx(b.ctx, func(ctx context.Context) error {
			if err := b.s.Stop(ctx, place.TenantID, place.UserID); err != nil {
				return err
			}
			return errPlaces
		})
		require.ErrorIs(t, err, errPlaces)
		b.is(place)
		assert.Empty(t, b.took())
	})
}

func TestSetRole(t *testing.T) {
	t.Parallel()

	const month = 30
	type change = func(*identity.TenantMembership)
	cases := map[string]struct {
		from   string
		place  []change
		owners bool
		full   bool
		role   string
		duties []string
		// want is what is different about the place, but for its role and when it was changed.
		want   change
		same   bool
		code   connect.Code
		reason refusal.Reason
		line   string
	}{
		"a member becomes an admin with duties": {
			from: identity.RoleMember, role: identity.RoleAdmin, duties: []string{identity.DutySecurity, identity.DutyDomains},
			want: placesDuties(identity.DutyDomains, identity.DutySecurity),
			line: "role_changed admin active duties=domains,security from=member to=admin",
		},
		"an admin gets other duties": {
			from: identity.RoleAdmin, place: []change{placesDuties(identity.DutyPeople)}, role: identity.RoleAdmin,
			duties: []string{identity.DutyDomains}, want: placesDuties(identity.DutyDomains),
			line: "role_changed admin active duties=domains from=admin to=admin",
		},
		"an owner becomes an admin beside another owner": {
			from: identity.RoleOwner, owners: true, role: identity.RoleAdmin, line: "role_changed admin active duties= from=owner to=admin",
		},
		"the only owner": {
			from: identity.RoleOwner, role: identity.RoleAdmin, code: connect.CodeFailedPrecondition, reason: refusal.MemberLastOwner,
		},
		"a guest becomes a member and has no end": {
			from: identity.RoleGuest, place: []change{placesEnd(placesNow+placesDay, placesNow-placesDay)}, role: identity.RoleMember,
			want: placesEnd(0, 0), line: "role_changed member active duties= from=guest to=member",
		},
		"a member becomes a guest and gets the rule's end": {
			from: identity.RoleMember, role: identity.RoleGuest, want: placesEnd(placesNow+month*placesDay, placesNow),
			line: "role_changed guest active duties= from=member to=guest",
		},
		"a member becomes a guest where none are taken": {
			from: identity.RoleMember, full: true, role: identity.RoleGuest, code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotTaken,
		},
		"a member becomes an owner where no guests are taken": {
			from: identity.RoleMember, full: true, role: identity.RoleOwner, line: "role_changed owner active duties= from=member to=owner",
		},
		"the same again": {from: identity.RoleMember, role: identity.RoleMember, same: true},
		"the same duties in another order": {
			from: identity.RoleAdmin, place: []change{placesDuties(identity.DutySecurity, identity.DutyDomains)}, role: identity.RoleAdmin,
			duties: []string{identity.DutyDomains, identity.DutySecurity, identity.DutyDomains}, same: true,
		},
		"a guest again keeps the end": {
			from: identity.RoleGuest, place: []change{placesEnd(placesNow+placesDay, 0)}, role: identity.RoleGuest, same: true,
		},
		"a suspended one stays so": {
			from: identity.RoleMember, place: []change{placesIn(identity.PlaceSuspended, identity.PausedTakenBack)}, role: identity.RoleAdmin,
			line: "role_changed admin suspended duties= from=member to=admin",
		},
		"a paused one stays so": {
			from: identity.RoleMember, place: []change{placesIn(identity.PlacePaused, identity.PausedTakenBack)}, role: identity.RoleAdmin,
			line: "role_changed admin paused duties= from=member to=admin",
		},
		"one that waits": {
			from: identity.RoleMember, place: []change{placesIn(identity.PlacePending, "")}, role: identity.RoleAdmin,
			code: connect.CodeNotFound, reason: refusal.MemberUnknown,
		},
		"a role that is none":     {from: identity.RoleMember, role: "king", code: connect.CodeInternal},
		"a duty that is none":     {from: identity.RoleMember, role: identity.RoleAdmin, duties: []string{"tea"}, code: connect.CodeInternal},
		"duties without the role": {from: identity.RoleGuest, role: identity.RoleMember, duties: []string{identity.DutyPeople}, code: connect.CodeInternal},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme, alice := b.company("acme"), b.person("alice", "alice@example.com")
			b.ruled(acme, func(r *identity.TenantRule) { r.GuestsAllowed, r.GuestsEndAfterDays = !tc.full, month })
			want := b.place(acme, alice, tc.from, tc.place...)
			if tc.owners {
				b.place(acme, b.person("bob"), identity.RoleOwner)
			}

			got, err := b.s.SetRole(b.as(b.id("bob")), acme, alice, tc.role, tc.duties)
			if tc.code != 0 {
				if tc.reason == "" {
					placesFault(t, err)
				} else {
					placesRefused(t, err, tc.code, tc.reason)
				}
				assert.Zero(t, got)
				b.is(want)
				assert.Empty(t, b.took())
				return
			}
			require.NoError(t, err)
			told := b.took()
			if !tc.same {
				want.Role, want.RoleGrantedBy, want.UpdatedAtMs = tc.role, b.id("bob"), placesNow
				if tc.want != nil {
					tc.want(&want)
				}
				assert.Equal(t, []string{"acme alice " + tc.line}, told.lines)
				assert.Contains(t, told.asked, "recheck alice access_changed")
			} else {
				assert.Empty(t, told)
			}
			assert.Empty(t, told.events, "a product hears of no role")
			assert.Equal(t, want, got)
			b.is(want)
		})
	}

	t.Run("no place", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		_, err := b.s.SetRole(b.ctx, b.company("acme"), b.person("alice"), identity.RoleMember, nil)
		placesRefused(t, err, connect.CodeNotFound, refusal.MemberUnknown)
	})
	t.Run("in a company that is suspended", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		place := b.place(b.company("acme"), b.person("alice"), identity.RoleMember)
		b.turn(place.TenantID, "suspended")
		got, err := b.s.SetRole(b.ctx, place.TenantID, place.UserID, identity.RoleOwner, nil)
		require.NoError(t, err)
		b.is(got)
	})
	t.Run("two owners lowered at once leave one", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme := b.company("acme")
		lower := func(name string) func() error {
			b.place(acme, b.person(name), identity.RoleOwner)
			return func() error {
				_, err := b.s.SetRole(b.ctx, acme, b.id(name), identity.RoleMember, nil)
				return err
			}
		}
		placesOneRefused(t, placesAtOnce(lower("alice"), lower("bob")))
		owners, err := b.s.d.Memberships.Owners(b.ctx, b.project, acme, placesNow)
		require.NoError(t, err)
		assert.Len(t, owners, 1)
	})
}

// placesOneRefused checks that of two calls that would take both owners from a company, one was refused.
func placesOneRefused(t *testing.T, errs []error) {
	t.Helper()
	refused := slices.DeleteFunc(slices.Clone(errs), func(err error) bool { return err == nil })
	if assert.Len(t, refused, 1) {
		placesRefused(t, refused[0], connect.CodeFailedPrecondition, refusal.MemberLastOwner)
	}
}

func TestSetRoleTellsTheOthers(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		from   string
		has    []string
		role   string
		duties []string
		status string
		asked  []string
	}{
		"an owner is no more past the rule": {
			from: identity.RoleOwner, role: identity.RoleAdmin, asked: []string{"leaves acme alice", "recheck alice access_changed"},
		},
		"an owner becomes a member": {
			from: identity.RoleOwner, role: identity.RoleMember,
			asked: []string{"leaves acme alice", "stopped acme alice", "recheck alice access_changed"},
		},
		"an owner becomes an admin without the duty": {
			from: identity.RoleOwner, role: identity.RoleAdmin, duties: []string{identity.DutyPeople},
			asked: []string{"leaves acme alice", "stopped acme alice", "recheck alice access_changed"},
		},
		"an admin with every duty loses it": {
			from: identity.RoleAdmin, role: identity.RoleAdmin, duties: []string{identity.DutyPeople},
			asked: []string{"stopped acme alice", "recheck alice access_changed"},
		},
		"an admin with the duty becomes a member": {
			from: identity.RoleAdmin, has: []string{identity.DutyNonHuman}, role: identity.RoleMember,
			asked: []string{"stopped acme alice", "recheck alice access_changed"},
		},
		"an admin keeps the duty": {
			from: identity.RoleAdmin, has: []string{identity.DutyNonHuman, identity.DutyPeople}, role: identity.RoleAdmin,
			duties: []string{identity.DutyNonHuman}, asked: []string{"recheck alice access_changed"},
		},
		"an admin who never had it": {
			from: identity.RoleAdmin, has: []string{identity.DutyPeople}, role: identity.RoleMember,
			asked: []string{"recheck alice access_changed"},
		},
		"a suspended admin's keys are stopped already": {
			from: identity.RoleAdmin, role: identity.RoleMember, status: identity.PlaceSuspended,
			asked: []string{"recheck alice access_changed"},
		},
		"a member becomes an owner": {
			from: identity.RoleMember, role: identity.RoleOwner, asked: []string{"recheck alice access_changed"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme, alice := b.company("acme"), b.person("alice")
			b.place(acme, alice, tc.from, func(m *identity.TenantMembership) {
				m.Duties = append(m.Duties, tc.has...)
				if tc.status != "" {
					m.Status = tc.status
				}
			})
			b.place(acme, b.person("bob"), identity.RoleOwner)
			_, err := b.s.SetRole(b.ctx, acme, alice, tc.role, tc.duties)
			require.NoError(t, err)
			assert.Equal(t, tc.asked, b.took().asked)
		})
	}

	for _, area := range []string{"leaves", "stopped", "recheck", "audit"} {
		t.Run("the role stays where one fails: "+area, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme := b.company("acme")
			was := b.place(acme, b.person("alice"), identity.RoleOwner)
			b.place(acme, b.person("bob"), identity.RoleOwner)
			b.fails[area] = errPlaces
			_, err := b.s.SetRole(b.ctx, acme, was.UserID, identity.RoleMember, nil)
			require.ErrorIs(t, err, errPlaces)
			b.is(was)
			assert.Empty(t, b.took())
		})
	}
}

// holds runs holdAny, or hold, in a transaction of its own.
func (b *placesBench) holds(hold func(ctx context.Context, tenantID, domain string) (held, error), tenantID, domain string) (h held, err error) {
	err = b.db.InTx(b.ctx, func(ctx context.Context) error {
		h, err = hold(ctx, tenantID, domain)
		return err
	})
	return h, err
}

func TestHold(t *testing.T) {
	t.Parallel()
	b := newPlacesBench(t)
	b.company("claimed")
	b.turn(b.company("latent"), "latent")
	b.turn(b.company("suspended"), "suspended")
	b.ruled(b.id("claimed"), func(r *identity.TenantRule) { r.GuestsEndAfterDays = 7 })

	for _, name := range []string{"claimed", "latent"} {
		h, err := b.holds(b.s.hold, b.id(name), "")
		require.NoError(t, err, name)
		assert.Equal(t, b.id(name), h.company.ID)
		assert.Equal(t, b.id(name), h.rule.TenantID)
		assert.Nil(t, h.controller)
	}

	_, suspended := b.holds(b.s.hold, b.id("suspended"), "")
	_, none := b.holds(b.s.hold, b.id("none"), "")
	placesRefused(t, suspended, connect.CodePermissionDenied, refusal.TenantNotMember)
	assert.Equal(t, none, suspended, "nobody learns that a company is there and suspended")

	t.Run("for the area of non-human identities", func(t *testing.T) {
		require.NoError(t, b.db.InTx(b.ctx, func(ctx context.Context) error {
			rule, err := b.s.Hold(ctx, b.id("claimed"))
			assert.EqualValues(t, 7, rule.GuestsEndAfterDays)
			return err
		}))
		placesRefused(t, b.db.InTx(b.ctx, func(ctx context.Context) error {
			_, err := b.s.Hold(ctx, b.id("suspended"))
			return err
		}), connect.CodePermissionDenied, refusal.TenantNotMember)
	})
}

func TestHoldAny(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		tenant, domain string
		controller     string
		none           bool
	}{
		"no domain":                       {tenant: "beta"},
		"a domain nobody verified":        {tenant: "beta", domain: "example.com"},
		"a domain somebody only added":    {tenant: "beta", domain: "pending.example"},
		"the company's own":               {tenant: "acme", domain: "acme.example"},
		"the company's own, by an alias":  {tenant: "acme", domain: "acme-old.example"},
		"another company's":               {tenant: "beta", domain: "acme.example", controller: "acme"},
		"another company's, by an alias":  {tenant: "beta", domain: "acme-old.example", controller: "acme"},
		"a suspended company":             {tenant: "gamma"},
		"a suspended company controls it": {tenant: "beta", domain: "gamma.example", controller: "gamma"},
		"no such company":                 {tenant: "none", none: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme, beta, gamma := b.company("acme"), b.company("beta"), b.company("gamma")
			main := b.domain(acme, "acme.example")
			b.domain(acme, "acme-old.example", func(d *identity.Domain) { d.AliasOfDomainID = main })
			b.domain(acme, "pending.example", func(d *identity.Domain) { d.Status, d.VerifiedAtMs = "pending", 0 })
			b.domain(gamma, "gamma.example")
			for _, company := range []string{acme, beta, gamma} {
				b.ruled(company, func(r *identity.TenantRule) { r.GuestsEndAfterDays = 7 })
			}
			b.turn(gamma, "suspended")

			h, err := b.holds(b.s.holdAny, b.id(tc.tenant), tc.domain)
			if tc.none {
				placesRefused(t, err, connect.CodePermissionDenied, refusal.TenantNotMember)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, b.id(tc.tenant), h.company.ID)
			assert.Equal(t, b.id(tc.tenant), h.rule.TenantID)
			if tc.controller == "" {
				assert.Nil(t, h.controller)
				return
			}
			require.NotNil(t, h.controller)
			assert.Equal(t, b.id(tc.controller), h.controller.TenantID)
			assert.Equal(t, b.id(tc.controller), h.controller.Rule.TenantID)
			assert.EqualValues(t, 7, h.controller.Rule.GuestsEndAfterDays)
		})
	}

	t.Run("another verifies the domain between the reads", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t, placesConns)
		acme, beta := b.company("acme"), b.company("beta")
		b.between = func() { b.domain(acme, "acme.example") }
		_, err := b.holds(b.s.holdAny, beta, "acme.example")
		placesRefused(t, err, connect.CodeAborted, refusal.TenantConcurrentChange)

		h, err := b.holds(b.s.holdAny, beta, "acme.example")
		require.NoError(t, err)
		require.NotNil(t, h.controller, "the next try finds it")
	})
	t.Run("the same two companies from either side", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		acme, beta := b.company("acme"), b.company("beta")
		b.domain(acme, "acme.example")
		b.domain(beta, "beta.example")
		for range 50 {
			for _, err := range placesAtOnce(
				func() error { _, err := b.holds(b.s.holdAny, acme, "beta.example"); return err },
				func() error { _, err := b.holds(b.s.holdAny, beta, "acme.example"); return err },
			) {
				require.NoError(t, err)
			}
		}
	})
}

func TestShut(t *testing.T) {
	t.Parallel()

	shut := func(b *placesBench, place identity.TenantMembership, why string) error {
		return b.db.InTx(b.ctx, func(ctx context.Context) error { return b.s.shut(ctx, place, why) })
	}
	cases := map[string]struct {
		role  string
		why   string
		asked []string
	}{
		"a guest": {
			role: identity.RoleGuest, why: shutPaused, asked: []string{"apps acme alice paused", "visits acme/alice", "stopped acme alice"},
		},
		"an owner goes off those who come in past the rule": {
			role: identity.RoleOwner, why: shutSuspended,
			asked: []string{"apps acme alice suspended", "visits acme/alice", "leaves acme alice", "stopped acme alice"},
		},
		"an admin with the duty for non-human identities": {
			role: identity.RoleAdmin, why: shutSuspended, asked: []string{"apps acme alice suspended", "visits acme/alice", "stopped acme alice"},
		},
		"somebody who left has no keys to stop": {
			role: identity.RoleAdmin, why: shutLeft, asked: []string{"apps acme alice left", "visits acme/alice"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme, alice := b.company("acme"), b.person("alice")
			place := b.place(acme, alice, tc.role, placesIn(identity.PlaceSuspended, ""))
			b.place(b.company("beta"), alice, tc.role)
			require.NoError(t, shut(b, place, tc.why))
			assert.Equal(t, placesTold{asked: tc.asked}, b.took(), "another company is asked nothing of")
		})
	}
	for _, area := range []string{"apps", "visits", "leaves", "stopped"} {
		t.Run("the change fails with "+area, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			acme := b.company("acme")
			place := b.place(acme, b.person("alice"), identity.RoleOwner)
			b.place(acme, b.person("bob"), identity.RoleOwner)
			b.fails[area] = errPlaces
			require.ErrorIs(t, b.s.Stop(b.ctx, acme, place.UserID), errPlaces)
			b.is(place)
			assert.Empty(t, b.took())
		})
	}
}

func TestNews(t *testing.T) {
	t.Parallel()

	news := func(b *placesBench, place identity.TenantMembership, change string) error {
		return b.db.InTx(b.ctx, func(ctx context.Context) error { return b.s.news(ctx, &place, place, change, nil) })
	}
	t.Run("one event and one line", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		place := b.place(b.company("acme"), b.person("alice", "alice@example.com"), identity.RoleGuest)
		require.NoError(t, news(b, place, changeJoined))
		assert.Equal(t, placesTold{
			events: []string{"member.joined acme alice guest"}, lines: []string{"acme alice joined guest active"},
		}, b.took())
		logged := b.logs.FilterMessage("member_changed").All()
		if assert.Len(t, logged, 1) {
			said := logged[0].ContextMap()
			assert.Equal(t, place.UserID, said["user_id"])
			assert.Equal(t, changeJoined, said["change"])
			assert.NotContains(t, fmt.Sprint(said), "@", "no address is logged")
		}
	})
	t.Run("a line only", func(t *testing.T) {
		t.Parallel()
		b := newPlacesBench(t)
		place := b.place(b.company("acme"), b.person("alice"), identity.RoleGuest)
		require.NoError(t, news(b, place, changeRole))
		assert.Equal(t, placesTold{lines: []string{"acme alice role_changed guest active"}}, b.took())
	})
	for _, area := range []string{"write", "audit"} {
		t.Run("the change fails with "+area, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t)
			place := b.place(b.company("acme"), b.person("alice"), identity.RoleGuest)
			b.fails[area] = errPlaces
			require.ErrorIs(t, news(b, place, changeJoined), errPlaces)
			assert.Empty(t, b.took())
			assert.Empty(t, b.logs.All(), "nothing changed, so nothing is logged")
		})
	}
}

func TestPlaceNews(t *testing.T) {
	t.Parallel()

	place := identity.TenantMembership{
		ID: "place", ProjectID: "project", TenantID: "acme", UserID: "alice", IdentifierID: "mail", Role: identity.RoleMember,
		Status: identity.PlaceActive,
	}
	cases := map[string]struct {
		change  string
		details map[string]string
		event   string
	}{
		"joined":                        {change: changeJoined, event: "member.joined"},
		"paused":                        {change: changePaused, details: map[string]string{"reason": pausedTakenBack}, event: "member.paused"},
		"paused as its day came":        {change: changePaused, details: map[string]string{"reason": pausedEnded}, event: "member.ended"},
		"restored":                      {change: changeRestored, event: "member.restored"},
		"suspended":                     {change: changeSuspended, event: "member.suspended"},
		"removed":                       {change: changeRemoved, event: "member.removed"},
		"left":                          {change: changeLeft, event: "member.removed"},
		"the place of a closed account": {change: changeClosed, event: "member.ended"},
		"moved":                         {change: changeMoved, details: map[string]string{"from": "mail", "to": "other"}},
		"asked by another address":      {change: changeAsked},
		"an end was set":                {change: changeEnd},
		"another role":                  {change: changeRole, details: map[string]string{"from": "guest", "to": "member"}},
		"its account was reset":         {change: changeReset},
		"details are kept beside its own, and never in their place": {
			change: changeInvited, details: map[string]string{"more": "said", "change": "nothing"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			given := maps.Clone(tc.details)
			event, line, err := placeNews(&place, place, tc.change, tc.details)
			require.NoError(t, err)
			assert.Equal(t, given, tc.details, "the caller's own details stay")
			assert.Equal(t, identity.Event{
				Type: tc.event, ProjectID: "project", TenantID: "acme", UserID: "alice", Role: identity.RoleMember,
			}, event)

			want := map[string]string{}
			maps.Copy(want, tc.details)
			want["change"], want["role"], want["status"] = tc.change, identity.RoleMember, identity.PlaceActive
			said, _, err := placesSaid(line.Details)
			require.NoError(t, err)
			assert.Equal(t, want, said)
			line.Details = nil
			assert.Equal(t, identity.AuditEvent{
				ProjectID: "project", TenantID: "acme", EventType: "member_changed", Target: "alice", Success: true,
			}, line, "there is no address on it")
		})
	}
}

func TestPlaceChanges(t *testing.T) {
	t.Parallel()
	// The end is 2 January 2030, a quarter of a second after noon.
	const endsAtMs = 1893585600250
	place := func(change ...func(*identity.TenantMembership)) identity.TenantMembership {
		p := identity.TenantMembership{UserID: "alice", Role: identity.RoleMember, Status: identity.PlaceActive, IdentifierID: "mail", Duties: []string{}}
		for _, c := range change {
			c(&p)
		}
		return p
	}
	admin := func(duties ...string) func(*identity.TenantMembership) {
		return func(p *identity.TenantMembership) {
			p.Role, p.Duties = identity.RoleAdmin, append([]string{}, duties...)
		}
	}
	guest := func(p *identity.TenantMembership) { p.Role, p.EndsAtMs = identity.RoleGuest, endsAtMs }
	was := func(change ...func(*identity.TenantMembership)) *identity.TenantMembership {
		p := place(change...)
		return &p
	}
	for name, c := range map[string]struct {
		was    *identity.TenantMembership
		now    identity.TenantMembership
		change string
		want   []string
	}{
		"nothing of it": {was(), place(func(p *identity.TenantMembership) { p.Status = identity.PlaceSuspended }), changeSuspended, nil},
		"a new guest": {nil, place(guest), changeJoined, []string{
			`ends_at:  -> "2030-01-02T12:00:00.25Z"`, `role:  -> "guest"`, "through:  -> ",
		}},
		"somebody who comes back": {was(admin()), place(), changeJoined, []string{`role:  -> "member"`, "through:  -> "}},
		"an admin for everything, and then for people alone": {was(admin()), place(admin("people")), changeRole, []string{
			`duties: [] -> ["people"]`,
		}},
		"a guest who is a member now": {was(guest), place(), changeRole, []string{
			`ends_at: "2030-01-02T12:00:00.25Z" -> `, `role: "guest" -> "member"`,
		}},
		"another address, which is not shown": {was(), place(func(p *identity.TenantMembership) { p.IdentifierID = "other" }), changeMoved, []string{
			"through:  -> ",
		}},
		"an identity that belongs by no address": {nil, place(func(p *identity.TenantMembership) { p.IdentifierID = "" }), changeJoined, []string{
			`role:  -> "member"`,
		}},
		"removed": {was(admin("people")), place(admin("people")), changeRemoved, []string{
			`duties: ["people"] -> `, `role: "admin" -> `, "through:  -> ",
		}},
		"left":                          {was(), place(), changeLeft, []string{`role: "member" -> `, "through:  -> "}},
		"the place of a closed account": {was(), place(), changeClosed, []string{`role: "member" -> `, "through:  -> "}},
	} {
		_, line, err := placeNews(c.was, c.now, c.change, nil)
		require.NoError(t, err, name)
		_, moved, err := placesSaid(line.Details)
		require.NoError(t, err, name)
		assert.Equal(t, c.want, moved, name)
		assert.NotContains(t, string(line.Details), `"mail"`, name)
		assert.Equal(t, c.want == nil, !strings.Contains(string(line.Details), "changes"), name)
	}
}

// TestTheListSaysWhatChangedOfAPlace goes through the life of a place and reads what each line says was changed.
func TestTheListSaysWhatChangedOfAPlace(t *testing.T) {
	t.Parallel()
	b := newPlacesBench(t)
	acme, alice := b.company("acme"), b.person("alice", "alice@example.com", "alice@work.example")
	b.place(acme, b.person("bob"), identity.RoleOwner)
	b.ruled(acme, func(r *identity.TenantRule) { r.GuestsAllowed = true })
	did := func(err error, want ...string) {
		t.Helper()
		require.NoError(t, err)
		assert.Equal(t, want, b.changes())
	}

	_, err := b.s.Join(b.ctx, identity.NewPlace{
		TenantID: acme, UserID: alice, IdentifierID: b.id("alice@example.com"), Source: identity.ByInvitation, Role: identity.RoleMember,
	})
	did(err, `role:  -> "member"`, "through:  -> ")
	_, err = b.s.SetRole(b.ctx, acme, alice, identity.RoleAdmin, []string{identity.DutyPeople})
	did(err, `duties:  -> ["people"]`, `role: "member" -> "admin"`)
	_, err = b.s.SetRole(b.ctx, acme, alice, identity.RoleMember, nil)
	did(err, `duties: ["people"] -> `, `role: "admin" -> "member"`)
	did(b.s.Move(b.ctx, acme, alice, b.id("alice@work.example")), "through:  -> ")
	did(b.s.Stop(b.ctx, acme, alice))
	did(b.s.End(b.ctx, acme, alice), `role: "member" -> `, "through:  -> ")
}

func TestJoined(t *testing.T) {
	t.Parallel()

	const (
		now  = placesNow
		then = placesNow - 10*placesDay
		// end is what the rule gives a guest who comes now.
		end = placesNow + 30*placesDay
	)
	place := func(change ...func(*identity.TenantMembership)) *identity.TenantMembership {
		m := &identity.TenantMembership{
			ID: "place", ProjectID: "project", TenantID: "acme", UserID: "alice", IdentifierID: "old", Source: identity.ByInvitation,
			Role: identity.RoleMember, Status: identity.PlaceActive, RoleGrantedBy: "bob", Duties: []string{}, CreatedAtMs: then, UpdatedAtMs: then,
		}
		for _, c := range change {
			c(m)
		}
		return m
	}
	role := func(role string) func(*identity.TenantMembership) {
		return func(m *identity.TenantMembership) { m.Role = role }
	}
	from := func(source string) func(*identity.TenantMembership) {
		return func(m *identity.TenantMembership) { m.Source = source }
	}
	asked := func(m *identity.TenantMembership) { m.AskedIdentifierID = "asked" }
	paused := placesIn(identity.PlacePaused, identity.PausedTakenBack)
	ended := placesIn(identity.PlacePaused, identity.PausedEnded)
	by := func(source, role string, duties ...string) identity.NewPlace {
		return identity.NewPlace{TenantID: "acme", UserID: "alice", IdentifierID: "new", Source: source, Role: role, Duties: duties}
	}
	until := func(p identity.NewPlace) identity.NewPlace {
		p.EndsAtMs = end
		return p
	}

	cases := map[string]struct {
		place  *identity.TenantMembership
		p      identity.NewPlace
		change string
		// want is what is different about the place that was there, but for when it changed. A place that begins anew is
		// checked whole.
		want   []func(*identity.TenantMembership)
		begins bool
		reason refusal.Reason
	}{
		"none":            {p: by(identity.ByDomain, identity.RoleMember), change: changeJoined, begins: true},
		"none, a guest":   {p: by(identity.ByInvitation, identity.RoleGuest), change: changeJoined, begins: true},
		"none, an admin":  {p: by(identity.ByInvitation, identity.RoleAdmin, identity.DutyPeople), change: changeJoined, begins: true},
		"one that waits":  {place: place(placesIn(identity.PlacePending, "")), p: by(identity.ByDomain, identity.RoleMember), change: changeJoined, begins: true},
		"one that lapsed": {place: place(placesIn(identity.PlaceInactive, ""), role(identity.RoleOwner)), p: by(identity.ByInvitation, identity.RoleGuest), change: changeJoined, begins: true},
		"suspended":       {place: place(placesIn(identity.PlaceSuspended, "")), p: by(identity.ByInvitation, identity.RoleMember), reason: refusal.MemberSuspended},
		"suspended while paused": {
			place: place(placesIn(identity.PlaceSuspended, identity.PausedEnded)), p: by(identity.ByDomain, identity.RoleMember),
			reason: refusal.MemberSuspended,
		},

		"a guest invited as a member": {
			place: place(role(identity.RoleGuest), placesEnd(end, then)), p: by(identity.ByInvitation, identity.RoleMember), change: changeRole,
			want: []func(*identity.TenantMembership){role(identity.RoleMember), placesEnd(0, 0), func(m *identity.TenantMembership) { m.IdentifierID = "new" }},
		},
		"a member invited as an admin": {
			place: place(), p: by(identity.ByInvitation, identity.RoleAdmin, identity.DutyDomains), change: changeRole,
			want: []func(*identity.TenantMembership){role(identity.RoleAdmin), placesDuties(identity.DutyDomains), func(m *identity.TenantMembership) { m.IdentifierID = "new" }},
		},
		"a member invited as a guest": {
			place: place(), p: by(identity.ByInvitation, identity.RoleGuest), change: changeMoved,
			want: []func(*identity.TenantMembership){func(m *identity.TenantMembership) { m.IdentifierID = "new" }},
		},
		"an owner invited as a member": {
			place: place(role(identity.RoleOwner)), p: by(identity.ByInvitation, identity.RoleMember), change: changeMoved,
			want: []func(*identity.TenantMembership){func(m *identity.TenantMembership) { m.IdentifierID = "new" }},
		},
		"one by the domain invited by another address": {
			place: place(from(identity.ByDomain), asked), p: by(identity.ByInvitation, identity.RoleMember), change: changeMoved,
			want: []func(*identity.TenantMembership){from(identity.ByInvitation), func(m *identity.TenantMembership) {
				m.IdentifierID, m.AskedIdentifierID = "new", ""
			}},
		},
		"one invited who signs in by the domain": {place: place(asked), p: by(identity.ByDomain, identity.RoleMember)},
		"an identity added again without an address": {
			place: place(), p: identity.NewPlace{TenantID: "acme", UserID: "alice", Source: identity.ByInvitation, Role: identity.RoleMember},
		},
		"the same again": {
			place: place(func(m *identity.TenantMembership) { m.IdentifierID = "new" }), p: by(identity.ByInvitation, identity.RoleMember),
		},
		"an active guest keeps the end": {
			place: place(role(identity.RoleGuest), placesEnd(now+1, then), func(m *identity.TenantMembership) { m.IdentifierID = "new" }),
			p:     until(by(identity.ByInvitation, identity.RoleGuest)),
		},
		"an active member keeps an end set by hand": {
			place: place(placesEnd(now+1, 0)), p: by(identity.ByInvitation, identity.RoleAdmin), change: changeRole,
			want: []func(*identity.TenantMembership){role(identity.RoleAdmin), func(m *identity.TenantMembership) { m.IdentifierID = "new" }},
		},

		"a paused member": {
			place: place(paused, asked), p: by(identity.ByInvitation, identity.RoleMember), change: changeRestored,
			want: []func(*identity.TenantMembership){placesIn(identity.PlaceActive, ""), func(m *identity.TenantMembership) {
				m.IdentifierID, m.AskedIdentifierID = "new", ""
			}},
		},
		"a paused admin keeps role and duties": {
			place: place(paused, role(identity.RoleAdmin), placesDuties(identity.DutyPeople)),
			p:     by(identity.ByInvitation, identity.RoleAdmin, identity.DutyDomains), change: changeRestored,
			want: []func(*identity.TenantMembership){placesIn(identity.PlaceActive, ""), func(m *identity.TenantMembership) { m.IdentifierID = "new" }},
		},
		"a paused member invited as an admin": {
			place: place(paused), p: by(identity.ByInvitation, identity.RoleAdmin, identity.DutyDomains), change: changeRestored,
			want: []func(*identity.TenantMembership){
				placesIn(identity.PlaceActive, ""), role(identity.RoleAdmin), placesDuties(identity.DutyDomains),
				func(m *identity.TenantMembership) { m.IdentifierID = "new" },
			},
		},
		"a paused guest gets a new end": {
			place: place(paused, role(identity.RoleGuest), placesEnd(now+1, then)), p: by(identity.ByInvitation, identity.RoleGuest),
			change: changeRestored,
			want: []func(*identity.TenantMembership){
				placesIn(identity.PlaceActive, ""), placesEnd(end, now), func(m *identity.TenantMembership) { m.IdentifierID = "new" },
			},
		},
		"a paused guest gets the end the invitation names": {
			place: place(paused, role(identity.RoleGuest), placesEnd(now+1, then)), p: until(by(identity.ByInvitation, identity.RoleGuest)),
			change: changeRestored,
			want: []func(*identity.TenantMembership){
				placesIn(identity.PlaceActive, ""), placesEnd(end, 0), func(m *identity.TenantMembership) { m.IdentifierID = "new" },
			},
		},
		"a paused guest back by the domain keeps an end set by hand": {
			place: place(paused, role(identity.RoleGuest), placesEnd(now+1, 0)), p: by(identity.ByDomain, identity.RoleMember),
			change: changeRestored,
			want: []func(*identity.TenantMembership){
				placesIn(identity.PlaceActive, ""), role(identity.RoleMember), func(m *identity.TenantMembership) { m.IdentifierID = "new" },
			},
		},

		"over, and back by the domain": {
			place: place(ended, placesEnd(now-1, 0)), p: by(identity.ByDomain, identity.RoleMember), reason: refusal.MemberEnded,
		},
		"over, not paused yet, and back by the domain": {
			place: place(placesEnd(now, 0)), p: by(identity.ByDomain, identity.RoleMember), reason: refusal.MemberEnded,
		},
		"over, and invited": {
			place: place(ended, role(identity.RoleGuest), placesEnd(now-1, then)), p: by(identity.ByInvitation, identity.RoleGuest),
			change: changeRestored,
			want: []func(*identity.TenantMembership){
				placesIn(identity.PlaceActive, ""), placesEnd(end, now), func(m *identity.TenantMembership) { m.IdentifierID = "new" },
			},
		},
		"over, not paused yet, and invited": {
			place: place(placesEnd(now, 0)), p: by(identity.ByInvitation, identity.RoleMember), change: changeRestored,
			want: []func(*identity.TenantMembership){placesEnd(0, 0), func(m *identity.TenantMembership) { m.IdentifierID = "new" }},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var was *identity.TenantMembership
			if tc.place != nil {
				kept := *tc.place
				was = &kept
			}
			got, change, err := joined(tc.place, tc.p, end, now)
			assert.Equal(t, was, tc.place, "the place it was given stays")
			if tc.reason != "" {
				placesRefused(t, err, connect.CodePermissionDenied, tc.reason)
				assert.Empty(t, change)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.change, change)

			var want identity.TenantMembership
			switch {
			case tc.begins:
				require.NotEmpty(t, got.ID)
				want = identity.TenantMembership{
					ID: got.ID, TenantID: "acme", UserID: "alice", IdentifierID: "new", Source: tc.p.Source, Role: tc.p.Role,
					Status: identity.PlaceActive, Duties: append([]string{}, tc.p.Duties...), CreatedAtMs: now, UpdatedAtMs: now,
				}
				if was != nil {
					want.ID, want.ProjectID, want.CreatedAtMs = was.ID, was.ProjectID, was.CreatedAtMs
				}
				if tc.p.Role == identity.RoleGuest {
					want.EndsAtMs, want.EndCountsFromMs = end, now
				}
			default:
				want = *was
				for _, c := range tc.want {
					c(&want)
				}
				if tc.change != "" {
					want.UpdatedAtMs = now
				}
			}
			assert.Equal(t, want, got)
		})
	}
}

func TestOnlyOwner(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		owners []string
		want   bool
	}{
		"the only one":      {owners: []string{"alice"}, want: true},
		"one of two":        {owners: []string{"alice", "bob"}},
		"not among them":    {owners: []string{"bob"}},
		"no owners at all":  {},
		"the same id twice": {owners: []string{"alice", "alice"}, want: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, onlyOwner(tc.owners, "alice"))
		})
	}
}

func TestHigherRole(t *testing.T) {
	t.Parallel()
	// The lowest first. A word that is no role is lower than any.
	rising := []string{"king", identity.RoleGuest, identity.RoleMember, identity.RoleAdmin, identity.RoleOwner}
	for i, lower := range rising {
		for _, higher := range rising[i:] {
			assert.Equal(t, higher, higherRole(lower, higher), "%s and %s", lower, higher)
			assert.Equal(t, higher, higherRole(higher, lower), "%s and %s", higher, lower)
		}
	}
	assert.Equal(t, identity.RoleGuest, higherRole("", identity.RoleGuest))
	assert.Empty(t, higherRole("", ""))
}

func TestLetElsewhere(t *testing.T) {
	t.Parallel()
	by := func(word string, tenantIDs ...string) *identity.Controller {
		return &identity.Controller{
			TenantID: "acme", Rule: identity.TenantRule{GuestsElsewhere: word, GuestsElsewhereTenantIDs: tenantIDs},
		}
	}
	cases := map[string]struct {
		controller *identity.Controller
		want       bool
	}{
		"nobody controls it":        {want: true},
		"anywhere":                  {controller: by(identity.GuestsElsewhereAnywhere), want: true},
		"named, and among them":     {controller: by(identity.GuestsElsewhereNamed, "gamma", "beta"), want: true},
		"named, and not among them": {controller: by(identity.GuestsElsewhereNamed, "gamma")},
		"named, and none is":        {controller: by(identity.GuestsElsewhereNamed)},
		"nowhere":                   {controller: by(identity.GuestsElsewhereNowhere)},
		"nowhere, with names left":  {controller: by(identity.GuestsElsewhereNowhere, "beta")},
		"an empty word":             {controller: by("")},
		"a word nobody knows":       {controller: by("everywhere", "beta")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, letElsewhere(tc.controller, "beta"))
		})
	}
}

func TestGuestEnd(t *testing.T) {
	t.Parallel()
	const asked = placesNow + 400*placesDay
	cases := map[string]struct {
		days  int32
		role  string
		asked int64
		want  int64
	}{
		"a member":                 {days: 30, role: identity.RoleMember, asked: asked},
		"an owner":                 {days: 30, role: identity.RoleOwner},
		"a guest with neither":     {role: identity.RoleGuest},
		"a guest with days":        {days: 30, role: identity.RoleGuest, want: placesNow + 30*placesDay},
		"a guest with a moment":    {role: identity.RoleGuest, asked: asked, want: asked},
		"a guest with both":        {days: 30, role: identity.RoleGuest, asked: asked, want: asked},
		"the most days there are":  {days: math.MaxInt32, role: identity.RoleGuest, want: placesNow + math.MaxInt32*placesDay},
		"days no rule should have": {days: -1, role: identity.RoleGuest},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, guestEnd(identity.TenantRule{GuestsEndAfterDays: tc.days}, tc.role, tc.asked, placesNow))
		})
	}
}

func TestOurDomain(t *testing.T) {
	t.Parallel()
	domains := []identity.Domain{
		{ID: "main", Domain: "acme.example", Status: "verified"},
		{ID: "alias", Domain: "acme-old.example", Status: "verified", AliasOfDomainID: "main"},
		{ID: "pending", Domain: "pending.example", Status: "pending"},
		{ID: "punycode", Domain: "xn--bcher-kva.example", Status: "verified"},
	}
	cases := map[string]struct {
		address           string
		domains           []identity.Domain
		domain, standsFor string
	}{
		"a verified one":                {address: "alice@acme.example", domains: domains, domain: "acme.example"},
		"one that is not verified":      {address: "alice@pending.example", domains: domains},
		"an alias":                      {address: "alice@acme-old.example", domains: domains, domain: "acme-old.example", standsFor: "acme.example"},
		"a subdomain":                   {address: "alice@mail.acme.example", domains: domains},
		"a longer name that ends alike": {address: "alice@notacme.example", domains: domains},
		"another domain":                {address: "alice@example.com", domains: domains},
		"no at sign":                    {address: "acme.example", domains: domains},
		"two at signs":                  {address: `"alice@example.com"@acme.example`, domains: domains, domain: "acme.example"},
		"nothing behind the at sign":    {address: "alice@", domains: domains},
		"capitals":                      {address: "Alice@ACME.Example", domains: domains, domain: "acme.example"},
		"letters of another alphabet":   {address: "alice@bücher.example", domains: domains, domain: "xn--bcher-kva.example"},
		"no domains":                    {address: "alice@acme.example"},
		"nothing":                       {domains: domains},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			domain, standsFor := ourDomain(tc.domains, tc.address)
			assert.Equal(t, tc.domain, domain)
			assert.Equal(t, tc.standsFor, standsFor)
		})
	}
}
