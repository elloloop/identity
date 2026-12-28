package directory

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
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

// When things happen in these tests: the companies verified their domains, their directories sent people, and now.
const (
	joinerVerified = int64(1_000_000)
	joinerSent     = int64(2_000_000)
	joinerNow      = int64(3_000_000)
)

var errJoinerFault = errors.New("the test makes it fail")

// joinerBench is the service on the real tables, with two companies that each verified one domain and have a directory.
// What other areas do to accounts, places and addresses, its fakes do in the real tables too, so what a test finds
// there is what the service asked for, and is undone with the transaction it was asked in.
type joinerBench struct {
	*Service
	db         *store.DB
	logs       *observer.ObservedLogs
	domains    *store.Domains
	names      *joinerNames
	accounts   *joinerAccounts
	members    *joinerMembers
	leaving    *joinerLeaving
	inviter    *joinerInviter
	keeper     *joinerKeeper
	proofs     *joinerProofs
	events     *joinerEvents
	acme, beta string
}

func newJoinerBench(t *testing.T, change ...func(*pgxpool.Config)) (*joinerBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	project := identity.ProjectOf(ctx)
	project.Ways.DirectoryHoldAbove = 1000
	project.Ways.Times.DirectoryHoldSeconds = 600
	ctx = identity.WithProject(ctx, project)

	core, logs := observer.New(zapcore.InfoLevel)
	domains := store.NewDomains(db)
	rules := &joinerRules{domains: domains}
	names := &joinerNames{rules: rules}
	b := &joinerBench{
		db: db, logs: logs, domains: domains, names: names,
		accounts: &joinerAccounts{db: db, names: names, rows: store.NewIdentifiers(db)},
		members:  &joinerMembers{db: db, places: store.NewMemberships(db)},
		inviter:  &joinerInviter{names: names, open: map[string]bool{}},
		proofs:   &joinerProofs{},
		events:   &joinerEvents{},
	}
	b.keeper = &joinerKeeper{db: db, accounts: b.accounts}
	b.leaving = &joinerLeaving{b: b}
	b.Service = New(Deps{
		DB: db, Tokens: store.NewDirectoryTokens(db), People: store.NewDirectoryPeople(db),
		ProjectTokens: store.NewProjectSCIMTokens(db), Names: names, Users: store.NewUsers(db), Keeper: b.keeper,
		Places: store.NewMemberships(db), Inviter: b.inviter, Accounts: b.accounts, Rules: rules, Members: b.members,
		Leaving: b.leaving, Proofs: b.proofs, Events: b.events, Groups: store.NewDirectoryGroups(db), Logger: zap.New(core),
		Served: true,
	})
	b.now = func() int64 { return joinerNow }
	b.acme, b.beta = b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	b.verified(ctx, t, b.acme, "acme.example", "")
	b.verified(ctx, t, b.beta, "beta.example", "")
	return b, ctx
}

// joinerDigests returns ctx for the same project where it keeps only a digest of work addresses, made with keys, the
// newest first.
func (b *joinerBench) joinerDigests(ctx context.Context, keys ...string) context.Context {
	b.names.keys = keys
	project := identity.ProjectOf(ctx)
	project.Ways.AddressesKept = "digest_of_work"
	return identity.WithProject(ctx, project)
}

// company adds a company with a directory and returns its id.
func (b *joinerBench) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	id := identity.NewID()
	_, err := b.db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', 'claimed', 1, 1)`, id, identity.ProjectOf(ctx).ID, name)
	require.NoError(t, err)
	token := sha256.Sum256([]byte(id))
	require.NoError(t, b.tokens.Rotate(ctx, id, token[:], "admin", 1, 0))
	return id
}

// verified gives a company a domain it verified, or another name of one it has, and returns its id.
func (b *joinerBench) verified(ctx context.Context, t *testing.T, tenantID, domain, aliasOf string) string {
	t.Helper()
	row := identity.Domain{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: domain,
		VerificationMethod: "dns_txt", Status: "verified", VerifiedAtMs: joinerVerified, AliasOfDomainID: aliasOf,
		CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	added, err := b.domains.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row.ID
}

// givesUp takes a domain away from the company that has it.
func (b *joinerBench) givesUp(ctx context.Context, t *testing.T, domain string) {
	t.Helper()
	company, err := b.domains.Control(ctx, domain)
	require.NoError(t, err)
	require.NotNil(t, company)
	_, err = b.domains.Delete(ctx, company.ID)
	require.NoError(t, err)
}

// account adds an account a person made, and returns its id.
func (b *joinerBench) account(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	id := identity.ProjectOf(ctx).ID + "-" + name
	require.NoError(t, joinerAccount(ctx, b.db, id, name, identity.StatusActive, ""))
	return id
}

func joinerAccount(ctx context.Context, db *store.DB, id, name, status, managedBy string) error {
	_, err := db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, status, managed_by_tenant_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 1, 1)`, id, identity.ProjectOf(ctx).ID, name, status, managedBy)
	return err
}

// typed is an address as it is looked up.
func (b *joinerBench) typed(ctx context.Context, t *testing.T, address string) identity.Name {
	t.Helper()
	name, err := b.names.Typed(ctx, identity.KindEmail, address)
	require.NoError(t, err)
	return name
}

// holds gives an account an address it proved at a time, or never where that is 0.
func (b *joinerBench) holds(ctx context.Context, t *testing.T, userID, address string, provedAtMs int64) identity.Identifier {
	t.Helper()
	row, err := b.accounts.row(ctx, userID, b.typed(ctx, t, address))
	require.NoError(t, err)
	row.ProvedAtMs = provedAtMs
	if provedAtMs == 0 {
		row.State = identity.IdentifierUnproved
	}
	added, err := b.accounts.rows.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "somebody has the address already")
	return row
}

// place gives an account a place in a company that hangs on one of its addresses.
func (b *joinerBench) place(ctx context.Context, t *testing.T, tenantID string, by identity.Identifier, role, status string) {
	t.Helper()
	added, err := b.members.places.Insert(ctx, identity.TenantMembership{
		ID: identity.NewID(), ProjectID: by.ProjectID, TenantID: tenantID, UserID: by.UserID, IdentifierID: by.ID,
		Source: identity.ByInvitation, Role: role, Status: status, Duties: []string{}, CreatedAtMs: 1, UpdatedAtMs: 1,
	})
	require.NoError(t, err)
	require.True(t, added)
}

// placeIn is the role, the source and the state of a place, or empty where there is none.
func (b *joinerBench) placeIn(ctx context.Context, t *testing.T, tenantID, userID string) string {
	t.Helper()
	place, err := b.members.places.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	require.NoError(t, err)
	if place == nil {
		return ""
	}
	return strings.TrimSpace(strings.Join([]string{place.Role, place.Source, place.Status, place.PausedReason}, " "))
}

// addresses are the live names of an account, each with its state.
func (b *joinerBench) addresses(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	rows, err := b.accounts.rows.Of(ctx, userID)
	require.NoError(t, err)
	names := make([]string, len(rows))
	for i, row := range rows {
		names[i] = row.Value + " " + row.State
	}
	slices.Sort(names)
	return names
}

// user is an account as it is now. It has to be there.
func (b *joinerBench) user(ctx context.Context, t *testing.T, userID string) identity.User {
	t.Helper()
	user, err := b.users.Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, user)
	return *user
}

// count is how many rows of the project a table has.
func (b *joinerBench) count(ctx context.Context, t *testing.T, table string) int {
	t.Helper()
	var n int
	require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE project_id = $1`, identity.ProjectOf(ctx).ID).Scan(&n))
	return n
}

// sent keeps somebody the directory of Acme sent, as they are before anything was done for them, changed by change.
func (b *joinerBench) sent(ctx context.Context, t *testing.T, address string, change ...func(*identity.DirectoryHuman)) identity.DirectoryHuman {
	t.Helper()
	name := b.typed(ctx, t, address)
	forms, err := b.names.Values(ctx, name)
	require.NoError(t, err)
	row := identity.DirectoryHuman{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: b.acme, UserName: forms[0],
		GivenName: "Alice", FamilyName: "Adams", Address: forms[0], Domain: name.Domain, Active: true, UpdatedAtMs: joinerSent,
	}
	for _, c := range change {
		c(&row)
	}
	added, err := b.people.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row
}

// row is somebody Acme's directory sent, as they are now. They have to be there.
func (b *joinerBench) row(ctx context.Context, t *testing.T, id string) identity.DirectoryHuman {
	t.Helper()
	row, err := b.people.ByID(ctx, b.acme, id)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// takes takes somebody in, in a transaction of its own.
func (b *joinerBench) takes(ctx context.Context, row identity.DirectoryHuman, name identity.Name) (identity.DirectoryHuman, error) {
	return joinerInside(ctx, b, func(ctx context.Context) (identity.DirectoryHuman, error) {
		return b.takeIn(ctx, row, name)
	})
}

func joinerInside(ctx context.Context, b *joinerBench, do func(ctx context.Context) (identity.DirectoryHuman, error)) (identity.DirectoryHuman, error) {
	var row identity.DirectoryHuman
	err := b.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		row, err = do(ctx)
		return err
	})
	return row, err
}

// joinerLines keeps what a fake was asked for, once the transaction it was asked in is kept.
type joinerLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *joinerLines) keep(ctx context.Context, words ...string) {
	store.After(ctx, func(context.Context) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.lines = append(l.lines, strings.Join(words, " "))
	})
}

// taken returns what was kept since it was asked last.
func (l *joinerLines) taken() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	lines := l.lines
	l.lines = nil
	return lines
}

// joinerRules says whose a domain is by the real table.
type joinerRules struct {
	Rules
	domains *store.Domains
}

func (r *joinerRules) Controller(ctx context.Context, domain string) (*identity.Controller, error) {
	of, err := r.domains.Control(ctx, domain)
	if err != nil || of == nil {
		return nil, err
	}
	return &identity.Controller{TenantID: of.TenantID, DomainID: of.ID, Domain: of.Domain.Domain, VerifiedAtMs: of.NameVerifiedAtMs}, nil
}

// joinerNames reads addresses as the area of accounts does: the value is under the domain an alias stands for, and the
// digests, where the project keeps those, come from Values alone. mail.example is a domain anybody has a mailbox on,
// whose addresses are kept as they are everywhere.
type joinerNames struct {
	rules *joinerRules
	keys  []string
}

func (n *joinerNames) Typed(ctx context.Context, kind, typed string) (identity.Name, error) {
	address := strings.ToLower(strings.TrimSpace(typed))
	mailbox, domain, _ := strings.Cut(address, "@")
	if mailbox == "" || strings.Contains(domain, "@") || !strings.Contains(domain, ".") {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "This is no address.")
	}
	name := identity.Name{Kind: kind, Value: address, Address: address, Domain: domain}
	company, err := n.rules.Controller(ctx, domain)
	if err == nil && company != nil {
		name.Value = mailbox + "@" + company.Domain
	}
	return name, err
}

func (n *joinerNames) Values(_ context.Context, name identity.Name) ([]string, error) {
	if len(n.keys) == 0 || !strings.Contains(name.Value, "@") || strings.HasSuffix(name.Value, "@mail.example") {
		forms := []string{name.Value}
		if name.Address != "" && name.Address != name.Value {
			forms = append(forms, name.Address)
		}
		return forms, nil
	}
	forms := make([]string, len(n.keys))
	for i, key := range n.keys {
		digest := sha256.Sum256([]byte(key + "|" + name.Value))
		forms[i] = base64.RawURLEncoding.EncodeToString(digest[:])
	}
	return forms, nil
}

// joinerAccounts makes accounts and takes addresses back in the real tables. before runs once, when an account is
// about to be made, and after once, when somebody was read as the holder of an address.
type joinerAccounts struct {
	identity.Accounts
	joinerLines
	db     *store.DB
	names  *joinerNames
	rows   *store.Identifiers
	before func()
	after  func()
}

// row is an address of an account as it is written for one the company gave it to: used, and never proved.
func (a *joinerAccounts) row(ctx context.Context, userID string, n identity.Name) (identity.Identifier, error) {
	forms, err := a.names.Values(ctx, n)
	if err != nil {
		return identity.Identifier{}, err
	}
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: n.Kind, Value: forms[0],
		Address: n.Address, Domain: n.Domain, Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: joinerNow,
	}
	if !strings.Contains(row.Value, "@") {
		row.Address = ""
	}
	return row, nil
}

func (a *joinerAccounts) held(ctx context.Context, n identity.Name, lock bool) ([]identity.Identifier, error) {
	forms, err := a.names.Values(ctx, n)
	if err != nil {
		return nil, err
	}
	names := make([]identity.Name, len(forms))
	for i, form := range forms {
		names[i] = identity.Name{Kind: n.Kind, Value: form}
	}
	return a.rows.Holders(ctx, names, lock)
}

func (a *joinerAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	held, err := a.held(ctx, n, false)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	if do := a.after; do != nil {
		a.after = nil
		do()
	}
	return &held[0], nil
}

func (a *joinerAccounts) TakeBack(ctx context.Context, n identity.Name, tenantID, reason string) ([]identity.Identifier, error) {
	if err := a.rows.Hold(ctx, n); err != nil {
		return nil, err
	}
	held, err := a.held(ctx, n, true)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	a.keep(ctx, "take back", n.Value, reason)
	return a.rows.End(ctx, joinerIDs(held), reason, tenantID, joinerNow)
}

func (a *joinerAccounts) Make(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	if do := a.before; do != nil {
		a.before = nil
		do()
	}
	user := identity.User{ID: identity.NewID(), Name: n.Profile.Name, Status: n.Status, ManagedByTenantID: n.TenantID}
	if err := joinerAccount(ctx, a.db, user.ID, user.Name, user.Status, user.ManagedByTenantID); err != nil {
		return nil, err
	}
	for _, name := range n.Names {
		if err := a.rows.Hold(ctx, name); err != nil {
			return nil, err
		}
		row, err := a.row(ctx, user.ID, name)
		if err != nil {
			return nil, err
		}
		added, err := a.rows.Insert(ctx, row)
		if err != nil {
			return nil, err
		}
		if !added {
			return nil, identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Somebody has this address.")
		}
	}
	a.keep(ctx, "make", n.Names[0].Value)
	return &user, nil
}

func joinerIDs(rows []identity.Identifier) []string {
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	return ids
}

// joinerMembers gives and pauses places in the real table, and locks the account and then the company as the
// area of members does. before runs once, before the company is locked. err is what Join answers instead.
type joinerMembers struct {
	identity.Members
	joinerLines
	db     *store.DB
	places *store.Memberships
	before func()
	err    error
}

func (m *joinerMembers) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	if m.err != nil {
		return identity.TenantMembership{}, m.err
	}
	projectID := identity.ProjectOf(ctx).ID
	if _, err := m.db.Exec(ctx, `SELECT 1 FROM users WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, p.UserID); err != nil {
		return identity.TenantMembership{}, err
	}
	if do := m.before; do != nil {
		m.before = nil
		do()
	}
	if _, err := m.db.Exec(ctx, `SELECT 1 FROM tenants WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, p.TenantID); err != nil {
		return identity.TenantMembership{}, err
	}
	m.keep(ctx, "join", p.TenantID, p.UserID, p.Role, p.Source)
	was, err := m.places.Get(ctx, projectID, p.TenantID, p.UserID)
	if err != nil || was != nil && was.Status != identity.PlaceInactive {
		if err != nil {
			return identity.TenantMembership{}, err
		}
		return *was, nil
	}
	next := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: projectID, TenantID: p.TenantID, UserID: p.UserID, IdentifierID: p.IdentifierID,
		Source: p.Source, Role: p.Role, Status: identity.PlaceActive, Duties: []string{}, CreatedAtMs: joinerNow, UpdatedAtMs: joinerNow,
	}
	if was == nil {
		_, err = m.places.Insert(ctx, next)
		return next, err
	}
	next.ID, next.CreatedAtMs = was.ID, was.CreatedAtMs
	_, err = m.places.Update(ctx, next, was.Status)
	return next, err
}

// Pause keeps a line for each company that lost a place, with who that company is told did it.
func (m *joinerMembers) Pause(ctx context.Context, which identity.Places, reason string) (int, error) {
	if which.NotTenantID != "" {
		ctx = identity.WithCaller(ctx, identity.Caller{})
	}
	var paused []string
	err := m.db.QueryRow(ctx, `
		WITH paused AS (
			UPDATE tenant_memberships SET status = 'paused', paused_reason = $3
			WHERE project_id = $1 AND identifier_id = $2 AND tenant_id <> $4 AND ($5 = '' OR tenant_id = $5) AND status = 'active'
			RETURNING tenant_id
		) SELECT coalesce(array_agg(tenant_id), '{}') FROM paused`,
		identity.ProjectOf(ctx).ID, which.IdentifierID, reason, which.NotTenantID, which.TenantID).Scan(&paused)
	for _, tenantID := range paused {
		m.keep(ctx, "pause", tenantID, "by", cmp.Or(identity.CallerOf(ctx).Credential, "nobody named"))
	}
	return len(paused), err
}

// joinerLeaving takes an address back as the area of members does: it holds the account that has it, ends the address
// and what hung on it, and asks for whoever waits for it.
type joinerLeaving struct {
	identity.Leaving
	b *joinerBench
}

// joinerInviter keeps which addresses a company has an open invitation for, and what was mailed.
type joinerInviter struct {
	joinerLines
	names *joinerNames
	open  map[string]bool
	err   error
	// makesNone says that the project lets no directory make accounts, and unread is a fault while asking.
	makesNone bool
	unread    error
}

func (i *joinerInviter) DirectoryMakes(context.Context, string) (bool, error) {
	return !i.makesNone, i.unread
}

// waits says what an invitation is kept under, and whether it is open.
func (i *joinerInviter) waits(ctx context.Context, tenantID string, address identity.Name) (at string, open bool, err error) {
	forms, err := i.names.Values(ctx, address)
	if err != nil {
		return "", false, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	at = tenantID + " " + forms[0]
	return at, i.open[at], i.err
}

func (i *joinerInviter) Invite(ctx context.Context, tenantID string, address identity.Name) error {
	return i.set(ctx, tenantID, address, true, "invite")
}

func (i *joinerInviter) Uninvite(ctx context.Context, tenantID string, address identity.Name) error {
	return i.set(ctx, tenantID, address, false, "uninvite")
}

func (i *joinerInviter) set(ctx context.Context, tenantID string, address identity.Name, open bool, did string) error {
	at, was, err := i.waits(ctx, tenantID, address)
	if err != nil || was == open {
		return err
	}
	store.After(ctx, func(context.Context) {
		i.mu.Lock()
		defer i.mu.Unlock()
		i.open[at] = open
		i.lines = append(i.lines, did+" "+at)
	})
	return nil
}

// joinerKeeper changes accounts of the company's in the real tables.
type joinerKeeper struct {
	Keeper
	joinerLines
	db       *store.DB
	accounts *joinerAccounts
}

func (k *joinerKeeper) Rename(ctx context.Context, userID string, p identity.Profile) error {
	k.keep(ctx, "rename", userID, p.Name)
	_, err := k.db.Exec(ctx, `UPDATE users SET name = $3 WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, userID, p.Name)
	return err
}

func (k *joinerKeeper) Replace(ctx context.Context, userID, identifierID string, n identity.Name) (identity.Identifier, error) {
	if _, err := k.accounts.rows.End(ctx, []string{identifierID}, "", "", joinerNow); err != nil {
		return identity.Identifier{}, err
	}
	next, err := k.accounts.row(ctx, userID, n)
	if err != nil {
		return identity.Identifier{}, err
	}
	added, err := k.accounts.rows.Insert(ctx, next)
	if err == nil && !added {
		err = identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Somebody has this address.")
	}
	return next, err
}

// joinerProofs keeps whose proofs were ended.
type joinerProofs struct {
	identity.Proofs
	joinerLines
}

func (p *joinerProofs) Void(ctx context.Context, names ...identity.Name) (int, error) {
	for _, name := range names {
		p.keep(ctx, name.Value)
	}
	return len(names), nil
}

// joinerEvents keeps the events and the audit lines.
type joinerEvents struct {
	identity.Events
	joinerLines
	err error
}

func (e *joinerEvents) Write(ctx context.Context, events ...identity.Event) error {
	for _, event := range events {
		e.keep(ctx, event.Type, event.TenantID, event.UserID, event.Address)
	}
	return e.err
}

func (e *joinerEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	for _, line := range lines {
		e.keep(ctx, "audit", line.EventType, line.TenantID, line.Target)
	}
	return e.err
}

func TestArriving(t *testing.T) {
	t.Parallel()
	active := func(provedAtMs int64) *identity.Identifier {
		return &identity.Identifier{State: identity.IdentifierActive, ProvedAtMs: provedAtMs}
	}
	unproved := &identity.Identifier{State: identity.IdentifierUnproved}
	offered := &identity.Identifier{State: identity.IdentifierOffered}
	const before, verified, after = joinerVerified - 1, joinerVerified, joinerVerified + 1
	for _, c := range []struct {
		name string
		j    joiner
		want arrival
	}{
		{"nobody holds it", joiner{VerifiedAtMs: verified}, arrivesNew},
		{"held and never proved", joiner{Holder: unproved, VerifiedAtMs: verified}, arrivesNew},
		{"offered to somebody who has no place", joiner{Holder: offered, VerifiedAtMs: verified}, arrivesNew},
		{"offered to somebody who has one", joiner{Holder: offered, VerifiedAtMs: verified, HolderPlaced: true}, arrivesKnown},
		{"proved after the domain", joiner{Holder: active(after), VerifiedAtMs: verified}, arrivesByOwn},
		{"proved before it", joiner{Holder: active(before), VerifiedAtMs: verified}, arrivesWaiting},
		{"proved in the same moment", joiner{Holder: active(verified), VerifiedAtMs: verified}, arrivesWaiting},
		{
			"held from before by somebody with a place",
			joiner{Holder: active(before), VerifiedAtMs: verified, HolderPlaced: true},
			arrivesKnown,
		},
		{
			"the company's own account that was never used",
			joiner{Holder: active(0), VerifiedAtMs: verified, HolderPlaced: true},
			arrivesKnown,
		},
		{
			"the company's own account that was never used and lost its place",
			joiner{Holder: active(0), VerifiedAtMs: verified},
			arrivesNew,
		},
		{"an address elsewhere that nobody holds", joiner{}, arrivesInvited},
		{"an address elsewhere that somebody typed", joiner{Holder: unproved}, arrivesInvited},
		{"an address elsewhere that somebody proved", joiner{Holder: active(after)}, arrivesInvited},
		{"an address elsewhere that a member is in by", joiner{Holder: active(after), HolderPlaced: true, HolderHere: true}, arrivesKnown},
		{
			"an address elsewhere that a member is in by, whom the directory knows",
			joiner{Holder: active(after), HolderPlaced: true, HolderHere: true, HolderKnown: true},
			arrivesTwice,
		},
		{"another address of a member, elsewhere", joiner{Holder: active(after), HolderPlaced: true}, arrivesInvited},
		{
			"another address elsewhere of a member the directory knows",
			joiner{Holder: active(after), HolderPlaced: true, HolderKnown: true},
			arrivesInvited,
		},
		{
			"an address elsewhere of somebody the directory knows, whom an admin took out",
			joiner{Holder: active(after), HolderKnown: true},
			arrivesInvited,
		},
		{
			"an unproved holder with a place by another address",
			joiner{Holder: unproved, VerifiedAtMs: verified, HolderPlaced: true},
			arrivesNew,
		},
		{
			"an unproved holder the directory knows under another id",
			joiner{Holder: unproved, VerifiedAtMs: verified, HolderPlaced: true, HolderKnown: true},
			arrivesNew,
		},
		{
			"a holder the directory knows under another id",
			joiner{Holder: active(after), VerifiedAtMs: verified, HolderPlaced: true, HolderKnown: true},
			arrivesTwice,
		},
		{
			"the same, whom an admin took out",
			joiner{Holder: active(after), VerifiedAtMs: verified, HolderKnown: true},
			arrivesTwice,
		},
		{
			"the holder's address is switched off",
			joiner{
				Holder:       &identity.Identifier{State: identity.IdentifierSuspended, ProvedAtMs: after},
				VerifiedAtMs: verified, HolderPlaced: true,
			},
			arrivesKnown,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, arriving(c.j))
		})
	}
}

func TestTakeIn(t *testing.T) {
	t.Parallel()
	b, ctx := newJoinerBench(t)

	// again sends a joiner again at a later time, and expects that nothing at all comes of it.
	again := func(t *testing.T, row identity.DirectoryHuman, name identity.Name) {
		t.Helper()
		b.inviter.taken()
		b.events.taken()
		accounts, places := b.count(ctx, t, "users"), b.count(ctx, t, "tenant_memberships")
		b.now = func() int64 { return joinerNow + 1000 }
		defer func() { b.now = func() int64 { return joinerNow } }()
		got, err := b.takes(ctx, row, name)
		require.NoError(t, err)
		assert.Equal(t, row, got)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Empty(t, b.inviter.taken())
		assert.Empty(t, b.events.taken())
		assert.Equal(t, accounts, b.count(ctx, t, "users"))
		assert.Equal(t, places, b.count(ctx, t, "tenant_memberships"))
	}

	t.Run("nobody has the address", func(t *testing.T) {
		row, name := b.sent(ctx, t, "new@acme.example"), b.typed(ctx, t, "new@acme.example")
		got, err := b.takes(ctx, row, name)
		require.NoError(t, err)
		require.NotEmpty(t, got.UserID)
		holder, err := b.accounts.Holder(ctx, name)
		require.NoError(t, err)
		want := row
		want.UserID, want.IdentifierID, want.UpdatedAtMs = holder.UserID, holder.ID, joinerNow
		assert.Equal(t, want, got)
		assert.Equal(t, want, b.row(ctx, t, row.ID))
		assert.Equal(t, b.acme, b.user(ctx, t, got.UserID).ManagedByTenantID)
		assert.Equal(t, "member directory active", b.placeIn(ctx, t, b.acme, got.UserID))
		assert.Empty(t, b.inviter.taken())
		assert.Empty(t, b.events.taken())
		again(t, got, name)
	})
	t.Run("nobody has the address, and the project lets the company make no accounts", func(t *testing.T) {
		row, name := b.sent(ctx, t, "asked@acme.example"), b.typed(ctx, t, "asked@acme.example")
		b.inviter.makesNone = true
		accounts := b.count(ctx, t, "users")
		got, err := b.takes(ctx, row, name)
		require.NoError(t, err)
		assert.Empty(t, got.UserID)
		assert.Empty(t, got.Waiting)
		assert.Equal(t, accounts, b.count(ctx, t, "users"))
		assert.Equal(t, []string{"invite " + b.acme + " asked@acme.example"}, b.inviter.taken())

		b.inviter.makesNone = false
		got, err = b.takes(ctx, got, name)
		require.NoError(t, err)
		assert.NotEmpty(t, got.UserID, "the project lets it now")
		b.inviter.taken()
	})
	t.Run("whether the project lets the company make accounts cannot be read", func(t *testing.T) {
		row, name := b.sent(ctx, t, "unread@acme.example"), b.typed(ctx, t, "unread@acme.example")
		b.inviter.unread = errors.New("no connection")
		defer func() { b.inviter.unread = nil }()
		got, err := b.takes(ctx, row, name)
		require.ErrorIs(t, err, b.inviter.unread)
		assert.Equal(t, row, got)
	})
	t.Run("proved after the domain", func(t *testing.T) {
		row, name := b.sent(ctx, t, "own@acme.example"), b.typed(ctx, t, "own@acme.example")
		own := b.holds(ctx, t, b.account(ctx, t, "own"), "own@acme.example", joinerVerified+1)
		got, err := b.takes(ctx, row, name)
		require.NoError(t, err)
		assert.Equal(t, own.UserID, got.UserID)
		assert.Equal(t, own.ID, got.IdentifierID)
		assert.Equal(t, "member directory active", b.placeIn(ctx, t, b.acme, own.UserID))
		assert.Empty(t, b.user(ctx, t, own.UserID).ManagedByTenantID, "their account stays theirs")
		again(t, got, name)
	})
	t.Run("in the company already by another address", func(t *testing.T) {
		row, name := b.sent(ctx, t, "known@acme.example"), b.typed(ctx, t, "known@acme.example")
		userID := b.account(ctx, t, "known")
		b.holds(ctx, t, userID, "known@acme.example", joinerVerified-1)
		by := b.holds(ctx, t, userID, "known@mail.example", 1)
		b.place(ctx, t, b.acme, by, identity.RoleAdmin, identity.PlaceSuspended)
		got, err := b.takes(ctx, row, name)
		require.NoError(t, err)
		assert.Equal(t, userID, got.UserID)
		assert.Equal(t, by.ID, got.IdentifierID)
		assert.Equal(t, "admin invited suspended", b.placeIn(ctx, t, b.acme, userID), "an admin suspended it, and it stays so")
		again(t, got, name)
	})
	t.Run("proved before the domain", func(t *testing.T) {
		row, name := b.sent(ctx, t, "before@acme.example"), b.typed(ctx, t, "before@acme.example")
		own := b.holds(ctx, t, b.account(ctx, t, "before"), "before@acme.example", joinerVerified-1)
		waits, err := b.takes(ctx, row, name)
		require.NoError(t, err)
		want := row
		want.Waiting, want.UpdatedAtMs = waitsForHolder, joinerNow
		assert.Equal(t, want, waits, "nothing in it says who is waited for")
		assert.Equal(t, want, b.row(ctx, t, row.ID))
		assert.Equal(t, []string{"directory.waits " + b.acme + " " + own.UserID + " before@acme.example"}, b.events.taken())
		assert.Empty(t, b.placeIn(ctx, t, b.acme, own.UserID))
		assert.Equal(t, []string{"before@acme.example active"}, b.addresses(ctx, t, own.UserID))
		again(t, waits, name)

		_, err = b.accounts.rows.Prove(ctx, own.ID, joinerNow, joinerNow)
		require.NoError(t, err)
		got, err := b.takes(ctx, waits, name)
		require.NoError(t, err)
		assert.Empty(t, got.Waiting)
		assert.Equal(t, own.UserID, got.UserID)
		assert.Equal(t, "member directory active", b.placeIn(ctx, t, b.acme, own.UserID))
	})
	for name, address := range map[string]string{
		"on nobody's domain": "far@far.example", "on the domain of another company": "far@beta.example",
	} {
		t.Run(name, func(t *testing.T) {
			row, name := b.sent(ctx, t, address), b.typed(ctx, t, address)
			got, err := b.takes(ctx, row, name)
			require.NoError(t, err)
			assert.Equal(t, row, got, "they have no account until they accept")
			assert.Equal(t, []string{"invite " + b.acme + " " + address}, b.inviter.taken())
			holder, err := b.accounts.Holder(ctx, name)
			require.NoError(t, err)
			assert.Nil(t, holder)
			again(t, got, name)
		})
	}
	t.Run("the same person sent under two ids", func(t *testing.T) {
		userID := b.account(ctx, t, "twice")
		by := b.holds(ctx, t, userID, "twice@acme.example", joinerVerified+1)
		other := b.holds(ctx, t, userID, "twice.too@acme.example", joinerVerified+1)
		first, err := b.takes(ctx, b.sent(ctx, t, "twice@acme.example"), b.typed(ctx, t, "twice@acme.example"))
		require.NoError(t, err)
		require.Equal(t, by.ID, first.IdentifierID)

		row := b.sent(ctx, t, "twice.too@acme.example")
		got, err := b.takes(ctx, row, b.typed(ctx, t, "twice.too@acme.example"))
		say := saidRefused(t, err, connect.CodeAlreadyExists, refusal.DirectoryHumanTwice)
		assert.Equal(t, "Somebody in your directory already has this account.", say)
		assert.Equal(t, row, got)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, other.UserID, first.UserID)
	})
	t.Run("the holder cannot be told", func(t *testing.T) {
		row := b.sent(ctx, t, "untold@acme.example")
		b.holds(ctx, t, b.account(ctx, t, "untold"), "untold@acme.example", joinerVerified-1)
		b.events.err = errJoinerFault
		defer func() { b.events.err = nil }()
		_, err := b.takes(ctx, row, b.typed(ctx, t, "untold@acme.example"))
		require.ErrorIs(t, err, errJoinerFault)
		assert.Equal(t, row, b.row(ctx, t, row.ID), "so the next message tells them")
	})
	t.Run("the company may invite nobody more", func(t *testing.T) {
		row := b.sent(ctx, t, "full@far.example")
		b.inviter.err = identity.Refuse(connect.CodeResourceExhausted, refusal.InvitationTooMany, "Too many.")
		defer func() { b.inviter.err = nil }()
		_, err := b.takes(ctx, row, b.typed(ctx, t, "full@far.example"))
		saidRefused(t, err, connect.CodeResourceExhausted, refusal.InvitationTooMany)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
	})
	t.Run("their words change as well", func(t *testing.T) {
		was, name := b.sent(ctx, t, "word@acme.example"), b.typed(ctx, t, "word@acme.example")
		row := was
		row.GivenName, row.ExternalID = "Alicia", "0001"
		got, err := joinerInside(ctx, b, func(ctx context.Context) (identity.DirectoryHuman, error) {
			return b.bringIn(ctx, was, row, name)
		})
		require.NoError(t, err)
		assert.Equal(t, "Alicia", got.GivenName)
		assert.Equal(t, "0001", got.ExternalID)
		assert.Equal(t, "Alicia Adams", b.user(ctx, t, got.UserID).Name)
		assert.Equal(t, got, b.row(ctx, t, was.ID))
	})
	t.Run("somebody changed them meanwhile", func(t *testing.T) {
		row, name := b.sent(ctx, t, "stale@acme.example"), b.typed(ctx, t, "stale@acme.example")
		accounts, stale := b.count(ctx, t, "users"), row
		stale.GivenName = "Alicia"
		_, err := b.takes(ctx, stale, name)
		require.ErrorIs(t, err, errChanged)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, accounts, b.count(ctx, t, "users"), "and there is no account of nobody")
	})
}

func TestHolderHeld(t *testing.T) {
	t.Parallel()
	b, ctx := newJoinerBench(t, leavingConns)
	// reads asks for the holder of an address, and does something while the account is still locked.
	reads := func(address string, then func(*identity.Identifier)) error {
		name := b.typed(ctx, t, address)
		return b.db.InTx(ctx, func(ctx context.Context) error {
			holder, err := b.holderHeld(ctx, name)
			if err == nil {
				then(holder)
			}
			return err
		})
	}
	// free is how many accounts of an id nobody has locked.
	free := func(userID string) int {
		tag, err := b.db.Exec(ctx, `SELECT 1 FROM users WHERE project_id = $1 AND id = $2 FOR NO KEY UPDATE SKIP LOCKED`,
			identity.ProjectOf(ctx).ID, userID)
		require.NoError(t, err)
		return int(tag.RowsAffected())
	}
	never := func(*identity.Identifier) { assert.Fail(t, "somebody else's address was read as the holder's") }

	t.Run("nobody", func(t *testing.T) {
		require.NoError(t, reads("nobody@acme.example", func(holder *identity.Identifier) { assert.Nil(t, holder) }))
	})
	t.Run("somebody, and their account is held", func(t *testing.T) {
		own := b.holds(ctx, t, b.account(ctx, t, "alice"), "alice@acme.example", 1)
		require.NoError(t, reads("alice@acme.example", func(holder *identity.Identifier) {
			require.NotNil(t, holder)
			assert.Equal(t, own.ID, holder.ID)
			assert.Zero(t, free(own.UserID))
		}))
		assert.Equal(t, 1, free(own.UserID))
	})
	t.Run("what they proved meanwhile is seen", func(t *testing.T) {
		own := b.holds(ctx, t, b.account(ctx, t, "bob"), "bob@acme.example", 1)
		b.accounts.after = func() {
			proved, err := b.accounts.rows.Prove(ctx, own.ID, joinerNow, joinerNow)
			require.NoError(t, err)
			require.True(t, proved)
		}
		require.NoError(t, reads("bob@acme.example", func(holder *identity.Identifier) {
			assert.Equal(t, joinerNow, holder.ProvedAtMs)
		}))
	})
	t.Run("nobody's meanwhile", func(t *testing.T) {
		own := b.holds(ctx, t, b.account(ctx, t, "carol"), "carol@acme.example", 1)
		b.accounts.after = func() {
			_, err := b.accounts.rows.End(ctx, []string{own.ID}, "", "", joinerNow)
			require.NoError(t, err)
		}
		require.ErrorIs(t, reads("carol@acme.example", never), errChanged)
	})
	t.Run("somebody else's meanwhile", func(t *testing.T) {
		own := b.holds(ctx, t, b.account(ctx, t, "dave"), "dave@acme.example", 1)
		b.accounts.after = func() {
			_, err := b.accounts.rows.End(ctx, []string{own.ID}, "", "", joinerNow)
			require.NoError(t, err)
			b.holds(ctx, t, b.account(ctx, t, "erin"), "dave@acme.example", joinerNow)
		}
		require.ErrorIs(t, reads("dave@acme.example", never), errChanged)
	})
}

func TestMakeTheirs(t *testing.T) {
	t.Parallel()
	b, ctx := newJoinerBench(t, leavingConns)
	ctx = identity.WithCaller(ctx, identity.Caller{Credential: "directory"})
	makes := func(row identity.DirectoryHuman, name identity.Name, unproved bool) (identity.DirectoryHuman, error) {
		return joinerInside(ctx, b, func(ctx context.Context) (identity.DirectoryHuman, error) {
			return b.makeTheirs(ctx, row, name, unproved)
		})
	}

	t.Run("the account is the company's, with the directory's name", func(t *testing.T) {
		row := b.sent(ctx, t, "alice@acme.example")
		got, err := makes(row, b.typed(ctx, t, "alice@acme.example"), false)
		require.NoError(t, err)
		user := b.user(ctx, t, got.UserID)
		assert.Equal(t, b.acme, user.ManagedByTenantID)
		assert.Equal(t, "Alice Adams", user.Name)
		assert.Equal(t, identity.StatusInvited, user.Status, "nobody has opened it yet")
		assert.Equal(t, []string{"alice@acme.example active"}, b.addresses(ctx, t, got.UserID))
		assert.Equal(t, "member directory active", b.placeIn(ctx, t, b.acme, got.UserID))
		assert.Equal(t, []string{"make alice@acme.example"}, b.accounts.taken(), "one account and nothing taken back")
	})
	t.Run("no name", func(t *testing.T) {
		row := b.sent(ctx, t, "nameless@acme.example", func(row *identity.DirectoryHuman) { row.GivenName, row.FamilyName = "", "" })
		got, err := makes(row, b.typed(ctx, t, "nameless@acme.example"), false)
		require.NoError(t, err)
		assert.Empty(t, b.user(ctx, t, got.UserID).Name)
	})
	t.Run("who never proved the address loses it and keeps the account", func(t *testing.T) {
		userID := b.account(ctx, t, "bob")
		b.holds(ctx, t, userID, "bob@mail.example", 1)
		typed := b.holds(ctx, t, userID, "bob@acme.example", 0)
		b.place(ctx, t, b.acme, typed, identity.RoleGuest, identity.PlaceActive)
		b.place(ctx, t, b.beta, typed, identity.RoleMember, identity.PlaceActive)
		b.members.taken()
		got, err := makes(b.sent(ctx, t, "bob@acme.example"), b.typed(ctx, t, "bob@acme.example"), true)
		require.NoError(t, err)
		assert.NotEqual(t, userID, got.UserID)
		assert.Equal(t, []string{"bob@mail.example active"}, b.addresses(ctx, t, userID))
		assert.Equal(t, identity.StatusActive, b.user(ctx, t, userID).Status)
		assert.Equal(t, "guest invited paused address_taken_back", b.placeIn(ctx, t, b.acme, userID))
		assert.Equal(t, "member invited paused address_taken_back", b.placeIn(ctx, t, b.beta, userID))
		assert.Equal(t, []string{
			"pause " + b.acme + " by directory", "pause " + b.beta + " by nobody named",
			"join " + b.acme + " " + got.UserID + " member directory",
		}, b.members.taken(), "another company is not told whose directory it was")
		assert.Equal(t, []string{"bob@acme.example"}, b.proofs.taken(), "a code on its way opens nothing")
		assert.Equal(t, []string{"bob@acme.example active"}, b.addresses(ctx, t, got.UserID))
	})
	t.Run("the account that lost the address had no other way in", func(t *testing.T) {
		userID := b.account(ctx, t, "carol")
		b.holds(ctx, t, userID, "carol@acme.example", 0)
		_, err := makes(b.sent(ctx, t, "carol@acme.example"), b.typed(ctx, t, "carol@acme.example"), true)
		require.NoError(t, err)
		assert.Empty(t, b.addresses(ctx, t, userID))
		assert.Equal(t, identity.StatusActive, b.user(ctx, t, userID).Status, "a directory closes nobody's own account")
	})
	t.Run("the address is taken meanwhile", func(t *testing.T) {
		row, name := b.sent(ctx, t, "dave@acme.example"), b.typed(ctx, t, "dave@acme.example")
		accounts := b.count(ctx, t, "users")
		b.accounts.before = func() { b.holds(ctx, t, b.account(ctx, t, "dave"), "dave@acme.example", joinerNow) }
		_, err := makes(row, name, false)
		require.ErrorIs(t, err, errChanged)
		assert.Equal(t, accounts+1, b.count(ctx, t, "users"), "only the one they made themselves")

		got, err := b.takes(ctx, row, name)
		require.NoError(t, err)
		assert.Equal(t, identity.ProjectOf(ctx).ID+"-dave", got.UserID, "decided again, it is their own account")
	})
	t.Run("a name that cannot be shown", func(t *testing.T) {
		row := b.sent(ctx, t, "odd@acme.example", func(row *identity.DirectoryHuman) { row.GivenName = "Alice\nAdams" })
		_, err := makes(row, b.typed(ctx, t, "odd@acme.example"), false)
		saidRefused(t, err, connect.CodeInvalidArgument, refusal.DirectoryNameUnusable)
	})
}

func TestLetIn(t *testing.T) {
	t.Parallel()
	b, ctx := newJoinerBench(t, leavingConns)
	lets := func(row identity.DirectoryHuman, by identity.Identifier) (identity.DirectoryHuman, error) {
		return joinerInside(ctx, b, func(ctx context.Context) (identity.DirectoryHuman, error) {
			return b.letIn(ctx, row, by.UserID, by.ID)
		})
	}

	t.Run("a member by that address", func(t *testing.T) {
		row := b.sent(ctx, t, "alice@acme.example")
		by := b.holds(ctx, t, b.account(ctx, t, "alice"), "alice@acme.example", joinerNow)
		got, err := lets(row, by)
		require.NoError(t, err)
		want := row
		want.UserID, want.IdentifierID = by.UserID, by.ID
		assert.Equal(t, want, got)
		assert.Equal(t, row, b.row(ctx, t, row.ID), "the caller writes it")
		assert.Equal(t, []string{"join " + b.acme + " " + by.UserID + " member directory"}, b.members.taken(), "asked once")
		assert.Equal(t, "member directory active", b.placeIn(ctx, t, b.acme, by.UserID))
	})
	t.Run("an admin who was there stays an admin", func(t *testing.T) {
		row := b.sent(ctx, t, "bob@acme.example")
		userID := b.account(ctx, t, "bob")
		by, other := b.holds(ctx, t, userID, "bob@acme.example", joinerNow), b.holds(ctx, t, userID, "bob@mail.example", 1)
		b.place(ctx, t, b.acme, other, identity.RoleAdmin, identity.PlaceActive)
		got, err := lets(row, by)
		require.NoError(t, err)
		assert.Equal(t, other.ID, got.IdentifierID, "their place hangs on it as before")
		assert.Equal(t, "admin invited active", b.placeIn(ctx, t, b.acme, userID))
	})
	t.Run("a refusal goes back as it is", func(t *testing.T) {
		row := b.sent(ctx, t, "carol@acme.example")
		by := b.holds(ctx, t, b.account(ctx, t, "carol"), "carol@acme.example", joinerNow)
		b.members.err = identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountMerged, "Merged.")
		defer func() { b.members.err = nil }()
		_, err := lets(row, by)
		assert.Equal(t, "Merged.", saidRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountMerged))
	})
	t.Run("the company gives the domain up in between", func(t *testing.T) {
		row, name := b.sent(ctx, t, "dave@acme.example"), b.typed(ctx, t, "dave@acme.example")
		by := b.holds(ctx, t, b.account(ctx, t, "dave"), "dave@acme.example", joinerNow)
		b.members.before = func() { b.givesUp(ctx, t, "acme.example") }
		_, err := lets(row, by)
		require.ErrorIs(t, err, errChanged)
		assert.Empty(t, b.placeIn(ctx, t, b.acme, by.UserID), "the place is undone")

		got, err := b.takes(ctx, row, name)
		require.NoError(t, err)
		assert.Empty(t, got.UserID)
		assert.Equal(t, []string{"invite " + b.acme + " dave@acme.example"}, b.inviter.taken())
	})
}

// Whoever gives a domain up holds its name, so a joiner who comes in at that moment waits, and is then not let in by it.
func TestLetInMeetsADomainThatGoes(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t, leavingConns)
	row, by := w.sends(ctx, t, w.acme, "alice@acme.example"), w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@acme.example", leavingProved)
	changed := w.waitsFor(ctx, t,
		func(ctx context.Context) error {
			if err := w.domains.HoldName(ctx, "acme.example"); err != nil {
				return err
			}
			return w.givesUp(ctx, "acme.example")
		},
		func() int {
			err := w.db.InTx(ctx, func(ctx context.Context) error {
				_, err := w.letIn(ctx, row, by.UserID, by.ID)
				return err
			})
			if errors.Is(err, errChanged) {
				return 1
			}
			return 0
		})
	assert.Equal(t, 1, changed)
	assert.Empty(t, w.placeNow(ctx, t, w.acme, by.UserID))
}

func TestRewrite(t *testing.T) {
	t.Parallel()
	b, ctx := newJoinerBench(t)
	row := b.sent(ctx, t, "alice@acme.example")

	got, err := b.rewrite(ctx, row, row)
	require.NoError(t, err)
	assert.Equal(t, row, got)
	assert.Equal(t, row, b.row(ctx, t, row.ID), "nothing differs, so nothing is written")

	next := row
	next.GivenName = "Alicia"
	got, err = b.rewrite(ctx, row, next)
	require.NoError(t, err)
	next.UpdatedAtMs = joinerNow
	assert.Equal(t, next, got)
	assert.Equal(t, next, b.row(ctx, t, row.ID))

	off := next
	off.Active = false
	_, err = b.rewrite(ctx, next, off)
	require.NoError(t, err)
	got, err = b.rewrite(ctx, next, row)
	require.ErrorIs(t, err, errChanged)
	assert.Equal(t, next, got)
	assert.False(t, b.row(ctx, t, row.ID).Active, "what changed meanwhile stays")
}

func TestWaits(t *testing.T) {
	t.Parallel()
	waits := func(row *identity.DirectoryHuman) { row.Waiting = waitsForHolder }
	for _, c := range []struct {
		name    string
		change  []func(*identity.DirectoryHuman)
		sent    string
		address string
		want    bool
	}{
		{"somebody waits", []func(*identity.DirectoryHuman){waits}, "alice@acme.example", "alice@acme.example", true},
		{"nobody", []func(*identity.DirectoryHuman){waits}, "alice@acme.example", "bob@acme.example", false},
		{"one invited to it", nil, "alice@far.example", "alice@far.example", false},
		{
			"one switched off meanwhile",
			[]func(*identity.DirectoryHuman){waits, func(row *identity.DirectoryHuman) { row.Active = false }},
			"alice@acme.example", "alice@acme.example", false,
		},
		{"under a domain's alias", []func(*identity.DirectoryHuman){waits}, "alice@acme.example", "alice@old-acme.example", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newJoinerBench(t)
			main, err := b.domains.Control(ctx, "acme.example")
			require.NoError(t, err)
			b.verified(ctx, t, b.acme, "old-acme.example", main.ID)
			b.sent(ctx, t, c.sent, c.change...)
			got, err := b.Waits(ctx, b.typed(ctx, t, c.address))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
	t.Run("with digests, under the key from before", func(t *testing.T) {
		t.Parallel()
		b, ctx := newJoinerBench(t)
		ctx = b.joinerDigests(ctx, "first")
		b.sent(ctx, t, "alice@acme.example", waits)
		ctx = b.joinerDigests(ctx, "second", "first")
		for address, want := range map[string]bool{"alice@acme.example": true, "bob@acme.example": false} {
			got, err := b.Waits(ctx, b.typed(ctx, t, address))
			require.NoError(t, err)
			assert.Equal(t, want, got, address)
		}
	})
}

func TestArrived(t *testing.T) {
	t.Parallel()
	b, ctx := newJoinerBench(t, leavingConns)
	// waiting is a joiner who waits for an address that somebody proved before the company came.
	waiting := func(t *testing.T, mailbox string) (row identity.DirectoryHuman, holder identity.Identifier, name identity.Name) {
		t.Helper()
		address := mailbox + "@acme.example"
		holder, name = b.holds(ctx, t, b.account(ctx, t, mailbox), address, joinerVerified-1), b.typed(ctx, t, address)
		row, err := b.takes(ctx, b.sent(ctx, t, address), name)
		require.NoError(t, err)
		require.Equal(t, waitsForHolder, row.Waiting)
		return row, holder, name
	}
	// settles does something in a transaction that ends with Arrived.
	settles := func(name identity.Name, do func(ctx context.Context) error) error {
		return b.db.InTx(ctx, func(ctx context.Context) error {
			if err := do(ctx); err != nil {
				return err
			}
			return b.Arrived(ctx, b.acme, name)
		})
	}
	takeBack := func(name identity.Name) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			_, err := b.accounts.TakeBack(ctx, name, b.acme, "address")
			return err
		}
	}
	nothing := func(context.Context) error { return nil }

	t.Run("taken back", func(t *testing.T) {
		row, holder, name := waiting(t, "alice")
		require.NoError(t, settles(name, takeBack(name)))
		got := b.row(ctx, t, row.ID)
		assert.Empty(t, got.Waiting)
		require.NotEmpty(t, got.UserID)
		assert.NotEqual(t, holder.UserID, got.UserID)
		assert.Equal(t, b.acme, b.user(ctx, t, got.UserID).ManagedByTenantID)
		assert.Equal(t, "member directory active", b.placeIn(ctx, t, b.acme, got.UserID))

		accounts := b.count(ctx, t, "users")
		require.NoError(t, settles(name, nothing), "twice")
		assert.Equal(t, got, b.row(ctx, t, row.ID))
		assert.Equal(t, accounts, b.count(ctx, t, "users"))
	})
	t.Run("taken back to be nobody's", func(t *testing.T) {
		row, _, name := waiting(t, "info")
		accounts := b.count(ctx, t, "users")
		require.NoError(t, settles(name, func(ctx context.Context) error {
			if err := takeBack(name)(ctx); err != nil {
				return err
			}
			return store.NewKeptAddresses(b.db).Add(ctx, identity.KeptAddress{
				ProjectID: identity.ProjectOf(ctx).ID, TenantID: b.acme, Value: name.Value, Address: name.Address, Domain: name.Domain,
				KeptBy: "admin", CreatedAtMs: 1, UpdatedAtMs: 1,
			})
		}))
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, accounts, b.count(ctx, t, "users"))
	})
	t.Run("proved again", func(t *testing.T) {
		row, holder, name := waiting(t, "bob")
		require.NoError(t, settles(name, func(ctx context.Context) error {
			_, err := b.accounts.rows.Prove(ctx, holder.ID, joinerNow, joinerNow)
			return err
		}))
		got := b.row(ctx, t, row.ID)
		assert.Empty(t, got.Waiting)
		assert.Equal(t, holder.UserID, got.UserID)
		assert.Equal(t, "member directory active", b.placeIn(ctx, t, b.acme, holder.UserID))
	})
	t.Run("an invitation accepted", func(t *testing.T) {
		name := b.typed(ctx, t, "carol@far.example")
		row, err := b.takes(ctx, b.sent(ctx, t, "carol@far.example"), name)
		require.NoError(t, err)
		by := b.holds(ctx, t, b.account(ctx, t, "carol"), "carol@far.example", joinerNow)
		require.NoError(t, settles(name, func(ctx context.Context) error {
			_, err := b.members.Join(ctx, identity.NewPlace{
				TenantID: b.acme, UserID: by.UserID, IdentifierID: by.ID, Source: identity.ByInvitation, Role: identity.RoleGuest,
			})
			return err
		}))
		got := b.row(ctx, t, row.ID)
		assert.Equal(t, by.UserID, got.UserID)
		assert.Equal(t, by.ID, got.IdentifierID)
		assert.Equal(t, "guest invited active", b.placeIn(ctx, t, b.acme, by.UserID), "what the invitation gave")
	})
	t.Run("nobody waits", func(t *testing.T) {
		accounts := b.count(ctx, t, "users")
		require.NoError(t, settles(b.typed(ctx, t, "nobody@acme.example"), nothing))
		assert.Equal(t, accounts, b.count(ctx, t, "users"))
	})
	t.Run("one switched off meanwhile stays out", func(t *testing.T) {
		row, _, name := waiting(t, "dave")
		off := row
		off.Active, off.Waiting = false, ""
		off, err := b.rewrite(ctx, row, off)
		require.NoError(t, err)
		accounts := b.count(ctx, t, "users")
		require.NoError(t, settles(name, takeBack(name)))
		assert.Equal(t, off, b.row(ctx, t, row.ID))
		assert.Equal(t, accounts, b.count(ctx, t, "users"))
	})
	t.Run("the person who just left is not made a new account", func(t *testing.T) {
		name := b.typed(ctx, t, "erin@acme.example")
		row, err := b.takes(ctx, b.sent(ctx, t, "erin@acme.example"), name)
		require.NoError(t, err)
		accounts := b.count(ctx, t, "users")
		require.NoError(t, settles(name, takeBack(name)), "an admin took the address alone")
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		removed, err := b.people.Remove(ctx, row, joinerNow)
		require.NoError(t, err)
		require.True(t, removed)
		require.NoError(t, settles(name, nothing), "the directory deleted them")
		assert.Equal(t, accounts, b.count(ctx, t, "users"))
	})
	t.Run("the caller's transaction fails", func(t *testing.T) {
		row, holder, name := waiting(t, "frank")
		accounts := b.count(ctx, t, "users")
		require.ErrorIs(t, b.db.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, takeBack(name)(ctx))
			require.NoError(t, b.Arrived(ctx, b.acme, name))
			return errJoinerFault
		}), errJoinerFault)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, []string{"frank@acme.example active"}, b.addresses(ctx, t, holder.UserID))
		assert.Equal(t, accounts, b.count(ctx, t, "users"))
	})
	t.Run("the address is taken at the same moment", func(t *testing.T) {
		row := b.sent(ctx, t, "grace@acme.example")
		b.accounts.before = func() { b.holds(ctx, t, b.account(ctx, t, "grace"), "grace@acme.example", joinerNow) }
		err := settles(b.typed(ctx, t, "grace@acme.example"), nothing)
		saidRefused(t, err, connect.CodeAborted, refusal.DirectoryHumanChangedSince)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
	})
	// removed is somebody of the directory with an account they made, whom an admin took out of the company.
	removed := func(t *testing.T, mailbox string, change ...func(*identity.DirectoryHuman)) (row identity.DirectoryHuman, by identity.Identifier, name identity.Name) {
		t.Helper()
		address := mailbox + "@acme.example"
		by, name = b.holds(ctx, t, b.account(ctx, t, mailbox), address, joinerVerified+1), b.typed(ctx, t, address)
		b.place(ctx, t, b.acme, by, identity.RoleMember, identity.PlaceInactive)
		change = append([]func(*identity.DirectoryHuman){leavingIs(by)}, change...)
		return b.sent(ctx, t, address, change...), by, name
	}
	joins := func(by identity.Identifier) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			_, err := b.members.Join(ctx, identity.NewPlace{
				TenantID: b.acme, UserID: by.UserID, IdentifierID: by.ID, Source: identity.ByInvitation, Role: identity.RoleMember,
			})
			return err
		}
	}
	t.Run("whom an admin took out stays out", func(t *testing.T) {
		row, by, name := removed(t, "ivan")
		accounts := b.count(ctx, t, "users")
		require.NoError(t, settles(name, func(ctx context.Context) error {
			_, err := b.accounts.rows.Prove(ctx, by.ID, joinerNow, joinerNow)
			return err
		}))
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, "member invited inactive", b.placeIn(ctx, t, b.acme, by.UserID))
		assert.Equal(t, accounts, b.count(ctx, t, "users"))
	})
	t.Run("invited back with the same account", func(t *testing.T) {
		row, by, name := removed(t, "judy")
		require.NoError(t, settles(name, joins(by)))
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, "member invited active", b.placeIn(ctx, t, b.acme, by.UserID))
	})
	t.Run("invited back with another account", func(t *testing.T) {
		row, before, name := removed(t, "kim")
		_, err := b.accounts.rows.End(ctx, []string{before.ID}, "directory", b.acme, joinerNow)
		require.NoError(t, err)
		now := b.holds(ctx, t, b.account(ctx, t, "kim-again"), "kim@acme.example", joinerNow)
		require.NoError(t, settles(name, joins(now)))
		want := row
		want.UserID, want.IdentifierID, want.UpdatedAtMs = now.UserID, now.ID, joinerNow
		assert.Equal(t, want, b.row(ctx, t, row.ID), "so the directory can switch them off")
	})
	t.Run("invited back while the directory says they are out", func(t *testing.T) {
		row, before, name := removed(t, "leo", func(row *identity.DirectoryHuman) { row.Active = false })
		_, err := b.accounts.rows.End(ctx, []string{before.ID}, "directory", b.acme, joinerNow)
		require.NoError(t, err)
		now := b.holds(ctx, t, b.account(ctx, t, "leo-again"), "leo@acme.example", joinerNow)
		require.NoError(t, settles(name, joins(now)))
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, "member invited active", b.placeIn(ctx, t, b.acme, now.UserID), "what the admin gave them stays")
	})
	t.Run("the holder is somebody else to the directory", func(t *testing.T) {
		userID := b.account(ctx, t, "heidi")
		b.holds(ctx, t, userID, "heidi@acme.example", joinerNow)
		_, err := b.takes(ctx, b.sent(ctx, t, "heidi@acme.example"), b.typed(ctx, t, "heidi@acme.example"))
		require.NoError(t, err)
		name := b.typed(ctx, t, "heidi.too@acme.example")
		row := b.sent(ctx, t, "heidi.too@acme.example")
		b.logs.TakeAll()

		require.NoError(t, settles(name, func(ctx context.Context) error {
			added := b.holds(ctx, t, userID, "heidi.too@acme.example", joinerNow)
			require.Equal(t, userID, added.UserID)
			return nil
		}), "they prove the address all the same")
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, []string{"heidi.too@acme.example active", "heidi@acme.example active"}, b.addresses(ctx, t, userID))
		lines := b.logs.TakeAll()
		require.Len(t, lines, 1)
		assert.Equal(t, map[string]any{
			"tenant_id": b.acme, "directory_human_id": row.ID, "reason": string(refusal.DirectoryHumanTwice),
		}, lines[0].ContextMap(), "ids, and no address")
	})
}

// Somebody may be named in a group before they have an account. They are in it from the moment they have their place,
// whichever way that comes.
func TestJoinersComeIntoTheirGroups(t *testing.T) {
	t.Parallel()
	settles := func(ctx context.Context, w *leavingWorld, address string, do func(ctx context.Context) error) error {
		name, err := w.names.Typed(ctx, identity.KindEmail, address)
		if err != nil {
			return err
		}
		return w.db.InTx(ctx, func(ctx context.Context) error {
			if err := do(ctx); err != nil {
				return err
			}
			return w.Arrived(ctx, w.acme, name)
		})
	}
	accepts := func(ctx context.Context, w *leavingWorld, by identity.Identifier) error {
		return settles(ctx, w, by.Address, func(ctx context.Context) error {
			_, err := w.members.Join(ctx, identity.NewPlace{
				TenantID: w.acme, UserID: by.UserID, IdentifierID: by.ID, Source: identity.ByInvitation, Role: identity.RoleMember,
			})
			return err
		})
	}
	says := func(ctx context.Context, w *leavingWorld, id string, m said) error {
		return w.write(ctx, w.acme, func(ctx context.Context) error {
			_, err := w.change(ctx, w.acme, id, m)
			return err
		})
	}
	waits := func(row *identity.DirectoryHuman) { row.Waiting = waitsForHolder }
	off := func(row *identity.DirectoryHuman) { row.Active = false }
	inactive := func(row *identity.TenantMembership) { row.Status = identity.PlaceInactive }

	for _, c := range []struct {
		name string
		// before has the directory send somebody who is not in yet, and returns how they come in.
		before func(ctx context.Context, t *testing.T, w *leavingWorld) (row identity.DirectoryHuman, comes func(ctx context.Context) error)
	}{
		{"their first day", func(ctx context.Context, t *testing.T, w *leavingWorld) (identity.DirectoryHuman, func(ctx context.Context) error) {
			t.Helper()
			row := w.sends(ctx, t, w.acme, "alice@acme.example", off)
			return row, func(ctx context.Context) error { return says(ctx, w, row.ID, said{active: new(true)}) }
		}},
		{"the address is taken back", func(ctx context.Context, t *testing.T, w *leavingWorld) (identity.DirectoryHuman, func(ctx context.Context) error) {
			t.Helper()
			w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@acme.example", leavingProvedBefore)
			return w.sends(ctx, t, w.acme, "alice@acme.example", waits), func(ctx context.Context) error {
				return settles(ctx, w, "alice@acme.example", func(ctx context.Context) error {
					_, err := w.accounts.TakeBack(ctx, identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example"}, w.acme, "address")
					return err
				})
			}
		}},
		{"its holder proves it again", func(ctx context.Context, t *testing.T, w *leavingWorld) (identity.DirectoryHuman, func(ctx context.Context) error) {
			t.Helper()
			by := w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@acme.example", leavingProvedBefore)
			return w.sends(ctx, t, w.acme, "alice@acme.example", waits), func(ctx context.Context) error {
				return settles(ctx, w, "alice@acme.example", func(ctx context.Context) error {
					_, err := w.accounts.rows.Prove(ctx, by.ID, leavingNow, leavingNow)
					return err
				})
			}
		}},
		{"they accept their invitation", func(ctx context.Context, t *testing.T, w *leavingWorld) (identity.DirectoryHuman, func(ctx context.Context) error) {
			t.Helper()
			by := w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@far.example", leavingProved)
			return w.sends(ctx, t, w.acme, "alice@far.example"), func(ctx context.Context) error { return accepts(ctx, w, by) }
		}},
		{"an admin invited them back", func(ctx context.Context, t *testing.T, w *leavingWorld) (identity.DirectoryHuman, func(ctx context.Context) error) {
			t.Helper()
			by := w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@acme.example", leavingProved)
			w.seats(ctx, t, w.acme, by, identity.RoleMember, inactive)
			return w.sends(ctx, t, w.acme, "alice@acme.example", leavingIs(by)), func(ctx context.Context) error { return accepts(ctx, w, by) }
		}},
		{"they came back with another account", func(ctx context.Context, t *testing.T, w *leavingWorld) (identity.DirectoryHuman, func(ctx context.Context) error) {
			t.Helper()
			row := w.sends(ctx, t, w.acme, "alice@acme.example", func(row *identity.DirectoryHuman) { row.UserID = "account-that-is-gone" })
			by := w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@acme.example", leavingProved)
			return row, func(ctx context.Context) error { return accepts(ctx, w, by) }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newLeaving(t)
			row, comes := c.before(ctx, t, w)
			id, other := w.sendsGroup(ctx, t, "Warehouse", row.ID), w.sendsGroup(ctx, t, "Shop")
			require.Empty(t, w.in(ctx, t, id))

			require.NoError(t, comes(ctx))
			now := w.humanNow(ctx, t, row.ID)
			require.NotEmpty(t, now.UserID)
			assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, now.UserID))
			assert.Equal(t, []string{now.UserID}, w.in(ctx, t, id))
			assert.Empty(t, w.in(ctx, t, other), "nobody named them there")

			require.NoError(t, settles(ctx, w, now.Address, func(context.Context) error { return nil }))
			assert.Equal(t, now, w.humanNow(ctx, t, row.ID))
			assert.Equal(t, []string{now.UserID}, w.in(ctx, t, id), "a second time changes nothing")
		})
	}

	t.Run("where the apps cannot be asked nothing is kept", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		by := w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@acme.example", leavingProvedBefore)
		row := w.sends(ctx, t, w.acme, "alice@acme.example", waits)
		id := w.sendsGroup(ctx, t, "Warehouse", row.ID)
		w.addApp(ctx, t, "stock", id)
		w.opened(ctx, t, "stock", by.UserID)
		before := w.everything(ctx, t)
		w.apps.fault = errLeavingFault
		require.ErrorIs(t, settles(ctx, w, "alice@acme.example", func(ctx context.Context) error {
			_, err := w.accounts.rows.Prove(ctx, by.ID, leavingNow, leavingNow)
			return err
		}), errLeavingFault)
		assert.Equal(t, before, w.everything(ctx, t))
	})
}
