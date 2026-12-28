package directory

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// When things happen in these tests: the companies verified their domains, and now, which is more than two days after
// the beginning of time.
const (
	leavingVerified = int64(100_000_000)
	leavingNow      = int64(1_000_000_000)
	// leavingHoldMs is the time over which leavers are counted.
	leavingHoldMs = int64(600_000)
	// leavingFrom is where the calls of the directories come from.
	leavingFrom      = "192.0.2.7"
	leavingUserAgent = "Directory/1.0"
	// leavingAdmin is the account of an admin of Acme who decides about those who wait.
	leavingAdmin = "account-of-the-admin"
)

var (
	errLeavingFault = errors.New("the test makes it fail")
	errLeavingGone  = errors.New("the person of this test is not there")
)

// leavingWorld is the Service on the real tables, with two companies that each verified one domain and have a
// directory. What it asks of another area is played, and played in the real tables too, so what a test finds there is
// what the Service asked for, and is undone with the transaction it was asked in.
type leavingWorld struct {
	*Service
	clock      *atomic.Int64
	logs       *observer.ObservedLogs
	domains    *store.Domains
	names      *leavingNames
	accounts   *leavingAccounts
	members    *leavingMembers
	leaving    *leavingPeople
	rules      *leavingRules
	keeper     *leavingKeeper
	inviter    *leavingInviter
	apps       *leavingApps
	projects   *leavingProjects
	events     *leavingEvents
	secrets    map[string]string // the token of each company's directory by its id, and the project's under none
	acme, beta string
}

// leavingConns gives a test a pool of its own with room for a few transactions at once.
func leavingConns(c *pgxpool.Config) { c.MaxConns = 6 }

func newLeaving(t *testing.T, change ...func(*pgxpool.Config)) (*leavingWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	project := identity.ProjectOf(ctx)
	project.Ways.DirectoryHoldAbove = 1000
	project.Ways.Times.DirectoryHoldSeconds = leavingHoldMs / 1000
	ctx = identity.WithProject(ctx, project)

	core, logs := observer.New(zapcore.InfoLevel)
	clock := &atomic.Int64{}
	clock.Store(leavingNow)
	domains := store.NewDomains(db)
	rules := &leavingRules{
		domains: domains, groups: store.NewDirectoryGroups(db), tenants: store.NewTenants(db), rows: store.NewTenantRules(db),
	}
	names := &leavingNames{rules: rules}
	w := &leavingWorld{
		clock: clock, logs: logs, domains: domains, names: names,
		accounts: &leavingAccounts{db: db, names: names, rows: store.NewIdentifiers(db), now: clock.Load},
		members:  &leavingMembers{db: db, rows: store.NewMemberships(db), now: clock.Load},
		inviter:  &leavingInviter{names: names, open: map[string]bool{}},
		apps:     &leavingApps{db: db, now: clock.Load},
		projects: &leavingProjects{live: map[string]identity.Project{project.ID: project}},
		events:   &leavingEvents{audits: store.NewAuditEvents(db)},
		secrets:  map[string]string{},
		rules:    rules,
	}
	rules.events = w.events
	w.keeper = &leavingKeeper{db: db, accounts: w.accounts}
	w.leaving = &leavingPeople{w: w, rules: rules, sessions: store.NewSessions(db), opened: store.NewSessionProofs(db)}
	w.Service = New(Deps{
		DB: db, Tokens: store.NewDirectoryTokens(db), People: store.NewDirectoryPeople(db),
		ProjectTokens: store.NewProjectSCIMTokens(db), Names: names, Users: store.NewUsers(db), Keeper: w.keeper,
		Places: store.NewMemberships(db), Inviter: w.inviter, Accounts: w.accounts, Rules: rules, Members: w.members,
		Leaving: w.leaving, Proofs: &leavingProofs{rows: store.NewProofAttempts(db), names: names, now: clock.Load},
		Groups: store.NewDirectoryGroups(db), AppLines: store.NewAppLines(db), Apps: w.apps, Projects: w.projects, Events: w.events, Logger: zap.New(core),
		Served: true, MainProject: project.ID,
	})
	w.now = clock.Load
	w.acme, w.beta = w.addCompany(ctx, t, "Acme"), w.addCompany(ctx, t, "Beta")
	w.verifies(ctx, t, w.acme, "acme.example", "")
	w.verifies(ctx, t, w.beta, "beta.example", "")
	return w, ctx
}

// limits returns ctx for the same project where a directory may take out that many people at once.
func (w *leavingWorld) limits(ctx context.Context, above int) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways.DirectoryHoldAbove = above
	w.projects.live[project.ID] = project
	return identity.WithProject(ctx, project)
}

// digests returns ctx for the same project where it keeps only a digest of work addresses, made with keys, the newest
// first.
func (w *leavingWorld) digests(ctx context.Context, keys ...string) context.Context {
	w.names.keys = keys
	project := identity.ProjectOf(ctx)
	project.Ways.AddressesKept = "digest_of_work"
	w.projects.live[project.ID] = project
	return identity.WithProject(ctx, project)
}

// leavingByAdmin is a call an admin of Acme makes, who decides about those who wait.
func leavingByAdmin(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: leavingAdmin, SID: "sid-of-the-admin"})
}

// addCompany adds a company with a directory and returns its id.
func (w *leavingWorld) addCompany(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	id := identity.NewID()
	_, err := w.db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', 'claimed', 1, 1)`, id, identity.ProjectOf(ctx).ID, name)
	require.NoError(t, err)
	token, digest := newToken(companyTokenPrefix)
	require.NoError(t, w.tokens.Rotate(ctx, id, digest, leavingAdmin, 1, 0))
	w.secrets[id] = token
	return id
}

// verifies gives a company a domain it verified, or another name of one it has, and returns its id.
func (w *leavingWorld) verifies(ctx context.Context, t *testing.T, tenantID, domain, aliasOf string) string {
	t.Helper()
	row := identity.Domain{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: domain,
		VerificationMethod: "dns_txt", Status: "verified", VerifiedAtMs: leavingVerified, AliasOfDomainID: aliasOf,
		CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	added, err := w.domains.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row.ID
}

// renamesDomain gives a company's domain another main name, as the area of companies does: the one before stands for it
// from now on, and every address on it is kept under the new one.
func (w *leavingWorld) renamesDomain(ctx context.Context, t *testing.T, from, to string) {
	t.Helper()
	before, err := w.domains.Control(ctx, from)
	require.NoError(t, err)
	require.NotNil(t, before)
	set, err := w.domains.SetAlias(ctx, before.ID, w.verifies(ctx, t, before.TenantID, to, ""), leavingNow)
	require.NoError(t, err)
	require.True(t, set)
	_, err = w.db.Exec(ctx, `
		UPDATE identifiers SET value = split_part(value, '@', 1) || '@' || $3
		WHERE project_id = $1 AND value LIKE '%@' || $2`, identity.ProjectOf(ctx).ID, from, to)
	require.NoError(t, err)
}

// givesUp takes a domain away from the company that has it.
func (w *leavingWorld) givesUp(ctx context.Context, domain string) error {
	company, err := w.domains.Control(ctx, domain)
	if err != nil {
		return err
	}
	if company == nil {
		return errLeavingGone
	}
	_, err = w.domains.Delete(ctx, company.ID)
	return err
}

// addAccount adds an account that a company made, or a person where madeBy is empty, and returns its id.
func (w *leavingWorld) addAccount(ctx context.Context, t *testing.T, madeBy string) string {
	t.Helper()
	id := identity.NewID()
	require.NoError(t, w.accounts.add(ctx, id, "Alice Adams", identity.StatusActive, madeBy))
	return id
}

// gives gives an account an address, as a company gives it to one it makes: in use and never proved.
func (w *leavingWorld) gives(ctx context.Context, t *testing.T, userID, address string, change ...func(*identity.Identifier)) identity.Identifier {
	t.Helper()
	name, err := w.names.Typed(ctx, identity.KindEmail, address)
	require.NoError(t, err)
	row, err := w.accounts.row(ctx, userID, name)
	require.NoError(t, err)
	for _, c := range change {
		c(&row)
	}
	added, err := w.accounts.rows.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "somebody has the address already")
	return row
}

// leavingTyped makes an address one that its holder typed in and never proved.
func leavingTyped(row *identity.Identifier) { row.State = identity.IdentifierUnproved }

// leavingProved makes an address one that its holder proved after the companies verified their domains.
func leavingProved(row *identity.Identifier) { row.ProvedAtMs = leavingVerified + 1 }

// leavingProvedBefore makes an address one that its holder proved before that.
func leavingProvedBefore(row *identity.Identifier) { row.ProvedAtMs = leavingVerified - 1 }

// seats gives an account an active place in a company that hangs on one of its addresses.
func (w *leavingWorld) seats(ctx context.Context, t *testing.T, tenantID string, by identity.Identifier, role string, change ...func(*identity.TenantMembership)) {
	t.Helper()
	row := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: by.ProjectID, TenantID: tenantID, UserID: by.UserID, IdentifierID: by.ID,
		Source: identity.ByInvitation, Role: role, Status: identity.PlaceActive, Duties: []string{}, CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	for _, c := range change {
		c(&row)
	}
	added, err := w.members.rows.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
}

// suspends takes a place out of use by hand, as an admin does it. No address stops signing in.
func (w *leavingWorld) suspends(ctx context.Context, t *testing.T, tenantID, userID string) {
	t.Helper()
	_, err := w.db.Exec(ctx, `
		UPDATE tenant_memberships SET status = 'suspended', suspended_by = 'person'
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID)
	require.NoError(t, err)
}

// restores lets somebody back in by hand, as an admin does it, whoever suspended them, with the addresses that a
// directory switched off.
func (w *leavingWorld) restores(ctx context.Context, t *testing.T, tenantID, userID string) {
	t.Helper()
	_, err := w.db.Exec(ctx, `
		UPDATE tenant_memberships SET status = 'active', suspended_by = ''
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID)
	require.NoError(t, err)
	_, err = w.db.Exec(ctx, `UPDATE identifiers SET state = 'active' WHERE project_id = $1 AND user_id = $2 AND state = 'suspended'`,
		identity.ProjectOf(ctx).ID, userID)
	require.NoError(t, err)
}

// sends keeps somebody a company's directory sent at an address, who has no account yet.
func (w *leavingWorld) sends(ctx context.Context, t *testing.T, tenantID, address string, change ...func(*identity.DirectoryHuman)) identity.DirectoryHuman {
	t.Helper()
	name, err := w.names.Typed(ctx, identity.KindEmail, address)
	require.NoError(t, err)
	forms, err := w.names.Values(ctx, name)
	require.NoError(t, err)
	row := identity.DirectoryHuman{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserName: forms[0],
		GivenName: "Alice", FamilyName: "Adams", Address: forms[0], Domain: name.Domain, Active: true, UpdatedAtMs: 1,
	}
	for _, c := range change {
		c(&row)
	}
	added, err := w.people.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row
}

// leavingIs makes somebody a directory sent the holder of an address.
func leavingIs(by identity.Identifier) func(*identity.DirectoryHuman) {
	return func(row *identity.DirectoryHuman) { row.UserID, row.IdentifierID = by.UserID, by.ID }
}

// leavingWaits makes somebody one of whom a directory asked something a minute ago that waits for an admin.
func leavingWaits(what string) func(*identity.DirectoryHuman) {
	return func(row *identity.DirectoryHuman) {
		row.Waiting, row.AskedAtMs, row.Active = what, leavingNow-60_000, what == waitsForAddress
	}
}

// leavingAsked makes somebody one whom a directory wants to have another address.
func leavingAsked(address string) func(*identity.DirectoryHuman) {
	_, domain, _ := strings.Cut(address, "@")
	return func(row *identity.DirectoryHuman) { row.AskedAddress, row.AskedDomain = address, domain }
}

// leavingOutside is somebody a directory sent under an id of its own.
func leavingOutside(externalID string) func(*identity.DirectoryHuman) {
	return func(row *identity.DirectoryHuman) { row.ExternalID = externalID }
}

// hires keeps somebody a company's directory sent, for whom the company made an account at the address, with a place.
func (w *leavingWorld) hires(ctx context.Context, t *testing.T, tenantID, address string, change ...func(*identity.DirectoryHuman)) identity.DirectoryHuman {
	t.Helper()
	by := w.gives(ctx, t, w.addAccount(ctx, t, tenantID), address)
	w.seats(ctx, t, tenantID, by, identity.RoleMember)
	return w.sends(ctx, t, tenantID, address, append([]func(*identity.DirectoryHuman){leavingIs(by)}, change...)...)
}

// joins keeps somebody a company's directory sent who has an account they made, with a place by an address on the
// company's domain that they proved.
func (w *leavingWorld) joins(ctx context.Context, t *testing.T, tenantID, address, role string, change ...func(*identity.DirectoryHuman)) (identity.DirectoryHuman, identity.Identifier) {
	t.Helper()
	by := w.gives(ctx, t, w.addAccount(ctx, t, ""), address, leavingProved)
	w.seats(ctx, t, tenantID, by, role)
	return w.sends(ctx, t, tenantID, address, append([]func(*identity.DirectoryHuman){leavingIs(by)}, change...)...), by
}

// opens opens a session of an account by some of its addresses, and returns its id.
func (w *leavingWorld) opens(ctx context.Context, t *testing.T, by ...identity.Identifier) string {
	t.Helper()
	sid, project := identity.NewID(), identity.ProjectOf(ctx).ID
	require.NoError(t, w.leaving.sessions.Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: project, SID: sid, UserID: by[0].UserID, CreatedAtMs: 1,
	}))
	proofs := make([]identity.SessionProof, len(by))
	for i, address := range by {
		proofs[i] = identity.SessionProof{
			ProjectID: project, SID: sid, AttemptID: identity.NewID(), IdentifierID: address.ID, Way: "email_code", ProvedAtMs: 1,
		}
	}
	require.NoError(t, w.leaving.opened.Insert(ctx, proofs))
	return sid
}

// live says whether a session is open.
func (w *leavingWorld) live(ctx context.Context, t *testing.T, sid string) bool {
	t.Helper()
	row, err := w.leaving.sessions.Get(ctx, sid)
	require.NoError(t, err)
	require.NotNil(t, row)
	return row.RevokedAtMs == 0
}

// humanNow is somebody of Acme's directory as they are now. They have to be there.
func (w *leavingWorld) humanNow(ctx context.Context, t *testing.T, id string) identity.DirectoryHuman {
	t.Helper()
	row, err := w.people.ByID(ctx, w.acme, id)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// gone says whether nobody of Acme's directory has an id any more.
func (w *leavingWorld) gone(ctx context.Context, t *testing.T, id string) bool {
	t.Helper()
	row, err := w.people.ByID(ctx, w.acme, id)
	require.NoError(t, err)
	return row == nil
}

// placeNow is the role and the state of a place, or empty where there never was one.
func (w *leavingWorld) placeNow(ctx context.Context, t *testing.T, tenantID, userID string) string {
	t.Helper()
	row, err := w.members.rows.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	require.NoError(t, err)
	if row == nil {
		return ""
	}
	return strings.TrimSpace(row.Role + " " + row.Status + " " + row.PausedReason)
}

// addressesNow are the live addresses of an account, each with its state.
func (w *leavingWorld) addressesNow(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	rows, err := w.accounts.rows.Of(ctx, userID)
	require.NoError(t, err)
	names := make([]string, len(rows))
	for i, row := range rows {
		names[i] = row.Value + " " + row.State
	}
	slices.Sort(names)
	return names
}

// statusNow is the state of an account. It has to be there.
func (w *leavingWorld) statusNow(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	user, err := w.users.Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, user)
	return user.Status
}

// leavingTables are the tables in which a directory changes something.
var leavingTables = []string{
	"users", "identifiers", "tenant_memberships", "directory_people", "directory_tokens", "project_scim_tokens", "sessions",
	"groups", "directory_group_people", "group_memberships", "app_sessions", "audit_events",
	"tenant_rules",
}

// everything is every row of the project in those tables, so two of these are the same where nothing was written.
func (w *leavingWorld) everything(ctx context.Context, t *testing.T) string {
	t.Helper()
	var all strings.Builder
	for _, table := range leavingTables {
		var rows string
		err := w.db.QueryRow(ctx, `
			SELECT coalesce(string_agg(x::text, E'\n' ORDER BY x::text), '') FROM `+table+` x WHERE project_id = $1`,
			identity.ProjectOf(ctx).ID).Scan(&rows)
		require.NoError(t, err)
		all.WriteString(table + "\n" + rows + "\n")
	}
	return all.String()
}

// does carries out something for somebody of Acme's directory as one message of it, and returns them as it left them.
func (w *leavingWorld) does(ctx context.Context, id string, do func(ctx context.Context, row identity.DirectoryHuman) (identity.DirectoryHuman, error)) (identity.DirectoryHuman, error) {
	var after identity.DirectoryHuman
	err := w.write(ctx, w.acme, func(ctx context.Context) error {
		row, err := w.people.ByID(ctx, w.acme, id)
		if err != nil {
			return err
		}
		if row == nil {
			return errLeavingGone
		}
		after, err = do(ctx, *row)
		return err
	})
	return after, err
}

// asks sends a request to a directory's address, which the project of ctx is reached at.
func (w *leavingWorld) asks(ctx context.Context, method, path, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set(clientIPHeader, leavingFrom)
	r.Header.Set("User-Agent", leavingUserAgent)
	answer := httptest.NewRecorder()
	w.ServeHTTP(answer, r)
	return answer
}

// leavingAt is where a company's directory is served, or the project's own where tenantID is empty.
func leavingAt(tenantID string) string {
	if tenantID == "" {
		return "/scim/v2"
	}
	return "/scim/v2/tenants/" + tenantID
}

// logged returns the fields of the log lines with a message.
func (w *leavingWorld) logged(message string) []map[string]any {
	var lines []map[string]any
	for _, line := range w.logs.FilterMessage(message).All() {
		lines = append(lines, line.ContextMap())
	}
	return lines
}

// written is every line of the log and of the audit list, to look for what must be in none.
func (w *leavingWorld) written(ctx context.Context, t *testing.T) string {
	t.Helper()
	var all strings.Builder
	for _, line := range w.auditLines(ctx, t, "") {
		fmt.Fprintf(&all, "%+v %s\n", line, line.Details)
	}
	for _, line := range w.logs.All() {
		fmt.Fprintln(&all, line.Message, line.ContextMap())
	}
	return all.String()
}

// auditLines returns the lines of the audit list of one type, or of every type where it is empty, the newest first.
func (w *leavingWorld) auditLines(ctx context.Context, t *testing.T, eventType string) []identity.AuditEvent {
	t.Helper()
	lines, err := w.events.audits.Page(ctx, store.ProjectAuditFilter{Type: eventType, Limit: 1000})
	require.NoError(t, err)
	return lines
}

// decided returns the details of the lines about Acme's directory, the newest first.
func (w *leavingWorld) decided(ctx context.Context, t *testing.T) []string {
	t.Helper()
	var details []string
	for _, line := range w.auditLines(ctx, t, lineChanged) {
		require.Equal(t, w.acme, line.TenantID)
		details = append(details, leavingDetails(t, line))
	}
	return details
}

// leavingDetails is what a line says, with its fields in the order of their names.
func leavingDetails(t *testing.T, line identity.AuditEvent) string {
	t.Helper()
	var details map[string]any
	require.NoError(t, json.Unmarshal(line.Details, &details))
	ordered, err := json.Marshal(details)
	require.NoError(t, err)
	return string(ordered)
}

// leavingAtOnce makes n calls at the same moment and returns what each ended with, once all are over.
func leavingAtOnce(n int, call func(i int) error) []error {
	errs, start := make([]error, n), make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			errs[i] = call(i)
		})
	}
	close(start)
	wg.Wait()
	return errs
}

// leavingRules says whose a domain is by the real table.
type leavingRules struct {
	Rules
	domains *store.Domains
	groups  *store.DirectoryGroups
	tenants *store.Tenants
	rows    *store.TenantRules
	events  *leavingEvents
	fault   error // what GroupGone ends with instead, once it has written what it writes
}

func (r *leavingRules) Controller(ctx context.Context, domain string) (*identity.Controller, error) {
	of, err := r.domains.Control(ctx, domain)
	if err != nil || of == nil {
		return nil, err
	}
	return &identity.Controller{TenantID: of.TenantID, DomainID: of.ID, Domain: of.Domain.Domain, VerifiedAtMs: of.NameVerifiedAtMs}, nil
}

// GroupGone takes the part for a group out of the real rule of its company, as the area of companies does. It is a
// fault for whoever asks once the group is gone.
func (r *leavingRules) GroupGone(ctx context.Context, tenantID, groupID string) error {
	if _, err := r.tenants.Lock(ctx, tenantID); err != nil {
		return err
	}
	if group, err := r.groups.ByID(ctx, tenantID, groupID); err != nil || group == nil {
		return errors.Join(err, errors.New("the group went before the rule did"))
	}
	rule, err := r.rows.Of(ctx, tenantID)
	if err != nil || rule == nil {
		return errors.Join(err, r.fault)
	}
	var parts []identity.GroupRule
	if err := json.Unmarshal(rule.Groups, &parts); err != nil {
		return err
	}
	left := slices.DeleteFunc(slices.Clone(parts), func(part identity.GroupRule) bool { return part.GroupID == groupID })
	if len(left) == len(parts) {
		return r.fault
	}
	next, was := *rule, rule.Version
	next.Version++
	if next.Groups, err = json.Marshal(left); err != nil {
		return err
	}
	if saved, err := r.rows.Save(ctx, next, was); err != nil || !saved {
		return errors.Join(err, errors.New("the rule was not saved"))
	}
	err = r.events.Audit(ctx, identity.AuditEvent{
		EventType: "rule_changed", TenantID: tenantID, Target: tenantID, Success: true,
		Details: json.RawMessage(`{"group_gone":"` + groupID + `"}`),
	})
	return errors.Join(err, r.fault)
}

// leavingApps asks what somebody has open again in the real tables, as the area of apps does: an app stays open to whom
// a line of it still names by a group. asked is about whom it was asked, also where that was undone since. fault is
// what it answers, once it has ended what it ends.
type leavingApps struct {
	identity.Apps
	db    *store.DB
	now   func() int64
	fault error
	mu    sync.Mutex
	asked []string
}

// Recheck asks the apps of an account again, and is a fault for whoever does not have the account locked: an app that
// its person opens at that moment would be missed. The transaction that locked or wrote a row last stands in the row.
func (a *leavingApps) Recheck(ctx context.Context, projectID, userID, why string) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, userID)
	if !store.Inside(ctx) {
		return 0, errLeavingFault
	}
	var held bool
	err := a.db.QueryRow(ctx, `
		SELECT pg_current_xact_id()::xid IN (xmin, xmax) FROM users WHERE project_id = $1 AND id = $2`,
		projectID, userID).Scan(&held)
	if err != nil || !held {
		return 0, errors.Join(errLeavingFault, err)
	}
	tag, err := a.db.Exec(ctx, `
		UPDATE app_sessions s SET ended_at_ms = $3, ended_why = $4
		WHERE s.project_id = $1 AND s.user_id = $2 AND s.ended_at_ms = 0 AND NOT EXISTS (
			SELECT 1 FROM app_access a
			JOIN group_memberships m ON m.project_id = a.project_id AND m.group_id = a.who AND m.user_id = s.user_id
			WHERE a.project_id = s.project_id AND a.client_id = s.client_id AND a.who_kind = 'group')`,
		projectID, userID, a.now(), why)
	return int(tag.RowsAffected()), errors.Join(err, a.fault)
}

// leavingProjects are the projects that are live. One that is suspended is not found either.
type leavingProjects struct {
	identity.Projects
	live map[string]identity.Project
	err  error
}

func (p *leavingProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if p.err != nil {
		return nil, p.err
	}
	project, there := p.live[projectID]
	if !there {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such product.")
	}
	return identity.WithProject(ctx, project), nil
}

// leavingNames reads addresses as the area of accounts does: the value is under the domain an alias stands for, and
// where the project keeps digests, Values alone makes them. seen is given the context of each address that is read.
type leavingNames struct {
	rules *leavingRules
	keys  []string
	seen  func(ctx context.Context)
}

func (n *leavingNames) Typed(ctx context.Context, kind, typed string) (identity.Name, error) {
	if n.seen != nil {
		n.seen(ctx)
	}
	address := strings.ToLower(strings.TrimSpace(typed))
	mailbox, domain, _ := strings.Cut(address, "@")
	hidden := strings.ContainsFunc(address, func(r rune) bool { return !unicode.IsPrint(r) })
	if mailbox == "" || hidden || strings.Contains(domain, "@") || !strings.Contains(domain, ".") {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "This is no address.")
	}
	name := identity.Name{Kind: kind, Value: address, Address: address, Domain: domain}
	company, err := n.rules.Controller(ctx, domain)
	if err == nil && company != nil {
		name.Value = mailbox + "@" + company.Domain
	}
	return name, err
}

func (n *leavingNames) Values(_ context.Context, name identity.Name) ([]string, error) {
	if len(n.keys) == 0 || !strings.Contains(name.Value, "@") {
		forms := []string{name.Value}
		if name.Address != "" && name.Address != name.Value {
			forms = append(forms, name.Address)
		}
		return forms, nil
	}
	forms := make([]string, len(n.keys))
	for i, key := range n.keys {
		forms[i] = leavingDigest(key, name.Value)
	}
	return forms, nil
}

// leavingDigest is what a project that keeps no work addresses keeps of one.
func leavingDigest(key, address string) string {
	digest := sha256.Sum256([]byte(key + "|" + address))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// leavingAccounts makes accounts and takes addresses back in the real tables.
type leavingAccounts struct {
	identity.Accounts
	db    *store.DB
	names *leavingNames
	rows  *store.Identifiers
	now   func() int64
}

func (a *leavingAccounts) add(ctx context.Context, id, name, status, madeBy string) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, status, managed_by_tenant_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 1, 1)`, id, identity.ProjectOf(ctx).ID, name, status, madeBy)
	return err
}

// row is an address of an account as a company gives it out: in use, and never proved.
func (a *leavingAccounts) row(ctx context.Context, userID string, n identity.Name) (identity.Identifier, error) {
	forms, err := a.names.Values(ctx, n)
	if err != nil {
		return identity.Identifier{}, err
	}
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: n.Kind, Value: forms[0],
		Address: n.Address, Domain: n.Domain, Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: a.now(),
	}
	if !strings.Contains(row.Value, "@") {
		row.Address = ""
	}
	return row, nil
}

func (a *leavingAccounts) held(ctx context.Context, n identity.Name, lock bool) ([]identity.Identifier, error) {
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

func (a *leavingAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	held, err := a.held(ctx, n, false)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	return &held[0], nil
}

func (a *leavingAccounts) TakeBack(ctx context.Context, n identity.Name, tenantID, reason string) ([]identity.Identifier, error) {
	if err := a.rows.Hold(ctx, n); err != nil {
		return nil, err
	}
	held, err := a.held(ctx, n, true)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	return a.rows.End(ctx, leavingIDs(held), reason, tenantID, a.now())
}

func (a *leavingAccounts) Make(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	user := identity.User{
		ID: identity.NewID(), Name: n.Profile.Name, Status: cmp.Or(n.Status, identity.StatusActive), ManagedByTenantID: n.TenantID,
	}
	if err := a.add(ctx, user.ID, user.Name, user.Status, user.ManagedByTenantID); err != nil {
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
			return nil, leavingHeld()
		}
	}
	return &user, nil
}

func leavingHeld() error {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Somebody has this address.")
}

func leavingIDs(rows []identity.Identifier) []string {
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	return ids
}

// leavingMembers gives, moves and pauses places in the real table, and locks the company as the area of members does.
// before runs once, before a place is moved. err is what Join answers instead.
type leavingMembers struct {
	identity.Members
	db     *store.DB
	rows   *store.Memberships
	now    func() int64
	before func() error
	err    error
}

func (m *leavingMembers) lock(ctx context.Context, tenantID string) error {
	_, err := m.db.Exec(ctx, `SELECT 1 FROM tenants WHERE project_id = $1 AND id = $2 FOR UPDATE`, identity.ProjectOf(ctx).ID, tenantID)
	return err
}

func (m *leavingMembers) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	if m.err != nil {
		return identity.TenantMembership{}, m.err
	}
	projectID := identity.ProjectOf(ctx).ID
	if _, err := m.db.Exec(ctx, `SELECT 1 FROM users WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, p.UserID); err != nil {
		return identity.TenantMembership{}, err
	}
	if err := m.lock(ctx, p.TenantID); err != nil {
		return identity.TenantMembership{}, err
	}
	was, err := m.rows.Get(ctx, projectID, p.TenantID, p.UserID)
	switch {
	case err != nil:
		return identity.TenantMembership{}, err
	case was != nil && was.Status != identity.PlaceInactive:
		return *was, nil
	}
	next := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: projectID, TenantID: p.TenantID, UserID: p.UserID, IdentifierID: p.IdentifierID,
		Source: p.Source, Role: p.Role, Status: identity.PlaceActive, Duties: []string{}, CreatedAtMs: m.now(), UpdatedAtMs: m.now(),
	}
	if was == nil {
		_, err = m.rows.Insert(ctx, next)
		return next, err
	}
	next.ID, next.CreatedAtMs = was.ID, was.CreatedAtMs
	_, err = m.rows.Update(ctx, next, was.Status)
	return next, err
}

func (m *leavingMembers) Move(ctx context.Context, tenantID, userID, identifierID string) error {
	if do := m.before; do != nil {
		m.before = nil
		if err := do(); err != nil {
			return err
		}
	}
	if err := m.lock(ctx, tenantID); err != nil {
		return err
	}
	_, err := m.db.Exec(ctx, `
		UPDATE tenant_memberships SET identifier_id = $4 WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID, identifierID)
	return err
}

func (m *leavingMembers) Pause(ctx context.Context, which identity.Places, reason string) (int, error) {
	return m.turn(ctx, which, identity.PlaceActive, "", identity.PlacePaused, reason)
}

// turn takes the places by an identifier from one state and its reason to another, and says how many.
func (m *leavingMembers) turn(ctx context.Context, which identity.Places, from, fromReason, to, toReason string) (int, error) {
	tag, err := m.db.Exec(ctx, `
		UPDATE tenant_memberships SET status = $5, paused_reason = $6
		WHERE project_id = $1 AND identifier_id = $2 AND tenant_id <> $7 AND ($8 = '' OR tenant_id = $8)
			AND status = $3 AND paused_reason = $4`,
		identity.ProjectOf(ctx).ID, which.IdentifierID, from, fromReason, to, toReason, which.NotTenantID, which.TenantID)
	return int(tag.RowsAffected()), err
}

// leavingPeople takes people out of a company and lets them back in, in the real tables, as the area of members does.
// It writes an audit line for each place it changes. fault is asked first of all, in the same transaction, and what it
// says is the answer.
type leavingPeople struct {
	identity.Leaving
	w        *leavingWorld
	rules    *leavingRules
	sessions *store.Sessions
	opened   *store.SessionProofs
	fault    func(ctx context.Context, userID string) error
}

// may refuses to take out the last active owner.
func (l *leavingPeople) may(ctx context.Context, tenantID, userID string) error {
	if l.fault != nil {
		if err := l.fault(ctx, userID); err != nil {
			return err
		}
	}
	owners, err := l.w.members.rows.Owners(ctx, identity.ProjectOf(ctx).ID, tenantID, l.w.now())
	if err == nil && len(owners) == 1 && owners[0] == userID {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberLastOwner, "A company keeps its last owner.")
	}
	return err
}

// under returns the live addresses an account has on the domains of a company, with the account locked.
func (l *leavingPeople) under(ctx context.Context, tenantID, userID string) ([]identity.Identifier, error) {
	if err := l.w.groups.HoldAccounts(ctx, []string{userID}); err != nil {
		return nil, err
	}
	rows, err := l.w.accounts.rows.Of(ctx, userID)
	if err != nil {
		return nil, err
	}
	var under []identity.Identifier
	for _, row := range rows {
		company, err := l.rules.Controller(ctx, row.Domain)
		if err != nil {
			return nil, err
		}
		if company != nil && company.TenantID == tenantID {
			under = append(under, row)
		}
	}
	return under, nil
}

// turn takes a place from one state, or from any but the other where from is empty, to another, and says so in the
// audit list where it did. One that it suspends says that the directory did it, and one that a person suspended it does
// not open.
func (l *leavingPeople) turn(ctx context.Context, tenantID, userID, from, to, by string) error {
	tag, err := l.w.db.Exec(ctx, `
		UPDATE tenant_memberships
		SET status = $5, paused_reason = '', suspended_by = CASE WHEN $5 = 'suspended' THEN 'directory' ELSE '' END
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3 AND ($4 = '' OR status = $4) AND status <> $5
			AND NOT ($5 = 'active' AND suspended_by = 'person')`,
		identity.ProjectOf(ctx).ID, tenantID, userID, from, to)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	return l.w.events.Audit(ctx, identity.AuditEvent{
		EventType: lineMember, TenantID: tenantID, Target: userID, Actor: by, Success: true,
		Details: json.RawMessage(`{"what":"` + to + `"}`),
	})
}

// setAddress takes an address from one state to another.
func (l *leavingPeople) setAddress(ctx context.Context, id, from, to string) error {
	_, err := l.w.db.Exec(ctx, `UPDATE identifiers SET state = $4 WHERE project_id = $1 AND id = $2 AND state = $3`,
		identity.ProjectOf(ctx).ID, id, from, to)
	return err
}

// endOpenedBy ends the sessions that nothing but these addresses opened.
func (l *leavingPeople) endOpenedBy(ctx context.Context, rows []identity.Identifier, why string) error {
	return l.w.db.InTx(ctx, func(ctx context.Context) error {
		sessions, err := l.opened.DropMadeWith(ctx, leavingIDs(rows))
		if err != nil {
			return err
		}
		var over []string
		for _, session := range sessions {
			if !session.Left {
				over = append(over, session.SID)
			}
		}
		_, err = l.sessions.End(ctx, over, why, l.w.now())
		return err
	})
}

func (l *leavingPeople) Suspend(ctx context.Context, tenantID, userID, by string) error {
	if err := l.may(ctx, tenantID, userID); err != nil {
		return err
	}
	rows, err := l.under(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if err := l.setAddress(ctx, row.ID, identity.IdentifierActive, identity.IdentifierSuspended); err != nil {
			return err
		}
		elsewhere := identity.Places{IdentifierID: row.ID, NotTenantID: tenantID}
		if _, err := l.w.members.Pause(ctx, elsewhere, identity.PausedSwitchedOff); err != nil {
			return err
		}
	}
	if err := l.endOpenedBy(ctx, rows, "account_suspended"); err != nil {
		return err
	}
	return l.turn(ctx, tenantID, userID, identity.PlaceActive, identity.PlaceSuspended, by)
}

func (l *leavingPeople) Resume(ctx context.Context, tenantID, userID string) error {
	rows, err := l.under(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if err := l.setAddress(ctx, row.ID, identity.IdentifierSuspended, identity.IdentifierActive); err != nil {
			return err
		}
		elsewhere := identity.Places{IdentifierID: row.ID, NotTenantID: tenantID}
		_, err := l.w.members.turn(ctx, elsewhere, identity.PlacePaused, identity.PausedSwitchedOff, identity.PlaceActive, "")
		if err != nil {
			return err
		}
	}
	return l.turn(ctx, tenantID, userID, identity.PlaceSuspended, identity.PlaceActive, "")
}

// Person ends a place and the addresses on the company's domains, closes an account of the company's that nothing is
// left to open, and lets in whoever waited for one of the addresses.
func (l *leavingPeople) Person(ctx context.Context, tenantID, userID, reason, by string) (identity.Taken, error) {
	var taken identity.Taken
	err := l.w.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		taken, err = l.takeOut(ctx, tenantID, userID, reason, by)
		return err
	})
	return taken, err
}

func (l *leavingPeople) takeOut(ctx context.Context, tenantID, userID, reason, by string) (identity.Taken, error) {
	if err := l.may(ctx, tenantID, userID); err != nil {
		return identity.Taken{}, err
	}
	rows, err := l.under(ctx, tenantID, userID)
	if err != nil {
		return identity.Taken{}, err
	}
	if err := l.turn(ctx, tenantID, userID, "", identity.PlaceInactive, by); err != nil {
		return identity.Taken{}, err
	}
	taken := identity.Taken{Addresses: len(rows)}
	if len(rows) > 0 {
		if _, err := l.w.accounts.rows.End(ctx, leavingIDs(rows), reason, tenantID, l.w.now()); err != nil {
			return taken, err
		}
	}
	if err := l.endOpenedBy(ctx, rows, "way_taken_back"); err != nil {
		return taken, err
	}
	for _, row := range rows {
		paused, err := l.w.members.Pause(ctx, identity.Places{IdentifierID: row.ID}, identity.PausedTakenBack)
		if err != nil {
			return taken, err
		}
		taken.PlacesPaused += paused
	}
	_, err = l.w.db.Exec(ctx, `
		UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2 AND managed_by_tenant_id = $3
			AND NOT EXISTS (SELECT 1 FROM identifiers WHERE project_id = $1 AND user_id = $2 AND state <> 'taken_back')`,
		identity.ProjectOf(ctx).ID, userID, tenantID)
	if err != nil {
		return taken, err
	}
	for _, row := range rows {
		name := identity.Name{Kind: row.Kind, Value: row.Value, Address: row.Address, Domain: row.Domain}
		if err := l.w.Arrived(ctx, tenantID, name); err != nil {
			return taken, err
		}
	}
	return taken, nil
}

// leavingInviter keeps which addresses a company has an open invitation for.
type leavingInviter struct {
	names *leavingNames
	err   error
	mu    sync.Mutex
	open  map[string]bool
}

func (i *leavingInviter) DirectoryMakes(context.Context, string) (bool, error) { return true, nil }

func (i *leavingInviter) Invite(ctx context.Context, tenantID string, address identity.Name) error {
	return i.set(ctx, tenantID, address, true)
}

func (i *leavingInviter) Uninvite(ctx context.Context, tenantID string, address identity.Name) error {
	return i.set(ctx, tenantID, address, false)
}

func (i *leavingInviter) set(ctx context.Context, tenantID string, address identity.Name, open bool) error {
	forms, err := i.names.Values(ctx, address)
	if err != nil || i.err != nil {
		return errors.Join(err, i.err)
	}
	store.After(ctx, func(context.Context) {
		i.mu.Lock()
		defer i.mu.Unlock()
		i.open[tenantID+" "+forms[0]] = open
	})
	return nil
}

// invited says whether a company has an open invitation for an address.
func (i *leavingInviter) invited(tenantID, address string) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.open[tenantID+" "+address]
}

// leavingKeeper changes accounts of the company's in the real tables. before runs once, before an address is replaced.
type leavingKeeper struct {
	Keeper
	db       *store.DB
	accounts *leavingAccounts
	before   func() error
}

func (k *leavingKeeper) Rename(ctx context.Context, userID string, p identity.Profile) error {
	_, err := k.db.Exec(ctx, `UPDATE users SET name = $3 WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, userID, p.Name)
	return err
}

// Replace gives the account an address as the area of accounts does: the same mailbox stays as it is, one the account
// has already is taken into use, and a new one is in use and never proved, or switched off where the old one was.
func (k *leavingKeeper) Replace(ctx context.Context, userID, identifierID string, n identity.Name) (identity.Identifier, error) {
	var none identity.Identifier
	if do := k.before; do != nil {
		k.before = nil
		if err := do(); err != nil {
			return none, err
		}
	}
	old, err := k.accounts.rows.ByID(ctx, userID, identifierID)
	if err != nil {
		return none, err
	}
	if old == nil {
		return none, errLeavingGone
	}
	next, err := k.accounts.row(ctx, userID, n)
	if err != nil || next.Value == old.Value {
		return *old, err
	}
	held, err := k.accounts.held(ctx, n, true)
	switch {
	case err != nil:
		return none, err
	case len(held) > 0 && held[0].UserID != userID:
		return none, leavingHeld()
	case len(held) > 0:
		next = held[0]
		if _, err := k.accounts.rows.Prove(ctx, next.ID, 0, 0); err != nil {
			return none, err
		}
	default:
		if old.State == identity.IdentifierSuspended {
			next.State = old.State
		}
		added, err := k.accounts.rows.Insert(ctx, next)
		if err != nil {
			return none, err
		}
		if !added {
			return none, leavingHeld()
		}
	}
	_, err = k.accounts.rows.End(ctx, []string{old.ID}, takenByDirectory, "", k.accounts.now())
	return next, err
}

// leavingProofs ends the proofs on their way to an address in the real table.
type leavingProofs struct {
	identity.Proofs
	rows  *store.ProofAttempts
	names *leavingNames
	now   func() int64
}

func (p *leavingProofs) Void(ctx context.Context, names ...identity.Name) (int, error) {
	var all []identity.Name
	for _, name := range names {
		forms, err := p.names.Values(ctx, name)
		if err != nil {
			return 0, err
		}
		for _, form := range forms {
			all = append(all, identity.Name{Kind: name.Kind, Value: form, Source: name.Source})
		}
	}
	return p.rows.Void(ctx, identity.ProjectOf(ctx).ID, all, p.now())
}

// leavingEvents keeps the events of the transactions that were kept, and writes audit lines to the real list, with who
// did it as the real one says it. Each line is a millisecond after the one before it.
type leavingEvents struct {
	identity.Events
	audits *store.AuditEvents
	last   atomic.Int64
	err    error // what a line of the audit list ends with instead
	mu     sync.Mutex
	kept   []identity.Event
}

func (e *leavingEvents) Write(ctx context.Context, events ...identity.Event) error {
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.kept = append(e.kept, events...)
	})
	return nil
}

// told returns the events since it was asked last.
func (e *leavingEvents) told() []identity.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	kept := e.kept
	e.kept = nil
	return kept
}

func (e *leavingEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.err != nil {
		return e.err
	}
	whole := slices.Clone(lines)
	for i := range whole {
		whole[i].ID, whole[i].ProjectID, whole[i].OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, e.last.Add(1)
		if whole[i].Actor == "" {
			whole[i].Actor = identity.CallerOf(ctx).By()
		}
	}
	return e.audits.Insert(ctx, whole)
}
