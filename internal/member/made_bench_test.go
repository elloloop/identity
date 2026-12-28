package member

import (
	"context"
	"errors"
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
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/emailaddr"
)

const (
	madeNow  = int64(1_767_312_000_000)
	madeHour = int64(60 * 60 * 1000)
	madeDay  = 24 * madeHour
	// madeSecret is a password every rule here takes.
	madeSecret = "correct horse battery"
)

// madeBench is the Service over a database of its own. Its companies, their domains, the accounts and their names are
// rows there. What the other areas do with them is played by small structs, which keep what they were asked.
type madeBench struct {
	*madeWorld
	s *Service
	d Deps
}

// madeWorld is what the structs that play the other areas share. A test sets what they answer before it calls.
type madeWorld struct {
	db        *store.DB
	users     *store.Users
	ids       *store.Identifiers
	companies *store.Tenants
	domains   *store.Domains
	clock     atomic.Int64

	// refuses is what a call is refused with, by the call's name here.
	refuses map[string]error
	// aliases are the main domains of domains that stand for them.
	aliases map[string]string
	// nowhere are the companies that let their addresses be used in no other company.
	nowhere     map[string]bool
	guests      bool
	noMail      bool
	notAdmitted bool
	selfAdmit   bool
	provedFirst bool
	namesMost   int
	// byInvitation and byDomain say by what companies bring somebody new here.
	byInvitation bool
	byDomain     bool
	// languages are the languages that accounts are known to read.
	languages map[string]string
	// limits are those of the project.
	limits Limits

	mu      sync.Mutex
	once    sync.Mutex
	kept    map[string]string
	asked   map[string]int
	notes   []string
	events  []identity.Event
	lines   []identity.AuditEvent
	sent    []madeMail
	opened  []identity.NewSession
	invited map[string]bool
}

// madeMail is one message somebody was sent. Only one that carries a link has secret.
type madeMail struct {
	kind   string
	about  identity.Told
	secret map[string]string
}

// madeProjects turns to a project of the database that has no settings of its own.
type madeProjects struct{ identity.Projects }

func (madeProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	return identity.WithProject(ctx, identity.Project{ID: projectID}), nil
}

func newMadeBench(t *testing.T, change ...func(*pgxpool.Config)) (*madeBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	project := identity.ProjectOf(ctx)
	project.Ways.Times.SetupCodeSeconds = madeHour / 1000
	w := &madeWorld{
		db: db, users: store.NewUsers(db), ids: store.NewIdentifiers(db), companies: store.NewTenants(db), domains: store.NewDomains(db),
		refuses: map[string]error{}, aliases: map[string]string{}, nowhere: map[string]bool{}, guests: true,
		kept: map[string]string{}, asked: map[string]int{}, invited: map[string]bool{}, languages: map[string]string{},
		limits: Limits{LastsMs: 7 * madeDay, WindowMs: madeDay},
	}
	w.clock.Store(madeNow)
	people := &madePeople{madeWorld: w}
	d := Deps{
		DB: db, Memberships: store.NewMemberships(db), TenantInvitations: store.NewTenantInvitations(db),
		MemberRemovals: store.NewMemberRemovals(db), ProductInvitations: store.NewUserInvitations(db),
		Accounts: people, People: people, Companies: w.companies, Domains: w.domains,
		Proofs: &madeProofs{madeWorld: w}, Sessions: &madeSessions{madeWorld: w}, Ending: &madeEnding{madeWorld: w},
		Rules: &madeRules{madeWorld: w}, Waiting: &madeWaiting{madeWorld: w}, NonHumans: &madeNonHumans{madeWorld: w},
		Passes: &madePasses{madeWorld: w}, Apps: &madeApps{madeWorld: w}, Attached: &madeAttached{madeWorld: w},
		Events: &madeEvents{madeWorld: w}, Teller: &madeTeller{madeWorld: w}, Children: &madeChildren{madeWorld: w},
		Passwords: &madePasswords{madeWorld: w}, Access: &madeAccess{madeWorld: w}, Assurance: &madeAssurance{madeWorld: w},
		Verifier: &madeVerifier{madeWorld: w}, Visits: &madeVisits{madeWorld: w}, AppLines: &madeAppLines{madeWorld: w},
		Proving: &madeProving{madeWorld: w}, Reports: &madeReports{madeWorld: w}, Relay: &madeRelay{madeWorld: w},
		Owners: &madeOwners{madeWorld: w}, Checks: &madeLimiter{w}, Resets: &madeLimiter{w}, Phones: &madeLimiter{w},
		Groups: &madeGroups{madeWorld: w}, Asks: &madeAsks{madeWorld: w}, Languages: madeLanguages{w}, Limits: w.limitsNow,
		StandsOver: gate.StandsOver, Projects: madeProjects{},
	}
	s := New(d)
	s.now = w.now
	return &madeBench{madeWorld: w, s: s, d: d}, identity.WithProject(ctx, project)
}

func (w *madeWorld) now() int64 { return w.clock.Load() }

func (w *madeWorld) limitsNow(context.Context) (Limits, error) { return w.limits, w.refuses["limits"] }

func (w *madeWorld) passes(ms int64) { w.clock.Add(ms) }

// note keeps that something was done, once the transaction it was done in is there to stay.
func (w *madeWorld) note(ctx context.Context, words ...string) {
	store.After(ctx, func(context.Context) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.notes = append(w.notes, strings.Join(words, " "))
	})
}

// noted returns every note that begins with these words, without them.
func (w *madeWorld) noted(words ...string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var rest []string
	for _, n := range w.notes {
		if after, ok := strings.CutPrefix(n, strings.Join(words, " ")); ok {
			rest = append(rest, strings.TrimSpace(after))
		}
	}
	return rest
}

// eventsOf returns the types of the events about an account, in order.
func (w *madeWorld) eventsOf(userID string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var types []string
	for _, e := range w.events {
		if e.UserID == userID {
			types = append(types, e.Type)
		}
	}
	return types
}

// made counts how often it was told that an account was made.
func (w *madeWorld) made(userID string) int {
	n := 0
	for _, kind := range w.eventsOf(userID) {
		if kind == "user.created" {
			n++
		}
	}
	return n
}

// linesOf returns the lines of the audit list of one type.
func (w *madeWorld) linesOf(eventType string) []identity.AuditEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	var lines []identity.AuditEvent
	for _, line := range w.lines {
		if line.EventType == eventType {
			lines = append(lines, line)
		}
	}
	return lines
}

// mails returns what was sent of one kind.
func (w *madeWorld) mails(kind string) []madeMail {
	w.mu.Lock()
	defer w.mu.Unlock()
	var mails []madeMail
	for _, m := range w.sent {
		if m.kind == kind {
			mails = append(mails, m)
		}
	}
	return mails
}

// lastLink returns the token of the last link of one kind.
func (w *madeWorld) lastLink(t *testing.T, kind string) string {
	t.Helper()
	mails := w.mails(kind)
	require.NotEmpty(t, mails)
	token := mails[len(mails)-1].secret["link"]
	require.NotEmpty(t, token)
	return token
}

// sessions returns the sessions that were opened.
func (w *madeWorld) sessions() []identity.NewSession {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.opened)
}

// madeAs is ctx for a call that somebody makes.
func madeAs(ctx context.Context, userID string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		Procedure: "/identity.v1.TenantService/Call", UserID: userID, ProjectID: identity.ProjectOf(ctx).ID,
	})
}

// company adds a company that has verified these domains.
func (b *madeBench) company(ctx context.Context, t *testing.T, name string, domains ...string) identity.Tenant {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	company := identity.Tenant{
		ID: projectID + "-" + strings.ToLower(name), ProjectID: projectID, Name: name, Status: "claimed",
		CreatedAtMs: madeNow - madeDay, UpdatedAtMs: madeNow - madeDay,
	}
	require.NoError(t, b.companies.Add(ctx, company))
	for _, domain := range domains {
		b.domain(ctx, t, company.ID, domain, func(*identity.Domain) {})
	}
	return company
}

// domain gives a company a domain it verified an hour ago, changed by change.
func (b *madeBench) domain(ctx context.Context, t *testing.T, tenantID, domain string, change func(*identity.Domain)) identity.Domain {
	t.Helper()
	row := identity.Domain{
		ID: tenantID + "-" + domain, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: domain,
		VerificationMethod: "dns_txt", Status: "verified", VerifiedAtMs: madeNow - madeHour,
		CreatedAtMs: madeNow - madeDay, UpdatedAtMs: madeNow - madeHour,
	}
	change(&row)
	added, err := b.domains.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row
}

// madeBehindLogin has the mailboxes of a domain open with this login.
func madeBehindLogin(d *identity.Domain) {
	d.MailboxesHere, d.MailboxesSaidBy = true, identity.MailboxesByTenant
}

// person adds somebody who can sign in, and who proved these addresses a moment ago.
func (b *madeBench) person(ctx context.Context, t *testing.T, name string, addresses ...string) string {
	t.Helper()
	id := identity.ProjectOf(ctx).ID + "-" + strings.ToLower(name)
	require.NoError(t, b.users.Insert(ctx, identity.User{
		ID: id, Name: name, Role: "member", Kind: identity.UserKindHuman, Status: identity.StatusActive, PasswordHash: "kept",
		CreatedAt: time.UnixMilli(madeNow - madeDay), UpdatedAt: time.UnixMilli(madeNow - madeDay),
	}))
	for _, address := range addresses {
		b.gives(ctx, t, id, identity.KindEmail, address, func(*identity.Identifier) {})
	}
	return id
}

// gives adds a name to an account, active and proved unless change says otherwise, and returns its id.
func (b *madeBench) gives(ctx context.Context, t *testing.T, userID, kind, value string, change func(*identity.Identifier)) string {
	t.Helper()
	before, err := b.ids.Of(ctx, userID)
	require.NoError(t, err)
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: kind, Value: value, Use: identity.ForSignIn,
		State: identity.IdentifierActive, IsMain: len(before) == 0, AddedAtMs: madeNow - madeHour/2, ProvedAtMs: madeNow - madeHour/2,
	}
	if _, domain, ok := strings.Cut(value, "@"); ok {
		row.Address, row.Domain = value, domain
	}
	change(&row)
	added, err := b.ids.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row.ID
}

// joins gives somebody an active place in a company, by the first name their account has. A person without one gets a
// username first, as only a non-human identity belongs to a company by nothing.
func (b *madeBench) joins(ctx context.Context, t *testing.T, tenantID, userID, role string) identity.TenantMembership {
	t.Helper()
	ids, err := b.ids.Of(ctx, userID)
	require.NoError(t, err)
	if u := b.account(ctx, t, userID); len(ids) == 0 && !u.IsNonHumanIdentity() {
		ids = []identity.Identifier{{ID: b.gives(ctx, t, userID, identity.KindUsername, userID, func(*identity.Identifier) {})}}
	}
	row := identity.TenantMembership{
		ID: tenantID + "-" + userID, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID,
		Source: identity.ByAdding, Role: role, Status: identity.PlaceActive, Duties: []string{},
		CreatedAtMs: madeNow - madeHour, UpdatedAtMs: madeNow - madeHour,
	}
	if len(ids) > 0 {
		row.IdentifierID = ids[0].ID
	}
	added, err := b.d.Memberships.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row
}

// placed sets the state of a place.
func (b *madeBench) placed(ctx context.Context, t *testing.T, tenantID, userID, status string) {
	t.Helper()
	row := b.place(ctx, t, tenantID, userID)
	require.NotNil(t, row)
	was := row.Status
	row.Status = status
	done, err := b.d.Memberships.Update(ctx, *row, was)
	require.NoError(t, err)
	require.True(t, done)
}

func (b *madeBench) place(ctx context.Context, t *testing.T, tenantID, userID string) *identity.TenantMembership {
	t.Helper()
	place, err := b.d.Memberships.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	require.NoError(t, err)
	return place
}

func (b *madeBench) account(ctx context.Context, t *testing.T, userID string) identity.User {
	t.Helper()
	u, err := b.users.Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return *u
}

// values returns what an account signs in with, in order.
func (b *madeBench) values(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	ids, err := b.ids.Of(ctx, userID)
	require.NoError(t, err)
	values := make([]string, len(ids))
	for i, id := range ids {
		values[i] = id.Kind + " " + id.Value
	}
	slices.Sort(values)
	return values
}

// turns sets the status of a company.
func (b *madeBench) turns(ctx context.Context, t *testing.T, tenantID, status string) {
	t.Helper()
	b.write(ctx, t, `UPDATE tenants SET status = $2 WHERE project_id = $1 AND id = $3`, status, tenantID)
}

// write changes one row that is there. The first argument of the statement is the project.
func (b *madeBench) write(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	done, err := b.db.Exec(ctx, sql, append([]any{identity.ProjectOf(ctx).ID}, args...)...)
	require.NoError(t, err)
	require.EqualValues(t, 1, done.RowsAffected())
}

// madeRefusedFor checks what a call was refused with.
func madeRefusedFor(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	if assert.ErrorAs(t, err, &refused) {
		assert.Equal(t, reason, refused.Reason)
		assert.Equal(t, code, refused.Code)
	}
}

// madeAtOnce starts n calls at the same moment, and returns what each came to.
func madeAtOnce(n int, call func(i int) error) []error {
	errs := make([]error, n)
	start := make(chan struct{})
	var done sync.WaitGroup
	for i := range n {
		done.Add(1)
		go func() {
			defer done.Done()
			<-start
			errs[i] = call(i)
		}()
	}
	close(start)
	done.Wait()
	return errs
}

// madePeople plays the accounts area: it reads and writes the rows of accounts and their names.
type madePeople struct {
	People
	identity.Accounts
	*madeWorld
}

func (p *madePeople) KeptForNobody(ctx context.Context, n identity.Name) (*identity.KeptAddress, error) {
	return store.NewKeptAddresses(p.db).Find(ctx, n.Value)
}

// keepsForNobody has a company keep an address for nobody.
func (w *madeWorld) keepsForNobody(ctx context.Context, t *testing.T, tenantID, address string) {
	t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		return store.NewKeptAddresses(w.db).Add(ctx, identity.KeptAddress{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Value: address, Address: address, Domain: domain,
			KeptBy: "admin", CreatedAtMs: 1, UpdatedAtMs: 1,
		})
	}))
}

func (p *madePeople) User(ctx context.Context, userID string) (*identity.User, error) {
	return p.users.Get(ctx, userID)
}

func (p *madePeople) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if slices.Contains(userIDs, "") {
		return nil, errors.New("an account without an id was to be locked")
	}
	return p.users.Lock(ctx, userIDs...)
}

func (p *madePeople) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	text := strings.ToLower(strings.TrimSpace(typed))
	front, domain, addressed := strings.Cut(text, "@")
	value, reachable := text, true
	if addressed {
		value, reachable = emailaddr.Mailbox(text)
	}
	bad := kind == identity.KindEmail && !addressed ||
		kind == identity.KindUsername && (len(front) < 3 || len(front) > 32) ||
		!reachable || strings.ContainsAny(text, " <>\n") || strings.Contains(domain, "@")
	if bad {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "This is no name.")
	}
	if !addressed {
		return identity.Name{Kind: kind, Value: value}, nil
	}
	if main := p.aliases[domain]; main != "" {
		mailbox, _, _ := strings.Cut(value, "@")
		value = mailbox + "@" + main
	}
	return identity.Name{Kind: kind, Value: value, Address: text, Domain: domain}, nil
}

func (p *madePeople) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	return p.ids.Of(ctx, userID)
}

func (p *madePeople) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	rows, err := p.ids.Holders(ctx, []identity.Name{n}, false)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

func (p *madePeople) Make(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	if err := p.refuses["make"]; err != nil {
		return nil, err
	}
	return p.add(ctx, n, "member", 0)
}

func (p *madePeople) MakeInvited(ctx context.Context, n identity.NewAccount, role string, quotaBytes int64) (identity.User, error) {
	n.Status, n.ByAdmin = identity.StatusInvited, true
	u, err := p.add(ctx, n, role, quotaBytes)
	if err != nil {
		return identity.User{}, err
	}
	return *u, nil
}

func (p *madePeople) add(ctx context.Context, n identity.NewAccount, role string, quotaBytes int64) (*identity.User, error) {
	now := time.UnixMilli(p.now())
	u := identity.User{
		ID: identity.NewID(), Name: n.Profile.Name, Role: role, Kind: identity.UserKindHuman, Status: n.Status,
		PasswordHash: n.PasswordHash, ManagedByTenantID: n.TenantID, QuotaBytes: quotaBytes, CreatedAt: now, UpdatedAt: now,
	}
	if u.Status == "" {
		u.Status = identity.StatusActive
	}
	if err := p.users.Insert(ctx, u); err != nil {
		return nil, err
	}
	for i, name := range n.Names {
		row := identity.Identifier{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: u.ID, Kind: name.Kind, Value: name.Value, Source: name.Source,
			Address: name.Address, Domain: name.Domain, Use: identity.ForSignIn, State: identity.IdentifierActive, IsMain: i == 0,
			AddedAtMs: p.now(),
		}
		if n.Unproved {
			row.State = identity.IdentifierUnproved
		}
		added, err := p.ids.Insert(ctx, row)
		if err != nil {
			return nil, err
		}
		if !added {
			return nil, identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Another account has this name.")
		}
	}
	p.note(ctx, "language", u.ID, n.Language)
	return p.users.Get(ctx, u.ID)
}

func (p *madePeople) StartAgain(ctx context.Context, userID, tenantID string) error {
	if err := p.refuses["start_again"]; err != nil {
		return err
	}
	names, err := p.ids.Controlled(ctx, userID)
	if err != nil {
		return err
	}
	var foreign []string
	for _, name := range names {
		if name.Kind != identity.KindUsername && (name.Kind != identity.KindEmail || name.TenantID != tenantID) {
			foreign = append(foreign, name.ID)
		}
	}
	if _, err := p.ids.End(ctx, foreign, takenRemoved, tenantID, p.now()); err != nil {
		return err
	}
	p.note(ctx, "started_again", userID, tenantID)
	_, err = p.users.StartSetup(ctx, userID, true, p.now())
	return err
}

func (p *madePeople) NextSetup(ctx context.Context, userID string) (int64, error) {
	return p.users.StartSetup(ctx, userID, false, p.now())
}

func (p *madePeople) SetUp(ctx context.Context, userID, name, passwordHash string) (bool, error) {
	u, err := p.users.Get(ctx, userID)
	if err != nil {
		return false, err
	}
	if name == "" {
		name = u.Name
	}
	first, ok, err := p.users.SetUp(ctx, userID, name, passwordHash, u.SetupEpoch, p.now())
	if err != nil {
		return false, err
	}
	if !ok {
		return false, identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountStateUnsuited, "It does not wait.")
	}
	if first {
		p.told(ctx, identity.Event{Type: "user.created", UserID: userID})
	}
	return first, nil
}

func (p *madePeople) Locked(ctx context.Context, userID string) error {
	u, err := p.users.Get(ctx, userID)
	if err != nil {
		return err
	}
	if u != nil && u.LockedUntil > p.now() {
		return identity.Refuse(connect.CodeUnauthenticated, refusal.PasswordWrong, "The password is wrong.")
	}
	return nil
}

func (p *madePeople) Wrong(ctx context.Context, userID string) error {
	if store.Inside(ctx) {
		return errors.New("a wrong try was counted where the refusal undoes it")
	}
	p.note(ctx, "wrong", userID)
	return nil
}

func (p *madePeople) Right(ctx context.Context, userID string) error {
	p.note(ctx, "right", userID)
	return nil
}

func (w *madeWorld) told(ctx context.Context, events ...identity.Event) {
	store.After(ctx, func(context.Context) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.events = append(w.events, events...)
	})
}

type madeEvents struct {
	identity.Events
	*madeWorld
}

func (e *madeEvents) Write(ctx context.Context, events ...identity.Event) error {
	if err := e.refuses["write"]; err != nil {
		return err
	}
	e.told(ctx, events...)
	return nil
}

// Audit also notes who called, which is what the audit list of a company names where a line does not.
func (e *madeEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if err := e.refuses["audit"]; err != nil {
		return err
	}
	for _, line := range lines {
		e.note(ctx, "signed", line.TenantID, identity.CallerOf(ctx).By())
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.lines = append(e.lines, lines...)
	})
	return nil
}

func (e *madeEvents) Once(ctx context.Context, requestID string, _ proto.Message, result any, do func(ctx context.Context) error) error {
	if requestID == "" {
		return e.db.InTx(ctx, do)
	}
	id, ok := result.(*string)
	if !ok {
		return errors.New("only an id is kept of a call that may come again")
	}
	e.once.Lock()
	defer e.once.Unlock()
	if kept, ok := e.kept[requestID]; ok {
		*id = kept
		return nil
	}
	if err := e.db.InTx(ctx, do); err != nil {
		return err
	}
	e.kept[requestID] = *id
	return nil
}

type madeTeller struct {
	identity.Teller
	*madeWorld
}

func (m *madeTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	if err := m.refuses["tell"]; err != nil {
		return err
	}
	m.post(ctx, madeMail{kind: kind, about: about})
	return nil
}

func (m *madeTeller) Now(ctx context.Context, kind string, about identity.Told, secret map[string]string) (identity.Outgoing, error) {
	if store.Inside(ctx) {
		return identity.Outgoing{}, errors.New("a mail with a secret was sent inside a transaction")
	}
	if err := m.refuses["now"]; err != nil {
		return identity.Outgoing{}, err
	}
	m.post(ctx, madeMail{kind: kind, about: about, secret: secret})
	return identity.Outgoing{Kind: kind}, nil
}

func (w *madeWorld) post(ctx context.Context, mail madeMail) {
	store.After(ctx, func(context.Context) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.sent = append(w.sent, mail)
	})
}

type madeRelay struct {
	Relay
	*madeWorld
}

func (r *madeRelay) Sends(context.Context) (bool, error) { return !r.noMail, nil }

func (r *madeRelay) Ready(_ context.Context, kind string) error {
	if r.noMail {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MailNotSetUp, "This project sends no mail.")
	}
	return r.refuses["ready "+kind]
}

type madeReports struct {
	Reports
	*madeWorld
}

func (r *madeReports) MayInvite(_ context.Context, _, address string) error {
	return r.refuses["invite "+address]
}

type madeAccess struct {
	Access
	*madeWorld
}

func (a *madeAccess) SignUp(_ context.Context, n identity.Name, _ bool) error {
	return a.refuses["sign_up "+n.Address]
}

func (a *madeAccess) Given(_ context.Context, n identity.Name) error {
	return a.refuses["given "+n.Address]
}

func (a *madeAccess) MadeAccounts(_ context.Context, company identity.Tenant) (bool, error) {
	return !a.notAdmitted && (company.CreatedBy == "" || a.selfAdmit), a.refuses["admits"]
}

func (a *madeAccess) DirectoryAccounts(_ context.Context, company identity.Tenant) (bool, error) {
	return company.CreatedBy == "" || a.selfAdmit, a.refuses["directory_accounts"]
}

func (a *madeAccess) ProvedFirst(context.Context) (bool, error) { return a.provedFirst, nil }

func (a *madeAccess) OwnersInvite(context.Context) error { return a.refuses["owners_invite"] }

func (a *madeAccess) EmailAccounts(context.Context) (bool, error) {
	return a.refuses["email_accounts"] == nil, nil
}

func (a *madeAccess) InvitedSignUp(context.Context) (bool, error) { return true, nil }

func (a *madeAccess) Brings(context.Context) (byInvitation, byDomain bool, err error) {
	return a.byInvitation, a.byDomain, a.refuses["brings"]
}

// madeLimiter takes namesMost under one key, and any number where that is 0.
type madeLimiter struct{ *madeWorld }

func (l *madeLimiter) Allow(_ context.Context, key string, n int) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.namesMost > 0 && l.asked[key]+n > l.namesMost {
		return false, nil
	}
	l.asked[key] += n
	return true, nil
}

// spent returns what was counted under a key.
func (w *madeWorld) spent(key string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.asked[key]
}

type madePasswords struct {
	Passwords
	*madeWorld
}

func (p *madePasswords) Fit(_ context.Context, password string, _ identity.Name) error {
	if len(password) < 8 {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordTooWeak, "Choose a longer password.")
	}
	return p.refuses["fit"]
}

func (p *madePasswords) Hash(ctx context.Context, password string) (string, error) {
	if store.Inside(ctx) {
		return "", errors.New("a password was hashed inside a transaction")
	}
	return "hash of " + password, nil
}

type madeSessions struct {
	identity.Sessions
	*madeWorld
}

func (s *madeSessions) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	if err := s.refuses["open"]; err != nil {
		return identity.SignedIn{}, err
	}
	store.After(ctx, func(context.Context) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.opened = append(s.opened, n)
	})
	return identity.SignedIn{UserID: n.UserID, SID: identity.NewID(), TenantID: n.TenantID, NewAccount: n.NewAccount}, nil
}

type madeEnding struct {
	identity.Ending
	*madeWorld
}

func (e *madeEnding) Sessions(ctx context.Context, _, userID string, end identity.End) (int, error) {
	e.note(ctx, "sessions", userID, end.Why)
	return 1, nil
}

type madeProofs struct {
	identity.Proofs
	*madeWorld
}

func (p *madeProofs) Void(ctx context.Context, names ...identity.Name) (int, error) {
	for _, n := range names {
		p.note(ctx, "void", n.Value)
	}
	return len(names), nil
}

type madeLanguages struct{ *madeWorld }

func (l madeLanguages) Of(_ context.Context, userID string) (string, error) {
	return l.languages[userID], l.refuses["language"]
}

type madePasses struct {
	identity.AppPasswords
	*madeWorld
}

func (p *madePasses) End(ctx context.Context, identifierID string) (int, error) {
	p.note(ctx, "app_passwords", identifierID)
	return 1, nil
}

type madeAttached struct {
	identity.Attaching
	*madeWorld
}

func (a *madeAttached) Drop(ctx context.Context, which identity.Dropped) (int, error) {
	a.note(ctx, "attached", which.TenantID, which.UserID)
	return 1, nil
}

type madeRules struct {
	identity.Rules
	*madeWorld
}

func (r *madeRules) Of(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	elsewhere := identity.GuestsElsewhereAnywhere
	if r.nowhere[tenantID] {
		elsewhere = identity.GuestsElsewhereNowhere
	}
	return identity.TenantRule{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, GuestsAllowed: r.guests, GuestsElsewhere: elsewhere,
	}, nil
}

func (r *madeRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	return r.Of(ctx, tenantID)
}

func (r *madeRules) Controller(ctx context.Context, domain string) (*identity.Controller, error) {
	own, err := r.domains.Verified(ctx, domain)
	if err != nil || own == nil {
		return nil, err
	}
	main := own
	if own.AliasOfDomainID != "" {
		if main, err = r.domains.ByID(ctx, own.AliasOfDomainID); err != nil || main == nil {
			return nil, err
		}
	}
	rule, err := r.Of(ctx, own.TenantID)
	return &identity.Controller{
		TenantID: own.TenantID, DomainID: main.ID, Domain: main.Domain, VerifiedAtMs: own.VerifiedAtMs, Rule: rule,
		MailboxesHere: own.MailboxesHere,
	}, err
}

func (r *madeRules) Leaves(ctx context.Context, tenantID, userID string) error {
	r.note(ctx, "leaves", tenantID, userID)
	return nil
}

type madeApps struct {
	identity.Apps
	*madeWorld
}

func (a *madeApps) End(ctx context.Context, which identity.Which, why string) (int, error) {
	a.note(ctx, "apps", which.TenantID, which.UserID, why)
	return 0, nil
}

func (a *madeApps) Recheck(ctx context.Context, _, userID, why string) (int, error) {
	a.note(ctx, "recheck", userID, why)
	return 0, nil
}

type madeNonHumans struct {
	identity.NonHumans
	*madeWorld
}

func (n *madeNonHumans) Left(ctx context.Context, tenantID, userID string) (int, error) {
	if err := n.refuses["left"]; err != nil {
		return 0, err
	}
	n.note(ctx, "keys", tenantID, userID)
	return 1, nil
}

func (n *madeNonHumans) Stopped(context.Context, string, string) error { return nil }

func (n *madeNonHumans) Owned(context.Context, string, string) error { return nil }

func (n *madeNonHumans) TenantSuspended(context.Context, string) error { return nil }

type madeWaiting struct {
	identity.Waiting
	*madeWorld
}

func (m *madeWaiting) Arrived(context.Context, string, identity.Name) error { return nil }

type madeChildren struct {
	Children
	*madeWorld
}

func (c *madeChildren) Manages(context.Context, string, string) (bool, error) { return false, nil }

type madeAssurance struct {
	Assurance
	*madeWorld
}

func (a *madeAssurance) Assured(context.Context, string, string) error { return nil }

type madeVisits struct {
	Visits
	*madeWorld
}

func (v *madeVisits) EndPlace(context.Context, string) (int, error) { return 0, nil }

type madeAppLines struct {
	AppLines
	*madeWorld
}

func (a *madeAppLines) DropHuman(context.Context, string, string) error { return nil }

type madeGroups struct {
	Groups
	*madeWorld
}

func (g *madeGroups) LeaveAll(ctx context.Context, tenantID, userID string) error {
	g.note(ctx, "groups", tenantID, userID)
	return nil
}

type madeAsks struct {
	Asks
	*madeWorld
}

func (a *madeAsks) TakeBack(ctx context.Context, userID, tenantID string) error {
	a.note(ctx, "asks", tenantID, userID)
	return nil
}

type madeProving struct {
	Proving
	*madeWorld
}

func (p *madeProving) Unproved(context.Context, string, []string, identity.End) (int, error) {
	return 0, nil
}

type madeVerifier struct {
	Verifier
	*madeWorld
}

func (v *madeVerifier) Verify(ctx context.Context, userID, _, _ string) error {
	if store.Inside(ctx) {
		return errors.New("a mail was asked for inside a transaction")
	}
	v.note(ctx, "verify", userID)
	return v.refuses["verify"]
}

// madeOwners plays the console's list of those invited to own a project. invited has the invitations sent for it, and
// says false for one that was taken off.
type madeOwners struct {
	Owners
	*madeWorld
}

func (o *madeOwners) Invited(_ context.Context, inv store.UserInvitation) (bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	on, sent := o.invited[strings.ToLower(inv.Email)]
	if sent && !on {
		return false, identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationNotOpen, "You are not invited any more.")
	}
	return sent, nil
}

func (o *madeOwners) Redeem(ctx context.Context, userID string) error {
	o.note(ctx, "owner", userID)
	return nil
}
