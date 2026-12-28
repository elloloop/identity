package account

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/crypto/bcrypt"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/passwords"
)

const (
	passwordsStart = int64(1_800_000_000_000)
	passwordsHour  = int64(3_600_000)

	// passwordsFirst is the password an account has at first, and passwordsNext one it is given.
	passwordsFirst = "Quiet River 41!"
	passwordsNext  = "Loud Harbour 72!"
	passwordsWrong = "Neither Of Them 5!"

	passwordsLinkBase = "https://login.example.com"
	passwordsPage     = "https://app.example.com/account"

	passwordsKey    = "0123456789abcdef0123456789abcdef"
	passwordsPepper = "a pepper of forty letters for the codes."
)

// errPasswordsDown is what a part answers that a test took away.
var errPasswordsDown = errors.New("nobody answers")

// passwordsWorld is the Service on the real tables. The parts it calls are small ones that keep what they were asked, and
// of what they were asked in a transaction only what was committed.
type passwordsWorld struct {
	*Service
	db    *store.DB
	clock atomic.Int64
	logs  *observer.ObservedLogs

	policy Policy
	// companies are the companies by the domains they verified, and keptOut are the addresses the project lets nobody
	// in with.
	companies map[string]*identity.Controller
	keptOut   map[string]bool
	// down has the calls that answer with a fault.
	down map[string]bool
	// full says that no more work fits after an answer.
	full bool

	mu      sync.Mutex
	open    map[string]int // sessions, by account
	ended   []passwordsEnded
	voided  []string // the names whose open proofs ended
	opened  []identity.NewSession
	lines   []identity.AuditEvent
	told    []passwordsTold
	counted map[string][]int64 // when each key was counted
	tickets map[string]passwordsTicket
	later   []func()
}

type passwordsTold struct {
	kind   string
	about  identity.Told
	secret map[string]string
}

type passwordsEnded struct {
	projectID, userID string
	end               identity.End
	sessions          int
}

type passwordsTicket struct {
	purpose, userID string
	carried         json.RawMessage
	untilMs         int64
}

// newPasswordsWorld returns a Service for a project that mails links, and a context for that project.
func newPasswordsWorld(t *testing.T, change ...func(*pgxpool.Config)) (*passwordsWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zap.DebugLevel)
	w := &passwordsWorld{
		db: db, logs: logs,
		policy: Policy{
			PasswordMinLength: 10, WrongMost: 5, LockMs: 900_000,
			ByUsername: true, ResetMs: passwordsHour, ResetMost: 3, ResetWindowMs: passwordsHour,
		},
		companies: map[string]*identity.Controller{}, keptOut: map[string]bool{}, down: map[string]bool{},
		open: map[string]int{}, counted: map[string][]int64{}, tickets: map[string]passwordsTicket{},
	}
	w.clock.Store(passwordsStart)
	w.Service = New(Deps{
		DB:             db,
		Users:          store.NewUsers(db),
		Identifiers:    store.NewIdentifiers(db),
		Marks:          store.NewCredentialsUnderTenant(db),
		Passkeys:       store.NewPasskeys(db),
		Authenticators: store.NewTotpSecrets(db),
		RecoveryCodes:  store.NewRecoveryCodes(db),
		Resets:         store.NewPasswordResetTokens(db),
		Visitors:       store.NewVisitors(db),
		Events:         passwordsEvents{w: w},
		Teller:         passwordsTeller{w: w},
		Sessions:       passwordsSessions{w: w},
		Rules:          passwordsRules{w: w},
		Ending:         passwordsEnding{w: w},
		Proofs:         passwordsProofs{w: w},
		Digests:        passwordsDigests{w: w},
		PublicMail:     passwordsMail{},
		Access:         passwordsAccess{w: w},
		Family:         passwordsFamily{},
		NonHumans:      noNonHumans{},
		Returns:        passwordsReturns{w: w},
		Tickets:        passwordsTickets{w: w},
		Limiter:        passwordsLimiter{w: w},
		Policies: func(context.Context) (Policy, error) {
			return w.policy, w.fault("policies")
		},
		Later: func(ctx context.Context, do func(ctx context.Context)) bool {
			if w.full {
				return false
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			w.later = append(w.later, func() { do(context.WithoutCancel(ctx)) })
			return true
		},
		SecretKey: passwordsKey,
		Pepper:    passwordsPepper,
		Log:       zap.New(core),
	})
	w.now = w.clock.Load
	return w, identity.WithProject(ctx, identity.Project{
		ID:   identity.ProjectOf(ctx).ID,
		Ways: identity.ProjectWays{Times: identity.Times{NewAddressDays: 30}},
		Look: identity.ProjectLook{Name: "Acme", LinkBase: passwordsLinkBase},
	})
}

// fault is what a call answers that the test took away, and nil for any other.
func (w *passwordsWorld) fault(call string) error {
	if w.down[call] {
		return errPasswordsDown
	}
	return nil
}

// keep runs do once the transaction of ctx is committed, or at once without one.
func (w *passwordsWorld) keep(ctx context.Context, do func()) {
	store.After(ctx, func(context.Context) {
		w.mu.Lock()
		defer w.mu.Unlock()
		do()
	})
}

type passwordsEvents struct {
	identity.Events
	w *passwordsWorld
}

func (e passwordsEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	e.w.keep(ctx, func() { e.w.lines = append(e.w.lines, lines...) })
	return e.w.fault("audit")
}

func (e passwordsEvents) Write(context.Context, ...identity.Event) error { return nil }

type passwordsTeller struct {
	identity.Teller
	w *passwordsWorld
}

func (m passwordsTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	m.w.keep(ctx, func() { m.w.told = append(m.w.told, passwordsTold{kind: kind, about: about}) })
	return m.w.fault("tell")
}

func (m passwordsTeller) Now(ctx context.Context, kind string, about identity.Told, secret map[string]string) (identity.Outgoing, error) {
	if store.Inside(ctx) {
		return identity.Outgoing{}, errors.New("a mail is sent while a transaction waits for it")
	}
	if err := m.w.fault("now"); err != nil {
		return identity.Outgoing{}, err
	}
	m.w.keep(ctx, func() { m.w.told = append(m.w.told, passwordsTold{kind: kind, about: about, secret: secret}) })
	return identity.Outgoing{}, nil
}

type passwordsSessions struct {
	identity.Sessions
	w *passwordsWorld
}

func (s passwordsSessions) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	s.w.keep(ctx, func() {
		s.w.open[n.UserID]++
		s.w.opened = append(s.w.opened, n)
	})
	return identity.SignedIn{UserID: n.UserID, SID: "a new session", AccessToken: "an access token"}, s.w.fault("open")
}

type passwordsEnding struct {
	Ending
	w *passwordsWorld
}

func (e passwordsEnding) Sessions(ctx context.Context, projectID, userID string, end identity.End) (int, error) {
	e.w.mu.Lock()
	sessions := e.w.open[userID]
	e.w.mu.Unlock()
	e.w.keep(ctx, func() {
		e.w.open[userID] -= sessions
		e.w.ended = append(e.w.ended, passwordsEnded{projectID: projectID, userID: userID, end: end, sessions: sessions})
	})
	return sessions, e.w.fault("ending")
}

type passwordsProofs struct {
	Proofs
	w *passwordsWorld
}

func (p passwordsProofs) Void(ctx context.Context, names ...identity.Name) (int, error) {
	p.w.keep(ctx, func() {
		for _, n := range names {
			p.w.voided = append(p.w.voided, n.Value)
		}
	})
	return len(names), p.w.fault("proofs")
}

type passwordsRules struct {
	identity.Rules
	w *passwordsWorld
}

func (r passwordsRules) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	return r.w.companies[domain], r.w.fault("controller")
}

// passwordsOtherDigests is Digests by another name: a type with a method Digests cannot embed a field that is named so.
type passwordsOtherDigests = Digests

// passwordsDigests has two keys, of which the second is the newest.
type passwordsDigests struct {
	passwordsOtherDigests
	w *passwordsWorld
}

func (d passwordsDigests) Digests(_ context.Context, value string) (forms []string, newest int32, err error) {
	return []string{passwordsDigest(2, value), passwordsDigest(1, value)}, 2, d.w.fault("digests")
}

func (passwordsDigests) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

func passwordsDigest(key int, value string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d %s", key, value))
	return hex.EncodeToString(sum[:])
}

type passwordsMail struct{}

func (passwordsMail) IsPublicEmailDomain(emailOrDomain string) bool {
	return emailOrDomain == "example.com" || strings.HasSuffix(emailOrDomain, "@example.com")
}

type passwordsAccess struct {
	Access
	w *passwordsWorld
}

func (a passwordsAccess) SignIn(_ context.Context, n identity.Name) error {
	if a.w.keptOut[n.Address] {
		return identity.Refuse(connect.CodePermissionDenied, refusal.AccountStateUnsuited, "Not for you.")
	}
	return a.w.fault("access")
}

func (passwordsAccess) SignUp(context.Context, identity.Name, bool) error { return nil }

func (passwordsAccess) ProvedFirst(context.Context) (bool, error) { return false, nil }

type passwordsFamily struct{ Family }

func (passwordsFamily) Fill(context.Context, ...*identity.User) error { return nil }

type passwordsReturns struct{ w *passwordsWorld }

func (r passwordsReturns) Allows(_ context.Context, address string) (bool, error) {
	return address == passwordsPage, r.w.fault("returns")
}

type passwordsTickets struct{ w *passwordsWorld }

func (n passwordsTickets) Mint(_ context.Context, purpose, userID string, carried json.RawMessage, lasts time.Duration) (string, error) {
	n.w.mu.Lock()
	defer n.w.mu.Unlock()
	ticket := "ticket-" + identity.NewID()
	n.w.tickets[ticket] = passwordsTicket{
		purpose: purpose, userID: userID, carried: carried, untilMs: n.w.now() + lasts.Milliseconds(),
	}
	return ticket, n.w.fault("mint")
}

func (n passwordsTickets) Read(_ context.Context, purpose, ticket string) (userID string, carried json.RawMessage, ok bool, err error) {
	n.w.mu.Lock()
	defer n.w.mu.Unlock()
	found, ok := n.w.tickets[ticket]
	if !ok || found.purpose != purpose || found.untilMs <= n.w.now() {
		return "", nil, false, n.w.fault("read")
	}
	return found.userID, found.carried, true, n.w.fault("read")
}

type passwordsLimiter struct{ w *passwordsWorld }

func (l passwordsLimiter) Allow(_ context.Context, key string, most int, windowMs int64) (bool, error) {
	l.w.mu.Lock()
	defer l.w.mu.Unlock()
	now, within := l.w.now(), 1
	for _, at := range l.w.counted[key] {
		if at > now-windowMs {
			within++
		}
	}
	l.w.counted[key] = append(l.w.counted[key], now)
	return within <= most, l.w.fault("limiter")
}

// passwordsAddress is an address to sign in with.
func passwordsAddress(address string) identity.Identifier {
	_, domain, _ := strings.Cut(address, "@")
	return identity.Identifier{Kind: identity.KindEmail, Value: address, Address: address, Domain: domain}
}

// passwordsHashed returns what is kept of a password, made as cheaply as it can be.
func passwordsHashed(t *testing.T, password string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)
	return string(hash)
}

// person adds an account with a password, unless that is empty, and with names, the first of which is its main one. It
// returns the id.
func (w *passwordsWorld) person(ctx context.Context, t *testing.T, password string, names ...identity.Identifier) string {
	t.Helper()
	u := identity.User{
		ID: identity.NewID(), Role: roleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		CreatedAt: time.UnixMilli(1), UpdatedAt: time.UnixMilli(1),
	}
	if password != "" {
		u.PasswordHash = passwordsHashed(t, password)
	}
	require.NoError(t, w.d.Users.Insert(ctx, u))
	for i, name := range names {
		name.IsMain = i == 0
		w.name(ctx, t, u.ID, name)
	}
	return u.ID
}

// name gives an account a name, which signs in and was proved unless it says something else.
func (w *passwordsWorld) name(ctx context.Context, t *testing.T, userID string, name identity.Identifier) identity.Identifier {
	t.Helper()
	name.ID, name.ProjectID, name.UserID = identity.NewID(), identity.ProjectOf(ctx).ID, userID
	if name.Use == "" {
		name.Use = identity.ForSignIn
	}
	if name.State == "" {
		name.State, name.ProvedAtMs = identity.IdentifierActive, 1
	}
	name.AddedAtMs = 1
	added, err := w.d.Identifiers.Insert(ctx, name)
	require.NoError(t, err)
	require.True(t, added)
	return name
}

// company makes a company that verified a domain and asks for passwords of at least so many characters, and returns its
// id.
func (w *passwordsWorld) company(ctx context.Context, t *testing.T, domain string, least int32) string {
	t.Helper()
	project := identity.ProjectOf(ctx).ID
	c := &identity.Controller{
		TenantID: identity.NewID(), DomainID: identity.NewID(), Domain: domain, VerifiedAtMs: 1,
		Rule: identity.TenantRule{PasswordMinLength: least},
	}
	_, err := w.db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $3, 'claimed', 1, 1)`, project, c.TenantID, domain)
	require.NoError(t, err)
	_, err = w.db.Exec(ctx, `
		INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($3, $1, $2, $4, 'dns_txt', 'verified', 1, 1, 1)`, project, c.TenantID, c.DomainID, domain)
	require.NoError(t, err)
	w.companies[domain] = c
	return c.TenantID
}

// user returns an account as the table has it.
func (w *passwordsWorld) user(ctx context.Context, t *testing.T, userID string) identity.User {
	t.Helper()
	u, err := w.User(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return *u
}

// mine is a context for a call the holder of an account makes.
func (w *passwordsWorld) mine(ctx context.Context, userID string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, SID: "a session"})
}

// opensWith says whether a password signs in to an account.
func (w *passwordsWorld) opensWith(ctx context.Context, t *testing.T, userID, password string) bool {
	t.Helper()
	has, err := w.CheckPassword(ctx, userID, password)
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		assert.Equal(t, refusal.PasswordWrong, refused.Reason)
		return false
	}
	require.NoError(t, err)
	return has
}

// lock locks an account with as many wrong passwords as that takes.
func (w *passwordsWorld) lock(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	for range w.policy.WrongMost {
		require.NoError(t, w.Wrong(ctx, userID))
	}
	require.Greater(t, w.user(ctx, t, userID).LockedUntil, w.now())
}

// marked returns the company the password of an account counts as.
func (w *passwordsWorld) marked(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	marks, err := w.d.Marks.Of(ctx, userID)
	require.NoError(t, err)
	for _, mark := range marks {
		if mark.Kind == door.HeldPassword {
			return mark.TenantID
		}
	}
	return ""
}

// markFor marks the password of an account as a company's.
func (w *passwordsWorld) markFor(ctx context.Context, t *testing.T, userID, tenantID string) {
	t.Helper()
	require.NoError(t, w.d.Marks.Set(ctx, identity.CredentialUnderTenant{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: door.HeldPassword, TenantID: tenantID, AddedAtMs: 1,
	}))
}

// links returns the links an account was mailed, each as the table has it and the oldest first.
func (w *passwordsWorld) links(ctx context.Context, t *testing.T, userID string) []store.PasswordResetToken {
	t.Helper()
	rows, err := w.db.Query(ctx, `
		SELECT id, project_id, token_hash, user_id, email, expires_at_ms, created_at_ms, consumed_at_ms
		FROM password_reset_tokens
		WHERE project_id = $1 AND user_id = $2
		ORDER BY created_at_ms, id`, identity.ProjectOf(ctx).ID, userID)
	require.NoError(t, err)
	links, err := pgx.CollectRows(rows, pgx.RowToStructByName[store.PasswordResetToken])
	require.NoError(t, err)
	return links
}

// audited returns the lines of one type about an account.
func (w *passwordsWorld) audited(eventType, userID string) []identity.AuditEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	var lines []identity.AuditEvent
	for _, line := range w.lines {
		if line.EventType == eventType && line.Target == userID {
			lines = append(lines, line)
		}
	}
	return lines
}

// mails returns what was told of one kind.
func (w *passwordsWorld) mails(kind string) []passwordsTold {
	w.mu.Lock()
	defer w.mu.Unlock()
	var told []passwordsTold
	for _, one := range w.told {
		if one.kind == kind {
			told = append(told, one)
		}
	}
	return told
}

// logged is every log line and every audit line as one text.
func (w *passwordsWorld) logged() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var all strings.Builder
	for _, entry := range w.logs.All() {
		fmt.Fprintln(&all, entry.Message, entry.ContextMap())
	}
	for _, line := range w.lines {
		fmt.Fprintln(&all, line.EventType, line.Actor, line.Target, string(line.Details))
	}
	return all.String()
}

// written is what was logged, and every message but for its secret.
func (w *passwordsWorld) written() string {
	var all strings.Builder
	all.WriteString(w.logged())
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, one := range w.told {
		fmt.Fprintf(&all, "%s %+v\n", one.kind, one.about)
	}
	return all.String()
}

func passwordsRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, reason, refused.Reason)
	assert.Equal(t, code, refused.Code)
}

// passwordsFault checks that an error is a fault of ours and not a no to the caller.
func passwordsFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var refused *identity.Refusal
	assert.NotErrorAs(t, err, &refused)
}

// passwordsAtOnce calls do from n callers that all start at the same moment, and returns what each was told.
func passwordsAtOnce(n int, do func(caller int) error) []error {
	var callers sync.WaitGroup
	start, told := make(chan struct{}), make([]error, n)
	for i := range n {
		callers.Go(func() {
			<-start
			told[i] = do(i)
		})
	}
	close(start)
	callers.Wait()
	return told
}

func TestFit(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	w.policy.PasswordMinLength = 10
	for domain, least := range map[string]int32{"acme.example": 14, "beta.example": 9, "silent.example": 0} {
		w.companies[domain] = &identity.Controller{
			TenantID: domain, Domain: domain, Rule: identity.TenantRule{PasswordMinLength: least},
		}
	}
	at := func(domain string) identity.Name {
		return passwordsAddress("alice@" + domain).Name()
	}
	long := func(length int) string { return "Aa1!" + strings.Repeat("x", length-4) }
	username := identity.Name{Kind: identity.KindUsername, Value: "alice-in-2027"}
	address := passwordsAddress("alice-in-2027@example.com").Name()

	for name, c := range map[string]struct {
		password string
		of       identity.Name
		say      string // what the refusal says, and empty where it fits
	}{
		"as long as the project asks":                  {long(10), at("example.com"), ""},
		"one shorter than the project asks":            {long(9), at("example.com"), "at least 10 characters"},
		"as long as a company asks":                    {long(14), at("acme.example"), ""},
		"one shorter than a company asks":              {long(13), at("acme.example"), "at least 14 characters"},
		"a company that asks for less changes nothing": {long(9), at("beta.example"), "at least 10 characters"},
		"a company that asks for nothing":              {long(10), at("silent.example"), ""},
		"the most there may be":                        {long(72), at("example.com"), ""},
		"one more than there may be":                   {long(73), at("example.com"), "at most 72 bytes"},
		"without a name the project's rule holds":      {long(10), identity.Name{}, ""},
		"without a name one shorter":                   {long(9), identity.Name{}, "at least 10 characters"},
		"no capital":                                   {"aa1!xxxxxx", at("example.com"), "uppercase"},
		"no small letter":                              {"AA1!XXXXXX", at("example.com"), "lowercase"},
		"no digit":                                     {"Aab!xxxxxx", at("example.com"), "digit"},
		"no sign":                                      {"Aa1xxxxxxx", at("example.com"), "special"},
		"a NUL":                                        {"Aa1!xxxxx\x00x", at("example.com"), "NUL"},
		"the username":                                 {"Alice-In-2027", username, "the name it is for"},
		"the address":                                  {"Alice-In-2027@example.com", address, "the name it is for"},
		"what stands before the @ of the address":      {"ALICE-in-2027", address, "the name it is for"},
		"more than the username":                       {"Alice-In-2027!", username, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := w.Fit(ctx, c.password, c.of)
			if c.say == "" {
				require.NoError(t, err)
				return
			}
			passwordsRefused(t, err, connect.CodeInvalidArgument, refusal.PasswordTooWeak)
			require.ErrorContains(t, err, c.say)
			assert.NotContains(t, err.Error(), c.password)
		})
	}

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		passwordsRefused(t, w.Fit(ctx, "", at("example.com")), connect.CodeInvalidArgument, refusal.PasswordMissing)
	})
	t.Run("everything that is wrong is said at once", func(t *testing.T) {
		t.Parallel()
		err := w.Fit(ctx, "short", at("example.com"))
		require.ErrorContains(t, err, "at least 10 characters")
		require.ErrorContains(t, err, "uppercase")
		require.ErrorContains(t, err, "digit")
		require.ErrorContains(t, err, "special")
	})
}

func TestFitWithoutTheRules(t *testing.T) {
	t.Parallel()
	for _, call := range []string{"policies", "controller"} {
		t.Run(call, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasswordsWorld(t)
			w.down[call] = true
			err := w.Fit(ctx, passwordsNext, passwordsAddress("alice@acme.example").Name())
			passwordsFault(t, err)
			assert.ErrorIs(t, err, errPasswordsDown)
		})
	}
}

func TestSaysName(t *testing.T) {
	t.Parallel()
	address := passwordsAddress("alice@example.com").Name()
	alias := identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "a.lice@acme.test"}
	for name, c := range map[string]struct {
		password string
		of       identity.Name
		want     bool
	}{
		"the whole address":                   {"alice@example.com", address, true},
		"the part before the @":               {"alice", address, true},
		"in other letters":                    {"Alice@Example.COM", address, true},
		"the address as it was typed":         {"a.lice@acme.test", alias, true},
		"the part of that before the @":       {"a.lice", alias, true},
		"the address under the main domain":   {"alice@acme.example", alias, true},
		"the username":                        {"alice", identity.Name{Kind: identity.KindUsername, Value: "alice"}, true},
		"more than the name":                  {"alice1", address, false},
		"the domain alone":                    {"example.com", address, false},
		"any password where there is no name": {"alice", identity.Name{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, saysName(c.password, c.of))
		})
	}
}

func TestHash(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)

	t.Run("the password fits it and another does not", func(t *testing.T) {
		t.Parallel()
		hash, err := w.Hash(ctx, passwordsFirst)
		require.NoError(t, err)
		assert.True(t, passwords.Verify(passwordsFirst, hash))
		assert.False(t, passwords.Verify(passwordsWrong, hash))
		assert.NotContains(t, hash, passwordsFirst)

		again, err := w.Hash(ctx, passwordsFirst)
		require.NoError(t, err)
		assert.NotEqual(t, hash, again, "the same password twice is not to be seen from what is kept")
	})
	t.Run("too long", func(t *testing.T) {
		t.Parallel()
		password := passwordsFirst + strings.Repeat("x", passwords.MaxPasswordLength)
		hash, err := w.Hash(ctx, password)
		passwordsFault(t, err)
		assert.Empty(t, hash)
		assert.NotContains(t, err.Error(), passwordsFirst)
	})
	t.Run("while a transaction waits", func(t *testing.T) {
		t.Parallel()
		err := w.db.InTx(ctx, func(ctx context.Context) error {
			_, err := w.Hash(ctx, passwordsFirst)
			return err
		})
		assert.ErrorIs(t, err, errSlowInside)
	})
}

func TestMinLength(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		project int
		want    int32
	}{
		"the project's own":                   {12, 12},
		"the server's where it says nothing":  {0, passwords.MinPasswordLength},
		"the server's where it asks for less": {4, passwords.MinPasswordLength},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := New(Deps{Policies: func(context.Context) (Policy, error) { return Policy{PasswordMinLength: c.project}, nil }})
			got, err := s.MinLength(t.Context())
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
	t.Run("a fault", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{Policies: func(context.Context) (Policy, error) { return Policy{}, errPasswordsDown }})
		_, err := s.MinLength(t.Context())
		assert.ErrorIs(t, err, errPasswordsDown)
	})
}

func TestSetPassword(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	set := func(t *testing.T, userID, hash string) {
		t.Helper()
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			if _, err := w.Lock(ctx, userID); err != nil {
				return err
			}
			return w.SetPassword(ctx, userID, hash)
		}))
	}

	t.Run("set", func(t *testing.T) {
		t.Parallel()
		alice, bob := w.person(ctx, t, passwordsFirst), w.person(ctx, t, passwordsFirst)
		require.NoError(t, w.d.Users.SetPassword(ctx, alice, passwordsHashed(t, passwordsFirst), true, 1))
		set(t, alice, passwordsHashed(t, passwordsNext))
		assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
		assert.False(t, w.opensWith(ctx, t, alice, passwordsFirst))
		assert.False(t, w.user(ctx, t, alice).PasswordChangeRequired)
		assert.True(t, w.opensWith(ctx, t, bob, passwordsFirst), "another account keeps its own")
	})
	t.Run("taken away", func(t *testing.T) {
		t.Parallel()
		alice := w.person(ctx, t, passwordsFirst)
		set(t, alice, "")
		assert.Empty(t, w.user(ctx, t, alice).PasswordHash)
	})
	t.Run("what the one before proved is worth nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		w.person(ctx, t, passwordsFirst, passwordsAddress("bob@example.com"))
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			return w.SetPassword(ctx, alice, passwordsHashed(t, passwordsNext))
		}))
		assert.Equal(t, []string{"alice@example.com"}, w.voided)
	})
	t.Run("a lock is lifted", func(t *testing.T) {
		t.Parallel()
		alice := w.person(ctx, t, passwordsFirst)
		w.lock(ctx, t, alice)
		set(t, alice, passwordsHashed(t, passwordsNext))
		u := w.user(ctx, t, alice)
		assert.Zero(t, u.LockedUntil)
		assert.Zero(t, u.FailedLoginCount)
	})
	t.Run("a link that was mailed before is worth nothing", func(t *testing.T) {
		t.Parallel()
		alice, bob := w.person(ctx, t, passwordsFirst), w.person(ctx, t, passwordsFirst)
		for _, userID := range []string{alice, bob} {
			require.NoError(t, w.d.Resets.Insert(ctx, store.PasswordResetToken{
				ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: resetDigest(userID), UserID: userID,
				Address: "somebody@example.com", ExpiresAtMs: passwordsStart + passwordsHour, CreatedAtMs: passwordsStart,
			}))
		}
		set(t, alice, passwordsHashed(t, passwordsNext))
		assert.NotZero(t, w.links(ctx, t, alice)[0].ConsumedAtMs)
		assert.Zero(t, w.links(ctx, t, bob)[0].ConsumedAtMs, "another account's still works")
	})
	t.Run("it is no company's, also where the one before was", func(t *testing.T) {
		t.Parallel()
		for _, hash := range []string{passwordsHashed(t, passwordsNext), ""} {
			alice, bob := w.person(ctx, t, passwordsFirst), w.person(ctx, t, passwordsFirst)
			w.markFor(ctx, t, alice, "acme")
			w.markFor(ctx, t, bob, "acme")
			set(t, alice, hash)
			assert.Empty(t, w.marked(ctx, t, alice))
			assert.Equal(t, "acme", w.marked(ctx, t, bob), "another account's stays")
		}
	})
	t.Run("no such account", func(t *testing.T) {
		t.Parallel()
		passwordsFault(t, w.SetPassword(ctx, identity.NewID(), "a hash"))
	})
}

func TestKeep(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	keep := func(userID, hash string) error {
		return w.db.InTx(ctx, func(ctx context.Context) error { return w.Keep(ctx, userID, hash) })
	}

	t.Run("none before", func(t *testing.T) {
		t.Parallel()
		alice := w.person(ctx, t, "", passwordsAddress("alice@example.com"))
		require.NoError(t, keep(alice, passwordsHashed(t, passwordsFirst)))
		assert.True(t, w.opensWith(ctx, t, alice, passwordsFirst))
	})
	t.Run("one before stays", func(t *testing.T) {
		t.Parallel()
		bob := w.person(ctx, t, passwordsFirst, passwordsAddress("bob@example.com"))
		passwordsFault(t, keep(bob, passwordsHashed(t, passwordsNext)))
		assert.True(t, w.opensWith(ctx, t, bob, passwordsFirst))
	})
	t.Run("no such account", func(t *testing.T) {
		t.Parallel()
		passwordsFault(t, keep(identity.NewID(), "a hash"))
	})
	t.Run("without a transaction", func(t *testing.T) {
		t.Parallel()
		carol := w.person(ctx, t, "", passwordsAddress("carol@example.com"))
		passwordsFault(t, w.Keep(ctx, carol, "a hash"))
		assert.Empty(t, w.user(ctx, t, carol).PasswordHash)
	})
}

func TestSetOwn(t *testing.T) {
	t.Parallel()
	phone := identity.Identifier{Kind: identity.KindPhone, Value: "+15550100"}
	for name, c := range map[string]struct {
		password string
		names    []identity.Identifier
		marked   bool
		want     bool // whether it counts as the company's
	}{
		"the first one":                         {"", []identity.Identifier{passwordsAddress("alice@example.com")}, false, false},
		"in place of another":                   {passwordsFirst, []identity.Identifier{passwordsAddress("alice@example.com")}, false, false},
		"where a company's address is all":      {"", []identity.Identifier{passwordsAddress("alice@acme.example")}, false, true},
		"where that was the company's before":   {passwordsFirst, []identity.Identifier{passwordsAddress("alice@acme.example")}, true, true},
		"from an own way it is the person's":    {passwordsFirst, []identity.Identifier{passwordsAddress("alice@acme.example"), phone}, true, false},
		"a password of one's own is an own way": {passwordsFirst, []identity.Identifier{passwordsAddress("alice@acme.example")}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasswordsWorld(t)
			acme := w.company(ctx, t, "acme.example", 0)
			alice := w.person(ctx, t, c.password, c.names...)
			if c.marked {
				w.markFor(ctx, t, alice, acme)
			}
			require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
				locked, err := w.Lock(ctx, alice)
				if err != nil {
					return err
				}
				return w.setOwn(ctx, locked[0], passwordsHashed(t, passwordsNext))
			}))

			want := ""
			if c.want {
				want = acme
			}
			assert.Equal(t, want, w.marked(ctx, t, alice))
			assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
			// Without an address it goes to every one that is the person's own.
			assert.Equal(t, []passwordsTold{{kind: tellWayAdded, about: identity.Told{
				ProjectID: identity.ProjectOf(ctx).ID, UserID: alice, Fields: map[string]string{"what": whatPassword},
			}}}, w.mails(tellWayAdded))
		})
	}
	t.Run("nobody can be told, and it is not set", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.down["tell"] = true
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		err := w.db.InTx(ctx, func(ctx context.Context) error {
			return w.setOwn(ctx, identity.User{ID: alice}, passwordsHashed(t, passwordsNext))
		})
		require.ErrorIs(t, err, errPasswordsDown)
		assert.True(t, w.opensWith(ctx, t, alice, passwordsFirst))
	})
}

func TestCheckPassword(t *testing.T) {
	t.Parallel()

	t.Run("right, after two wrong ones", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst)
		for want := 1; want <= 2; want++ {
			has, err := w.CheckPassword(ctx, alice, passwordsWrong)
			passwordsRefused(t, err, connect.CodePermissionDenied, refusal.PasswordWrong)
			assert.True(t, has)
			assert.Equal(t, want, w.user(ctx, t, alice).FailedLoginCount)
		}
		has, err := w.CheckPassword(ctx, alice, passwordsFirst)
		require.NoError(t, err)
		assert.True(t, has)
		assert.Zero(t, w.user(ctx, t, alice).FailedLoginCount)
	})
	t.Run("the last wrong one locks, and then the right one is as wrong", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst)
		var wrong error
		for range w.policy.WrongMost {
			_, wrong = w.CheckPassword(ctx, alice, passwordsWrong)
		}
		has, err := w.CheckPassword(ctx, alice, passwordsFirst)
		assert.True(t, has)
		assert.Equal(t, wrong, err, "nothing tells that the account is locked")

		w.clock.Add(w.policy.LockMs)
		assert.True(t, w.opensWith(ctx, t, alice, passwordsFirst))
		assert.Zero(t, w.user(ctx, t, alice).LockedUntil)
	})
	t.Run("none is set", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, "")
		has, err := w.CheckPassword(ctx, alice, passwordsFirst)
		require.NoError(t, err)
		assert.False(t, has)
		assert.Zero(t, w.user(ctx, t, alice).FailedLoginCount, "nothing was checked, so nothing was wrong")
	})
	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		has, err := w.CheckPassword(ctx, identity.NewID(), passwordsFirst)
		passwordsRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
		assert.False(t, has)
	})
	t.Run("ten wrong ones at once are ten", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.policy.WrongMost = 50
		alice := w.person(ctx, t, passwordsFirst)
		for _, err := range passwordsAtOnce(10, func(int) error {
			_, err := w.CheckPassword(ctx, alice, passwordsWrong)
			return err
		}) {
			passwordsRefused(t, err, connect.CodePermissionDenied, refusal.PasswordWrong)
		}
		assert.Equal(t, 10, w.user(ctx, t, alice).FailedLoginCount)
	})
	t.Run("while a transaction waits", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst)
		err := w.db.InTx(ctx, func(ctx context.Context) error {
			_, err := w.CheckPassword(ctx, alice, passwordsFirst)
			return err
		})
		assert.ErrorIs(t, err, errSlowInside)
	})
	t.Run("one that cannot be counted is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.down["policies"] = true
		_, err := w.CheckPassword(ctx, w.person(ctx, t, passwordsFirst), passwordsWrong)
		passwordsFault(t, err)
	})
}

func TestPasswordStill(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	still := func(t *testing.T, userID, hash string) bool {
		t.Helper()
		var is bool
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) (err error) {
			is, err = w.PasswordStill(ctx, userID, hash)
			return err
		}))
		return is
	}

	t.Run("the same, until it is changed", func(t *testing.T) {
		t.Parallel()
		alice := w.person(ctx, t, passwordsFirst)
		hash := w.user(ctx, t, alice).PasswordHash
		assert.True(t, still(t, alice, hash))
		require.NoError(t, w.SetPassword(ctx, alice, passwordsHashed(t, passwordsFirst)))
		assert.False(t, still(t, alice, hash), "also where the password is the same one again")
	})
	t.Run("locked meanwhile", func(t *testing.T) {
		t.Parallel()
		alice := w.person(ctx, t, passwordsFirst)
		w.lock(ctx, t, alice)
		assert.False(t, still(t, alice, w.user(ctx, t, alice).PasswordHash))
	})
	t.Run("none is never the same", func(t *testing.T) {
		t.Parallel()
		assert.False(t, still(t, w.person(ctx, t, ""), ""))
	})
	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		assert.False(t, still(t, identity.NewID(), "a hash"))
	})
}

func TestLocked(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	alice, bob := w.person(ctx, t, passwordsFirst), w.person(ctx, t, passwordsFirst)
	require.NoError(t, w.Locked(ctx, alice), "nothing was ever wrong")

	_, wrong := w.CheckPassword(ctx, bob, passwordsWrong)
	require.NoError(t, w.Locked(ctx, bob), "one wrong one locks nothing")
	w.lock(ctx, t, alice)
	assert.Equal(t, wrong, w.Locked(ctx, alice), "the answer is the one for a wrong password")
	require.NoError(t, w.Locked(ctx, bob), "another account is not locked by it")

	w.clock.Add(w.policy.LockMs - 1)
	require.Error(t, w.Locked(ctx, alice))
	w.clock.Add(1)
	require.NoError(t, w.Locked(ctx, alice), "its time is over")
	require.NoError(t, w.Locked(ctx, identity.NewID()), "nobody is not locked")
}

func TestWrong(t *testing.T) {
	t.Parallel()

	t.Run("the last one locks and writes one line", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst)
		for count := 1; count < w.policy.WrongMost; count++ {
			require.NoError(t, w.Wrong(ctx, alice))
			assert.Equal(t, count, w.user(ctx, t, alice).FailedLoginCount)
			assert.Zero(t, w.user(ctx, t, alice).LockedUntil)
		}
		assert.Empty(t, w.audited(auditLocked, alice))

		require.NoError(t, w.Wrong(ctx, alice))
		until := w.now() + w.policy.LockMs
		assert.Equal(t, until, w.user(ctx, t, alice).LockedUntil)
		lines := w.audited(auditLocked, alice)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"lockout_seconds":900,"max_attempts":5}`, string(lines[0].Details))
		assert.Equal(t, alice, lines[0].Actor)
		assert.False(t, lines[0].Success)

		w.clock.Add(1000)
		require.NoError(t, w.Wrong(ctx, alice))
		assert.Equal(t, until, w.user(ctx, t, alice).LockedUntil, "one more makes the lock no longer")
		assert.Len(t, w.audited(auditLocked, alice), 1)

		w.clock.Store(until)
		require.NoError(t, w.Wrong(ctx, alice))
		assert.Equal(t, 1, w.user(ctx, t, alice).FailedLoginCount, "after a lock the count begins anew")
		require.NoError(t, w.Locked(ctx, alice))
	})
	t.Run("ten at once lock once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst)
		for _, err := range passwordsAtOnce(10, func(int) error { return w.Wrong(ctx, alice) }) {
			require.NoError(t, err)
		}
		assert.Equal(t, w.now()+w.policy.LockMs, w.user(ctx, t, alice).LockedUntil)
		assert.Len(t, w.audited(auditLocked, alice), 1)
	})
	t.Run("a project that locks nobody", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.policy.WrongMost = 0
		alice := w.person(ctx, t, passwordsFirst)
		for range 20 {
			require.NoError(t, w.Wrong(ctx, alice))
		}
		assert.True(t, w.opensWith(ctx, t, alice, passwordsFirst))
		assert.Empty(t, w.audited(auditLocked, alice))
	})
	t.Run("inside a transaction, which would undo it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst)
		passwordsFault(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.Wrong(ctx, alice) }))
	})
	t.Run("a table that does not answer", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newPasswordsWorld(t, cut.Into)
		alice := w.person(ctx, t, passwordsFirst)
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "UPDATE users") {
				return storetest.Lost
			}
			return storetest.Answered
		})
		_, err := w.CheckPassword(ctx, alice, passwordsWrong)
		passwordsFault(t, err)
	})
	t.Run("a line that cannot be written", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.policy.WrongMost, w.down["audit"] = 1, true
		assert.ErrorIs(t, w.Wrong(ctx, w.person(ctx, t, passwordsFirst)), errPasswordsDown)
	})
}

func TestRight(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	alice, bob := w.person(ctx, t, passwordsFirst), w.person(ctx, t, passwordsFirst)
	for range 2 {
		require.NoError(t, w.Wrong(ctx, alice))
	}
	require.NoError(t, w.Wrong(ctx, bob))

	require.NoError(t, w.Right(ctx, alice))
	assert.Zero(t, w.user(ctx, t, alice).FailedLoginCount)
	assert.Equal(t, 1, w.user(ctx, t, bob).FailedLoginCount, "another account's stay")
	require.NoError(t, w.Right(ctx, alice), "there is nothing to clear, and that is right as well")
}
