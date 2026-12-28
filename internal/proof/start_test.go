package proof

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	startNow  = int64(1_800_000_000_000)
	startCode = "482913"
	// startPublic is a public mail provider's domain, startWork a company's, and startOther one nobody has verified.
	startPublic = "mail.example"
	startWork   = "acme.example"
	startOther  = "beta.example"
	startTenant = "tenant-acme"
	startPhone  = "+15550100123"
)

var errStartDown = errors.New("the part is down")

// startWorld is what the other parts answer while a test begins proofs, and what they were asked.
type startWorld struct {
	nowMs atomic.Int64
	logs  *observer.ObservedLogs

	providers map[string]string

	mu    sync.Mutex
	calls []string

	// holders, users, own and invitations go by the value held, the account, the account and the token.
	holders     map[string]identity.Identifier
	users       map[string]identity.User
	own         map[string][]identity.Identifier
	invitations map[string]identity.TenantInvitation
	attached    []identity.AttachedLogin
	controller  *identity.Controller
	connections []identity.SignInConnection
	// waiting, joining, keptOut, noSignUp and bounced go by the value or the address asked about, and hidden by the id of
	// a name that the session may not know.
	waiting  map[string]bool
	joining  map[string]bool
	brings   map[string]bool
	hidden   map[string]bool
	keptOut  map[string]bool
	noSignUp map[string]bool
	bounced  map[string]int64
	// shared are the addresses a company keeps for nobody, each with that company.
	shared  map[string]string
	noMail  bool
	held    bool
	digests bool
	limits  Limits
	// broken is a call that fails, and onAsk what a prover does before it answers.
	broken string
	onAsk  func(ctx context.Context, a identity.ProofAttempt, st identity.Start) error
}

func (w *startWorld) asked(call string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls = append(w.calls, call)
	if call == w.broken {
		return errStartDown
	}
	return nil
}

// said returns what was asked since the last time, and forgets it.
func (w *startWorld) said() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	calls := w.calls
	w.calls = nil
	return calls
}

type startNames struct {
	Names
	w *startWorld
}

func (f startNames) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	if err := f.w.asked("Names.Typed"); err != nil {
		return identity.Name{}, err
	}
	typed = strings.ToLower(strings.TrimSpace(typed))
	n := identity.Name{Kind: kind, Value: typed, Address: typed}
	wrong := identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "This is not one.")
	switch kind {
	case identity.KindEmail:
		mailbox, domain, ok := strings.Cut(typed, "@")
		if !ok || mailbox == "" || domain == "" || strings.Contains(domain, "@") {
			return identity.Name{}, wrong
		}
		mailbox, _, _ = strings.Cut(mailbox, "+")
		n.Value, n.Domain = mailbox+"@"+domain, domain
	case identity.KindPhone:
		n.Value = strings.NewReplacer(" ", "", "-", "", "(", "", ")", "").Replace(typed)
		if !strings.HasPrefix(n.Value, "+") || len(n.Value) < 9 {
			return identity.Name{}, wrong
		}
		n.Address = n.Value
	}
	return n, nil
}

func (f startNames) Kept(_ context.Context, n identity.Name) ([]identity.Name, error) {
	if err := f.w.asked("Names.Kept"); err != nil {
		return nil, err
	}
	if !f.w.digests || n.Kind != identity.KindEmail || n.KeyVersion != 0 || n.Domain == startPublic {
		return []identity.Name{n}, nil
	}
	forms := make([]identity.Name, 0, 2)
	for _, version := range []int32{2, 1} {
		forms = append(forms, identity.Name{
			Kind: n.Kind, Value: startDigest(version, n.Value), Domain: n.Domain, KeyVersion: version,
		})
	}
	return forms, nil
}

func (f startNames) Current(_ context.Context, n identity.Name) (identity.Name, error) {
	return n, f.w.asked("Names.Current")
}

func (f startNames) KeptForNobody(_ context.Context, n identity.Name) (*identity.KeptAddress, error) {
	if err := f.w.asked("Names.KeptForNobody"); err != nil {
		return nil, err
	}
	if tenantID := f.w.shared[n.Value]; tenantID != "" {
		return &identity.KeptAddress{TenantID: tenantID, Value: n.Value}, nil
	}
	return nil, nil
}

func (f startNames) Of(_ context.Context, userID string) ([]identity.Identifier, error) {
	return slices.Clone(f.w.own[userID]), f.w.asked("Names.Of")
}

func (f startNames) User(_ context.Context, userID string) (*identity.User, error) {
	if err := f.w.asked("Names.User"); err != nil {
		return nil, err
	}
	if u, ok := f.w.users[userID]; ok {
		return &u, nil
	}
	return nil, nil
}

func startDigest(version int32, value string) string {
	sum := sha256.Sum256([]byte("key " + strconv.Itoa(int(version)) + " " + value))
	return hex.EncodeToString(sum[:])
}

type startAccounts struct {
	identity.Accounts
	w *startWorld
}

func (f startAccounts) Holder(_ context.Context, n identity.Name) (*identity.Identifier, error) {
	if err := f.w.asked("Accounts.Holder"); err != nil {
		return nil, err
	}
	if i, ok := f.w.holders[n.Value]; ok {
		return &i, nil
	}
	return nil, nil
}

type startAttached struct {
	identity.Attaching
	w *startWorld
}

func (f startAttached) Accounts(_ context.Context, _, kind, value string) ([]identity.AttachedLogin, error) {
	if err := f.w.asked("Attached.Accounts"); err != nil {
		return nil, err
	}
	var logins []identity.AttachedLogin
	for _, login := range f.w.attached {
		if login.Kind == kind && login.Value == value {
			logins = append(logins, login)
		}
	}
	return logins, nil
}

func (f startAttached) Of(_ context.Context, userIDs ...string) ([]identity.AttachedLogin, error) {
	if err := f.w.asked("Attached.Of"); err != nil {
		return nil, err
	}
	var logins []identity.AttachedLogin
	for _, login := range f.w.attached {
		if slices.Contains(userIDs, login.UserID) {
			logins = append(logins, login)
		}
	}
	return logins, nil
}

type startInvitations struct {
	identity.Invitations
	w *startWorld
}

func (f startInvitations) Waits(_ context.Context, n identity.Name) (bool, error) {
	return f.w.waiting[n.Value], f.w.asked("Invitations.Waits")
}

func (f startInvitations) Brings(_ context.Context, n identity.Name) (bool, error) {
	return f.w.brings[n.Value], f.w.asked("Invitations.Brings")
}

func (f startInvitations) ByToken(_ context.Context, token string) (*identity.TenantInvitation, error) {
	if err := f.w.asked("Invitations.ByToken"); err != nil {
		return nil, err
	}
	if invitation, ok := f.w.invitations[token]; ok {
		return &invitation, nil
	}
	return nil, nil
}

// startWaiting knows the joiners of the companies' directories.
type startWaiting struct {
	identity.Waiting
	w *startWorld
}

func (f startWaiting) Waits(_ context.Context, n identity.Name) (bool, error) {
	return f.w.joining[n.Value], f.w.asked("Waiting.Waits")
}

type startRules struct {
	identity.Rules
	w *startWorld
}

func (f startRules) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	if err := f.w.asked("Rules.Controller"); err != nil {
		return nil, err
	}
	if c := f.w.controller; c != nil && c.Domain == domain {
		return c, nil
	}
	return nil, nil
}

func (f startRules) Of(_ context.Context, tenantID string) (identity.TenantRule, error) {
	if err := f.w.asked("Rules.Of"); err != nil {
		return identity.TenantRule{}, err
	}
	if c := f.w.controller; c != nil && c.TenantID == tenantID {
		return c.Rule, nil
	}
	return identity.TenantRule{TenantID: tenantID}, nil
}

type startConnections struct {
	identity.Connections
	w *startWorld
}

func (f startConnections) For(_ context.Context, domain string) (*identity.SignInConnection, error) {
	if err := f.w.asked("Connections.For"); err != nil {
		return nil, err
	}
	for _, c := range f.w.connections {
		if f.w.controller != nil && f.w.controller.Domain == domain && c.TenantID == f.w.controller.TenantID && c.State == connectionOn {
			return &c, nil
		}
	}
	return nil, nil
}

func (f startConnections) Of(_ context.Context, tenantID string) ([]identity.SignInConnection, error) {
	if err := f.w.asked("Connections.Of"); err != nil {
		return nil, err
	}
	var own []identity.SignInConnection
	for _, c := range f.w.connections {
		if c.TenantID == tenantID {
			own = append(own, c)
		}
	}
	return own, nil
}

type startAccess struct{ w *startWorld }

func (f startAccess) SignIn(_ context.Context, n identity.Name) error {
	if err := f.w.asked("Access.SignIn"); err != nil {
		return err
	}
	if f.w.keptOut[n.Value] {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProofOpensNothing, "Not here.")
	}
	return nil
}

func (f startAccess) SignUp(_ context.Context, n identity.Name, invited bool) error {
	if err := f.w.asked("Access.SignUp"); err != nil {
		return err
	}
	if f.w.noSignUp[n.Value] && !invited {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProofOpensNothing, "Not here.")
	}
	return nil
}

type startReach struct {
	Reach
	w *startWorld
}

func (f startReach) Held(context.Context, string) (bool, error) {
	return f.w.held, f.w.asked("Reach.Held")
}

type startRelay struct{ w *startWorld }

func (f startRelay) Unreachable(_ context.Context, address string) (int64, error) {
	if err := f.w.asked("Relay.Unreachable"); err != nil {
		return 0, err
	}
	if until := f.w.bounced[address]; until > f.w.nowMs.Load() {
		return until, nil
	}
	return 0, nil
}

func (f startRelay) Sends(context.Context) (bool, error) {
	return !f.w.noMail, f.w.asked("Relay.Sends")
}

// startOffers names each way by its own word, with the name of the account it is for where the session may know it.
type startOffers struct{ w *startWorld }

func (f startOffers) Steps(_ context.Context, userID string, missing identity.Missing) ([]identity.Step, error) {
	if err := f.w.asked("Offers.Steps " + userID); err != nil {
		return nil, err
	}
	steps := make([]identity.Step, len(missing))
	for i, needs := range missing {
		for _, need := range needs {
			if f.w.hidden[need.IdentifierID] {
				need.IdentifierID = ""
			}
			steps[i] = append(steps[i], identity.Option{Need: need, Name: "with " + need.Way})
		}
	}
	return steps, nil
}

// startProviders is where the product has a client: at Google alone, unless the test says otherwise.
type startProviders struct{ w *startWorld }

func (f startProviders) Clients(context.Context) (map[string]string, error) {
	if f.w.providers == nil {
		return map[string]string{"google": "project"}, f.w.asked("Providers.Clients")
	}
	return f.w.providers, f.w.asked("Providers.Clients")
}

type startPublicMail struct{}

func (startPublicMail) IsPublicEmailDomain(domain string) bool { return domain == startPublic }

// startEvents takes the audit lines of answers that were wrong.
type startEvents struct {
	identity.Events
	w *startWorld
}

func (f startEvents) Audit(context.Context, ...identity.AuditEvent) error {
	return f.w.asked("Events.Audit")
}

// startSent is what both a real send and one that is only made to look like it answer from, as the ways do it.
func startSent(st identity.Start) identity.CodeSent {
	return identity.CodeSent{Shown: st.Address, Digits: 6, From: "Acme"}
}

type startCodes struct{ w *startWorld }

func (f startCodes) Would(_ context.Context, st identity.Start, _ identity.Name) (identity.CodeSent, error) {
	return startSent(st), f.w.asked("Codes.Would")
}

// startTeller mails at once, and what a test lets happen while a code is sent happens here too.
type startTeller struct {
	identity.Teller
	w *startWorld
}

func (f startTeller) Now(ctx context.Context, kind string, about identity.Told, secret map[string]string) (identity.Outgoing, error) {
	if len(secret) != 0 {
		return identity.Outgoing{}, errors.New("a mail of this kind carries no secret")
	}
	if err := f.w.asked("Now " + kind + " " + about.Typed + " " + about.TenantID + " " + about.Language); err != nil {
		return identity.Outgoing{}, err
	}
	if f.w.onAsk != nil {
		return identity.Outgoing{}, f.w.onAsk(ctx, identity.ProofAttempt{}, identity.Start{})
	}
	return identity.Outgoing{}, nil
}

// startProver begins proofs of one way as the real ones do, with one code for everybody.
type startProver struct {
	way string
	w   *startWorld
}

func (p startProver) Way() string { return p.way }

func (p startProver) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	if err := p.w.asked("Ask " + p.way + " " + st.Address); err != nil {
		return identity.Asked{}, err
	}
	if p.w.onAsk != nil {
		if err := p.w.onAsk(ctx, a, st); err != nil {
			return identity.Asked{}, err
		}
	}
	a.Challenge = json.RawMessage(`{"of":"` + p.way + `"}`)
	asked := identity.Asked{Attempt: a}
	switch p.way {
	case identity.WayEmailCode, identity.WayPhoneCode:
		digest := sha256.Sum256([]byte(startCode))
		asked.Attempt.SecretSHA256 = digest[:]
		sent := startSent(st)
		asked.Sent = &sent
	case identity.WayPasskey:
		asked.PasskeyOptionsJSON = `{"challenge":"YQ"}`
	case identity.WayProvider, identity.WayCompany:
		asked.RedirectURL = "https://sign-in.example/" + p.way
	}
	return asked, nil
}

func (p startProver) Check(_ context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	digest := sha256.Sum256([]byte(answer.Code))
	if subtle.ConstantTimeCompare(digest[:], a.SecretSHA256) != 1 {
		return identity.Proven{}, identity.Refuse(connect.CodeUnauthenticated, refusal.ProofAnswerWrong, "The code is wrong.")
	}
	return identity.Proven{Way: p.way, Names: []identity.Name{{Kind: a.Kind, Value: a.Value}}}, nil
}

// startWays are the settings of a project that lets people do everything.
func startWays() identity.ProjectWays {
	return identity.ProjectWays{
		Allowed: []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
			identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
		},
		CompanySignIn: true,
		OwnAddresses:  "any",
		Times:         identity.Times{ProofSeconds: 600, OneCallSeconds: 900},
	}
}

// startIn is ctx for a project with other settings.
func startIn(ctx context.Context, change func(*identity.ProjectWays)) context.Context {
	project := identity.ProjectOf(ctx)
	change(&project.Ways)
	return identity.WithProject(ctx, project)
}

// startAs is ctx for a call of the account "person" in a session of its own.
func startAs(ctx context.Context, change ...func(*identity.Caller)) context.Context {
	caller := identity.Caller{
		UserID: "person", SID: "session",
		Claims: identity.Claims{Kind: identity.ClaimPerson, Opens: identity.OpensAccount},
	}
	for _, c := range change {
		c(&caller)
	}
	return identity.WithCaller(ctx, caller)
}

func startOpensCompaniesOnly(c *identity.Caller) { c.Claims.Opens = identity.OpensTenants }

// startPicksACompany is a session that opens companies only too, with the token that is for none of them yet.
func startPicksACompany(c *identity.Caller) { c.Claims.Opens, c.Claims.Purpose = "", "pick_tenant" }

// startLook is the least a project needs before it sends a code: a name.
var startLook = identity.ProjectLook{Name: "Example"}

// startAlone returns a service whose other parts are the world's, without a database.
func startAlone(t *testing.T) (*Service, *startWorld, context.Context) {
	t.Helper()
	core, logs := observer.New(zap.InfoLevel)
	w := &startWorld{
		logs:        logs,
		holders:     map[string]identity.Identifier{},
		users:       map[string]identity.User{},
		own:         map[string][]identity.Identifier{},
		invitations: map[string]identity.TenantInvitation{},
		waiting:     map[string]bool{},
		joining:     map[string]bool{},
		brings:      map[string]bool{},
		hidden:      map[string]bool{},
		keptOut:     map[string]bool{},
		noSignUp:    map[string]bool{},
		bounced:     map[string]int64{},
		shared:      map[string]string{},
		limits: Limits{
			CodeTries: 5, NameTries: 10, WindowMs: time.Hour.Milliseconds(),
			EmailAgainMs: time.Minute.Milliseconds(), PhoneAgainMs: 2 * time.Minute.Milliseconds(), CodeSignUp: true,
		},
	}
	w.nowMs.Store(startNow)
	provers := make([]identity.Prover, 0, len(startWays().Allowed))
	for _, way := range startWays().Allowed {
		provers = append(provers, startProver{way: way, w: w})
	}
	s := New(Deps{
		Log: zap.New(core), Provers: provers,
		Accounts: startAccounts{w: w}, Names: startNames{w: w}, Reach: startReach{w: w}, Rules: startRules{w: w},
		Invitations: startInvitations{w: w}, Waiting: startWaiting{w: w}, Connections: startConnections{w: w}, Attached: startAttached{w: w},
		Offers: startOffers{w: w}, Events: startEvents{w: w}, Relay: startRelay{w: w}, Codes: startCodes{w: w}, Access: startAccess{w: w},
		PublicMail: startPublicMail{}, Providers: startProviders{w: w}, Teller: startTeller{w: w},
		Limits: func(context.Context) (Limits, error) { return w.limits, w.asked("Limits") },
	})
	s.now = w.nowMs.Load
	return s, w, identity.WithProject(t.Context(), identity.Project{ID: "project", Ways: startWays(), Look: startLook})
}

// startService is startAlone on the test database, in a project of its own.
func startService(t *testing.T) (*Service, *startWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	s, w, _ := startAlone(t)
	s.DB, s.Attempts = db, store.NewProofAttempts(db)
	return s, w, identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: startWays(), Look: startLook})
}

// startRefused checks that an error is a refusal, and returns it.
func startRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	assert.Equal(t, reason, no.Reason)
	assert.Equal(t, code, no.Code)
	return *no
}

// startRow is what the table holds of a proof.
func startRow(ctx context.Context, t *testing.T, s *Service, id string) identity.ProofAttempt {
	t.Helper()
	a, err := s.Attempts.Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, a)
	return *a
}

// startProved writes a finished step, and returns its id.
func startProved(ctx context.Context, t *testing.T, s *Service, change ...func(*identity.ProofAttempt)) string {
	t.Helper()
	a := identity.ProofAttempt{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: identity.ProofSignIn, Way: identity.WayPassword,
		UserID: "person", Challenge: json.RawMessage(`{"proven":{}}`),
		CreatedAtMs: startNow - 2000, ProvedAtMs: startNow - 1000, ExpiresAtMs: startNow + 60_000,
	}
	for _, c := range change {
		c(&a)
	}
	require.NoError(t, s.Attempts.Insert(ctx, a))
	return a.ID
}

func startInvited(token, address string) map[string]identity.TenantInvitation {
	return map[string]identity.TenantInvitation{token: {ID: "invitation", TenantID: startTenant, Email: address}}
}

func startOwn(id, kind, value string) identity.Identifier {
	i := identity.Identifier{
		ID: id, UserID: "person", Kind: kind, Value: value, Address: value, Use: identity.ForSignIn, State: identity.IdentifierActive,
	}
	if kind == identity.KindEmail {
		_, i.Domain, _ = strings.Cut(value, "@")
	}
	return i
}

func TestStartProofForEachWay(t *testing.T) {
	t.Parallel()
	const address = "alice@" + startOther
	tests := map[string]struct {
		st       identity.Start
		signedIn bool
		row      identity.ProofAttempt
		// kept is what stands beside the question, for the settings to be asked again when the answer comes.
		kept  string
		check func(t *testing.T, asked identity.Asked)
	}{
		"a code by mail": {
			st:   identity.Start{Way: identity.WayEmailCode, Address: " Alice@" + startOther, Language: "de", TenantID: startTenant},
			row:  identity.ProofAttempt{Kind: identity.KindEmail, Value: address, Language: "de", TenantID: startTenant},
			kept: `,"domain":"` + startOther + `"`,
			check: func(t *testing.T, asked identity.Asked) {
				t.Helper()
				want := identity.CodeSent{Shown: "Alice@" + startOther, Digits: 6, From: "Acme", SendAgainAtMs: startNow + 60_000}
				assert.Equal(t, &want, asked.Sent)
			},
		},
		"a code by phone": {
			st:  identity.Start{Way: identity.WayPhoneCode, Address: "+1 555 010 0123"},
			row: identity.ProofAttempt{Kind: identity.KindPhone, Value: startPhone},
			check: func(t *testing.T, asked identity.Asked) {
				t.Helper()
				require.NotNil(t, asked.Sent)
				assert.Equal(t, startNow+120_000, asked.Sent.SendAgainAtMs)
			},
		},
		"a password": {
			st:  identity.Start{Way: identity.WayPassword, Address: "Alice"},
			row: identity.ProofAttempt{Kind: identity.KindUsername, Value: "alice"},
			check: func(t *testing.T, asked identity.Asked) {
				t.Helper()
				assert.Nil(t, asked.Sent)
				assert.Empty(t, asked.PasskeyOptionsJSON+asked.RedirectURL+asked.NativeNonce)
			},
		},
		"a passkey": {
			st: identity.Start{Way: identity.WayPasskey},
			check: func(t *testing.T, asked identity.Asked) {
				t.Helper()
				assert.NotEmpty(t, asked.PasskeyOptionsJSON)
			},
		},
		"a provider": {
			st: identity.Start{
				Way: identity.WayProvider, Provider: "google", Address: address, RedirectURI: "https://app.example.com/back",
			},
			row:  identity.ProofAttempt{Kind: identity.KindProvider, Source: "google"},
			kept: `,"domain":"` + startOther + `","return_to":"https://app.example.com/back"`,
			check: func(t *testing.T, asked identity.Asked) {
				t.Helper()
				assert.NotEmpty(t, asked.RedirectURL)
			},
		},
		"a company's own sign-in": {
			st: identity.Start{
				Way: identity.WayCompany, ConnectionID: "connection", RedirectURI: "https://app.example.com/back",
			},
			row:  identity.ProofAttempt{Kind: identity.KindCompany, Source: "connection"},
			kept: `,"return_to":"https://app.example.com/back"`,
			check: func(t *testing.T, asked identity.Asked) {
				t.Helper()
				assert.NotEmpty(t, asked.RedirectURL)
			},
		},
		"an authenticator in a session": {
			st:       identity.Start{Use: identity.ProofSession, Way: identity.WayAuthenticator},
			signedIn: true,
			row:      identity.ProofAttempt{UserID: "person", SID: "session", Value: "person"},
			check: func(t *testing.T, asked identity.Asked) {
				t.Helper()
				assert.Nil(t, asked.Sent)
			},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startService(t)
			if tt.signedIn {
				ctx = startAs(ctx)
			}
			if tt.st.Use == "" {
				tt.st.Use = identity.ProofSignIn
			}
			asked, err := s.StartProof(ctx, tt.st)
			require.NoError(t, err)
			tt.check(t, asked)

			row := startRow(ctx, t, s, asked.Attempt.ID)
			assert.JSONEq(t, `{"asked":{"of":"`+tt.st.Way+`"}`+tt.kept+`}`, string(row.Challenge))
			assert.JSONEq(t, string(row.Challenge), string(asked.Attempt.Challenge))
			want := tt.row
			want.ID, want.ProjectID = asked.Attempt.ID, identity.ProjectOf(ctx).ID
			want.Use, want.Way = tt.st.Use, tt.st.Way
			want.CreatedAtMs, want.ExpiresAtMs = startNow, startNow+600_000
			want.Challenge, want.SecretSHA256 = row.Challenge, row.SecretSHA256
			assert.Equal(t, want, row)

			lines := w.logs.FilterMessage("proof_started").All()
			if tt.st.Way == identity.WayPassword {
				assert.Empty(t, lines, "FinishProof writes the line of a password")
				return
			}
			require.Len(t, lines, 1)
			assert.Equal(t, map[string]any{"way": tt.st.Way, "use": tt.st.Use, "attempt_id": row.ID}, lines[0].ContextMap())
		})
	}

	t.Run("an authenticator as a second step", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startService(t)
		var given identity.Start
		w.onAsk = func(_ context.Context, _ identity.ProofAttempt, st identity.Start) error {
			given = st
			return nil
		}
		first := startProved(ctx, t, s)
		asked, err := s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayAuthenticator, AfterProofID: first})
		require.NoError(t, err)
		assert.Equal(t, "person", given.UserID, "the prover is told whose authenticator it is")
		assert.Equal(t, first, startRow(ctx, t, s, asked.Attempt.ID).AfterAttemptID)
		assert.Empty(t, asked.Attempt.UserID, "nobody is signed in yet")
	})
}

func TestStartProofTellsNothingOfAHolder(t *testing.T) {
	t.Parallel()
	s, w, ctx := startService(t)
	const took = 40
	w.onAsk = func(context.Context, identity.ProofAttempt, identity.Start) error {
		w.nowMs.Add(took)
		return nil
	}
	for who, locked := range map[string]int64{"held": 0, "locked": startNow + 60_000, "kept-out": 0} {
		value := who + "@" + startOther
		w.holders[value] = identity.Identifier{ID: who, UserID: who, Kind: identity.KindEmail, Value: value, State: identity.IdentifierActive}
		w.users[who] = identity.User{ID: who, Status: identity.StatusActive, LockedUntil: locked}
	}
	w.keptOut["kept-out@"+startOther] = true
	w.noSignUp["no-sign-up@"+startOther] = true
	w.waiting["invited@"+startOther] = true
	w.shared["shared@"+startOther] = startTenant

	// The first is held, so the service has seen how long a real send takes before it answers for one that is none.
	var first *identity.Asked
	for _, tt := range []struct {
		who string
		// noCodeSignUp says that the project makes no accounts with a code.
		noCodeSignUp bool
		sent         bool
		// told says that the address gets another mail than the code.
		told bool
		why  any
	}{
		{who: "held", sent: true},
		{who: "nobody", sent: true},
		{who: "locked", sent: true},
		{who: "kept-out", why: silentKeptOut},
		{who: "no-sign-up", why: silentNoSignUp},
		{who: "nobody-new", noCodeSignUp: true, why: silentNoSignUp},
		{who: "invited", noCodeSignUp: true, sent: true},
		{who: "shared", told: true, why: silentShared},
	} {
		address := tt.who + "@" + startOther
		w.limits.CodeSignUp = !tt.noCodeSignUp
		w.said()
		beganMs, began := s.now(), time.Now()
		asked, err := s.StartProof(ctx, identity.Start{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: address, Language: "de",
		})
		require.NoError(t, err, tt.who)

		calls := w.said()
		assert.Equal(t, tt.sent, slices.Contains(calls, "Ask email_code "+address), tt.who)
		assert.Equal(t, tt.told, slices.Contains(calls, "Now address_kept "+address+" "+startTenant+" de"), tt.who)
		if !tt.sent && !tt.told {
			assert.GreaterOrEqual(t, time.Since(began), took*time.Millisecond, "%s: it answers as slowly as a real send", tt.who)
		}
		lines := w.logs.FilterMessage("proof_started").TakeAll()
		w.logs.TakeAll()
		require.Len(t, lines, 1, tt.who)
		assert.Equal(t, tt.why, lines[0].ContextMap()["nothing_sent"], tt.who)

		// What is left is what may differ: the ids, the secret and the address itself.
		require.NotNil(t, asked.Sent, tt.who)
		assert.Equal(t, address, asked.Sent.Shown, tt.who)
		assert.Len(t, asked.Attempt.SecretSHA256, sha256.Size, tt.who)
		asked.Sent.Shown = ""
		asked.Sent.SendAgainAtMs -= beganMs
		asked.Attempt = identity.ProofAttempt{
			Kind: asked.Attempt.Kind, ExpiresAtMs: asked.Attempt.ExpiresAtMs - beganMs, CreatedAtMs: asked.Attempt.CreatedAtMs - beganMs,
		}
		if first == nil {
			first = &asked
		}
		assert.Equal(t, *first, asked, tt.who)
	}
}

// Where nobody new gets a code, a relay that is down must not say which names the project knows. Where everybody gets
// one, whoever asks is told to try again.
func TestStartProofWithTheRelayDown(t *testing.T) {
	t.Parallel()
	down := identity.Refuse(connect.CodeUnavailable, refusal.RelayRefused, "Try again in a moment.")
	const took = 40
	begin := func(t *testing.T) (*Service, *startWorld, context.Context) {
		t.Helper()
		s, w, ctx := startService(t)
		w.onAsk = func(context.Context, identity.ProofAttempt, identity.Start) error {
			time.Sleep(took * time.Millisecond) // What somebody at the other end would measure.
			w.nowMs.Add(took)
			return down
		}
		return s, w, ctx
	}
	held := func(w *startWorld, id, value string) {
		w.holders[value] = identity.Identifier{ID: id, UserID: id, Kind: identity.KindEmail, Value: value, State: identity.IdentifierActive}
		w.users[id] = identity.User{ID: id, Status: identity.StatusActive}
	}

	t.Run("everybody gets a code", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := begin(t)
		held(w, "held", "held@"+startOther)
		w.shared["shared@"+startOther] = startTenant
		for _, who := range []string{"held", "nobody", "shared"} {
			_, err := s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: who + "@" + startOther})
			require.ErrorIs(t, err, down, who)
		}
	})

	t.Run("nobody new gets one", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := begin(t)
		w.limits.CodeSignUp = false
		held(w, "held", "held@"+startOther)
		w.attached = []identity.AttachedLogin{{ID: "attached", UserID: "made", Kind: identity.KindEmail, Value: "attached@" + startOther}}
		w.shared["shared@"+startOther] = startTenant
		var shapes []identity.Asked
		for _, who := range []string{"held", "nobody", "attached"} {
			beganMs, began := s.now(), time.Now()
			asked, err := s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: who + "@" + startOther})
			require.NoError(t, err, who)
			assert.GreaterOrEqual(t, time.Since(began), took*time.Millisecond, "%s: it takes as long as the relay did", who)
			require.NotNil(t, asked.Sent, who)
			assert.Equal(t, who+"@"+startOther, asked.Sent.Shown)
			assert.Equal(t, beganMs+w.limits.EmailAgainMs, asked.Sent.SendAgainAtMs, who)
			asked = startShape(asked)
			asked.Sent.Shown, asked.Sent.SendAgainAtMs = "", 0
			asked.Attempt.Value, asked.Attempt.CreatedAtMs, asked.Attempt.ExpiresAtMs = "", 0, 0
			shapes = append(shapes, asked)
		}
		assert.Equal(t, shapes[0], shapes[1])
		assert.Equal(t, shapes[0], shapes[2])

		// The mail to a shared address goes to the same relay, and what that takes is on the clock already.
		asked, err := s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "shared@" + startOther})
		require.NoError(t, err)
		require.NotNil(t, asked.Sent)
		assert.Equal(t, "shared@"+startOther, asked.Sent.Shown)
	})

	t.Run("an address in a session that opens companies only", func(t *testing.T) {
		t.Parallel()
		for name, session := range map[string]func(*identity.Caller){"in one": startOpensCompaniesOnly, "in none yet": startPicksACompany} {
			s, w, ctx := begin(t)
			w.own["person"] = []identity.Identifier{startOwn("own", identity.KindEmail, "alice@"+startOther)}
			for _, address := range []string{"alice@" + startOther, "bob@" + startOther} {
				asked, err := s.StartProof(startAs(ctx, session), identity.Start{
					Use: identity.ProofSession, Way: identity.WayEmailCode, Address: address,
				})
				require.NoError(t, err, "%s: %s", name, address)
				require.NotNil(t, asked.Sent, "%s: %s", name, address)
			}
			_, err := s.StartProof(startAs(ctx), identity.Start{
				Use: identity.ProofSession, Way: identity.WayPhoneCode, Address: startPhone,
			})
			startRefused(t, err, connect.CodeFailedPrecondition, refusal.ProofNotYours)
		}
	})
}

func TestStartProofTwiceAtOnceSendsOneCode(t *testing.T) {
	t.Parallel()
	s, w, ctx := startService(t)
	st := identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "alice@" + startOther}
	errs := make([]error, 2)
	var ready, done sync.WaitGroup
	ready.Add(len(errs))
	for i := range errs {
		done.Go(func() {
			ready.Done()
			ready.Wait()
			_, errs[i] = s.StartProof(ctx, st)
		})
	}
	done.Wait()

	slices.SortFunc(errs, func(a, _ error) int {
		if a == nil {
			return -1
		}
		return 1
	})
	require.NoError(t, errs[0])
	no := startRefused(t, errs[1], connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
	assert.NotNil(t, no.Detail, "it says when to try again")
	sent := 0
	for _, call := range w.said() {
		if strings.HasPrefix(call, "Ask ") {
			sent++
		}
	}
	assert.Equal(t, 1, sent)

	w.nowMs.Add(w.limits.EmailAgainMs)
	_, err := s.StartProof(ctx, st)
	require.NoError(t, err, "and then the next one goes")
}

// TestStartProofCountsTheCodesOfANetwork checks that whatever sends a code takes one of those the caller's network may
// have, also where it only seems to go, and that nothing else does.
func TestStartProofCountsTheCodesOfANetwork(t *testing.T) {
	t.Parallel()
	s, w, ctx := startService(t)
	left := 0
	s.Sends = func(context.Context) error {
		if left == 0 {
			return identity.Refuse(connect.CodeResourceExhausted, refusal.RateLimited, "No more for now.")
		}
		left--
		return nil
	}
	const address = "alice@" + startOther
	for _, st := range []identity.Start{
		{Way: identity.WayPassword, Address: address},
		{Way: identity.WayPasskey},
	} {
		st.Use = identity.ProofSignIn
		_, err := s.StartProof(ctx, st)
		require.NoError(t, err, "%s sends nothing, and is not counted", st.Way)
	}

	startAsks(w)
	code := identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: address}
	_, err := s.StartProof(ctx, code)
	startRefused(t, err, connect.CodeResourceExhausted, refusal.RateLimited)
	assert.Empty(t, startAsks(w), "nothing goes out")

	left = 1
	_, err = s.StartProof(ctx, code)
	require.NoError(t, err, "one that was refused is no code that was sent, so the next need not wait")
	assert.Len(t, startAsks(w), 1)
	assert.Zero(t, left)

	w.noSignUp["bob@"+startOther] = true
	left = 1
	_, err = s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "bob@" + startOther})
	require.NoError(t, err)
	assert.Zero(t, left, "a code that only seems to go counts as well")
}

// startAsks lists what the ways were asked for since the last look.
func startAsks(w *startWorld) []string {
	return slices.DeleteFunc(w.said(), func(call string) bool { return !strings.HasPrefix(call, "Ask ") })
}

func TestStartProofKeepsNoAddressWhereNoneIsKept(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ domain, value string }{
		"a work address": {domain: startOther, value: startDigest(2, "alice@"+startOther)},
		"a public one":   {domain: startPublic, value: "alice@" + startPublic},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startService(t)
			w.digests = true
			address := "alice@" + tt.domain
			asked, err := s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: address})
			require.NoError(t, err)
			assert.Contains(t, w.said(), "Ask email_code "+address, "the mail goes to the address itself")

			row := startRow(ctx, t, s, asked.Attempt.ID)
			assert.Equal(t, tt.value, row.Value)
			if tt.domain != startPublic {
				whole, err := json.Marshal(row)
				require.NoError(t, err)
				assert.NotContains(t, string(whole), "alice")
			}
		})
	}
}

func TestStartProofGivesTheWayTheAddressItself(t *testing.T) {
	t.Parallel()
	const work = "alice@" + startWork
	tests := map[string]struct {
		st     identity.Start
		change func(w *startWorld)
		// after says that the step follows the account's password, in a sign-in of somebody who is signed in.
		after bool
		// silent says that nothing is sent, and that the answer must not show it.
		silent bool
		want   string
	}{
		"an address picked in a session": {
			st:   identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode, IdentifierID: "work"},
			want: work,
		},
		"a number picked in a session": {
			st:   identity.Start{Use: identity.ProofOneCall, Way: identity.WayPhoneCode, IdentifierID: "phone"},
			want: startPhone,
		},
		"a phone that is attached": {
			st:   identity.Start{Use: identity.ProofSession, Way: identity.WayPhoneCode, IdentifierID: "attached"},
			want: "+15550100199",
		},
		"a username picked for its password": {
			st:   identity.Start{Use: identity.ProofSession, Way: identity.WayPassword, IdentifierID: "username"},
			want: "alice",
		},
		"an address picked after a first step": {
			st:    identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, IdentifierID: "work"},
			after: true, want: work,
		},
		"an address picked by somebody who may not sign in": {
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, IdentifierID: "work"},
			change: func(w *startWorld) {
				w.holders[work] = startOwn("work", identity.KindEmail, work)
				w.users["person"] = identity.User{ID: "person", Status: identity.StatusActive}
				w.keptOut[work] = true
			},
			after: true, silent: true, want: work,
		},
		"a digest, with what was typed beside it": {
			st:     identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode, IdentifierID: "digest", Address: "dave@" + startOther},
			change: startKeepsDigests, want: "dave@" + startOther,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startService(t)
			w.own["person"] = []identity.Identifier{
				startOwn("work", identity.KindEmail, work), startOwn("phone", identity.KindPhone, startPhone),
				startOwn("username", identity.KindUsername, "alice"),
			}
			w.attached = []identity.AttachedLogin{{ID: "attached", UserID: "person", Kind: identity.KindPhone, Value: "+15550100199"}}
			if tt.change != nil {
				tt.change(w)
			}
			if tt.after {
				tt.st.AfterProofID = startProved(ctx, t, s)
			}
			ctx = startAs(ctx)

			asked, err := s.StartProof(ctx, tt.st)
			require.NoError(t, err)
			calls := w.said()
			assert.Equal(t, tt.silent, slices.Contains(calls, "Codes.Would"))
			assert.Equal(t, !tt.silent, slices.Contains(calls, "Ask "+tt.st.Way+" "+tt.want), "the way is asked with the address: %v", calls)
			if tt.st.Way != identity.WayPassword {
				require.NotNil(t, asked.Sent)
				assert.Equal(t, tt.want, asked.Sent.Shown)
			}
		})
	}
}

func TestStartProofStopsAtTheFirstFault(t *testing.T) {
	t.Parallel()
	for _, call := range []string{
		"Names.Typed", "Names.Kept", "Names.KeptForNobody", "Rules.Controller", "Relay.Sends", "Relay.Unreachable", "Accounts.Holder", "Names.User",
		"Attached.Accounts", "Invitations.Waits", "Waiting.Waits", "Invitations.Brings", "Access.SignIn", "Access.SignUp", "Limits",
	} {
		t.Run(call, func(t *testing.T) {
			t.Parallel()
			// It has no database: a fault comes before anything is written or sent.
			s, w, ctx := startAlone(t)
			w.broken = call
			_, err := s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "alice@" + startOther})
			require.ErrorIs(t, err, errStartDown)
			assert.NotContains(t, err.Error(), "alice")
		})
	}
}

func TestSubject(t *testing.T) {
	t.Parallel()
	const work = "alice@" + startWork
	email := func(st identity.Start) identity.Start {
		st.Way = identity.WayEmailCode
		return st
	}
	tests := map[string]struct {
		st        identity.Start
		signedOut bool
		change    func(w *startWorld)
		// What follows is what is expected: the own identifier, the value, and what the prover reads it from.
		own, value, typed string
		invited           bool
		controlled        bool
		code              connect.Code
		reason            refusal.Reason
	}{
		"an own identifier": {
			st: email(identity.Start{IdentifierID: "work"}), own: "work", value: work, typed: work, controlled: true,
		},
		"somebody else's id": {
			st: email(identity.Start{IdentifierID: "theirs"}), code: connect.CodeNotFound, reason: refusal.ProofIdentifierUnknown,
		},
		"an own identifier this session may not know": {
			st: email(identity.Start{IdentifierID: "work"}), change: func(w *startWorld) { w.hidden["work"] = true },
			code: connect.CodeNotFound, reason: refusal.ProofIdentifierUnknown,
		},
		"an id with nobody signed in": {
			st: email(identity.Start{IdentifierID: "work"}), signedOut: true, code: connect.CodeNotFound, reason: refusal.ProofIdentifierUnknown,
		},
		"an identifier of another kind": {
			st: email(identity.Start{IdentifierID: "phone"}), code: connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid,
		},
		"the caller's address typed": {
			st: email(identity.Start{Address: " Alice@Acme.example "}), own: "work", value: work, typed: "Alice@Acme.example", controlled: true,
		},
		"an alias of it": {
			st: email(identity.Start{Address: "alice+news@" + startWork}), own: "work", value: work, typed: "alice+news@" + startWork, controlled: true,
		},
		"an address of nobody's": {
			st: email(identity.Start{Address: "bob@" + startOther}), value: "bob@" + startOther, typed: "bob@" + startOther,
		},
		"what is no address": {
			st: email(identity.Start{Address: "bob"}), code: connect.CodeInvalidArgument, reason: refusal.IdentifierInvalid,
		},
		"nothing typed": {
			st: email(identity.Start{Address: "  "}), code: connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid,
		},
		"a number with spaces": {
			st:  identity.Start{Way: identity.WayPhoneCode, Address: "+1 555 010 0123"},
			own: "phone", value: startPhone, typed: "+1 555 010 0123",
		},
		"an attached phone": {
			st:  identity.Start{Way: identity.WayPhoneCode, IdentifierID: "attached"},
			own: "attached", value: "+15550100199", typed: "+15550100199",
		},
		"an attached phone typed": {
			st:  identity.Start{Way: identity.WayPhoneCode, Address: "+15550100199"},
			own: "attached", value: "+15550100199", typed: "+15550100199",
		},
		"a password by username": {
			st:  identity.Start{Way: identity.WayPassword, Address: "Alice"},
			own: "username", value: "alice", typed: "Alice",
		},
		"a password by number": {
			st: identity.Start{Way: identity.WayPassword, Address: startPhone}, own: "phone", value: startPhone, typed: startPhone,
		},
		"a password by a picked username": {
			st: identity.Start{Way: identity.WayPassword, IdentifierID: "username"}, own: "username", value: "alice", typed: "alice",
		},
		"a password alone in a session": {
			st: identity.Start{Way: identity.WayPassword},
		},
		"a password alone with nobody signed in": {
			st: identity.Start{Way: identity.WayPassword}, signedOut: true, code: connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid,
		},
		"a passkey has no name": {
			st: identity.Start{Way: identity.WayPasskey, Address: work},
		},
		"a provider gets the address as a hint": {
			st: identity.Start{Way: identity.WayProvider, Provider: "google", Address: work}, typed: work, controlled: true,
		},
		"a provider without a hint": {
			st: identity.Start{Way: identity.WayProvider, Provider: "google"},
		},
		"a provider by the picked account there": {
			st:  identity.Start{Way: identity.WayProvider, Provider: "google", IdentifierID: "google"},
			own: "google", controlled: true,
		},
		"an invitation": {
			st: email(identity.Start{Address: "bob@" + startOther, InvitationToken: "token"}), invited: true,
			change: func(w *startWorld) { w.invitations = startInvited("token", "Bob@"+startOther) },
			value:  "bob@" + startOther, typed: "bob@" + startOther,
		},
		"an invitation for another address": {
			st:     email(identity.Start{Address: "bob@" + startOther, InvitationToken: "token"}),
			change: func(w *startWorld) { w.invitations = startInvited("token", "carol@"+startOther) },
			code:   connect.CodeNotFound, reason: refusal.InvitationNotFound,
		},
		"an invitation used, or none": {
			st:   email(identity.Start{Address: "bob@" + startOther, InvitationToken: "token"}),
			code: connect.CodeNotFound, reason: refusal.InvitationNotFound,
		},
		"an invitation with a passkey takes any": {
			st:     identity.Start{Way: identity.WayPasskey, InvitationToken: "token"},
			change: func(w *startWorld) { w.invitations = startInvited("token", "carol@"+startOther) }, invited: true,
		},
		"a digest with the address typed": {
			st:     email(identity.Start{IdentifierID: "digest", Address: "dave@" + startOther}),
			change: startKeepsDigests, own: "digest", value: "dave@" + startOther, typed: "dave@" + startOther,
		},
		"a digest found by the address alone": {
			st:     email(identity.Start{Address: "dave@" + startOther}),
			change: startKeepsDigests, own: "digest", value: "dave@" + startOther, typed: "dave@" + startOther,
		},
		"a digest without the address": {
			st:     email(identity.Start{IdentifierID: "digest"}),
			change: startKeepsDigests, code: connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid,
		},
		"a digest with another address": {
			st:     email(identity.Start{IdentifierID: "digest", Address: "erin@" + startOther}),
			change: startKeepsDigests, code: connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid,
		},
		"a password for a digest": {
			st:     identity.Start{Way: identity.WayPassword, IdentifierID: "digest"},
			change: startKeepsDigests, own: "digest", value: startDigest(1, "dave@"+startOther),
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			if !tt.signedOut {
				ctx = startAs(ctx)
			}
			w.own["person"] = []identity.Identifier{
				startOwn("work", identity.KindEmail, work), startOwn("phone", identity.KindPhone, startPhone),
				startOwn("username", identity.KindUsername, "alice"),
				{ID: "google", UserID: "person", Kind: identity.KindProvider, Source: "google", Value: "1234", Domain: startWork},
			}
			w.own["somebody"] = []identity.Identifier{startOwn("theirs", identity.KindEmail, "bob@"+startOther)}
			w.attached = []identity.AttachedLogin{{ID: "attached", UserID: "person", Kind: identity.KindPhone, Value: "+15550100199"}}
			w.controller = &identity.Controller{TenantID: startTenant, Domain: startWork}
			if tt.change != nil {
				tt.change(w)
			}
			tt.st.Use = identity.ProofSession

			ab, err := s.subject(ctx, tt.st)
			if tt.reason != "" {
				startRefused(t, err, tt.code, tt.reason)
				return
			}
			require.NoError(t, err)
			own := ""
			if ab.own != nil {
				own = ab.own.ID
			}
			assert.Equal(t, tt.own, own, "the own identifier")
			assert.Equal(t, tt.value, ab.name.Value)
			assert.Equal(t, tt.typed, ab.typed)
			assert.Equal(t, "person", ab.userID)
			assert.Equal(t, tt.invited, ab.invitation != nil, "an invitation")
			assert.Equal(t, tt.controlled, ab.controller != nil, "a company on the domain")
			if w.digests && ab.typed != "" {
				assert.Equal(t, startDigest(2, tt.value), ab.kept.Value, "it is kept under the newest key")
				assert.Equal(t, startDigest(1, tt.value), ab.oldest.Value, "and held under the oldest")
			} else {
				assert.Equal(t, ab.name, ab.kept)
			}
		})
	}
}

// startKeepsDigests gives the caller an address that is kept only as a digest, under the key from before.
func startKeepsDigests(w *startWorld) {
	w.digests = true
	w.own["person"] = append(w.own["person"], identity.Identifier{
		ID: "digest", UserID: "person", Kind: identity.KindEmail, Value: startDigest(1, "dave@"+startOther), Domain: startOther,
		ValueKeyVersion: 1, State: identity.IdentifierActive,
	})
}

func TestSubjectBeforeASignIn(t *testing.T) {
	t.Parallel()
	s, w, ctx := startAlone(t)
	w.own["person"] = []identity.Identifier{startOwn("work", identity.KindEmail, "alice@"+startWork)}

	t.Run("a typed name says nothing of whose it is", func(t *testing.T) {
		ab, err := s.subject(startAs(ctx), identity.Start{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "alice@" + startWork,
		})
		require.NoError(t, err)
		assert.Empty(t, ab.userID)
		assert.Nil(t, ab.own)
	})
	t.Run("a picked one is the caller's", func(t *testing.T) {
		ab, err := s.subject(startAs(ctx), identity.Start{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, IdentifierID: "work",
		})
		require.NoError(t, err)
		assert.Equal(t, "person", ab.userID)
		require.NotNil(t, ab.own)
	})
	t.Run("a password alone is the caller's", func(t *testing.T) {
		ab, err := s.subject(startAs(ctx), identity.Start{Use: identity.ProofSignIn, Way: identity.WayPassword})
		require.NoError(t, err)
		assert.Equal(t, "person", ab.userID)
	})
}

func TestSubjectOfAFurtherStep(t *testing.T) {
	t.Parallel()
	s, w, ctx := startService(t)
	w.own["other"] = []identity.Identifier{startOwn("others", identity.KindEmail, "bob@"+startOther)}
	w.holders["bob@"+startOther] = identity.Identifier{ID: "others", UserID: "other", Kind: identity.KindEmail, Value: "bob@" + startOther}
	provedCode := func(value string) func(*identity.ProofAttempt) {
		return func(a *identity.ProofAttempt) {
			a.Way, a.UserID, a.Kind, a.Value = identity.WayEmailCode, "", identity.KindEmail, value
			challenge, err := json.Marshal(kept{Proven: &keptProof{Names: []identity.Name{{Kind: identity.KindEmail, Value: value, Domain: startOther}}}})
			require.NoError(t, err)
			a.Challenge = challenge
		}
	}
	forOneCall := func(a *identity.ProofAttempt) {
		a.Use, a.UserID, a.SID = identity.ProofOneCall, "person", "session"
	}

	tests := []struct {
		name  string
		first []func(*identity.ProofAttempt)
		st    identity.Start
		want  string
	}{
		{
			name: "whom the password was of", first: []func(*identity.ProofAttempt){func(a *identity.ProofAttempt) { a.UserID = "other" }},
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayAuthenticator}, want: "other",
		},
		{
			name: "whom the code turned out to be of", first: []func(*identity.ProofAttempt){provedCode("bob@" + startOther), func(a *identity.ProofAttempt) { a.UserID = "other" }},
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayPassword}, want: "other",
		},
		{
			name: "who holds the address that was proved", first: []func(*identity.ProofAttempt){provedCode("bob@" + startOther)},
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayPassword}, want: "other",
		},
		{
			name: "nobody holds it", first: []func(*identity.ProofAttempt){provedCode("carol@" + startOther)},
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayPasskey},
		},
		{
			name: "the other account of a merge", first: []func(*identity.ProofAttempt){provedCode("bob@" + startOther), forOneCall},
			st: identity.Start{Use: identity.ProofOneCall, Way: identity.WayPassword}, want: "other",
		},
		{
			name: "the caller, where nobody holds what was proved", first: []func(*identity.ProofAttempt){provedCode("carol@" + startOther), forOneCall},
			st: identity.Start{Use: identity.ProofOneCall, Way: identity.WayPassword}, want: "person",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.st.AfterProofID = startProved(ctx, t, s, tt.first...)
			ab, err := s.subject(startAs(ctx), tt.st)
			require.NoError(t, err)
			assert.Equal(t, tt.want, ab.userID)
			require.NotNil(t, ab.after)
			assert.Equal(t, tt.st.AfterProofID, ab.after.attempt.ID)
		})
	}

	t.Run("an address of the account of the first step", func(t *testing.T) {
		first := startProved(ctx, t, s, func(a *identity.ProofAttempt) { a.UserID = "other" })
		st := identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, AfterProofID: first}
		typed := st
		typed.Address = "bob@" + startOther
		ab, err := s.subject(ctx, typed)
		require.NoError(t, err)
		require.NotNil(t, ab.own, "whoever types it knows it")

		// An id of it was told to nobody but its holder, in a session of theirs.
		st.IdentifierID = "others"
		for who, ctx := range map[string]context.Context{"nobody": ctx, "somebody else": startAs(ctx)} {
			_, err = s.subject(ctx, st)
			no := startRefused(t, err, connect.CodeNotFound, refusal.ProofIdentifierUnknown)
			assert.NotContains(t, no.Say, "bob", who)
		}
	})
}

func TestEarlier(t *testing.T) {
	t.Parallel()
	s, _, ctx := startService(t)
	ctx = startAs(ctx)
	inSession := func(a *identity.ProofAttempt) { a.Use, a.SID = identity.ProofSession, "session" }
	second := startProved(ctx, t, s, func(a *identity.ProofAttempt) { a.AfterAttemptID = startProved(ctx, t, s) })

	tests := map[string]struct {
		id   string
		use  string
		good bool
	}{
		"good":            {id: startProved(ctx, t, s), use: identity.ProofSignIn, good: true},
		"in this session": {id: startProved(ctx, t, s, inSession), use: identity.ProofSession, good: true},
		"a third step":    {id: second, use: identity.ProofSignIn, good: true},
		"a fourth step": {
			id: startProved(ctx, t, s, func(a *identity.ProofAttempt) { a.AfterAttemptID = second }), use: identity.ProofSignIn,
		},
		"after one that is gone": {
			id: startProved(ctx, t, s, func(a *identity.ProofAttempt) { a.AfterAttemptID = "gone" }), use: identity.ProofSignIn,
		},
		"open":    {id: startProved(ctx, t, s, func(a *identity.ProofAttempt) { a.ProvedAtMs = 0 }), use: identity.ProofSignIn},
		"used":    {id: startProved(ctx, t, s, func(a *identity.ProofAttempt) { a.UsedAtMs = startNow - 1 }), use: identity.ProofSignIn},
		"expired": {id: startProved(ctx, t, s, func(a *identity.ProofAttempt) { a.ExpiresAtMs = startNow }), use: identity.ProofSignIn},
		"another use": {
			id: startProved(ctx, t, s), use: identity.ProofSession,
		},
		"another session": {
			id: startProved(ctx, t, s, inSession, func(a *identity.ProofAttempt) { a.SID = "another" }), use: identity.ProofSession,
		},
		"of no session": {
			id: startProved(ctx, t, s, inSession, func(a *identity.ProofAttempt) { a.SID = "" }), use: identity.ProofSession,
		},
		"unknown": {id: "unknown", use: identity.ProofSignIn},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			before, err := s.earlier(ctx, tt.id, tt.use)
			if !tt.good {
				no := startRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound)
				assert.Equal(t, refused(refusal.ProofNotFound).Error(), no.Say, "each is refused in the same words")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.id, before.attempt.ID)
			assert.Equal(t, identity.WayPassword, before.proven.Way)
			assert.Equal(t, "person", before.proven.UserID)
		})
	}
}

func TestMayStart(t *testing.T) {
	t.Parallel()
	kind := func(kind string) func(*identity.Caller) {
		return func(c *identity.Caller) { c.Claims.Kind = kind }
	}
	foreign := about{name: identity.Name{Kind: identity.KindEmail, Value: "bob@" + startOther}}
	own := foreign
	own.own = &identity.Identifier{ID: "own"}
	invited := foreign
	invited.invitation = &identity.TenantInvitation{ID: "invitation"}

	tests := map[string]struct {
		caller []func(*identity.Caller)
		held   bool
		use    string
		way    string
		ab     about
		code   connect.Code
		reason refusal.Reason
	}{
		"a person signs in":                  {use: identity.ProofSignIn, way: identity.WayEmailCode, ab: foreign},
		"a person in their session":          {use: identity.ProofSession, way: identity.WayEmailCode, ab: own},
		"a person for one call":              {use: identity.ProofOneCall, way: identity.WayEmailCode, ab: foreign},
		"a person for one call, own address": {use: identity.ProofOneCall, way: identity.WayEmailCode, ab: own},
		"a non-human signs in": {
			caller: []func(*identity.Caller){kind(identity.ClaimNonHuman)}, use: identity.ProofSignIn, way: identity.WayPasskey,
			code: connect.CodePermissionDenied, reason: refusal.NonHumanIdentitySignIn,
		},
		"a non-human for one call": {
			caller: []func(*identity.Caller){kind(identity.ClaimNonHuman)}, use: identity.ProofOneCall, way: identity.WayPasskey,
			code: connect.CodePermissionDenied, reason: refusal.NonHumanIdentitySignIn,
		},
		"an anonymous account gets its first name": {
			caller: []func(*identity.Caller){kind(identity.ClaimAnonymous)}, use: identity.ProofOneCall, way: identity.WayEmailCode, ab: foreign,
		},
		"an anonymous account in its session": {
			caller: []func(*identity.Caller){kind(identity.ClaimAnonymous)}, use: identity.ProofSession, way: identity.WayPasskey,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofAnonymousFirst,
		},
		"an anonymous account signs in": {
			caller: []func(*identity.Caller){kind(identity.ClaimAnonymous)}, use: identity.ProofSignIn, way: identity.WayPasskey,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofAnonymousFirst,
		},
		"a child proves an address": {
			caller: []func(*identity.Caller){kind(identity.ClaimChild)}, use: identity.ProofSession, way: identity.WayEmailCode, ab: own,
		},
		"a child proves a phone": {
			caller: []func(*identity.Caller){kind(identity.ClaimChild)}, use: identity.ProofOneCall, way: identity.WayPhoneCode,
			code: connect.CodePermissionDenied, reason: refusal.ProofPhoneOfChild,
		},
		"a held session proves an address": {
			held: true, use: identity.ProofSession, way: identity.WayEmailCode, ab: own,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofSessionHeld,
		},
		"a held session for one call": {
			held: true, use: identity.ProofOneCall, way: identity.WayProvider,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofSessionHeld,
		},
		"a held session with its password":    {held: true, use: identity.ProofSession, way: identity.WayPassword},
		"a held session with its passkey":     {held: true, use: identity.ProofSession, way: identity.WayPasskey},
		"a held session with its second step": {held: true, use: identity.ProofSession, way: identity.WayAuthenticator},
		"a held session signs in anew":        {held: true, use: identity.ProofSignIn, way: identity.WayEmailCode, ab: foreign},
		"a foreign address in a session of the account": {
			use: identity.ProofSession, way: identity.WayEmailCode, ab: foreign,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofNotYours,
		},
		"a foreign address in a session of companies only": {
			caller: []func(*identity.Caller){startOpensCompaniesOnly}, use: identity.ProofSession, way: identity.WayEmailCode, ab: foreign,
		},
		"an invitation in a session": {use: identity.ProofSession, way: identity.WayEmailCode, ab: invited},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			w.held = tt.held
			err := s.mayStart(startAs(ctx, tt.caller...), identity.Start{Use: tt.use, Way: tt.way}, tt.ab)
			if tt.reason == "" {
				require.NoError(t, err)
				return
			}
			startRefused(t, err, tt.code, tt.reason)
		})
	}

	t.Run("whether it is held cannot be read", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startAlone(t)
		w.broken = "Reach.Held"
		err := s.mayStart(startAs(ctx), identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode}, own)
		require.ErrorIs(t, err, errStartDown)
	})
}

func TestMayUse(t *testing.T) {
	t.Parallel()
	byGoogle := identity.TenantRule{AddressWays: []string{identity.WayProvider}, AddressProviders: []string{"google"}}
	bySignIn := identity.TenantRule{AddressWays: []string{identity.WayCompany}}
	own := identity.Identifier{ID: "recovery", Use: identity.ForRecovery}
	tests := map[string]struct {
		rule   *identity.TenantRule
		public bool
		use    string
		st     identity.Start
		domain string
		change func(ab *about)
		reason refusal.Reason
		until  []identity.Need
	}{
		"a code where only a provider is taken": {
			rule: &byGoogle, st: identity.Start{Way: identity.WayEmailCode}, domain: startWork,
			reason: refusal.ProofWayNotTaken, until: []identity.Need{{Way: identity.WayProvider, Source: "google"}},
		},
		"the provider taken": {
			rule: &byGoogle, st: identity.Start{Way: identity.WayProvider, Provider: "google"}, domain: startWork,
		},
		"another provider": {
			rule: &byGoogle, st: identity.Start{Way: identity.WayProvider, Provider: "apple"}, domain: startWork,
			reason: refusal.ProofWayNotTaken, until: []identity.Need{{Way: identity.WayProvider, Source: "google"}},
		},
		"the company's own sign-in": {
			rule: &bySignIn, st: identity.Start{Way: identity.WayCompany, ConnectionID: "on"}, domain: startWork,
		},
		"a draft of the company's own": {
			rule: &bySignIn, st: identity.Start{Way: identity.WayCompany, ConnectionID: "draft"}, domain: startWork,
		},
		"another company's sign-in": {
			rule: &bySignIn, st: identity.Start{Way: identity.WayCompany, ConnectionID: "theirs"}, domain: startWork,
			reason: refusal.ProofWayNotTaken, until: []identity.Need{{Way: identity.WayCompany, Source: "on"}},
		},
		"a password says nothing yet": {rule: &byGoogle, st: identity.Start{Way: identity.WayPassword}, domain: startWork},
		"a passkey is not asked":      {rule: &byGoogle, st: identity.Start{Way: identity.WayPasskey}, domain: startWork},
		"no controller":               {st: identity.Start{Way: identity.WayEmailCode}, domain: startOther},
		"a work address where only public mail is one's own": {
			public: true, st: identity.Start{Way: identity.WayEmailCode}, domain: startOther, reason: refusal.ProofAddressNotOwn,
		},
		"public mail where only that is one's own": {public: true, st: identity.Start{Way: identity.WayEmailCode}, domain: startPublic},
		"such a work address, invited": {
			public: true, st: identity.Start{Way: identity.WayEmailCode}, domain: startOther,
			change: func(ab *about) { ab.invitation = &identity.TenantInvitation{} },
		},
		"such a work address as a second step": {
			public: true, st: identity.Start{Way: identity.WayEmailCode}, domain: startOther, change: func(ab *about) { ab.after = &step{} },
		},
		"such a work address added to an account": {
			public: true, use: identity.ProofOneCall, st: identity.Start{Way: identity.WayEmailCode}, domain: startOther,
		},
		"such a work address on a company's domain": {
			public: true, rule: &identity.TenantRule{}, st: identity.Start{Way: identity.WayEmailCode}, domain: startWork,
		},
		"a recovery address on a company's domain": {
			rule: &byGoogle, use: identity.ProofSession, st: identity.Start{Way: identity.WayEmailCode}, domain: startWork,
			change: func(ab *about) { ab.own = &own },
			reason: refusal.ProofWayNotTaken, until: []identity.Need{{Way: identity.WayProvider, Source: "google"}},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			w.connections = []identity.SignInConnection{
				{ID: "draft", TenantID: startTenant, State: "draft"},
				{ID: "on", TenantID: startTenant, State: connectionOn},
				{ID: "theirs", TenantID: "tenant-beta", State: connectionOn},
			}
			if tt.public {
				ctx = startIn(ctx, func(ways *identity.ProjectWays) { ways.OwnAddresses = ownPublicMail })
			}
			ab := about{name: identity.Name{Kind: identity.KindEmail, Value: "alice@" + tt.domain, Domain: tt.domain}}
			if tt.rule != nil {
				ab.controller = &identity.Controller{TenantID: startTenant, Domain: tt.domain, Rule: *tt.rule}
			}
			if tt.change != nil {
				tt.change(&ab)
			}
			tt.st.Use = tt.use
			if tt.use == "" {
				tt.st.Use = identity.ProofSignIn
			}
			err := s.mayUse(ctx, tt.st, ab)
			if tt.reason == "" {
				require.NoError(t, err)
				return
			}
			no := startRefused(t, err, connect.CodeFailedPrecondition, tt.reason)
			if tt.until == nil {
				assert.Empty(t, no.Missing)
				return
			}
			assert.Equal(t, identity.Missing{tt.until}, no.Missing)
		})
	}
}

// An address on one of the product's own domains is a company's that has the name. Where none has it, nobody proves it.
func TestMayUseOnTheProductsDomains(t *testing.T) {
	t.Parallel()
	s, _, ctx := startAlone(t)
	ctx = startIn(ctx, func(ways *identity.ProjectWays) { ways.MailDomains = []string{"post.example"} })
	may := func(domain, way string, change func(ab *about)) error {
		ab := about{name: identity.Name{Kind: identity.KindEmail, Value: "alice@" + domain, Domain: domain}}
		change(&ab)
		return s.mayUse(ctx, identity.Start{Way: way, Provider: "google", Use: identity.ProofSignIn}, ab)
	}
	alone := func(*about) {}
	for _, domain := range []string{"post.example", "acme.post.example"} {
		for _, way := range []string{identity.WayEmailCode, identity.WayProvider} {
			startRefused(t, may(domain, way, alone), connect.CodePermissionDenied, refusal.DomainOfTheProduct)
			startRefused(t, may(domain, way, func(ab *about) { ab.after = &step{} }), connect.CodePermissionDenied, refusal.DomainOfTheProduct)
		}
	}
	require.NoError(t, may("mypost.example", identity.WayEmailCode, alone))
	require.NoError(t, may("acme.post.example", identity.WayEmailCode, func(ab *about) {
		ab.controller = &identity.Controller{TenantID: startTenant, Domain: "acme.post.example"}
	}), "the company that has the name says how it is proved")
}

func TestArrives(t *testing.T) {
	t.Parallel()
	const until = startNow + 3_600_000
	foreign := about{name: identity.Name{Kind: identity.KindEmail, Value: "bob@" + startOther, Address: "bob@" + startOther}}
	tests := map[string]struct {
		st     identity.Start
		until  int64
		noMail bool
		noName bool
		code   connect.Code
		reason refusal.Reason
		calls  []string
	}{
		"fine": {
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode}, calls: []string{"Relay.Sends", "Relay.Unreachable"},
		},
		"bounced": {
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode}, until: until,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofAddressUnreachable, calls: []string{"Relay.Sends", "Relay.Unreachable"},
		},
		"bounced and typed for one call": {
			st: identity.Start{Use: identity.ProofOneCall, Way: identity.WayEmailCode}, until: until,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofAddressUnreachable, calls: []string{"Relay.Sends", "Relay.Unreachable"},
		},
		"bounced and the pause is over": {
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode}, until: startNow, calls: []string{"Relay.Sends", "Relay.Unreachable"},
		},
		"bounced, and foreign to a session of companies only": {
			st: identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode}, until: until,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofAddressUnreachable, calls: []string{"Relay.Sends", "Relay.Unreachable"},
		},
		"no mail set up": {
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode}, noMail: true,
			code: connect.CodeUnavailable, reason: refusal.ProofMailNotSetUp, calls: []string{"Relay.Sends"},
		},
		"no mail set up, for a foreign address in a session": {
			st: identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode}, noMail: true,
			code: connect.CodeUnavailable, reason: refusal.ProofMailNotSetUp, calls: []string{"Relay.Sends"},
		},
		"a phone is not asked": {
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayPhoneCode}, until: until, noMail: true,
		},
		"a project with no name": {
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode}, noName: true, noMail: true,
			code: connect.CodeFailedPrecondition, reason: refusal.LookNameMissing,
		},
		"a phone, in a project with no name": {
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayPhoneCode}, noName: true,
			code: connect.CodeFailedPrecondition, reason: refusal.LookNameMissing,
		},
		"a passkey, in a project with no name": {
			st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayPasskey}, noName: true,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			w.noMail = tt.noMail
			if tt.until > 0 {
				w.bounced[foreign.name.Address] = tt.until
			}
			if tt.noName {
				unnamed := identity.ProjectOf(ctx)
				unnamed.Look.Name = ""
				ctx = identity.WithProject(ctx, unnamed)
			}
			err := s.arrives(startAs(ctx, startOpensCompaniesOnly), tt.st, foreign)
			assert.Equal(t, tt.calls, w.said())
			if tt.reason == "" {
				require.NoError(t, err)
				return
			}
			no := startRefused(t, err, tt.code, tt.reason)
			if tt.reason != refusal.ProofAddressUnreachable {
				return
			}
			detail, ok := no.Detail.(*identitypb.AddressUnreachableDetails)
			require.True(t, ok)
			assert.Equal(t, tt.until, detail.GetTryAgainAt().AsTime().UnixMilli())
			assert.NotContains(t, no.Say, "bob")
		})
	}
}

func TestSilent(t *testing.T) {
	t.Parallel()
	const value = "alice@" + startOther
	reads := []string{
		"Accounts.Holder", "Names.User", "Attached.Accounts", "Invitations.Waits", "Waiting.Waits", "Invitations.Brings",
		"Access.SignIn", "Access.SignUp",
	}
	noCode := func(w *startWorld) { w.limits.CodeSignUp = false }
	held := func(change func(u *identity.User)) func(*startWorld) {
		return func(w *startWorld) {
			u := identity.User{ID: "person", Status: identity.StatusActive}
			change(&u)
			w.holders[value] = identity.Identifier{ID: "own", UserID: "person", Kind: identity.KindEmail, Value: value}
			w.users["person"] = u
		}
	}
	as := func(*identity.User) {}
	tests := map[string]struct {
		way    string
		change func(w *startWorld)
		ab     about
		want   string
		closed bool
	}{
		"nobody holds it":       {},
		"held":                  {change: held(as)},
		"held and locked":       {change: held(func(u *identity.User) { u.LockedUntil = startNow + 1 })},
		"held where nobody new": {change: func(w *startWorld) { held(as)(w); w.noSignUp[value] = true }, closed: true},
		"kept out":              {change: func(w *startWorld) { held(as)(w); w.keptOut[value] = true }, want: silentKeptOut},
		"a non-human's":         {change: held(func(u *identity.User) { u.Kind = identity.UserKindNonHuman }), want: silentNonHuman},
		"made by a company and not set up": {
			change: held(func(u *identity.User) { u.ManagedByTenantID, u.Status = startTenant, identity.StatusInvited }),
		},
		"made by a company and set up": {change: held(func(u *identity.User) { u.ManagedByTenantID = startTenant })},
		"no sign-up":                   {change: func(w *startWorld) { w.noSignUp[value] = true }, want: silentNoSignUp, closed: true},
		"no sign-up, but a company brings them": {
			change: func(w *startWorld) { w.noSignUp[value], w.brings[value] = true, true },
		},
		"no sign-up, and an invitation waits that brings nobody here": {
			change: func(w *startWorld) { w.noSignUp[value], w.waiting[value] = true, true }, want: silentNoSignUp, closed: true,
		},
		"no sign-up, but a directory's joiner waits": {
			change: func(w *startWorld) { w.noSignUp[value], w.joining[value] = true, true },
		},
		"no sign-up, but it was invited by a token": {
			change: func(w *startWorld) { w.noSignUp[value] = true }, ab: about{invitation: &identity.TenantInvitation{}},
		},
		"no sign-up, but it is attached": {
			change: func(w *startWorld) {
				w.noSignUp[value] = true
				w.attached = []identity.AttachedLogin{{ID: "attached", UserID: "made", Kind: identity.KindEmail, Value: value}}
			},
			closed: true,
		},
		"no sign-up by a code":           {change: noCode, want: silentNoSignUp, closed: true},
		"no sign-up by a code, but held": {change: func(w *startWorld) { held(as)(w); noCode(w) }, closed: true},
		"no sign-up by a code, but an invitation waits": {
			change: func(w *startWorld) { noCode(w); w.waiting[value] = true },
		},
		"no sign-up by a code, but a directory's joiner waits": {
			change: func(w *startWorld) { noCode(w); w.joining[value] = true },
		},
		"no sign-up by a code, and only the domain of the address brings them": {
			change: func(w *startWorld) { noCode(w); w.brings[value] = true }, want: silentNoSignUp, closed: true,
		},
		"no sign-up by a code, but it was invited by a token": {change: noCode, ab: about{invitation: &identity.TenantInvitation{}}},
		"no sign-up by a code, but it is attached": {
			change: func(w *startWorld) {
				noCode(w)
				w.attached = []identity.AttachedLogin{{ID: "attached", UserID: "made", Kind: identity.KindEmail, Value: value}}
			},
			closed: true,
		},
		"no sign-up by a code, for one by a passkey": {change: noCode, ab: about{signsUp: true}},
		"kept for nobody": {ab: about{keeper: startTenant}, want: silentShared},
		"kept for nobody, and no sign-up by a code": {change: noCode, ab: about{keeper: startTenant}, want: silentShared, closed: true},
		"no sign-up by a code, for a phone":         {way: identity.WayPhoneCode, change: noCode},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			if tt.change != nil {
				tt.change(w)
			}
			if tt.way == "" {
				tt.way = identity.WayEmailCode
			}
			tt.ab.name = identity.Name{Kind: identity.KindEmail, Value: value, Address: value, Domain: startOther}
			tt.ab.kept = tt.ab.name
			why, closed, err := s.silent(ctx, identity.Start{Use: identity.ProofSignIn, Way: tt.way}, tt.ab, w.limits)
			require.NoError(t, err)
			assert.Equal(t, tt.want, why)
			assert.Equal(t, tt.closed, closed, "what somebody unknown gets")
			assert.Equal(t, reads, w.said(), "every read is made each time, in one order")
		})
	}

	for name, tt := range map[string]struct {
		st     identity.Start
		ab     about
		want   string
		closed bool
	}{
		"a foreign name in a session": {
			st: identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode}, want: silentNotTheirs, closed: true,
		},
		"an own name in a session": {
			st: identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode}, ab: about{own: &identity.Identifier{}}, closed: true,
		},
		"an invited name in a session": {
			st: identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode}, ab: about{invitation: &identity.TenantInvitation{}}, closed: true,
		},
		"a foreign name for one call": {st: identity.Start{Use: identity.ProofOneCall, Way: identity.WayPhoneCode}},
		"a name kept for nobody, in a session that opens companies only": {
			st: identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode},
			ab: about{keeper: startTenant, invitation: &identity.TenantInvitation{}}, want: silentShared, closed: true,
		},
		"a foreign name kept for nobody, in such a session": {
			st: identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode}, ab: about{keeper: startTenant},
			want: silentNotTheirs, closed: true,
		},
		"a name kept for nobody, for one call": {
			st: identity.Start{Use: identity.ProofOneCall, Way: identity.WayEmailCode}, ab: about{keeper: startTenant}, want: silentShared,
		},
		"a provider is never silent":    {st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayProvider}},
		"a company is never silent":     {st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayCompany}},
		"a password is not sent at all": {st: identity.Start{Use: identity.ProofSignIn, Way: identity.WayPassword}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			tt.ab.name = identity.Name{Kind: identity.KindEmail, Value: value}
			for _, session := range []func(*identity.Caller){startOpensCompaniesOnly, startPicksACompany} {
				why, closed, err := s.silent(startAs(ctx, session), tt.st, tt.ab, w.limits)
				require.NoError(t, err)
				assert.Equal(t, tt.want, why)
				assert.Equal(t, tt.closed, closed, "what a name that is not theirs gets")
				assert.Empty(t, w.said())
			}
		})
	}
}

// startInserted writes a proof as StartProof does, and returns what ask and decoy are given.
func startInserted(ctx context.Context, t *testing.T, s *Service, st identity.Start) (identity.ProofAttempt, identity.Start, about) {
	t.Helper()
	ab, err := s.subject(ctx, st)
	require.NoError(t, err)
	st.UserID, st.Address = ab.userID, ab.typed
	a := attemptOf(ctx, st, ab, s.now())
	require.NoError(t, s.Attempts.Insert(ctx, a))
	return a, st, ab
}

func TestAsk(t *testing.T) {
	t.Parallel()
	st := identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "alice@" + startOther}

	t.Run("sent, and only the digest of the code is kept", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startService(t)
		w.invitations = startInvited("token", "alice@"+startOther)
		w.onAsk = func(context.Context, identity.ProofAttempt, identity.Start) error {
			w.nowMs.Add(25)
			return nil
		}
		invited := st
		invited.InvitationToken = "token"
		a, given, ab := startInserted(ctx, t, s, invited)
		asked, err := s.ask(ctx, a, given, ab, w.limits)
		require.NoError(t, err)
		require.NotNil(t, asked.Sent)
		assert.Equal(t, startNow+w.limits.EmailAgainMs, asked.Sent.SendAgainAtMs)
		assert.EqualValues(t, 25, s.pace.pick(a.ProjectID, a.Way), "how long it took is remembered")

		row := startRow(ctx, t, s, a.ID)
		digest := sha256.Sum256([]byte(startCode))
		assert.Equal(t, digest[:], row.SecretSHA256)
		assert.JSONEq(t, `{"invitation_id":"invitation","asked":{"of":"email_code"},"domain":"`+startOther+`"}`, string(row.Challenge))
		whole, err := json.Marshal(row)
		require.NoError(t, err)
		assert.NotContains(t, string(whole), startCode)
	})

	t.Run("the relay is down, and the next start is not held back", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startService(t)
		var id string
		down := identity.Refuse(connect.CodeUnavailable, refusal.ProofMailNotSetUp, "Try again.")
		w.onAsk = func(_ context.Context, a identity.ProofAttempt, _ identity.Start) error {
			id = a.ID
			return down
		}
		_, err := s.StartProof(ctx, st)
		require.ErrorIs(t, err, down)
		row, err := s.Attempts.Get(ctx, identity.ProjectOf(ctx).ID, id)
		require.NoError(t, err)
		assert.Nil(t, row)
		assert.Empty(t, w.logs.FilterMessage("proof_started").All())

		w.onAsk = nil
		_, err = s.StartProof(ctx, st)
		require.NoError(t, err)
	})

	t.Run("a proof that cannot be forgotten is logged, and the first error told", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startService(t)
		w.onAsk = func(context.Context, identity.ProofAttempt, identity.Start) error { return errStartDown }
		a, given, ab := startInserted(ctx, t, s, st)
		// The store works for no project, so here it cannot delete.
		_, err := s.ask(identity.WithProject(ctx, identity.Project{}), a, given, ab, w.limits)
		require.ErrorIs(t, err, errStartDown)
		lines := w.logs.FilterMessage("proof_not_forgotten").All()
		require.Len(t, lines, 1)
		assert.Equal(t, a.ID, lines[0].ContextMap()["attempt_id"])
	})

	t.Run("voided while the code was on its way", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startService(t)
		w.onAsk = func(ctx context.Context, a identity.ProofAttempt, _ identity.Start) error {
			ended, err := s.Attempts.Void(ctx, a.ProjectID, []identity.Name{{Kind: a.Kind, Value: a.Value, Source: a.Source}}, s.now())
			assert.Equal(t, 1, ended)
			return err
		}
		_, err := s.StartProof(ctx, st)
		startRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound)
	})

	t.Run("a way that sends nothing teaches no pace", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startService(t)
		w.onAsk = func(context.Context, identity.ProofAttempt, identity.Start) error {
			w.nowMs.Add(25)
			return nil
		}
		_, err := s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayPasskey})
		require.NoError(t, err)
		assert.False(t, s.pace.knows(identity.ProjectOf(ctx).ID, identity.WayPasskey))
	})
}

// Whoever was answered after the relay was asked has waited already. The time of a send on top would tell them from others.
func TestNoSecondWaitAfterTheRelay(t *testing.T) {
	t.Parallel()
	type answers = func(context.Context, identity.ProofAttempt, identity.Start, about, Limits) (identity.Asked, error)
	for name, of := range map[string]func(s *Service) answers{
		"a code the relay did not take":  func(s *Service) answers { return s.ask },
		"the word that it is for nobody": func(s *Service) answers { return s.sayShared },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startService(t)
			w.onAsk = func(context.Context, identity.ProofAttempt, identity.Start) error {
				return identity.Refuse(connect.CodeUnavailable, refusal.ProofMailNotSetUp, "Try again.")
			}
			a, st, ab := startInserted(ctx, t, s, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "alice@" + startOther})
			ab.closed, ab.keeper = true, startTenant
			s.pace.saw(a.ProjectID, a.Way, time.Hour.Milliseconds())
			soon, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			asked, err := of(s)(soon, a, st, ab, w.limits)
			require.NoError(t, err)
			assert.NotNil(t, asked.Sent)
		})
	}
}

func TestDecoyLooksLikeAsk(t *testing.T) {
	t.Parallel()
	for name, st := range map[string]identity.Start{
		"email": {Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "alice@" + startOther},
		"phone": {Use: identity.ProofSignIn, Way: identity.WayPhoneCode, Address: startPhone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startService(t)
			a, given, ab := startInserted(ctx, t, s, st)
			sent, err := s.ask(ctx, a, given, ab, w.limits)
			require.NoError(t, err)
			b, given, ab := startInserted(ctx, t, s, st)
			w.said()
			made, err := s.decoy(ctx, b, given, ab, w.limits)
			require.NoError(t, err)
			assert.Equal(t, []string{"Codes.Would"}, w.said(), "nothing was sent")

			assert.Len(t, made.Attempt.SecretSHA256, len(sent.Attempt.SecretSHA256))
			assert.NotEqual(t, sent.Attempt.SecretSHA256, made.Attempt.SecretSHA256)
			assert.Equal(t, startShape(sent), startShape(made), "every field of the answer")

			for tries, code := range []string{startCode, "000000"} {
				_, err := s.FinishProof(ctx, Finish{ProofID: b.ID, Answer: identity.Answer{Code: code}})
				no := startRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
				assert.Equal(t, refused(refusal.ProofAnswerWrong).Error(), no.Say)
				assert.EqualValues(t, tries+1, startRow(ctx, t, s, b.ID).WrongAnswers)
			}
		})
	}

	t.Run("what a real send would refuse is refused, and holds nobody back", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startService(t)
		st := identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "alice@" + startOther}
		w.noSignUp["alice@"+startOther] = true
		w.broken = "Codes.Would"
		_, err := s.StartProof(ctx, st)
		require.ErrorIs(t, err, errStartDown)

		w.broken = ""
		_, err = s.StartProof(ctx, st)
		require.NoError(t, err)
	})
}

// startShape is an answer without what is different for every proof: its id, its secret and what the answer must match.
func startShape(asked identity.Asked) identity.Asked {
	asked.Attempt.ID = ""
	asked.Attempt.SecretSHA256 = nil
	asked.Attempt.Challenge = nil
	return asked
}
