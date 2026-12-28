package connect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/assurance"
)

const (
	proofCallsCode       = "482913"
	proofCallsPassword   = "correct horse battery 7"
	proofCallsCredential = `{"id":"YQ"}`
	proofCallsAssurance  = "a person is there"
	proofCallsState      = "the state of a redirect"
	proofCallsAccess     = "an access token"
	proofCallsRefresh    = "a refresh token"
	proofCallsReturnTo   = "https://example.com/welcome"
)

// proofCallsWorld is what the other parts answer while a test proves something, and what they were given. Nothing in it
// is locked, as a test makes its calls one after the other.
type proofCallsWorld struct {
	log  *zap.Logger
	logs *observer.ObservedLogs

	// holders go by the value of the name, and users by the account.
	holders map[string]identity.Identifier
	users   map[string]identity.User
	// passwords, and answers for the ways of a second step, go by the account too.
	passwords map[string]string
	answers   map[string][]string
	// sessions say whose each is, keys for which account a new passkey was asked, and approvals who was asked for what.
	sessions  map[string]string
	keys      map[string]string
	approvals map[string]string

	attached    []identity.AttachedLogin
	controller  *identity.Controller
	connections []identity.SignInConnection
	// invited goes by the value of a name, and bounced by the address.
	invited map[string]bool
	bounced map[string]int64
	limits  proof.Limits

	made     []identity.NewAccount
	born     []*int64
	returned []string
	told     []string
	device   string
}

// person makes an account that holds an address, and returns its id.
func (w *proofCallsWorld) person(address string) string {
	id := identity.NewID()
	w.users[id] = identity.User{ID: id, Name: "Alice", Status: identity.StatusActive, Kind: identity.UserKindHuman}
	_, domain, _ := strings.Cut(address, "@")
	w.give(id, []identity.Name{{Kind: identity.KindEmail, Value: address, Address: address, Domain: domain}}, identity.IdentifierActive)
	return id
}

// give gives an account names.
func (w *proofCallsWorld) give(userID string, names []identity.Name, state string) {
	user := w.users[userID]
	for i, n := range names {
		held := identity.Identifier{
			ID: identity.NewID(), UserID: userID, Kind: n.Kind, Value: n.Value, Source: n.Source, Address: n.Address, Domain: n.Domain,
			Use: identity.ForSignIn, State: state, IsMain: i == 0,
		}
		if state == identity.IdentifierActive {
			held.ProvedAtMs = 1
		}
		w.holders[n.Value] = held
		if n.Kind == identity.KindEmail {
			user.Email, user.EmailVerified = cmp.Or(n.Address, n.Value), state == identity.IdentifierActive
		}
	}
	w.users[userID] = user
}

// as is ctx for a call in a new session of an account.
func (w *proofCallsWorld) as(ctx context.Context, userID, kind string) context.Context {
	sid := identity.NewID()
	w.sessions[sid] = userID
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: sid, Claims: identity.Claims{Kind: kind, Opens: identity.OpensAccount},
	})
}

// visitor is ctx for a call of an account without a name.
func (w *proofCallsWorld) visitor(ctx context.Context) context.Context {
	id := identity.NewID()
	w.users[id] = identity.User{ID: id, Status: identity.StatusActive, Kind: identity.UserKindHuman, IsAnonymous: true}
	return w.as(ctx, id, identity.ClaimAnonymous)
}

func proofCallsIn(userID, sid string) identity.SignedIn {
	return identity.SignedIn{
		UserID: userID, SID: sid, AccessToken: proofCallsAccess, RefreshToken: proofCallsRefresh, ExpiresIn: 900, Opens: identity.OpensAccount,
	}
}

type proofCallsNames struct {
	proof.Names
	w *proofCallsWorld
}

func (proofCallsNames) Current(_ context.Context, n identity.Name) (identity.Name, error) {
	return n, nil
}

func (proofCallsNames) KeptForNobody(context.Context, identity.Name) (*identity.KeptAddress, error) {
	return nil, nil
}

func (proofCallsNames) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	n := identity.Name{Kind: kind, Value: strings.ToLower(strings.TrimSpace(typed))}
	switch kind {
	case identity.KindEmail:
		mailbox, domain, _ := strings.Cut(n.Value, "@")
		if mailbox == "" || domain == "" {
			return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "This is not an address.")
		}
		n.Address, n.Domain = n.Value, domain
	case identity.KindPhone:
		n.Value = strings.NewReplacer(" ", "", "-", "").Replace(n.Value)
		n.Address = n.Value
	}
	return n, nil
}

func (proofCallsNames) Kept(_ context.Context, n identity.Name) ([]identity.Name, error) {
	return []identity.Name{n}, nil
}

func (f proofCallsNames) Of(_ context.Context, userID string) ([]identity.Identifier, error) {
	var own []identity.Identifier
	for _, value := range slices.Sorted(maps.Keys(f.w.holders)) {
		if held := f.w.holders[value]; held.UserID == userID {
			own = append(own, held)
		}
	}
	return own, nil
}

func (f proofCallsNames) Answers(_ context.Context, userID string) ([]string, error) {
	return f.w.answers[userID], nil
}

func (proofCallsNames) Proved(context.Context, string, int64) error { return nil }
func (proofCallsNames) Right(context.Context, string) error         { return nil }
func (proofCallsNames) Wrong(context.Context, string) error         { return nil }

func (f proofCallsNames) User(_ context.Context, userID string) (*identity.User, error) {
	if user, ok := f.w.users[userID]; ok {
		return &user, nil
	}
	return nil, nil
}

func (f proofCallsNames) Lock(_ context.Context, userIDs ...string) ([]identity.User, error) {
	var locked []identity.User
	for _, id := range userIDs {
		if user, ok := f.w.users[id]; ok {
			locked = append(locked, user)
		}
	}
	return locked, nil
}

func (f proofCallsNames) Upgrade(_ context.Context, userID string, n identity.NewAccount) error {
	user := f.w.users[userID]
	user.IsAnonymous, user.Name = false, cmp.Or(n.Profile.Name, user.Name)
	f.w.users[userID] = user
	f.w.give(userID, n.Names, proofCallsStateOf(n))
	return nil
}

func proofCallsStateOf(n identity.NewAccount) string {
	if n.Unproved {
		return identity.IdentifierUnproved
	}
	return identity.IdentifierActive
}

type proofCallsPasswords struct{}

func (proofCallsPasswords) Fit(context.Context, string, identity.Name) error { return nil }
func (proofCallsPasswords) Hash(context.Context, string) (string, error)     { return "a digest", nil }

type proofCallsKeys struct{ w *proofCallsWorld }

func (f proofCallsKeys) BeginNew(_ context.Context, id, userID string, _ identity.Name) (string, error) {
	f.w.keys[id] = userID
	return `{"challenge":"YQ"}`, nil
}

func (f proofCallsKeys) CheckNew(_ context.Context, id, credentialJSON string, _ identity.Name, device string) (identity.Proven, error) {
	if credentialJSON != proofCallsCredential {
		return identity.Proven{}, proofCallsWrong()
	}
	f.w.device = device
	return identity.Proven{
		Way: identity.WayPasskey, UserID: f.w.keys[id], CredentialID: "a key", Spend: func(context.Context) error { return nil },
	}, nil
}

func (f proofCallsKeys) BeginBound(_ context.Context, userID, binding string) (optionsJSON, challengeID string, err error) {
	id := identity.NewID()
	f.w.approvals[id] = userID + " " + binding
	return `{"challenge":"YQ"}`, id, nil
}

func (f proofCallsKeys) CheckBound(_ context.Context, challengeID, credentialJSON, userID, binding string) (identity.Proven, error) {
	asked, ok := f.w.approvals[challengeID]
	switch {
	case !ok:
		return identity.Proven{}, identity.Refuse(connect.CodeNotFound, refusal.ProofNotFound, "There is no such challenge.")
	case asked != userID+" "+binding:
		return identity.Proven{}, identity.Refuse(connect.CodePermissionDenied, refusal.ProofNotYours, "This was asked for something else.")
	case credentialJSON != proofCallsCredential:
		return identity.Proven{}, proofCallsWrong()
	}
	return identity.Proven{Way: identity.WayPasskey, UserID: userID, Spend: func(context.Context) error {
		delete(f.w.approvals, challengeID)
		return nil
	}}, nil
}

func proofCallsWrong() error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.ProofAnswerWrong, "This is not right.")
}

type proofCallsAccounts struct {
	identity.Accounts
	w *proofCallsWorld
}

func (f proofCallsAccounts) Holder(_ context.Context, n identity.Name) (*identity.Identifier, error) {
	if held, ok := f.w.holders[n.Value]; ok && held.Kind == n.Kind {
		return &held, nil
	}
	return nil, nil
}

func (f proofCallsAccounts) Make(_ context.Context, n identity.NewAccount) (*identity.User, error) {
	f.w.made = append(f.w.made, n)
	id := cmp.Or(n.UserID, identity.NewID())
	f.w.users[id] = identity.User{
		ID: id, Name: n.Profile.Name, Status: identity.StatusActive, Kind: identity.UserKindHuman, IsAnonymous: n.Anonymous,
	}
	f.w.give(id, n.Names, proofCallsStateOf(n))
	user := f.w.users[id]
	return &user, nil
}

type proofCallsSessions struct {
	identity.Sessions
	w *proofCallsWorld
}

func (f proofCallsSessions) Open(_ context.Context, n identity.NewSession) (identity.SignedIn, error) {
	sid := identity.NewID()
	f.w.sessions[sid] = n.UserID
	in := proofCallsIn(n.UserID, sid)
	in.NewAccount, in.TenantID = n.NewAccount, n.TenantID
	return in, nil
}

func (f proofCallsSessions) Add(_ context.Context, _ string, _ []identity.SessionProof, tenantID string) (identity.Token, error) {
	return identity.Token{AccessToken: proofCallsAccess, ExpiresIn: 900, TenantID: tenantID, Opens: identity.OpensAccount}, nil
}

type proofCallsReach struct{ w *proofCallsWorld }

func (f proofCallsReach) Again(_ context.Context, sid string) (identity.SignedIn, error) {
	return proofCallsIn(f.w.sessions[sid], sid), nil
}

func (proofCallsReach) Would(context.Context, string, []identity.SessionProof, string) (own, company identity.Missing, heldBy string, err error) {
	return nil, nil, "", nil
}

func (proofCallsReach) Enters(context.Context, *identity.User) error { return nil }

func (proofCallsReach) Pretend(_ context.Context, u *identity.User) (identity.SignedIn, error) {
	in := proofCallsIn(u.ID, "a session that opens nothing")
	in.NewAccount = true
	return in, nil
}

func (proofCallsReach) Held(context.Context, string) (bool, error) { return false, nil }

func (f proofCallsReach) User(ctx context.Context, sid string) (*identity.User, error) {
	return proofCallsNames{w: f.w}.User(ctx, f.w.sessions[sid])
}

type proofCallsRules struct {
	identity.Rules
	w *proofCallsWorld
}

func (f proofCallsRules) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	if f.w.controller == nil || f.w.controller.Domain != domain {
		return nil, nil
	}
	return f.w.controller, nil
}

func (proofCallsRules) Of(context.Context, string) (identity.TenantRule, error) {
	return identity.TenantRule{}, nil
}

type proofCallsInvitations struct {
	identity.Invitations
	w *proofCallsWorld
}

func (f proofCallsInvitations) Waits(_ context.Context, n identity.Name) (bool, error) {
	return f.w.invited[n.Value], nil
}

func (f proofCallsInvitations) Brings(_ context.Context, n identity.Name) (bool, error) {
	return f.w.invited[n.Value], nil
}

type proofCallsConnections struct {
	identity.Connections
	w *proofCallsWorld
}

func (proofCallsConnections) For(context.Context, string) (*identity.SignInConnection, error) {
	return nil, nil
}

func (f proofCallsConnections) Of(_ context.Context, tenantID string) ([]identity.SignInConnection, error) {
	var of []identity.SignInConnection
	for _, connection := range f.w.connections {
		if connection.TenantID == tenantID {
			of = append(of, connection)
		}
	}
	return of, nil
}

type proofCallsAttached struct {
	identity.Attaching
	w *proofCallsWorld
}

func (f proofCallsAttached) Accounts(_ context.Context, _, kind, value string) ([]identity.AttachedLogin, error) {
	return f.that(func(login identity.AttachedLogin) bool { return login.Kind == kind && login.Value == value }), nil
}

func (f proofCallsAttached) Of(_ context.Context, userIDs ...string) ([]identity.AttachedLogin, error) {
	return f.that(func(login identity.AttachedLogin) bool { return slices.Contains(userIDs, login.UserID) }), nil
}

func (f proofCallsAttached) that(fits func(identity.AttachedLogin) bool) []identity.AttachedLogin {
	var logins []identity.AttachedLogin
	for _, login := range f.w.attached {
		if fits(login) {
			logins = append(logins, login)
		}
	}
	return logins
}

type proofCallsWaiting struct{ identity.Waiting }

func (proofCallsWaiting) Waits(context.Context, identity.Name) (bool, error) { return false, nil }

type proofCallsGuardians struct{ identity.Guardians }

func (proofCallsGuardians) HasGuardian(context.Context, string) (bool, error) { return false, nil }

type proofCallsLanguages struct{ identity.Languages }

func (proofCallsLanguages) Heard(context.Context, string, string) error { return nil }

// proofCallsOffers names a way after itself.
type proofCallsOffers struct{}

func (proofCallsOffers) Steps(_ context.Context, _ string, missing identity.Missing) ([]identity.Step, error) {
	steps := make([]identity.Step, len(missing))
	for i, needs := range missing {
		for _, need := range needs {
			steps[i] = append(steps[i], identity.Option{Need: need, Name: "with " + need.Way})
		}
	}
	return steps, nil
}

type proofCallsEvents struct{ identity.Events }

func (proofCallsEvents) Audit(context.Context, ...identity.AuditEvent) error { return nil }

type proofCallsTeller struct {
	identity.Teller
	w *proofCallsWorld
}

func (f proofCallsTeller) Now(_ context.Context, _ string, about identity.Told, _ map[string]string) (identity.Outgoing, error) {
	f.w.told = append(f.w.told, about.Typed)
	return identity.Outgoing{}, nil
}

type proofCallsLooks struct{ identity.Looks }

func (proofCallsLooks) Shown(_ context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
	shown := make(map[string]identity.ShownTenant, len(tenantIDs))
	for _, id := range tenantIDs {
		shown[id] = identity.ShownTenant{TenantID: id, Name: "Company " + id, LogoURL: "https://example.com/" + id + ".png"}
	}
	return shown, nil
}

type proofCallsRelay struct{ w *proofCallsWorld }

func (f proofCallsRelay) Unreachable(_ context.Context, address string) (int64, error) {
	return f.w.bounced[address], nil
}

func (proofCallsRelay) Sends(context.Context) (bool, error) { return true, nil }

type proofCallsPublicMail struct{}

func (proofCallsPublicMail) IsPublicEmailDomain(string) bool { return false }

// proofCallsProviders is a project with a client at Google alone.
type proofCallsProviders struct{}

func (proofCallsProviders) Clients(context.Context) (map[string]string, error) {
	return map[string]string{"google": "project"}, nil
}

type proofCallsCodes struct{}

func (proofCallsCodes) Would(_ context.Context, st identity.Start, _ identity.Name) (identity.CodeSent, error) {
	return proofCallsSent(st), nil
}

func proofCallsSent(st identity.Start) identity.CodeSent {
	return identity.CodeSent{Shown: st.Address, Digits: 6, From: "Acme"}
}

type proofCallsVerifier struct{ w *proofCallsWorld }

func (proofCallsVerifier) Fits(context.Context, string) error { return nil }

func (f proofCallsVerifier) Verify(_ context.Context, _, _, returnTo string) error {
	f.w.returned = append(f.w.returned, returnTo)
	return nil
}

type proofCallsRule struct{}

func (proofCallsRule) SignIn(context.Context, identity.Name) error       { return nil }
func (proofCallsRule) SignUp(context.Context, identity.Name, bool) error { return nil }

type proofCallsPeople struct{ w *proofCallsWorld }

func (proofCallsPeople) Assured(_ context.Context, _, token string) error {
	if token != proofCallsAssurance {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProofOpensNothing, "Nobody said that a person is there.")
	}
	return nil
}

func (proofCallsPeople) Probe(context.Context) (func(), error) { return func() {}, nil }

func (proofCallsPeople) Market(_ context.Context, market string) (string, error) { return market, nil }

func (f proofCallsPeople) Age(_ context.Context, bornMs *int64, _ string) (bool, error) {
	f.w.born = append(f.w.born, bornMs)
	return false, nil
}

// proofCallsProver begins and checks proofs of one way as the real ones do, with one code for everybody.
type proofCallsProver struct {
	way string
	w   *proofCallsWorld
}

func (p proofCallsProver) Way() string { return p.way }

func (p proofCallsProver) Ask(_ context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	challenge, err := json.Marshal(map[string]string{"user": st.UserID})
	if err != nil {
		return identity.Asked{}, err
	}
	a.Challenge = challenge
	asked := identity.Asked{Attempt: a}
	switch p.way {
	case identity.WayEmailCode, identity.WayPhoneCode:
		sent := proofCallsSent(st)
		asked.Attempt.SecretSHA256, asked.Sent = proofCallsDigest(proofCallsCode), &sent
	case identity.WayPasskey:
		asked.PasskeyOptionsJSON = `{"challenge":"YQ"}`
	case identity.WayProvider, identity.WayCompany:
		if st.RedirectURI == "" {
			asked.NativeNonce = "a nonce"
			break
		}
		asked.Attempt.SecretSHA256, asked.RedirectURL = proofCallsDigest(proofCallsState), "https://sign-in.example/"+p.way
	}
	return asked, nil
}

func (p proofCallsProver) Check(_ context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	switch p.way {
	case identity.WayEmailCode, identity.WayPhoneCode:
		if !proofCallsMatches(a, answer.Code) {
			return identity.Proven{}, proofCallsWrong()
		}
		_, domain, _ := strings.Cut(a.Value, "@")
		return identity.Proven{Way: p.way, Names: []identity.Name{{Kind: a.Kind, Value: a.Value, Address: a.Value, Domain: domain}}}, nil
	case identity.WayProvider:
		if answer.Redirect == nil || !proofCallsMatches(a, answer.Redirect.State) {
			return identity.Proven{}, proofCallsWrong()
		}
		return identity.Proven{Way: p.way, Source: a.Source, Names: []identity.Name{{
			Kind: identity.KindProvider, Value: "their number at " + a.Source, Source: a.Source,
		}}}, nil
	case identity.WayPassword:
		held, ok := p.w.holders[a.Value]
		if !ok || p.w.passwords[held.UserID] != answer.Password {
			return identity.Proven{}, proofCallsWrong()
		}
		return identity.Proven{Way: p.way, UserID: held.UserID}, nil
	default:
		var asked map[string]string
		if err := json.Unmarshal(a.Challenge, &asked); err != nil {
			return identity.Proven{}, err
		}
		if answer.Code != proofCallsCode {
			return identity.Proven{}, proofCallsWrong()
		}
		return identity.Proven{Way: p.way, UserID: asked["user"]}, nil
	}
}

func proofCallsDigest(secret string) []byte {
	digest := sha256.Sum256([]byte(secret))
	return digest[:]
}

func proofCallsMatches(a identity.ProofAttempt, secret string) bool {
	return subtle.ConstantTimeCompare(a.SecretSHA256, proofCallsDigest(secret)) == 1
}

// proofCallsWays are the settings of a project that lets people do everything.
func proofCallsWays() identity.ProjectWays {
	return identity.ProjectWays{
		Allowed: []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
			identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
		},
		CompanySignIn: true,
		OwnAddresses:  "any",
		Times:         identity.Times{ProofSeconds: 600, OneCallSeconds: 900, ReplaySeconds: 60, ProofKeptSeconds: 3600},
	}
}

// newProofCalls returns the calls over the real service and its table, in a project of its own, with everything else
// the world's. Whatever a test does, no secret and no name may be in the log when it ends.
func newProofCalls(t *testing.T) (proofCalls, *proofCallsWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	core, logs := observer.New(zap.DebugLevel)
	w := &proofCallsWorld{
		log:       zap.New(core),
		logs:      logs,
		holders:   map[string]identity.Identifier{},
		users:     map[string]identity.User{},
		passwords: map[string]string{},
		answers:   map[string][]string{},
		sessions:  map[string]string{},
		keys:      map[string]string{},
		approvals: map[string]string{},
		invited:   map[string]bool{},
		bounced:   map[string]int64{},
		limits: proof.Limits{
			CodeTries: 5, PhoneCodeTries: 5, NameTries: 10, WindowMs: time.Hour.Milliseconds(),
			EmailAgainMs: time.Minute.Milliseconds(), PhoneAgainMs: 2 * time.Minute.Milliseconds(),
			RecoveryAddresses: true, PasswordSignUp: true, UsernameSignUp: true, PasskeySignUp: true, CodeSignUp: true, Anonymous: true,
		},
	}
	ways := proofCallsWays()
	provers := make([]identity.Prover, len(ways.Allowed))
	for i, way := range ways.Allowed {
		provers[i] = proofCallsProver{way: way, w: w}
	}
	service := proof.New(proof.Deps{
		Log: w.log, DB: db, Attempts: store.NewProofAttempts(db), Provers: provers,
		Accounts: proofCallsAccounts{w: w}, Names: proofCallsNames{w: w}, Passwords: proofCallsPasswords{}, Keys: proofCallsKeys{w: w},
		Sessions: proofCallsSessions{w: w}, Reach: proofCallsReach{w: w}, Rules: proofCallsRules{w: w},
		Invitations: proofCallsInvitations{w: w}, Connections: proofCallsConnections{w: w}, Attached: proofCallsAttached{w: w},
		Waiting: proofCallsWaiting{}, Guardians: proofCallsGuardians{}, Offers: proofCallsOffers{}, Looks: proofCallsLooks{},
		Events: proofCallsEvents{}, Teller: proofCallsTeller{w: w}, Languages: proofCallsLanguages{}, Relay: proofCallsRelay{w: w},
		PublicMail: proofCallsPublicMail{}, Providers: proofCallsProviders{}, Codes: proofCallsCodes{}, Verifier: proofCallsVerifier{w: w}, Access: proofCallsRule{},
		Later:  func(ctx context.Context, do func(context.Context)) bool { do(ctx); return true },
		People: proofCallsPeople{w: w}, Limits: func(context.Context) (proof.Limits, error) { return w.limits, nil },
	})
	t.Cleanup(func() { proofCallsSaidNothing(t, w) })
	return proofCalls{proof: service}, w, identity.WithProject(ctx, identity.Project{
		ID: identity.ProjectOf(ctx).ID, Look: identity.ProjectLook{Name: "Example"}, Ways: ways,
	})
}

// proofCallsSaidNothing checks that no secret of the tests is in the log, no address, and no other name anybody holds.
func proofCallsSaidNothing(t *testing.T, w *proofCallsWorld) {
	t.Helper()
	secrets := slices.Concat(slices.Sorted(maps.Keys(w.holders)), []string{
		proofCallsCode, proofCallsPassword, proofCallsCredential, proofCallsAssurance, proofCallsState, proofCallsAccess, proofCallsRefresh,
	})
	for _, login := range w.attached {
		secrets = append(secrets, login.Value)
	}
	for _, line := range w.logs.All() {
		said := line.Message + " " + fmt.Sprint(line.ContextMap())
		assert.NotContains(t, said, "@")
		for _, secret := range secrets {
			assert.NotContains(t, said, secret)
		}
	}
}

// proofCallsAssured is a request of an app that says a person is there.
func proofCallsAssured[T any](m *T) *connect.Request[T] {
	req := connect.NewRequest(m)
	req.Header().Set(assurance.HeaderName, proofCallsAssurance)
	return req
}

// proofCallsRefused checks that an error is a refusal which names nobody, and returns it.
func proofCallsRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	assert.Equal(t, reason, no.Reason)
	assert.Equal(t, code, no.Code)
	assert.NotContains(t, err.Error(), "@")
	return *no
}

// proofCallsUnstored checks that nothing on the way may keep an answer.
func proofCallsUnstored[T any](t *testing.T, res *connect.Response[T]) {
	t.Helper()
	assert.Equal(t, "no-store", res.Header().Get("Cache-Control"))
}

// proofCallsSet lists the fields a message has something in.
func proofCallsSet(m proto.Message) []protoreflect.Name {
	var set []protoreflect.Name
	m.ProtoReflect().Range(func(field protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		set = append(set, field.Name())
		return true
	})
	slices.Sort(set)
	return set
}

// proofCallsMail asks for a code by mail.
func proofCallsMail(use identitypb.ProofUse, address string) *identitypb.StartProofRequest {
	return &identitypb.StartProofRequest{Use: use, Way: identitypb.Way_WAY_EMAIL_CODE, Address: address}
}

// proofCallsAnswer answers a proof with a code.
func proofCallsAnswer(proofID, code string) *identitypb.FinishProofRequest {
	return &identitypb.FinishProofRequest{ProofId: proofID, Answer: &identitypb.FinishProofRequest_Code{Code: code}}
}

// proofCallsBegun begins a proof, and returns its id.
func proofCallsBegun(ctx context.Context, t *testing.T, calls proofCalls, m *identitypb.StartProofRequest) string {
	t.Helper()
	asked, err := calls.StartProof(ctx, proofCallsAssured(m))
	require.NoError(t, err)
	require.NotEmpty(t, asked.Msg.GetProofId())
	return asked.Msg.GetProofId()
}

func proofCallsFinished(ctx context.Context, t *testing.T, calls proofCalls, m *identitypb.FinishProofRequest) *identitypb.FinishProofResponse {
	t.Helper()
	res, err := calls.FinishProof(ctx, proofCallsAssured(m))
	require.NoError(t, err)
	proofCallsUnstored(t, res)
	return res.Msg
}

// proofCallsOpened checks that a proof opened a session of an account.
func proofCallsOpened(t *testing.T, w *proofCallsWorld, userID string, answer *identitypb.FinishProofResponse) {
	t.Helper()
	in := answer.GetSignedIn()
	require.NotNil(t, in, "%v", answer)
	assert.Equal(t, proofCallsAccess, in.GetAccessToken())
	assert.Equal(t, proofCallsRefresh, in.GetRefreshToken())
	assert.Equal(t, userID, in.GetUser().GetId())
	assert.Empty(t, answer.GetProofId(), "the proof is used")
	assert.Contains(t, slices.Collect(maps.Values(w.sessions)), userID)
}

func TestFindWaysCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newProofCalls(t)
	w.person("alice@beta.example")
	w.connections = []identity.SignInConnection{{ID: "connection", TenantID: "tenant-acme", State: "on"}}
	find := func(t *testing.T, m *identitypb.FindWaysRequest) *identitypb.FindWaysResponse {
		t.Helper()
		found, err := calls.FindWays(ctx, connect.NewRequest(m))
		require.NoError(t, err)
		return found.Msg
	}

	held := find(t, &identitypb.FindWaysRequest{Address: "alice@beta.example"})
	ways := make([]identitypb.Way, len(held.GetOptions()))
	for i, option := range held.GetOptions() {
		ways[i] = option.GetWay()
		assert.NotEmpty(t, option.GetName())
	}
	assert.Equal(t, []identitypb.Way{
		identitypb.Way_WAY_EMAIL_CODE, identitypb.Way_WAY_PASSWORD, identitypb.Way_WAY_PASSKEY, identitypb.Way_WAY_PROVIDER,
	}, ways, "in the project's order")
	assert.Equal(t, "google", held.GetOptions()[3].GetProvider(), "each provider by its name")
	callsSame(t, held, find(t, &identitypb.FindWaysRequest{Address: "bob@beta.example"}))

	callsSame(t, &identitypb.FindWaysResponse{Options: []*identitypb.WayOption{{
		Way: identitypb.Way_WAY_COMPANY, Name: "with company", ConnectionId: "connection",
	}}}, find(t, &identitypb.FindWaysRequest{TenantId: "tenant-acme"}))

	_, err := calls.FindWays(ctx, connect.NewRequest(&identitypb.FindWaysRequest{Address: "alice@"}))
	proofCallsRefused(t, err, connect.CodeInvalidArgument, refusal.IdentifierInvalid)
}

func TestStartProofCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newProofCalls(t)
	signIn := identitypb.ProofUse_PROOF_USE_SIGN_IN
	for _, tt := range []struct {
		name string
		in   *identitypb.StartProofRequest
		want *identitypb.StartProofResponse
	}{
		{
			"a code", proofCallsMail(signIn, "alice@beta.example"),
			&identitypb.StartProofResponse{Ask: &identitypb.StartProofResponse_CodeSent{
				CodeSent: &identitypb.CodeSent{Shown: "alice@beta.example", Digits: 6, From: "Acme"},
			}},
		},
		{
			"a passkey", &identitypb.StartProofRequest{Use: signIn, Way: identitypb.Way_WAY_PASSKEY},
			&identitypb.StartProofResponse{Ask: &identitypb.StartProofResponse_PasskeyOptionsJson{PasskeyOptionsJson: `{"challenge":"YQ"}`}},
		},
		{
			"a provider's page",
			&identitypb.StartProofRequest{Use: signIn, Way: identitypb.Way_WAY_PROVIDER, Provider: "google", RedirectUri: "https://example.com/back"},
			&identitypb.StartProofResponse{Ask: &identitypb.StartProofResponse_RedirectUrl{RedirectUrl: "https://sign-in.example/provider"}},
		},
		{
			"a provider's own kit", &identitypb.StartProofRequest{Use: signIn, Way: identitypb.Way_WAY_PROVIDER, Provider: "google"},
			&identitypb.StartProofResponse{Ask: &identitypb.StartProofResponse_NativeNonce{NativeNonce: "a nonce"}},
		},
		{
			"a password", &identitypb.StartProofRequest{Use: signIn, Way: identitypb.Way_WAY_PASSWORD, Address: "bob@beta.example"},
			&identitypb.StartProofResponse{},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res, err := calls.StartProof(ctx, proofCallsAssured(tt.in))
			require.NoError(t, err)
			proofCallsUnstored(t, res)
			assert.NotEmpty(t, res.Msg.GetProofId())
			assert.NotNil(t, res.Msg.GetExpiresAt())
			if sent := res.Msg.GetCodeSent(); sent != nil {
				assert.NotNil(t, sent.GetSendAgainAt())
				sent.SendAgainAt = nil
			}
			res.Msg.ProofId, res.Msg.ExpiresAt = "", nil
			callsSame(t, tt.want, res.Msg)
		})
	}

	// Whether somebody holds the name makes no difference, and nothing is sent.
	for name, in := range map[string]*identitypb.StartProofRequest{
		"a code without the app's word that a person is there":     proofCallsMail(signIn, "carol@beta.example"),
		"a password without the app's word that a person is there": {Use: signIn, Way: identitypb.Way_WAY_PASSWORD, Address: "carol@beta.example"},
	} {
		t.Run(name, func(t *testing.T) {
			before := len(w.told)
			_, err := calls.StartProof(ctx, connect.NewRequest(in))
			proofCallsRefused(t, err, connect.CodePermissionDenied, refusal.ProofOpensNothing)
			_, err = calls.FinishProof(ctx, connect.NewRequest(&identitypb.FinishProofRequest{
				Start: in, Answer: &identitypb.FinishProofRequest_Password{Password: proofCallsPassword},
			}))
			proofCallsRefused(t, err, connect.CodePermissionDenied, refusal.ProofOpensNothing)
			assert.Len(t, w.told, before)
		})
	}

	for name, in := range map[string]*identitypb.StartProofRequest{
		"a way nobody knows": {Use: signIn, Way: 99, Address: "alice@beta.example"},
		"a use nobody knows": {Use: 99, Way: identitypb.Way_WAY_PASSKEY},
		"nothing":            {},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := calls.StartProof(ctx, connect.NewRequest(in))
			proofCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
		})
	}
}

func TestFinishProofCall(t *testing.T) {
	t.Parallel()
	signIn := identitypb.ProofUse_PROOF_USE_SIGN_IN

	t.Run("a new person is signed in", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		id := proofCallsBegun(ctx, t, calls, proofCallsMail(signIn, "alice@beta.example"))
		answer := proofCallsFinished(ctx, t, calls, proofCallsAnswer(id, proofCallsCode))
		proofCallsOpened(t, w, w.holders["alice@beta.example"].UserID, answer)
		assert.True(t, answer.GetSignedIn().GetNewAccount())
		assert.Equal(t, "alice@beta.example", answer.GetSignedIn().GetUser().GetEmail())
	})

	t.Run("one more step is asked for", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		alice := w.person("alice@beta.example")
		w.passwords[alice] = proofCallsPassword
		w.answers[alice] = []string{identity.WayAuthenticator, identity.WayRecoveryCode}
		first := proofCallsFinished(ctx, t, calls, &identitypb.FinishProofRequest{
			Start:  &identitypb.StartProofRequest{Use: signIn, Way: identitypb.Way_WAY_PASSWORD, Address: "alice@beta.example"},
			Answer: &identitypb.FinishProofRequest_Password{Password: proofCallsPassword},
		})
		require.NotEmpty(t, first.GetProofId(), "the next step names this one")
		var ways []identitypb.Way
		for _, option := range first.GetNext().GetAnyOf() {
			ways = append(ways, option.GetWay())
		}
		assert.ElementsMatch(t, []identitypb.Way{identitypb.Way_WAY_AUTHENTICATOR, identitypb.Way_WAY_RECOVERY_CODE}, ways)

		second := proofCallsBegun(ctx, t, calls, &identitypb.StartProofRequest{
			Use: signIn, Way: identitypb.Way_WAY_AUTHENTICATOR, AfterProofId: first.GetProofId(),
		})
		proofCallsOpened(t, w, alice, proofCallsFinished(ctx, t, calls, proofCallsAnswer(second, proofCallsCode)))
	})

	t.Run("it is proved for one call", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		ctx = w.as(ctx, w.person("alice@beta.example"), identity.ClaimPerson)
		id := proofCallsBegun(ctx, t, calls, proofCallsMail(identitypb.ProofUse_PROOF_USE_ONE_CALL, "carol@beta.example"))
		answer := proofCallsFinished(ctx, t, calls, proofCallsAnswer(id, proofCallsCode))
		require.NotNil(t, answer.GetProved(), "%v", answer)
		assert.NotNil(t, answer.GetProved().GetUseBefore())
		assert.Empty(t, answer.GetProved().GetAccessToken())
		assert.Equal(t, id, answer.GetProofId(), "the call it is for names it")
	})

	t.Run("it is proved for the session", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		ctx = w.as(ctx, w.person("alice@beta.example"), identity.ClaimPerson)
		id := proofCallsBegun(ctx, t, calls, proofCallsMail(identitypb.ProofUse_PROOF_USE_SESSION, "alice@beta.example"))
		answer := proofCallsFinished(ctx, t, calls, proofCallsAnswer(id, proofCallsCode))
		require.NotNil(t, answer.GetProved(), "%v", answer)
		assert.Equal(t, proofCallsAccess, answer.GetProved().GetAccessToken())
		assert.EqualValues(t, 900, answer.GetProved().GetExpiresIn())
	})

	t.Run("nobody holds it, and an account is made when asked for", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		w.invited["carol@beta.example"] = true
		id := proofCallsBegun(ctx, t, calls, proofCallsMail(signIn, "carol@beta.example"))
		answer := proofCallsFinished(ctx, t, calls, proofCallsAnswer(id, proofCallsCode))
		require.NotNil(t, answer.GetUnheld(), "%v", answer)
		assert.True(t, answer.GetUnheld().GetInvited())
		assert.NotNil(t, answer.GetUnheld().GetUseBefore())
		assert.Equal(t, id, answer.GetProofId())
		assert.Empty(t, w.made)

		answer = proofCallsFinished(ctx, t, calls, &identitypb.FinishProofRequest{ProofId: id, MakeAccount: true})
		proofCallsOpened(t, w, w.holders["carol@beta.example"].UserID, answer)
	})

	t.Run("it opens more than one account", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		for _, company := range []string{"beta", "acme"} {
			user := identity.User{ID: "alice-at-" + company, Name: "Alice", Status: identity.StatusActive, Kind: identity.UserKindHuman, ManagedByTenantID: company}
			w.users[user.ID] = user
			w.attached = append(w.attached, identity.AttachedLogin{
				ID: "login-" + company, TenantID: company, UserID: user.ID, Kind: identity.KindPhone, Value: "+15550100123",
			})
		}
		id := proofCallsBegun(ctx, t, calls, &identitypb.StartProofRequest{Use: signIn, Way: identitypb.Way_WAY_PHONE_CODE, Address: "+1 555 010 0123"})
		answer := proofCallsFinished(ctx, t, calls, proofCallsAnswer(id, proofCallsCode))
		require.Len(t, answer.GetPick().GetAccounts(), 2, "%v", answer)
		callsSame(t, &identitypb.AccountChoice{
			UserId: "alice-at-acme", Name: "Alice", TenantId: "acme", TenantName: "Company acme", LogoUrl: "https://example.com/acme.png",
		}, answer.GetPick().GetAccounts()[0])
		assert.Equal(t, "alice-at-beta", answer.GetPick().GetAccounts()[1].GetUserId())
		assert.Equal(t, id, answer.GetProofId())

		answer = proofCallsFinished(ctx, t, calls, &identitypb.FinishProofRequest{ProofId: id, PickUserId: "alice-at-beta"})
		proofCallsOpened(t, w, "alice-at-beta", answer)
	})

	t.Run("a refusal keeps its code", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		w.person("alice@beta.example")
		id := proofCallsBegun(ctx, t, calls, proofCallsMail(signIn, "alice@beta.example"))
		_, err := calls.FinishProof(ctx, connect.NewRequest(proofCallsAnswer(id, "000000")))
		proofCallsRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		_, err = calls.FinishProof(ctx, connect.NewRequest(proofCallsAnswer("nobody knows it", proofCallsCode)))
		var no *identity.Refusal
		require.ErrorAs(t, err, &no)
		_, err = calls.FinishProof(ctx, connect.NewRequest(&identitypb.FinishProofRequest{}))
		proofCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
		assert.Empty(t, w.sessions)
	})
}

func TestPasswordSignupCall(t *testing.T) {
	t.Parallel()
	request := func(address string) *identitypb.PasswordSignupRequest {
		born := int64(946_684_800_000)
		return &identitypb.PasswordSignupRequest{
			Email: address, Password: proofCallsPassword, DateOfBirthUnixMs: &born, Market: "a market", ReturnTo: proofCallsReturnTo,
		}
	}

	t.Run("with a session", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		in := request("Alice@Beta.example")
		in.RecoveryEmail = "alice@example.com"
		res, err := calls.PasswordSignup(ctx, proofCallsAssured(in))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		assert.Equal(t, "alice@beta.example", res.Msg.GetUser().GetEmail())
		assert.Equal(t, w.holders["alice@beta.example"].UserID, res.Msg.GetUser().GetId())
		assert.Equal(t, proofCallsAccess, res.Msg.GetAccessToken())
		assert.Equal(t, proofCallsRefresh, res.Msg.GetRefreshToken())
		assert.EqualValues(t, 900, res.Msg.GetExpiresIn())

		require.Len(t, w.made, 1)
		assert.Equal(t, "a market", w.made[0].Market)
		assert.Equal(t, "a digest", w.made[0].PasswordHash)
		require.NotNil(t, w.made[0].Recovery)
		assert.Equal(t, "alice@example.com", w.made[0].Recovery.Value)
		assert.Equal(t, []*int64{in.DateOfBirthUnixMs}, w.born)
		assert.Equal(t, []string{proofCallsReturnTo}, w.returned)
	})

	t.Run("without one, where the address is proved first", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		w.limits.ProvedAddress = true
		res, err := calls.PasswordSignup(ctx, proofCallsAssured(request("alice@beta.example")))
		require.NoError(t, err)
		assert.Equal(t, []protoreflect.Name{"user"}, proofCallsSet(res.Msg))
		assert.Empty(t, w.sessions)
	})

	t.Run("an address somebody holds is answered like a new one", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		alice := w.person("alice@beta.example")
		free, err := calls.PasswordSignup(ctx, proofCallsAssured(request("bob@beta.example")))
		require.NoError(t, err)
		held, err := calls.PasswordSignup(ctx, proofCallsAssured(request("alice@beta.example")))
		require.NoError(t, err)

		assert.Equal(t, proofCallsSet(free.Msg), proofCallsSet(held.Msg))
		assert.Equal(t, proofCallsSet(free.Msg.GetUser()), proofCallsSet(held.Msg.GetUser()))
		assert.NotEqual(t, alice, held.Msg.GetUser().GetId())
		assert.Len(t, w.made, 1)
		assert.Equal(t, []string{"alice@beta.example"}, w.told, "its holder hears of it, and nobody else")
	})

	t.Run("two dates of birth that differ", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		in := request("alice@beta.example")
		in.DateOfBirthMs = 1
		_, err := calls.PasswordSignup(ctx, proofCallsAssured(in))
		proofCallsRefused(t, err, connect.CodeInvalidArgument, refusal.DateOfBirthInvalid)
		assert.Empty(t, w.made)
	})

	t.Run("nobody said that a person is there", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		_, err := calls.PasswordSignup(ctx, connect.NewRequest(request("alice@beta.example")))
		proofCallsRefused(t, err, connect.CodePermissionDenied, refusal.ProofOpensNothing)
		assert.Empty(t, w.made)
	})
}

func TestUsernameSignupCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newProofCalls(t)
	request := func() *identitypb.UsernameSignupRequest {
		return &identitypb.UsernameSignupRequest{
			Username: "alice.smith", Name: "Alice Smith", Password: proofCallsPassword, Market: "a market", DateOfBirthMs: 946_684_800_000,
		}
	}

	res, err := calls.UsernameSignup(ctx, proofCallsAssured(request()))
	require.NoError(t, err)
	proofCallsUnstored(t, res)
	assert.Equal(t, w.holders["alice.smith"].UserID, res.Msg.GetUser().GetId())
	assert.Equal(t, "Alice Smith", res.Msg.GetUser().GetName())
	assert.Equal(t, proofCallsAccess, res.Msg.GetAccessToken())
	assert.Equal(t, proofCallsRefresh, res.Msg.GetRefreshToken())
	assert.EqualValues(t, 900, res.Msg.GetExpiresIn())
	require.Len(t, w.made, 1)
	assert.Equal(t, "a market", w.made[0].Market)
	require.NotNil(t, w.born[0])
	assert.Equal(t, int64(946_684_800_000), *w.born[0], "the older field is read as well")

	_, err = calls.UsernameSignup(ctx, proofCallsAssured(request()))
	proofCallsRefused(t, err, connect.CodeAlreadyExists, refusal.SignUpUsernameTaken)

	differ := request()
	differ.DateOfBirthUnixMs = proto.Int64(1)
	_, err = calls.UsernameSignup(ctx, proofCallsAssured(differ))
	proofCallsRefused(t, err, connect.CodeInvalidArgument, refusal.DateOfBirthInvalid)

	_, err = calls.UsernameSignup(ctx, connect.NewRequest(request()))
	proofCallsRefused(t, err, connect.CodePermissionDenied, refusal.ProofOpensNothing)
	assert.Len(t, w.made, 1)
}

func TestBeginPasskeySignupCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newProofCalls(t)
	request := &identitypb.BeginPasskeySignupRequest{Email: "alice@beta.example", DeviceName: "A phone"}

	res, err := calls.BeginPasskeySignup(ctx, proofCallsAssured(request))
	require.NoError(t, err)
	proofCallsUnstored(t, res)
	assert.JSONEq(t, `{"challenge":"YQ"}`, res.Msg.GetOptionsJson())
	assert.NotEmpty(t, w.keys[res.Msg.GetChallengeId()], "the key is asked for the proof that is named")

	_, err = calls.BeginPasskeySignup(ctx, connect.NewRequest(request))
	proofCallsRefused(t, err, connect.CodePermissionDenied, refusal.ProofOpensNothing)
	assert.Len(t, w.keys, 1)
}

func TestCompletePasskeySignupCall(t *testing.T) {
	t.Parallel()
	begun := func(ctx context.Context, t *testing.T, calls proofCalls) *identitypb.CompletePasskeySignupRequest {
		t.Helper()
		res, err := calls.BeginPasskeySignup(ctx, proofCallsAssured(&identitypb.BeginPasskeySignupRequest{Email: "alice@beta.example"}))
		require.NoError(t, err)
		return &identitypb.CompletePasskeySignupRequest{
			ChallengeId: res.Msg.GetChallengeId(), CredentialJson: proofCallsCredential, Email: "alice@beta.example",
			DeviceName: "A phone", OtpCode: proofCallsCode,
		}
	}

	t.Run("an account is made", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		in := begun(ctx, t, calls)
		res, err := calls.CompletePasskeySignup(ctx, connect.NewRequest(in))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		assert.Equal(t, w.keys[in.GetChallengeId()], res.Msg.GetUser().GetId(), "the key is the account's")
		assert.Equal(t, "alice@beta.example", res.Msg.GetUser().GetEmail())
		assert.Equal(t, proofCallsAccess, res.Msg.GetAccessToken())
		assert.Equal(t, proofCallsRefresh, res.Msg.GetRefreshToken())
		assert.EqualValues(t, 900, res.Msg.GetExpiresIn())
		assert.Equal(t, "A phone", w.device)
	})

	t.Run("a wrong code, and then the right one", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		in := begun(ctx, t, calls)
		in.OtpCode = "000000"
		_, err := calls.CompletePasskeySignup(ctx, connect.NewRequest(in))
		proofCallsRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.Empty(t, w.made)
		in.OtpCode = proofCallsCode
		_, err = calls.CompletePasskeySignup(ctx, connect.NewRequest(in))
		require.NoError(t, err)
	})

	t.Run("somebody holds the address", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		w.person("alice@beta.example")
		in := begun(ctx, t, calls)
		_, err := calls.CompletePasskeySignup(ctx, connect.NewRequest(in))
		no := proofCallsRefused(t, err, connect.CodeAlreadyExists, refusal.ProofNameHeld)
		detail, ok := no.Detail.(*identitypb.IdentifierHeldDetails)
		require.True(t, ok, "%T", no.Detail)
		assert.Equal(t, in.GetChallengeId(), detail.GetProofId(), "the proof still serves a sign-in to that account")
		assert.Empty(t, w.made)
	})
}

func TestSignInAnonymouslyCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newProofCalls(t)
	res, err := calls.SignInAnonymously(ctx, proofCallsAssured(&identitypb.SignInAnonymouslyRequest{}))
	require.NoError(t, err)
	proofCallsUnstored(t, res)
	assert.True(t, res.Msg.GetUser().GetIsAnonymous())
	assert.Contains(t, w.users, res.Msg.GetUser().GetId())
	assert.Equal(t, proofCallsAccess, res.Msg.GetAccessToken())
	assert.Equal(t, proofCallsRefresh, res.Msg.GetRefreshToken())
	assert.EqualValues(t, 900, res.Msg.GetExpiresIn())

	_, err = calls.SignInAnonymously(ctx, connect.NewRequest(&identitypb.SignInAnonymouslyRequest{}))
	proofCallsRefused(t, err, connect.CodePermissionDenied, refusal.ProofOpensNothing)
	assert.Len(t, w.made, 1)
}

func TestUpgradeAnonymousAccountCall(t *testing.T) {
	t.Parallel()
	password := &identitypb.UpgradeAnonymousAccountRequest{Credential: &identitypb.UpgradeAnonymousAccountRequest_Password{
		Password: &identitypb.PasswordCredential{Email: "alice@beta.example", Password: proofCallsPassword, Name: "Alice"},
	}}
	provided := func(credential *identitypb.OAuthCredential) func(context.Context, *testing.T, proofCalls) *identitypb.UpgradeAnonymousAccountRequest {
		return func(ctx context.Context, t *testing.T, calls proofCalls) *identitypb.UpgradeAnonymousAccountRequest {
			t.Helper()
			proofCallsBegun(ctx, t, calls, &identitypb.StartProofRequest{
				Use: identitypb.ProofUse_PROOF_USE_ONE_CALL, Way: identitypb.Way_WAY_PROVIDER, Provider: "google", RedirectUri: "https://example.com/back",
			})
			return &identitypb.UpgradeAnonymousAccountRequest{Credential: &identitypb.UpgradeAnonymousAccountRequest_Oauth{Oauth: credential}}
		}
	}

	for name, tt := range map[string]struct {
		in    func(ctx context.Context, t *testing.T, calls proofCalls) *identitypb.UpgradeAnonymousAccountRequest
		email string
	}{
		"a password": {
			in: func(_ context.Context, t *testing.T, _ proofCalls) *identitypb.UpgradeAnonymousAccountRequest {
				t.Helper()
				return password
			},
			email: "alice@beta.example",
		},
		"a provider": {in: provided(&identitypb.OAuthCredential{Provider: "google", Code: "a code", State: proofCallsState})},
		"a provider, with the state in the older field": {
			in: provided(&identitypb.OAuthCredential{Provider: "google", Code: "a code", StateToken: proofCallsState}),
		},
		"a finished proof": {
			in: func(ctx context.Context, t *testing.T, calls proofCalls) *identitypb.UpgradeAnonymousAccountRequest {
				t.Helper()
				id := proofCallsBegun(ctx, t, calls, proofCallsMail(identitypb.ProofUse_PROOF_USE_ONE_CALL, "alice@beta.example"))
				proofCallsFinished(ctx, t, calls, proofCallsAnswer(id, proofCallsCode))
				return &identitypb.UpgradeAnonymousAccountRequest{Credential: &identitypb.UpgradeAnonymousAccountRequest_ProofId{ProofId: id}}
			},
			email: "alice@beta.example",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			calls, w, ctx := newProofCalls(t)
			ctx = w.visitor(ctx)
			res, err := calls.UpgradeAnonymousAccount(ctx, proofCallsAssured(tt.in(ctx, t, calls)))
			require.NoError(t, err)
			proofCallsUnstored(t, res)
			caller := identity.CallerOf(ctx).UserID
			assert.Equal(t, caller, res.Msg.GetUser().GetId(), "the account stays the same one")
			assert.False(t, res.Msg.GetUser().GetIsAnonymous())
			assert.Equal(t, tt.email, res.Msg.GetUser().GetEmail())
			assert.Equal(t, proofCallsAccess, res.Msg.GetAccessToken())
			assert.Equal(t, proofCallsRefresh, res.Msg.GetRefreshToken())
			assert.EqualValues(t, 900, res.Msg.GetExpiresIn())
			assert.False(t, w.users[caller].IsAnonymous)
		})
	}

	t.Run("no tokens where the address is proved first", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		w.limits.ProvedAddress = true
		res, err := calls.UpgradeAnonymousAccount(w.visitor(ctx), proofCallsAssured(password))
		require.NoError(t, err)
		assert.Equal(t, []protoreflect.Name{"user"}, proofCallsSet(res.Msg))
	})

	t.Run("nothing says that a person is there", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		ctx = w.visitor(ctx)
		_, err := calls.UpgradeAnonymousAccount(ctx, connect.NewRequest(password))
		proofCallsRefused(t, err, connect.CodePermissionDenied, refusal.ProofOpensNothing)
		assert.True(t, w.users[identity.CallerOf(ctx).UserID].IsAnonymous)
	})

	t.Run("nothing to sign in with", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		_, err := calls.UpgradeAnonymousAccount(w.visitor(ctx), proofCallsAssured(&identitypb.UpgradeAnonymousAccountRequest{}))
		proofCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
	})

	t.Run("an account that has a name", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newProofCalls(t)
		ctx = w.as(ctx, w.person("bob@beta.example"), identity.ClaimPerson)
		_, err := calls.UpgradeAnonymousAccount(ctx, proofCallsAssured(password))
		proofCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.UpgradeNotAnonymous)
	})
}

func TestBeginReauthenticationCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newProofCalls(t)
	alice := w.person("alice@beta.example")
	ctx = w.as(ctx, alice, identity.ClaimPerson)

	res, err := calls.BeginReauthentication(ctx, connect.NewRequest(&identitypb.BeginReauthenticationRequest{
		Action: "payment.send", ResourceId: "invoice-7",
	}))
	require.NoError(t, err)
	proofCallsUnstored(t, res)
	assert.JSONEq(t, `{"challenge":"YQ"}`, res.Msg.GetOptionsJson())
	assert.True(t, strings.HasPrefix(w.approvals[res.Msg.GetChallengeId()], alice+" "), "it is asked of the caller")

	_, err = calls.BeginReauthentication(ctx, connect.NewRequest(&identitypb.BeginReauthenticationRequest{Action: "Not A Name"}))
	proofCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
}

func TestVerifyReauthenticationCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newProofCalls(t)
	alice, bob := w.person("alice@beta.example"), w.person("bob@beta.example")
	asBob := w.as(ctx, bob, identity.ClaimPerson)
	ctx = w.as(ctx, alice, identity.ClaimPerson)
	begun := func(t *testing.T) *identitypb.VerifyReauthenticationRequest {
		t.Helper()
		res, err := calls.BeginReauthentication(ctx, connect.NewRequest(&identitypb.BeginReauthenticationRequest{
			Action: "payment.send", ResourceId: "invoice-7",
		}))
		require.NoError(t, err)
		return &identitypb.VerifyReauthenticationRequest{
			ChallengeId: res.Msg.GetChallengeId(), CredentialJson: proofCallsCredential, Action: "payment.send", ResourceId: "invoice-7",
		}
	}

	in := begun(t)
	res, err := calls.VerifyReauthentication(ctx, connect.NewRequest(in))
	require.NoError(t, err)
	assert.Equal(t, alice, res.Msg.GetUserId())

	_, err = calls.VerifyReauthentication(ctx, connect.NewRequest(in))
	proofCallsRefused(t, err, connect.CodeUnauthenticated, refusal.ReauthenticationFailed)
	usedAlready := err.Error()

	for name, tt := range map[string]struct {
		ctx    context.Context
		change func(*identitypb.VerifyReauthenticationRequest)
	}{
		"another passkey":         {ctx, func(m *identitypb.VerifyReauthenticationRequest) { m.CredentialJson = `{"id":"Yg"}` }},
		"another action":          {ctx, func(m *identitypb.VerifyReauthenticationRequest) { m.Action = "payment.cancel" }},
		"another resource":        {ctx, func(m *identitypb.VerifyReauthenticationRequest) { m.ResourceId = "invoice-8" }},
		"an id that nobody knows": {ctx, func(m *identitypb.VerifyReauthenticationRequest) { m.ChallengeId = "nobody knows it" }},
		"another person":          {asBob, func(*identitypb.VerifyReauthenticationRequest) {}},
	} {
		t.Run(name, func(t *testing.T) {
			in := begun(t)
			tt.change(in)
			_, err := calls.VerifyReauthentication(tt.ctx, connect.NewRequest(in))
			proofCallsRefused(t, err, connect.CodeUnauthenticated, refusal.ReauthenticationFailed)
			assert.Equal(t, usedAlready, err.Error(), "nothing says which part was wrong")
		})
	}
}

func TestProofFirstSession(t *testing.T) {
	t.Parallel()
	in := proofCallsIn("alice", "session")
	assert.Equal(t, in, proofFirstSession(proof.SignedUp{Session: &in}))
	assert.Zero(t, proofFirstSession(proof.SignedUp{}))
}

func TestProofBornMs(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		older int64
		newer *int64
		want  *int64
	}{
		"none":                         {},
		"the older field":              {older: 5, want: proto.Int64(5)},
		"the newer field":              {newer: proto.Int64(5), want: proto.Int64(5)},
		"both the same":                {older: 5, newer: proto.Int64(5), want: proto.Int64(5)},
		"the first day of the clock":   {newer: proto.Int64(0), want: proto.Int64(0)},
		"before the clock's first day": {newer: proto.Int64(-5), want: proto.Int64(-5)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := proofBornMs(tt.older, tt.newer)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	got, err := proofBornMs(1, proto.Int64(2))
	proofCallsRefused(t, err, connect.CodeInvalidArgument, refusal.DateOfBirthInvalid)
	assert.Nil(t, got)
}
