package connect

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	olderCallsRecoveryCode = "abcde12345"
	olderCallsBack         = "https://example.com/back"
	olderCallsTicket       = "a ticket to change a password"
	olderCallsNoCountry    = "+999"
	olderCallsAtGoogle     = "their number at google"
)

// olderCallsVerifier is a code verifier as RFC 7636 wants one.
var olderCallsVerifier = strings.Repeat("v", 43)

// olderCallsWorld is a proofCallsWorld with what the older calls ask beside the proofs.
type olderCallsWorld struct {
	*proofCallsWorld
	db     *store.DB
	proofs *proof.Service

	// asked is every proof that was begun, and links the secret of the last link that was mailed, by the address.
	asked []identity.Start
	links map[string]string
	// tokens are what a provider's kit gave a phone app, with the nonce in each, and spent the ones that were used.
	tokens map[string]string
	spent  map[string]bool
	// redirect is the last answer a provider was asked about.
	redirect identity.Redirect
	// hosted goes by the one-time code.
	hosted map[string]olderCallsKept
	// endpoints are the names under which somebody was asked to show that a person is there.
	endpoints []string
	// held are the sessions that got their account back and may change nothing yet.
	held         map[string]bool
	holdUntilMs  int64
	mostRecovery int
}

// olderCallsKept is a sign-in of the hosted page that waits to be redeemed.
type olderCallsKept struct {
	proofID  string
	back     identity.Redirect
	verifier string
}

// newOlderCalls returns the calls over the real services and tables, in a project of its own, with everything else the
// world's.
func newOlderCalls(t *testing.T) (olderCalls, *olderCallsWorld, context.Context) {
	t.Helper()
	base, shared, ctx := newProofCalls(t)
	deps := base.proof.Deps
	w := &olderCallsWorld{
		proofCallsWorld: shared,
		db:              deps.DB,
		links:           map[string]string{},
		tokens:          map[string]string{},
		spent:           map[string]bool{},
		hosted:          map[string]olderCallsKept{},
		held:            map[string]bool{},
		mostRecovery:    3,
	}
	names := olderCallsNames{proofCallsNames: proofCallsNames{w: shared}, world: w}
	allowed := proofCallsWays().Allowed
	deps.Provers = make([]identity.Prover, len(allowed))
	for i, way := range allowed {
		deps.Provers[i] = olderCallsProver{proofCallsProver: proofCallsProver{way: way, w: shared}, world: w}
	}
	deps.Names = names
	deps.Reach = olderCallsReach{proofCallsReach: proofCallsReach{w: shared}, world: w}
	w.proofs = proof.New(deps)
	service := older.New(older.Deps{
		Log: shared.log, DB: deps.DB, Proofs: store.NewOlderProofs(deps.DB), Attempts: deps.Attempts,
		Proving: olderProving{proofs: w.proofs}, Names: names, Hosted: olderCallsHosted{world: w}, Today: olderCallsToday{world: w},
		Events: proofCallsEvents{}, Teller: proofCallsTeller{w: shared},
		Projects: olderCallsProjects{project: identity.ProjectOf(ctx)},
	})
	return olderCalls{older: service}, w, ctx
}

// unproved makes an account that typed an address and never proved it, and returns its id.
func (w *olderCallsWorld) unproved(address string) string {
	id := w.person(address)
	held := w.holders[address]
	held.State, held.ProvedAtMs = identity.IdentifierUnproved, 0
	w.holders[address] = held
	return id
}

// phone gives an account a number beside what it has.
func (w *olderCallsWorld) phone(userID, number string) {
	w.give(userID, []identity.Name{{Kind: identity.KindPhone, Value: number, Address: number}}, identity.IdentifierActive)
}

// link gives an account one at a provider.
func (w *olderCallsWorld) link(userID, source string) {
	w.give(userID, []identity.Name{{
		Kind: identity.KindProvider, Value: "their number at " + source, Source: source,
	}}, identity.IdentifierActive)
}

// recovers gives an account an address that only gets it back.
func (w *olderCallsWorld) recovers(userID, address string, addedAtMs int64) {
	w.holders[address] = identity.Identifier{
		ID: identity.NewID(), UserID: userID, Kind: identity.KindEmail, Value: address, Address: address,
		Use: identity.ForRecovery, State: identity.IdentifierActive, AddedAtMs: addedAtMs, ProvedAtMs: addedAtMs,
	}
}

// mailed is every code by mail that was asked for.
func (w *olderCallsWorld) mailed() []identity.Start {
	var mailed []identity.Start
	for _, st := range w.asked {
		if st.Way == identity.WayEmailCode {
			mailed = append(mailed, st)
		}
	}
	return mailed
}

type olderCallsProver struct {
	proofCallsProver
	world *olderCallsWorld
}

// Ask begins a proof as the shared one does. The address of a provider's page has the state in it, and what a phone app
// said of its own nonce is kept.
func (p olderCallsProver) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	p.world.asked = append(p.world.asked, st)
	asked, err := p.proofCallsProver.Ask(ctx, a, st)
	if err != nil {
		return identity.Asked{}, err
	}
	switch {
	case p.way == identity.WayEmailCode:
		p.world.links[a.Value] = olderCallsLinkOf(a)
	case p.way == identity.WayProvider && st.RedirectURI != "":
		asked.RedirectURL += "?state=" + url.QueryEscape(proofCallsState)
	case p.way == identity.WayProvider && st.OwnNonce != nil:
		asked.Attempt.Challenge, err = json.Marshal(map[string]string{"nonce": *st.OwnNonce})
	}
	return asked, err
}

func olderCallsLinkOf(a identity.ProofAttempt) string { return "a link of " + a.ID }

func (p olderCallsProver) Check(ctx context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	switch {
	case answer.LinkSecret != "":
		if answer.LinkSecret != olderCallsLinkOf(a) {
			return identity.Proven{}, proofCallsWrong()
		}
		_, domain, _ := strings.Cut(a.Value, "@")
		return identity.Proven{Way: p.way, Names: []identity.Name{{Kind: a.Kind, Value: a.Value, Address: a.Value, Domain: domain}}}, nil
	case answer.IDToken != "":
		return p.kit(a, answer.IDToken)
	case answer.PasskeyJSON != "":
		return p.passkey(answer.PasskeyJSON)
	case p.way == identity.WayPassword && a.Value == "":
		if answer.Password != p.world.passwords[a.UserID] {
			return identity.Proven{}, proofCallsWrong()
		}
		return identity.Proven{Way: p.way, UserID: a.UserID}, nil
	case p.way == identity.WayRecoveryCode && answer.Code == olderCallsRecoveryCode:
		answer.Code = proofCallsCode
	case answer.Redirect != nil:
		p.world.redirect = *answer.Redirect
	}
	return p.proofCallsProver.Check(ctx, a, answer)
}

// kit checks a token of a provider's own kit, which has the nonce the app made and serves once.
func (p olderCallsProver) kit(a identity.ProofAttempt, token string) (identity.Proven, error) {
	var asked map[string]string
	if err := json.Unmarshal(a.Challenge, &asked); err != nil {
		return identity.Proven{}, err
	}
	nonce, given := p.world.tokens[token]
	if !given || asked["nonce"] != nonce {
		return identity.Proven{}, proofCallsWrong()
	}
	return identity.Proven{
		Way: p.way, Source: a.Source,
		Names: []identity.Name{{Kind: identity.KindProvider, Value: "their number at " + a.Source, Source: a.Source}},
		Spend: func(context.Context) error {
			if p.world.spent[token] {
				return proofCallsWrong()
			}
			p.world.spent[token] = true
			return nil
		},
	}, nil
}

// passkey takes a credential whose id is the account's.
func (p olderCallsProver) passkey(credentialJSON string) (identity.Proven, error) {
	var credential struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(credentialJSON), &credential); err != nil {
		return identity.Proven{}, proofCallsWrong()
	}
	if _, known := p.world.users[credential.ID]; !known {
		return identity.Proven{}, proofCallsWrong()
	}
	return identity.Proven{Way: p.way, UserID: credential.ID}, nil
}

func olderCallsCredential(userID string) string { return fmt.Sprintf(`{"id":%q}`, userID) }

// olderCallsNames keeps the names of the world as an account does: what is proved, added or taken off is seen after it.
type olderCallsNames struct {
	proofCallsNames
	world *olderCallsWorld
}

func (f olderCallsNames) Typed(ctx context.Context, kind, typed string) (identity.Name, error) {
	n, err := f.proofCallsNames.Typed(ctx, kind, typed)
	if err != nil {
		return identity.Name{}, err
	}
	if kind == identity.KindPhone && strings.HasPrefix(n.Value, olderCallsNoCountry) {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.PhoneCountryNotAllowed, "No number of this country.")
	}
	return n, nil
}

// User returns the account with its address and its number as its names say.
func (f olderCallsNames) User(ctx context.Context, userID string) (*identity.User, error) {
	user, ok := f.world.users[userID]
	if !ok {
		return nil, nil
	}
	own, err := f.Of(ctx, userID)
	if err != nil {
		return nil, err
	}
	address, number := olderCallsShown(own, identity.KindEmail), olderCallsShown(own, identity.KindPhone)
	user.Email, user.EmailVerified, user.EmailVerifiedAt = address.Address, address.ProvedAtMs > 0, address.ProvedAtMs
	user.PhoneNumber, user.PhoneVerified, user.PhoneVerifiedAt = number.Address, number.ProvedAtMs > 0, number.ProvedAtMs
	return &user, nil
}

// olderCallsShown is the one name of a kind an account signs in with that its fields show: the main one, else the one
// that was added first.
func olderCallsShown(own []identity.Identifier, kind string) identity.Identifier {
	of := slices.DeleteFunc(slices.Clone(own), func(i identity.Identifier) bool {
		return i.Kind != kind || i.Use != identity.ForSignIn
	})
	if len(of) == 0 {
		return identity.Identifier{}
	}
	return slices.MinFunc(of, func(a, b identity.Identifier) int {
		if a.IsMain != b.IsMain {
			if a.IsMain {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.AddedAtMs, b.AddedAtMs), cmp.Compare(a.ID, b.ID))
	})
}

func (f olderCallsNames) Proved(_ context.Context, identifierID string, atMs int64) error {
	for value, held := range f.world.holders {
		if held.ID == identifierID {
			held.State, held.ProvedAtMs = identity.IdentifierActive, atMs
			f.world.holders[value] = held
			return nil
		}
	}
	return olderCallsUnknown()
}

func olderCallsUnknown() error {
	return identity.Refuse(connect.CodeNotFound, refusal.IdentifierUnknown, "The account has no such identifier.")
}

func (olderCallsNames) ChangeTicket(context.Context, *identity.User, []identity.SessionProof, bool) (string, error) {
	return olderCallsTicket, nil
}

func (f olderCallsNames) HoldUntil(context.Context, string) (int64, error) {
	return f.world.holdUntilMs, nil
}

func (f olderCallsNames) AddIdentifier(ctx context.Context, proofID, use string, main bool) (identity.Identifier, error) {
	var added identity.Identifier
	err := f.world.db.InTx(ctx, func(ctx context.Context) error {
		proven, err := f.world.proofs.Take(ctx, proofID)
		if err != nil {
			return err
		}
		name, userID := proven.Names[0], identity.CallerOf(ctx).UserID
		own, err := f.Of(ctx, userID)
		if err != nil {
			return err
		}
		recovery := slices.DeleteFunc(slices.Clone(own), func(i identity.Identifier) bool { return i.Use != identity.ForRecovery })
		held, taken := f.world.holders[name.Value]
		switch {
		case taken && held.UserID != userID:
			return identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Another account has this name.")
		case use == identity.ForRecovery && len(recovery) >= f.world.mostRecovery:
			return identity.Refuse(connect.CodeResourceExhausted, refusal.IdentifierTooMany, "The account has as many as it may.")
		}
		if main {
			f.unmain(own, name.Kind)
		}
		nowMs := identity.NowMs()
		added = identity.Identifier{
			ID: identity.NewID(), UserID: userID, Kind: name.Kind, Value: name.Value, Source: name.Source, Address: name.Address,
			Domain: name.Domain, Use: use, IsMain: main, State: identity.IdentifierActive, AddedAtMs: nowMs, ProvedAtMs: nowMs,
		}
		f.world.holders[name.Value] = added
		return nil
	})
	return added, err
}

func (f olderCallsNames) ReplaceIdentifier(ctx context.Context, proofID, use string, main bool, goesID string) (identity.Identifier, error) {
	var added identity.Identifier
	err := f.world.db.InTx(ctx, func(ctx context.Context) (err error) {
		if added, err = f.AddIdentifier(ctx, proofID, use, main); err != nil || added.ID == goesID {
			return err
		}
		return f.RemoveIdentifier(ctx, goesID)
	})
	return added, err
}

func (f olderCallsNames) unmain(own []identity.Identifier, kind string) {
	for _, held := range own {
		if held.Kind == kind {
			held.IsMain = false
			f.world.holders[held.Value] = held
		}
	}
}

func (f olderCallsNames) RemoveIdentifier(ctx context.Context, identifierID string) error {
	userID := identity.CallerOf(ctx).UserID
	own, err := f.Of(ctx, userID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(own, func(held identity.Identifier) bool { return held.ID == identifierID })
	if i < 0 {
		return olderCallsUnknown()
	}
	others := slices.ContainsFunc(own, func(held identity.Identifier) bool {
		return held.ID != identifierID && held.Use == identity.ForSignIn
	})
	if own[i].Use == identity.ForSignIn && !others && f.world.passwords[userID] == "" {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentifierLastWay, "Nothing would open the account any more.")
	}
	delete(f.world.holders, own[i].Value)
	return nil
}

type olderCallsReach struct {
	proofCallsReach
	world *olderCallsWorld
}

func (f olderCallsReach) Held(_ context.Context, sid string) (bool, error) {
	return f.world.held[sid], nil
}

func (f olderCallsReach) User(ctx context.Context, sid string) (*identity.User, error) {
	return olderCallsNames{proofCallsNames: proofCallsNames{w: f.w}, world: f.world}.User(ctx, f.world.sessions[sid])
}

type olderCallsHosted struct{ world *olderCallsWorld }

func (f olderCallsHosted) Redeem(_ context.Context, code, verifier string) (proofID string, back identity.Redirect, err error) {
	kept, ok := f.world.hosted[code]
	if !ok || kept.verifier != verifier {
		return "", identity.Redirect{}, identity.Refuse(connect.CodeUnauthenticated, refusal.OAuthCodeInvalid, "This code opens nothing.")
	}
	return kept.proofID, kept.back, nil
}

type olderCallsToday struct{ world *olderCallsWorld }

func (f olderCallsToday) Assured(ctx context.Context, endpoint, token string) error {
	f.world.endpoints = append(f.world.endpoints, endpoint)
	return proofCallsPeople{w: f.world.proofCallsWorld}.Assured(ctx, endpoint, token)
}

func (f olderCallsToday) CodeTries(context.Context) (int32, error) {
	return f.world.limits.CodeTries, nil
}

func (olderCallsToday) Returns(_ context.Context, returnTo string) error {
	if returnTo != proofCallsReturnTo {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.ReturnNotAllowed, "Nobody returns there.")
	}
	return nil
}

// olderCallsProjects knows one project.
type olderCallsProjects struct {
	identity.Projects
	project identity.Project
}

func (f olderCallsProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if projectID != f.project.ID {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such project.")
	}
	return identity.WithProject(ctx, f.project), nil
}

// olderCallsWithout is ctx in the same project with one way switched off.
func olderCallsWithout(ctx context.Context, way string) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways.Allowed = slices.DeleteFunc(slices.Clone(project.Ways.Allowed), func(allowed string) bool { return allowed == way })
	return identity.WithProject(ctx, project)
}

// olderCallsSays checks that an error is a refusal with a code and a text that older apps know, and returns it.
func olderCallsSays(t *testing.T, err error, code connect.Code, say string) identity.Refusal {
	t.Helper()
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	assert.Equal(t, code, no.Code)
	assert.Equal(t, say, no.Say)
	assert.Empty(t, no.Missing, "an older app cannot read what is missing")
	return *no
}

// olderCallsSession is what the answer of every older sign-in holds.
type olderCallsSession interface {
	GetUser() *identitypb.User
	GetAccessToken() string
	GetRefreshToken() string
	GetExpiresIn() int32
}

// olderCallsOpened checks that an answer holds a session of an account.
func olderCallsOpened(t *testing.T, w *olderCallsWorld, userID string, in olderCallsSession) {
	t.Helper()
	assert.Equal(t, proofCallsAccess, in.GetAccessToken())
	assert.Equal(t, proofCallsRefresh, in.GetRefreshToken())
	assert.EqualValues(t, 900, in.GetExpiresIn())
	assert.Equal(t, userID, in.GetUser().GetId())
	assert.Equal(t, 1, olderCallsSessions(w, userID))
}

func olderCallsSessions(w *olderCallsWorld, userID string) int {
	open := 0
	for _, of := range w.sessions {
		if of == userID {
			open++
		}
	}
	return open
}

// olderCallsHalf is an answer that may ask for a second step.
type olderCallsHalf interface {
	proto.Message
	GetTotpRequired() bool
	GetLoginChallengeId() string
}

// olderCallsSecondStep checks that an answer asks for a second step and tells nothing of the account.
func olderCallsSecondStep(t *testing.T, w *olderCallsWorld, answer olderCallsHalf) {
	t.Helper()
	assert.Equal(t, []protoreflect.Name{"login_challenge_id", "totp_required"}, proofCallsSet(answer))
	assert.True(t, answer.GetTotpRequired())
	assert.NotEmpty(t, answer.GetLoginChallengeId())
	assert.Empty(t, w.sessions)
}

// olderCallsLeft begins a sign-in with a provider, as an app does before OAuthLogin and LinkIdentity.
func olderCallsLeft(ctx context.Context, t *testing.T, calls olderCalls) *identitypb.BeginOAuthLoginResponse {
	t.Helper()
	left, err := calls.BeginOAuthLogin(ctx, connect.NewRequest(&identitypb.BeginOAuthLoginRequest{
		Provider: "google", RedirectUri: olderCallsBack,
	}))
	require.NoError(t, err)
	proofCallsUnstored(t, left)
	return left.Msg
}

// olderCallsReturned is what the app sends when the browser came back.
func olderCallsReturned(left *identitypb.BeginOAuthLoginResponse) *identitypb.OAuthLoginRequest {
	return &identitypb.OAuthLoginRequest{
		Provider: "google", RedirectUri: olderCallsBack, StateToken: left.GetStateToken(), State: left.GetState(), Code: "a code of theirs",
	}
}

func TestPasswordLoginCall(t *testing.T) {
	t.Parallel()
	request := func(password string) *identitypb.PasswordLoginRequest {
		return &identitypb.PasswordLoginRequest{Email: "Alice@Beta.example", Password: password}
	}
	alice := func(w *olderCallsWorld) string {
		id := w.person("alice@beta.example")
		w.passwords[id] = proofCallsPassword
		return id
	}

	t.Run("signs in", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		id := alice(w)
		res, err := calls.PasswordLogin(ctx, proofCallsAssured(request(proofCallsPassword)))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		olderCallsOpened(t, w, id, res.Msg)
		assert.Equal(t, []protoreflect.Name{"access_token", "expires_in", "refresh_token", "user"}, proofCallsSet(res.Msg))
	})

	t.Run("a second step answers without a user or a token", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		w.answers[alice(w)] = []string{identity.WayAuthenticator, identity.WayRecoveryCode}
		res, err := calls.PasswordLogin(ctx, proofCallsAssured(request(proofCallsPassword)))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		olderCallsSecondStep(t, w, res.Msg)
	})

	t.Run("a wrong password", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice(w)
		_, err := calls.PasswordLogin(ctx, proofCallsAssured(request("wrong")))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid credentials")
		nobody := request(proofCallsPassword)
		nobody.Email = "bob@beta.example"
		_, err = calls.PasswordLogin(ctx, proofCallsAssured(nobody))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid credentials")
		assert.Empty(t, w.sessions)
	})

	t.Run("the ticket of a password to change is in the detail", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		id := alice(w)
		user := w.users[id]
		user.PasswordChangeRequired = true
		w.users[id] = user
		_, err := calls.PasswordLogin(ctx, proofCallsAssured(request(proofCallsPassword)))
		no := olderCallsSays(t, err, connect.CodeFailedPrecondition,
			"password_change_required: choose a new password before sign-in can complete")
		require.NotNil(t, no.Detail)
		callsSame(t, &identitypb.PasswordChangeRequiredDetails{CompletionToken: olderCallsTicket}, no.Detail)
		assert.Empty(t, w.sessions)
	})

	t.Run("the header reaches the check", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		id := alice(w)
		_, err := calls.PasswordLogin(ctx, connect.NewRequest(request(proofCallsPassword)))
		proofCallsRefused(t, err, connect.CodePermissionDenied, refusal.ProofOpensNothing)
		assert.Empty(t, w.asked, "it is asked first")
		res, err := calls.PasswordLogin(ctx, proofCallsAssured(request(proofCallsPassword)))
		require.NoError(t, err)
		olderCallsOpened(t, w, id, res.Msg)
		assert.Equal(t, []string{"password_login", "password_login"}, w.endpoints)
	})
}

func TestBeginOAuthLoginCall(t *testing.T) {
	t.Parallel()

	t.Run("every field", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		res, err := calls.BeginOAuthLogin(ctx, connect.NewRequest(&identitypb.BeginOAuthLoginRequest{
			Provider: "google", RedirectUri: olderCallsBack, Tenant: "a directory",
		}))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		assert.Equal(t, []protoreflect.Name{"authorization_url", "expires_in", "state", "state_token"}, proofCallsSet(res.Msg),
			"the verifier stays here")
		assert.Equal(t, "https://sign-in.example/provider?state="+url.QueryEscape(proofCallsState), res.Msg.GetAuthorizationUrl())
		assert.Equal(t, proofCallsState, res.Msg.GetState())
		assert.InDelta(t, identity.ProjectOf(ctx).Ways.Times.ProofSeconds, res.Msg.GetExpiresIn(), 30)
		require.Len(t, w.asked, 1)
		assert.Equal(t, identity.Start{
			Use: identity.ProofSignIn, Way: identity.WayProvider, Provider: "google", RedirectURI: olderCallsBack,
		}, w.asked[0])
	})

	t.Run("a provider that is off", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		_, err := calls.BeginOAuthLogin(olderCallsWithout(ctx, identity.WayProvider), connect.NewRequest(&identitypb.BeginOAuthLoginRequest{
			Provider: "google", RedirectUri: olderCallsBack,
		}))
		olderCallsSays(t, err, connect.CodeUnavailable, "oauth login is not configured")
		assert.Empty(t, w.asked)
	})

	t.Run("the state token is the one OAuthLogin takes", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := w.person("alice@beta.example")
		w.link(alice, "google")
		left := olderCallsLeft(ctx, t, calls)
		other := olderCallsReturned(left)
		other.StateToken = "of nobody"
		_, err := calls.OAuthLogin(ctx, connect.NewRequest(other))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid credentials")
		res, err := calls.OAuthLogin(ctx, connect.NewRequest(olderCallsReturned(left)))
		require.NoError(t, err)
		olderCallsOpened(t, w, alice, res.Msg)
	})
}

func TestOAuthLoginCall(t *testing.T) {
	t.Parallel()

	t.Run("signs in", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := w.person("alice@beta.example")
		w.link(alice, "google")
		res, err := calls.OAuthLogin(ctx, connect.NewRequest(olderCallsReturned(olderCallsLeft(ctx, t, calls))))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		olderCallsOpened(t, w, alice, res.Msg)
		assert.Equal(t, []protoreflect.Name{"access_token", "expires_in", "refresh_token", "user"}, proofCallsSet(res.Msg))
	})

	t.Run("the fields reach the service", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		w.link(w.person("alice@beta.example"), "google")
		in := olderCallsReturned(olderCallsLeft(ctx, t, calls))
		in.AppleUserPayload = `{"name":{"firstName":"Alice"}}`
		in.CodeVerifier, in.Tenant = "not read", "not read"
		_, err := calls.OAuthLogin(ctx, connect.NewRequest(in))
		require.NoError(t, err)
		assert.Equal(t, identity.Redirect{
			Code: "a code of theirs", State: proofCallsState, AppleUserJSON: `{"name":{"firstName":"Alice"}}`,
		}, w.redirect)

		in = olderCallsReturned(olderCallsLeft(ctx, t, calls))
		in.Provider = "microsoft"
		_, err = calls.OAuthLogin(ctx, connect.NewRequest(in))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid credentials")
		for field, empty := range map[string]func(*identitypb.OAuthLoginRequest){
			"provider":     func(m *identitypb.OAuthLoginRequest) { m.Provider = "" },
			"code":         func(m *identitypb.OAuthLoginRequest) { m.Code = "" },
			"redirect_uri": func(m *identitypb.OAuthLoginRequest) { m.RedirectUri = "" },
		} {
			in = olderCallsReturned(olderCallsLeft(ctx, t, calls))
			empty(in)
			_, err = calls.OAuthLogin(ctx, connect.NewRequest(in))
			assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err), field)
		}
	})

	t.Run("a second step is refused", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := w.person("alice@beta.example")
		w.link(alice, "google")
		w.answers[alice] = []string{identity.WayAuthenticator, identity.WayRecoveryCode}
		_, err := calls.OAuthLogin(ctx, connect.NewRequest(olderCallsReturned(olderCallsLeft(ctx, t, calls))))
		olderCallsAnotherWay(t, err)
		assert.Empty(t, w.sessions)
	})

	t.Run("a wrong state", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		w.link(w.person("alice@beta.example"), "google")
		in := olderCallsReturned(olderCallsLeft(ctx, t, calls))
		in.State = "of another browser"
		_, err := calls.OAuthLogin(ctx, connect.NewRequest(in))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid credentials")
		assert.Empty(t, w.sessions)
	})
}

func olderCallsCode(t *testing.T, err error) connect.Code {
	t.Helper()
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	return no.Code
}

// olderCallsAnotherWay checks that a sign-in was refused as it needs a step an older app has no page for.
func olderCallsAnotherWay(t *testing.T, err error) {
	t.Helper()
	olderCallsSays(t, err, connect.CodeFailedPrecondition,
		"Your organization does not allow this way of signing in. Open the product's sign-in page to go on.")
}

func TestNativeOAuthLoginCall(t *testing.T) {
	t.Parallel()
	request := func() *identitypb.NativeOAuthLoginRequest {
		return &identitypb.NativeOAuthLoginRequest{Provider: "google", IdToken: "a token of their kit", Nonce: "the app's own"}
	}
	alice := func(w *olderCallsWorld) string {
		id := w.person("alice@beta.example")
		w.link(id, "google")
		w.tokens["a token of their kit"] = "the app's own"
		return id
	}

	t.Run("signs in", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		id := alice(w)
		res, err := calls.NativeOAuthLogin(ctx, connect.NewRequest(request()))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		olderCallsOpened(t, w, id, res.Msg)
	})

	t.Run("a nonce that differs", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice(w)
		in := request()
		in.Nonce = "of another sign-in"
		_, err := calls.NativeOAuthLogin(ctx, connect.NewRequest(in))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid credentials")
		assert.Empty(t, w.sessions)
	})

	t.Run("a token used before", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		id := alice(w)
		_, err := calls.NativeOAuthLogin(ctx, connect.NewRequest(request()))
		require.NoError(t, err)
		_, err = calls.NativeOAuthLogin(ctx, connect.NewRequest(request()))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid credentials")
		assert.Equal(t, 1, olderCallsSessions(w, id))
	})
}

func TestRedeemOAuthCodeCall(t *testing.T) {
	t.Parallel()
	// waits puts a sign-in of the hosted page there, whose provider answered.
	waits := func(ctx context.Context, t *testing.T, w *olderCallsWorld, verifier string) string {
		t.Helper()
		alice := w.person("alice@beta.example")
		w.link(alice, "google")
		asked, err := w.proofs.StartProof(ctx, identity.Start{
			Use: identity.ProofSignIn, Way: identity.WayProvider, Provider: "google", RedirectURI: olderCallsBack,
		})
		require.NoError(t, err)
		w.hosted["a one-time code"] = olderCallsKept{
			proofID: asked.Attempt.ID, back: identity.Redirect{Code: "a code of theirs", State: proofCallsState}, verifier: verifier,
		}
		return alice
	}
	request := func(verifier string) *connect.Request[identitypb.RedeemOAuthCodeRequest] {
		return connect.NewRequest(&identitypb.RedeemOAuthCodeRequest{Code: "a one-time code", CodeVerifier: verifier})
	}

	t.Run("signs in", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := waits(ctx, t, w, "")
		res, err := calls.RedeemOAuthCode(ctx, request(""))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		olderCallsOpened(t, w, alice, res.Msg)
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := waits(ctx, t, w, "")
		_, err := calls.RedeemOAuthCode(ctx, request(""))
		require.NoError(t, err)
		_, err = calls.RedeemOAuthCode(ctx, request(""))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "oauth one-time code is invalid or already used")
		assert.Equal(t, 1, olderCallsSessions(w, alice), "a code that stood in an address counts once")
	})

	t.Run("a wrong verifier", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := waits(ctx, t, w, olderCallsVerifier)
		_, err := calls.RedeemOAuthCode(ctx, request(strings.Repeat("w", 43)))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "oauth one-time code is invalid or already used")
		_, err = calls.RedeemOAuthCode(ctx, request("too short"))
		assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err))
		assert.Empty(t, w.sessions)
		res, err := calls.RedeemOAuthCode(ctx, request(olderCallsVerifier))
		require.NoError(t, err, "the code is good for the right one still")
		olderCallsOpened(t, w, alice, res.Msg)
	})
}

func TestRequestEmailLoginCodeCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	w.person("alice@beta.example")
	w.controller = &identity.Controller{
		TenantID: "tenant-acme", Domain: "acme.example", VerifiedAtMs: 2,
		Rule: identity.TenantRule{AddressWays: []string{identity.WayCompany}},
	}
	for _, tt := range []struct {
		name    string
		address string
		mailed  bool
	}{
		{"sent", "alice@beta.example", true},
		{"an address nobody has", "bob@beta.example", true},
		{"malformed", "alice@", false},
		{"nothing typed", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := len(w.mailed())
			res, err := calls.RequestEmailLoginCode(ctx, proofCallsAssured(&identitypb.RequestEmailLoginCodeRequest{Email: tt.address}))
			require.NoError(t, err, "every address is answered alike")
			callsSame(t, &identitypb.RequestEmailLoginCodeResponse{}, res.Msg)
			mailed := w.mailed()[before:]
			if !tt.mailed {
				assert.Empty(t, mailed)
				return
			}
			require.Len(t, mailed, 1)
			assert.Equal(t, tt.address, mailed[0].Address)
			assert.Equal(t, identity.ProofSignIn, mailed[0].Use)
		})
	}

	t.Run("a company that takes no code", func(t *testing.T) {
		_, err := calls.RequestEmailLoginCode(ctx, proofCallsAssured(&identitypb.RequestEmailLoginCodeRequest{Email: "carol@acme.example"}))
		olderCallsAnotherWay(t, err)
	})

	t.Run("the header reaches the check", func(t *testing.T) {
		before := len(w.asked)
		_, err := calls.RequestEmailLoginCode(ctx, connect.NewRequest(&identitypb.RequestEmailLoginCodeRequest{Email: "dave@beta.example"}))
		proofCallsRefused(t, err, connect.CodePermissionDenied, refusal.ProofOpensNothing)
		assert.Len(t, w.asked, before)
		assert.Equal(t, "email_login_code", w.endpoints[len(w.endpoints)-1])
	})
}

func TestVerifyEmailLoginCodeCall(t *testing.T) {
	t.Parallel()
	ask := func(ctx context.Context, t *testing.T, calls olderCalls) {
		t.Helper()
		_, err := calls.RequestEmailLoginCode(ctx, proofCallsAssured(&identitypb.RequestEmailLoginCodeRequest{Email: "alice@beta.example"}))
		require.NoError(t, err)
	}
	verify := func(ctx context.Context, calls olderCalls, address, code string) (*connect.Response[identitypb.VerifyEmailLoginCodeResponse], error) {
		return calls.VerifyEmailLoginCode(ctx, connect.NewRequest(&identitypb.VerifyEmailLoginCodeRequest{Email: address, Code: code}))
	}

	t.Run("signs in", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := w.person("alice@beta.example")
		ask(ctx, t, calls)
		res, err := verify(ctx, calls, "Alice@Beta.example", proofCallsCode)
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		olderCallsOpened(t, w, alice, res.Msg)
		assert.Equal(t, []protoreflect.Name{"access_token", "expires_in", "refresh_token", "user"}, proofCallsSet(res.Msg))
		assert.Empty(t, w.made)
	})

	t.Run("makes an account", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		ask(ctx, t, calls)
		res, err := verify(ctx, calls, "alice@beta.example", proofCallsCode)
		require.NoError(t, err)
		require.Len(t, w.made, 1)
		olderCallsOpened(t, w, w.holders["alice@beta.example"].UserID, res.Msg)
		assert.Equal(t, "alice@beta.example", res.Msg.GetUser().GetEmail())
	})

	t.Run("wrong", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := w.person("alice@beta.example")
		ask(ctx, t, calls)
		for name, typed := range map[string][2]string{
			"another code":            {"alice@beta.example", "000000"},
			"an address nobody typed": {"bob@beta.example", proofCallsCode},
			"no code":                 {"alice@beta.example", ""},
			"no address":              {"", proofCallsCode},
		} {
			t.Run(name, func(t *testing.T) {
				_, err := verify(ctx, calls, typed[0], typed[1])
				olderCallsSays(t, err, connect.CodeUnauthenticated, "email login code is invalid or expired")
			})
		}
		assert.Empty(t, w.sessions)
		res, err := verify(ctx, calls, "alice@beta.example", proofCallsCode)
		require.NoError(t, err, "one wrong code does not end it")
		olderCallsOpened(t, w, alice, res.Msg)
	})

	t.Run("a second step", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		w.answers[w.person("alice@beta.example")] = []string{identity.WayAuthenticator, identity.WayRecoveryCode}
		ask(ctx, t, calls)
		res, err := verify(ctx, calls, "alice@beta.example", proofCallsCode)
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		olderCallsSecondStep(t, w, res.Msg)
	})
}

func TestVerifyTotpCall(t *testing.T) {
	t.Parallel()
	// halfway signs in with a password, and returns whose it is and the challenge that comes next.
	halfway := func(ctx context.Context, t *testing.T, calls olderCalls, w *olderCallsWorld) (alice, challengeID string) {
		t.Helper()
		alice = w.person("alice@beta.example")
		w.passwords[alice] = proofCallsPassword
		w.answers[alice] = []string{identity.WayAuthenticator, identity.WayRecoveryCode}
		res, err := calls.PasswordLogin(ctx, proofCallsAssured(&identitypb.PasswordLoginRequest{
			Email: "alice@beta.example", Password: proofCallsPassword,
		}))
		require.NoError(t, err)
		require.NotEmpty(t, res.Msg.GetLoginChallengeId())
		return alice, res.Msg.GetLoginChallengeId()
	}
	verify := func(ctx context.Context, calls olderCalls, challengeID, code string) (*connect.Response[identitypb.VerifyTotpResponse], error) {
		return calls.VerifyTotp(ctx, connect.NewRequest(&identitypb.VerifyTotpRequest{LoginChallengeId: challengeID, Code: code}))
	}

	for name, code := range map[string]string{"signs in": proofCallsCode, "a recovery code": olderCallsRecoveryCode} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			calls, w, ctx := newOlderCalls(t)
			alice, challengeID := halfway(ctx, t, calls, w)
			res, err := verify(ctx, calls, challengeID, code)
			require.NoError(t, err)
			proofCallsUnstored(t, res)
			olderCallsOpened(t, w, alice, res.Msg)
		})
	}

	t.Run("wrong", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice, challengeID := halfway(ctx, t, calls, w)
		_, err := verify(ctx, calls, challengeID, "000000")
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid totp code")
		_, err = verify(ctx, calls, "of nobody", proofCallsCode)
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid totp code")
		assert.Empty(t, w.sessions)
		res, err := verify(ctx, calls, challengeID, proofCallsCode)
		require.NoError(t, err, "a mistyped code costs no new password")
		olderCallsOpened(t, w, alice, res.Msg)
	})

	t.Run("empty fields", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		_, challengeID := halfway(ctx, t, calls, w)
		_, err := verify(ctx, calls, challengeID, "")
		assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err))
		_, err = verify(ctx, calls, "", proofCallsCode)
		assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err))
	})
}

func TestBeginPasskeyLoginCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	w.person("alice@beta.example")
	for name, address := range map[string]string{
		"without an address": "", "with one": "alice@beta.example", "with one nobody has": "bob@beta.example", "with none at all": "alice@",
	} {
		t.Run(name, func(t *testing.T) {
			res, err := calls.BeginPasskeyLogin(ctx, connect.NewRequest(&identitypb.BeginPasskeyLoginRequest{Email: address}))
			require.NoError(t, err)
			proofCallsUnstored(t, res)
			assert.NotEmpty(t, res.Msg.GetChallengeId())
			res.Msg.ChallengeId = ""
			callsSame(t, &identitypb.BeginPasskeyLoginResponse{OptionsJson: `{"challenge":"YQ"}`}, res.Msg)
		})
	}

	t.Run("not set up", func(t *testing.T) {
		_, err := calls.BeginPasskeyLogin(olderCallsWithout(ctx, identity.WayPasskey), connect.NewRequest(&identitypb.BeginPasskeyLoginRequest{}))
		olderCallsSays(t, err, connect.CodeFailedPrecondition, "passkeys are not available on this host")
	})
}

func TestCompletePasskeyLoginCall(t *testing.T) {
	t.Parallel()
	begin := func(ctx context.Context, t *testing.T, calls olderCalls) string {
		t.Helper()
		res, err := calls.BeginPasskeyLogin(ctx, connect.NewRequest(&identitypb.BeginPasskeyLoginRequest{}))
		require.NoError(t, err)
		return res.Msg.GetChallengeId()
	}
	complete := func(ctx context.Context, calls olderCalls, challengeID, credential string) (*connect.Response[identitypb.CompletePasskeyLoginResponse], error) {
		return calls.CompletePasskeyLogin(ctx, connect.NewRequest(&identitypb.CompletePasskeyLoginRequest{
			ChallengeId: challengeID, CredentialJson: credential,
		}))
	}

	t.Run("signs in", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := w.person("alice@beta.example")
		res, err := complete(ctx, calls, begin(ctx, t, calls), olderCallsCredential(alice))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		olderCallsOpened(t, w, alice, res.Msg)
	})

	t.Run("wrong", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := w.person("alice@beta.example")
		challengeID := begin(ctx, t, calls)
		_, err := complete(ctx, calls, challengeID, olderCallsCredential("nobody"))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "passkey sign-in failed")
		_, err = complete(ctx, calls, "of nobody", olderCallsCredential(alice))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "passkey sign-in failed")
		_, err = complete(ctx, calls, challengeID, "")
		assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err))
		assert.Empty(t, w.sessions)
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := w.person("alice@beta.example")
		challengeID := begin(ctx, t, calls)
		_, err := complete(ctx, calls, challengeID, olderCallsCredential(alice))
		require.NoError(t, err)
		_, err = complete(ctx, calls, challengeID, olderCallsCredential(alice))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "passkey sign-in failed")
		assert.Equal(t, 1, olderCallsSessions(w, alice))
	})

	t.Run("a company that asks for more than a passkey", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := w.person("alice@beta.example")
		w.answers[alice] = []string{identity.WayAuthenticator, identity.WayRecoveryCode}
		_, err := complete(ctx, calls, begin(ctx, t, calls), olderCallsCredential(alice))
		olderCallsAnotherWay(t, err)
		assert.Empty(t, w.sessions)
	})
}

func TestSendEmailVerificationCall(t *testing.T) {
	t.Parallel()
	send := func(ctx context.Context, calls olderCalls, returnTo string) (*connect.Response[identitypb.SendEmailVerificationResponse], error) {
		return calls.SendEmailVerification(ctx, connect.NewRequest(&identitypb.SendEmailVerificationRequest{
			ReturnTo: returnTo, Product: "not read",
		}))
	}

	t.Run("sent", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		ctx = w.as(ctx, w.unproved("alice@beta.example"), identity.ClaimPerson)
		res, err := send(ctx, calls, proofCallsReturnTo)
		require.NoError(t, err)
		callsSame(t, &identitypb.SendEmailVerificationResponse{}, res.Msg)
		require.Len(t, w.mailed(), 1)
		asked := w.mailed()[0]
		assert.Equal(t, identity.ProofSession, asked.Use)
		assert.Equal(t, w.holders["alice@beta.example"].ID, asked.IdentifierID)
		assert.Equal(t, proofCallsReturnTo, asked.RedirectURI)
	})

	t.Run("proved already", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		ctx = w.as(ctx, w.person("alice@beta.example"), identity.ClaimPerson)
		res, err := send(ctx, calls, "")
		require.NoError(t, err)
		callsSame(t, &identitypb.SendEmailVerificationResponse{}, res.Msg)
		assert.Empty(t, w.asked)
	})

	t.Run("an address to return to that is not on the list", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		ctx = w.as(ctx, w.unproved("alice@beta.example"), identity.ClaimPerson)
		_, err := send(ctx, calls, "https://elsewhere.example")
		assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err))
		assert.Empty(t, w.asked)
	})
}

func TestVerifyEmailCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	alice, bob := w.unproved("alice@beta.example"), w.unproved("bob@beta.example")
	_, err := calls.SendEmailVerification(w.as(ctx, alice, identity.ClaimPerson), connect.NewRequest(&identitypb.SendEmailVerificationRequest{}))
	require.NoError(t, err)
	link := w.links["alice@beta.example"]
	require.NotEmpty(t, link)
	verify := func(ctx context.Context, link string) (*connect.Response[identitypb.VerifyEmailResponse], error) {
		return calls.VerifyEmail(ctx, connect.NewRequest(&identitypb.VerifyEmailRequest{Token: link}))
	}
	// Alice opens the mail on another device than the one that asked for it.
	elsewhere := w.as(ctx, alice, identity.ClaimPerson)

	_, err = verify(w.as(ctx, bob, identity.ClaimPerson), link)
	olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid token")
	assert.Equal(t, identity.IdentifierUnproved, w.holders["alice@beta.example"].State, "another account's link proves nothing")
	_, err = verify(elsewhere, "made up")
	olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid token")
	_, err = verify(elsewhere, "")
	assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err))

	proved, err := verify(elsewhere, link)
	require.NoError(t, err)
	assert.Equal(t, alice, proved.Msg.GetUser().GetId())
	assert.Equal(t, "alice@beta.example", proved.Msg.GetUser().GetEmail())
	assert.True(t, proved.Msg.GetUser().GetEmailVerified(), "the user in the answer has the address proved")
	assert.Equal(t, w.holders["alice@beta.example"].ProvedAtMs, proved.Msg.GetUser().GetEmailVerifiedAt())

	again, err := verify(elsewhere, link)
	require.NoError(t, err, "opened twice")
	callsSame(t, proved.Msg, again.Msg)
}

func TestRequestEmailChangeCall(t *testing.T) {
	t.Parallel()
	change := func(ctx context.Context, calls olderCalls, address, password string) (*connect.Response[identitypb.RequestEmailChangeResponse], error) {
		return calls.RequestEmailChange(ctx, connect.NewRequest(&identitypb.RequestEmailChangeRequest{
			NewEmail: address, CurrentPassword: password,
		}))
	}
	calls, w, ctx := newOlderCalls(t)
	alice := w.person("alice@beta.example")
	w.person("bob@beta.example")
	w.passwords[alice] = proofCallsPassword
	ctx = w.as(ctx, alice, identity.ClaimPerson)

	for name, address := range map[string]string{
		"sent": "alice@example.com", "an address somebody has answers alike": "bob@beta.example",
	} {
		t.Run(name, func(t *testing.T) {
			before := len(w.mailed())
			res, err := change(ctx, calls, address, proofCallsPassword)
			require.NoError(t, err)
			callsSame(t, &identitypb.RequestEmailChangeResponse{}, res.Msg)
			mailed := w.mailed()[before:]
			require.Len(t, mailed, 1)
			assert.Equal(t, identity.ProofOneCall, mailed[0].Use)
			assert.Equal(t, address, mailed[0].Address)
		})
	}

	t.Run("a wrong password", func(t *testing.T) {
		before := len(w.mailed())
		_, err := change(ctx, calls, "carol@example.com", "wrong")
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid credentials")
		assert.Len(t, w.mailed(), before)
	})

	t.Run("nothing to change to", func(t *testing.T) {
		for _, typed := range [][2]string{
			{"", proofCallsPassword}, {"alice@", proofCallsPassword}, {"alice@beta.example", proofCallsPassword}, {"alice@example.com", ""},
		} {
			_, err := change(ctx, calls, typed[0], typed[1])
			assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err))
		}
	})
}

func TestConfirmEmailChangeCall(t *testing.T) {
	t.Parallel()
	// asked is an account that asked to be known by another address, and the link it was mailed.
	asked := func(ctx context.Context, t *testing.T, calls olderCalls, w *olderCallsWorld) (as context.Context, alice, link string) {
		t.Helper()
		alice = w.person("alice@beta.example")
		w.passwords[alice] = proofCallsPassword
		as = w.as(ctx, alice, identity.ClaimPerson)
		_, err := calls.RequestEmailChange(as, connect.NewRequest(&identitypb.RequestEmailChangeRequest{
			NewEmail: "alice@example.com", CurrentPassword: proofCallsPassword,
		}))
		require.NoError(t, err)
		require.NotEmpty(t, w.links["alice@example.com"])
		return as, alice, w.links["alice@example.com"]
	}
	confirm := func(ctx context.Context, calls olderCalls, link string) (*connect.Response[identitypb.ConfirmEmailChangeResponse], error) {
		return calls.ConfirmEmailChange(ctx, connect.NewRequest(&identitypb.ConfirmEmailChangeRequest{Token: link}))
	}

	t.Run("changed", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		as, alice, link := asked(ctx, t, calls, w)
		res, err := confirm(as, calls, link)
		require.NoError(t, err)
		assert.Equal(t, alice, res.Msg.GetUser().GetId())
		assert.Equal(t, "alice@example.com", res.Msg.GetUser().GetEmail(), "the user in the answer has the new address")
		assert.True(t, res.Msg.GetUser().GetEmailVerified())
		assert.Equal(t, alice, w.holders["alice@example.com"].UserID)
		assert.NotContains(t, w.holders, "alice@beta.example")
	})

	t.Run("held by somebody", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		as, _, link := asked(ctx, t, calls, w)
		bob := w.person("alice@example.com")
		_, err := confirm(as, calls, link)
		olderCallsSays(t, err, connect.CodeAlreadyExists, "already exists")
		assert.Equal(t, bob, w.holders["alice@example.com"].UserID)
		assert.Contains(t, w.holders, "alice@beta.example")
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		as, _, link := asked(ctx, t, calls, w)
		_, err := confirm(as, calls, link)
		require.NoError(t, err)
		_, err = confirm(as, calls, link)
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid token")
		assert.Contains(t, w.holders, "alice@example.com")
	})

	t.Run("a link of nobody", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		as, _, link := asked(ctx, t, calls, w)
		_, err := confirm(as, calls, "made up")
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid token")
		_, err = confirm(w.as(ctx, w.person("bob@beta.example"), identity.ClaimPerson), calls, link)
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid token")
		_, err = confirm(as, calls, "")
		assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err))
		assert.NotContains(t, w.holders, "alice@example.com")
	})
}

func TestRequestPhoneVerificationCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	alice := w.person("alice@beta.example")
	w.phone(alice, "+15550100123")
	ctx = w.as(ctx, alice, identity.ClaimPerson)
	ask := func(number string) (*connect.Response[identitypb.RequestPhoneVerificationResponse], error) {
		return calls.RequestPhoneVerification(ctx, connect.NewRequest(&identitypb.RequestPhoneVerificationRequest{PhoneNumber: number}))
	}

	_, err := ask("+1 555 010 0123")
	olderCallsSays(t, err, connect.CodeAlreadyExists, "phone number is already verified")
	_, err = ask(olderCallsNoCountry + " 555 0100")
	olderCallsSays(t, err, connect.CodeInvalidArgument,
		"phone_country_not_allowed: phone numbers with that country calling code are not accepted here")
	assert.Empty(t, w.asked)

	res, err := ask("+1 555 010 0124")
	require.NoError(t, err)
	callsSame(t, &identitypb.RequestPhoneVerificationResponse{}, res.Msg)
	require.Len(t, w.asked, 1)
	assert.Equal(t, identity.ProofOneCall, w.asked[0].Use)
	assert.Equal(t, identity.WayPhoneCode, w.asked[0].Way)
}

func TestVerifyPhoneCodeCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	alice := w.person("alice@beta.example")
	w.phone(w.person("bob@beta.example"), "+15550100199")
	ctx = w.as(ctx, alice, identity.ClaimPerson)
	ask := func(number string) {
		_, err := calls.RequestPhoneVerification(ctx, connect.NewRequest(&identitypb.RequestPhoneVerificationRequest{PhoneNumber: number}))
		require.NoError(t, err)
	}
	verify := func(number, code string) (*connect.Response[identitypb.VerifyPhoneCodeResponse], error) {
		return calls.VerifyPhoneCode(ctx, connect.NewRequest(&identitypb.VerifyPhoneCodeRequest{PhoneNumber: number, Code: code}))
	}

	ask("+1 555 010 0123")
	_, err := verify("+1 555 010 0123", "000000")
	olderCallsSays(t, err, connect.CodeUnauthenticated, "phone verification code is invalid or expired")
	_, err = verify("+1 555 010 0123", "")
	assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err))
	res, err := verify("+1 555 010 0123", proofCallsCode)
	require.NoError(t, err)
	assert.Equal(t, alice, res.Msg.GetUser().GetId())
	assert.Equal(t, "+15550100123", res.Msg.GetUser().GetPhoneNumber())
	assert.True(t, res.Msg.GetUser().GetPhoneVerified())

	ask("+1 555 010 0199")
	_, err = verify("+1 555 010 0199", proofCallsCode)
	olderCallsSays(t, err, connect.CodeAlreadyExists, "phone_number_taken: that phone number belongs to another account")
	assert.Equal(t, alice, w.holders["+15550100123"].UserID, "the one they had stays")
}

func TestRemovePhoneCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	remove := func(userID string) (*connect.Response[identitypb.RemovePhoneResponse], error) {
		return calls.RemovePhone(w.as(ctx, userID, identity.ClaimPerson), connect.NewRequest(&identitypb.RemovePhoneRequest{}))
	}
	alice := w.person("alice@beta.example")
	w.phone(alice, "+15550100123")

	for _, name := range []string{"removed", "none"} {
		t.Run(name, func(t *testing.T) {
			res, err := remove(alice)
			require.NoError(t, err)
			assert.Equal(t, alice, res.Msg.GetUser().GetId())
			assert.Equal(t, "alice@beta.example", res.Msg.GetUser().GetEmail())
			assert.Empty(t, res.Msg.GetUser().GetPhoneNumber())
			assert.False(t, res.Msg.GetUser().GetPhoneVerified())
			assert.NotContains(t, w.holders, "+15550100123")
		})
	}

	t.Run("the only way in", func(t *testing.T) {
		w.users["bob"] = identity.User{ID: "bob", Name: "Bob", Status: identity.StatusActive, Kind: identity.UserKindHuman}
		w.phone("bob", "+15550100199")
		_, err := remove("bob")
		olderCallsSays(t, err, connect.CodeFailedPrecondition, "cannot remove the last sign-in credential")
		assert.Contains(t, w.holders, "+15550100199")
	})
}

func TestRequestRecoveryEmailCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	ctx = w.as(ctx, w.person("alice@beta.example"), identity.ClaimPerson)
	ask := func(ctx context.Context) (*connect.Response[identitypb.RequestRecoveryEmailResponse], error) {
		return calls.RequestRecoveryEmail(ctx, connect.NewRequest(&identitypb.RequestRecoveryEmailRequest{Email: "alice@example.com"}))
	}

	t.Run("switched off", func(t *testing.T) {
		_, err := ask(olderCallsWithout(ctx, identity.WayEmailCode))
		olderCallsSays(t, err, connect.CodePermissionDenied, "access not allowed for this project")
		assert.Empty(t, w.asked)
	})

	t.Run("held", func(t *testing.T) {
		sid := identity.CallerOf(ctx).SID
		w.held[sid] = true
		defer delete(w.held, sid)
		_, err := ask(ctx)
		olderCallsSays(t, err, connect.CodeFailedPrecondition,
			"recovery_hold: a recovery email signed in to this account recently; account security changes are held until the hold ends")
		assert.Empty(t, w.asked)
	})

	t.Run("sent", func(t *testing.T) {
		res, err := ask(ctx)
		require.NoError(t, err)
		callsSame(t, &identitypb.RequestRecoveryEmailResponse{}, res.Msg)
		require.Len(t, w.mailed(), 1)
		assert.Equal(t, identity.ProofOneCall, w.mailed()[0].Use)
		assert.Equal(t, "alice@example.com", w.mailed()[0].Address)
	})
}

func TestVerifyRecoveryEmailCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	w.mostRecovery = 1
	alice := w.person("alice@beta.example")
	ctx = w.as(ctx, alice, identity.ClaimPerson)
	ask := func(address string) {
		_, err := calls.RequestRecoveryEmail(ctx, connect.NewRequest(&identitypb.RequestRecoveryEmailRequest{Email: address}))
		require.NoError(t, err)
	}
	verify := func(address, code string) (*connect.Response[identitypb.VerifyRecoveryEmailResponse], error) {
		return calls.VerifyRecoveryEmail(ctx, connect.NewRequest(&identitypb.VerifyRecoveryEmailRequest{Email: address, Code: code}))
	}

	ask("alice@example.com")
	_, err := verify("alice@example.com", "000000")
	olderCallsSays(t, err, connect.CodeUnauthenticated, "recovery email code is invalid or expired")
	res, err := verify("Alice@example.com", proofCallsCode)
	require.NoError(t, err)
	callsSame(t, &identitypb.VerifyRecoveryEmailResponse{RecoveryEmails: []*identitypb.RecoveryEmail{
		{Email: "alice@example.com", VerifiedAt: w.holders["alice@example.com"].ProvedAtMs},
	}}, res.Msg)
	assert.Equal(t, identity.ForRecovery, w.holders["alice@example.com"].Use, "it signs nobody in")

	ask("alice@acme.example")
	_, err = verify("alice@acme.example", proofCallsCode)
	olderCallsSays(t, err, connect.CodeResourceExhausted, "this account has the most recovery emails it may hold")
	assert.NotContains(t, w.holders, "alice@acme.example")
}

func TestListRecoveryEmailsCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	alice := w.person("alice@beta.example")
	list := func(t *testing.T) *identitypb.ListRecoveryEmailsResponse {
		t.Helper()
		res, err := calls.ListRecoveryEmails(w.as(ctx, alice, identity.ClaimPerson), connect.NewRequest(&identitypb.ListRecoveryEmailsRequest{}))
		require.NoError(t, err)
		return res.Msg
	}

	callsSame(t, &identitypb.ListRecoveryEmailsResponse{}, list(t))

	w.recovers(alice, "alice@acme.example", 20)
	w.recovers(alice, "alice@example.com", 10)
	w.recovers(w.person("bob@beta.example"), "bob@example.com", 5)
	two := []*identitypb.RecoveryEmail{
		{Email: "alice@example.com", VerifiedAt: 10}, {Email: "alice@acme.example", VerifiedAt: 20},
	}
	callsSame(t, &identitypb.ListRecoveryEmailsResponse{RecoveryEmails: two}, list(t))

	w.holdUntilMs = 30
	callsSame(t, &identitypb.ListRecoveryEmailsResponse{RecoveryEmails: two, HoldUntil: 30}, list(t))
}

func TestRemoveRecoveryEmailCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	alice := w.person("alice@beta.example")
	ctx = w.as(ctx, alice, identity.ClaimPerson)
	w.recovers(alice, "alice@example.com", 10)
	w.recovers(alice, "alice@acme.example", 20)
	remove := func(address string) (*connect.Response[identitypb.RemoveRecoveryEmailResponse], error) {
		return calls.RemoveRecoveryEmail(ctx, connect.NewRequest(&identitypb.RemoveRecoveryEmailRequest{Email: address}))
	}

	res, err := remove("alice@example.com")
	require.NoError(t, err)
	callsSame(t, &identitypb.RemoveRecoveryEmailResponse{RecoveryEmails: []*identitypb.RecoveryEmail{
		{Email: "alice@acme.example", VerifiedAt: 20},
	}}, res.Msg)

	for _, address := range []string{"alice@example.com", "alice@beta.example", "bob@example.com"} {
		_, err = remove(address)
		olderCallsSays(t, err, connect.CodeNotFound, "not found")
	}
	assert.Contains(t, w.holders, "alice@beta.example", "an address to sign in with is none of them")

	res, err = remove("ALICE@Acme.Example")
	require.NoError(t, err)
	callsSame(t, &identitypb.RemoveRecoveryEmailResponse{}, res.Msg)
}

func TestLinkIdentityCall(t *testing.T) {
	t.Parallel()
	request := func(left *identitypb.BeginOAuthLoginResponse) *identitypb.LinkIdentityRequest {
		return &identitypb.LinkIdentityRequest{
			Provider: "google", RedirectUri: olderCallsBack, StateToken: left.GetStateToken(), State: left.GetState(),
			Code: "a code of theirs", CodeVerifier: "not read",
		}
	}

	t.Run("added", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		alice := w.person("alice@beta.example")
		ctx = w.as(ctx, alice, identity.ClaimPerson)
		res, err := calls.LinkIdentity(ctx, connect.NewRequest(request(olderCallsLeft(ctx, t, calls))))
		require.NoError(t, err)
		added := w.holders[olderCallsAtGoogle]
		assert.Equal(t, alice, added.UserID)
		callsSame(t, &identitypb.LinkIdentityResponse{Identity: &identitypb.LinkedIdentity{
			Provider: "google", ProviderUserId: olderCallsAtGoogle, LinkedAt: added.AddedAtMs,
		}}, res.Msg)
		assert.Equal(t, identity.Redirect{Code: "a code of theirs", State: proofCallsState}, w.redirect)
	})

	t.Run("held", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		bob := w.person("bob@beta.example")
		w.link(bob, "google")
		ctx = w.as(ctx, w.person("alice@beta.example"), identity.ClaimPerson)
		_, err := calls.LinkIdentity(ctx, connect.NewRequest(request(olderCallsLeft(ctx, t, calls))))
		olderCallsSays(t, err, connect.CodeAlreadyExists, "already exists")
		assert.Equal(t, bob, w.holders[olderCallsAtGoogle].UserID)
	})

	t.Run("a wrong state", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		ctx = w.as(ctx, w.person("alice@beta.example"), identity.ClaimPerson)
		in := request(olderCallsLeft(ctx, t, calls))
		in.State = "of another browser"
		_, err := calls.LinkIdentity(ctx, connect.NewRequest(in))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "invalid credentials")
		assert.NotContains(t, w.holders, olderCallsAtGoogle)
	})

	t.Run("begun signed out", func(t *testing.T) {
		t.Parallel()
		calls, w, ctx := newOlderCalls(t)
		in := request(olderCallsLeft(ctx, t, calls))
		_, err := calls.LinkIdentity(w.as(ctx, w.person("alice@beta.example"), identity.ClaimPerson), connect.NewRequest(in))
		olderCallsSays(t, err, connect.CodeUnauthenticated, "begin again: the way to the provider was not begun in this session")
		assert.NotContains(t, w.holders, olderCallsAtGoogle)
		assert.Empty(t, w.redirect, "nothing is asked of the provider")
	})
}

// olderCallsLinked gives an account two at providers, the one at GitHub first.
func olderCallsLinked(w *olderCallsWorld, userID string) {
	for source, addedAtMs := range map[string]int64{"google": 20, "github": 10} {
		w.link(userID, source)
		held := w.holders["their number at "+source]
		held.AddedAtMs = addedAtMs
		w.holders[held.Value] = held
	}
}

func TestListLinkedIdentitiesCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	alice := w.person("alice@beta.example")
	ctx = w.as(ctx, alice, identity.ClaimPerson)
	list := func(t *testing.T) *identitypb.ListLinkedIdentitiesResponse {
		t.Helper()
		res, err := calls.ListLinkedIdentities(ctx, connect.NewRequest(&identitypb.ListLinkedIdentitiesRequest{}))
		require.NoError(t, err)
		return res.Msg
	}

	callsSame(t, &identitypb.ListLinkedIdentitiesResponse{}, list(t))
	olderCallsLinked(w, alice)
	callsSame(t, &identitypb.ListLinkedIdentitiesResponse{Identities: []*identitypb.LinkedIdentity{
		{Provider: "github", ProviderUserId: "their number at github", LinkedAt: 10},
		{Provider: "google", ProviderUserId: olderCallsAtGoogle, LinkedAt: 20},
	}}, list(t))
}

func TestUnlinkIdentityCall(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newOlderCalls(t)
	w.users["alice"] = identity.User{ID: "alice", Name: "Alice", Status: identity.StatusActive, Kind: identity.UserKindHuman}
	olderCallsLinked(w, "alice")
	ctx = w.as(ctx, "alice", identity.ClaimPerson)
	unlink := func(provider, accountThere string) (*connect.Response[identitypb.UnlinkIdentityResponse], error) {
		return calls.UnlinkIdentity(ctx, connect.NewRequest(&identitypb.UnlinkIdentityRequest{
			Provider: provider, ProviderUserId: accountThere,
		}))
	}

	res, err := unlink("google", olderCallsAtGoogle)
	require.NoError(t, err)
	callsSame(t, &identitypb.UnlinkIdentityResponse{}, res.Msg)
	assert.NotContains(t, w.holders, olderCallsAtGoogle)

	_, err = unlink("google", olderCallsAtGoogle)
	olderCallsSays(t, err, connect.CodeNotFound, "not found")
	_, err = unlink("github", "their number at github")
	olderCallsSays(t, err, connect.CodeFailedPrecondition, "cannot remove the last sign-in credential")
	assert.Contains(t, w.holders, "their number at github")
	_, err = unlink("github", "")
	assert.Equal(t, connect.CodeInvalidArgument, olderCallsCode(t, err))
}
