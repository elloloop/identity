package proof

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	ruleNow     = int64(1_800_000_000_000)
	ruleHour    = int64(60 * 60 * 1000)
	ruleDay     = 24 * ruleHour
	ruleCompany = "tenant-acme"
	ruleAlice   = "alice"
	ruleBob     = "bob"
)

// The names that are proved here: an address on a company's domain, a number, and an account at a provider and at the
// company's own sign-in.
var (
	ruleMail = identity.Name{
		Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example",
	}
	ruleNumber = identity.Name{Kind: identity.KindPhone, Value: "+15550100", Address: "+15550100"}
	ruleGoogle = identity.Name{
		Kind: identity.KindProvider, Value: "subject", Source: "google", Address: "Alice@Acme.example", Domain: "acme.example",
	}
	ruleOwnSignIn = identity.Name{
		Kind: identity.KindCompany, Value: "subject", Source: "connection", Address: "alice@acme.example", Domain: "acme.example",
	}
)

// ruleProject lets people prove things in every way there is.
func ruleProject(change ...func(*identity.ProjectWays)) identity.ProjectWays {
	ways := identity.ProjectWays{
		Allowed: []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
			identity.WayProvider, identity.WayCompany, identity.WayAuthenticator,
		},
		OwnAddresses: "any",
		Times:        identity.Times{PhoneQuietDays: 90},
	}
	for _, c := range change {
		c(&ways)
	}
	return ways
}

// ruleStart is a start of one way with everything that way needs.
func ruleStart(way string, change ...func(*identity.Start)) identity.Start {
	st := identity.Start{Use: identity.ProofSignIn, Way: way}
	switch way {
	case identity.WayEmailCode, identity.WayPassword:
		st.Address = "alice@acme.example"
	case identity.WayPhoneCode:
		st.Address = "+1 555 0100"
	case identity.WayProvider:
		st.Provider, st.RedirectURI = "google", "https://app.example.com/back"
	case identity.WayCompany:
		st.ConnectionID, st.RedirectURI = "connection", "https://app.example.com/back"
	case identity.WayAuthenticator, identity.WayRecoveryCode:
		st.AfterProofID = "first"
	}
	for _, c := range change {
		c(&st)
	}
	return st
}

// ruleHeld is the identifier an account holds a name by. It was proved and used an hour ago.
func ruleHeld(id, userID string, n identity.Name, change ...func(*identity.Identifier)) *identity.Identifier {
	i := &identity.Identifier{
		ID: id, UserID: userID, Kind: n.Kind, Value: n.Value, Source: n.Source, Address: n.Address, Domain: n.Domain,
		Use: identity.ForSignIn, State: identity.IdentifierActive,
		AddedAtMs: ruleNow - ruleHour, ProvedAtMs: ruleNow - ruleHour, LastUsedAtMs: ruleNow - ruleHour,
	}
	for _, c := range change {
		c(i)
	}
	return i
}

func ruleUnproved(i *identity.Identifier) {
	i.State, i.ProvedAtMs, i.LastUsedAtMs = identity.IdentifierUnproved, 0, 0
}

func ruleForRecovery(i *identity.Identifier) { i.Use = identity.ForRecovery }

func TestCheckStart(t *testing.T) {
	t.Parallel()
	session := func(st *identity.Start) { st.Use = identity.ProofSession }
	oneCall := func(st *identity.Start) { st.Use = identity.ProofOneCall }
	unnamed := func(st *identity.Start) { st.Address = "" }
	byID := func(st *identity.Start) { st.Address, st.IdentifierID = "", "identifier" }
	beside := func(st *identity.Start) { st.IdentifierID = "identifier" }
	after := func(st *identity.Start) { st.AfterProofID = "first" }
	alone := func(st *identity.Start) { st.AfterProofID = "" }
	invited := func(st *identity.Start) { st.InvitationToken = "token" }

	const (
		bad      = refusal.ProofRequestInvalid
		stranger = refusal.ProofNeedsSession
		off      = refusal.ProofWayNotAllowed
	)
	codes := map[refusal.Reason]connect.Code{
		bad:      connect.CodeInvalidArgument,
		stranger: connect.CodeUnauthenticated,
		off:      connect.CodeFailedPrecondition,
	}

	type testCase struct {
		name     string
		st       identity.Start
		allowed  []string
		signedIn bool
		refused  refusal.Reason
	}
	tests := []testCase{
		{name: "a use that is none", st: ruleStart(identity.WayEmailCode, func(st *identity.Start) { st.Use = "" }), refused: bad},
		{name: "for a session, without one", st: ruleStart(identity.WayEmailCode, session), refused: stranger},
		{name: "for a session, with one", st: ruleStart(identity.WayEmailCode, session), signedIn: true},
		{name: "for one call, without a session", st: ruleStart(identity.WayEmailCode, oneCall), refused: stranger},
		{name: "for one call, with a session", st: ruleStart(identity.WayEmailCode, oneCall), signedIn: true},
		{name: "a sign-in by somebody signed in", st: ruleStart(identity.WayEmailCode), signedIn: true},

		{name: "a word that is no way", st: ruleStart("smoke"), signedIn: true, refused: bad},
		{name: "no way", st: ruleStart(""), refused: bad},
		{name: "a way only a session has", st: ruleStart(identity.WayAnonymous), refused: bad},
		{name: "a way from before", st: ruleStart(identity.WayEarlier), refused: bad},
		{
			name: "a way only a session has, listed all the same", st: ruleStart(identity.WayAnonymous),
			allowed: []string{identity.WayAnonymous}, refused: bad,
		},
		{
			name: "a way the project does not allow", st: ruleStart(identity.WayPasskey),
			allowed: []string{identity.WayEmailCode}, refused: off,
		},
		{name: "a project that allows none", st: ruleStart(identity.WayEmailCode), allowed: []string{}, refused: off},
		{
			name: "a recovery code where the authenticator is allowed", st: ruleStart(identity.WayRecoveryCode),
			allowed: []string{identity.WayAuthenticator},
		},
		{
			name: "a recovery code where the authenticator is not", st: ruleStart(identity.WayRecoveryCode),
			allowed: []string{identity.WayPassword}, refused: off,
		},

		{name: "a code to nowhere", st: ruleStart(identity.WayEmailCode, unnamed), refused: bad},
		{
			name: "a code to spaces", refused: bad,
			st: ruleStart(identity.WayEmailCode, func(st *identity.Start) { st.Address = " \t" }),
		},
		{name: "a text to nowhere", st: ruleStart(identity.WayPhoneCode, unnamed), refused: bad},
		{name: "a code to nowhere, signed in", st: ruleStart(identity.WayEmailCode, unnamed, session), signedIn: true, refused: bad},
		{name: "a code to nowhere, after a step", st: ruleStart(identity.WayEmailCode, unnamed, after), refused: bad},
		{name: "an identifier, signed in", st: ruleStart(identity.WayEmailCode, byID, session), signedIn: true},
		{name: "an identifier, after a step and signed in", st: ruleStart(identity.WayPhoneCode, byID, after), signedIn: true},
		{name: "an identifier, after a step of nobody known", st: ruleStart(identity.WayPhoneCode, byID, after), refused: bad},
		{name: "an identifier of nobody known", st: ruleStart(identity.WayEmailCode, byID), refused: bad},
		{name: "an identifier and its address, signed in", st: ruleStart(identity.WayEmailCode, beside, session), signedIn: true},
		{name: "an identifier and its address, after a step of nobody known", st: ruleStart(identity.WayEmailCode, beside, after), refused: bad},
		{name: "an identifier and its address of nobody known", st: ruleStart(identity.WayEmailCode, beside), refused: bad},

		{name: "a password for nobody", st: ruleStart(identity.WayPassword, unnamed), refused: bad},
		{name: "one's own password", st: ruleStart(identity.WayPassword, unnamed, session), signedIn: true},
		{name: "a password after a step", st: ruleStart(identity.WayPassword, unnamed, after)},
		{name: "a password by an identifier, after a step and signed in", st: ruleStart(identity.WayPassword, byID, after), signedIn: true},

		{
			name: "a provider without its name", refused: bad,
			st: ruleStart(identity.WayProvider, func(st *identity.Start) { st.Provider = "" }),
		},
		{
			name: "a provider asked in the app itself",
			st:   ruleStart(identity.WayProvider, func(st *identity.Start) { st.RedirectURI = "" }),
		},
		{
			name: "a company's sign-in without its id", refused: bad,
			st: ruleStart(identity.WayCompany, func(st *identity.Start) { st.ConnectionID = "" }),
		},
		{
			name: "a company's sign-in without a way back", refused: bad,
			st: ruleStart(identity.WayCompany, func(st *identity.Start) { st.RedirectURI = "" }),
		},

		{name: "an authenticator alone", st: ruleStart(identity.WayAuthenticator, alone), refused: bad},
		{name: "a recovery code alone", st: ruleStart(identity.WayRecoveryCode, alone), refused: bad},
		{name: "an authenticator alone by somebody signed in", st: ruleStart(identity.WayAuthenticator, alone), signedIn: true, refused: bad},
		{name: "an authenticator for a session", st: ruleStart(identity.WayAuthenticator, alone, session), signedIn: true},
		{name: "an authenticator for one call", st: ruleStart(identity.WayAuthenticator, alone, oneCall), signedIn: true},

		{name: "an invitation with a sign-in", st: ruleStart(identity.WayEmailCode, invited)},
		{name: "an invitation with a session", st: ruleStart(identity.WayEmailCode, invited, session), signedIn: true},
		{name: "an invitation with one call", st: ruleStart(identity.WayEmailCode, invited, oneCall), signedIn: true, refused: bad},
	}
	for _, way := range []string{
		identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
		identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
	} {
		tests = append(tests, testCase{name: "with all it needs: " + way, st: ruleStart(way)})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			project := ruleProject()
			if tt.allowed != nil {
				project.Allowed = tt.allowed
			}
			err := checkStart(tt.st, project, tt.signedIn)
			if tt.refused == "" {
				require.NoError(t, err)
				return
			}
			no := startRefused(t, err, codes[tt.refused], tt.refused)
			assert.NotEmpty(t, no.Say)
		})
	}
}

// ruleWords are the consts of identity's words whose names begin with a prefix, by name.
func ruleWords(t *testing.T, prefix string) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "../identity/words.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	words := map[string]string{}
	for _, decl := range file.Decls {
		of, ok := decl.(*ast.GenDecl)
		if !ok || of.Tok != token.CONST {
			continue
		}
		for _, spec := range of.Specs {
			value, ok := spec.(*ast.ValueSpec)
			require.True(t, ok)
			for i, name := range value.Names {
				if !strings.HasPrefix(name.Name, prefix) {
					continue
				}
				literal, ok := value.Values[i].(*ast.BasicLit)
				require.True(t, ok, name.Name)
				word, err := strconv.Unquote(literal.Value)
				require.NoError(t, err)
				words[name.Name] = word
			}
		}
	}
	return words
}

func TestKindOf(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		identity.WayEmailCode:     identity.KindEmail,
		identity.WayPhoneCode:     identity.KindPhone,
		identity.WayProvider:      identity.KindProvider,
		identity.WayCompany:       identity.KindCompany,
		identity.WayPassword:      "",
		identity.WayPasskey:       "",
		identity.WayAuthenticator: "",
		identity.WayRecoveryCode:  "",
		identity.WayAnonymous:     "",
		identity.WayEarlier:       "",
	}
	words := ruleWords(t, "Way")
	assert.Len(t, words, len(want))
	for name, way := range words {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kind, known := want[way]
			require.True(t, known, "say here which kind of name this way proves, or that it proves the account")
			assert.Equal(t, kind, kindOf(way))
		})
	}
	assert.Empty(t, kindOf("smoke"))
	assert.Empty(t, wayOfKind(identity.KindUsername))
}

func TestTakenWays(t *testing.T) {
	t.Parallel()
	own := []identity.SignInConnection{
		{ID: "on", State: connectionOn}, {ID: "draft", State: "draft"}, {ID: "off", State: "off"},
	}
	rule := func(ways, providers []string) identity.TenantRule {
		return identity.TenantRule{AddressWays: ways, AddressProviders: providers}
	}
	code := identity.Need{Way: identity.WayEmailCode}
	signIn := identity.Need{Way: identity.WayCompany, Source: "on"}
	google := identity.Need{Way: identity.WayProvider, Source: "google"}
	apple := identity.Need{Way: identity.WayProvider, Source: "apple"}

	tests := []struct {
		name    string
		rule    identity.TenantRule
		own     []identity.SignInConnection
		way     string
		source  string
		instead identity.Missing
	}{
		{name: "no rule takes a code", way: identity.WayEmailCode},
		{name: "no rule takes its own sign-in", own: own, way: identity.WayCompany, source: "on"},
		{
			name: "no rule takes no provider", own: own, way: identity.WayProvider, source: "google",
			instead: identity.Missing{{code, signIn}},
		},
		{
			name: "no rule and no sign-in of its own", way: identity.WayProvider, source: "google",
			instead: identity.Missing{{code}},
		},
		{name: "a code taken", rule: rule([]string{identity.WayEmailCode}, nil), way: identity.WayEmailCode},
		{
			name: "only a provider: a code", rule: rule([]string{identity.WayProvider}, []string{"google", "apple"}),
			way: identity.WayEmailCode, instead: identity.Missing{{google, apple}},
		},
		{
			name: "only a provider: that one", rule: rule([]string{identity.WayProvider}, []string{"google"}),
			way: identity.WayProvider, source: "google",
		},
		{
			name: "only a provider: one it does not name", rule: rule([]string{identity.WayProvider}, []string{"google"}),
			way: identity.WayProvider, source: "apple", instead: identity.Missing{{google}},
		},
		{
			name: "a provider named, and providers not taken", rule: rule([]string{identity.WayEmailCode}, []string{"google"}),
			way: identity.WayProvider, source: "google", instead: identity.Missing{{code}},
		},
		{
			name: "only its own sign-in: a code", rule: rule([]string{identity.WayCompany}, nil), own: own,
			way: identity.WayEmailCode, instead: identity.Missing{{signIn}},
		},
		{
			name: "only its own sign-in: that one", rule: rule([]string{identity.WayCompany}, nil), own: own,
			way: identity.WayCompany, source: "on",
		},
		{
			name: "another company's sign-in", rule: rule([]string{identity.WayCompany}, nil), own: own,
			way: identity.WayCompany, source: "beta", instead: identity.Missing{{signIn}},
		},
		{
			name: "a sign-in that is being set up", rule: rule([]string{identity.WayEmailCode}, nil), own: own,
			way: identity.WayCompany, source: "draft",
		},
		{
			name: "a sign-in that is on and not taken", rule: rule([]string{identity.WayEmailCode}, nil), own: own,
			way: identity.WayCompany, source: "on", instead: identity.Missing{{code}},
		},
		{
			// One step that nothing answers. The rule has shut every way, and an empty list would say that none is needed.
			name: "only its own sign-in, and none is on", rule: rule([]string{identity.WayCompany}, nil),
			way: identity.WayEmailCode, instead: identity.Missing{nil},
		},
		{name: "a phone says nothing of an address", rule: rule([]string{identity.WayCompany}, nil), way: identity.WayPhoneCode},
		{name: "nor does a password", rule: rule([]string{identity.WayCompany}, nil), way: identity.WayPassword},
		{name: "nor does a passkey", rule: rule([]string{identity.WayCompany}, nil), way: identity.WayPasskey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			step, ok := taken(tt.rule, tt.own, tt.way, tt.source)
			assert.Equal(t, tt.instead == nil, ok)
			assert.Equal(t, tt.instead, step)
		})
	}
}

func TestTooMany(t *testing.T) {
	t.Parallel()
	limits := Limits{NameTries: 5}
	for name, tt := range map[string]struct {
		wrong int64
		want  bool
	}{
		"none yet":  {wrong: 0, want: false},
		"one below": {wrong: 4, want: false},
		"exactly":   {wrong: 5, want: true},
		"above":     {wrong: 6, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tooMany(store.RecentProofs{Wrong: tt.wrong}, limits))
		})
	}
}

func TestAgainAt(t *testing.T) {
	t.Parallel()
	limits := Limits{EmailAgainMs: 60_000, PhoneAgainMs: 120_000}
	for name, tt := range map[string]struct {
		last int64
		kind string
		want int64
	}{
		"never sent":              {last: 0, kind: identity.KindEmail, want: 0},
		"just sent":               {last: ruleNow, kind: identity.KindEmail, want: ruleNow + 60_000},
		"one moment left":         {last: ruleNow - 59_999, kind: identity.KindEmail, want: ruleNow + 1},
		"exactly over":            {last: ruleNow - 60_000, kind: identity.KindEmail, want: 0},
		"a phone waits longer":    {last: ruleNow - 60_000, kind: identity.KindPhone, want: ruleNow + 60_000},
		"a phone over":            {last: ruleNow - 120_000, kind: identity.KindPhone, want: 0},
		"a password waits not":    {last: ruleNow, kind: kindOf(identity.WayPassword), want: 0},
		"nor does a provider":     {last: ruleNow, kind: identity.KindProvider, want: 0},
		"a clock that is far off": {last: ruleNow + ruleHour, kind: identity.KindEmail, want: ruleNow + ruleHour + 60_000},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, againAt(store.RecentProofs{LastAskedAtMs: tt.last}, tt.kind, limits, ruleNow))
		})
	}
}

// ruleCase is one line of what whose decides: the verdict, or the refusal.
type ruleCase struct {
	name    string
	f       found
	want    verdict
	refused refusal.Reason
	code    connect.Code
}

func ruleDecides(t *testing.T, tests []ruleCase) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v, err := whose(tt.f)
			if tt.refused != "" {
				no := startRefused(t, err, tt.code, tt.refused)
				assert.NotContains(t, no.Say, "alice")
				assert.Equal(t, verdict{}, v)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, v)
		})
	}
}

// ruleCode is what is found for a code to the address, which is held by h, or by nobody where h is nil.
func ruleCode(h *identity.Identifier, change ...func(*found)) found {
	f := found{
		project: ruleProject(),
		proven:  identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{ruleMail}},
		holders: []*identity.Identifier{h},
	}
	for _, c := range change {
		c(&f)
	}
	return f
}

// ruleAt is what is found for an account at a provider that proves its address.
func ruleAt(account, address *identity.Identifier, change ...func(*found)) found {
	return ruleCode(address, append([]func(*found){func(f *found) {
		f.proven = identity.Proven{
			Way: identity.WayProvider, Source: "google", Names: []identity.Name{ruleGoogle, ruleMail},
		}
		f.holders = []*identity.Identifier{account, address}
	}}, change...)...)
}

// ruleFirst says that a password was right for an account before this.
func ruleFirst(userID string) func(*found) {
	return func(f *found) { f.first = &identity.Proven{Way: identity.WayPassword, UserID: userID} }
}

func ruleWantsNew(f *found) { f.wantsNew = true }

func ruleWaiting(f *found) { f.waiting = true }

func TestWhoseByAPasswordOrAPasskey(t *testing.T) {
	t.Parallel()
	by := func(way string, change ...func(*found)) found {
		f := found{project: ruleProject(), proven: identity.Proven{Way: way, UserID: ruleAlice, CredentialID: "credential"}}
		for _, c := range change {
			c(&f)
		}
		return f
	}
	pick := func(userID string) func(*found) { return func(f *found) { f.pick = userID } }
	typed := func(f *found) {
		f.proven.Names = []identity.Name{{Kind: identity.KindUsername, Value: "alice"}}
		f.holders = []*identity.Identifier{nil}
	}
	ruleDecides(t, []ruleCase{
		{name: "a password", f: by(identity.WayPassword), want: verdict{userID: ruleAlice}},
		{name: "a passkey", f: by(identity.WayPasskey), want: verdict{userID: ruleAlice}},
		{name: "a password with a username, which is never linked", f: by(identity.WayPassword, typed), want: verdict{userID: ruleAlice}},
		{name: "asking for a new account beside it", f: by(identity.WayPassword, ruleWantsNew), want: verdict{userID: ruleAlice}},
		{
			name: "a pick beside it", f: by(identity.WayPassword, pick(ruleBob)),
			refused: refusal.ProofAccountNotListed, code: connect.CodePermissionDenied,
		},
		{
			name: "a pick of the same account", f: by(identity.WayPasskey, pick(ruleAlice)),
			refused: refusal.ProofAccountNotListed, code: connect.CodePermissionDenied,
		},
		{name: "after a step of the same account", f: by(identity.WayPasskey, ruleFirst(ruleAlice)), want: verdict{userID: ruleAlice}},
		{
			name: "after a step of another's", f: by(identity.WayAuthenticator, ruleFirst(ruleBob)),
			refused: refusal.ProofOpensNothing, code: connect.CodeUnauthenticated,
		},
	})
}

func TestWhoseHoldsTheName(t *testing.T) {
	t.Parallel()
	in := func(state string) func(*identity.Identifier) { return func(i *identity.Identifier) { i.State = state } }
	recovery := func(f *found) { f.recovery = true }
	create := verdict{create: []identity.Name{ruleMail}}
	ruleDecides(t, []ruleCase{
		{name: "active", f: ruleCode(ruleHeld("mail", ruleAlice, ruleMail)), want: verdict{userID: ruleAlice}},
		{name: "active, asking for a new account", f: ruleCode(ruleHeld("mail", ruleAlice, ruleMail), ruleWantsNew), want: verdict{userID: ruleAlice}},
		{name: "unproved by a stranger", f: ruleCode(ruleHeld("mail", ruleBob, ruleMail, ruleUnproved)), want: create},
		{
			name: "unproved with that account's password first",
			f:    ruleCode(ruleHeld("mail", ruleAlice, ruleMail, ruleUnproved), ruleFirst(ruleAlice)), want: verdict{userID: ruleAlice},
		},
		{
			name:    "unproved with another account's password first",
			f:       ruleCode(ruleHeld("mail", ruleBob, ruleMail, ruleUnproved), ruleFirst(ruleAlice)),
			refused: refusal.ProofOpensNothing, code: connect.CodeUnauthenticated,
		},
		{
			name:    "somebody else's with one's own password first",
			f:       ruleCode(ruleHeld("mail", ruleBob, ruleMail), ruleFirst(ruleAlice)),
			refused: refusal.ProofOpensNothing, code: connect.CodeUnauthenticated,
		},
		{
			name: "nobody's with one's own password first", f: ruleCode(nil, ruleFirst(ruleAlice)),
			refused: refusal.ProofOpensNothing, code: connect.CodeUnauthenticated,
		},
		{
			name: "offered", f: ruleCode(ruleHeld("mail", ruleAlice, ruleMail, in(identity.IdentifierOffered))),
			refused: refusal.ProofAddressOffered, code: connect.CodeFailedPrecondition,
		},
		{
			name: "suspended", f: ruleCode(ruleHeld("mail", ruleAlice, ruleMail, in(identity.IdentifierSuspended))),
			refused: refusal.AccountNotActive, code: connect.CodePermissionDenied,
		},
		{
			name: "for recovery on", f: ruleCode(ruleHeld("mail", ruleAlice, ruleMail, ruleForRecovery), recovery),
			want: verdict{userID: ruleAlice, recovers: true},
		},
		{
			name: "for recovery off", f: ruleCode(ruleHeld("mail", ruleAlice, ruleMail, ruleForRecovery)),
			refused: refusal.ProofOpensNothing, code: connect.CodeUnauthenticated,
		},
		{
			name:    "for recovery off, asking for a new account",
			f:       ruleCode(ruleHeld("mail", ruleAlice, ruleMail, ruleForRecovery), ruleWantsNew),
			refused: refusal.ProofOpensNothing, code: connect.CodeUnauthenticated,
		},
	})
}

func TestWhoseHeldFromBefore(t *testing.T) {
	t.Parallel()
	verified := ruleNow - 30*ruleDay
	provedAt := func(atMs int64) func(*identity.Identifier) {
		return func(i *identity.Identifier) { i.ProvedAtMs = atMs }
	}
	old := provedAt(verified - ruleDay)
	acme := func(f *found) {
		f.controller = &identity.Controller{TenantID: ruleCompany, Domain: "acme.example", VerifiedAtMs: verified}
	}
	heldBy := func(tenantID string) func(*found) { return func(f *found) { f.heldBy = tenantID } }
	recovery := func(f *found) { f.recovery = true }
	givenBy := func(tenantID string) func(*identity.Identifier) {
		return func(i *identity.Identifier) { i.ProvedAtMs, i.OfferedByTenantID = 0, tenantID }
	}
	mail := ruleHeld("mail", ruleAlice, ruleMail, old)
	before := verdict{ask: outcomeUnheld, before: true}

	ruleDecides(t, []ruleCase{
		{
			name: "proved after the domain was verified",
			f:    ruleCode(ruleHeld("mail", ruleAlice, ruleMail, provedAt(verified+1)), acme), want: verdict{userID: ruleAlice},
		},
		{
			name: "proved in the moment it was verified",
			f:    ruleCode(ruleHeld("mail", ruleAlice, ruleMail, provedAt(verified)), acme), want: verdict{userID: ruleAlice},
		},
		{name: "proved before", f: ruleCode(mail, acme), want: before},
		{name: "proved before, and no company has the domain", f: ruleCode(mail), want: verdict{userID: ruleAlice}},
		{
			name: "given by the company, and never proved",
			f:    ruleCode(ruleHeld("mail", ruleAlice, ruleMail, givenBy(ruleCompany)), acme), want: verdict{userID: ruleAlice},
		},
		{
			name: "given by another company, and never proved",
			f:    ruleCode(ruleHeld("mail", ruleAlice, ruleMail, givenBy("tenant-beta")), acme), want: before,
		},
		{name: "with an own way first", f: ruleCode(mail, acme, ruleFirst(ruleAlice)), want: verdict{userID: ruleAlice}},
		{name: "every way the company's", f: ruleCode(mail, acme, heldBy(ruleCompany)), want: verdict{userID: ruleAlice}},
		{name: "every way another company's", f: ruleCode(mail, acme, heldBy("tenant-beta")), want: before},
		{name: "a joiner waits and a new account is wanted", f: ruleCode(mail, acme, ruleWaiting, ruleWantsNew), want: verdict{takeBack: true}},
		{name: "a joiner waits, and nothing was chosen", f: ruleCode(mail, acme, ruleWaiting), want: before},
		{name: "a new account is wanted, and no joiner waits", f: ruleCode(mail, acme, ruleWantsNew), want: before},
		{name: "an address for recovery", f: ruleCode(ruleHeld("mail", ruleAlice, ruleMail, old, ruleForRecovery), acme, recovery), want: before},

		{name: "through a provider that is new", f: ruleAt(nil, mail, acme), want: before},
		{name: "through a provider proved before too", f: ruleAt(ruleHeld("google", ruleAlice, ruleGoogle, old), mail, acme), want: before},
		{
			// Whoever has the provider's account came after the company did, so the address is not all that speaks for them.
			name: "through a provider proved since", f: ruleAt(ruleHeld("google", ruleAlice, ruleGoogle), mail, acme),
			want: verdict{userID: ruleAlice},
		},
		{
			name: "through a provider, and nobody holds the address",
			f:    ruleAt(ruleHeld("google", ruleAlice, ruleGoogle, old), nil, acme),
			want: verdict{userID: ruleAlice, link: []identity.Name{ruleMail}},
		},
		{
			name: "through a provider, and the address was never proved",
			f:    ruleAt(ruleHeld("google", ruleAlice, ruleGoogle, old), ruleHeld("mail", ruleAlice, ruleMail, ruleUnproved), acme),
			want: verdict{userID: ruleAlice},
		},
		{
			name: "another's address, through one's own account at a provider",
			f:    ruleAt(ruleHeld("google", ruleBob, ruleGoogle, old), mail, acme), want: verdict{userID: ruleBob},
		},
	})
}

func TestWhoseLinksAProvider(t *testing.T) {
	t.Parallel()
	google := ruleHeld("google", ruleAlice, ruleGoogle)
	mail := ruleHeld("mail", ruleAlice, ruleMail)
	madeBy := func(tenantID string) func(*found) { return func(f *found) { f.heldBy = tenantID } }
	acme := func(f *found) { f.controller = &identity.Controller{TenantID: ruleCompany, Domain: "acme.example"} }
	unproven := func(f *found) {
		f.proven.Names, f.holders = f.proven.Names[:1], f.holders[:1]
	}
	recovery := func(f *found) { f.recovery = true }

	ruleDecides(t, []ruleCase{
		{
			name: "provider known and address free", f: ruleAt(google, nil),
			want: verdict{userID: ruleAlice, link: []identity.Name{ruleMail}},
		},
		{
			name: "address held and provider new", f: ruleAt(nil, mail),
			want: verdict{userID: ruleAlice, link: []identity.Name{ruleGoogle}},
		},
		{name: "both held by one", f: ruleAt(google, mail), want: verdict{userID: ruleAlice}},
		{
			name: "both held by one, the address unproved",
			f:    ruleAt(google, ruleHeld("mail", ruleAlice, ruleMail, ruleUnproved)), want: verdict{userID: ruleAlice},
		},
		{name: "held by two", f: ruleAt(google, ruleHeld("mail", ruleBob, ruleMail)), want: verdict{userID: ruleAlice}},
		{
			name: "the address only typed by another", f: ruleAt(google, ruleHeld("mail", ruleBob, ruleMail, ruleUnproved)),
			want: verdict{userID: ruleAlice, link: []identity.Name{ruleMail}},
		},
		{name: "an account a company made", f: ruleAt(google, nil, madeBy(ruleCompany)), want: verdict{userID: ruleAlice}},
		{
			name: "an account a company made, and an address of its own", f: ruleAt(google, nil, madeBy(ruleCompany), acme),
			want: verdict{userID: ruleAlice, link: []identity.Name{ruleMail}},
		},
		{
			name: "an account a company made, and an address of another", f: ruleAt(google, nil, madeBy("tenant-beta"), acme),
			want: verdict{userID: ruleAlice},
		},
		{name: "address the provider does not prove, account known", f: ruleAt(google, nil, unproven), want: verdict{userID: ruleAlice}},
		{
			name: "address the provider does not prove, account new", f: ruleAt(nil, mail, unproven),
			want: verdict{create: []identity.Name{ruleGoogle}},
		},
		{name: "nobody holds either", f: ruleAt(nil, nil), want: verdict{create: []identity.Name{ruleGoogle, ruleMail}}},
		{
			name: "an address for recovery brings no provider with it",
			f:    ruleAt(nil, ruleHeld("mail", ruleAlice, ruleMail, ruleForRecovery), recovery),
			want: verdict{userID: ruleAlice, recovers: true},
		},
	})
}

func TestWhosePicks(t *testing.T) {
	t.Parallel()
	own := ruleHeld("mail", ruleAlice, ruleMail)
	offered := ruleHeld("mail", ruleAlice, ruleMail, func(i *identity.Identifier) { i.State = identity.IdentifierOffered })
	first := identity.AttachedLogin{ID: "login-1", TenantID: ruleCompany, UserID: "worker-1", Kind: identity.KindEmail, Value: ruleMail.Value}
	second := identity.AttachedLogin{ID: "login-2", TenantID: "tenant-beta", UserID: "worker-2", Kind: identity.KindEmail, Value: ruleMail.Value}
	attached := func(logins ...identity.AttachedLogin) func(*found) { return func(f *found) { f.attached = logins } }
	pick := func(userID string) func(*found) { return func(f *found) { f.pick = userID } }
	ask := func(accounts ...string) verdict { return verdict{ask: outcomePick, accounts: accounts} }
	notListed := func(name string, f found) ruleCase {
		return ruleCase{name: name, f: f, refused: refusal.ProofAccountNotListed, code: connect.CodePermissionDenied}
	}

	ruleDecides(t, []ruleCase{
		{name: "own and attached", f: ruleCode(own, attached(first)), want: ask(ruleAlice, "worker-1")},
		{name: "two attached", f: ruleCode(nil, attached(first, second)), want: ask("worker-1", "worker-2")},
		{name: "one attached", f: ruleCode(nil, attached(first)), want: verdict{userID: "worker-1", attachedTo: ruleCompany}},
		{
			name: "one attached, asking for a new account", f: ruleCode(nil, attached(first), ruleWantsNew),
			want: verdict{userID: "worker-1", attachedTo: ruleCompany},
		},
		{
			name: "one account attached twice",
			f:    ruleCode(nil, attached(first, identity.AttachedLogin{ID: "login-3", TenantID: ruleCompany, UserID: "worker-1"})),
			want: verdict{userID: "worker-1", attachedTo: ruleCompany},
		},
		{name: "attached, and one's own is not to be opened", f: ruleCode(offered, attached(first)), want: verdict{userID: "worker-1", attachedTo: ruleCompany}},
		{name: "pick listed: one's own", f: ruleCode(own, attached(first), pick(ruleAlice)), want: verdict{userID: ruleAlice}},
		{
			name: "pick listed: an attached one", f: ruleCode(own, attached(first, second), pick("worker-2")),
			want: verdict{userID: "worker-2", attachedTo: "tenant-beta"},
		},
		notListed("pick not listed", ruleCode(own, attached(first), pick(ruleBob))),
		notListed("pick of one that is offered", ruleCode(offered, attached(first), pick(ruleAlice))),
		{name: "pick of the only one left", f: ruleCode(own, pick(ruleAlice)), want: verdict{userID: ruleAlice}},
		notListed("pick of another with one account", ruleCode(own, pick("worker-1"))),
		notListed("pick with no account", ruleCode(nil, pick("worker-1"))),
		{
			name: "a step of one of them first", f: ruleCode(own, attached(first), ruleFirst("worker-1")),
			want: verdict{userID: "worker-1", attachedTo: ruleCompany},
		},
		{
			name: "a step of another first", f: ruleCode(own, attached(first), ruleFirst(ruleBob)),
			refused: refusal.ProofOpensNothing, code: connect.CodeUnauthenticated,
		},
		{
			name: "a step of one first and a pick of the other", f: ruleCode(own, attached(first), ruleFirst(ruleAlice), pick("worker-1")),
			refused: refusal.ProofOpensNothing, code: connect.CodeUnauthenticated,
		},
	})
}

func TestWhoseNobodyHolds(t *testing.T) {
	t.Parallel()
	ask := verdict{ask: outcomeUnheld}
	create := verdict{create: []identity.Name{ruleMail}}
	invited := func(f *found) { f.invited = true }
	withInvitation := func(f *found) { f.withInvitation = true }
	acme := func(f *found) { f.controller = &identity.Controller{TenantID: ruleCompany, Domain: "acme.example"} }
	elsewhere := func(f *found) { f.elsewhere = true }
	byCompany := func(f *found) {
		f.proven = identity.Proven{Way: identity.WayCompany, Source: "connection", Names: []identity.Name{ruleOwnSignIn, ruleMail}}
	}
	runs := func(f *found) { f.proven.ProviderRunsAccount = true }
	publicOnly := func(f *found) { f.project.OwnAddresses = ownPublicMail }
	notPublic := func(f *found) { f.notPublic = true }
	company := verdict{create: []identity.Name{ruleOwnSignIn, ruleMail}}
	provider := verdict{create: []identity.Name{ruleGoogle, ruleMail}}
	notOwn := func(name string, f found) ruleCase {
		return ruleCase{name: name, f: f, refused: refusal.ProofAddressNotOwn, code: connect.CodeFailedPrecondition}
	}
	phone := func(f *found) {
		f.proven = identity.Proven{Way: identity.WayPhoneCode, Names: []identity.Name{ruleNumber}}
	}

	ruleDecides(t, []ruleCase{
		{name: "plain", f: ruleCode(nil), want: create},
		{name: "plain, with a joiner waiting", f: ruleCode(nil, acme, ruleWaiting), want: create},
		{name: "invited", f: ruleCode(nil, invited), want: ask},
		{name: "invited and wantsNew", f: ruleCode(nil, invited, ruleWantsNew), want: create},
		{name: "with an invitation that opens no project", f: ruleCode(nil, withInvitation), want: ask},
		{name: "with one, and wantsNew", f: ruleCode(nil, withInvitation, ruleWantsNew), want: create},
		{name: "company with people elsewhere", f: ruleAt(nil, nil, byCompany, acme, elsewhere), want: ask},
		{name: "company with people elsewhere, and wantsNew", f: ruleAt(nil, nil, byCompany, acme, elsewhere, ruleWantsNew), want: company},
		{name: "company with none", f: ruleAt(nil, nil, byCompany, acme), want: company},
		{name: "a provider that runs the account, with people elsewhere", f: ruleAt(nil, nil, runs, acme, elsewhere), want: ask},
		{name: "a provider that does not, with people elsewhere", f: ruleAt(nil, nil, acme, elsewhere), want: provider},

		notOwn("work address where only public mail is one's own", ruleCode(nil, publicOnly, notPublic)),
		notOwn("work address there, invited and wantsNew", ruleCode(nil, publicOnly, notPublic, invited, ruleWantsNew)),
		{name: "work address there, invited", f: ruleCode(nil, publicOnly, notPublic, invited), want: ask},
		{name: "work address there, of a company that is here", f: ruleCode(nil, publicOnly, notPublic, acme), want: create},
		{name: "work address there, through a provider", f: ruleAt(nil, nil, publicOnly, notPublic), want: provider},
		{name: "public mail there", f: ruleCode(nil, publicOnly), want: create},
		{name: "work address where any is one's own", f: ruleCode(nil, notPublic), want: create},
		{name: "a phone there", f: ruleCode(nil, publicOnly, notPublic, phone), want: verdict{create: []identity.Name{ruleNumber}}},
	})
}

func TestOwes(t *testing.T) {
	t.Parallel()
	mail := *ruleHeld("mail", ruleAlice, ruleMail)
	number := *ruleHeld("number", ruleAlice, ruleNumber)
	google := *ruleHeld("google", ruleAlice, ruleGoogle)
	signIn := *ruleHeld("sign-in", ruleAlice, ruleOwnSignIn)
	username := *ruleHeld("username", ruleAlice, identity.Name{Kind: identity.KindUsername, Value: "alice"})
	quiet := *ruleHeld("number", ruleAlice, ruleNumber, func(i *identity.Identifier) { i.LastUsedAtMs = ruleNow - 90*ruleDay - 1 })
	almost := *ruleHeld("number", ruleAlice, ruleNumber, func(i *identity.Identifier) { i.LastUsedAtMs = ruleNow - 90*ruleDay })
	other := *ruleHeld("number-2", ruleAlice, identity.Name{Kind: identity.KindPhone, Value: "+15550101", Address: "+15550101"})
	recovery := *ruleHeld("mail", ruleAlice, ruleMail, ruleForRecovery)
	unproved := *ruleHeld("mail", ruleAlice, ruleMail, ruleUnproved)
	second := *ruleHeld("mail-2", ruleAlice, identity.Name{Kind: identity.KindEmail, Value: "alice@beta.example"})
	offered := second
	offered.State = identity.IdentifierOffered
	given := *ruleHeld("mail", ruleAlice, ruleMail, func(i *identity.Identifier) {
		i.ProvedAtMs, i.LastUsedAtMs, i.OfferedByTenantID = 0, 0, ruleCompany
	})
	suspended := given
	suspended.State = identity.IdentifierSuspended

	password := identity.Proven{Way: identity.WayPassword, UserID: ruleAlice}
	passkey := identity.Proven{Way: identity.WayPasskey, UserID: ruleAlice, TwoSteps: true}
	touch := identity.Proven{Way: identity.WayPasskey, UserID: ruleAlice}
	authenticator := identity.Proven{Way: identity.WayAuthenticator, UserID: ruleAlice}
	code := identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{ruleMail}}
	text := identity.Proven{Way: identity.WayPhoneCode, Names: []identity.Name{ruleNumber}}
	atGoogle := identity.Proven{Way: identity.WayProvider, Source: "google", Names: []identity.Name{ruleGoogle, ruleMail}}
	strangersCode := identity.Proven{
		Way: identity.WayEmailCode, Names: []identity.Name{{Kind: identity.KindEmail, Value: "bob@beta.example"}},
	}

	need := func(way, source, id string) identity.Need {
		return identity.Need{Way: way, Source: source, IdentifierID: id}
	}
	byMail := need(identity.WayEmailCode, "", "mail")
	byText := need(identity.WayPhoneCode, "", "number")
	byGoogle := need(identity.WayProvider, "google", "google")
	bySignIn := need(identity.WayCompany, "connection", "sign-in")
	byPassword := need(identity.WayPassword, "", "")
	byPasskey := need(identity.WayPasskey, "", "")
	byAuthenticator := need(identity.WayAuthenticator, "", "")
	byRecoveryCode := need(identity.WayRecoveryCode, "", "")

	two := func(ways *identity.ProjectWays) { ways.TwoSteps = true }
	without := func(way string) func(*identity.ProjectWays) {
		return func(ways *identity.ProjectWays) {
			var allowed []string
			for _, w := range ways.Allowed {
				if w != way {
					allowed = append(allowed, w)
				}
			}
			ways.Allowed = allowed
		}
	}
	project := func(change ...func(*identity.ProjectWays)) func(*owed) {
		return func(o *owed) { o.project = ruleProject(change...) }
	}
	after := func(p identity.Proven) func(*owed) { return func(o *owed) { o.first = &p } }
	answers := func(ways ...string) func(*owed) { return func(o *owed) { o.answers = ways } }
	names := func(held ...identity.Identifier) func(*owed) { return func(o *owed) { o.names = held } }
	recovers := func(o *owed) { o.recovers = true }
	attached := func(o *owed) { o.attached = true }
	provedAddress := func(o *owed) { o.limits.ProvedAddress = true }
	controlledBy := func(tenantID string) func(*owed) {
		return func(o *owed) { o.controls = map[string]string{"mail": tenantID} }
	}
	by := func(p identity.Proven, change ...func(*owed)) owed {
		o := owed{project: ruleProject(), proven: p, names: []identity.Identifier{mail}, nowMs: ruleNow}
		for _, c := range change {
			c(&o)
		}
		return o
	}
	const (
		hasPassword      = identity.WayPassword
		hasPasskey       = identity.WayPasskey
		hasAuthenticator = identity.WayAuthenticator
		hasRecoveryCodes = identity.WayRecoveryCode
	)

	for _, tt := range []struct {
		name string
		o    owed
		want identity.Missing
	}{
		{name: "passkey", o: by(passkey, answers(hasPasskey))},
		{name: "password alone", o: by(password, answers(hasPassword))},
		{name: "a code alone", o: by(code)},

		{
			name: "password and authenticator", o: by(password, answers(hasPassword, hasAuthenticator, hasRecoveryCodes)),
			want: identity.Missing{{byAuthenticator, byRecoveryCode}},
		},
		{
			name: "recovery codes used up", o: by(password, answers(hasPassword, hasAuthenticator)),
			want: identity.Missing{{byAuthenticator}},
		},
		{name: "a passkey that was two steps, and an authenticator", o: by(passkey, answers(hasPasskey, hasAuthenticator))},
		{
			name: "a passkey that was only touched, and an authenticator", o: by(touch, answers(hasPasskey, hasAuthenticator)),
			want: identity.Missing{{byAuthenticator}},
		},
		{name: "an authenticator the project no longer allows", o: by(password, answers(hasAuthenticator), project(without(hasAuthenticator)))},
		{name: "the authenticator after the password", o: by(authenticator, after(password), answers(hasPassword, hasAuthenticator))},
		{
			name: "a recovery code after the password",
			o:    by(identity.Proven{Way: identity.WayRecoveryCode, UserID: ruleAlice}, after(password), answers(hasPassword, hasAuthenticator)),
		},
		{
			name: "a code after the password is not the authenticator", o: by(code, after(password), answers(hasPassword, hasAuthenticator)),
			want: identity.Missing{{byAuthenticator}},
		},
		{name: "a code after the authenticator", o: by(code, after(authenticator), answers(hasPassword, hasAuthenticator))},

		{name: "recovery name with other ways", o: by(code, recovers, answers(hasPassword, hasPasskey), names(recovery, number))},
		{name: "recovery name without other ways", o: by(code, recovers, names(recovery))},
		{name: "recovery name where the project asks two", o: by(code, recovers, project(two), answers(hasPassword), names(recovery, number))},
		{
			name: "recovery name and an authenticator", o: by(code, recovers, answers(hasAuthenticator, hasRecoveryCodes), names(recovery)),
			want: identity.Missing{{byAuthenticator, byRecoveryCode}},
		},

		{
			name: "quiet phone with another way", o: by(text, answers(hasPassword), names(quiet, mail)),
			want: identity.Missing{{byPassword, byMail}},
		},
		{name: "quiet phone with another phone", o: by(text, names(quiet, other)), want: identity.Missing{{need(identity.WayPhoneCode, "", "number-2")}}},
		{name: "quiet phone without another way", o: by(text, names(quiet))},
		{name: "quiet phone with only a name for recovery", o: by(text, names(quiet, recovery))},
		{name: "quiet phone after another way", o: by(text, after(password), answers(hasPassword), names(quiet, mail))},
		{name: "quiet phone that is only attached", o: by(text, attached, answers(hasPassword), names(quiet, mail))},
		{name: "phone just inside the days", o: by(text, answers(hasPassword), names(almost, mail))},
		{name: "phone that nobody holds", o: by(text, answers(hasPassword), names(mail))},

		{
			name: "unproved address where the project wants it proved", o: by(password, provedAddress, names(unproved, username)),
			want: identity.Missing{{byMail}},
		},
		{name: "unproved address where it does not", o: by(password, names(unproved))},
		{name: "an address proved beside the unproved one", o: by(password, provedAddress, names(unproved, second))},
		{name: "an address that is only offered", o: by(password, provedAddress, names(unproved, offered)), want: identity.Missing{{byMail}}},
		{name: "an address the company on its domain gave", o: by(password, provedAddress, names(given), controlledBy(ruleCompany))},
		{
			name: "an address given by a company that lost the domain", o: by(password, provedAddress, names(given)),
			want: identity.Missing{{byMail}},
		},
		{
			name: "an address given by another company than the one on its domain",
			o:    by(password, provedAddress, names(given), controlledBy("tenant-beta")), want: identity.Missing{{byMail}},
		},
		{name: "an address the company took out of use", o: by(password, provedAddress, names(suspended))},
		{name: "no address at all", o: by(password, provedAddress, names(username))},
		{name: "unproved address and a code", o: by(text, provedAddress, names(unproved, number))},
		{name: "unproved address where no code is allowed", o: by(password, provedAddress, names(unproved), project(without(identity.WayEmailCode)))},
		{
			name: "unproved address after another second step", o: by(authenticator, after(password), provedAddress, names(unproved)),
			want: identity.Missing{{byMail}},
		},
		{
			name: "unproved address after a password and a text", o: by(text, after(password), provedAddress, names(unproved, number)),
			want: identity.Missing{{byMail}},
		},
		{name: "unproved address that was just proved", o: by(code, after(password), provedAddress, names(unproved))},
		{name: "unproved address that was proved first", o: by(password, after(code), provedAddress, names(unproved))},
		{name: "unproved address that is only for recovery", o: by(password, provedAddress, names(*ruleHeld("mail", ruleAlice, ruleMail, ruleUnproved, ruleForRecovery)))},
		{
			name: "an authenticator first, then the unproved address",
			o:    by(password, provedAddress, answers(hasAuthenticator), names(unproved)), want: identity.Missing{{byAuthenticator}, {byMail}},
		},

		{
			name: "project asks two", o: by(password, project(two), answers(hasPassword, hasPasskey), names(mail, number, google, signIn, username)),
			want: identity.Missing{{byPasskey, byMail, byText, byGoogle, bySignIn}},
		},
		{name: "project asks two and there is one way", o: by(code, project(two))},
		{name: "project asks two of a passkey that is two", o: by(passkey, project(two), answers(hasPassword, hasPasskey))},
		{
			name: "project asks two of a passkey that was only touched", o: by(touch, project(two), answers(hasPassword, hasPasskey)),
			want: identity.Missing{{byPassword, byMail}},
		},
		{name: "a provider with the same mailbox is not another way", o: by(code, project(two), names(mail, google))},
		{name: "nor is the mailbox after the provider", o: by(atGoogle, project(two), names(mail, google))},
		{
			name: "a way the project does not allow is not asked", o: by(password, project(two, without(identity.WayPhoneCode)), names(number, mail)),
			want: identity.Missing{{byMail}},
		},
		{
			name: "project asks two, and the phone is quiet", o: by(text, project(two), names(quiet, mail)),
			want: identity.Missing{{byMail}},
		},
		{
			name: "project asks two, and there is only another phone", o: by(text, project(two), names(quiet, other)),
			want: identity.Missing{{need(identity.WayPhoneCode, "", "number-2")}},
		},

		{name: "second step already there", o: by(code, after(password), project(two), answers(hasPassword))},
		{name: "second step already there, the password last", o: by(password, after(code), project(two), answers(hasPassword))},
		{
			name: "the same mailbox twice", o: by(code, after(atGoogle), project(two), answers(hasPassword), names(mail, google)),
			want: identity.Missing{{byPassword}},
		},
		{
			name: "the same way twice", o: by(password, after(password), project(two), answers(hasPassword)),
			want: identity.Missing{{byMail}},
		},
		{
			name: "a first step that was another's", o: by(password, after(strangersCode), project(two), answers(hasPassword)),
			want: identity.Missing{{byMail}},
		},
		{name: "a first step that was two by itself", o: by(password, after(passkey), project(two), answers(hasPassword, hasAuthenticator))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, owes(tt.o))
		})
	}
}

func TestProofsOf(t *testing.T) {
	t.Parallel()
	step1 := func(way, id string, atMs int64, p identity.Proven) step {
		p.Way = way
		return step{
			attempt: identity.ProofAttempt{ID: id, ProjectID: "project", Way: way, ProvedAtMs: atMs},
			proven:  p,
		}
	}
	password := step1(identity.WayPassword, "proof-1", ruleNow-ruleHour, identity.Proven{UserID: ruleAlice, CredentialID: "credential"})
	code := step1(identity.WayEmailCode, "proof-2", ruleNow, identity.Proven{Names: []identity.Name{ruleMail}})
	google := step1(identity.WayProvider, "proof-3", ruleNow, identity.Proven{
		Source: "google", Names: []identity.Name{ruleGoogle, ruleMail}, TwoSteps: true,
	})
	mail := *ruleHeld("mail", ruleAlice, ruleMail)
	account := *ruleHeld("google", ruleAlice, ruleGoogle)
	login := &identity.AttachedLogin{ID: "login", UserID: ruleAlice, Kind: identity.KindEmail, Value: ruleMail.Value}

	passwordRow := identity.SessionProof{
		ProjectID: "project", AttemptID: "proof-1", CredentialID: "credential", Way: identity.WayPassword, ProvedAtMs: ruleNow - ruleHour,
	}
	codeRow := func(id string) identity.SessionProof {
		return identity.SessionProof{
			ProjectID: "project", AttemptID: "proof-2", IdentifierID: id, Way: identity.WayEmailCode, ProvedAtMs: ruleNow,
		}
	}
	googleRow := func(id string) identity.SessionProof {
		return identity.SessionProof{
			ProjectID: "project", AttemptID: "proof-3", IdentifierID: id, Way: identity.WayProvider, Source: "google",
			TwoSteps: true, ProvedAtMs: ruleNow,
		}
	}

	for _, tt := range []struct {
		name     string
		chain    []step
		held     []identity.Identifier
		attached *identity.AttachedLogin
		want     []identity.SessionProof
	}{
		{name: "nothing proved"},
		{
			name: "password then code, each with its own time", chain: []step{password, code}, held: []identity.Identifier{mail},
			want: []identity.SessionProof{passwordRow, codeRow("mail")},
		},
		{
			name: "two names of one step", chain: []step{google}, held: []identity.Identifier{mail, account},
			want: []identity.SessionProof{googleRow("google"), googleRow("mail")},
		},
		{
			name: "provider whose address another account holds", chain: []step{google}, held: []identity.Identifier{account},
			want: []identity.SessionProof{googleRow("google")},
		},
		{
			name: "the same subject at another provider", chain: []step{google},
			held: []identity.Identifier{*ruleHeld("other", ruleAlice, identity.Name{Kind: identity.KindProvider, Value: "subject", Source: "apple"})},
		},
		{name: "attached login", chain: []step{code}, attached: login, want: []identity.SessionProof{codeRow("login")}},
		{
			name: "attached login of another number", chain: []step{code},
			attached: &identity.AttachedLogin{ID: "login", Kind: identity.KindPhone, Value: ruleNumber.Value},
		},
		{
			name: "held and attached", chain: []step{code}, held: []identity.Identifier{mail}, attached: login,
			want: []identity.SessionProof{codeRow("mail")},
		},
		{name: "a name the account does not hold", chain: []step{code}},
		{
			name:  "an account without a name",
			chain: []step{step1(identity.WayAnonymous, "proof-1", ruleNow, identity.Proven{UserID: ruleAlice})},
			want:  []identity.SessionProof{{ProjectID: "project", AttemptID: "proof-1", Way: identity.WayAnonymous, ProvedAtMs: ruleNow}},
		},
		{
			// The username is what was typed. The password is what proves the account.
			name: "a password with a username",
			chain: []step{step1(identity.WayPassword, "proof-1", ruleNow, identity.Proven{
				UserID: ruleAlice, Names: []identity.Name{{Kind: identity.KindUsername, Value: "alice"}},
			})},
			held: []identity.Identifier{*ruleHeld("username", ruleAlice, identity.Name{Kind: identity.KindUsername, Value: "alice"})},
			want: []identity.SessionProof{{ProjectID: "project", AttemptID: "proof-1", Way: identity.WayPassword, ProvedAtMs: ruleNow}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, proofsOf(tt.chain, tt.held, tt.attached))
		})
	}
}
