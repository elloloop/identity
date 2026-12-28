package proof

import (
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// findNeeds are the ways of some options, without the names they are shown by.
func findNeeds(options []identity.Option) []identity.Need {
	needs := make([]identity.Need, len(options))
	for i, option := range options {
		needs[i] = option.Need
	}
	return needs
}

// findOf are ways that need nothing beside their name.
func findOf(ways ...string) []identity.Need {
	needs := make([]identity.Need, len(ways))
	for i, way := range ways {
		needs[i] = identity.Need{Way: way}
		if way == identity.WayProvider {
			needs[i].Source = "google" // The product has a client there alone, unless a test says otherwise.
		}
	}
	return needs
}

func TestFindWaysSaysTheSameForAnAddressNobodyHolds(t *testing.T) {
	t.Parallel()
	const value = "alice@" + startOther
	hold := func(u identity.User) func(*startWorld) {
		return func(w *startWorld) {
			w.holders[value] = identity.Identifier{ID: "own", UserID: "person", Kind: identity.KindEmail, Value: value}
			w.users["person"] = u
		}
	}
	for name, change := range map[string]func(w *startWorld){
		"not held": func(*startWorld) {},
		"held":     hold(identity.User{ID: "person", Status: identity.StatusActive}),
		"locked":   hold(identity.User{ID: "person", Status: identity.StatusActive, LockedUntil: startNow + 1}),
		"taken back by a company": func(w *startWorld) {
			w.own["person"] = []identity.Identifier{{ID: "gone", UserID: "person", Kind: identity.KindEmail, Value: value, State: identity.IdentifierTakenBack}}
		},
		"only attached": func(w *startWorld) {
			w.attached = []identity.AttachedLogin{{ID: "attached", UserID: "made", Kind: identity.KindEmail, Value: value}}
		},
		"kept out":            func(w *startWorld) { w.keptOut[value] = true },
		"no sign-up for it":   func(w *startWorld) { w.noSignUp[value] = true },
		"an invitation waits": func(w *startWorld) { w.waiting[value] = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			change(w)
			options, err := s.FindWays(ctx, " Alice@"+startOther+" ", "")
			require.NoError(t, err)
			assert.Equal(t, []identity.Option{
				{Need: identity.Need{Way: identity.WayEmailCode}, Name: "with email_code"},
				{Need: identity.Need{Way: identity.WayPassword}, Name: "with password"},
				{Need: identity.Need{Way: identity.WayPasskey}, Name: "with passkey"},
				{Need: identity.Need{Way: identity.WayProvider, Source: "google"}, Name: "with provider"},
			}, options)
			assert.Equal(t, []string{"Names.Typed", "Rules.Controller", "Connections.For", "Providers.Clients", "Offers.Steps "}, w.said(),
				"nothing asks who holds it, and the options are nobody's")

			lines := w.logs.FilterMessage("find_ways").All()
			require.Len(t, lines, 1)
			assert.Equal(t, map[string]any{"options": int64(4), "company_controls_domain": false}, lines[0].ContextMap())
		})
	}
}

func TestFindWaysForACompanysDomain(t *testing.T) {
	t.Parallel()
	byGoogle := identity.TenantRule{AddressWays: []string{identity.WayProvider}, AddressProviders: []string{"google"}}
	byBoth := identity.TenantRule{AddressWays: []string{identity.WayProvider, identity.WayCompany}, AddressProviders: []string{"google"}}
	proveTheAccount := findOf(identity.WayPassword, identity.WayPasskey)
	withGoogle := slices.Concat(proveTheAccount[:2], []identity.Need{{Way: identity.WayProvider, Source: "google"}})
	anybodys := findOf(identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider)
	itsOwn := []identity.Need{{Way: identity.WayCompany, Source: "connection"}}

	for name, tt := range map[string]struct {
		address    string
		rule       identity.TenantRule
		state      string
		controlled bool
		want       []identity.Need
	}{
		"its own sign-in is on":              {address: "alice@" + startWork, rule: byBoth, state: connectionOn, controlled: true, want: itsOwn},
		"an address in capitals":             {address: "ALICE@ACME.EXAMPLE", rule: byBoth, state: connectionOn, controlled: true, want: itsOwn},
		"its own sign-in is a draft":         {address: "alice@" + startWork, rule: byBoth, state: "draft", controlled: true, want: withGoogle},
		"its own is on, and not in its rule": {address: "alice@" + startWork, rule: byGoogle, state: connectionOn, controlled: true, want: withGoogle},
		"a domain verified, without its own": {address: "alice@" + startWork, rule: byGoogle, controlled: true, want: withGoogle},
		"another domain":                     {address: "alice@" + startOther, rule: byBoth, state: connectionOn, want: anybodys},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			w.controller = &identity.Controller{TenantID: startTenant, Domain: startWork, Rule: tt.rule}
			if tt.state != "" {
				w.connections = []identity.SignInConnection{{ID: "connection", TenantID: startTenant, State: tt.state}}
			}
			options, err := s.FindWays(ctx, tt.address, "tenant-beta")
			require.NoError(t, err)
			assert.Equal(t, tt.want, findNeeds(options), "the address decides, not the company beside it")
			lines := w.logs.FilterMessage("find_ways").All()
			require.Len(t, lines, 1)
			assert.Equal(t, tt.controlled, lines[0].ContextMap()["company_controls_domain"])
		})
	}
}

func TestFindWaysForACompanyWithoutAnAddress(t *testing.T) {
	t.Parallel()
	itsOwn := []identity.Need{{Way: identity.WayCompany, Source: "first"}, {Way: identity.WayCompany, Source: "second"}}
	setNothing := findOf(identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider)
	byCode := []string{identity.WayEmailCode}

	for name, tt := range map[string]struct {
		company string
		ways    []string
		on      bool
		want    []identity.Need
	}{
		"its own sign-ins are on":                   {company: startTenant, on: true, want: itsOwn},
		"they are on and named":                     {company: startTenant, ways: []string{identity.WayCompany}, on: true, want: itsOwn},
		"they are on and its rule takes a code":     {company: startTenant, ways: byCode, on: true, want: setNothing[:4]},
		"by its rule":                               {company: startTenant, ways: byCode, want: setNothing[:4]},
		"it has set nothing, and guests have a say": {company: startTenant, want: setNothing},
		"an id that names no company is answered like one that has set nothing": {company: "nobody", want: setNothing},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			w.controller = &identity.Controller{TenantID: startTenant, Domain: startWork, Rule: identity.TenantRule{AddressWays: tt.ways}}
			if tt.on {
				w.connections = []identity.SignInConnection{
					{ID: "first", TenantID: startTenant, State: connectionOn},
					{ID: "draft", TenantID: startTenant, State: "draft"},
					{ID: "second", TenantID: startTenant, State: connectionOn},
					{ID: "theirs", TenantID: "tenant-beta", State: connectionOn},
				}
			}
			options, err := s.FindWays(ctx, "", tt.company)
			require.NoError(t, err)
			assert.Equal(t, tt.want, findNeeds(options))
		})
	}
}

func TestFindWaysOfTheProject(t *testing.T) {
	t.Parallel()
	s, w, ctx := startAlone(t)
	options, err := s.FindWays(ctx, " ", "")
	require.NoError(t, err)
	assert.Equal(t,
		findOf(identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider),
		findNeeds(options))
	assert.Equal(t, []string{"Providers.Clients", "Offers.Steps "}, w.said())

	none := startIn(ctx, func(ways *identity.ProjectWays) { ways.Allowed = []string{identity.WayAuthenticator} })
	options, err = s.FindWays(none, "", "")
	require.NoError(t, err)
	assert.Equal(t, []identity.Option{}, options, "an empty list, and not none")
	assert.Equal(t, []string{"Providers.Clients"}, w.said())
}

func TestFindWaysRefusesWhatIsNoName(t *testing.T) {
	t.Parallel()
	for name, address := range map[string]string{
		"two @": "alice@bob@" + startOther, "no domain": "alice@", "a number too short": "+155",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			_, err := s.FindWays(ctx, address, "")
			startRefused(t, err, connect.CodeInvalidArgument, refusal.IdentifierInvalid)
			assert.Empty(t, w.logs.All())
		})
	}
}

func TestFindWaysStopsAtAFault(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ call, address string }{
		{call: "Names.Typed", address: "alice@" + startOther},
		{call: "Rules.Controller", address: "alice@" + startOther},
		{call: "Connections.For", address: "alice@" + startOther},
		{call: "Offers.Steps ", address: "alice@" + startOther},
		{call: "Rules.Of"},
		{call: "Connections.Of"},
		{call: "Providers.Clients"},
	} {
		t.Run(tt.call, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			w.broken = tt.call
			_, err := s.FindWays(ctx, tt.address, startTenant)
			require.ErrorIs(t, err, errStartDown)
			assert.NotContains(t, err.Error(), "alice")
		})
	}
}

func TestWaysFor(t *testing.T) {
	t.Parallel()
	email := identity.Name{Kind: identity.KindEmail, Value: "alice@" + startOther, Domain: startOther}
	on := []identity.SignInConnection{{ID: "connection", TenantID: startTenant, State: connectionOn}}
	byRule := func(providers []string, ways ...string) *identity.Controller {
		return &identity.Controller{TenantID: startTenant, Rule: identity.TenantRule{AddressWays: ways, AddressProviders: providers}}
	}
	ownOnly := func(ways *identity.ProjectWays) { ways.OwnAddresses = ownPublicMail }

	for name, tt := range map[string]struct {
		change     func(*identity.ProjectWays)
		n          identity.Name
		controller *identity.Controller
		on         []identity.SignInConnection
		publicMail bool
		providers  []string // Google alone, where a row says nothing.
		want       []identity.Need
	}{
		"an address": {
			n: email, want: findOf(identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider),
		},
		"a number": {
			n: identity.Name{Kind: identity.KindPhone}, want: findOf(identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey),
		},
		"a username": {
			n: identity.Name{Kind: identity.KindUsername}, want: findOf(identity.WayPassword, identity.WayPasskey),
		},
		"nothing typed": {
			want: findOf(identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider),
		},
		"the project's order is kept": {
			change: func(ways *identity.ProjectWays) {
				ways.Allowed = []string{identity.WayProvider, identity.WayPasskey, identity.WayEmailCode}
			},
			n: email, want: findOf(identity.WayProvider, identity.WayPasskey, identity.WayEmailCode),
		},
		"second steps are never offered": {
			change: func(ways *identity.ProjectWays) {
				ways.Allowed = []string{identity.WayAuthenticator, identity.WayRecoveryCode, identity.WayPassword}
			},
			n: email, want: findOf(identity.WayPassword),
		},
		"a company's own sign-in is the one way": {
			n: email, controller: byRule(nil), on: on, want: []identity.Need{{Way: identity.WayCompany, Source: "connection"}},
		},
		"companies' own sign-ins are off": {
			change: func(ways *identity.ProjectWays) { ways.CompanySignIn = false },
			n:      email, controller: byRule(nil), on: on,
			want: findOf(identity.WayEmailCode, identity.WayPassword, identity.WayPasskey),
		},
		"a company takes its own sign-in no more": {
			n: email, controller: byRule(nil, identity.WayEmailCode), on: on,
			want: findOf(identity.WayEmailCode, identity.WayPassword, identity.WayPasskey),
		},
		"the project does not allow them": {
			change: func(ways *identity.ProjectWays) { ways.Allowed = []string{identity.WayPassword} },
			n:      email, controller: byRule(nil), on: on, want: findOf(identity.WayPassword),
		},
		"a company names one provider": {
			n: email, controller: byRule([]string{"google"}, identity.WayProvider),
			want: []identity.Need{{Way: identity.WayPassword}, {Way: identity.WayPasskey}, {Way: identity.WayProvider, Source: "google"}},
		},
		"a company names two, and a code": {
			n: email, controller: byRule([]string{"google", "apple"}, identity.WayEmailCode, identity.WayProvider),
			providers: []string{"apple", "google", "x"},
			want: []identity.Need{
				{Way: identity.WayEmailCode},
				{Way: identity.WayPassword},
				{Way: identity.WayPasskey},
				{Way: identity.WayProvider, Source: "apple"},
				{Way: identity.WayProvider, Source: "google"},
			},
		},
		"a company names one that the product has no client at": {
			n: email, controller: byRule([]string{"apple"}, identity.WayProvider), want: findOf(identity.WayPassword, identity.WayPasskey),
		},
		"nobody names one, and the product has two": {
			change: func(ways *identity.ProjectWays) { ways.Allowed = []string{identity.WayProvider} }, n: email, providers: []string{"apple", "x"},
			want: []identity.Need{{Way: identity.WayProvider, Source: "apple"}, {Way: identity.WayProvider, Source: "x"}},
		},
		"the product has none": {
			n: email, providers: []string{}, want: findOf(identity.WayEmailCode, identity.WayPassword, identity.WayPasskey),
		},
		"a company names none": {
			n: email, controller: byRule(nil), want: findOf(identity.WayEmailCode, identity.WayPassword, identity.WayPasskey),
		},
		"a company names a provider and takes a code alone": {
			n: email, controller: byRule([]string{"google"}, identity.WayEmailCode),
			want: findOf(identity.WayEmailCode, identity.WayPassword, identity.WayPasskey),
		},
		"only public mail is one's own: a work address": {
			change: ownOnly, n: email, want: findOf(identity.WayPassword, identity.WayPasskey, identity.WayProvider),
		},
		"only public mail is one's own: a public one": {
			change: ownOnly, n: email, publicMail: true,
			want: findOf(identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider),
		},
		"only public mail is one's own: a company's": {
			change: ownOnly, n: email, controller: byRule(nil),
			want: findOf(identity.WayEmailCode, identity.WayPassword, identity.WayPasskey),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			project := startWays()
			if tt.change != nil {
				tt.change(&project)
			}
			if tt.providers == nil {
				tt.providers = []string{"google"}
			}
			assert.Equal(t, tt.want, waysFor(project, tt.n, tt.controller, tt.on, tt.publicMail, tt.providers))
		})
	}
}

// TestFindWaysOffersWhatStartProofTakes holds the list to the calls that follow it: no button leads to a refusal, and no
// way that a company takes is left out.
func TestFindWaysOffersWhatStartProofTakes(t *testing.T) {
	t.Parallel()
	for name, rule := range map[string]identity.TenantRule{
		"nothing set": {},
		"a code":      {AddressWays: []string{identity.WayEmailCode}},
		"a provider":  {AddressWays: []string{identity.WayProvider}, AddressProviders: []string{"google"}},
		"its own":     {AddressWays: []string{identity.WayCompany}},
		"a provider named and not taken": {
			AddressWays: []string{identity.WayEmailCode}, AddressProviders: []string{"google"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			w.controller = &identity.Controller{TenantID: startTenant, Domain: startWork, Rule: rule}
			w.providers = map[string]string{"google": "project", "apple": "host"}
			options, err := s.FindWays(ctx, "alice@"+startWork, "")
			require.NoError(t, err)
			offered := findNeeds(options)
			for _, need := range []identity.Need{
				{Way: identity.WayEmailCode}, {Way: identity.WayProvider, Source: "google"}, {Way: identity.WayProvider, Source: "apple"},
			} {
				if _, ok := taken(rule, nil, need.Way, need.Source); ok {
					assert.Contains(t, offered, need)
				} else {
					assert.NotContains(t, offered, need)
				}
			}
			assert.NotContains(t, offered, identity.Need{Way: identity.WayProvider}, "a provider is taken by its name alone")
		})
	}
}

func TestKindTyped(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]string{
		"alice@acme.example": identity.KindEmail,
		"+1 555 010 0123":    identity.KindPhone,
		"+alice":             identity.KindPhone,
		"(555) 010-0123":     identity.KindPhone,
		"555.010.0123":       identity.KindPhone,
		"alice":              identity.KindUsername,
		"alice.99":           identity.KindUsername,
		"4alice":             identity.KindUsername,
	} {
		assert.Equal(t, want, kindTyped(typed), typed)
	}
}
