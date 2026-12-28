package session

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// opensOption is a way an option offers, with nothing named.
func opensOption(way string) identity.Option { return identity.Option{Need: identity.Need{Way: way}} }

// opensAdd is the option to add a way first.
func opensAdd(way string) identity.Option {
	return identity.Option{Need: identity.Need{Way: way, Add: true}}
}

// opensMail is the option of a code to an address whose ends are shown.
func opensMail(identifierID, shown string) identity.Option {
	return identity.Option{Need: identity.Need{Way: identity.WayEmailCode, IdentifierID: identifierID}, Shown: shown}
}

func TestSteps(t *testing.T) {
	t.Parallel()

	t.Run("nothing missing reads nothing", func(t *testing.T) {
		t.Parallel()
		steps, err := New(Deps{}).Steps(t.Context(), "alice", nil)
		require.NoError(t, err)
		assert.Empty(t, steps)
	})

	b, ctx := newOpensBench(t)
	alice, bob := b.atAcme(ctx, t), b.person(ctx, t, "bob")
	b.logo(ctx, t, alice.acme, "https://acme.example/logo.png")
	signIn := b.signIn(ctx, t, alice.acme, "", "on")
	missing := func(identifierID string) identity.Missing {
		return identity.Missing{{
			{Way: identity.WayEmailCode, IdentifierID: identifierID},
			{Way: identity.WayCompany, Source: signIn.ID, IdentifierID: identifierID},
		}}
	}
	byAcme := func(identifierID, shown string) identity.Option {
		return identity.Option{
			Need: identity.Need{Way: identity.WayCompany, Source: signIn.ID, IdentifierID: identifierID},
			Name: "Acme", LogoURL: "https://acme.example/logo.png", Shown: shown,
		}
	}
	nothingNamed := []identity.Step{{opensOption(identity.WayEmailCode), byAcme("", "")}}

	t.Run("before a sign-in no address and no id", func(t *testing.T) {
		t.Parallel()
		steps, err := b.Steps(ctx, "", missing(alice.work))
		require.NoError(t, err)
		assert.Equal(t, nothingNamed, steps)
	})

	t.Run("an address somebody else holds is not described", func(t *testing.T) {
		t.Parallel()
		sid := b.session(ctx, t, bob.id, opensCode(bob.home))
		for name, userID := range map[string]string{"an account": alice.id, "none": ""} {
			steps, err := b.Steps(b.calls(ctx, bob.id, sid), userID, missing(alice.work))
			require.NoError(t, err, name)
			assert.Equal(t, nothingNamed, steps, name)
		}
	})

	t.Run("after a first step nobody is signed in yet", func(t *testing.T) {
		t.Parallel()
		steps, err := b.Steps(ctx, alice.id, missing(alice.work))
		require.NoError(t, err)
		assert.Equal(t, nothingNamed, steps)
	})

	t.Run("signed in, the ends of an address of one's own", func(t *testing.T) {
		t.Parallel()
		sid := b.session(ctx, t, alice.id, opensCode(alice.home))
		steps, err := b.Steps(b.calls(ctx, alice.id, sid), alice.id, missing(alice.work))
		require.NoError(t, err)
		assert.Equal(t, []identity.Step{{
			opensMail(alice.work, "a•••@acme.example"), byAcme(alice.work, "a•••@acme.example"),
		}}, steps)
	})

	t.Run("a session a company opened is told only what it proved", func(t *testing.T) {
		t.Parallel()
		sid := b.session(ctx, t, alice.id, opensCode(alice.work))
		steps, err := b.Steps(b.calls(ctx, alice.id, sid), alice.id, identity.Missing{
			{{Way: identity.WayEmailCode, IdentifierID: alice.home}, {Way: identity.WayEmailCode, IdentifierID: alice.work}},
		})
		require.NoError(t, err)
		assert.Equal(t, []identity.Step{{opensOption(identity.WayEmailCode), opensMail(alice.work, "a•••@acme.example")}}, steps)
	})

	t.Run("a session that ended", func(t *testing.T) {
		t.Parallel()
		_, err := b.Steps(b.calls(ctx, alice.id, b.endedSession(ctx, t, alice)), alice.id, missing(alice.work))
		opensIsOver(t, err)
	})
}

func TestOffer(t *testing.T) {
	t.Parallel()
	b, ctx := newOpensBench(t)
	alice := b.atAcme(ctx, t)
	b.rule(ctx, t, alice.acme, `{"two_steps":true}`)
	sid := b.session(ctx, t, alice.id, opensCode(alice.work))

	atAcme, err := b.at(ctx, sid, alice.acme)
	require.NoError(t, err)
	steps, err := b.offer(ctx, *atAcme, door.New().Company(atAcme.Visitor))
	require.NoError(t, err)
	assert.Equal(t, []identity.Step{
		{opensOption(identity.WayEmailCode)},
		{opensAdd(identity.WayPasskey), opensAdd(identity.WayAuthenticator)},
	}, steps, "nothing is added before her own space opens")

	atHome, err := b.at(ctx, sid, "")
	require.NoError(t, err)
	steps, err = b.offer(ctx, *atHome, door.New().OwnSpace(atHome.Visitor))
	require.NoError(t, err)
	assert.Equal(t, []identity.Step{{opensOption(identity.WayEmailCode)}}, steps)
}

func TestKnows(t *testing.T) {
	t.Parallel()
	reads := &opensReads{}
	b, ctx := newOpensBench(t, reads.watch)
	alice := b.atAcme(ctx, t)
	beta := b.company(ctx, t, "Beta", "beta.example")
	acmes, betas := b.signIn(ctx, t, alice.acme, "", "on"), b.signIn(ctx, t, beta, "", "on")
	read, err := b.d.Visitors.Everywhere(ctx, b.session(ctx, t, alice.id, opensCode(alice.home)))
	require.NoError(t, err)
	all, err := b.completed(ctx, read, b.now())
	require.NoError(t, err)
	need := func(signIn identity.SignInConnection) identity.Missing {
		return identity.Missing{{{Way: identity.WayCompany, Source: signIn.ID}}}
	}
	named := func(signIn identity.SignInConnection, name string) []identity.Step {
		return []identity.Step{{{Need: identity.Need{Way: identity.WayCompany, Source: signIn.ID}, Name: name}}}
	}
	for name, c := range map[string]struct {
		missing []identity.Missing
		want    [][]identity.Step
		reads   int64
	}{
		"nothing missing anywhere": {[]identity.Missing{nil, {}}, [][]identity.Step{nil, nil}, 0},
		"nothing would do at one":  {[]identity.Missing{nil, door.Never()}, [][]identity.Step{nil, {{}}}, 0},
		"one door":                 {[]identity.Missing{need(acmes)}, [][]identity.Step{named(acmes, "Acme")}, 1},
		"two doors that name one company": {
			[]identity.Missing{need(acmes), nil, need(acmes)},
			[][]identity.Step{named(acmes, "Acme"), nil, named(acmes, "Acme")},
			1,
		},
		"a company she has no address at is looked up as well": {
			[]identity.Missing{need(betas), need(acmes), need(betas)},
			[][]identity.Step{named(betas, "Beta"), named(acmes, "Acme"), named(betas, "Beta")},
			2,
		},
	} {
		var k known
		sent := reads.during(func() { k, err = b.knows(ctx, all[0], c.missing) })
		require.NoError(t, err, name)
		var steps [][]identity.Step
		for _, missing := range c.missing {
			steps = append(steps, optionsOf(missing, k))
		}
		assert.Equal(t, c.want, steps, name)
		assert.Equal(t, c.reads, sent, name)
	}
}

func TestOptionsOf(t *testing.T) {
	t.Parallel()
	mail := func(identifierID string) []identity.Need {
		return []identity.Need{{Way: identity.WayEmailCode, IdentifierID: identifierID}}
	}
	add := []identity.Need{{Way: identity.WayPasskey, Add: true}, {Way: identity.WayPassword, Add: true}}
	adds := identity.Step{opensAdd(identity.WayPasskey), opensAdd(identity.WayPassword)}
	names := map[string]shownName{
		"home": {kind: identity.KindEmail, value: "alice@home.example", mayShow: true},
		"work": {kind: identity.KindEmail, value: "alice@acme.example", mayShow: true},
		"one":  {kind: identity.KindEmail, value: "one@beta.example"},
		"two":  {kind: identity.KindEmail, value: "two@beta.example"},
	}
	home, work := opensMail("home", "a•••@home.example"), opensMail("work", "a•••@acme.example")
	google := identity.Need{Way: identity.WayProvider, Source: "google"}
	for name, c := range map[string]struct {
		missing identity.Missing
		own     identity.Missing
		want    []identity.Step
	}{
		"nothing": {nil, nil, nil},
		"one step": {
			identity.Missing{{google, mail("work")[0]}},
			nil,
			[]identity.Step{{{Need: google, Name: "Google"}, work}},
		},
		"two steps": {identity.Missing{mail("work"), mail("home")}, nil, []identity.Step{{work}, {home}}},
		"something to add with the own space open": {identity.Missing{mail("work"), add}, nil, []identity.Step{{work}, adds}},
		"something to add with it closed": {
			identity.Missing{mail("work"), add}, identity.Missing{mail("home")}, []identity.Step{{work}, {home}, adds},
		},
		"the own steps are not told twice": {
			identity.Missing{mail("home"), add}, identity.Missing{mail("home")}, []identity.Step{{home}, adds},
		},
		"nor after what is added": {
			identity.Missing{mail("work"), add, mail("home")}, identity.Missing{mail("home")}, []identity.Step{{work}, {home}, adds},
		},
		"the own space takes two": {
			identity.Missing{add, mail("work")}, identity.Missing{mail("work"), mail("home")}, []identity.Step{{work}, {home}, adds},
		},
		"something had already would do as well": {
			identity.Missing{slices.Concat(mail("work"), add)},
			identity.Missing{mail("home")},
			[]identity.Step{{work, adds[0], adds[1]}},
		},
		"the own space is not asked for where nothing is added": {
			identity.Missing{mail("work")}, identity.Missing{mail("home")}, []identity.Step{{work}},
		},
		"never":                       {door.Never(), nil, []identity.Step{{}}},
		"one step that nothing meets": {identity.Missing{mail("work"), {}}, nil, []identity.Step{{}}},
		"to add, and nothing opens the own space": {identity.Missing{mail("work"), add}, door.Never(), []identity.Step{{}}},
		"nothing to add, and nothing opens it":    {identity.Missing{mail("work")}, door.Never(), []identity.Step{{work}}},
		"two addresses that may not be named":     {identity.Missing{{mail("one")[0], mail("two")[0]}}, nil, []identity.Step{{opensOption(identity.WayEmailCode)}}},
		"one that may be named beside one that may not": {
			identity.Missing{{mail("one")[0], mail("home")[0]}}, nil, []identity.Step{{opensOption(identity.WayEmailCode), home}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, optionsOf(c.missing, known{names: names, own: c.own}))
		})
	}
}

func TestOption(t *testing.T) {
	t.Parallel()
	k := known{
		tenants:     map[string]identity.ShownTenant{"acme": {TenantID: "acme", Name: "Acme", LogoURL: "https://acme.example/logo.png"}},
		connections: map[string]string{"acme's": "acme", "gone's": "gone"},
		names: map[string]shownName{
			"mine":   {kind: identity.KindEmail, value: "alice@acme.example", domain: "acme.example", mayShow: true},
			"hidden": {kind: identity.KindEmail, value: "alice@home.example", domain: "home.example"},
			"digest": {kind: identity.KindEmail, domain: "acme.example", mayShow: true},
			"secret": {kind: identity.KindEmail, domain: "beta.example"},
			"phone":  {kind: identity.KindPhone, value: "+15550100123", mayShow: true},
		},
	}
	code := func(identifierID string) identity.Need {
		return identity.Need{Way: identity.WayEmailCode, IdentifierID: identifierID}
	}
	for name, c := range map[string]struct {
		need identity.Need
		want identity.Option
	}{
		"Google": {
			identity.Need{Way: identity.WayProvider, Source: "google", IdentifierID: "mine"},
			identity.Option{
				Need: identity.Need{Way: identity.WayProvider, Source: "google", IdentifierID: "mine"},
				Name: "Google", Shown: "a•••@acme.example",
			},
		},
		"a provider we have no name for": {
			identity.Need{Way: identity.WayProvider, Source: "example"},
			identity.Option{Need: identity.Need{Way: identity.WayProvider, Source: "example"}, Name: "example"},
		},
		"a company with its mark": {
			identity.Need{Way: identity.WayCompany, Source: "acme's", IdentifierID: "hidden"},
			identity.Option{
				Need: identity.Need{Way: identity.WayCompany, Source: "acme's"}, Name: "Acme", LogoURL: "https://acme.example/logo.png",
			},
		},
		"a company that is gone": {
			identity.Need{Way: identity.WayCompany, Source: "gone's"},
			identity.Option{Need: identity.Need{Way: identity.WayCompany, Source: "gone's"}},
		},
		"a code to an address that may be shown": {code("mine"), opensMail("mine", "a•••@acme.example")},
		"to one that may not":                    {code("hidden"), opensOption(identity.WayEmailCode)},
		"to one the account does not have":       {code("nobody's"), opensOption(identity.WayEmailCode)},
		"to one kept as a digest":                {code("digest"), opensMail("", "acme.example")},
		"to one kept as a digest that may not":   {code("secret"), opensOption(identity.WayEmailCode)},
		"a code to a phone": {
			identity.Need{Way: identity.WayPhoneCode, IdentifierID: "phone"},
			identity.Option{Need: identity.Need{Way: identity.WayPhoneCode, IdentifierID: "phone"}, Shown: "•••• 0123"},
		},
		"a phone to add, with its countries": {
			identity.Need{Way: identity.WayPhoneCode, CallingCodes: []string{"1", "44"}, Add: true},
			identity.Option{Need: identity.Need{Way: identity.WayPhoneCode, CallingCodes: []string{"1", "44"}, Add: true}},
		},
		"a passkey to add": {identity.Need{Way: identity.WayPasskey, Add: true}, opensAdd(identity.WayPasskey)},
		"a password":       {identity.Need{Way: identity.WayPassword}, opensOption(identity.WayPassword)},
	} {
		assert.Equal(t, c.want, option(c.need, k), name)
	}
}

func TestNameOf(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		i    identity.Identifier
		want shownName
	}{
		"an address, as it was typed": {
			identity.Identifier{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"},
			shownName{kind: identity.KindEmail, value: "alice@acme.example", domain: "acme.example"},
		},
		"a number": {
			identity.Identifier{Kind: identity.KindPhone, Value: "+15550100123"},
			shownName{kind: identity.KindPhone, value: "+15550100123"},
		},
		"a username": {
			identity.Identifier{Kind: identity.KindUsername, Value: "alice"},
			shownName{kind: identity.KindUsername, value: "alice"},
		},
		"an account at a provider, by the address it names": {
			identity.Identifier{Kind: identity.KindProvider, Source: "google", Value: "subject 1", Address: "alice@home.example", Domain: "home.example"},
			shownName{kind: identity.KindEmail, value: "alice@home.example", domain: "home.example"},
		},
		"one that names none is not told by what it is known by there": {
			identity.Identifier{Kind: identity.KindProvider, Source: "google", Value: "subject 1"},
			shownName{kind: identity.KindEmail},
		},
		"a company's sign-in": {
			identity.Identifier{Kind: identity.KindCompany, Source: "acme's", Value: "subject 2", Address: "alice@acme.example", Domain: "acme.example"},
			shownName{kind: identity.KindEmail, value: "alice@acme.example", domain: "acme.example"},
		},
		"an address kept as a digest": {
			identity.Identifier{Kind: identity.KindEmail, Value: "a digest", Domain: "acme.example", ValueKeyVersion: 1},
			shownName{kind: identity.KindEmail, domain: "acme.example"},
		},
		"an account at a provider that names one": {
			identity.Identifier{Kind: identity.KindProvider, Source: "google", Value: "subject 1", Address: "a digest", Domain: "acme.example", ValueKeyVersion: 1},
			shownName{kind: identity.KindEmail, domain: "acme.example"},
		},
	} {
		assert.Equal(t, c.want, nameOf(c.i), name)
	}
}

func TestMayKnowName(t *testing.T) {
	t.Parallel()
	byPhone := identity.SessionProof{Way: identity.WayPhoneCode, IdentifierID: "phone"}
	for name, c := range map[string]struct {
		who  store.Visiting
		own  bool
		id   string
		want bool
	}{
		"her own space is open":                         {opensAlice(), true, "beta", true},
		"proved here":                                   {opensAlice(opensProved(opensCode("work"))), false, "work", true},
		"another company's address":                     {opensAlice(opensProved(opensCode("work"))), false, "beta", false},
		"her own, from a session a company opened":      {opensAlice(opensProved(opensCode("work"))), false, "home", false},
		"one the account does not have":                 {opensAlice(opensProved(opensCode("work"))), false, "nobody's", false},
		"none, though a proof names none either":        {opensAlice(opensProved(identity.SessionProof{Way: identity.WayPasskey})), false, "", false},
		"nothing proved":                                {opensAlice(), false, "work", false},
		"a password typed with it":                      {opensAlice(opensMarked(door.HeldPassword, "", "acme"), opensProved(identity.SessionProof{Way: identity.WayPassword, IdentifierID: "work"})), false, "work", false},
		"a phone Acme attached, from Acme's way":        {opensAlice(opensAttached("phone", "acme"), opensProved(opensCode("work"))), false, "phone", true},
		"a phone Acme attached, from itself":            {opensAlice(opensAttached("phone", "acme"), opensProved(byPhone)), false, "phone", true},
		"a phone Acme attached, from Beta's way":        {opensAlice(opensAttached("phone", "acme"), opensProved(opensCode("beta"))), false, "phone", false},
		"Acme's address, from the phone Acme attached":  {opensAlice(opensAttached("phone", "acme"), opensProved(byPhone)), false, "work", false},
		"a phone Acme attached, from a password of its": {opensAlice(opensAttached("phone", "acme"), opensMarked(door.HeldPassword, "", "acme"), opensProved(identity.SessionProof{Way: identity.WayPassword})), false, "phone", true},
	} {
		assert.Equal(t, c.want, mayKnowName(c.who, c.own, c.id), name)
	}
}

func TestNameProved(t *testing.T) {
	t.Parallel()
	for way, want := range map[string]string{
		identity.WayEmailCode: "work", identity.WayPhoneCode: "work", identity.WayProvider: "work", identity.WayCompany: "work",
		identity.WayPassword: "", identity.WayPasskey: "", identity.WayAuthenticator: "", identity.WayRecoveryCode: "",
		identity.WayAnonymous: "", identity.WayEarlier: "",
	} {
		assert.Equal(t, want, nameProved(identity.SessionProof{Way: way, IdentifierID: "work"}), way)
	}
}

func TestCompanyShown(t *testing.T) {
	t.Parallel()
	mark := func(v *store.Visiting) {
		v.UnderTenant = []identity.CredentialUnderTenant{{UserID: "alice", Kind: door.HeldIdentifier, CredentialID: "home", TenantID: "acme"}}
	}
	for name, c := range map[string]struct {
		who   store.Visiting
		proof identity.SessionProof
		want  string
	}{
		"a code to an address on its domain":   {opensAlice(), opensCode("work"), "acme"},
		"a code to one of the person's own":    {opensAlice(), opensCode("home"), ""},
		"an address that counts as its way":    {opensAlice(mark), opensCode("home"), "acme"},
		"a phone it attached":                  {opensAlice(opensAttached("phone", "acme")), identity.SessionProof{Way: identity.WayPhoneCode, IdentifierID: "phone"}, "acme"},
		"a password that counts as its way":    {opensAlice(opensMarked(door.HeldPassword, "", "acme")), identity.SessionProof{Way: identity.WayPassword, IdentifierID: "home"}, "acme"},
		"a password of the person's own":       {opensAlice(), identity.SessionProof{Way: identity.WayPassword, IdentifierID: "work"}, ""},
		"a passkey that counts as its way":     {opensAlice(opensMarked(door.HeldPasskey, "key", "beta")), identity.SessionProof{Way: identity.WayPasskey, CredentialID: "key", TwoSteps: true}, "beta"},
		"another passkey":                      {opensAlice(opensMarked(door.HeldPasskey, "key", "beta")), identity.SessionProof{Way: identity.WayPasskey, CredentialID: "other", TwoSteps: true}, ""},
		"a second step of its":                 {opensAlice(opensMarked(door.HeldAuthenticator, "", "acme")), identity.SessionProof{Way: identity.WayAuthenticator}, ""},
		"from before, with a way of one's own": {opensAlice(), identity.SessionProof{Way: identity.WayEarlier}, ""},
		"from before, where all are one's":     {opensAlice(opensOnly("work")), identity.SessionProof{Way: identity.WayEarlier}, "acme"},
		"from before, where they are of two":   {opensAlice(opensOnly("work", "beta")), identity.SessionProof{Way: identity.WayEarlier}, ""},
	} {
		assert.Equal(t, c.want, companyShown(c.who, c.proof), name)
	}
}

func TestProviderName(t *testing.T) {
	t.Parallel()
	for source, want := range map[string]string{
		"google": "Google", "apple": "Apple", "microsoft": "Microsoft", "example": "example", "": "",
	} {
		assert.Equal(t, want, providerName(source), source)
	}
}
