package door

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestAddressTaken(t *testing.T) {
	t.Parallel()

	const (
		whichever = identity.AddressAny
		theOne    = identity.AddressTheOneTheyBelong
		ours      = identity.AddressOnOurDomains
	)
	home := func(v *identity.Visitor) { holdingAdds(v, holdingEmail("home", "alice@example.com")) }
	belongsByHome := func(v *identity.Visitor) {
		home(v)
		v.Membership.IdentifierID = "home"
	}
	beta := func(v *identity.Visitor) {
		holdingAdds(v, holdingEmail("beta", "alice@beta.example"))
		holdingControls(v, "beta", "beta", holdingNow-holdingDay)
	}
	belongsByBeta := func(v *identity.Visitor) {
		beta(v)
		v.Membership.IdentifierID = "beta"
	}
	betaKeepsItsOwn := func(v *identity.Visitor) {
		belongsByBeta(v)
		v.ControllerRules["beta"] = identity.TenantRule{TenantID: "beta", GuestsElsewhere: identity.GuestsElsewhereNowhere}
	}
	phone := func(v *identity.Visitor) { holdingAdds(v, holdingPhone("phone", "+15550100")) }
	google := func(address string) func(v *identity.Visitor) {
		return func(v *identity.Visitor) {
			holdingAdds(v, holdingAccountAt("google", identity.KindProvider, "google", address))
		}
	}
	signIn := func(address string) func(v *identity.Visitor) {
		return func(v *identity.Visitor) {
			holdingAdds(v, holdingAccountAt("sign-in", identity.KindCompany, "connection", address))
		}
	}

	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		word   string
		id     string
		want   bool
	}{
		{"the one they belong by, any", nil, whichever, "work", true},
		{"the one they belong by, the one they belong by", nil, theOne, "work", true},
		{"the one they belong by, on our domains", nil, ours, "work", true},
		{"the one they belong by, a word nobody knows", nil, "some", "work", false},
		{"belongs by a personal address, any", belongsByHome, whichever, "home", true},
		{"belongs by a personal address, the one they belong by", belongsByHome, theOne, "home", true},
		{"belongs by a personal address, on our domains", belongsByHome, ours, "home", false},
		{"another personal address, any", home, whichever, "home", true},
		{"another personal address, the one they belong by", home, theOne, "home", false},
		{"another personal address, on our domains", home, ours, "home", false},
		{"another address of this company, any", func(v *identity.Visitor) {
			holdingAdds(v, holdingEmail("second", "a.jones@acme.example"))
			holdingControls(v, "acme", "second", holdingNow-holdingDay)
		}, whichever, "second", true},
		{"an address of another company, any", beta, whichever, "beta", false},
		{"belongs by another company's address, which may be used anywhere", belongsByBeta, theOne, "beta", true},
		{"belongs by another company's address, on our domains", belongsByBeta, ours, "beta", false},
		{"belongs by another company's address, which may be used nowhere", betaKeepsItsOwn, whichever, "beta", false},
		{"belongs by an address on nobody's domain that is marked for another company", func(v *identity.Visitor) {
			belongsByHome(v)
			holdingMarks(v, "beta", HeldIdentifier, "home")
		}, theOne, "home", true},
		{"belongs by an address on nobody's domain that is marked for this one, on our domains", func(v *identity.Visitor) {
			belongsByHome(v)
			holdingMarks(v, "acme", HeldIdentifier, "home")
		}, ours, "home", false},
		{"a provider account that names the address they belong by", google("alice@acme.example"), theOne, "google", true},
		{"a provider account that names it, on our domains", google("alice@acme.example"), ours, "google", true},
		{"a provider account that names another address", google("alice@example.com"), theOne, "google", false},
		{"a provider account without an address beside one of which only a digest is kept", func(v *identity.Visitor) {
			v.Identifiers[0].Address = ""
			google("")(v)
		}, theOne, "google", false},
		{"the company's sign-in that names the address they belong by", signIn("alice@acme.example"), theOne, "sign-in", true},
		{"a company's sign-in on a domain that is nobody's any more, any", signIn("alice@beta.example"), whichever, "sign-in", false},
		{"another email never counts by its address alone", func(v *identity.Visitor) {
			holdingAdds(v, holdingEmail("copy", "alice@acme.example"))
		}, theOne, "copy", false},
		{"a phone, any", phone, whichever, "phone", true},
		{"a phone, the one they belong by", phone, theOne, "phone", false},
		{"a phone marked for this company, any", func(v *identity.Visitor) {
			phone(v)
			holdingMarks(v, "acme", HeldIdentifier, "phone")
		}, whichever, "phone", true},
		{"a phone marked for another company, any", func(v *identity.Visitor) {
			phone(v)
			holdingMarks(v, "beta", HeldIdentifier, "phone")
		}, whichever, "phone", false},
		{"an unknown id", nil, whichever, "nobody", false},
		{"no id", nil, whichever, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			if c.change != nil {
				c.change(&v)
			}
			assert.Equal(t, c.want, AddressTaken(v, identity.DoorRule{Address: c.word}, c.id))
		})
	}
}

func TestIdentifierAmong(t *testing.T) {
	t.Parallel()

	work, home := holdingEmail("work", "alice@acme.example"), holdingEmail("home", "alice@example.com")
	nameless := holdingEmail("", "alice@beta.example")
	all := []identity.Identifier{nameless, work, home}

	found := identifierAmong(all, "home")
	require.NotNil(t, found)
	assert.Equal(t, home, *found)
	assert.Nil(t, identifierAmong(all, "phone"))
	assert.Nil(t, identifierAmong(all, ""), "no id names nothing, also where a row has none")
	assert.Nil(t, identifierAmong(nil, "home"))
}

func TestProvedAsAsked(t *testing.T) {
	t.Parallel()

	const verified = holdingNow - holdingHour
	asks := func(ways, providers []string) func(v *identity.Visitor) {
		return func(v *identity.Visitor) {
			v.ControllerRules["acme"] = identity.TenantRule{
				TenantID: "acme", AddressWays: ways, AddressProviders: providers,
			}
		}
	}
	google := func(madeWith string) identity.SessionProof {
		proof := holdingProof(identity.WayProvider, madeWith, holdingMinute)
		proof.Source = "google"
		return proof
	}
	code := func(agoMs int64) identity.SessionProof { return holdingProof(identity.WayEmailCode, "work", agoMs) }

	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		proof  identity.SessionProof
		want   bool
	}{
		{"a code where nothing is said", nil, code(holdingMinute), true},
		{"a code where codes are taken", asks([]string{identity.WayEmailCode}, nil), code(holdingMinute), true},
		{"a code where only its sign-in is", asks([]string{identity.WayCompany}, nil), code(holdingMinute), false},
		{"Google taken", asks([]string{identity.WayProvider}, []string{"google"}), google("work"), true},
		{"Google not taken", asks([]string{identity.WayProvider}, []string{"microsoft"}), google("work"), false},
		{"a provider where none is named", asks([]string{identity.WayProvider}, nil), google("work"), false},
		{"Google bound to the account alone", func(v *identity.Visitor) {
			asks([]string{identity.WayProvider}, []string{"google"})(v)
			holdingAdds(v, holdingAccountAt("google", identity.KindProvider, "google", "alice@acme.example"))
			holdingControls(v, "acme", "google", verified)
		}, google("google"), false},
		{"a day before the domain was verified", nil, code(holdingHour + holdingDay), false},
		{"a millisecond before", nil, code(holdingHour + 1), false},
		{"the same millisecond", nil, code(holdingHour), false},
		{"a millisecond after", nil, code(holdingHour - 1), true},
		{"an address on nobody's domain", func(v *identity.Visitor) {
			holdingAdds(v, holdingEmail("home", "alice@example.com"))
		}, google("home"), true},
		{"nobody knows since when the domain is verified", func(v *identity.Visitor) {
			delete(v.ControlledSince, "work")
		}, code(holdingMinute), false},
		{"the rule of the company was not read", func(v *identity.Visitor) {
			delete(v.ControllerRules, "acme")
		}, code(holdingMinute), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			v.ControlledSince["work"] = verified
			if c.change != nil {
				c.change(&v)
			}
			p, ok := standingOf(v, c.proof)
			require.True(t, ok)
			assert.Equal(t, c.want, provedAsAsked(v, p))
		})
	}
}

func TestAddressWays(t *testing.T) {
	t.Parallel()

	rule := func(ways, providers []string) func(v *identity.Visitor) {
		return func(v *identity.Visitor) {
			v.ControllerRules["acme"] = identity.TenantRule{
				TenantID: "acme", AddressWays: ways, AddressProviders: providers,
			}
		}
	}
	signInOn := func(v *identity.Visitor) { v.Connections["work"] = "acme-sign-in" }
	marked := func(v *identity.Visitor) { v.MailboxesHere = map[string]bool{"work": true} }

	for _, c := range []struct {
		name      string
		change    func(v *identity.Visitor)
		ways      []string
		providers []string
	}{
		{"unset with no sign-in", nil, []string{identity.WayEmailCode}, nil},
		{"unset with its sign-in on", signInOn, []string{identity.WayEmailCode, identity.WayCompany}, nil},
		{"unset with only another company's sign-in on", func(v *identity.Visitor) {
			holdingAdds(v, holdingEmail("beta", "alice@beta.example"))
			holdingControls(v, "beta", "beta", holdingNow-holdingDay)
			v.Connections["beta"] = "beta-sign-in"
		}, []string{identity.WayEmailCode}, nil},
		{"set to its sign-in only", rule([]string{identity.WayCompany}, nil), []string{identity.WayCompany}, nil},
		{
			"set to a provider",
			rule([]string{identity.WayProvider}, []string{"google"}),
			[]string{identity.WayProvider},
			[]string{"google"},
		},
		{
			"a provider named, and the way not taken",
			rule([]string{identity.WayEmailCode}, []string{"google"}),
			[]string{identity.WayEmailCode},
			nil,
		},
		{"a way the project turned off", func(v *identity.Visitor) {
			signInOn(v)
			v.Project.Allowed = []string{identity.WayCompany, identity.WayPassword}
		}, []string{identity.WayCompany}, nil},
		{"a provider where the project has none", func(v *identity.Visitor) {
			rule([]string{identity.WayProvider}, []string{"google"})(v)
			v.Project.Allowed = []string{identity.WayEmailCode}
		}, []string{}, nil},
		{"a provider, and none named", rule([]string{identity.WayProvider}, nil), []string{}, nil},
		{"the rule was not read", func(v *identity.Visitor) { delete(v.ControllerRules, "acme") }, nil, nil},
		{"unset where the mailboxes open with this login", marked, []string{identity.WayCompany}, nil},
		{"a code and a provider, and the mailboxes open with this login", func(v *identity.Visitor) {
			rule([]string{identity.WayEmailCode, identity.WayProvider}, []string{"google"})(v)
			marked(v)
		}, []string{identity.WayProvider}, []string{"google"}},
		{"another address's mailboxes open with this login", func(v *identity.Visitor) {
			holdingAdds(v, holdingEmail("alias", "alice@acme.test"))
			holdingControls(v, "acme", "alias", holdingNow-holdingDay)
			v.MailboxesHere = map[string]bool{"alias": true}
		}, []string{identity.WayEmailCode}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			if c.change != nil {
				c.change(&v)
			}
			ways, providers := addressWays(v, "work")
			assert.Equal(t, c.ways, ways)
			assert.Equal(t, c.providers, providers)
		})
	}
}

func TestUsableHere(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name  string
		owner string
		rule  identity.TenantRule
		want  bool
	}{
		{"nobody's", "", identity.TenantRule{}, true},
		{"this company's", "acme", identity.TenantRule{}, true},
		{"anywhere", "beta", identity.TenantRule{GuestsElsewhere: identity.GuestsElsewhereAnywhere}, true},
		{"named here", "beta", identity.TenantRule{
			GuestsElsewhere: identity.GuestsElsewhereNamed, GuestsElsewhereTenantIDs: []string{"gamma", "acme"},
		}, true},
		{"named elsewhere", "beta", identity.TenantRule{
			GuestsElsewhere: identity.GuestsElsewhereNamed, GuestsElsewhereTenantIDs: []string{"gamma"},
		}, false},
		{"nowhere", "beta", identity.TenantRule{
			GuestsElsewhere: identity.GuestsElsewhereNowhere, GuestsElsewhereTenantIDs: []string{"acme"},
		}, false},
		{"a word nobody knows", "beta", identity.TenantRule{GuestsElsewhere: "some"}, false},
		{"no rule read for the owner", "gamma", identity.TenantRule{}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			v.ControllerRules["beta"] = c.rule
			assert.Equal(t, c.want, usableHere(v, c.owner))
		})
	}
}

func TestProviderTaken(t *testing.T) {
	t.Parallel()

	assert.True(t, ProviderTaken(nil, "google"), "none named takes every one")
	assert.True(t, ProviderTaken([]string{"microsoft", "google"}, "google"), "named")
	assert.False(t, ProviderTaken([]string{"microsoft"}, "google"), "another one named")
	assert.False(t, ProviderTaken([]string{"google"}, "Google"), "as written")
	assert.False(t, ProviderTaken(nil, ""), "no source, none named")
	assert.False(t, ProviderTaken([]string{""}, ""), "no source")
}
