package door

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// holdingBare is Alice with no way at all: a test adds each one it is about.
func holdingBare() identity.Visitor {
	v := holdingAlice()
	v.Identifiers = nil
	delete(v.ControlledBy, "work")
	return v
}

func holdingSuspended(i identity.Identifier) identity.Identifier {
	i.State = identity.IdentifierSuspended
	return i
}

func TestWaysSaysWhoseEachIs(t *testing.T) {
	t.Parallel()

	inState := func(state string) identity.Identifier {
		i := holdingEmail("home", "alice@example.com")
		i.State = state
		return i
	}
	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		want   []Held
	}{
		{"none", func(*identity.Visitor) {}, []Held{}},
		{"password, passkey, authenticator and recovery codes of their own", func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingHas(v, HeldPasskey, "key")
			holdingHas(v, HeldAuthenticator, "")
			holdingHas(v, HeldRecoveryCodes, "")
		}, []Held{
			{Kind: HeldPassword, Own: true, Live: true},
			{Kind: HeldPasskey, ID: "key", Own: true, Live: true},
			{Kind: HeldAuthenticator, Own: true, Live: true},
			{Kind: HeldRecoveryCodes, Own: true, Live: true},
		}},
		{"the same marked, and a second passkey that is not", func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingHas(v, HeldPasskey, "key")
			holdingHas(v, HeldPasskey, "own-key")
			holdingHas(v, HeldAuthenticator, "")
			holdingMarks(v, "acme", HeldPassword, "")
			holdingMarks(v, "acme", HeldPasskey, "key")
			holdingMarks(v, "beta", HeldAuthenticator, "")
		}, []Held{
			{Kind: HeldPassword, TenantID: "acme", Live: true},
			{Kind: HeldPasskey, ID: "key", TenantID: "acme", Live: true},
			{Kind: HeldPasskey, ID: "own-key", Own: true, Live: true},
			{Kind: HeldAuthenticator, TenantID: "beta", Live: true},
		}},
		{"a public address", func(v *identity.Visitor) {
			holdingAdds(v, holdingEmail("home", "alice@example.com"))
		}, []Held{{Kind: HeldIdentifier, ID: "home", Own: true, Live: true}}},
		{"an address a company controls", func(v *identity.Visitor) {
			holdingAdds(v, holdingEmail("work", "alice@acme.example"))
			holdingControls(v, "acme", "work", holdingNow-holdingDay)
		}, []Held{{Kind: HeldIdentifier, ID: "work", TenantID: "acme", Live: true}}},
		{"a provider account on a company's domain", func(v *identity.Visitor) {
			holdingAdds(v, holdingAccountAt("google", identity.KindProvider, "google", "alice@acme.example"))
			holdingControls(v, "acme", "google", holdingNow-holdingDay)
		}, []Held{{Kind: HeldIdentifier, ID: "google", TenantID: "acme", Live: true}}},
		{"a phone", func(v *identity.Visitor) {
			holdingAdds(v, holdingPhone("phone", "+15550100"))
		}, []Held{{Kind: HeldIdentifier, ID: "phone", Own: true, Live: true}}},
		{"a marked phone", func(v *identity.Visitor) {
			holdingAdds(v, holdingPhone("phone", "+15550100"))
			holdingMarks(v, "acme", HeldIdentifier, "phone")
		}, []Held{{Kind: HeldIdentifier, ID: "phone", TenantID: "acme", Live: true}}},
		{"a work address on a domain nobody verified, where only public mail is one's own", func(v *identity.Visitor) {
			v.Project.OwnAddresses = "public_mail"
			holdingAdds(v, holdingEmail("beta", "alice@beta.example"))
		}, []Held{{Kind: HeldIdentifier, ID: "beta", Live: true}}},
		{"a username", func(v *identity.Visitor) {
			holdingAdds(v, identity.Identifier{
				ID: "name", Kind: identity.KindUsername, Value: "alice", State: identity.IdentifierActive,
			})
		}, []Held{}},
		{"an address that only names a non-human identity", func(v *identity.Visitor) {
			name := holdingEmail("name", "reports@acme.example")
			name.Use = identity.ForName
			holdingAdds(v, name)
			holdingControls(v, "acme", "name", holdingNow-holdingDay)
		}, []Held{}},
		{"an unproved address", func(v *identity.Visitor) {
			holdingAdds(v, inState(identity.IdentifierUnproved))
		}, []Held{}},
		{"an offered one", func(v *identity.Visitor) {
			holdingAdds(v, inState(identity.IdentifierOffered))
		}, []Held{}},
		{"one that was taken back", func(v *identity.Visitor) {
			holdingAdds(v, inState(identity.IdentifierTakenBack))
		}, []Held{}},
		{"a suspended one", func(v *identity.Visitor) {
			holdingAdds(v, inState(identity.IdentifierSuspended))
		}, []Held{{Kind: HeldIdentifier, ID: "home", Own: true}}},
		{"an attached phone", func(v *identity.Visitor) {
			v.Attached = []identity.AttachedLogin{holdingAttached("phone", "acme", identity.KindPhone)}
		}, []Held{}},
		{"credentials first, then identifiers, each as read", func(v *identity.Visitor) {
			holdingAdds(v, holdingPhone("phone", "+15550100"), holdingEmail("home", "alice@example.com"))
			holdingHas(v, HeldPasskey, "key")
			holdingHas(v, HeldPassword, "")
		}, []Held{
			{Kind: HeldPasskey, ID: "key", Own: true, Live: true},
			{Kind: HeldPassword, Own: true, Live: true},
			{Kind: HeldIdentifier, ID: "phone", Own: true, Live: true},
			{Kind: HeldIdentifier, ID: "home", Own: true, Live: true},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingBare()
			c.change(&v)
			assert.Equal(t, c.want, Ways(v))
		})
	}
}

func TestOwnWaysCount(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		want   int
	}{
		{"none", func(*identity.Visitor) {}, 0},
		{"password and public address", func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingAdds(v, holdingEmail("home", "alice@example.com"))
		}, 2},
		{"two passkeys", func(v *identity.Visitor) {
			holdingHas(v, HeldPasskey, "key")
			holdingHas(v, HeldPasskey, "second-key")
		}, 2},
		{"only an authenticator and its recovery codes", func(v *identity.Visitor) {
			holdingHas(v, HeldAuthenticator, "")
			holdingHas(v, HeldRecoveryCodes, "")
		}, 0},
		{"a suspended public address", func(v *identity.Visitor) {
			holdingAdds(v, holdingSuspended(holdingEmail("home", "alice@example.com")))
		}, 1},
		{"a recovery address", func(v *identity.Visitor) {
			home := holdingEmail("home", "alice@example.com")
			home.Use = identity.ForRecovery
			holdingAdds(v, home)
		}, 1},
		{"an address the project does not take as anybody's own", func(v *identity.Visitor) {
			v.Project.OwnAddresses = "public_mail"
			holdingAdds(v, holdingEmail("beta", "alice@beta.example"))
		}, 0},
		{"a company's address and a marked password", func(v *identity.Visitor) {
			holdingAdds(v, holdingEmail("work", "alice@acme.example"))
			holdingControls(v, "acme", "work", holdingNow-holdingDay)
			holdingHas(v, HeldPassword, "")
			holdingMarks(v, "acme", HeldPassword, "")
		}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingBare()
			c.change(&v)
			assert.Equal(t, c.want, OwnWays(v))
		})
	}
}

func TestMarkedWaysCount(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		want   int
	}{
		{"none", func(v *identity.Visitor) {
			holdingHas(v, HeldPasskey, "key")
			holdingAdds(v, holdingEmail("home", "alice@example.com"))
		}, 0},
		{"a marked passkey and an address on its domain", func(v *identity.Visitor) {
			holdingHas(v, HeldPasskey, "key")
			holdingMarks(v, "acme", HeldPasskey, "key")
			holdingAdds(v, holdingEmail("work", "alice@acme.example"))
			holdingControls(v, "acme", "work", holdingNow-holdingDay)
		}, 2},
		{"two companies'", func(v *identity.Visitor) {
			holdingAdds(v, holdingEmail("work", "alice@acme.example"), holdingEmail("beta", "alice@beta.example"))
			holdingControls(v, "acme", "work", holdingNow-holdingDay)
			holdingControls(v, "beta", "beta", holdingNow-holdingDay)
		}, 2},
		{"a marked authenticator beside an own password", func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingHas(v, HeldAuthenticator, "")
			holdingMarks(v, "acme", HeldAuthenticator, "")
		}, 1},
		{"a mark on a passkey that is gone", func(v *identity.Visitor) {
			holdingMarks(v, "acme", HeldPasskey, "key")
		}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingBare()
			c.change(&v)
			assert.Equal(t, c.want, MarkedWays(v))
		})
	}
}

func TestHeldBy(t *testing.T) {
	t.Parallel()

	work := func(v *identity.Visitor) {
		holdingAdds(v, holdingEmail("work", "alice@acme.example"))
		holdingControls(v, "acme", "work", holdingNow-holdingDay)
	}
	beta := func(v *identity.Visitor) {
		holdingAdds(v, holdingEmail("beta", "alice@beta.example"))
	}
	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		want   string
	}{
		{"only its address", work, "acme"},
		{"its address and a marked passkey", func(v *identity.Visitor) {
			work(v)
			holdingHas(v, HeldPasskey, "key")
			holdingMarks(v, "acme", HeldPasskey, "key")
		}, "acme"},
		{"its address and an own passkey", func(v *identity.Visitor) {
			work(v)
			holdingHas(v, HeldPasskey, "key")
		}, ""},
		{"its address and an own authenticator, which opens nothing alone", func(v *identity.Visitor) {
			work(v)
			holdingHas(v, HeldAuthenticator, "")
		}, "acme"},
		{"its address and an authenticator another company marked", func(v *identity.Visitor) {
			work(v)
			holdingHas(v, HeldAuthenticator, "")
			holdingMarks(v, "beta", HeldAuthenticator, "")
		}, "acme"},
		{"addresses of two companies", func(v *identity.Visitor) {
			work(v)
			beta(v)
			holdingControls(v, "beta", "beta", holdingNow-holdingDay)
		}, ""},
		{"an unclaimed work address where only public mail is one's own", func(v *identity.Visitor) {
			v.Project.OwnAddresses = "public_mail"
			beta(v)
		}, ""},
		{"its address and an unclaimed work address, which opens nothing", func(v *identity.Visitor) {
			v.Project.OwnAddresses = "public_mail"
			work(v)
			beta(v)
		}, "acme"},
		{"its address and a suspended one of another company", func(v *identity.Visitor) {
			work(v)
			beta(v)
			holdingControls(v, "beta", "beta", holdingNow-holdingDay)
			v.Identifiers[1].State = identity.IdentifierSuspended
		}, "acme"},
		{"suspended addresses of two companies", func(v *identity.Visitor) {
			work(v)
			beta(v)
			holdingControls(v, "beta", "beta", holdingNow-holdingDay)
			v.Identifiers[0].State, v.Identifiers[1].State = identity.IdentifierSuspended, identity.IdentifierSuspended
		}, ""},
		{"no way at all", func(*identity.Visitor) {}, ""},
		{"a suspended address of its own beside the company's", func(v *identity.Visitor) {
			work(v)
			holdingAdds(v, holdingSuspended(holdingEmail("home", "alice@example.com")))
		}, ""},
		{"a suspended address of the company's only", func(v *identity.Visitor) {
			work(v)
			v.Identifiers[0].State = identity.IdentifierSuspended
		}, "acme"},
		{"a password the company made, typed with a name", func(v *identity.Visitor) {
			holdingAdds(v, identity.Identifier{
				ID: "name", Kind: identity.KindUsername, Value: "alice", State: identity.IdentifierActive,
			})
			holdingHas(v, HeldPassword, "")
			holdingMarks(v, "acme", HeldPassword, "")
		}, "acme"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingBare()
			c.change(&v)
			assert.Equal(t, c.want, HeldBy(v))
		})
	}
}

func TestControllerOf(t *testing.T) {
	t.Parallel()

	home := holdingEmail("home", "alice@example.com")
	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		want   string
	}{
		{"verified domain", func(v *identity.Visitor) {
			holdingControls(v, "acme", "home", holdingNow-holdingDay)
		}, "acme"},
		{"mark", func(v *identity.Visitor) { holdingMarks(v, "beta", HeldIdentifier, "home") }, "beta"},
		{"both of different companies, the domain wins", func(v *identity.Visitor) {
			holdingControls(v, "acme", "home", holdingNow-holdingDay)
			holdingMarks(v, "beta", HeldIdentifier, "home")
		}, "acme"},
		{"neither", func(v *identity.Visitor) {
			holdingControls(v, "acme", "work", holdingNow-holdingDay)
			holdingMarks(v, "beta", HeldPasskey, "home")
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingBare()
			c.change(&v)
			assert.Equal(t, c.want, controllerOf(v, home))
		})
	}
}

func TestOwnIdentifier(t *testing.T) {
	t.Parallel()

	public := holdingEmail("home", "alice@example.com")
	work := holdingEmail("beta", "alice@beta.example")
	phone := holdingPhone("phone", "+15550100")
	for _, c := range []struct {
		name       string
		own        string
		identifier identity.Identifier
		change     func(v *identity.Visitor)
		want       bool
	}{
		{"public address under any", "any", public, nil, true},
		{"work address under any", "any", work, nil, true},
		{"public address under public mail only", "public_mail", public, nil, true},
		{"work address under public mail only", "public_mail", work, nil, false},
		{
			"provider account naming a work address under public mail only", "public_mail",
			holdingAccountAt("google", identity.KindProvider, "google", "alice@beta.example"), nil, false,
		},
		{
			"provider account naming a work address under any", "any",
			holdingAccountAt("google", identity.KindProvider, "google", "alice@beta.example"), nil, true,
		},
		{
			"provider account with no address under public mail only", "public_mail",
			holdingAccountAt("x", identity.KindProvider, "x", ""), nil, true,
		},
		{"phone under public mail only", "public_mail", phone, nil, true},
		{"marked phone", "any", phone, func(v *identity.Visitor) {
			holdingMarks(v, "acme", HeldIdentifier, "phone")
		}, false},
		{"public address on a domain a company verified", "public_mail", public, func(v *identity.Visitor) {
			holdingControls(v, "acme", "home", holdingNow-holdingDay)
		}, false},
		{
			"an address on a domain the product gives companies names under", "any", holdingEmail("work", "alice@acme.mail.example"),
			func(v *identity.Visitor) { v.Project.MailDomains = []string{"mail.example"} }, false,
		},
		{
			"an address elsewhere while the product has such a domain", "any", holdingEmail("work", "alice@beta.example"),
			func(v *identity.Visitor) { v.Project.MailDomains = []string{"mail.example"} }, true,
		},
		{
			"a phone while the product has such a domain", "any", phone,
			func(v *identity.Visitor) { v.Project.MailDomains = []string{"mail.example"} }, true,
		},
		{
			"company sign-in whose connection is gone", "any",
			holdingAccountAt("sign-in", identity.KindCompany, "connection", "alice@beta.example"), nil, false,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingBare()
			v.Project.OwnAddresses = c.own
			v.PublicMail["home"] = true
			if c.change != nil {
				c.change(&v)
			}
			assert.Equal(t, c.want, ownIdentifier(v, c.identifier))
		})
	}
}

func TestMarkOf(t *testing.T) {
	t.Parallel()

	v := holdingBare()
	assert.Empty(t, markOf(v, HeldPassword, ""), "nothing marked")

	holdingMarks(&v, "acme", HeldPasskey, "first-key")
	holdingMarks(&v, "beta", HeldPasskey, "second-key")
	holdingMarks(&v, "acme", HeldPassword, "")
	assert.Equal(t, "beta", markOf(v, HeldPasskey, "second-key"), "a marked passkey among others")
	assert.Equal(t, "acme", markOf(v, HeldPassword, ""), "the password's one mark")
	assert.Empty(t, markOf(v, HeldIdentifier, "second-key"), "the same id under another kind")
	assert.Empty(t, markOf(v, HeldPasskey, "third-key"), "a passkey without a mark")
	assert.Empty(t, markOf(v, HeldAuthenticator, ""), "the password's mark is not the authenticator's")
}
