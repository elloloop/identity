package door

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestRuleForAddress(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		here bool
		ways []string
		want []string
	}{
		{"a mailbox somewhere else", false, []string{identity.WayEmailCode, identity.WayCompany}, []string{identity.WayEmailCode, identity.WayCompany}},
		{"a mailbox somewhere else, and a rule that says nothing", false, nil, nil},
		{"a code and the company's sign-in", true, []string{identity.WayEmailCode, identity.WayCompany}, []string{identity.WayCompany}},
		{"a provider and a code", true, []string{identity.WayProvider, identity.WayEmailCode}, []string{identity.WayProvider}},
		{"a code alone", true, []string{identity.WayEmailCode}, []string{identity.WayCompany}},
		{"a rule that says nothing, which would take a code", true, nil, []string{identity.WayCompany}},
		{"a rule without a code", true, []string{identity.WayProvider}, []string{identity.WayProvider}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			given := identity.TenantRule{
				TenantID: "acme", AddressWays: c.ways, AddressProviders: []string{"google"}, GuestsElsewhere: identity.GuestsElsewhereNamed, Version: 3,
			}
			before := append([]string(nil), c.ways...)
			rule := RuleForAddress(given, c.here)
			assert.Equal(t, c.want, rule.AddressWays)
			assert.Equal(t, before, c.ways, "a rule is read by many: the one given stays as it was")

			rule.AddressWays = given.AddressWays
			assert.Equal(t, given, rule, "nothing else of the rule changes")
		})
	}
}

func TestOfProduct(t *testing.T) {
	t.Parallel()

	listed := []string{"mail.example", "post.example"}
	for domain, want := range map[string]bool{
		"mail.example": true, "acme.mail.example": true, "a.b.mail.example": true, "beta.post.example": true,
		"example": false, "webmail.example": false, "mail.example.org": false, "acme.example": false, "": false,
	} {
		assert.Equal(t, want, OfProduct(listed, domain), domain)
	}
	assert.False(t, OfProduct(nil, "acme.mail.example"), "a project that lists nothing keeps nothing")
}

// Attack 1: a mail to an address whose mailbox opens with this login is read by whoever holds the login, so it is no
// proof of the address, also one that was made before the mark.
func TestACodeToAMailboxThatOpensWithThisLoginProvesNothing(t *testing.T) {
	t.Parallel()

	code := identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: "work", ProvedAtMs: holdingNow - holdingMinute}
	v := holdingAlice()
	p, ok := standingOf(v, code)
	require.True(t, ok)
	require.True(t, provedAsAsked(v, p), "a code to a mailbox somewhere else proves it")

	v.MailboxesHere = map[string]bool{"work": true}
	assert.False(t, provedAsAsked(v, p), "not once the mailbox opens with this login")
	options := emailOptions(v, v.Identifiers[0])
	for _, o := range options {
		assert.NotEqual(t, identity.WayEmailCode, o.Way, "no page offers a code there")
	}
}
