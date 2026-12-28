package door

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestAttachedStands(t *testing.T) {
	t.Parallel()

	codes := []string{identity.WayEmailCode, identity.WayPhoneCode}
	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		ways   []string
		id     string
		want   bool
	}{
		{"a phone, allowed", nil, codes, "phone", true},
		{"an address, allowed", nil, codes, "address", true},
		{"phones turned off", func(v *identity.Visitor) { v.Rule.AttachedPhonesAllowed = false }, codes, "phone", false},
		{"phones turned off leaves an address", func(v *identity.Visitor) {
			v.Rule.AttachedPhonesAllowed = false
		}, codes, "address", true},
		{"addresses turned off", func(v *identity.Visitor) {
			v.Rule.AttachedAddressesAllowed = false
		}, codes, "address", false},
		{"attached at another company", func(v *identity.Visitor) {
			v.Attached[0].TenantID = "beta"
		}, codes, "phone", false},
		{"no company's door", func(v *identity.Visitor) {
			v.Membership = identity.TenantMembership{}
		}, codes, "phone", false},
		{"phone codes not taken", nil, []string{identity.WayEmailCode}, "phone", false},
		{"mailed codes not taken", nil, []string{identity.WayPhoneCode}, "address", false},
		{"no way taken", nil, []string{}, "phone", false},
		{"unused until the edge", func(v *identity.Visitor) {
			v.Attached[0].LastUsedAtMs = holdingNow - 90*holdingDay
		}, codes, "phone", false},
		{"one millisecond before the edge", func(v *identity.Visitor) {
			v.Attached[0].LastUsedAtMs = holdingNow - 90*holdingDay + 1
		}, codes, "phone", true},
		{"an address on a domain verified since", func(v *identity.Visitor) {
			holdingControls(v, "beta", "address", holdingNow-holdingMinute)
		}, codes, "address", false},
		{"an address on a domain this company verified since", func(v *identity.Visitor) {
			holdingControls(v, "acme", "address", holdingNow-holdingMinute)
		}, codes, "address", false},
		{"an address elsewhere where only public mail is a person's own", func(v *identity.Visitor) {
			v.Project.OwnAddresses = ownPublicMail
		}, codes, "address", false},
		{"public mail where only that is a person's own", func(v *identity.Visitor) {
			v.Project.OwnAddresses, v.PublicMail["address"] = ownPublicMail, true
		}, codes, "address", true},
		{"a phone where only public mail is a person's own", func(v *identity.Visitor) {
			v.Project.OwnAddresses = ownPublicMail
		}, codes, "phone", true},
		{"an address on a domain the product gives companies", func(v *identity.Visitor) {
			v.Project.MailDomains = []string{"home.example"}
		}, codes, "address", false},
		{"an address under a domain the product gives companies names under", func(v *identity.Visitor) {
			v.Attached[1].Value, v.Project.MailDomains = "alice@acme.mail.example", []string{"mail.example"}
		}, codes, "address", false},
		{"a kind that is never attached", func(v *identity.Visitor) {
			v.Attached[0].Kind = identity.KindUsername
		}, codes, "phone", false},
		{"unknown id", nil, codes, "work", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			v.Rule.AttachedPhonesAllowed, v.Rule.AttachedAddressesAllowed = true, true
			v.Attached = []identity.AttachedLogin{
				holdingAttached("phone", "acme", identity.KindPhone),
				holdingAttached("address", "acme", identity.KindEmail),
			}
			v.Attached[1].Value = "alice@home.example"
			if c.change != nil {
				c.change(&v)
			}
			assert.Equal(t, c.want, attachedStands(v, identity.DoorRule{Ways: c.ways}, c.id))
		})
	}
}

func TestAttachedAmong(t *testing.T) {
	t.Parallel()

	all := []identity.AttachedLogin{
		holdingAttached("", "acme", identity.KindPhone),
		holdingAttached("phone", "acme", identity.KindPhone),
		holdingAttached("address", "acme", identity.KindEmail),
	}
	found := attachedAmong(all, "address")
	require.NotNil(t, found)
	assert.Equal(t, identity.KindEmail, found.Kind)
	assert.Nil(t, attachedAmong(all, "work"))
	assert.Nil(t, attachedAmong(all, ""), "no id names nothing, also where a row has none")
}
