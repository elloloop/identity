package door

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestAnywhere(t *testing.T) {
	t.Parallel()

	raw := func(text string) json.RawMessage { return json.RawMessage(text) }
	for _, c := range []struct {
		name       string
		rule, want identity.TenantRule
	}{
		{
			name: "networks for members only",
			rule: identity.TenantRule{
				Members: raw(`{"two_steps":true,"networks":["192.0.2.0/24"]}`), Guests: raw(`{"ways":["passkey"]}`),
			},
			want: identity.TenantRule{Members: raw(`{"two_steps":true}`), Guests: raw(`{"ways":["passkey"]}`)},
		},
		{
			name: "networks for children",
			rule: identity.TenantRule{Members: raw(`{}`), Children: raw(`{"networks":["192.0.2.0/24"]}`)},
			want: identity.TenantRule{Members: raw(`{}`), Children: raw(`{}`)},
		},
		{
			name: "networks for guests, for our own addresses and for non-human identities",
			rule: identity.TenantRule{
				Guests:   raw(`{"networks":["192.0.2.0/24"]}`),
				Ours:     raw(`{"networks":["2001:db8::/32","192.0.2.1"]}`),
				NonHuman: raw(`{"may_add":"admins","networks":["192.0.2.0/24"]}`),
			},
			want: identity.TenantRule{Guests: raw(`{}`), Ours: raw(`{}`), NonHuman: raw(`{"may_add":"admins"}`)},
		},
		{
			name: "networks for one of the groups",
			rule: identity.TenantRule{Groups: raw(`[{"group_id":"nurses","rule":{"ways":["passkey"]}},{"group_id":"doctors","rule":{"networks":["192.0.2.0/24"]}}]`)},
			want: identity.TenantRule{Groups: raw(`[{"group_id":"nurses","rule":{"ways":["passkey"]}},{"group_id":"doctors","rule":{}}]`)},
		},
		{
			name: "none named",
			rule: identity.TenantRule{Members: raw(`{ "networks": [] }`), Guests: raw(``), Ours: nil},
			want: identity.TenantRule{Members: raw(`{ "networks": [] }`), Guests: raw(``), Ours: nil},
		},
		{
			name: "a rule that does not read",
			rule: identity.TenantRule{Members: raw(`{"networks":["192.0.2.0/24"]`), Guests: raw(`{"networks":"here"}`)},
			want: identity.TenantRule{Members: raw(`{"networks":["192.0.2.0/24"]`), Guests: raw(`{"networks":"here"}`)},
		},
		{
			name: "a field nobody knows stays",
			rule: identity.TenantRule{Members: raw(`{"networks":["192.0.2.0/24"],"weekdays":["monday"]}`)},
			want: identity.TenantRule{Members: raw(`{"weekdays":["monday"]}`)},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, Anywhere(identity.Visitor{Rule: c.rule}).Rule)
		})
	}

	t.Run("the visitor given keeps its networks", func(t *testing.T) {
		t.Parallel()
		const rule = `{"networks":["192.0.2.0/24"]}`
		v := stepsAlice(stepsRule(rule), stepsHas(HeldPassword, ""), stepsProved(identity.WayPassword, "", 0))
		assert.Empty(t, stepsMissing(New().Company(Anywhere(v))))
		assert.Equal(t, rule, string(v.Rule.Members))
		assert.Equal(t, OtherNetwork, Closed(v))
	})
}

func TestNetworkTaken(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name     string
		networks []string
		from     string
		want     bool
	}{
		{"no networks", nil, "198.51.100.7", true},
		{"no networks and no address known", nil, "", true},
		{"inside the only one", []string{"192.0.2.0/24"}, "192.0.2.7", true},
		{"inside the second", []string{"192.0.2.0/24", "198.51.100.0/25"}, "198.51.100.7", true},
		{"outside both", []string{"192.0.2.0/24", "198.51.100.0/25"}, "198.51.100.200", false},
		{"IPv4 in IPv6", []string{"192.0.2.0/24"}, "::ffff:192.0.2.7", true},
		{"an IPv6 range", []string{"2001:db8:1::/48"}, "2001:db8:1::7", true},
		{"outside an IPv6 range", []string{"2001:db8:1::/48"}, "2001:db8:2::7", false},
		{"one address with no mask", []string{"192.0.2.7"}, "192.0.2.7", true},
		{"the address beside it", []string{"192.0.2.7"}, "192.0.2.8", false},
		{"one IPv6 address with no mask", []string{"2001:db8::7"}, "2001:db8::7", true},
		{"no address known", []string{"0.0.0.0/0", "::/0"}, "", false},
		{"an address that is no address", []string{"0.0.0.0/0"}, "somewhere", false},
		{"a network that is no network", []string{"192.0.2.0/99", "office"}, "192.0.2.7", false},
		{"one that is no network beside one that is", []string{"office", "192.0.2.0/24"}, "192.0.2.7", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, NetworkTaken(c.networks, c.from))
		})
	}
}
