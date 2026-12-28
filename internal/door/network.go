package door

import (
	"encoding/json"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// Anywhere returns a visitor whose rule takes calls from every network, for a question that is not about where somebody
// is, such as whether an app they opened earlier may stay open. The visitor given is not changed.
func Anywhere(v identity.Visitor) identity.Visitor {
	v.Rule.Members = withoutNetworks(v.Rule.Members)
	v.Rule.Guests = withoutNetworks(v.Rule.Guests)
	v.Rule.Ours = withoutNetworks(v.Rule.Ours)
	v.Rule.Children = withoutNetworks(v.Rule.Children)
	v.Rule.Groups = EachGroup(v.Rule.Groups, withoutNetworks)
	v.Rule.NonHuman = withoutNetworks(v.Rule.NonHuman)
	return v
}

// withoutNetworks takes the networks out of a rule and leaves every other field as it was written. A rule that does not
// read, and one whose networks do not, is returned as it is, so that whoever reads it next still finds it broken.
func withoutNetworks(raw json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return raw
	}
	named := len(fields)
	maps.DeleteFunc(fields, func(name string, value json.RawMessage) bool {
		var networks []string
		return strings.EqualFold(name, "networks") && json.Unmarshal(value, &networks) == nil && len(networks) > 0
	})
	if len(fields) == named {
		return raw
	}
	rest, err := json.Marshal(fields)
	if err != nil {
		return raw
	}
	return rest
}

// NetworkTaken says whether a call from one network address may enter where only these networks are taken. No networks
// take every address. An IPv4 address inside IPv6 is the IPv4 one.
//
// An address nobody can read is taken nowhere, and a network nobody can read takes nobody: the rule's own writer
// refuses such a network before it is kept.
func NetworkTaken(networks []string, from string) bool {
	if len(networks) == 0 {
		return true
	}
	address, err := netip.ParseAddr(from)
	if err != nil {
		return false
	}
	address = address.Unmap()
	return slices.ContainsFunc(networks, func(network string) bool {
		taken, err := readNetwork(network)
		return err == nil && taken.Contains(address)
	})
}

// readNetwork reads a network. One without a mask is that one address.
func readNetwork(network string) (netip.Prefix, error) {
	if strings.Contains(network, "/") {
		return netip.ParsePrefix(network)
	}
	address, err := netip.ParseAddr(network)
	if err != nil {
		return netip.Prefix{}, err
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}
