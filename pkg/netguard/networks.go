package netguard

import "net/netip"

// Allowing returns a policy that permits networks too, beside everything p permits. Each is held to the rules of
// ParseCIDRs, so none of them switches the guard off. p itself stays as it is, and may be nil.
func (p *Policy) Allowing(networks []netip.Prefix) (*Policy, error) {
	next := &Policy{}
	if p != nil {
		next = NewPolicy(p.allow, p.nat64)
	}
	for _, network := range networks {
		allow, err := ParseCIDRs(network.String())
		if err != nil {
			return nil, err
		}
		next.allow = append(next.allow, allow...)
	}
	return next, nil
}
