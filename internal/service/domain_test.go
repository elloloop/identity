package service

import "context"

// fakeDNSResolver returns a fixed TXT record set (or error) per host.
// onLookup, when set, runs during the lookup, standing in for a write that
// lands while the check is in flight.
type fakeDNSResolver struct {
	records  map[string][]string
	err      error
	onLookup func()
}

func (f *fakeDNSResolver) LookupTXT(_ context.Context, host string) ([]string, error) {
	if f.onLookup != nil {
		f.onLookup()
	}
	if f.err != nil {
		return nil, f.err
	}
	return f.records[host], nil
}

var _ DNSResolver = (*fakeDNSResolver)(nil)
