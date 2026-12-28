package apps

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
)

// checkApart refuses a company's app whose answers would go to a page of the product itself. What happens there is the
// product's to say, and a page of its own may take what it is sent for the answer to a sign-in of its own.
func (s *Service) checkApart(ctx context.Context, tenantID string, r Registration) error {
	if tenantID == "" {
		return nil // An app of the product may be the product.
	}
	origin, err := s.d.Origins.Of(ctx)
	if err != nil {
		return fmt.Errorf("reading where the pages of the project are: %w", err)
	}
	own := readAddress(origin)
	if own == nil {
		return nil // The server was not told where they are.
	}
	named := map[string][]string{"redirect_uris": r.RedirectURIs, "post_logout_redirect_uris": r.PostLogoutRedirectURIs}
	if r.SAML != nil {
		named["saml.acs_urls"] = r.SAML.ACSURLs
	}
	for _, field := range slices.Sorted(maps.Keys(named)) {
		if slices.ContainsFunc(named[field], func(address string) bool { return servedBy(readAddress(address)) == servedBy(own) }) {
			return badSetting(field + ": an address of the product itself is not one of the app's")
		}
	}
	return nil
}

// servedBy is the host and the port of an address, the same for every way to write them, or empty where there is none.
func servedBy(u *url.URL) string {
	if u == nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return net.JoinHostPort(strings.TrimSuffix(strings.ToLower(u.Hostname()), "."), port)
}
