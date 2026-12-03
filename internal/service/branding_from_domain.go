package service

import (
	"context"
	"fmt"
	"net/mail"
	"slices"
	"strings"
)

// AuthDomainLister reads a project's auth domains. *pgrepo.ProjectStore
// satisfies it.
type AuthDomainLister interface {
	ListAuthDomains(ctx context.Context, projectID string) ([]*AdminProjectAuthDomain, error)
}

// checkNewEmailFromDomains refuses a branding.email_from, on the project or on
// one of its products, that next names and current does not, unless it is a
// bare address on a domain projectID has verified: an auth domain whose
// ownership was proven, or a subdomain of one. Anything else would let a
// project send mail as an address it has not shown it controls, over whatever
// account the server sends with.
//
// An address already stored is kept whatever rule it was written under, so a
// config read and written back never fails on it, and a stored config that no
// longer parses holds none, so every address written to repair it is checked.
func checkNewEmailFromDomains(ctx context.Context, domains AuthDomainLister, projectID, current, next string) error {
	stored := configEmailFroms(current)
	var added []string
	for _, from := range sortedEmailFroms(configEmailFroms(next)) {
		if !stored[from] {
			added = append(added, from)
		}
	}
	if len(added) == 0 {
		return nil
	}
	verified, err := verifiedAuthDomains(ctx, domains, projectID)
	if err != nil {
		return err
	}
	for _, from := range added {
		if err := checkEmailFromDomain(from, verified); err != nil {
			return err
		}
	}
	return nil
}

// configEmailFroms is the set of branding.email_from values of a project's
// config: the project's and each product's. Config that does not parse holds
// none.
func configEmailFroms(configJSON string) map[string]bool {
	cfg, err := ParseProjectConfig(configJSON)
	if err != nil {
		return nil
	}
	froms := map[string]bool{}
	if cfg.Branding.EmailFrom != "" {
		froms[cfg.Branding.EmailFrom] = true
	}
	for _, product := range cfg.Products {
		if product.Branding.EmailFrom != "" {
			froms[product.Branding.EmailFrom] = true
		}
	}
	return froms
}

func sortedEmailFroms(froms map[string]bool) []string {
	sorted := make([]string, 0, len(froms))
	for from := range froms {
		sorted = append(sorted, from)
	}
	slices.Sort(sorted)
	return sorted
}

// verifiedAuthDomains lists the hostnames of projectID's auth domains whose
// ownership has been verified, lower-cased.
func verifiedAuthDomains(ctx context.Context, domains AuthDomainLister, projectID string) ([]string, error) {
	all, err := domains.ListAuthDomains(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("listing the project's auth domains: %w", err)
	}
	var verified []string
	for _, domain := range all {
		if domain.VerifiedAtMs > 0 {
			verified = append(verified, strings.ToLower(domain.Hostname))
		}
	}
	return verified, nil
}

// checkEmailFromDomain accepts from when it is a bare address whose domain is
// one of verified or a subdomain of one.
func checkEmailFromDomain(from string, verified []string) error {
	address, err := mail.ParseAddress(from)
	if err != nil || address.Address != from {
		return fmt.Errorf("%w: branding.email_from %q must be a bare email address", ErrInvalidArgument, from)
	}
	_, domain, _ := strings.Cut(address.Address, "@")
	domain = strings.ToLower(domain)
	for _, ok := range verified {
		if domain == ok || strings.HasSuffix(domain, "."+ok) {
			return nil
		}
	}
	return fmt.Errorf("%w: branding.email_from %q is on a domain the project has not verified; add and verify it as an auth domain first",
		ErrInvalidArgument, from)
}
