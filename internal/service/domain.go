package service

import (
	"context"
	"fmt"
	"strings"
)

// DomainService implements the redesign's tenant domain-verification RPCs:
// a tenant admin registers an email domain, publishes the verification
// challenge, then proves ownership — which claims the (until-then latent)
// tenant and makes the verifier its owner.
//
// It is project-scoped governance: every operation resolves the caller's
// Project from the request context and rejects when none is present. It is
// available only on the postgres control-plane driver; memory
// deployments construct no DomainService and the handler returns
// Unimplemented.

// DNSResolver looks up DNS TXT records. It is the single I/O boundary of
// VerifyDomain, injected so callers (and tests) can supply the lookup
// implementation instead of always hitting real DNS. *net.Resolver
// satisfies it; the embedding API (identityserver.Options.DNSResolver)
// threads a custom one through for full-stack tests against a real DB.
type DNSResolver interface {
	LookupTXT(ctx context.Context, host string) ([]string, error)
}

// txtOwnershipChallenge returns the TXT record name and value a host must
// publish to prove ownership, under the given verification prefix. The name is
// the host itself; the value is deterministic per (scope, host), so no
// per-host token is stored. scope is whoever the proof is for: the project for
// a custom auth domain (authDomainTXTChallenge in admin_api.go), the project
// and tenant for an email domain (dnsTXTChallenge) — the same proof shape,
// differing by prefix and scope.
func txtOwnershipChallenge(prefix, scope, host string) (name, value string) {
	digest := sha256Hex(scope + ":" + strings.ToLower(host))
	return host, prefix + digest
}

// normalizeHostname lower-cases, trims, and strips a trailing dot from a host,
// rejecting blanks and anything with whitespace, a scheme, an '@', or no dot at
// all — the shape a real fully-qualified hostname/domain must take. label names
// the value in error messages ("domain" / "hostname").
func normalizeHostname(label, host string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return "", fmt.Errorf("%w: missing %s", ErrInvalidArgument, label)
	}
	if strings.ContainsAny(h, " \t/@:") || !strings.Contains(h, ".") {
		return "", fmt.Errorf("%w: invalid %s %q", ErrInvalidArgument, label, host)
	}
	return h, nil
}
