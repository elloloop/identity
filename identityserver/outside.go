package identityserver

import (
	"crypto/x509"
	"net/netip"

	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
)

// Outside says how the server reaches what is not part of it. The zero value is the world as it is: public addresses
// alone, the machine's certificates, the machine's names, and the providers' own addresses.
//
// A host that keeps a mirror of a provider, or a company's sign-in on a private network, says so here. What a project
// or a company writes in its settings never changes any of it.
type Outside struct {
	// Networks are private networks this server may call all the same.
	Networks []netip.Prefix
	// Roots signs the certificates it trusts, in place of the machine's.
	Roots *x509.CertPool
	// Resolver answers names, in place of the machine's. What it answers is checked like any other address.
	Resolver netguard.Resolver
	// Providers says where Google and the others are.
	Providers oauth.Endpoints
}
