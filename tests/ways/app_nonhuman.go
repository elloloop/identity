//go:build e2e || load

package ways

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/jwt"
)

// assertionLasts is how long what a non-human identity signs in with is good.
const assertionLasts = 30 * time.Second

// nonHuman makes a non-human identity and its first key, as whoever by is. of is the company whose own it is, and nil
// for one of the caller's.
func (p *Product) nonHuman(by Client, of *Company, name string) *NonHuman {
	p.w.T.Helper()
	n := &NonHuman{w: p.w, Company: of, Name: name, Network: p.w.newNetwork(), product: p, enters: of}
	made := Do(p.w, by.CreateNonHumanIdentity, &pb.CreateNonHumanIdentityRequest{
		Name: name, TenantId: idOf(of), ClientRequestId: randomHex(16),
	})
	n.ID = made.GetNonHumanIdentity().GetId()
	if n.ID == "" {
		p.w.T.Fatalf("%s was made and has no id", name)
	}
	n.Client = identityv1connect.NewIdentityServiceClient(
		&http.Client{Transport: p.w.transport(nil)}, "https://"+p.Host, connect.WithInterceptors(n.bearer()),
	)
	n.AddKey(by)
	return n
}

// idOf is the id of a company, and empty for none.
func idOf(c *Company) string {
	if c == nil {
		return ""
	}
	return c.ID
}

// bearer sends the newest token with every call, from the network it has when the call is made.
func (n *NonHuman) bearer() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, r connect.AnyRequest) (connect.AnyResponse, error) {
			r.Header().Set("X-Forwarded-For", n.Network)
			if n.Access != "" {
				r.Header().Set("Authorization", "Bearer "+n.Access)
			}
			return next(ctx, r)
		}
	}
}

// AddKey gives it one more key, as whoever by is, for as long as the rule allows. It signs in with that one from now on.
func (n *NonHuman) AddKey(by Client) *pb.NonHumanIdentityKey {
	n.w.T.Helper()
	key, asks := n.newKey()
	return n.keeps(key, Do(n.w, by.AddNonHumanIdentityKey, asks).GetKey())
}

// newKey makes a pair of keys, and what is sent to have the public one taken.
func (n *NonHuman) newKey() (*ecdsa.PrivateKey, *pb.AddNonHumanIdentityKeyRequest) {
	n.w.T.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		n.w.T.Fatalf("making a key for %s: %v", n.Name, err)
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		n.w.T.Fatalf("writing the public key of %s: %v", n.Name, err)
	}
	return key, &pb.AddNonHumanIdentityKeyRequest{
		NonHumanIdentityId: n.ID, Name: "Key " + randomHex(4), Algorithm: pb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256, PublicKey: public,
	}
}

// keeps takes a key that the service took.
func (n *NonHuman) keeps(key *ecdsa.PrivateKey, taken *pb.NonHumanIdentityKey) *pb.NonHumanIdentityKey {
	n.w.T.Helper()
	if taken.GetKeyId() == "" || taken.GetNonHumanIdentityId() != n.ID {
		n.w.T.Fatalf("a key was added to %s, and the answer is of another: %s", n.Name, inWords(taken))
	}
	n.keys = append(n.keys, &nonHumanKey{ID: taken.GetKeyId(), key: key})
	return taken
}

// SignInTo proves the newest key at a company's door, or for its own space where c is nil, and keeps the token. The token
// says that no person holds it, and has no address.
func (n *NonHuman) SignInTo(c *Company) identity.Claims {
	n.w.T.Helper()
	token, refused := n.enter(n.asserts(c))
	if refused != nil {
		n.w.T.Fatalf("%s cannot sign in: %v, %s (%s)", n.Name, refused.Code, refused.Says, refused.Reason)
	}
	n.Access = token
	claims := n.product.Reads(token)
	if claims.Kind != identity.ClaimNonHuman || claims.Tenant != idOf(c) || claims.Email != "" || claims.Opens != jwt.OpensAccount {
		n.w.T.Errorf("%s signed in to %q, and its token says: %s", n.Name, idOf(c), inWords(claims))
	}
	return claims
}

// TryTo is SignInTo for one that may be refused. It returns the refusal, or nil, and keeps no token. It may be used on
// any goroutine.
func (n *NonHuman) TryTo(c *Company) *Refusal { return n.shows(n.asserts(c)) }

// shows sends an assertion, and returns why it was refused, or nil.
func (n *NonHuman) shows(assertion string) *Refusal {
	_, refused := n.enter(assertion)
	return refused
}

// enter trades an assertion for a token, from the network it stands in. No token it had before goes with the call.
func (n *NonHuman) enter(assertion string) (string, *Refusal) {
	service := n.w.client(n.product.Host, oneHeader("X-Forwarded-For", n.Network))
	entered, refused := Try(n.w, service.SignInNonHumanIdentity, &pb.SignInNonHumanIdentityRequest{Assertion: assertion})
	if refused != nil {
		return "", refused
	}
	token := entered.GetToken().GetAccessToken()
	n.w.secret("the token of a non-human identity", token)
	return token, nil
}

// asserts signs that it wants into a company, or into its own space where c is nil, with its newest key.
func (n *NonHuman) asserts(c *Company) string {
	id, err := jwt.NewNonHumanIdentityJTI()
	if err != nil {
		n.w.T.Errorf("making the id of an assertion: %v", err)
		return ""
	}
	now, newest := n.w.Clock.Now(), n.keys[len(n.keys)-1]
	signed, err := jwt.SignNonHumanIdentityAssertion(&jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: newest.ID, Issuer: n.ID, Subject: n.ID,
		Audience: jwt.NonHumanIdentityAudience(issuerURL, n.product.ID),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(assertionLasts).Unix(), JWTID: id, Tenant: idOf(c),
	}, newest.key)
	if err != nil {
		n.w.T.Errorf("signing what %s signs in with: %v", n.Name, err)
		return ""
	}
	n.w.secret("what a non-human identity signed in with", signed)
	return signed
}
