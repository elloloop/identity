package jwt

import "fmt"

// What the subject of an access token is, worked out from its claims by [Claims.Subject].
const (
	SubjectHuman     = "person"
	SubjectChild     = "child"
	SubjectNonHuman  = "non_human"
	SubjectAnonymous = "anonymous"
)

// What the session behind a token opens, the "opens" claim.
const (
	// OpensAccount: the person's own space, and every tenant whose door their proofs open.
	OpensAccount = "account"
	// OpensTenants: only tenants. A service that serves what is the person's own refuses it.
	OpensTenants = "tenants"
)

// PurposePickTenant is the purpose of a token that names no tenant while its session opens only tenants. It lists them,
// so one can be picked, and opens nothing else.
const PurposePickTenant = "pick_tenant"

// The two words of the "kind" claim.
const (
	kindHuman    = "human"
	kindNonHuman = "non_human"
)

// Subject says what the subject of the token is: a person, a child whose account a guardian manages, a non-human
// identity, or an account without a name yet. On the wire that is three claims, "kind", "anonymous" and "child", as a
// verifier refuses a kind it does not know. ok is false for claims that say two things at once, or a kind nobody
// knows, and such a token authenticates nobody. A token without a kind is from before kinds, and a human's.
func (c Claims) Subject() (subject string, ok bool) {
	switch c.Kind {
	case kindNonHuman:
		if c.Anonymous || c.Child {
			return "", false
		}
		return SubjectNonHuman, true
	case kindHuman, "":
		switch {
		case c.Anonymous && c.Child:
			return "", false
		case c.Child:
			return SubjectChild, true
		case c.Anonymous:
			return SubjectAnonymous, true
		default:
			return SubjectHuman, true
		}
	default:
		return "", false
	}
}

// ServesOwn says whether a service may serve what is the subject's own for this token, whatever tenant it names.
// Every service that checks tokens asks it, or does the same with its own copy of the claims.
//
// A token past a tenant's rule repairs that rule and nothing else, and a ticket opens nothing. Every other token says
// what it opens, so one that says nothing, or a word nobody knows, serves nothing of the subject's own. One from
// before the claim is renewed within minutes, so a service that starts to ask this goes out after the server that
// writes it.
func (c Claims) ServesOwn() bool {
	return !c.BreakGlass && c.Purpose == "" && c.Opens == OpensAccount
}

// VerifyRequestToken verifies the bearer token of a request, as [VerifyAccessToken] does, and gives back a token to
// pick a tenant as well: the caller reads Purpose, and lets such a token do what it is for. A ticket of any other
// purpose is refused with [ErrTokenPurpose]. The tenant a token names is not compared, as a request may be for any.
func VerifyRequestToken(tokenStr string, kp KeyProvider, expectedAudience string, requireAudience bool) (*Claims, error) {
	claims, err := verifyToken(tokenStr, kp, "", expectedAudience, requireAudience)
	if err != nil {
		return nil, err
	}
	if claims.Purpose != "" && claims.Purpose != PurposePickTenant {
		return nil, fmt.Errorf("%w: purpose=%q", ErrTokenPurpose, claims.Purpose)
	}
	return claims, nil
}
