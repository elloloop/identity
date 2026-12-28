package connect

import (
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// ─── Non-human identities: keys, sign-in and controls ──────────────────────
//
// SignInNonHumanIdentity, RenewNonHumanIdentitySession and
// RotateNonHumanIdentityKey are the only calls of this surface that carry no
// Bearer token: each is authenticated by the assertion in its body alone,
// and any token the request carries is ignored. Every other call takes its
// caller from the verified token, never from the body.

// bearerTokenType is the token_type a sign-in and a renewal return.
const bearerTokenType = "Bearer"

// keyAlgorithmsFromProto maps a key's algorithm on the wire to the stored
// one; anything else maps to "", which the service refuses.
var keyAlgorithmsFromProto = map[identitypb.KeyAlgorithm]string{
	identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256: service.NonHumanIdentityKeyES256,
	identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519:    service.NonHumanIdentityKeyEdDSA,
}

func keyAlgorithmToProto(stored string) identitypb.KeyAlgorithm {
	for wire, s := range keyAlgorithmsFromProto {
		if s == stored {
			return wire
		}
	}
	return identitypb.KeyAlgorithm_KEY_ALGORITHM_UNSPECIFIED
}
