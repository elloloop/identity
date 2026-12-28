package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// parseVerifiedIDToken is the shared id_token verification CORE: it verifies
// the compact JWS against the provider's JWKS cache (restricting the signature
// to algs and reading the keys again for a new one), then parses the resulting
// payload into a jwt.Token WITHOUT re-validating any standard claim. The
// provider-specific rules — issuer (Google's dual form, Microsoft's tid-derived
// issuer, the generic exact match), audience/azp, expiry strictness, and the
// claim struct decoded from the returned payload — are enforced by the caller,
// which owns those differences. Returning both the signature-verified payload
// (for the caller's json.Unmarshal) and the parsed token keeps that ownership
// clean.
//
// Every error is ErrIdentityVerification, so callers can map any failure to one
// safe Unauthenticated response. Beside it, a provider whose keys cannot be read
// is ErrUnreachable: that says nothing of the token.
func parseVerifiedIDToken(ctx context.Context, cache *jwksCache, raw string, algs ...jwa.SignatureAlgorithm) ([]byte, jwt.Token, error) {
	payload, _, err := signedPayload(ctx, cache, raw, algs...)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrIdentityVerification, err)
	}
	tok, err := readClaims(payload)
	if err != nil {
		return nil, nil, err
	}
	return payload, tok, nil
}

// readClaims parses the claims of a token whose signature was verified. Why it could not is left out, as it would repeat
// what is in them.
func readClaims(payload []byte) (jwt.Token, error) {
	tok, err := jwt.Parse(payload, jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("%w: the token's claims cannot be read", ErrIdentityVerification)
	}
	return tok, nil
}

// decodeClaims reads the claims of a token whose signature was verified into claims. As in readClaims, why it could not
// is left out.
func decodeClaims(payload []byte, claims any) error {
	if err := json.Unmarshal(payload, claims); err != nil {
		return fmt.Errorf("%w: a claim is not of the kind it should be", ErrIdentityVerification)
	}
	return nil
}

// checkAudience enforces the OIDC rule that the id_token's `aud` contains our
// client_id — i.e. the token was issued for THIS relying party. Defined once
// here so the exact-match providers (Google/Microsoft/Apple, and the generic
// OIDC provider before it layers its multi-audience azp check on top) can never
// diverge. The native verifier deliberately does NOT use this: it matches `aud`
// against a per-request audience SET, a different rule.
func checkAudience(tok jwt.Token, clientID string) error {
	if !containsString(tok.Audience(), clientID) {
		return fmt.Errorf("%w: bad aud", ErrIdentityVerification)
	}
	return nil
}

// containsString reports whether needle is an exact element of haystack. Shared
// by the audience check and the native verifier's issuer allow-list.
func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

// This file is the single home for the security-sensitive ID-token
// verification rules shared by every provider (the hosted Exchangers —
// Google/Apple/Microsoft/generic OIDC — and the native mobile-SDK
// verifier). Each rule is defined ONCE here so a change (e.g. clock-skew
// tolerance, key-rotation handling, alg pinning) applies uniformly.

// Why a token is not signed as it must be. None of them, and nothing beside them in an error, repeats a part of the
// token: whoever sends one writes what is in it, and errors are logged.
var (
	errKeyNotFound = errors.New("the token names a key that is not among the provider's")
	errNoSignedJWS = errors.New("it is not a signed token")
	errAlgRefused  = errors.New("the token is signed in a way that is not taken")
	errSignature   = errors.New("the token's signature is not by the provider's key")
)

// verifyJWS verifies the signature on a compact JWS using the
// provided JWK set, restricting the accepted signature algorithm to one of
// allowedAlgs. Pinning the algorithm prevents alg-substitution attacks (e.g.
// forging an HS256 token using the public key as the secret). Returns the
// decoded payload bytes on success, and the key that signed them.
func verifyJWS(raw string, set jwk.Set, allowedAlgs ...jwa.SignatureAlgorithm) ([]byte, jwk.Key, error) {
	msg, err := jws.Parse([]byte(raw), jws.WithCompact())
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, nil, errNoSignedJWS
	}
	hdr := msg.Signatures()[0].ProtectedHeaders()
	alg := hdr.Algorithm()
	if !slices.Contains(allowedAlgs, alg) {
		return nil, nil, errAlgRefused
	}
	key, found := set.LookupKeyID(hdr.KeyID())
	if hdr.KeyID() == "" {
		// Only a provider with a single key may leave its id out (OpenID Connect Core, 10.1).
		key, found = set.Key(0)
	}
	if !found {
		return nil, nil, errKeyNotFound
	}
	verified, err := jws.Verify([]byte(raw), jws.WithKey(alg, key))
	if err != nil {
		return nil, nil, errSignature
	}
	return verified, key, nil
}

// signedPayload returns what is in a compact JWS that one of a provider's keys
// signed with one of algs, and that key. A key that is not among those kept may be a new one,
// so they are read again for it. It is the single definition of the "fetch
// keys, verify signature, retry on rotation" rule used by every ID-token
// verifier. Keys that cannot be read are ErrUnreachable; no other error is.
func signedPayload(ctx context.Context, cache *jwksCache, raw string, algs ...jwa.SignatureAlgorithm) ([]byte, jwk.Key, error) {
	set, err := cache.Get(ctx)
	if err != nil {
		return nil, nil, unreadableKeys(err)
	}
	payload, key, err := verifyJWS(raw, set, algs...)
	if !errors.Is(err, errKeyNotFound) {
		return payload, key, err
	}
	if set, err = cache.again(ctx); err != nil {
		return nil, nil, unreadableKeys(err)
	}
	return verifyJWS(raw, set, algs...)
}

// unreadableKeys is the error where the keys of a provider cannot be read.
func unreadableKeys(err error) error {
	return fmt.Errorf("%w: its keys cannot be read: %w", ErrUnreachable, err)
}

// checkTokenTimes enforces exp (not in the past) and iat (not in the future,
// allowing 2 minutes of clock skew) against now. A zero exp or iat is
// tolerated — a provider that treats either as REQUIRED must check its
// presence separately before calling this. Errors wrap ErrIdentityVerification, and ErrExpired where the time is over.
func checkTokenTimes(tok jwt.Token, now time.Time) error {
	if exp := tok.Expiration(); !exp.IsZero() && now.After(exp) {
		return fmt.Errorf("%w: %w", ErrIdentityVerification, ErrExpired)
	}
	if iat := tok.IssuedAt(); !iat.IsZero() && iat.After(now.Add(2*time.Minute)) {
		return fmt.Errorf("%w: iat in the future", ErrIdentityVerification)
	}
	return nil
}

// claimIsTrue collapses a polymorphic boolean JSON claim — emitted by some
// providers as a real bool and by others as the string "true"/"false" — to a
// Go bool. Microsoft is the worst offender (email_verified and xms_edov both
// arrive either way depending on the flow); Apple's email_verified is the same
// shape. Every provider path normalizes such a claim through this one helper so
// the bool-vs-string handling can never diverge between them.
func claimIsTrue(v interface{}) bool {
	switch ev := v.(type) {
	case bool:
		return ev
	case string:
		return ev == "true"
	default:
		return false
	}
}
