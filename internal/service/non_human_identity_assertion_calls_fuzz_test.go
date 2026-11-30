package service

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/elloloop/identity/pkg/jwt"
)

// FuzzNonHumanIdentityAssertionCalls drives sign-in, renewal and rotation
// with what the fuzzer makes of an assertion's header and claims, signed by
// a key the identity holds (or sent as it is). Each request of the three
// calls carries one string, the assertion, so this is everything decoding
// can hand the service. Properties: no call panics; every refusal is one of
// the refusals the calls declare, never an internal error; and what is
// accepted is an assertion the verifier accepts for that identity, of the
// call's type and shape, which changes nothing of any other identity.
//
// The header and claims may name {kid}, {sub}, {aud}, {iat} and {exp}; each
// run replaces them with its own key id, identity, audience and times.
func FuzzNonHumanIdentityAssertionCalls(f *testing.F) {
	const header = `{"alg":"ES256","kid":"{kid}","typ":"non-human-identity-assertion+jwt"}`
	const rotation = `{"alg":"ES256","kid":"{kid}","typ":"non-human-identity-rotation+jwt"}`
	const claims = `{"iss":"{sub}","sub":"{sub}","aud":"{aud}","iat":{iat},"exp":{exp},"jti":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`
	for call := range uint8(3) {
		f.Add(header, claims, call, true)
	}
	f.Add(header, strings.Replace(claims, `}`, `,"sid":"no-such-session"}`, 1), uint8(1), true)
	f.Add(header, strings.Replace(claims, `}`, `,"tenant":"no-such-tenant"}`, 1), uint8(0), true)
	f.Add(rotation, strings.Replace(claims, `}`, `,"new_key":{"name":"n","alg":"EdDSA","public_key":"MCowBQYDK2VwAyEAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}`, 1), uint8(2), true)
	f.Add(header, strings.Replace(claims, `"{sub}","sub"`, `"other","sub"`, 1), uint8(0), true)
	f.Add("", "", uint8(0), false)

	f.Fuzz(func(t *testing.T, rawHeader, rawClaims string, call uint8, resign bool) {
		fx := newNHIFixture(t)
		k := newNHIKey(t, false)
		fx.enroll(t, k)
		before, err := fx.repo.ListNonHumanIdentityKeys(fx.ctx, fx.identity.ID)
		if err != nil {
			t.Fatal(err)
		}
		bystander := seedNonHumanIdentity(fx.repo, fx.owner.ID)

		fill := strings.NewReplacer(
			"{kid}", k.id, "{sub}", fx.identity.ID,
			"{aud}", jwt.NonHumanIdentityAudience(nhiTestIssuer, nhiTestProject),
			"{iat}", strconv.FormatInt(fx.now.Unix(), 10), "{exp}", strconv.FormatInt(fx.now.Add(30*time.Second).Unix(), 10),
		)
		compact := rawHeader
		if resign {
			input := base64.RawURLEncoding.EncodeToString([]byte(fill.Replace(rawHeader))) + "." + base64.RawURLEncoding.EncodeToString([]byte(fill.Replace(rawClaims)))
			compact = input + "." + base64.RawURLEncoding.EncodeToString(fuzzSign(t, k, input))
		}

		typ := jwt.NonHumanIdentityAssertionType
		var callErr error
		switch call % 3 {
		case 0:
			token, err := fx.svc.SignInNonHumanIdentity(fx.ctx, compact, "203.0.113.5", "fuzz")
			callErr = err
			if err == nil && (token == nil || token.Session == nil || token.Session.IdentityID != fx.identity.ID) {
				t.Fatalf("sign-in accepted without a session of the identity: %+v", token)
			}
		case 1:
			token, err := fx.svc.RenewNonHumanIdentitySession(fx.ctx, compact, "203.0.113.5", "fuzz")
			callErr = err
			if err == nil && (token == nil || token.Session == nil || token.Session.IdentityID != fx.identity.ID) {
				t.Fatalf("renewal accepted without a session of the identity: %+v", token)
			}
		case 2:
			typ = jwt.NonHumanIdentityRotationType
			rotated, err := fx.svc.RotateNonHumanIdentityKey(fx.ctx, compact, "203.0.113.5", "fuzz")
			callErr = err
			if err == nil && (rotated == nil || rotated.Next.IdentityID != fx.identity.ID) {
				t.Fatalf("rotation accepted for someone else: %+v", rotated)
			}
		}

		if callErr != nil {
			if !declaredAssertionCallRefusal(callErr) {
				t.Fatalf("an undeclared refusal: %v (%q)", callErr, compact)
			}
			after, err := fx.repo.ListNonHumanIdentityKeys(fx.ctx, fx.identity.ID)
			if err != nil || len(after) != len(before) {
				t.Fatalf("a refused call changed the identity's keys: %d -> %d, %v", len(before), len(after), err)
			}
		} else if _, err := jwt.VerifyNonHumanIdentityAssertion(compact, typ, jwt.NonHumanIdentityAudience(nhiTestIssuer, nhiTestProject), k.der, k.alg); err != nil {
			t.Fatalf("the service accepted what the verifier refuses: %v (%q)", err, compact)
		}
		keys, err := fx.repo.ListNonHumanIdentityKeys(fx.ctx, bystander.ID)
		if err != nil || len(keys) != 0 {
			t.Fatalf("a call by one identity gave another keys: %d, %v", len(keys), err)
		}
	})
}

// declaredAssertionCallRefusal reports whether err is a refusal the three
// calls declare: one for every assertion cause, the rate limit, and the
// rotation's own limits, input and conflicts.
func declaredAssertionCallRefusal(err error) bool {
	for _, declared := range []error{
		ErrNonHumanIdentityAssertionRefused, ErrNonHumanIdentityRateLimited,
		ErrNonHumanIdentitySelfRotationOff, ErrNonHumanIdentityRotatedRecently,
		ErrNonHumanIdentityKeyLimit, ErrAlreadyExists, ErrInvalidArgument,
	} {
		if errors.Is(err, declared) {
			return true
		}
	}
	return false
}

func fuzzSign(t *testing.T, k *nhiKey, input string) []byte {
	t.Helper()
	switch signer := k.signer.(type) {
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, signer, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	case ed25519.PrivateKey:
		return ed25519.Sign(signer, []byte(input))
	}
	t.Fatalf("unsupported key %T", k.signer)
	return nil
}
