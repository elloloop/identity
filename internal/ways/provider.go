package ways

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/oauth"
)

// provider proves an account at a sign-in provider, and the address the provider names where it may speak for it. The
// person goes to the provider's page and comes back with a code, or the provider's own kit in a phone app gives the
// app a token.
type provider struct{ s *Service }

func (provider) Way() string { return identity.WayProvider }

// providerChallenge is what an attempt keeps for a provider's answer. RedirectURI is empty for a kit in a phone app.
// Verifier is the half of the code's check that never leaves the server. OwnNonce is identity.Start.OwnNonce: nil where
// the number in a kit's token is this service's, of which the attempt has the digest.
type providerChallenge struct {
	Provider    string  `json:"provider"`
	RedirectURI string  `json:"redirect_uri,omitempty"`
	Verifier    string  `json:"verifier,omitempty"`
	OwnNonce    *string `json:"own_nonce,omitempty"`
}

// Ask makes the address of the provider's page, or what the provider's kit must put in its token.
func (w provider) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	p := providerKey(st.Provider)
	if st.RedirectURI == "" {
		return w.s.askKit(ctx, a, p, st.OwnNonce)
	}
	return w.s.askPage(ctx, a, p, st)
}

// askPage makes the address of the provider's page. The state in it belongs to this one proof, so an answer that
// somebody else began is refused, and the code that comes back is of use only together with the kept verifier.
//
// A page of this server is on no project's list, so for that one the project is not asked.
func (s *Service) askPage(ctx context.Context, a identity.ProofAttempt, p string, st identity.Start) (identity.Asked, error) {
	redirectURI := st.RedirectURI
	if !st.OwnPage {
		allowed, err := s.Returns.Allows(ctx, redirectURI)
		if err != nil {
			return identity.Asked{}, fmt.Errorf("reading where the project lets a sign-in come back to: %w", err)
		}
		if !allowed {
			return identity.Asked{}, identity.Refuse(connect.CodeInvalidArgument, refusal.ReturnNotAllowed,
				"The address to come back to is not one of this product's.")
		}
	}
	exchanger, offered := s.Providers.ExchangerFor(ctx, p, redirectURI)
	page, hasPage := exchanger.(oauth.Authorizer)
	if !offered || !hasPage {
		return identity.Asked{}, notOffered()
	}

	state, err := oauth.GenerateState()
	if err != nil {
		return identity.Asked{}, fmt.Errorf("making the state of a sign-in: %w", err)
	}
	verifier, err := oauth.GenerateCodeVerifier()
	if err != nil {
		return identity.Asked{}, fmt.Errorf("making the verifier of a sign-in: %w", err)
	}
	address, err := page.AuthorizationURL(s.Providers.WithPrompt(ctx, p), redirectURI, state, oauth.CodeChallengeS256(verifier))
	if err != nil {
		return identity.Asked{}, s.providerFault(ctx, p, err)
	}

	digest := sha256.Sum256([]byte(state))
	a.SecretSHA256 = digest[:]
	a.Challenge, err = keep(providerChallenge{Provider: p, RedirectURI: redirectURI, Verifier: verifier})
	if err != nil {
		return identity.Asked{}, fmt.Errorf("keeping what a provider's answer must match: %w", err)
	}
	return identity.Asked{Attempt: a, RedirectURL: address}, nil
}

// askKit makes the number a provider's kit puts in its token, so that a token made for anything else is refused. Every
// provider with a kit takes one. The app gives its kit the SHA-256 of the number, in small hex.
//
// An app that calls the older sign-in made the number by itself, or none: own is identity.Start.OwnNonce.
func (s *Service) askKit(ctx context.Context, a identity.ProofAttempt, p string, own *string) (identity.Asked, error) {
	if _, err := s.kitOf(ctx, p); err != nil {
		return identity.Asked{}, err
	}

	var nonce string
	if own == nil {
		made, err := newSecret()
		if err != nil {
			return identity.Asked{}, err
		}
		digest := sha256.Sum256([]byte(made))
		nonce, a.SecretSHA256 = made, digest[:]
	}
	challenge, err := keep(providerChallenge{Provider: p, OwnNonce: own})
	if err != nil {
		return identity.Asked{}, fmt.Errorf("keeping what a provider's answer must match: %w", err)
	}
	a.Challenge = challenge
	return identity.Asked{Attempt: a, NativeNonce: nonce}, nil
}

// Check reads the provider's answer.
func (w provider) Check(ctx context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	ch, err := kept[providerChallenge](a)
	if err != nil {
		return identity.Proven{}, err
	}
	if ch.Provider == "" {
		return identity.Proven{}, refuse(refusal.ProviderAnswerInvalid)
	}
	if ch.RedirectURI == "" {
		return w.checkToken(ctx, a, ch, answer.IDToken)
	}

	// A code with another proof's state is somebody else's sign-in, so it does not even go to the provider.
	back := answer.Redirect
	if back == nil || back.Code == "" || !ofState(a.SecretSHA256, back.State) {
		return identity.Proven{}, refuse(refusal.ProviderAnswerInvalid)
	}
	return w.s.Redeem(ctx, ch.Provider, oauth.ExchangeParams{
		Code: back.Code,
		// The one of the start: a provider insists on it.
		RedirectURI:      ch.RedirectURI,
		CodeVerifier:     ch.Verifier,
		AppleUserPayload: back.AppleUserJSON,
	})
}

// checkToken reads the token of a kit, which carries the number the attempt has the digest of, or the one its app made.
func (w provider) checkToken(ctx context.Context, a identity.ProofAttempt, ch providerChallenge, token string) (identity.Proven, error) {
	set := oauth.NativeVerifyParams{Provider: ch.Provider, IDToken: token}
	if ch.OwnNonce != nil {
		set.RawNonce = *ch.OwnNonce
	} else {
		set.NonceSHA256 = hex.EncodeToString(a.SecretSHA256)
	}
	// An attempt that names neither would let a token through that no proof asked for.
	if token == "" || (ch.OwnNonce == nil && set.NonceSHA256 == "") {
		return identity.Proven{}, refuse(refusal.ProviderAnswerInvalid)
	}
	return w.s.RedeemToken(ctx, set)
}

// ofState says whether a state is the one a digest was made of, in a time that does not depend on how much of it is
// right.
func ofState(kept []byte, state string) bool {
	digest := sha256.Sum256([]byte(state))
	return state != "" && subtle.ConstantTimeCompare(digest[:], kept) == 1
}

// Redeem swaps a provider's code for what it proves. Whoever calls it has checked before that the answer belongs to the
// person who sent it. It writes nothing. The older calls, which keep their state in a signed token, use it too.
func (s *Service) Redeem(ctx context.Context, p string, params oauth.ExchangeParams) (identity.Proven, error) {
	p = providerKey(p)
	exchanger, offered := s.Providers.ExchangerFor(ctx, p, params.RedirectURI)
	if !offered {
		return identity.Proven{}, notOffered()
	}
	// An address the provider does not vouch for proves nothing, and is no reason to refuse somebody whose account
	// there is known.
	params.AllowUnverifiedEmail = true
	id, err := exchanger.Exchange(ctx, params)
	if err != nil {
		return identity.Proven{}, s.providerFault(ctx, p, err)
	}
	return s.provenBy(ctx, p, *id)
}

// notOffered is the refusal of a provider the project has no client at, or none for what was asked.
func notOffered() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProviderNotOffered, "This product has no sign-in with that provider.")
}

// providerKey is the name a provider is known by here: lower case, without spaces around it.
func providerKey(name string) string { return strings.ToLower(strings.TrimSpace(name)) }
