package older

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Leaving is a browser about to go to a provider. ProofID comes back from the app as the state token, and State from
// the provider.
type Leaving struct {
	URL       string
	State     string
	ProofID   string
	ExpiresIn int64
}

// Back is what a provider sent back, with what the app kept since it left. ProofID is the state token.
type Back struct {
	Provider      string
	RedirectURI   string
	ProofID       string
	State         string
	Code          string
	AppleUserJSON string
}

// nativeProviders is the providers whose own kit gives an app on a phone a token to sign in with.
var nativeProviders = map[string]bool{"google": true, "apple": true, "microsoft": true}

// pkceVerifier is the shape RFC 7636 gives a code verifier.
var pkceVerifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// BeginProvider makes the address of a provider's sign-in page.
//
// The tenant of an older request named one Microsoft directory. It is not taken here: which directories may sign in is
// the project's setting, and an app that typed one could never widen it.
func (s *Service) BeginProvider(ctx context.Context, provider, redirectURI string) (Leaving, error) {
	const call = "BeginOAuthLogin"
	provider, redirectURI = providerName(provider), strings.TrimSpace(redirectURI)
	if provider == "" {
		return Leaving{}, unfit("provider is required")
	}
	if redirectURI == "" {
		return Leaving{}, unfit("redirect uri is required")
	}
	asked, err := s.begin(ctx, call, identity.Start{
		Use: identity.ProofSignIn, Way: identity.WayProvider, Provider: provider, RedirectURI: redirectURI,
	})
	if err != nil {
		return Leaving{}, inOldWords(call, err)
	}
	// An app that is signed in may be about to link the account there, which only the session that left can do.
	if sid := identity.CallerOf(ctx).SID; sid != "" {
		if err := s.Proofs.BegunIn(ctx, asked.Attempt.ID, sid); err != nil {
			return Leaving{}, fmt.Errorf("keeping which session went to a provider: %w", err)
		}
	}
	state, err := stateOf(asked.RedirectURL)
	if err != nil {
		return Leaving{}, err
	}
	return Leaving{
		URL:       asked.RedirectURL,
		State:     state,
		ProofID:   asked.Attempt.ID,
		ExpiresIn: (asked.Attempt.ExpiresAtMs - s.now()) / time.Second.Milliseconds(),
	}, nil
}

// providerName is the name a proof keeps a provider under: lower case, without spaces around it.
func providerName(typed string) string { return strings.ToLower(strings.TrimSpace(typed)) }

// stateOf reads the state out of the address of a provider's page, as the older answer has it in a field of its own.
//
// The address opens a sign-in for whoever has it, so no error says it, and the one of the parser is left out as it does.
func stateOf(address string) (string, error) {
	page, err := url.Parse(address)
	if err != nil {
		return "", errors.New("the address of a provider's page does not parse")
	}
	query, err := url.ParseQuery(page.RawQuery)
	if err != nil {
		return "", errors.New("the query of a provider's page does not parse")
	}
	states := query["state"]
	if len(states) != 1 || states[0] == "" {
		return "", fmt.Errorf("the address of a provider's page has %d states and needs one", len(states))
	}
	return states[0], nil
}

// Provider signs in with what a provider sent back.
//
// Without a state token the app made the state by itself and began no proof here, and nothing says whose sign-in the
// code finishes. So it is refused.
func (s *Service) Provider(ctx context.Context, b Back) (Signed, error) {
	const call = "OAuthLogin"
	if err := b.complete(); err != nil {
		return Signed{}, inOldWords(call, err)
	}
	f, err := s.back(ctx, b, nil)
	return s.signed(ctx, call, f, err)
}

// complete refuses an answer of a provider that came without a field it needs.
func (b Back) complete() error {
	switch {
	case strings.TrimSpace(b.Provider) == "":
		return unfit("provider is required")
	case b.Code == "":
		return unfit("code is required")
	case strings.TrimSpace(b.RedirectURI) == "":
		return unfit("redirect uri is required")
	case b.ProofID == "":
		return stateInvalid()
	}
	return nil
}

// stateInvalid is the refusal of a provider's answer that belongs to no sign-in begun here.
func stateInvalid() error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.OAuthStateInvalid, saySignIn)
}

// back finishes the proof a provider's answer belongs to. to is set where the caller's call takes the proof over, and
// then the caller's session must have begun it: whoever got hold of the answer of somebody else, or gave them their own,
// would otherwise put an account at the provider where it does not belong.
//
// The address to come back to and the code verifier are the proof's own, so what the app sends of them is not read: a
// provider refuses a code that was made for another address. The state is compared where the proof is finished.
func (s *Service) back(ctx context.Context, b Back, to *Adopted) (Finished, error) {
	nowMs := s.now()
	a, err := s.Proofs.Open(ctx, b.ProofID, nowMs)
	if err != nil {
		return Finished{}, fmt.Errorf("finding the proof of a provider's answer: %w", err)
	}
	if a == nil || a.Way != identity.WayProvider {
		return Finished{}, stateInvalid()
	}
	if a.Source != providerName(b.Provider) {
		return Finished{}, identity.Refuse(connect.CodeUnauthenticated, refusal.OAuthProviderMismatch, saySignIn)
	}
	if to != nil {
		if a.SID == "" || a.SID != to.SID {
			return Finished{}, identity.Refuse(connect.CodeUnauthenticated, refusal.ProofOfAnotherSession, sayBeginAgain)
		}
		taken, err := s.Proofs.Adopt(ctx, a.ID, *to, nowMs)
		if err != nil {
			return Finished{}, fmt.Errorf("taking over the proof of a provider's answer: %w", err)
		}
		if !taken {
			return Finished{}, stateInvalid()
		}
	}
	return s.Proving.FinishProof(ctx, Finish{ProofID: a.ID, Answer: identity.Answer{Redirect: &identity.Redirect{
		Code: b.Code, State: b.State, AppleUserJSON: b.AppleUserJSON,
	}}})
}

// Native signs in with the token an app on a phone got from the provider itself, without a browser.
func (s *Service) Native(ctx context.Context, provider, idToken, nonce string) (Signed, error) {
	const call = "NativeOAuthLogin"
	provider = providerName(provider)
	if !nativeProviders[provider] {
		return Signed{}, unfit("this provider gives an app no token to sign in with")
	}
	if strings.TrimSpace(idToken) == "" {
		return Signed{}, unfit("id_token is required")
	}
	asked, err := s.begin(ctx, call, identity.Start{
		Use: identity.ProofSignIn, Way: identity.WayProvider, Provider: provider, OwnNonce: &nonce,
	})
	if err != nil {
		return Signed{}, inOldWords(call, err)
	}
	f, err := s.Proving.FinishProof(ctx, Finish{ProofID: asked.Attempt.ID, Answer: identity.Answer{IDToken: idToken}})
	return s.signed(ctx, call, f, err)
}

// Redeem signs in with the one-time code of the hosted page. A wrong verifier uses nothing up. The right one uses the code
// up, whatever comes of it: a code comes in the address of a page, where others may read it, so the same code sent again
// is refused at once.
func (s *Service) Redeem(ctx context.Context, code, verifier string) (Signed, error) {
	const call = "RedeemOAuthCode"
	if verifier != "" && !pkceVerifier.MatchString(verifier) {
		return Signed{}, unfit("code_verifier must be 43 to 128 letters, digits, hyphens, periods, underscores or tildes")
	}
	proofID, answer, err := s.Hosted.Redeem(ctx, code, verifier)
	if err != nil {
		return Signed{}, inOldWords(call, err)
	}
	f, err := s.Proving.FinishProof(ctx, Finish{ProofID: proofID, Answer: identity.Answer{Redirect: &answer}, Once: true})
	return s.signed(ctx, call, f, err)
}
