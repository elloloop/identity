package connection

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
)

// maxSubjectBytes is the longest id a provider may have for a person, as OpenID Connect sets it.
const maxSubjectBytes = 255

// longestPicture is how long the address of a picture may be.
const longestPicture = 2048

// amrKinds says of each method that RFC 8176 names what kind of thing it proves: something known, something held, or
// something somebody is. Two steps are two kinds.
var amrKinds = map[string]string{
	"pwd": "known", "pin": "known", "kba": "known",
	"otp": "held", "hwk": "held", "swk": "held", "sms": "held", "tel": "held", "sc": "held",
	"face": "are", "fpt": "are", "iris": "are", "retina": "are", "vbm": "are",
}

// twoStepClasses are the values of "acr" that say more than one factor was asked for, or one that cannot be phished:
// those of OpenID's policies for authentication, of its profile for phishing-resistant ones, of the research
// federations, of the United States' levels 2 and 3, and of the providers that publish one of their own.
var twoStepClasses = []string{
	"http://schemas.openid.net/pape/policies/2007/06/multi-factor",
	"http://schemas.openid.net/pape/policies/2007/06/multi-factor-physical",
	"http://schemas.openid.net/pape/policies/2007/06/phishing-resistant",
	"phr",
	"phrh",
	"https://refeds.org/profile/mfa",
	"http://idmanagement.gov/ns/assurance/aal/2",
	"http://idmanagement.gov/ns/assurance/aal/2?phishing_resistant=true",
	"http://idmanagement.gov/ns/assurance/aal/2?hspd12=true",
	"http://idmanagement.gov/ns/assurance/aal/3",
	"http://idmanagement.gov/ns/assurance/aal/3?hspd12=true",
	"urn:okta:loa:2fa:any",
}

// pageQuery is what a person is sent to an OpenID provider's page with.
func pageQuery(o OIDCSettings, ch challenge, redirectURI, state, hint string) url.Values {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {o.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid email profile"},
		"state":                 {state},
		"nonce":                 {ch.Nonce},
		"code_challenge":        {oauth.CodeChallengeS256(ch.Verifier)},
		"code_challenge_method": {"S256"},
	}
	if hint != "" {
		q.Set("login_hint", hint)
	}
	// Google then offers only the accounts of that organisation. readClaims is what holds an answer to it.
	if claim, _ := SharedIssuer(o.Issuer); claim == googleOrganisation {
		q.Set(googleOrganisation, o.MustMatch[googleOrganisation])
	}
	return q
}

// answerOIDC swaps the code that came back for the provider's signed answer, and reads it.
func (s *Service) answerOIDC(ctx context.Context, conn opened, ch challenge, code string) (said, error) {
	origin, err := s.deps.Origins.Of(ctx)
	if err != nil {
		return said{}, fmt.Errorf("reading at which address the project's pages are: %w", err)
	}
	o := *conn.settings.OIDC
	claims, err := s.deps.Issuers.Redeem(ctx, issuerToRead(o), o.ClientID, conn.secret, ch.Nonce, oauth.ExchangeParams{
		Code:         code,
		RedirectURI:  returnAddress(origin, conn.TenantID),
		CodeVerifier: ch.Verifier,
	})
	if err != nil {
		return said{}, s.failedAtOIDC(ctx, conn.SignInConnection, err, true)
	}
	return readClaims(o, claims)
}

// failedAtOIDC is oidcFault, which also notes a connection that is broken itself. A call that ended first says nothing of
// the provider: how long it may take is the caller's to choose. For unseen see broke.
func (s *Service) failedAtOIDC(ctx context.Context, conn identity.SignInConnection, err error, unseen bool) error {
	why, refused := oidcFault(err)
	if why != "" && ctx.Err() == nil {
		s.broke(ctx, conn, why, unseen)
	}
	return refused
}

// oidcFault turns what went wrong at an OpenID provider into what the caller is told, and says why the connection is
// broken where it is that and not this one answer. Only a provider that turned down this server's own credentials
// counts at once: nobody outside can cause that by sending a made-up code.
func oidcFault(err error) (why string, refused error) {
	switch {
	case errors.Is(err, context.Canceled):
		// The caller hung up, which says nothing of the provider.
		return "", fmt.Errorf("asking a company's provider: %w", err)
	case errors.Is(err, oauth.ErrClientRefused):
		return whyCredentials, refuseBroken()
	case errors.Is(err, oauth.ErrUnreachable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, netguard.ErrBlocked):
		return whyUnreachable, refuseBroken()
	case errors.Is(err, oauth.ErrExpired):
		return "", identity.Refuse(connect.CodeUnauthenticated, refusal.ConnectionAnswerExpired,
			"The answer from the company's page is too old. Begin again.")
	case errors.Is(err, oauth.ErrCodeExchangeFailed), errors.Is(err, oauth.ErrIdentityVerification):
		return "", refuseOIDCAnswer()
	default:
		return "", fmt.Errorf("asking a company's provider: %w", err)
	}
}

// refuseBroken is the refusal where a connection itself does not work. It says the same whatever the cause: that is
// for the company's owners and admins.
func refuseBroken() error {
	return identity.Refuse(connect.CodeUnavailable, refusal.ConnectionBroken,
		"The company's sign-in does not work just now. Its admins can find out why.")
}

// refuseOIDCAnswer is the refusal of an answer that is not one of the provider's to this attempt.
func refuseOIDCAnswer() error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid,
		"The answer from the company's page could not be used. Begin again.")
}

// readClaims reads what a verified answer says of the person, after it was found to come from the organisation the
// company tied the connection to.
func readClaims(o OIDCSettings, claims map[string]any) (said, error) {
	if !matches(o.MustMatch, claims) {
		return said{}, identity.Refuse(connect.CodePermissionDenied, refusal.ConnectionOtherOrganisation,
			"You came back with an account of another organisation. Use the one your company gave you.")
	}
	subject := claimText(claims, "sub")
	if subject == "" || len(subject) > maxSubjectBytes {
		return said{}, refuseOIDCAnswer()
	}
	address := claimText(claims, cmp.Or(o.AddressClaim, "email"))
	if address == "" || saidUnverified(claims["email_verified"]) {
		return said{}, refuseAddress()
	}
	p := said{
		Issuer: issuerToRead(o), Subject: subject, Address: address, TwoSteps: oidcTwoSteps(claims),
		Profile: profileOf(claimText(claims, "name"), claimText(claims, "given_name"), claimText(claims, "family_name")),
	}
	picture := claimText(claims, "picture")
	if len(picture) <= longestPicture && netguard.ValidateHTTPSURL(picture, "picture") == nil {
		p.Profile.PictureURL = picture
	}
	return p, nil
}

// claimText is a claim that is a text, and empty for any other and for one that is not there.
func claimText(claims map[string]any, name string) string {
	text, _ := claims[name].(string)
	return text
}

// saidUnverified says whether a provider says it did not check an address. Some send that as a text. Saying nothing is
// not that: the company verified the domain, and some providers never send it.
func saidUnverified(claim any) bool {
	switch verified := claim.(type) {
	case bool:
		return !verified
	case string:
		return strings.EqualFold(verified, "false")
	default:
		return false
	}
}

// matches says whether an answer carries every claim the connection asks for, with exactly the value it asks.
func matches(must map[string]string, claims map[string]any) bool {
	for name, value := range must {
		if given, isText := claims[name].(string); !isText || given != value {
			return false
		}
	}
	return true
}

// oidcTwoSteps says whether a provider says it asked for two steps. Where it says nothing, or something unknown, it was
// one, and the door asks for another.
func oidcTwoSteps(claims map[string]any) bool {
	if slices.Contains(twoStepClasses, claimText(claims, "acr")) {
		return true
	}
	methods, _ := claims["amr"].([]any)
	kinds := map[string]bool{}
	for _, m := range methods {
		method, _ := m.(string)
		if method == "mfa" {
			return true
		}
		if kind, known := amrKinds[method]; known {
			kinds[kind] = true
		}
	}
	return len(kinds) > 1
}
