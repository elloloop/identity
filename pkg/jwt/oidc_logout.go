package jwt

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	jwtoken "github.com/lestrrat-go/jwx/v2/jwt"
)

// OIDCLogoutTicketType exclusively identifies a browser logout confirmation.
const OIDCLogoutTicketType = "oidc-logout+jwt"

// OIDCLogoutAudience belongs to the confirmation endpoint. Registered clients use an oidc_ ID.
const OIDCLogoutAudience = "urn:identity:oidc:logout-confirmation"

// OIDCLogoutSigner is needed only by the optional OpenID Connect provider.
type OIDCLogoutSigner interface {
	SignOIDCLogoutTicket(context.Context, OIDCLogoutTicket) (string, error)
}

// OIDCLogoutTicket binds one client's logout to a project, account and session,
// and to the one browser that was shown the confirmation: Browser is the
// digest of a secret only that browser holds. The account and client
// identifiers are private fields of the logout protocol.
type OIDCLogoutTicket struct {
	Endpoint, ClientID, UserID, SessionID, Browser string
	IssuedAt, ExpiresAt                            time.Time
}

// ClaimsMap is the wire representation shared by the file and KMS signers.
func (t OIDCLogoutTicket) ClaimsMap() map[string]any {
	return map[string]any{
		"iss": t.Endpoint, "aud": []string{OIDCLogoutAudience},
		"client_id": t.ClientID, "logout_user": t.UserID, "logout_session": t.SessionID,
		"logout_browser": t.Browser, "iat": t.IssuedAt.Unix(), "exp": t.ExpiresAt.Unix(),
	}
}

// VerifyOIDCLogoutTicket returns the account and session for the signed,
// unexpired confirmation of clientID that browser, the digest of the secret
// the posting browser holds, was issued to. The browser is compared in
// constant time.
func VerifyOIDCLogoutTicket(raw string, keys KeyProvider, endpoint, clientID, browser string) (string, string, error) {
	key, err := verificationKey([]byte(raw), keys, OIDCLogoutTicketType)
	if err != nil {
		return "", "", err
	}
	t, err := jwtoken.Parse([]byte(raw), jwtoken.WithKey(jwa.RS256, key), jwtoken.WithValidate(true), jwtoken.WithClock(clockOf(keys)),
		jwtoken.WithIssuer(endpoint), jwtoken.WithAudience(OIDCLogoutAudience), jwtoken.WithRequiredClaim(jwtoken.ExpirationKey))
	if err != nil {
		return "", "", err
	}
	client, _ := t.Get("client_id")
	subject, _ := t.Get("logout_user")
	session, _ := t.Get("logout_session")
	bound, _ := t.Get("logout_browser")
	clientValue, _ := client.(string)
	userID, _ := subject.(string)
	sessionID, _ := session.(string)
	boundBrowser, _ := bound.(string)
	if clientValue == "" || clientValue != clientID || userID == "" || sessionID == "" || len(t.Audience()) != 1 ||
		browser == "" || subtle.ConstantTimeCompare([]byte(boundBrowser), []byte(browser)) != 1 {
		return "", "", errors.New("invalid logout confirmation")
	}
	return userID, sessionID, nil
}
