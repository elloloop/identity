package connection

import (
	"fmt"
	"net/url"
	"time"

	"github.com/crewjam/saml"

	"github.com/elloloop/identity/internal/identity"
)

// samlAsk is what a person is sent to a SAML provider with.
type samlAsk struct {
	RequestID  string
	EntityID   string
	ReturnTo   string
	RelayState string
	Hint       string
	NowMs      int64
}

// samlPage is the address of a SAML provider's page, with the request in it.
//
// The request asks for no form of name: what a provider calls a person is set there, and asking for a form it does not
// offer ends the sign-in. It is not signed, and it does not ask the person to type their password once more.
//
// The relay state is at most 80 bytes, which is all the protocol promises to carry.
func samlPage(p samlProvider, ask samlAsk) (string, error) {
	request := saml.AuthnRequest{
		ID:                          ask.RequestID,
		Version:                     "2.0",
		IssueInstant:                time.UnixMilli(ask.NowMs).UTC(),
		Destination:                 p.PageURL,
		Issuer:                      &saml.Issuer{Value: ask.EntityID},
		AssertionConsumerServiceURL: ask.ReturnTo,
		ProtocolBinding:             saml.HTTPPostBinding,
	}
	page, err := request.Redirect(ask.RelayState, &saml.ServiceProvider{LimitRelayStateLength: true})
	if err != nil {
		return "", fmt.Errorf("making a SAML request: %w", err)
	}
	if ask.Hint != "" {
		// Google and Microsoft read this, and others pass over it.
		page.RawQuery += "&login_hint=" + url.QueryEscape(ask.Hint)
	}
	return page.String(), nil
}

// newRequestID returns the id of one SAML request: "_" and 128 random bits, as an XML id may not begin with a digit.
func newRequestID() string { return "_" + identity.NewID() }
