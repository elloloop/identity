package grantweb

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// assertionType is what a client says a word is that it signed itself (RFC 7523).
const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// credentials reads how a client shows who it is: by nothing but its name, by a secret in the header or in the form, or by
// a word it signed. It says whether any proof was sent, as an answer to a wrong one names the way to try again.
func credentials(r *http.Request) (c grant.Credentials, proof bool, err error) {
	name, secret, inHeader, err := basic(r)
	if err != nil {
		return grant.Credentials{}, true, proofWrong("The Authorization header cannot be read.")
	}
	c = grant.Credentials{
		ClientID: r.Form.Get("client_id"), Secret: r.Form.Get("client_secret"), Assertion: r.Form.Get("client_assertion"),
		Network: identity.CallerOf(r.Context()).Network,
	}
	inForm, kind := c.Secret != "", r.Form.Get("client_assertion_type")
	signed := c.Assertion != "" || kind != ""
	proof = inHeader || inForm || signed
	switch {
	case inHeader && inForm, inHeader && signed, inForm && signed:
		return grant.Credentials{}, proof, proofWrong("Show who the program is in one way, not in two.")
	case inHeader && c.ClientID != "" && c.ClientID != name:
		return grant.Credentials{}, proof, proofWrong("The client_id is not the one in the Authorization header.")
	case signed && (c.Assertion == "" || kind != assertionType):
		return grant.Credentials{}, proof, proofWrong("Send client_assertion and its client_assertion_type together, as RFC 7523 names them.")
	case inHeader:
		c.ClientID, c.Secret = name, secret
	}
	return c, proof, nil
}

// proofWrong refuses a program that does not show who it is.
func proofWrong(say string) *identity.Refusal {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.ProgramProofWrong, say)
}

// errHeader is an Authorization header of this kind with no name and secret in it. It says nothing of what was there.
var errHeader = errors.New("the Authorization header has no name and secret in it")

// basic reads a name and a secret from the header. Both were written as a form writes them before they were put together
// (RFC 6749, 2.3.1), so a client id that is an address has its "%3A" back as ":".
func basic(r *http.Request) (name, secret string, sent bool, err error) {
	if scheme, _, _ := strings.Cut(r.Header.Get("Authorization"), " "); !strings.EqualFold(scheme, "Basic") {
		return "", "", false, nil
	}
	name, secret, readable := r.BasicAuth()
	if !readable {
		return "", "", true, errHeader
	}
	name, nameErr := url.QueryUnescape(name)
	secret, secretErr := url.QueryUnescape(secret)
	if nameErr != nil || secretErr != nil {
		return "", "", true, errHeader // Without its cause, which would have a part of the secret in it.
	}
	return name, secret, true, nil
}
