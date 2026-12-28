package grantweb

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// The grants that TokenPath takes.
const (
	grantCode    = "authorization_code"
	grantRefresh = "refresh_token"
	grantDevice  = "urn:ietf:params:oauth:grant-type:device_code"
)

// issued is an answer with tokens (RFC 6749, 5.1). RefreshToken is always there: each grant that is made here may be
// renewed for as long as it lasts.
type issued struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// token gives a program its tokens, for a code, for a refresh token, or for a code that was typed on another screen.
func (s *Web) token(w http.ResponseWriter, r *http.Request) {
	c, proof, err := credentials(r)
	if err != nil {
		s.writeError(w, r, err, proof)
		return
	}
	given, err := s.exchange(r.Context(), c, r.Form)
	if err != nil {
		s.writeError(w, r, err, proof)
		return
	}
	s.writeJSON(w, http.StatusOK, issued{
		AccessToken: given.Access, TokenType: "Bearer", ExpiresIn: given.Seconds, RefreshToken: given.Refresh,
		// Said each time, as what was given may be less than what was asked.
		Scope: strings.Join(given.Scopes, " "),
	})
}

// exchange asks the service for the grant that was named.
func (s *Web) exchange(ctx context.Context, c grant.Credentials, form url.Values) (grant.Tokens, error) {
	switch form.Get("grant_type") {
	case grantCode:
		code, verifier := form.Get("code"), form.Get("code_verifier")
		if code == "" || verifier == "" {
			return grant.Tokens{}, missing("code and code_verifier")
		}
		return s.programs.Trade(ctx, c, code, form.Get("redirect_uri"), verifier, form["resource"])
	case grantRefresh:
		refresh := form.Get("refresh_token")
		if refresh == "" {
			return grant.Tokens{}, missing("refresh_token")
		}
		return s.programs.Renew(ctx, c, refresh, form.Get("scope"), form["resource"])
	case grantDevice:
		code := form.Get("device_code")
		if code == "" {
			return grant.Tokens{}, missing("device_code")
		}
		return s.programs.Poll(ctx, c, code)
	case "":
		return grant.Tokens{}, missing("grant_type")
	default:
		return grant.Tokens{}, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramGrantTypeOff,
			"This grant_type is none that is taken here.")
	}
}

// missing refuses a request that lacks what it needs. The names are the standard's.
func missing(names string) *identity.Refusal {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramAnswerInvalid, "This request needs "+names+".")
}

// askedCode is the answer to a program with no browser (RFC 8628, 3.2). There is no address with the code in it, as whoever
// was sent that one would say yes to a program they never saw.
type askedCode struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

// askByCode gives a program with no browser a code to show.
func (s *Web) askByCode(w http.ResponseWriter, r *http.Request) {
	c, proof, err := credentials(r)
	if err != nil {
		s.writeError(w, r, err, proof)
		return
	}
	codes, err := s.programs.AskByCode(r.Context(), grant.Ask{
		ClientID: c.ClientID, Scope: r.Form.Get("scope"), Resources: r.Form["resource"], Network: c.Network,
	}, c)
	if err != nil {
		s.writeError(w, r, err, proof)
		return
	}
	s.writeJSON(w, http.StatusOK, askedCode{
		DeviceCode: codes.Poll, UserCode: codes.Shown, VerificationURI: codes.Page,
		ExpiresIn: codes.ExpiresSeconds, Interval: codes.EverySeconds,
	})
}

// revoke ends the grant that a token belongs to (RFC 7009). A token that there is none of is answered as one that ended,
// and what kind a program says it is (token_type_hint) is not needed to find it.
func (s *Web) revoke(w http.ResponseWriter, r *http.Request) {
	c, proof, err := credentials(r)
	if err != nil {
		s.writeError(w, r, err, proof)
		return
	}
	token := r.Form.Get("token")
	if token == "" {
		s.writeError(w, r, missing("token"), proof)
		return
	}
	if err = s.programs.Revoke(r.Context(), c, token); err != nil {
		s.writeError(w, r, err, proof)
		return
	}
	w.WriteHeader(http.StatusOK)
}
