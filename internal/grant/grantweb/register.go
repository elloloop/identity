package grantweb

import (
	"errors"
	"io"
	"net/http"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// registered is what a program that registered itself is told (RFC 7591, 3.2.1): what was kept of what it sent. There is
// no secret in it and no address to change it at, so a program that needs other addresses registers again.
type registered struct {
	ClientID      string   `json:"client_id"`
	IssuedAt      int64    `json:"client_id_issued_at"`
	Name          string   `json:"client_name"`
	RedirectURIs  []string `json:"redirect_uris"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
	AuthMethod    string   `json:"token_endpoint_auth_method"`
}

// register keeps a program that says who it is by itself (RFC 7591). What is wrong with what it sent is said in a
// sentence, for whoever writes the program.
func (s *Web) register(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if _, long := errors.AsType[*http.MaxBytesError](err); long {
		s.refuse(w, r, unreadable("This registration is too long."), http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		s.writeError(w, r, unreadable("This registration did not arrive whole."), false)
		return
	}
	kept, err := s.programs.Register(r.Context(), body, identity.CallerOf(r.Context()).Network)
	if err != nil {
		s.writeError(w, r, err, false)
		return
	}
	s.writeJSON(w, http.StatusCreated, toldBack(kept))
}

// unreadable refuses a registration that was not read to its end.
func unreadable(say string) *identity.Refusal {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramRegistrationInvalid, say)
}

// toldBack is the answer to a program that registered itself.
func toldBack(p grant.Registered) registered {
	grants := []string{grantCode, grantRefresh}
	if p.ShowsCodes {
		grants = append(grants, grantDevice)
	}
	return registered{
		ClientID: p.ClientID, IssuedAt: p.AtMs / time.Second.Milliseconds(), Name: p.Name, RedirectURIs: p.RedirectURIs,
		GrantTypes: grants, ResponseTypes: []string{"code"}, AuthMethod: grant.AuthNone,
	}
}
