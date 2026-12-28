package grantweb

import (
	"net/http"
	"net/netip"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// introspect tells a service what a token is worth (RFC 7662).
//
// It is asked with a secret in the header, by a service and never by a program, so no origin of a web page may read it.
// client_address is this service's own word: where the program called from, which the service must take from its own
// connection and not from anything the program sent.
func (s *Web) introspect(w http.ResponseWriter, r *http.Request) {
	serviceID, secret, sent, err := basic(r)
	if err != nil || !sent {
		s.writeError(w, r, identity.Refuse(connect.CodeUnauthenticated, refusal.ServiceSecretWrong,
			"Send the id and the secret of the service in an Authorization header of the kind Basic."), true)
		return
	}
	token, clientAddress := r.Form.Get("token"), r.Form.Get("client_address")
	if token == "" {
		s.writeError(w, r, missing("token"), true)
		return
	}
	if !addressOrNone(clientAddress) {
		s.writeError(w, r, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramAnswerInvalid,
			"The client_address must be the address of a network, with no port."), true)
		return
	}
	worth, err := s.programs.Introspect(r.Context(), serviceID, secret, token, clientAddress)
	if err != nil {
		s.writeError(w, r, err, true)
		return
	}
	s.writeJSON(w, http.StatusOK, worth)
}

// addressOrNone says whether a service named the address of a network, or none. Anything else is no answer to give a
// token's worth by, and the service has to learn that it sends it wrong.
func addressOrNone(address string) bool {
	if address == "" {
		return true
	}
	_, err := netip.ParseAddr(address)
	return err == nil
}
