package middleware

import (
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

// callsAt is where the calls of the contract are.
const callsAt = "/" + identityv1connect.IdentityServiceName + "/"

// refusals writes the refusal of a call in the protocol the call came by.
var refusals = connect.NewErrorWriter()

// refuse answers a request that a middleware lets go no further. A call of the contract hears the code and the words as
// if its handler had refused it, over Connect, gRPC and gRPC-Web alike, and says whether it did; a page is left to the
// caller, which answers it in its own way.
func refuse(w http.ResponseWriter, r *http.Request, code connect.Code, words string) bool {
	if !strings.HasPrefix(r.URL.Path, callsAt) || !refusals.IsSupported(r) {
		return false
	}
	// It fails only where the client is gone, and then nobody waits for it.
	_ = refusals.Write(w, r, connect.NewError(code, errors.New(words)))
	return true
}

// writeConnectError refuses a request with a code of the contract, also a page: that hears it as JSON.
func writeConnectError(w http.ResponseWriter, r *http.Request, status int, code connect.Code, words string) {
	if !refuse(w, r, code, words) {
		writeJSON(w, status, `{"code":"`+code.String()+`","message":"`+words+`"}`)
	}
}
