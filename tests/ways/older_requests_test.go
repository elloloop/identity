//go:build e2e

package ways

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
)

// TestACallInAFormsClothingDoesNothing sends a call as a page of another site can send one with no preflight: as a form
// or as plain text. Neither makes an account. The same bytes sent as JSON do, so it is the type that is refused.
func TestACallInAFormsClothingDoesNothing(t *testing.T) {
	t.Parallel()
	w := New(t)
	const address = "formed@example.com"
	call := "https://" + w.Product.Host + "/identity.v1.IdentityService/PasswordSignup"
	body := `{"email":"` + address + `","password":"Correct-Horse-Battery-9"}`
	for _, kind := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data"} {
		answer := attackSignFetch(w, nil, http.MethodPost, call, body, http.Header{"Content-Type": {kind}})
		Equal(t, "how a call sent as "+kind+" is answered", answer.status, http.StatusUnsupportedMediaType)
		assert.False(t, strings.Contains(answer.body, tokenStart), "a call sent as %s was given a token", kind)
	}
	Equal(t, "the letters before a call that counts", len(w.Post.To(address)), 0)
	answer := attackSignFetch(w, nil, http.MethodPost, call, body, http.Header{"Content-Type": {"application/json"}})
	Equal(t, "how the call sent as JSON is answered", answer.status, http.StatusOK)
}

// TestAResetForAnotherSitesPageSaysNothingOfTheAddress asks for a reset link that leads off the product's list, for an
// address with an account and for one with none. Both are refused alike and neither is mailed.
func TestAResetForAnotherSitesPageSaysNothingOfTheAddress(t *testing.T) {
	t.Parallel()
	w := New(t)
	const known, unknown = "known@example.com", "nobody@example.com"
	w.Person(known).SignUp()
	for _, address := range []string{known, unknown} {
		w.Pass(time.Minute)
		before := len(w.Post.To(address))
		Refused(w, w.Product.RequestPasswordReset,
			&pb.RequestPasswordResetRequest{Email: address, ReturnTo: "https://mallory.example/reset"},
			connect.CodeInvalidArgument, refusal.PasswordResetPageInvalid)
		Equal(t, "the letters that the refused call sent to "+address, len(w.Post.To(address))-before, 0)
	}
}
