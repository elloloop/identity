//go:build e2e

package ways

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
)

// TestAThrowawayMailboxMakesNoAccount signs up with addresses of services that give a mailbox to whoever asks and drop
// it again. The service refuses them, so that one person cannot make accounts without end.
func TestAThrowawayMailboxMakesNoAccount(t *testing.T) {
	t.Parallel()
	w := New(t)
	for _, address := range []string{
		"once@mailinator.com", "once@10minutemail.com", "once@guerrillamail.com", "once@yopmail.com", "once@tempmail.org",
		"once@trashmail.com", "once@sharklasers.com", "once@dispostable.com", "once@maildrop.cc", "once@getnada.com",
	} {
		w.Pass(time.Minute)
		Refused(w, w.Product.PasswordSignup, &pb.PasswordSignupRequest{Email: address, Password: "Correct-Horse-Battery-9"},
			connect.CodeInvalidArgument, refusal.IdentifierInvalid)
		Equal(t, "the letters sent to "+address, len(w.Post.To(address)), 0)
	}
}
