//go:build e2e

package ways

import (
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/refusal"
)

// TestAnUnprovedAppSignsNobodyUp turns on the check that a call comes from a real app or browser. A sign-up with no
// token of that check, or with a made-up one, is refused and no mail is sent.
func TestAnUnprovedAppSignsNobodyUp(t *testing.T) {
	t.Parallel()
	w := New(t, Host(func(c *identityserver.Config) {
		c.AssuranceEnabled, c.AssuranceEnforcePasswordSignup = true, true
		// The staff of this world sign in from no app that could be asked.
		c.AssuranceEnforcePasswordLogin, c.AssuranceEnforceEmailLoginCode = false, false
		c.AssuranceWebProvider = "turnstile"
		c.AssuranceTurnstileSecret, c.AssuranceTurnstileSiteKey = "a-secret-no-call-reaches", "test-site-key"
	}))
	const address = "unproved@example.com"
	for _, sent := range []http.Header{nil, oneHeader("X-Assurance-Token", "made-up")} {
		w.Pass(time.Minute)
		client := w.client(w.Product.Host, sent)
		Refused(w, client.PasswordSignup, &pb.PasswordSignupRequest{Email: address, Password: "Correct-Horse-Battery-9"},
			connect.CodePermissionDenied, refusal.ProofNotAssured)
		Equal(t, "the letters sent", len(w.Post.To(address)), 0)
	}
}
