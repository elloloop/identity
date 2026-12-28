//go:build e2e

package ways

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
)

// TestAnUnknownProjectKeyOpensNothing: a call that names a project by a key nobody has is refused, though the host it
// comes to has a product of its own.
func TestAnUnknownProjectKeyOpensNothing(t *testing.T) {
	t.Parallel()
	w := New(t)
	const address = "keyless@example.com"
	client := w.client(w.Product.Host, oneHeader("X-Project-Key", "no-such-project-key"))
	_, err := client.PasswordSignup(context.Background(),
		connect.NewRequest(&pb.PasswordSignupRequest{Email: address, Password: "Correct-Horse-Battery-9"}))
	Equal(t, "the answer to an unknown key", connect.CodeOf(err), connect.CodeUnauthenticated)
	Equal(t, "the letters sent", len(w.Post.To(address)), 0)
}

// TestAProviderNobodyHeardOfSignsNobodyIn asks to begin a sign-in with a provider that does not exist, and then to end
// one that nobody began.
func TestAProviderNobodyHeardOfSignsNobodyIn(t *testing.T) {
	t.Parallel()
	w := New(t)
	client := w.client(w.Product.Host, nil)
	Refused(w, client.BeginOAuthLogin, &pb.BeginOAuthLoginRequest{Provider: "nobody", RedirectUri: signInPage},
		connect.CodeInvalidArgument, refusal.ProviderNotOffered)
	Refused(w, client.OAuthLogin, &pb.OAuthLoginRequest{Provider: "nobody", Code: "a-code", RedirectUri: signInPage},
		connect.CodeUnauthenticated, refusal.OAuthStateInvalid)
}

// TestAnAccessTokenEndsWhenItSaysItWill holds the lifetime that a sign-up answers with to the token itself.
func TestAnAccessTokenEndsWhenItSaysItWill(t *testing.T) {
	t.Parallel()
	w := New(t, Set("login.require_verified_email", "off"))
	signed := Do(w, w.client(w.Product.Host, nil).PasswordSignup,
		&pb.PasswordSignupRequest{Email: "lifetime@example.com", Password: "Correct-Horse-Battery-9"})
	lasts := time.Duration(signed.GetExpiresIn()) * time.Second
	if lasts <= 0 {
		t.Fatalf("the token lasts %v", lasts)
	}
	holder := w.client(w.Product.Host, oneHeader("Authorization", "Bearer "+signed.GetAccessToken()))
	Do(w, holder.GetCurrentUser, &pb.GetCurrentUserRequest{})
	w.Pass(lasts + 5*time.Minute)
	_, err := holder.GetCurrentUser(context.Background(), connect.NewRequest(&pb.GetCurrentUserRequest{}))
	Equal(t, "the answer to a token past its time", connect.CodeOf(err), connect.CodeUnauthenticated)
}
