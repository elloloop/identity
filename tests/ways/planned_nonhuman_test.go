//go:build e2e

package ways

import (
	"testing"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestAKeyIsNoYoungerThanItsFirst has the product switch off whoever added a company's key. The key is shut for as
// long, and opens again when they are back.
func TestAKeyIsNoYoungerThanItsFirst(t *testing.T) {
	t.Parallel()
	s := nonHumanBilling(t)
	w, staff, bob := s.w, s.w.Product.Staff(identity.RoleAdmin), s.bobs.Person
	s.billing.SignInTo(s.acme)

	Do(w, staff.DeactivateUser, &pb.DeactivateUserRequest{UserId: bob.ID, Reason: "Somebody else has the mailbox"})
	nonHumanRefused(s.billing, s.acme, refusal.NonHumanAdderOut)
	Do(w, staff.ReactivateUser, &pb.ReactivateUserRequest{UserId: bob.ID})
	s.billing.SignInTo(s.acme)
	Equal(t, "how many keys it needed for that", len(s.billing.keys), 1)
}

// TestNoSessionOutlivesItsKey has a non-human identity sign in many times at the moment its key is revoked. Whatever
// session one of those sign-ins opened, its token brings nothing afterwards.
func TestNoSessionOutlivesItsKey(t *testing.T) {
	t.Parallel()
	w := New(t, raceRoom())
	acme := raceAcme(w)
	admin := acme.Admin()
	robot := admin.AddNonHuman("Deploys")
	signed := make([]string, 21)
	for i := range signed[1:] {
		signed[i+1] = robot.asserts(robot.enters)
	}

	tokens := AtOnce(w, len(signed), func(i int) string {
		if i == 0 {
			_, refused := Try(w, admin.RevokeNonHumanIdentityKey, &pb.RevokeNonHumanIdentityKeyRequest{
				NonHumanIdentityId: robot.ID, KeyId: robot.keys[0].ID,
			})
			if refused != nil {
				t.Errorf("the key was not revoked: %v %s", refused.Code, refused.Reason)
			}
			return ""
		}
		token, _ := robot.enter(signed[i])
		return token
	})

	for _, token := range tokens {
		if token == "" {
			continue
		}
		robot.Access = token
		_, refused := Try(w, robot.Client.GetCurrentUser, &pb.GetCurrentUserRequest{})
		if refused == nil || refused.Code != connect.CodeUnauthenticated {
			t.Errorf("the token of a session under the revoked key brings: %s", raceWords(refused))
		}
	}
}
