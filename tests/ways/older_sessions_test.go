//go:build e2e

package ways

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
)

// remembersSessions is for how long a server here answers about a session from memory.
const remembersSessions = 60 * time.Second

// twoServersThatRemember is a World of two servers that each keep what they learnt of a session, the one that is told of
// an end and the other.
func twoServersThatRemember(t *testing.T) (w *World, told, other *Node) {
	t.Helper()
	w = New(t, Servers(2), Host(func(c *identityserver.Config) {
		c.SessionCacheTTLSeconds = int(remembersSessions / time.Second)
	}))
	nodes := w.running()
	return w, nodes[0], nodes[1]
}

// answersWith holds what a server answers to whoever holds the token of a session: nothing wrong, or that it is over.
func answersWith(w *World, at *Node, whose string, holder Client, over bool) {
	w.T.Helper()
	raceOnly(w, at)
	_, refused := Try(w, holder.GetCurrentUser, &pb.GetCurrentUserRequest{})
	switch {
	case over && refused == nil:
		w.T.Errorf("the session of %s has ended and a server still serves it", whose)
	case over:
		Equal(w.T, "the answer to "+whose+" after the end", refused.Code, connect.CodeUnauthenticated)
	case refused != nil:
		w.T.Fatalf("%s is refused before anything ended: %v, %s", whose, refused.Code, refused.Says)
	}
}

// TestASessionThatEndedIsRefusedByAServerThatRememberedIt: the server that ends a person's session refuses it at once,
// and another that had it in memory refuses it when that memory has run out.
func TestASessionThatEndedIsRefusedByAServerThatRememberedIt(t *testing.T) {
	t.Parallel()
	w, told, other := twoServersThatRemember(t)
	laptop := w.Person("alice@example.com").SignUp()
	answersWith(w, told, "Alice", laptop.Client, false)
	answersWith(w, other, "Alice", laptop.Client, false)

	raceOnly(w, told)
	laptop.SignOut()

	answersWith(w, told, "Alice", laptop.Client, true)
	w.Pass(remembersSessions + time.Second)
	answersWith(w, other, "Alice", laptop.Client, true)
}

// TestANonHumanSessionThatEndedIsRefusedByAServerThatRememberedIt is the same for a non-human identity, for each way a
// company ends its session.
func TestANonHumanSessionThatEndedIsRefusedByAServerThatRememberedIt(t *testing.T) {
	t.Parallel()
	w, told, other := twoServersThatRemember(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	admin := acme.Admin()
	ends := []struct {
		name string
		end  func(id string)
	}{
		{"revoked", func(id string) {
			Do(w, admin.RevokeNonHumanIdentitySessions, &pb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: id})
		}},
		{"removed", func(id string) {
			Do(w, admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: id})
		}},
		// Last, as it suspends every non-human identity of the company.
		{"killed", func(string) {
			Do(w, admin.SuspendNonHumanIdentities, &pb.SuspendNonHumanIdentitiesRequest{
				Scope: &pb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: acme.ID},
			})
		}},
	}
	robots := make([]*NonHuman, len(ends))
	for i, e := range ends {
		robots[i] = admin.AddNonHuman(e.name)
		robots[i].SignIn()
		answersWith(w, told, e.name, robots[i].Client, false)
		answersWith(w, other, e.name, robots[i].Client, false)
	}

	raceOnly(w, told)
	for i, e := range ends {
		e.end(robots[i].ID)
		answersWith(w, told, e.name, robots[i].Client, true)
	}

	w.Pass(remembersSessions + time.Second)
	for i, e := range ends {
		answersWith(w, other, e.name, robots[i].Client, true)
	}
}
