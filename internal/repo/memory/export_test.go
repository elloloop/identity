package memory

import "github.com/elloloop/identity/internal/service"

// SeedInvitation stores inv as an account invitation and returns its id. The
// graph creates them in a deployment, and this driver serves no graph, so the
// conformance suite writes the record itself.
func (r *Repo) SeedInvitation(inv service.InvitationRecord) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	inv.NodeID = r.nextID()
	r.invitations[inv.NodeID] = &inv
	return inv.NodeID
}
