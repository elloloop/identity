package connect

import (
	"github.com/elloloop/identity/internal/service"
)

// ─── Non-human identities: a project member's calls ────────────────────────
//
// Each *ProjectNonHumanIdentit* RPC is a console call like the project's user
// RPCs (consoleCaller), naming its project, and runs the same service method
// as the identity's own call it wraps, through the same chokepoint. Their
// requests carry that call's request, so they are read alike.

// consoleCall is what a console call on projectID presents: the account that
// signed in.
func (h *IdentityHandler) consoleCall(headers headerReader, projectID string) (service.ConsoleCall, error) {
	userID, err := h.consoleCaller(headers)
	if err != nil {
		return service.ConsoleCall{}, err
	}
	return service.ConsoleCall{
		CallerID:  userID,
		ProjectID: projectID,
	}, nil
}
