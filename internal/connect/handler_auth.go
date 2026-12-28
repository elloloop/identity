package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// ─── Authentication RPCs ────────────────────────────────────────────────────

// ─── Passwordless Email Login RPCs ──────────────────────────────────────────

func (h *IdentityHandler) GetProjectEmailDelivery(
	ctx context.Context,
	_ *connect.Request[identitypb.GetProjectEmailDeliveryRequest],
) (*connect.Response[identitypb.GetProjectEmailDeliveryResponse], error) {
	disabled, err := h.auth.ProjectEmailDeliveryDisabled(ctx)
	if err != nil {
		return nil, toConnectError(err)
	}
	response := connect.NewResponse(&identitypb.GetProjectEmailDeliveryResponse{Disabled: disabled})
	response.Header().Set("Cache-Control", "no-store")
	return response, nil
}

// ─── Passkey Authentication RPCs ────────────────────────────────────────────

// ─── Passkey-first Signup RPCs (unauthenticated) ─────────────────────────────

// ─── QR Login RPCs ──────────────────────────────────────────────────────────

// ─── Session / Token RPCs ───────────────────────────────────────────────────

// ensure IdentityHandler is not used incorrectly — keep this type assertion
// compile-time-checked once the generated interface exists.
// var _ identityconnect.IdentityServiceHandler = (*IdentityHandler)(nil)
