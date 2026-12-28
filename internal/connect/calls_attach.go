package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attachCalls serves the calls about phones and addresses attached to an account a company made.
type attachCalls struct {
	attached identity.Attaching
}

// RemoveAttachedLogin takes a phone or an address off an account the caller's company made, such as when the phone
// was lost. Sent again, it answers the same. The gate has checked that the caller is an admin of the company with that
// duty, proved recently, and that the person stands no higher.
func (c attachCalls) RemoveAttachedLogin(ctx context.Context, req *connect.Request[identitypb.RemoveAttachedLoginRequest]) (*connect.Response[identitypb.RemoveAttachedLoginResponse], error) {
	// With no id it would answer as if one had been taken off.
	if req.Msg.GetAttachedLoginId() == "" {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.AttachedLoginNotNamed,
			"Say which phone or address is to be taken off.")
	}
	err := c.attached.Remove(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId(), req.Msg.GetAttachedLoginId(), identity.CallerOf(ctx).By())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemoveAttachedLoginResponse{}), nil
}
