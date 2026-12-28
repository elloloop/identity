package appweb

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// errUnserved is what the log has of a request for tokens that the provider does not serve.
var errUnserved = &apps.ProtocolError{Code: "invalid_request", Description: "the token endpoint does not serve this"}

// noted writes the one line that says why an app was refused. Where the service wrote it already, as it does where it
// knows more, there is no second one. A fault has a line of its own, with its cause.
//
// Nothing that was sent is in the line: in the place of an id there may be a secret.
func noted(ctx context.Context, log *zap.Logger, path string, err error) {
	refused, isRefusal := errors.AsType[*identity.Refusal](err)
	if wrong, ok := errors.AsType[*apps.ProtocolError](err); ok {
		refused = &identity.Refusal{
			Code: connect.CodeInvalidArgument, Reason: refusal.AppRequestInvalid, Whom: identity.Whom{Why: wrong.Code},
		}
	} else if !isRefusal {
		return
	}
	observability.SetRefusal(ctx, refused.Code.String(), string(refused.Reason))
	if o := observability.OutcomeFromContext(ctx); o != nil && o.Snapshot().RefusalLogged {
		return
	}
	refusal.Log(ctx, log, refusal.MsgRPC, refused.Reason, refusal.Path(path),
		refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.TenantID(refused.Whom.TenantID),
		refusal.UserID(refused.Whom.UserID), refusal.SessionID(refused.Whom.SID), zap.String("why", refused.Whom.Why))
}
