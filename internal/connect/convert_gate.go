package connect

import (
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
)

// auditAskedFrom is which lines of the audit list a request asks for.
func auditAskedFrom(m *identitypb.ListAuditEventsRequest) event.AuditAsked {
	return event.AuditAsked{
		ActorID: m.GetActorUserId(), TargetID: m.GetTargetUserId(), Type: m.GetEventType(),
		FromMs: m.GetStartTimeMs(), ToMs: m.GetEndTimeMs(), Limit: int(m.GetLimit()), Cursor: m.GetCursor(),
	}
}

// auditEventProto is a line of the audit list as a project's admins see it. The address of whoever did it is not in
// it, as they know accounts by their ids.
func auditEventProto(line identity.AuditEvent) *identitypb.AuditEvent {
	details := string(line.Details)
	if details == "" {
		details = "{}"
	}
	return &identitypb.AuditEvent{
		Id: line.ID, EventType: line.EventType, ActorUserId: line.Actor, TargetUserId: line.Target,
		IpAddress: line.IPAddress, UserAgent: line.UserAgent, Success: line.Success, Details: details,
		CreatedAt: msToTimestamp(line.OccurredAtMs),
	}
}

// platformAdminProto is somebody with the platform admin role, for the host's staff.
func platformAdminProto(a gate.PlatformAdmin) *identitypb.PlatformAdmin {
	return &identitypb.PlatformAdmin{
		UserId: a.UserID, Email: a.Email, GrantedBy: a.GrantedBy, GrantedAt: msToTimestamp(a.GrantedAtMs),
	}
}

// listenerProto is a listener with no secret in it.
func listenerProto(l event.Listener) *identitypb.WebhookSubscription {
	return &identitypb.WebhookSubscription{
		SubscriptionId: l.ID, Url: l.URL, EventTypes: l.EventTypes, CreatedAtMs: l.CreatedAtMs,
		SecretSetAtMs: l.SecretSetAtMs,
	}
}

// listenerProtos are the listeners of a project, in their order.
func listenerProtos(listeners []event.Listener) []*identitypb.WebhookSubscription {
	out := make([]*identitypb.WebhookSubscription, len(listeners))
	for i, l := range listeners {
		out[i] = listenerProto(l)
	}
	return out
}
