package connect

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
)

func TestAuditAskedFrom(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		sent *identitypb.ListAuditEventsRequest
		want event.AuditAsked
	}{
		"every field": {
			&identitypb.ListAuditEventsRequest{
				ActorUserId: "alice", TargetUserId: "bob", EventType: "entered", StartTimeMs: 1000, EndTimeMs: 2000, Limit: 20,
				Cursor: "a cursor",
			},
			event.AuditAsked{ActorID: "alice", TargetID: "bob", Type: "entered", FromMs: 1000, ToMs: 2000, Limit: 20, Cursor: "a cursor"},
		},
		"an empty request": {&identitypb.ListAuditEventsRequest{}, event.AuditAsked{}},
		"no request":       {nil, event.AuditAsked{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, auditAskedFrom(tc.sent))
		})
	}
}

func TestAuditEventProto(t *testing.T) {
	t.Parallel()
	line := identity.AuditEvent{
		ID: "line-1", ProjectID: "product", TenantID: "acme", EventType: "entered", Actor: "alice", ActorAddress: "alice@acme.example",
		Target: "bob", IPAddress: "192.0.2.7", UserAgent: "an app", Success: true, Details: json.RawMessage(`{"way":"passkey"}`),
		OccurredAtMs: 1_800_000_000_123,
	}

	got := auditEventProto(line)
	gateCallsSame(t, &identitypb.AuditEvent{
		Id: "line-1", EventType: "entered", ActorUserId: "alice", TargetUserId: "bob", IpAddress: "192.0.2.7", UserAgent: "an app",
		Success: true, Details: `{"way":"passkey"}`, CreatedAt: &timestamppb.Timestamp{Seconds: 1_800_000_000, Nanos: 123_000_000},
	}, got)
	assert.NotContains(t, got.String(), "alice@acme.example", "a project's admins know accounts by their ids")

	line.Details = nil
	assert.Equal(t, "{}", auditEventProto(line).GetDetails())
}

func TestPlatformAdminProto(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		admin gate.PlatformAdmin
		want  *identitypb.PlatformAdmin
	}{
		"the first, whom nobody gave the role": {
			gate.PlatformAdmin{UserID: "alice", Email: "alice@acme.example", GrantedAtMs: 5000},
			&identitypb.PlatformAdmin{UserId: "alice", Email: "alice@acme.example", GrantedAt: &timestamppb.Timestamp{Seconds: 5}},
		},
		"one that alice gave it, without an address": {
			gate.PlatformAdmin{UserID: "bob", GrantedBy: "alice", GrantedAtMs: 6500},
			&identitypb.PlatformAdmin{UserId: "bob", GrantedBy: "alice", GrantedAt: &timestamppb.Timestamp{Seconds: 6, Nanos: 500_000_000}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			gateCallsSame(t, tc.want, platformAdminProto(tc.admin))
		})
	}
}

func TestListenerProto(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		listener event.Listener
		want     *identitypb.WebhookSubscription
	}{
		"for some types": {
			event.Listener{
				ID: "whs_one", URL: "https://hooks.acme.example/one", EventTypes: []string{"member.joined", "member.removed"},
				CreatedAtMs: 1000, SecretSetAtMs: 2000,
			},
			&identitypb.WebhookSubscription{
				SubscriptionId: "whs_one", Url: "https://hooks.acme.example/one", EventTypes: []string{"member.joined", "member.removed"},
				CreatedAtMs: 1000, SecretSetAtMs: 2000,
			},
		},
		"for all of them": {
			event.Listener{ID: "whs_two", URL: "https://hooks.acme.example/two", EventTypes: []string{}, CreatedAtMs: 3000, SecretSetAtMs: 3000},
			&identitypb.WebhookSubscription{
				SubscriptionId: "whs_two", Url: "https://hooks.acme.example/two", CreatedAtMs: 3000, SecretSetAtMs: 3000,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			gateCallsSame(t, tc.want, listenerProto(tc.listener))
		})
	}
}

func TestListenerProtos(t *testing.T) {
	t.Parallel()
	got := listenerProtos([]event.Listener{{ID: "whs_two"}, {ID: "whs_one"}})
	if assert.Len(t, got, 2) {
		assert.Equal(t, "whs_two", got[0].GetSubscriptionId(), "in the order they came")
		assert.Equal(t, "whs_one", got[1].GetSubscriptionId())
	}
	assert.Empty(t, listenerProtos(nil))
}
