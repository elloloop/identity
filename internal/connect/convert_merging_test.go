package connect

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

func TestAppPasswordProto(t *testing.T) {
	t.Parallel()
	filled := store.AppPasswordFor{
		AppPassword: identity.AppPassword{
			ID: "an id", ProjectID: "a project", UserID: "an account", IdentifierID: "an identifier", Name: "My phone", Resource: "mail",
			SecretSHA256: []byte("a digest"), CreatedAtMs: 1_700_000_000_123, LastUsedAtMs: 1_700_000_060_000, EndedAtMs: 1,
		},
		Address: "alice@acme.example",
	}
	want := &identitypb.AppPassword{
		Id: "an id", Name: "My phone", Address: "alice@acme.example", Resource: "mail",
		CreatedAt:  &timestamppb.Timestamp{Seconds: 1_700_000_000, Nanos: 123_000_000},
		LastUsedAt: &timestamppb.Timestamp{Seconds: 1_700_000_060},
	}

	whole := appPasswordProto(filled)
	callsSame(t, want, whole)
	callsAllSet(t, whole)
	callsAllArrive(t, filled, func(p store.AppPasswordFor) proto.Message { return appPasswordProto(p) },
		// The owner sees what they made, and nothing of how it is kept. One that ended is not shown at all.
		"ProjectID", "UserID", "IdentifierID", "SecretSHA256", "EndedAtMs")
	assert.NotContains(t, prototext.Format(whole), "digest")

	never := filled
	never.LastUsedAtMs = 0
	callsAllSet(t, appPasswordProto(never), "last_used_at")

	unkept := filled
	unkept.Address = ""
	callsAllSet(t, appPasswordProto(unkept), "address")
}
