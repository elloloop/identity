package connect

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// attachedOf is a login attached at second 1000 and last used at second 2000.
func attachedOf(kind, value string) identity.AttachedLogin {
	return identity.AttachedLogin{
		ID: "login", ProjectID: "project", TenantID: "acme", UserID: "alice", Kind: kind, Value: value,
		AddedAtMs: 1_000_000, LastUsedAtMs: 2_000_000,
	}
}

func TestAttachedLoginProto(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind, value, shown string
		want               identitypb.IdentifierKind
	}{
		{identity.KindPhone, "+15550123", "•••• 0123", identitypb.IdentifierKind_IDENTIFIER_KIND_PHONE},
		{identity.KindEmail, "alice@example.com", "a•••@example.com", identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL},
	} {
		got := attachedLoginProto(attachedOf(tc.kind, tc.value))
		callsSame(t, &identitypb.AttachedLogin{
			Id: "login", Kind: tc.want, Shown: tc.shown, AddedAt: &timestamppb.Timestamp{Seconds: 1000},
		}, got)
		assert.NotContains(t, prototext.Format(got), tc.value, "a company sees the end of it at most")
	}
}

func TestAttachedIdentifierProto(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind, value string
		want        identitypb.IdentifierKind
	}{
		{identity.KindPhone, "+15550123", identitypb.IdentifierKind_IDENTIFIER_KIND_PHONE},
		{identity.KindEmail, "alice@example.com", identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL},
	} {
		got := attachedIdentifierProto(attachedOf(tc.kind, tc.value), 90)
		callsSame(t, &identitypb.Identifier{
			Id: "login", Kind: tc.want, Value: tc.value, Use: identitypb.IdentifierUse_IDENTIFIER_USE_SIGN_IN,
			AddedAt: &timestamppb.Timestamp{Seconds: 1000}, LastUsedAt: &timestamppb.Timestamp{Seconds: 2000},
			Attached: true, UnderTenantId: "acme", StopsAt: &timestamppb.Timestamp{Seconds: 2000 + 90*24*60*60},
		}, got)
		// What never holds for one that is attached is unset.
		callsAllSet(t, got, "provider", "connection_id", "main", "tenant_id", "tenant_name", "taken_back_at", "findable",
			"offered", "suspended", "from_before", "release_asked")
	}
}
