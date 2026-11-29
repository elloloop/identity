package connect

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
)

// nonHumanIdentityCall is one non-human-identity-management RPC, parameterized
// by caller and target, so the session requirement is checked across the whole
// surface.
type nonHumanIdentityCall struct {
	name string
	call func(h *testHarness, caller, nonHumanIdentityID string) error
}

func nonHumanIdentityCalls() []nonHumanIdentityCall {
	ctx := context.Background()
	return []nonHumanIdentityCall{
		{"CreateNonHumanIdentity", func(h *testHarness, c, _ string) error {
			_, err := h.client.CreateNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.CreateNonHumanIdentityRequest{Name: "A"}), c))
			return err
		}},
		{"ListNonHumanIdentities", func(h *testHarness, c, _ string) error {
			_, err := h.client.ListNonHumanIdentities(ctx, authedReq(connect.NewRequest(&identitypb.ListNonHumanIdentitiesRequest{}), c))
			return err
		}},
		{"ListIncomingNonHumanIdentityTransfers", func(h *testHarness, c, _ string) error {
			_, err := h.client.ListIncomingNonHumanIdentityTransfers(ctx, authedReq(connect.NewRequest(&identitypb.ListIncomingNonHumanIdentityTransfersRequest{}), c))
			return err
		}},
		{"UpdateNonHumanIdentity", func(h *testHarness, c, a string) error {
			_, err := h.client.UpdateNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.UpdateNonHumanIdentityRequest{NonHumanIdentityId: a, Name: "B"}), c))
			return err
		}},
		{"TransferNonHumanIdentity", func(h *testHarness, c, a string) error {
			_, err := h.client.TransferNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: a, NewOwnerUserId: c}), c))
			return err
		}},
		{"AcceptNonHumanIdentityTransfer", func(h *testHarness, c, a string) error {
			_, err := h.client.AcceptNonHumanIdentityTransfer(ctx, authedReq(connect.NewRequest(&identitypb.AcceptNonHumanIdentityTransferRequest{NonHumanIdentityId: a}), c))
			return err
		}},
		{"DeclineNonHumanIdentityTransfer", func(h *testHarness, c, a string) error {
			_, err := h.client.DeclineNonHumanIdentityTransfer(ctx, authedReq(connect.NewRequest(&identitypb.DeclineNonHumanIdentityTransferRequest{NonHumanIdentityId: a}), c))
			return err
		}},
		{"CancelNonHumanIdentityTransfer", func(h *testHarness, c, a string) error {
			_, err := h.client.CancelNonHumanIdentityTransfer(ctx, authedReq(connect.NewRequest(&identitypb.CancelNonHumanIdentityTransferRequest{NonHumanIdentityId: a}), c))
			return err
		}},
		{"DeactivateNonHumanIdentity", func(h *testHarness, c, a string) error {
			_, err := h.client.DeactivateNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: a}), c))
			return err
		}},
		{"ReactivateNonHumanIdentity", func(h *testHarness, c, a string) error {
			_, err := h.client.ReactivateNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: a}), c))
			return err
		}},
		{"DeleteNonHumanIdentity", func(h *testHarness, c, a string) error {
			_, err := h.client.DeleteNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: a}), c))
			return err
		}},
	}
}

// newNonHumanIdentityHarness is a harness with non-human identities switched
// on.
func newNonHumanIdentityHarness(t *testing.T) *testHarness {
	t.Helper()
	return newHarnessWithWebAssurance(t, nil, func(c *config.Config) { c.NonHumanIdentitiesEnabled = true })
}

// Off by default: the whole surface answers FAILED_PRECONDITION.
func TestHandler_NonHumanIdentitySurface_DisabledByDefault(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	owner := seedConsentAdult(ctx, t, h, "owner@example.com", false)
	for _, op := range nonHumanIdentityCalls() {
		t.Run(op.name, func(t *testing.T) {
			if got := connectCodeOf(op.call(h, owner, "non-human-identity-1")); got != connect.CodeFailedPrecondition {
				t.Fatalf("code = %v, want FailedPrecondition", got)
			}
		})
	}
}

func TestHandler_NonHumanIdentitySurface_RequiresSession(t *testing.T) {
	for _, op := range nonHumanIdentityCalls() {
		t.Run(op.name, func(t *testing.T) {
			h := newNonHumanIdentityHarness(t)
			if got := connectCodeOf(op.call(h, "", "non-human-identity-1")); got != connect.CodeUnauthenticated {
				t.Fatalf("code = %v, want Unauthenticated", got)
			}
		})
	}
}

// The full lifecycle over the wire: the owner creates, lists, renames,
// pauses, resumes and offers it; the recipient accepts and deletes it; a
// stranger is refused; the User
// message carries the kind and the owner.
func TestHandler_NonHumanIdentityLifecycle(t *testing.T) {
	ctx := context.Background()
	h := newNonHumanIdentityHarness(t)
	owner := seedConsentAdult(ctx, t, h, "owner@example.com", false)
	recipient := seedConsentAdult(ctx, t, h, "recipient@example.com", false)
	stranger := seedConsentAdult(ctx, t, h, "stranger@example.com", false)

	created, err := h.client.CreateNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.CreateNonHumanIdentityRequest{
		Name: "Research helper", AvatarUrl: "https://cdn.example.com/a.png",
	}), owner))
	if err != nil {
		t.Fatalf("CreateNonHumanIdentity: %v", err)
	}
	nonHumanIdentity := created.Msg.GetNonHumanIdentity()
	if nonHumanIdentity.GetKind() != identitypb.UserKind_USER_KIND_NON_HUMAN || nonHumanIdentity.GetOwnerUserId() != owner {
		t.Fatalf("non-human identity kind/owner = %v/%q, want AGENT/%q", nonHumanIdentity.GetKind(), nonHumanIdentity.GetOwnerUserId(), owner)
	}
	if nonHumanIdentity.GetName() != "Research helper" || nonHumanIdentity.GetAvatarUrl() != "https://cdn.example.com/a.png" {
		t.Fatalf("non-human identity profile = %q/%q", nonHumanIdentity.GetName(), nonHumanIdentity.GetAvatarUrl())
	}

	listed, err := h.client.ListNonHumanIdentities(ctx, authedReq(connect.NewRequest(&identitypb.ListNonHumanIdentitiesRequest{}), owner))
	if err != nil || len(listed.Msg.GetNonHumanIdentities()) != 1 || listed.Msg.GetNonHumanIdentities()[0].GetId() != nonHumanIdentity.GetId() {
		t.Fatalf("ListNonHumanIdentities = %v, %v", listed, err)
	}

	// Every call on an existing non-human identity (all but the create and the
	// two lists).
	for _, op := range nonHumanIdentityCalls()[3:] {
		if got := connectCodeOf(op.call(h, stranger, nonHumanIdentity.GetId())); got != connect.CodePermissionDenied {
			t.Fatalf("%s by a stranger: code = %v, want PermissionDenied", op.name, got)
		}
	}

	updated, err := h.client.UpdateNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.UpdateNonHumanIdentityRequest{
		NonHumanIdentityId: nonHumanIdentity.GetId(), Name: "Renamed",
	}), owner))
	if err != nil || updated.Msg.GetNonHumanIdentity().GetName() != "Renamed" {
		t.Fatalf("UpdateNonHumanIdentity = %v, %v", updated, err)
	}
	if _, err := h.client.DeactivateNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: nonHumanIdentity.GetId()}), owner)); err != nil {
		t.Fatalf("DeactivateNonHumanIdentity: %v", err)
	}
	if _, err := h.client.ReactivateNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: nonHumanIdentity.GetId()}), owner)); err != nil {
		t.Fatalf("ReactivateNonHumanIdentity: %v", err)
	}
	moved, err := h.client.TransferNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.TransferNonHumanIdentityRequest{
		NonHumanIdentityId: nonHumanIdentity.GetId(), NewOwnerUserId: recipient,
	}), owner))
	if err != nil || moved.Msg.GetNonHumanIdentity().GetOwnerUserId() != owner || moved.Msg.GetNonHumanIdentity().GetPendingOwnerUserId() != recipient {
		t.Fatalf("TransferNonHumanIdentity = %v, %v, want an offer to the recipient", moved, err)
	}
	incoming, err := h.client.ListIncomingNonHumanIdentityTransfers(ctx, authedReq(connect.NewRequest(&identitypb.ListIncomingNonHumanIdentityTransfersRequest{}), recipient))
	if err != nil || len(incoming.Msg.GetNonHumanIdentities()) != 1 || incoming.Msg.GetNonHumanIdentities()[0].GetId() != nonHumanIdentity.GetId() {
		t.Fatalf("ListIncomingNonHumanIdentityTransfers = %v, %v", incoming, err)
	}
	if _, err := h.client.AcceptNonHumanIdentityTransfer(ctx, authedReq(connect.NewRequest(&identitypb.AcceptNonHumanIdentityTransferRequest{NonHumanIdentityId: nonHumanIdentity.GetId()}), owner)); connectCodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("AcceptNonHumanIdentityTransfer by the sender: %v, want PermissionDenied", err)
	}
	accepted, err := h.client.AcceptNonHumanIdentityTransfer(ctx, authedReq(connect.NewRequest(&identitypb.AcceptNonHumanIdentityTransferRequest{NonHumanIdentityId: nonHumanIdentity.GetId()}), recipient))
	if err != nil || accepted.Msg.GetNonHumanIdentity().GetOwnerUserId() != recipient || accepted.Msg.GetNonHumanIdentity().GetPendingOwnerUserId() != "" {
		t.Fatalf("AcceptNonHumanIdentityTransfer = %v, %v", accepted, err)
	}
	if _, err := h.client.DeleteNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: nonHumanIdentity.GetId()}), owner)); connectCodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("DeleteNonHumanIdentity by the previous owner: %v, want PermissionDenied", err)
	}
	if _, err := h.client.DeleteNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: nonHumanIdentity.GetId()}), recipient)); err != nil {
		t.Fatalf("DeleteNonHumanIdentity: %v", err)
	}
	if u, _ := h.repo.GetUser(ctx, nonHumanIdentity.GetId()); u != nil {
		t.Fatalf("non-human identity still stored after delete")
	}
}

// A person's User message reports PERSON and no owner.
func TestUserToProto_PersonKind(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	id := seedConsentAdult(ctx, t, h, "person@example.com", false)
	u, err := h.repo.GetUser(ctx, id)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	pb := userToProto(u)
	if pb.GetKind() != identitypb.UserKind_USER_KIND_HUMAN || pb.GetOwnerUserId() != "" {
		t.Fatalf("person kind/owner = %v/%q", pb.GetKind(), pb.GetOwnerUserId())
	}
}

func TestHandler_CreateNonHumanIdentityRetryKey(t *testing.T) {
	ctx := context.Background()
	h := newNonHumanIdentityHarness(t)
	owner := seedConsentAdult(ctx, t, h, "retry-owner@example.com", false)
	create := func(name, key string) (*connect.Response[identitypb.CreateNonHumanIdentityResponse], error) {
		return h.client.CreateNonHumanIdentity(ctx, authedReq(connect.NewRequest(&identitypb.CreateNonHumanIdentityRequest{Name: name, ClientRequestId: key}), owner))
	}
	first, err := create("Helper", "lost-response")
	require.NoError(t, err)
	replay, err := create(" Helper ", "lost-response")
	require.NoError(t, err)
	require.Equal(t, first.Msg.NonHumanIdentity.Id, replay.Msg.NonHumanIdentity.Id)
	_, err = create("Different", "lost-response")
	require.Equal(t, connect.CodeAlreadyExists, connect.CodeOf(err))
	_, err = create("Helper", "line\nbreak")
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
	unkeyed, err := create("Helper", "")
	require.NoError(t, err)
	require.NotEqual(t, first.Msg.NonHumanIdentity.Id, unkeyed.Msg.NonHumanIdentity.Id)
}
