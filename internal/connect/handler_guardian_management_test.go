package connect

import (
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// TestManagementRequests_CarryNoCallerIdentity pins the API contract across
// the whole management surface: the acting guardian is the session user, so
// no request message may carry a field a client could use to assert who is
// acting. Every request DOES carry step_up_password — the second mandatory
// check — so its absence would be a contract regression too.
func TestManagementRequests_CarryNoCallerIdentity(t *testing.T) {
	descriptors := []protoreflect.MessageDescriptor{
		(&identitypb.GetManagedChildProfileRequest{}).ProtoReflect().Descriptor(),
		(&identitypb.SetManagedChildPasswordRequest{}).ProtoReflect().Descriptor(),
		(&identitypb.SetManagedChildUsernameRequest{}).ProtoReflect().Descriptor(),
		(&identitypb.RevokeManagedChildSessionsRequest{}).ProtoReflect().Descriptor(),
		(&identitypb.DeactivateManagedChildAccountRequest{}).ProtoReflect().Descriptor(),
		(&identitypb.ReactivateManagedChildAccountRequest{}).ProtoReflect().Descriptor(),
		(&identitypb.DeleteManagedChildAccountRequest{}).ProtoReflect().Descriptor(),
	}
	forbidden := map[string]bool{
		"guardian_user_id": true, "caller_user_id": true, "parent_user_id": true,
		"actor_user_id": true, "user_id": true,
	}
	for _, md := range descriptors {
		hasStepUp := false
		for i := 0; i < md.Fields().Len(); i++ {
			name := string(md.Fields().Get(i).Name())
			if forbidden[name] {
				t.Fatalf("%s must not carry a caller identity field, found %q", md.Name(), name)
			}
			if name == "step_up_password" {
				hasStepUp = true
			}
		}
		if !hasStepUp {
			t.Fatalf("%s must carry step_up_password", md.Name())
		}
	}
}
