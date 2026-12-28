package connect

import (
	"testing"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// TestCreateManagedChildAccountRequest_CarriesNoCallerIdentity pins the API
// contract: the creating adult is the session user, so the request message
// must never grow a field a client could use to assert who is creating (and
// therefore consenting for) the account.
func TestCreateManagedChildAccountRequest_CarriesNoCallerIdentity(t *testing.T) {
	md := (&identitypb.CreateManagedChildAccountRequest{}).ProtoReflect().Descriptor()
	forbidden := map[string]bool{
		"guardian_user_id": true, "consenting_user_id": true, "caller_user_id": true,
		"parent_user_id": true, "user_id": true, "actor_user_id": true,
	}
	for i := 0; i < md.Fields().Len(); i++ {
		if name := string(md.Fields().Get(i).Name()); forbidden[name] {
			t.Fatalf("CreateManagedChildAccountRequest must not carry a caller identity field, found %q", name)
		}
	}
}
