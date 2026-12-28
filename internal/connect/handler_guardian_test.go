package connect

import (
	"testing"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// TestListManagedChildrenRequest_CarriesNoUserID pins the API contract that
// the guardian is always the session user: the request must never grow a
// field a client could use to steer the query at another account.
//
// Pagination fields are fine and deliberately allowed — they bound the
// response, they do not choose whose children it describes. The guard is on
// identity-bearing fields, so it keeps holding as the message grows.
func TestListManagedChildrenRequest_CarriesNoUserID(t *testing.T) {
	md := (&identitypb.ListManagedChildrenRequest{}).ProtoReflect().Descriptor()
	allowed := map[string]bool{"limit": true, "cursor": true}
	for i := 0; i < md.Fields().Len(); i++ {
		name := string(md.Fields().Get(i).Name())
		if !allowed[name] {
			t.Fatalf("ListManagedChildrenRequest grew field %q — the guardian must stay "+
				"the session user, and any new field needs review against that", name)
		}
	}
}
