package identityserver

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// bridged returns a function that makes a call over native gRPC, with the messages of its own types, and says where it
// arrived.
func bridged(t *testing.T) func(name string) string {
	t.Helper()
	var arrived string
	conn := dialOverGRPC(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived = r.URL.Path
		w.Header().Set("Content-Type", "application/proto")
	}))
	calls := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService").Methods()
	return func(name string) string {
		arrived = ""
		call := calls.ByName(protoreflect.Name(name))
		in, err := protoregistry.GlobalTypes.FindMessageByName(call.Input().FullName())
		require.NoError(t, err)
		out, err := protoregistry.GlobalTypes.FindMessageByName(call.Output().FullName())
		require.NoError(t, err)
		require.NoError(t, conn.Invoke(t.Context(), "/identity.v1.IdentityService/"+name, in.New().Interface(), out.New().Interface()), name)
		return arrived
	}
}

// TestGRPCBridge_DeclaresEveryRPC pins the native-gRPC surface against the proto: EVERY RPC on IdentityService must
// reach the handler. A host would only find a gap out when a call comes back Unimplemented. The invariant is absolute
// rather than a list of tolerated gaps: an allowlist would let the next omission be waved through by adding a name to
// it, which is the same silent failure one step removed.
func TestGRPCBridge_DeclaresEveryRPC(t *testing.T) {
	t.Parallel()
	arrivedAt := bridged(t)
	calls := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService").Methods()
	require.Positive(t, calls.Len())
	for i := range calls.Len() {
		name := string(calls.Get(i).Name())
		require.Equal(t, "/identity.v1.IdentityService/"+name, arrivedAt(name))
	}
}

// TestGRPCBridge_ManagedMinorSurfaceIsBridged pins the epic's own RPCs
// explicitly, rather than leaving them to the general guard above. The
// guardian surface is the one a host is most likely to drive over native
// gRPC (a parent's dashboard in an embedding application), and
// CompletePasskeyRegistration carries the managed-child enrolment ticket —
// an unbridged one would strand a child's device with no way to enrol.
func TestGRPCBridge_ManagedMinorSurfaceIsBridged(t *testing.T) {
	t.Parallel()
	arrivedAt := bridged(t)

	for _, name := range []string{
		"CreateManagedChildAccount",
		"ListManagedChildren",
		"GetGuardians",
		"GetManagedChildProfile",
		"SetManagedChildPassword",
		"SetManagedChildUsername",
		"RevokeManagedChildSessions",
		"DeactivateManagedChildAccount",
		"ReactivateManagedChildAccount",
		"DeleteManagedChildAccount",
		"GrantParentalConsent",
		"RevokeParentalConsent",
		"SetAccountMarket",
		"SubmitDateOfBirth",
		"CompleteRequiredPasswordChange",
		"BeginPasskeyRegistration",
		"CompletePasskeyRegistration",
	} {
		require.Equal(t, "/identity.v1.IdentityService/"+name, arrivedAt(name))
	}
}
