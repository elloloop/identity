package middleware

import (
	"strings"
	"testing"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// connectProcedures is every procedure the proto declares, as its Connect
// path.
func connectProcedures(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	services := identitypb.File_identity_v1_identity_proto.Services()
	for i := range services.Len() {
		service := services.Get(i)
		methods := service.Methods()
		for j := range methods.Len() {
			out["/"+string(service.FullName())+"/"+string(methods.Get(j).Name())] = true
		}
	}
	return out
}

// Every exemption names a procedure that exists. A rename that leaves one
// behind is a guard that no longer guards: the old name exempts nothing,
// and the new procedure, which the exemption was meant for, is not exempt;
// or, worse, a later procedure that takes the old name is exempt by
// accident.
func TestAuthExemptPaths_NameProceduresThatExist(t *testing.T) {
	procedures := connectProcedures(t)
	for path := range AuthExemptPaths {
		if !strings.HasPrefix(path, "/identity.v1.") {
			continue
		}
		if !procedures[path] {
			t.Errorf("AuthExemptPaths names %s, which the proto does not declare", path)
		}
	}
}

// Every operator call is JWT-exempt: an operator authenticates with the
// admin secret or a staff token the operator service checks, and has no
// user JWT, so an Admin* call left out of AuthExemptPaths cannot be reached
// with the admin secret at all.
func TestAuthExemptPaths_ExemptEveryOperatorCall(t *testing.T) {
	const operatorPrefix = "/identity.v1.IdentityService/Admin"
	for path := range connectProcedures(t) {
		if strings.HasPrefix(path, operatorPrefix) && !AuthExemptPaths[path] {
			t.Errorf("%s is an operator call missing from AuthExemptPaths", path)
		}
	}
}

// The gate's allowlists name procedures that exist too, for the same
// reason: an allowlist entry left behind by a rename lets nothing through,
// and one that a later procedure takes lets that through unreviewed.
func TestNonHumanIdentityGate_AllowlistsNameProceduresThatExist(t *testing.T) {
	procedures := connectProcedures(t)
	for _, set := range []map[string]bool{nonHumanIdentityAnyRole, nonHumanIdentityAdminSet} {
		for path := range set {
			if !procedures[path] {
				t.Errorf("the gate allows %s, which the proto does not declare", path)
			}
		}
	}
}
