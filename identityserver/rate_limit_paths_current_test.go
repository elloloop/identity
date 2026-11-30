package identityserver

import (
	"strings"
	"testing"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// Every per-address limit on a Connect procedure names a procedure that
// exists. A rename that leaves a limit on the old name leaves the renamed
// procedure unlimited, with nothing to say so.
func TestRateLimits_NameProceduresThatExist(t *testing.T) {
	s := startSpoofStack(t)
	procedures := map[string]bool{}
	services := identitypb.File_identity_v1_identity_proto.Services()
	for i := range services.Len() {
		service := services.Get(i)
		methods := service.Methods()
		for j := range methods.Len() {
			procedures["/"+string(service.FullName())+"/"+string(methods.Get(j).Name())] = true
		}
	}
	for _, limit := range s.built.RateLimits {
		prefix := limit.PathPrefix
		if !strings.HasPrefix(prefix, "/identity.v1.") || strings.HasSuffix(prefix, "/") {
			continue
		}
		if !procedures[prefix] {
			t.Errorf("the %s limit names %s, which the proto does not declare", limit.Tag, prefix)
		}
	}
}
