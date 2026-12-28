package connect

import (
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/directory"
)

// directoryProto is a company's directory as its admins see it. It never holds the token. When it was last heard from
// stays also after its token was revoked, and a row without a token says nothing of when one was made.
func directoryProto(s directory.State) *identitypb.Directory {
	pb := &identitypb.Directory{
		ActivePeople: intToProtoInt32(s.ActivePeople),
		ScimUrl:      s.URL,
		HoldAbove:    s.HoldAbove,
		Waiting:      intToProtoInt32(s.Waiting),
	}
	if s.Token == nil {
		return pb
	}
	pb.LastHeardAt = msToTimestamp(s.Token.LastHeardAtMs)
	if len(s.Token.TokenSHA256) > 0 {
		pb.Set, pb.SetAt = true, msToTimestamp(s.Token.SetAtMs)
	}
	return pb
}

// projectTokenProto is whether a project's own directory has a token, and since when.
func projectTokenProto(t directory.ProjectToken) *identitypb.SCIMTokenStatus {
	return &identitypb.SCIMTokenStatus{Set: t.Set, SetAtMs: t.SetAtMs}
}
