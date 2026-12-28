package connect

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/directory"
	"github.com/elloloop/identity/internal/identity"
)

const directoryURL = "https://identity.example.com/scim/v2/tenants/acme"

// directoryRow is what is kept of the directory of Acme, changed by change. Its token was made at 1000 and it was heard
// from at 2000.
func directoryRow(change ...func(*identity.DirectoryToken)) *identity.DirectoryToken {
	row := &identity.DirectoryToken{
		ProjectID: "the-project", TenantID: "acme", TokenSHA256: []byte("digest-now"), BeforeSHA256: []byte("digest-before"),
		BeforeUntilMs: 5000, SetBy: "the-setter", SetAtMs: 1000, LastHeardAtMs: 2000, HoldAbove: 25,
	}
	for _, c := range change {
		c(row)
	}
	return row
}

func TestDirectoryProto(t *testing.T) {
	t.Parallel()
	at := func(ms int64) *timestamppb.Timestamp { return timestamppb.New(time.UnixMilli(ms)) }
	for name, test := range map[string]struct {
		state directory.State
		want  *identitypb.Directory
	}{
		"never had one": {
			directory.State{URL: directoryURL},
			&identitypb.Directory{ScimUrl: directoryURL},
		},
		"one not heard from": {
			directory.State{Token: directoryRow(func(row *identity.DirectoryToken) { row.LastHeardAtMs = 0 }), HoldAbove: 25, URL: directoryURL},
			&identitypb.Directory{Set: true, SetAt: at(1000), HoldAbove: 25, ScimUrl: directoryURL},
		},
		"heard from": {
			directory.State{Token: directoryRow(), ActivePeople: 40, Waiting: 3, HoldAbove: 25, URL: directoryURL},
			&identitypb.Directory{
				Set: true, SetAt: at(1000), LastHeardAt: at(2000), ActivePeople: 40, Waiting: 3, HoldAbove: 25, ScimUrl: directoryURL,
			},
		},
		"revoked": {
			directory.State{
				Token:        directoryRow(func(row *identity.DirectoryToken) { row.TokenSHA256, row.BeforeSHA256, row.BeforeUntilMs = nil, nil, 0 }),
				ActivePeople: 40, HoldAbove: 25, URL: directoryURL,
			},
			&identitypb.Directory{LastHeardAt: at(2000), ActivePeople: 40, HoldAbove: 25, ScimUrl: directoryURL},
		},
		"the project's number": {
			directory.State{Token: directoryRow(func(row *identity.DirectoryToken) { row.HoldAbove = 0 }), URL: directoryURL},
			&identitypb.Directory{Set: true, SetAt: at(1000), LastHeardAt: at(2000), ScimUrl: directoryURL},
		},
	} {
		got := directoryProto(test.state)
		assert.True(t, proto.Equal(test.want, got), "%s: want %v\ngot  %v", name, test.want, got)
		for _, kept := range []string{"digest", "the-setter"} {
			assert.NotContains(t, prototext.Format(got), kept, name)
		}
	}
}

func TestProjectTokenProto(t *testing.T) {
	t.Parallel()
	callsSame(t, &identitypb.SCIMTokenStatus{}, projectTokenProto(directory.ProjectToken{}))
	callsSame(t, &identitypb.SCIMTokenStatus{Set: true, SetAtMs: 1000}, projectTokenProto(directory.ProjectToken{Set: true, SetAtMs: 1000}))
}
