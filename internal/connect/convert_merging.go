package connect

import (
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/store"
)

// appPasswordProto shows an app password to its owner. The secret is not in it, nor its digest. One that was never used
// has no time of its last use.
func appPasswordProto(p store.AppPasswordFor) *identitypb.AppPassword {
	return &identitypb.AppPassword{
		Id:         p.ID,
		Name:       p.Name,
		Address:    p.Address,
		Resource:   p.Resource,
		CreatedAt:  msToTimestamp(p.CreatedAtMs),
		LastUsedAt: msToTimestamp(p.LastUsedAtMs),
	}
}
