package proof

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// An account that a chain opens takes the names that were proved by a way that opens a waiting account, and addresses
// before any other. A typed password proves no name.
func TestFirstNames(t *testing.T) {
	t.Parallel()
	phone := identity.Name{Kind: identity.KindPhone, Value: "+15555550100"}
	typed := identity.Name{Kind: identity.KindEmail, Value: "typed@acme.example"}
	mailed := identity.Name{Kind: identity.KindEmail, Value: "mailed@acme.example"}
	company := identity.Name{Kind: identity.KindEmail, Value: "company@acme.example"}
	run := identity.Name{Kind: identity.KindEmail, Value: "run@acme.example"}
	loose := identity.Name{Kind: identity.KindEmail, Value: "loose@acme.example"}
	gone := identity.Name{Kind: identity.KindEmail, Value: "gone@acme.example"}
	by := func(way string, runs bool, names ...identity.Name) step {
		return step{
			attempt: identity.ProofAttempt{Way: way},
			proven:  identity.Proven{Way: way, Names: names, ProviderRunsAccount: runs},
		}
	}
	var held []identity.Identifier
	for _, n := range []identity.Name{phone, typed, mailed, company, run, loose} {
		held = append(held, identity.Identifier{Kind: n.Kind, Value: n.Value, Source: n.Source})
	}

	got := firstNames([]step{
		by(identity.WayPhoneCode, false, phone),
		by(identity.WayPassword, false, typed),
		by(identity.WayEmailCode, false, mailed, gone),
		by(identity.WayCompany, false, company),
		by(identity.WayProvider, true, run),
		by(identity.WayProvider, false, loose),
	}, held)
	assert.Equal(t, []identity.Name{mailed, company, run, phone}, got)
	assert.Empty(t, firstNames(nil, held))
}
