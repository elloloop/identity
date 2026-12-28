package identity

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOpensCompaniesOnly(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		claims Claims
		want   bool
	}{
		"in a company":                        {claims: Claims{Opens: OpensTenants}, want: true},
		"before a company is picked":          {claims: Claims{Purpose: "pick_tenant"}, want: true},
		"of an account that is open":          {claims: Claims{Opens: OpensAccount}},
		"that is for another thing to do yet": {claims: Claims{Purpose: "second_step"}},
		"that says nothing":                   {},
	} {
		assert.Equal(t, tt.want, tt.claims.OpensCompaniesOnly(), "a token %s", name)
	}
}
