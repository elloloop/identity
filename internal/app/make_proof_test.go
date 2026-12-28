package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/store"
)

// peopleWay is a way to prove who one is that has a name and proves nobody.
type peopleWay struct {
	identity.Prover
	name string
}

func (w peopleWay) Way() string { return w.name }

func TestMakeProof(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "proof", makeProof)
	})

	t.Run("it was handed every way there is, the one of a company too", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil))
		a := peopleAreas(t, h)
		assert.ElementsMatch(t, []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
			identity.WayAuthenticator, identity.WayRecoveryCode, identity.WayCompany,
		}, peopleWays(peopleNeeds[proof.Deps](t, a.proof.Service).Provers))
	})

	for name, tc := range map[string]struct {
		before string
		says   string
	}{
		"the ways are not made yet": {"ways", "the ways to prove who one is are not made yet (ways)"},
		"the sign-in of companies is not made yet": {
			"connection", "what proves a person by their company is not made yet (connection)",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, _ := peopleHost(t, store.New(nil))
			a := peopleBefore(t, h, tc.before)
			require.EqualError(t, makeProof(h, a), tc.says)
			assert.Nil(t, a.proof.Service)
		})
	}
}

func TestEachOnce(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		ways []string
		says string
	}{
		"none":        {},
		"all differ":  {ways: []string{"one", "two", "three"}},
		"two are one": {ways: []string{"one", "two", "one"}, says: "two ways to prove who one is have the name one"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var provers []identity.Prover
			for _, way := range tc.ways {
				provers = append(provers, peopleWay{name: way})
			}
			err := eachOnce(provers)
			if tc.says == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tc.says)
		})
	}
}
