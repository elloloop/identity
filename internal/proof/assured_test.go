package proof

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// assuredAsked notes the names a proof is asked for by, and refuses the one in refuses.
type assuredAsked struct {
	People
	refuses string
	refusal error
	asked   []string
	tokens  []string
}

func (a *assuredAsked) Assured(_ context.Context, endpoint, token string) error {
	a.asked = append(a.asked, endpoint)
	a.tokens = append(a.tokens, token)
	if endpoint == a.refuses {
		return a.refusal
	}
	return nil
}

func TestAssuredAsksByTheNamesOfTheWay(t *testing.T) {
	const address = "sam@acme.example"
	for name, tc := range map[string]struct {
		start identity.Start
		asked []string
	}{
		"a password": {identity.Start{Way: identity.WayPassword, Address: address}, []string{"password_login"}},
		"a mailed code": {
			identity.Start{Way: identity.WayEmailCode, Address: address}, []string{"email_login_code"},
		},
		"a phone code": {
			identity.Start{Way: identity.WayPhoneCode, Address: "+441234567890"}, []string{"email_login_code"},
		},
		"a mailed code with a link": {
			identity.Start{Way: identity.WayEmailCode, Address: address, RedirectURI: "https://app.example/in"},
			[]string{"email_login_code", "magic_link"},
		},
		"a passkey":       {identity.Start{Way: identity.WayPasskey, Address: address}, nil},
		"nobody is named": {identity.Start{Way: identity.WayPassword}, nil},
		"only spaces":     {identity.Start{Way: identity.WayPassword, Address: "  "}, nil},
		"a name the account holds": {
			identity.Start{Way: identity.WayPassword, Address: address, IdentifierID: "id-1"}, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			people := &assuredAsked{}
			s := &Service{People: people}
			require.NoError(t, s.Assured(context.Background(), tc.start, "the-token"))
			assert.Equal(t, tc.asked, people.asked)
			for _, token := range people.tokens {
				assert.Equal(t, "the-token", token)
			}
		})
	}
}

func TestAssuredRefusesWhereAnyOfTheNamesDoes(t *testing.T) {
	refused := errors.New(SayNotAssured)
	start := identity.Start{Way: identity.WayEmailCode, Address: "sam@acme.example", RedirectURI: "https://app.example/in"}
	for _, endpoint := range []string{"email_login_code", "magic_link"} {
		s := &Service{People: &assuredAsked{refuses: endpoint, refusal: refused}}
		assert.ErrorIs(t, s.Assured(context.Background(), start, ""), refused, endpoint)
	}
}
