package apps

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type servesSettings struct {
	provider Provider
	err      error
}

func (s servesSettings) Provider(context.Context) (Provider, error) { return s.provider, s.err }

func TestServes(t *testing.T) {
	t.Parallel()
	broken := errors.New("the settings cannot be read")
	for name, tt := range map[string]struct {
		settings   servesSettings
		oidc, saml bool
		err        error
	}{
		"nothing":                         {},
		"OpenID Connect alone":            {settings: servesSettings{provider: Provider{On: true}}, oidc: true},
		"both":                            {settings: servesSettings{provider: Provider{On: true, SAMLOn: true}}, oidc: true, saml: true},
		"SAML where no app may be opened": {settings: servesSettings{provider: Provider{SAMLOn: true}}},
		"settings that cannot be read":    {settings: servesSettings{provider: Provider{On: true}, err: broken}, err: broken},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			oidc, saml, err := New(Deps{Settings: tt.settings}).Serves(t.Context())
			require.ErrorIs(t, err, tt.err)
			assert.Equal(t, tt.oidc, oidc)
			assert.Equal(t, tt.saml, saml)
		})
	}
}
