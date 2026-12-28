package apps

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
)

// ownersNowhere is a server that was not told where the project's pages are.
type ownersNowhere struct{}

func (ownersNowhere) Of(context.Context) (string, error) { return "", nil }

func TestCheckApart(t *testing.T) {
	t.Parallel()
	told := &Service{d: Deps{Origins: ownersOrigins{}}}
	returns := func(addresses ...string) Registration { return Registration{RedirectURIs: addresses} }
	for name, tt := range map[string]struct {
		s        *Service
		tenantID string
		r        Registration
		refused  bool
	}{
		"a return to a page of the product":         {s: told, tenantID: "acme", r: returns("https://wiki.example.com/back", ownersOrigin+"/auth/oidc"), refused: true},
		"its port and a dot written out":            {s: told, tenantID: "acme", r: returns("https://auth.example.com.:443/auth/oidc"), refused: true},
		"after signing out":                         {s: told, tenantID: "acme", r: Registration{PostLogoutRedirectURIs: []string{ownersOrigin + "/"}}, refused: true},
		"for the answers of SAML":                   {s: told, tenantID: "acme", r: Registration{SAML: &SAMLSettings{ACSURLs: []string{ownersOrigin + "/acs"}}}, refused: true},
		"an app of the product":                     {s: told, r: returns(ownersOrigin + "/auth/oidc")},
		"another host":                              {s: told, tenantID: "acme", r: returns("https://wiki.example.com/back", "https://app.auth.example.com/back")},
		"another port of the host":                  {s: told, tenantID: "acme", r: returns("https://auth.example.com:8443/back")},
		"an app on somebody's own computer":         {s: told, tenantID: "acme", r: returns("http://127.0.0.1/back")},
		"a server that was not told where they are": {s: &Service{d: Deps{Origins: ownersNowhere{}}}, tenantID: "acme", r: returns(ownersOrigin + "/auth/oidc")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := tt.s.checkApart(t.Context(), tt.tenantID, tt.r)
			if tt.refused {
				ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
				return
			}
			require.NoError(t, err)
		})
	}
}
