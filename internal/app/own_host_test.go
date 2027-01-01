package app

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

func TestAtOwnHost(t *testing.T) {
	t.Parallel()
	const own = "auth.acme.example, identity.example"
	for name, tt := range map[string]struct {
		own, host string
		named     bool
		want      string
	}{
		"a host of its own":                       {own: own, host: "identity.example", want: "Acme"},
		"a host of nobody's":                      {own: own, host: "auth.nobody.example"},
		"no host":                                 {own: own},
		"a server that was told no address":       {host: "auth.nobody.example", want: "Acme"},
		"a request that says which project it is": {own: own, host: "auth.nobody.example", named: true, want: "Acme"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme", Look: identity.ProjectLook{Name: "Acme"}})
			ctx = service.WithRequestHost(ctx, tt.host)
			if !tt.named {
				ctx = middleware.WithProjectUnnamed(ctx)
			}
			var shown identity.Project
			cfg := &config.Config{DefaultProjectAuthDomains: tt.own}
			page := atOwnHost(cfg, func(_ http.ResponseWriter, r *http.Request) {
				shown = identity.ProjectOf(r.Context())
			})
			page(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, "/company/x/return", http.NoBody))
			assert.Equal(t, "acme", shown.ID, "it stays in the project")
			assert.Equal(t, tt.want, shown.Look.Name)

			settings := pagesAtOwnHost{Settings: identityconnect.NewProjectApps(cfg, nil, nil), cfg: cfg}
			assert.Equal(t, apppages.Look{Name: tt.want, Nobodys: tt.want == ""}, settings.Look(ctx), "the pages of sign-in")
		})
	}
}
