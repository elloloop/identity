package app

import (
	"net/http"
	"slices"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// atOwnHost serves a page that names the project only where the request came to a host of its own. One to a host that no
// project has runs in the default one, whose name would stand at an address that is nobody's, such as that of a product
// which is not set up yet. A server that was told no address of its default project serves one product alone, and names
// it everywhere.
func atOwnHost(cfg *config.Config, page http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		own := cfg.DefaultProjectAuthDomainList()
		if middleware.ProjectUnnamed(ctx) && len(own) > 0 && !slices.Contains(own, service.RequestHostFromContext(ctx)) {
			p := identity.ProjectOf(ctx)
			p.Look = identity.ProjectLook{}
			r = r.WithContext(identity.WithProject(ctx, p))
		}
		page(w, r)
	}
}
