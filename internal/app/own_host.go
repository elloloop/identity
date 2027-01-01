package app

import (
	"context"
	"net/http"
	"slices"

	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// atNobodysHost says whether a request came to a host that no project has. It runs in the default project, whose name
// would stand at an address that is nobody's, such as that of a product which is not set up yet. A server that was told
// no address of its default project serves one product alone, and names it everywhere.
func atNobodysHost(ctx context.Context, cfg *config.Config) bool {
	own := cfg.DefaultProjectAuthDomainList()
	return middleware.ProjectUnnamed(ctx) && len(own) > 0 && !slices.Contains(own, service.RequestHostFromContext(ctx))
}

// atOwnHost serves a page that names the project only at a host of its own.
func atOwnHost(cfg *config.Config, page http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if atNobodysHost(ctx, cfg) {
			p := identity.ProjectOf(ctx)
			p.Look = identity.ProjectLook{}
			ctx = identity.WithProject(ctx, p)
		}
		page(w, r.WithContext(ctx))
	}
}

// pagesAtOwnHost are the settings of the pages of sign-in, which show the project's look only at a host of its own.
type pagesAtOwnHost struct {
	apppages.Settings
	cfg *config.Config
}

func (s pagesAtOwnHost) Look(ctx context.Context) apppages.Look {
	if atNobodysHost(ctx, s.cfg) {
		return apppages.Look{Nobodys: true}
	}
	return s.Settings.Look(ctx)
}
