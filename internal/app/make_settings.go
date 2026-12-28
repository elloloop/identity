package app

import (
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/words"
)

// makeSettings makes the settings of projects, which everything else reads. It is the first.
func makeSettings(h *host, a *areas) error {
	return put("settings", &a.settings.Service, settings.New, settings.Deps{
		DB:         h.db,
		Projects:   store.NewProjects(h.db),
		Names:      store.NewIdentifiers(h.db),
		Events:     &a.event,
		Seals:      h.secrets,
		Scopes:     identityconnect.NewProjectScopes(h.cfg, h.resolver),
		Host:       h.defaults,
		LookFits:   words.CheckLook,
		PublicMail: h.cfg.IsPublicEmailDomain,
		Record:     service.AuthDomainRecord,
		// As long as the resolver remembers a project, so that both are old at the same moment.
		KeepMs: h.cfg.ProjectResolutionCacheTTL().Milliseconds(),
		// Where the host takes no passwords, none of its projects does, whatever its settings say.
		NoPasswords: !h.cfg.AuthAllowLocal,
		Now:         h.now,
	})
}
