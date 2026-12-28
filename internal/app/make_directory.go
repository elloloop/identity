package app

import (
	"github.com/elloloop/identity/internal/directory"
	"github.com/elloloop/identity/internal/store"
)

// makeDirectory makes the directories of companies: who they say is there, and who is not any more.
func makeDirectory(h *host, a *areas) error {
	return put("directory", &a.directory.Service, directory.New, directory.Deps{
		DB:            h.db,
		Tokens:        store.NewDirectoryTokens(h.db),
		People:        store.NewDirectoryPeople(h.db),
		Groups:        store.NewDirectoryGroups(h.db),
		AppLines:      store.NewAppLines(h.db),
		ProjectTokens: store.NewProjectSCIMTokens(h.db),
		Names:         &a.account,
		Users:         store.NewUsers(h.db),
		Keeper:        &a.account,
		Places:        store.NewMemberships(h.db),
		Inviter:       &a.member,
		Origins:       h.own,
		Owners:        h.own,
		Steps:         store.NewUpgradeSteps(h.db),
		Accounts:      &a.account,
		Rules:         &a.tenant,
		Members:       &a.member,
		Leaving:       &a.member,
		Proofs:        &a.proof,
		Projects:      &a.settings,
		Events:        &a.event,
		Apps:          a.opened(),
		Now:           h.now,
		Logger:        h.log,
		Served:        h.cfg.SCIMEnabled,
		MainProject:   h.cfg.DefaultProjectID,
	})
}
