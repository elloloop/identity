package app

import (
	"github.com/elloloop/identity/internal/apppassword"
	"github.com/elloloop/identity/internal/store"
)

// makeAppPassword makes the passwords people make for apps that can do no better, such as one that reads mail.
func makeAppPassword(h *host, a *areas) error {
	return put("appPassword", &a.appPassword.Service, apppassword.New, apppassword.Deps{
		DB:          h.db,
		Passwords:   store.NewAppPasswords(h.db),
		Users:       store.NewUsers(h.db),
		Identifiers: store.NewIdentifiers(h.db),
		Memberships: store.NewMemberships(h.db),
		Tenants:     store.NewTenants(h.db),
		Rules:       &a.tenant,
		Events:      &a.event,
		Teller:      &a.message,
		Resources:   servers{h, a},
		Names:       &a.account,
		Reach:       &a.session,
		Now:         h.now,
		Log:         h.log,
	})
}
