package app

import (
	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/store"
)

// makeConnection makes the providers companies sign in with, and the way in through them. It comes before proof,
// which asks it for its name.
func makeConnection(h *host, a *areas) error {
	return put("connection", &a.connection.Service, connection.New, connection.Deps{
		DB:          h.db,
		Connections: store.NewSignInConnections(h.db),
		Attempts:    &a.proof,
		Domains:     store.NewDomains(h.db),
		Places:      &a.member,
		WaysLeft:    &a.tenant,
		Subjects:    &a.account,
		Names:       store.NewIdentifiers(h.db),
		Events:      &a.event,
		Projects:    &a.settings,
		Rules:       &a.tenant,
		Accounts:    &a.account,
		Issuers:     h.issuers,
		Origins:     h.own,
		Returns:     h.own,
		HTTP:        h.client,
		SecretKey:   h.secretKey,
		Now:         h.now,
		Log:         h.log,
	})
}
