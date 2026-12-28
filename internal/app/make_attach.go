package app

import (
	"github.com/elloloop/identity/internal/attach"
	"github.com/elloloop/identity/internal/store"
)

// makeAttach makes the phones and addresses a company lets somebody sign in with beside their own account.
func makeAttach(h *host, a *areas) error {
	return put("attach", &a.attach.Service, attach.New, attach.Deps{
		DB:            h.db,
		Attached:      store.NewAttachedLogins(h.db),
		Rules:         &a.tenant,
		Proofs:        &a.proof,
		Sessions:      &a.session,
		Ending:        a.ending(),
		Events:        &a.event,
		Teller:        &a.message,
		MailProviders: h.cfg,
		Now:           h.now,
		Log:           h.log,
	})
}
