package app

import (
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/store"
)

// makeNonHuman makes identities that are no person: their owners, their keys and their sessions.
func makeNonHuman(h *host, a *areas) error {
	return put("nonHuman", &a.nonHuman.Service, nonhuman.New, nonhuman.Deps{
		DB:         h.db,
		Accounts:   store.NewNonHumanAccounts(h.db),
		Keys:       store.NewNonHumanKeys(h.db),
		Sessions:   store.NewNonHumanSessions(h.db),
		Assertions: store.NewNonHumanAssertions(h.db),
		Receipts:   store.NewNonHumanReceipts(h.db),
		Doors:      store.NewNonHumanDoors(h.db),

		Events:    &a.event,
		Teller:    &a.message,
		Rules:     &a.tenant,
		Members:   &a.member,
		Ending:    a.ending(),
		Guardians: &a.family,

		Places:   &a.member,
		Policies: nonHumanPolicies{h, a},
		Limiter:  nonHumanIdentityLimiter(h.cfg),
		Tokens:   &a.session,
		Issuer:   h.cfg.JWTIssuer,
		Now:      h.now,
	})
}
