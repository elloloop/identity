package app

import (
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/ways"
)

// makeWays makes the ways to prove who one is: codes, links, passwords, passkeys and providers.
func makeWays(h *host, a *areas) error {
	return put("ways", &a.ways.Service, ways.New, ways.Deps{
		DB:          h.db,
		Challenges:  store.NewPasskeyChallenges(h.db),
		Accounts:    &a.account,
		Rules:       &a.tenant,
		Teller:      &a.message,
		Names:       &a.account,
		Credentials: &a.account,
		Returns:     h.own,
		Mail:        &a.message,
		Senders:     h.kept.texts,
		Providers:   h.kept.oauth,
		Tokens:      h.native,
		Redemptions: store.NewNativeTokenRedemptions(h.db),
		Parties:     h.own,
		SecretKey:   h.secretKey,
		// The digests of the codes people already have are made with it.
		Pepper: h.pepper,
		Now:    h.now,
		Log:    h.log,
	})
}
