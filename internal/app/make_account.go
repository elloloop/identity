package app

import (
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/store"
)

// makeAccount makes the people themselves: their names, their passwords and passkeys, and the end of an account.
func makeAccount(h *host, a *areas) error {
	return put("account", &a.account.Service, account.New, account.Deps{
		DB:             h.db,
		Users:          store.NewUsers(h.db),
		Identifiers:    store.NewIdentifiers(h.db),
		Marks:          store.NewCredentialsUnderTenant(h.db),
		Passkeys:       store.NewPasskeys(h.db),
		Authenticators: store.NewTotpSecrets(h.db),
		RecoveryCodes:  store.NewRecoveryCodes(h.db),
		Resets:         store.NewPasswordResetTokens(h.db),
		Visitors:       store.NewVisitors(h.db),
		Renewals:       store.NewRefreshTokens(h.db),
		Proved:         store.NewSessionProofs(h.db),
		Lines:          store.NewAuditEvents(h.db),
		Places:         store.NewMemberships(h.db),
		Companies:      store.NewTenants(h.db),
		Domains:        store.NewDomains(h.db),
		Events:         &a.event,
		Teller:         &a.message,
		Sessions:       &a.session,
		Members:        &a.member,
		Rules:          &a.tenant,
		Waiting:        &a.directory,
		Invitations:    &a.member,
		Apps:           a.opened(),
		AppPasswords:   &a.appPassword,
		Looks:          &a.words,
		Proofs:         &a.proof,
		Ending:         a.ending(),
		Moving:         &a.member,
		Attaching:      &a.attach,
		Languages:      &a.words,
		Reading:        &a.session,
		Digests:        &a.settings,
		PublicMail:     h.cfg,
		Access:         h.own,
		Family:         &a.family,
		NonHumans:      &a.nonHuman,
		Returns:        h.own,
		Ceremonies:     ceremonies{a},
		Tickets:        ticketsOf(h),
		Inviter:        inviter{a},
		Limiter:        h.windows,
		Policies:       accountPolicy(h),
		Later:          h.errands.Later,
		// The bytes that makeWays hands over: what is sealed and digested here is opened and checked there.
		SecretKey: string(h.secretKey),
		Pepper:    string(h.pepper),
		Now:       h.now,
		Log:       h.log,
	})
}
