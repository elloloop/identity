package app

import (
	"github.com/elloloop/identity/internal/merging"
	"github.com/elloloop/identity/internal/store"
)

// makeMerging makes two accounts of one person becoming one. Whether a project lets people do so is in its ways, which
// the area reads itself.
func makeMerging(h *host, a *areas) error {
	return put("merging", &a.merging.Service, merging.New, merging.Deps{
		DB:             h.db,
		Merges:         store.NewMerges(h.db),
		Users:          store.NewUsers(h.db),
		Identifiers:    store.NewIdentifiers(h.db),
		Marks:          store.NewCredentialsUnderTenant(h.db),
		Passkeys:       store.NewPasskeys(h.db),
		Totp:           store.NewTotpSecrets(h.db),
		RecoveryCodes:  store.NewRecoveryCodes(h.db),
		ResetTokens:    store.NewPasswordResetTokens(h.db),
		Attached:       store.NewAttachedLogins(h.db),
		AppPasswords:   store.NewAppPasswords(h.db),
		Tenants:        store.NewTenants(h.db),
		Memberships:    store.NewMemberships(h.db),
		MemberRemovals: store.NewMemberRemovals(h.db),
		Groups:         store.NewGroups(h.db),
		NonHumans:      store.NewNonHumanAccounts(h.db),
		NonHumanKeys:   store.NewNonHumanKeys(h.db),
		Directory:      store.NewDirectoryPeople(h.db),
		AppLines:       store.NewAppLines(h.db),
		Languages:      store.NewAccountLanguages(h.db),
		Accounts:       &a.account,
		Sessions:       &a.session,
		Ending:         a.ending(),
		Apps:           a.opened(),
		Rules:          &a.tenant,
		Events:         &a.event,
		Proofs:         &a.proof,
		Reach:          &a.session,
		Places:         &a.member,
		Visits:         &a.session,
		Children:       &a.family,
		Now:            h.now,
		Log:            h.log,
	})
}
