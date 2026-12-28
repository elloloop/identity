package app

import (
	"context"

	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/store"
)

// makeFamily makes children and their guardians: ages, consents, and the checks of identity a project asks for.
func makeFamily(h *host, a *areas) error {
	return put("family", &a.family.Service, family.New, family.Deps{
		DB:          h.db,
		Guardians:   store.NewGuardians(h.db),
		Consents:    store.NewParentalConsents(h.db),
		Checks:      store.NewIdentityVerifications(h.db),
		Invitations: store.NewGuardianInvitations(h.db),
		Challenges:  store.NewPasskeyChallenges(h.db),
		Users:       store.NewUsers(h.db),
		Names:       &a.account,
		Credentials: &a.account,
		Approvals:   &a.proof,
		Tickets:     ticketsOf(h),
		Checkers:    h.kept.checks,
		Settings:    h.own,
		Accounts:    &a.account,
		Sessions:    &a.session,
		Ending:      a.ending(),
		Members:     &a.member,
		Events:      &a.event,
		Teller:      &a.message,
		Languages:   &a.words,
		Domains:     &a.tenant,
		Limiter:     h.windows,
		Limits:      guardianInvitationLimits(h),
		Now:         h.now,
		Log:         h.log,
	})
}

// guardianInvitationLimits reads how many invitations to look after a child go out. They are held to what the project
// says of the invitations of a company: to whoever gets one it is a mail they did not ask for, either way.
func guardianInvitationLimits(h *host) func(context.Context) (family.InvitationLimits, error) {
	ofCompanies := memberLimits(h)
	return func(ctx context.Context) (family.InvitationLimits, error) {
		limits, err := ofCompanies(ctx)
		if err != nil {
			return family.InvitationLimits{}, err
		}
		return family.InvitationLimits{
			WindowMs: limits.WindowMs, PerInviter: limits.PerInviter, PerRecipient: limits.PerRecipient, AgainMs: limits.AgainMs,
		}, nil
	}
}
