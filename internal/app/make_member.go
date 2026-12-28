package app

import (
	"context"

	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/store"
)

// makeMember makes places in companies: invitations, joining, duties and leaving.
func makeMember(h *host, a *areas) error {
	return put("member", &a.member.Service, member.New, member.Deps{
		DB:                 h.db,
		Memberships:        store.NewMemberships(h.db),
		TenantInvitations:  store.NewTenantInvitations(h.db),
		MemberRemovals:     store.NewMemberRemovals(h.db),
		ProductInvitations: store.NewUserInvitations(h.db),

		Accounts:  &a.account,
		Proofs:    &a.proof,
		Sessions:  &a.session,
		Ending:    a.ending(),
		Rules:     &a.tenant,
		Waiting:   &a.directory,
		NonHumans: &a.nonHuman,
		Passes:    &a.appPassword,
		Apps:      a.opened(),
		Attached:  &a.attach,
		Events:    &a.event,
		Teller:    &a.message,

		Companies:  store.NewTenants(h.db),
		Domains:    store.NewDomains(h.db),
		People:     &a.account,
		Children:   &a.family,
		Passwords:  &a.account,
		Access:     h.own,
		Ages:       &a.family,
		Assurance:  today{h, a},
		Verifier:   verifier{a},
		Visits:     &a.session,
		AppLines:   store.NewAppLines(h.db),
		Groups:     store.NewGroups(h.db),
		Asks:       store.NewProgramAsks(h.db),
		Languages:  &a.words,
		Proving:    a.ending(),
		Reports:    &a.message,
		Relay:      &a.message,
		Owners:     owners{h, a},
		Checks:     addressChecks(h),
		Resets:     setupMails{h},
		Phones:     phoneMatches(h),
		Limits:     memberLimits(h),
		Projects:   &a.settings,
		StandsOver: gate.StandsOver,
		Now:        h.now,
		Log:        h.log,
	})
}

// addressChecks counts the addresses a company asks about before it makes accounts at them.
func addressChecks(h *host) keyed {
	return keyed{
		windows: h.windows, name: "address_checks",
		size: fixed(h.cfg.RateLimitManagedAddressCheckPerTenant, h.cfg.RateLimitWindow()),
	}
}

// phoneMatches counts the times a credential matches phone numbers in one company.
func phoneMatches(h *host) keyed {
	return keyed{
		windows: h.windows, name: "phone_matches",
		size: fixed(h.cfg.RateLimitPhoneMatchPerTenant, h.cfg.RateLimitWindow()),
	}
}

// setupMails counts the set-up links that go to one mailbox. As many go in as long as the project says for the links
// people ask for themselves, so an admin fills no mailbox faster than its owner could.
type setupMails struct{ h *host }

func (s setupMails) Allow(ctx context.Context, key string, n int) (bool, error) {
	policy, err := accountPolicy(s.h)(ctx)
	if err != nil {
		return false, err
	}
	limit := keyed{windows: s.h.windows, name: "setup_mails", size: func(context.Context) (int, int64) {
		return policy.ResetMost, policy.ResetWindowMs
	}}
	return limit.Allow(ctx, key, n)
}
