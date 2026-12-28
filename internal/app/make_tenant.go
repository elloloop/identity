package app

import (
	"context"

	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/tenant"
)

// makeTenant makes companies: their rules, domains, addresses, groups and the list of what their admins did.
func makeTenant(h *host, a *areas) error {
	return put("tenant", &a.tenant.Service, tenant.New, tenant.Deps{
		DB:          h.db,
		Tenants:     store.NewTenants(h.db),
		Rules:       store.NewTenantRules(h.db),
		Domains:     store.NewDomains(h.db),
		Attempts:    store.NewDomainAttempts(h.db),
		Addresses:   store.NewTenantAddresses(h.db),
		Audit:       store.NewTenantAudit(h.db),
		Groups:      store.NewGroups(h.db),
		AppLines:    store.NewAppLines(h.db),
		Places:      store.NewMemberships(h.db),
		Invitations: store.NewTenantInvitations(h.db),
		Projects:    &a.settings,
		Accounts:    &a.account,
		Sessions:    &a.session,
		Members:     &a.member,
		Leaving:     &a.member,
		Waiting:     &a.directory,
		NonHumans:   &a.nonHuman,
		Passes:      &a.appPassword,
		Apps:        a.opened(),
		Connections: &a.connection,
		Events:      &a.event,
		Teller:      &a.message,
		Attached:    &a.attach,
		Visitors:    &a.session,
		People:      companyPeople{a},
		Roles:       &a.member,
		Passwords:   &a.account,
		Names:       &a.words,
		Providers:   h.kept.oauth,
		Guardians:   &a.family,
		AdminRoles:  adminRoles{nonHumanPolicies{h, a}},
		PublicMail:  h.cfg,
		Records:     h.records,
		RepairsOnly: gate.RepairsOnly,
		Limits:      tenantLimits(h),
		Now:         h.now,
		Log:         h.log,
	})
}

// adminRoles says whether a project lets its non-human identities be admins of a company.
type adminRoles struct{ policies nonHumanPolicies }

func (r adminRoles) NonHumans(ctx context.Context) (bool, error) {
	policy, err := r.policies.NonHuman(ctx)
	if err != nil {
		return false, err
	}
	return policy.AdminRoles, nil
}
