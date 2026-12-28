package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/tenant"
)

// What the project of a context sets, in the words of the area that asks. Each is read when it is asked, so a change
// counts for the next call. A project that cannot be read is an error everywhere here, and never the host's values.

// lookupMs is how long a name server is waited for, wherever this server asks one.
const lookupMs = 5_000

const dayMs = int64(24 * time.Hour / time.Millisecond)

// sectionsOf returns what the project of the context sets.
func sectionsOf(ctx context.Context) (*service.ProjectScope, error) {
	scope := service.ProjectScopeFromContext(ctx)
	if scope == nil {
		return nil, errors.New("the context has no sections of a project")
	}
	return scope, nil
}

// ownersMay returns what the console lets the owners of projects do with a project's people, and with its non-human
// identities. A host without a console has no such owners.
func (h *host) ownersMay(ctx context.Context) (onPeople, onNonHumans []string, err error) {
	if h.kept.console == nil {
		return nil, nil, nil
	}
	onPeople, onNonHumans, err = h.kept.console.OwnerActions(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("reading what the owners of projects may do: %w", err)
	}
	return onPeople, onNonHumans, nil
}

// accountPolicy reads what the project says of passwords, of who makes accounts, and of how they end. Of links that
// set a password one goes to an address in the time that the project sets between two mails.
func accountPolicy(h *host) func(context.Context) (account.Policy, error) {
	bounds := service.NewHostBounds(h.cfg)
	return func(ctx context.Context) (account.Policy, error) {
		scope, err := sectionsOf(ctx)
		if err != nil {
			return account.Policy{}, err
		}
		onPeople, _, err := h.ownersMay(ctx)
		if err != nil {
			return account.Policy{}, err
		}
		policy := scope.AuthPolicy(h.cfg)
		var resetMs int64
		if policy.PasswordResetEnabled() {
			resetMs = policy.PasswordResetExpiry().Milliseconds()
		}
		return account.Policy{
			PasswordMinLength: policy.PasswordMinLength(),
			WrongMost:         policy.MaxFailedLogins(),
			LockMs:            policy.LoginLockout().Milliseconds(),
			ByEmail:           !scope.Accounts.EmailAccountsOff(),
			ByUsername:        scope.Accounts.OwnUsernames() || scope.Accounts.UsernameSignup == service.SignupAdmin,
			AddressDomain:     scope.Accounts.Domain,
			DeletionWaitMs:    int64(bounds.AccountDeletionGraceDaysFor(scope)) * dayMs,
			ResetMs:           resetMs,
			ResetMost:         1,
			ResetWindowMs:     policy.EmailSendCooldown().Milliseconds(),
			OwnersMay:         onPeople,
			ExportLinesMost:   bounds.ExportMaxAuditEventsFor(scope),
			RecoveryAddresses: identity.ProjectOf(ctx).Ways.RecoversByAddress(),
		}, nil
	}
}

// memberLimits reads how many invitations go out, and how long one is good for.
func memberLimits(h *host) func(context.Context) (member.Limits, error) {
	bounds := service.NewHostBounds(h.cfg)
	return func(ctx context.Context) (member.Limits, error) {
		scope, err := sectionsOf(ctx)
		if err != nil {
			return member.Limits{}, err
		}
		// The bounds say since when to count, so the two lengths are how far that lies back.
		nowMs := h.now()
		limits := bounds.InvitationLimitsFor(scope, time.UnixMilli(nowMs))
		return member.Limits{
			LastsMs:      scope.AuthPolicy(h.cfg).TenantInvitationExpiry().Milliseconds(),
			WindowMs:     nowMs - limits.WindowStartMs,
			PerTenant:    limits.MaxPerTenant,
			PerInviter:   limits.MaxPerInviter,
			PerRecipient: limits.MaxPerRecipient,
			AgainMs:      nowMs - limits.ResendCooldownStartMs,
		}, nil
	}
}

// tenantLimits reads how many companies a person makes, and how often one asks for a domain.
func tenantLimits(h *host) func(context.Context) (tenant.Limits, error) {
	bounds := service.NewHostBounds(h.cfg)
	return func(ctx context.Context) (tenant.Limits, error) {
		scope, err := sectionsOf(ctx)
		if err != nil {
			return tenant.Limits{}, err
		}
		most, window := bounds.TenantCreationLimitFor(scope)
		return tenant.Limits{
			MadeMost:         most,
			MadeWindowMs:     window.Milliseconds(),
			AttemptsMost:     h.cfg.TenantDomainAttemptsLimit(),
			AttemptsWindowMs: h.cfg.TenantDomainAttemptsWindow().Milliseconds(),
			LookupMs:         lookupMs,
		}, nil
	}
}

// helpLimits reads how many messages for help one company gets in a day, and how many one network causes.
func helpLimits(h *host) func(context.Context) (message.HelpLimits, error) {
	bounds := service.NewHostBounds(h.cfg)
	return func(ctx context.Context) (message.HelpLimits, error) {
		scope, err := sectionsOf(ctx)
		if err != nil {
			return message.HelpLimits{}, err
		}
		perTenant, perSource := bounds.ManagedHelpLimitsFor(scope)
		return message.HelpLimits{PerTenant: perTenant, PerSource: perSource}, nil
	}
}

// nonHumanPolicies reads what a project says of its non-human identities.
type nonHumanPolicies struct {
	h *host
	a *areas
}

// NonHuman reads it for the project of the context. Where the host has them switched off the rest is read all the
// same, as a page shows it. How long a key may live is among the ways, one setting for every key.
func (p nonHumanPolicies) NonHuman(ctx context.Context) (nonhuman.Policy, error) {
	scope, err := sectionsOf(ctx)
	if err != nil {
		return nonhuman.Policy{}, err
	}
	_, onNonHumans, err := p.h.ownersMay(ctx)
	if err != nil {
		return nonhuman.Policy{}, err
	}
	consoleWithinMs, err := p.consoleWithinMs(ctx)
	if err != nil {
		return nonhuman.Policy{}, err
	}
	section := service.NonHumanPolicyOf(scope)
	return nonhuman.Policy{
		On:                   p.h.cfg.NonHumanIdentitiesEnabled,
		WhoMayCreate:         section.WhoMayCreate,
		MaxPerOwner:          section.MaxPerOwner,
		KeyLongestMs:         identity.ProjectOf(ctx).Ways.NonHumanKeyMaxAgeSeconds * time.Second.Milliseconds(),
		RotationOverlapMs:    section.RotationOverlapMs,
		SelfRotation:         section.SelfRotation,
		EnrolWithinMs:        section.EnrolWithinMs,
		ConsoleEnrolWithinMs: consoleWithinMs,
		TokenLastsSeconds:    section.TokenLastsSeconds,
		DormantMs:            section.DormantMs,
		OrphanGraceMs:        section.OrphanGraceMs,
		AdminRoles:           section.AdminRoles,
		OwnerActions:         onNonHumans,
	}, nil
}

// consoleWithinMs is how recent a proof the console asks for: what its own project says, by which it asks everywhere.
func (p nonHumanPolicies) consoleWithinMs(ctx context.Context) (int64, error) {
	if p.h.kept.console == nil {
		return 0, nil
	}
	console, err := p.a.settings.With(ctx, p.h.cfg.DeveloperProjectID)
	if err != nil {
		return 0, fmt.Errorf("reading the settings of the console's project: %w", err)
	}
	return identity.ProjectOf(console).Ways.Times.RecentSeconds * time.Second.Milliseconds(), nil
}

// ticketsOf makes and reads the short signed notes that a page hands back, such as the one to give a date of birth
// with. They are signed as every token of this server.
func ticketsOf(h *host) family.SignedTickets {
	return family.SignedTickets{
		Signer:           h.signer,
		Tenant:           h.cfg.DefaultTenantID,
		Issuer:           h.cfg.JWTIssuer,
		Audience:         h.cfg.JWTAudience,
		AudienceRequired: h.cfg.JWTRequireAudience,
		ProjectAudience:  h.cfg.JWTProjectAudience,
		Log:              h.log,
	}
}
