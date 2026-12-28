package connect

import (
	"context"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/service"
)

const settingsDayMs = int64(24 * 60 * 60 * 1000)

// Ages returns what the project of the context asks about the age of its people. A value is the server's only where
// the project's own source for it says host_default. It serves family.Settings.
func (p projectSettings) Ages(ctx context.Context) (family.AgeRules, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return family.AgeRules{}, err
	}
	shared := scope.AgeGate.Source == service.IntegrationSourceHostDefault
	keepLess := scope.AgeGate.MinorDataMinimization || shared && p.cfg.MinorDataMinimization
	return family.AgeRules{
		Bands:               p.cfg.AgeGateEnabled,
		DateOfBirthRequired: scope.AgeGate.RequireDOB || shared && p.cfg.AgeGateRequireDOB,
		KeepLess:            p.cfg.AgeGateEnabled && keepLess,
		Markets:             marketsOf(scope.Jurisdictions),
		DefaultMarket:       scope.Jurisdictions.Default,
		Otherwise:           p.agesOtherwise(scope.Jurisdictions.Source),
		GuardianKnownAdult:  scope.Guardian.RequireAdultProfile,
		GuardianUnproved: p.cfg.GuardianStepUpAllowNoPassword && !scope.Guardian.RequireStepUp &&
			scope.Guardian.Source == service.IntegrationSourceHostDefault,
		CheckRequired:  scope.RequiresIdentityCheck(p.cfg),
		ProductMinimum: scope.Products[service.ProductFromContext(ctx)].MinimumAgeBand,
	}, nil
}

// marketsOf returns the lines a project draws by market, or nil where it draws none.
func marketsOf(j service.ProjectJurisdictionsConfig) map[string]family.Thresholds {
	if len(j.Thresholds) == 0 {
		return nil
	}
	markets := make(map[string]family.Thresholds, len(j.Thresholds))
	for code, lines := range j.Thresholds {
		markets[code] = family.Thresholds{ChildMaxAge: lines.ChildMaxAge, AdultAge: lines.AdultAge}
	}
	return markets
}

// agesOtherwise returns the lines of a project that draws none itself: the server's where it shares them, else the
// ones every server is built with.
func (p projectSettings) agesOtherwise(source string) family.Thresholds {
	if source == service.IntegrationSourceHostDefault {
		return family.Thresholds{ChildMaxAge: p.cfg.AgeGateChildMaxAge, AdultAge: p.cfg.AgeGateAdultAge}
	}
	return family.Thresholds{ChildMaxAge: config.DefaultAgeGateChildMaxAge, AdultAge: config.DefaultAgeGateAdultAge}
}

// Limits returns how much guessing and sending the project of the context takes, and by which of the older ways an
// account may be made. It is proof.Deps.Limits.
func (p projectSettings) Limits(ctx context.Context) (proof.Limits, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return proof.Limits{}, err
	}
	policy := scope.AuthPolicy(p.cfg)
	return proof.Limits{
		CodeTries:         intToProtoInt32(int(policy.MaxEmailCodeAttempts())),
		PhoneCodeTries:    intToProtoInt32(int(policy.MaxPhoneCodeAttempts())),
		NameTries:         policy.CodeGuessBudget(),
		WindowMs:          config.CodeGuessWindow.Milliseconds(),
		EmailAgainMs:      policy.EmailSendCooldown().Milliseconds(),
		PhoneAgainMs:      policy.PhoneCodeCooldown().Milliseconds(),
		ProvedAddress:     policy.RequireVerifiedEmail(),
		RecoveryAddresses: identity.ProjectOf(ctx).Ways.RecoversByAddress(),
		CodeSignUp:        policy.PasswordlessSignupEnabled(),
		PasswordSignUp:    policy.PasswordSignupEnabled(),
		UsernameSignUp:    scope.Accounts.OwnUsernames(),
		PasskeySignUp:     policy.PasskeySignupEnabled(),
		Anonymous:         scope.Anonymous.Enabled,
		AnonymousKeptMs:   int64(service.NewHostBounds(p.cfg).AnonymousRetentionDaysFor(scope)) * settingsDayMs,
	}, nil
}
