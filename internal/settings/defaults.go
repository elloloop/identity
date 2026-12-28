package settings

import (
	"encoding/json"
	"reflect"
	"slices"
	"sync"

	"github.com/elloloop/identity/internal/identity"
)

// The words of the settings that take one of a few.
const (
	basicAuthAppPasswords   = "app_passwords"
	basicAuthTenantPassword = "tenant_password_too"

	companiesNone   = "none"
	companiesPeople = "people"
	companiesStaff  = "staff"

	domainsByCompanies = "companies"
	domainsByStaff     = "staff"

	ownAny        = "any"
	ownPublicMail = "public_mail"

	keptAll          = "all"
	keptDigestOfWork = "digest_of_work"

	// SourceProject and SourceHost say whether a look shows the server's values for what the project leaves empty.
	SourceProject = "project"
	SourceHost    = "host_default"
)

const (
	hourSeconds = 60 * 60
	daySeconds  = 24 * hourSeconds
)

// DefaultWays is what a project allows where neither it nor the server's settings say otherwise. Each call returns
// values of its own, so nobody who changes one changes the default.
func DefaultWays() identity.ProjectWays {
	return identity.ProjectWays{
		Allowed: []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
			identity.WayProvider, identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
		},
		TwoSteps:                   false,
		MaxEmails:                  5,
		MaxPhones:                  2,
		MaxProviders:               5,
		AppPasswords:               false,
		BasicAuth:                  basicAuthAppPasswords,
		Companies:                  companiesStaff,
		DomainsVerifiedBy:          domainsByCompanies,
		CompanySignIn:              true,
		DefaultRule:                json.RawMessage(`{"guests_allowed":true,"guests_elsewhere":"anywhere","non_human":{"may_add":"owners_and_admins"}}`),
		AdminsMayChange:            RuleNames(),
		OwnAddresses:               ownAny,
		AddressInTokens:            true,
		AddressesListed:            true,
		AddressesKept:              keptAll,
		DomainAddressesBeforeStaff: 20,
		MailDomains:                []string{},
		DirectoryHoldAbove:         20,
		NonHumanKeyMaxAgeSeconds:   90 * daySeconds,
		RuleTriesADay:              50,
		TenantApps:                 10,
		AttachedUnusedDays:         90,
		MergeAccounts:              false,
		Times: identity.Times{
			RecentSeconds:               900,
			ProofSeconds:                600,
			OneCallSeconds:              900,
			ReplaySeconds:               60,
			TenantTokenSeconds:          300,
			TenantAccountTokenSeconds:   60,
			NewAddressDays:              30,
			BreakGlassSeconds:           900,
			DirectoryHoldSeconds:        600,
			ProofKeptSeconds:            daySeconds,
			EventsKeptDays:              30,
			RequestKeptSeconds:          daySeconds,
			SetupCodeSeconds:            hourSeconds,
			AuditKeptDays:               400,
			DigestKeyDays:               90,
			PhoneQuietDays:              90,
			RecoveryHoldDays:            7,
			DirectoryTokenBeforeSeconds: daySeconds,
		},
		Programs: identity.ProgramSettings{
			On:                  false,
			KnownBy:             []string{identity.ProgramByAddress, identity.ProgramByRegistration, identity.ProgramByApp},
			RegisteredWeb:       false,
			Codes:               false,
			TokensByHand:        false,
			TokenSeconds:        300,
			LongestDays:         0,
			UnusedDays:          90,
			ByHandDays:          365,
			MostGrants:          100,
			RegistrationsAnHour: 20,
		},
	}
}

// DefaultLook is the look of a project that set none: it shows no name, no mark and no sender, and nothing of the
// server's.
func DefaultLook() identity.ProjectLook {
	return identity.ProjectLook{
		Source:            SourceProject,
		LogoHosts:         []string{},
		Stopped:           []string{},
		CodeInSubject:     true,
		ReportsBeforeHold: 3,
		ReportsPerHundred: 2,
		ReportDays:        7,
	}
}

// RuleShape is what ways.default_rule may hold: the parts of a company's rule that are the same for every company. The
// owners who may come in past the rule, the companies its addresses may be used at, the rules for some of its groups, the
// groups whose members may use programs, and whether its people attach a phone or an address of their own are each
// company's to say.
type RuleShape struct {
	Members             identity.DoorRule     `json:"members"`
	Guests              identity.DoorRule     `json:"guests"`
	Ours                identity.DoorRule     `json:"ours"`
	Children            identity.DoorRule     `json:"children"`
	GuestsAllowed       bool                  `json:"guests_allowed"`
	GuestsElsewhere     string                `json:"guests_elsewhere"`
	GuestsEndAfterDays  int32                 `json:"guests_end_after_days"`
	AppPasswordsAllowed bool                  `json:"app_passwords_allowed"`
	PasswordMinLength   int32                 `json:"password_min_length"`
	AddressWays         []string              `json:"address_ways"`
	AddressProviders    []string              `json:"address_providers"`
	NonHuman            identity.NonHumanRule `json:"non_human"`
	Programs            identity.ProgramRule  `json:"programs"`
}

// RuleNames are the fields of a company's rule its own admins may be let change, by the names the contract uses, such
// as "members.two_steps", in the order of the alphabet. A project starts with all of them. The owners who may come in
// past the rule are not among them, as only owners name them, and neither is the list of these names itself.
func RuleNames() []string { return slices.Clone(ruleNames()) }

var ruleNames = sync.OnceValue(func() []string {
	// Only a company says these, and a project's default none of them.
	names := []string{"attached_addresses_allowed", "attached_phones_allowed", "groups", "guests_elsewhere_tenant_ids"}
	for field := range reflect.TypeFor[RuleShape]().Fields() {
		name := jsonName(field)
		if field.Type.Kind() != reflect.Struct {
			names = append(names, name)
			continue
		}
		for part := range field.Type.Fields() {
			names = append(names, name+"."+jsonName(part))
		}
	}
	slices.Sort(names)
	return names
})
