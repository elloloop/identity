package service

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
)

// How a human becomes the owner of a project they did not create
// (ProjectConsoleConfig.OwnerAdmission).
const (
	// OwnerAdmissionInvitation mails the address a single-use, expiring link
	// that sets up its developer account and makes it an owner.
	OwnerAdmissionInvitation = "invitation"
	// OwnerAdmissionVerifiedEmail records a claim for the address: the first
	// developer account that proves it becomes the owner.
	OwnerAdmissionVerifiedEmail = "verified_email"
	// OwnerAdmissionExistingAccount appoints a developer account that exists.
	OwnerAdmissionExistingAccount = "existing_account"
)

// What an owner may do to their projects' users
// (ProjectConsoleConfig.OwnerUserActions). Reading the users needs none.
const (
	OwnerUserActionInvite            = "invite"
	OwnerUserActionDeactivate        = "deactivate"
	OwnerUserActionReactivate        = "reactivate"
	OwnerUserActionSendPasswordReset = "send_password_reset"
	OwnerUserActionSetRole           = "set_role"
	OwnerUserActionDelete            = "delete"
)

// What an owner may do to their projects' non-human identities
// (ProjectConsoleConfig.OwnerNonHumanIdentityActions). Reading them, their
// keys and their sessions needs none.
const (
	NonHumanIdentityActionCreate            = "create"
	NonHumanIdentityActionUpdate            = "update"
	NonHumanIdentityActionDeactivate        = "deactivate"
	NonHumanIdentityActionReactivate        = "reactivate"
	NonHumanIdentityActionDelete            = "delete"
	NonHumanIdentityActionTransfer          = "transfer"
	NonHumanIdentityActionAddKey            = "add_key"
	NonHumanIdentityActionRevokeKey         = "revoke_key"
	NonHumanIdentityActionRevokeSessions    = "revoke_sessions"
	NonHumanIdentityActionSetRole           = "set_role"
	NonHumanIdentityActionSetAllowedNetwork = "set_allowed_networks"
	NonHumanIdentityActionSuspendAll        = "suspend_all"
	// NonHumanIdentityActionManageResourceServers registers, deletes and
	// re-keys the resource servers a project's non-human identities are
	// delegated tokens for (RegisterProjectResourceServer and the rest).
	NonHumanIdentityActionManageResourceServers = "manage_resource_servers"
)

// The integrations of a project an owner may change from the console
// (ProjectConsoleConfig.OwnerIntegrations). Reading them needs neither.
const (
	OwnerIntegrationWebhooks = "webhooks"
	OwnerIntegrationSCIM     = "scim"
)

// The console section's numeric settings: the value an unset one takes and
// the range a set one must be in. A project is an isolation shard an
// operator may have to clean up, and ListMyProjects is not paged, which is
// what the project ceiling bounds. The reauthentication floor leaves time to
// act after signing in; its ceiling keeps "recent" under the hour.
const (
	defaultConsoleMaxProjectsPerAccount = 10
	maxConsoleMaxProjectsPerAccount     = 100
	defaultConsoleReauthMaxAgeSeconds   = 900
	minConsoleReauthMaxAgeSeconds       = 60
	maxConsoleReauthMaxAgeSeconds       = 3600
)

var (
	ownerAdmissionMethods = []string{OwnerAdmissionInvitation, OwnerAdmissionVerifiedEmail, OwnerAdmissionExistingAccount}

	// defaultOwnerAdmission leaves verified_email out: it hands a project to
	// whoever first proves the address rather than to someone who accepted,
	// so a host opts in to it.
	defaultOwnerAdmission = []string{OwnerAdmissionInvitation, OwnerAdmissionExistingAccount}

	ownerUserActions = []string{
		OwnerUserActionInvite, OwnerUserActionDeactivate, OwnerUserActionReactivate,
		OwnerUserActionSendPasswordReset, OwnerUserActionSetRole, OwnerUserActionDelete,
	}

	// defaultOwnerUserActions leaves delete out: it cannot be undone, so a
	// host opts in to it.
	defaultOwnerUserActions = []string{
		OwnerUserActionInvite, OwnerUserActionDeactivate, OwnerUserActionReactivate,
		OwnerUserActionSendPasswordReset, OwnerUserActionSetRole,
	}

	// ownerIntegrations are a project's integrations held as rows rather
	// than config sections, so console.owner_editable_settings cannot name
	// them. Owners change both unless the operator keeps them.
	ownerIntegrations = []string{OwnerIntegrationWebhooks, OwnerIntegrationSCIM}

	nonHumanIdentityActions = []string{
		NonHumanIdentityActionCreate, NonHumanIdentityActionUpdate, NonHumanIdentityActionDeactivate,
		NonHumanIdentityActionReactivate, NonHumanIdentityActionDelete, NonHumanIdentityActionTransfer,
		NonHumanIdentityActionAddKey, NonHumanIdentityActionRevokeKey, NonHumanIdentityActionRevokeSessions,
		NonHumanIdentityActionSetRole, NonHumanIdentityActionSetAllowedNetwork, NonHumanIdentityActionSuspendAll,
		NonHumanIdentityActionManageResourceServers,
	}

	// defaultNonHumanIdentityActions leaves delete out, as
	// defaultOwnerUserActions does: it cannot be undone. Everything else is
	// reversible or a way to stop an identity (revoke, suspend), and adding a
	// key is held to a second factor and a recent sign-in anyway.
	defaultNonHumanIdentityActions = slices.DeleteFunc(slices.Clone(nonHumanIdentityActions), func(action string) bool {
		return action == NonHumanIdentityActionDelete
	})

	// defaultOwnerEditableSettings is the part of a project's config its
	// members edit unless the developer project says otherwise (ADR-0022).
	// What it leaves out, and why:
	//
	//   - email_delivery and phone decide what the deployment's mail and
	//     message senders put their name to.
	//   - passkey and products bind the project to app and relying-party
	//     identities an operator vouches for.
	//   - idv sends every person of the project through the host's identity
	//     verification provider, which the host pays for.
	//   - assurance, when the developer project names it, is theirs only in
	//     its web captcha and the endpoints that demand a token
	//     (memberRestrictedFields): the app identities and the Play
	//     service-account key stay the operator's.
	//   - oauth, console and saml_idp are above the ceiling
	//     (ownerSettingsCeiling).
	defaultOwnerEditableSettings = []string{
		"access", "accounts", "age_gate", "anonymous", "branding", "cooldowns", "cors", "guardian",
		"invitations", "jurisdictions", "lifetimes", "links", "login", "managed_help", "rate_limits",
		"recovery_emails", "retention", "return_urls", "sessions", "tenants",
	}

	// ownerSettingsCeiling are the sections no owner_editable_settings may
	// name, each with the reason it stays the host's.
	ownerSettingsCeiling = map[string]string{
		"console":  "it decides what owners may do",
		"oauth":    "it carries provider secrets and lends the deployment's own OAuth clients",
		"saml_idp": "it presents the project to service providers and holds the key it signs with",
	}

	// projectConfigSections are the top-level keys of a project's config.
	projectConfigSections = configSectionNames()
)

// ownerEditableChoices is the sections console.owner_editable_settings may
// name: every section of a project's config but those above the ceiling.
func ownerEditableChoices() []string {
	choices := make([]string, 0, len(projectConfigSections))
	for _, section := range projectConfigSections {
		if _, above := ownerSettingsCeiling[section]; !above {
			choices = append(choices, section)
		}
	}
	return choices
}

// configSectionNames reads ProjectConfig's top-level JSON keys, sorted.
func configSectionNames() []string {
	config := reflect.TypeFor[ProjectConfig]()
	names := make([]string, 0, config.NumField())
	for i := range config.NumField() {
		name, _, _ := strings.Cut(config.Field(i).Tag.Get("json"), ",")
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ProjectConsoleConfig is the console section of a project's config: what the
// console lets project owners do (ADR-0023). It is read from the developer
// project's config alone, since that is the project console accounts belong
// to; in any other project's config it is validated and has no effect.
//
// Each list keeps the difference between unset and empty: unset (absent or
// null) selects the default, and an empty list allows nothing.
type ProjectConsoleConfig struct {
	// SelfServiceProjects lets a console account create projects it owns
	// (CreateProject). Default OFF. Who may sign in to the console is the
	// developer project's access mode, a separate switch.
	SelfServiceProjects bool `json:"self_service_projects"`
	// MaxProjectsPerAccount is how many projects one console account may
	// own, 1 to 100. Unset selects 10.
	MaxProjectsPerAccount int `json:"max_projects_per_account"`
	// OwnerAdmission lists the ways an operator may make someone the owner of
	// a project they did not create: OwnerAdmission* values. Unset selects
	// invitation and existing_account.
	OwnerAdmission []string `json:"owner_admission"`
	// OwnerUserActions lists what an owner may do to their projects' users:
	// OwnerUserAction* values. Unset selects all of them except delete.
	OwnerUserActions []string `json:"owner_user_actions"`
	// OwnerNonHumanIdentityActions lists what an owner may do to their
	// projects' non-human identities: NonHumanIdentityAction* values. It is
	// a list of its own, not more values of OwnerUserActions, because a host
	// decides separately how far an owner reaches into the people of a
	// project and into the services acting for them: delete, set_role and
	// reactivate mean different things on each, and a host that lets owners
	// manage users may still keep their hands off a service's credentials.
	// Unset selects all of them except delete.
	OwnerNonHumanIdentityActions []string `json:"owner_non_human_identity_actions"`
	// OwnerIntegrations lists the integrations of their projects owners may
	// change from the console: OwnerIntegration* values. webhooks covers
	// adding, deleting and re-keying webhook subscriptions, scim issuing and
	// revoking the SCIM token. Reading them needs neither. Unset selects
	// both.
	OwnerIntegrations []string `json:"owner_integrations"`
	// OwnerEditableSettings lists the sections of their projects' config
	// owners may edit. Unset selects defaultOwnerEditableSettings. It never
	// names a section above the ceiling (ownerSettingsCeiling), and accounts
	// and assurance, when named, stay restricted to their member fields
	// (memberRestrictedFields).
	OwnerEditableSettings []string `json:"owner_editable_settings"`
	// ReauthenticationMaxAgeSeconds is how recent an owner's sign-in must be
	// for an action on a project's users, 60 to 3600. Unset selects 900.
	ReauthenticationMaxAgeSeconds int `json:"reauthentication_max_age_seconds"`
}

func (c ProjectConsoleConfig) validate() error {
	if c.MaxProjectsPerAccount < 0 || c.MaxProjectsPerAccount > maxConsoleMaxProjectsPerAccount {
		return fmt.Errorf("%w: console.max_projects_per_account must be between 1 and %d (unset selects %d)",
			ErrInvalidArgument, maxConsoleMaxProjectsPerAccount, defaultConsoleMaxProjectsPerAccount)
	}
	if age := c.ReauthenticationMaxAgeSeconds; age != 0 && (age < minConsoleReauthMaxAgeSeconds || age > maxConsoleReauthMaxAgeSeconds) {
		return fmt.Errorf("%w: console.reauthentication_max_age_seconds must be between %d and %d (unset selects %d)",
			ErrInvalidArgument, minConsoleReauthMaxAgeSeconds, maxConsoleReauthMaxAgeSeconds, defaultConsoleReauthMaxAgeSeconds)
	}
	if err := validateChoices("console.owner_admission", c.OwnerAdmission, ownerAdmissionMethods); err != nil {
		return err
	}
	if err := validateChoices("console.owner_user_actions", c.OwnerUserActions, ownerUserActions); err != nil {
		return err
	}
	if err := validateChoices("console.owner_non_human_identity_actions", c.OwnerNonHumanIdentityActions, nonHumanIdentityActions); err != nil {
		return err
	}
	if err := validateChoices("console.owner_integrations", c.OwnerIntegrations, ownerIntegrations); err != nil {
		return err
	}
	if err := validateChoices("console.owner_editable_settings", c.OwnerEditableSettings, projectConfigSections); err != nil {
		return err
	}
	for _, section := range c.OwnerEditableSettings {
		if reason, above := ownerSettingsCeiling[section]; above {
			return fmt.Errorf("%w: console.owner_editable_settings cannot name %q: %s", ErrInvalidArgument, section, reason)
		}
	}
	return nil
}

// validateChoices refuses a list holding a value outside allowed, or the same
// value twice. Values are matched exactly: a setting that decides who is
// admitted is not guessed at from a near spelling.
func validateChoices(setting string, values, allowed []string) error {
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if !slices.Contains(allowed, value) {
			return fmt.Errorf("%w: %s: %q is not one of %s", ErrInvalidArgument, setting, value, strings.Join(allowed, ", "))
		}
		if seen[value] {
			return fmt.Errorf("%w: %s names %q more than once", ErrInvalidArgument, setting, value)
		}
		seen[value] = true
	}
	return nil
}

// maxProjectsPerAccount is how many projects one console account may own.
func (c ProjectConsoleConfig) maxProjectsPerAccount() int {
	if c.MaxProjectsPerAccount > 0 {
		return c.MaxProjectsPerAccount
	}
	return defaultConsoleMaxProjectsPerAccount
}

// reauthenticationMaxAge is how recent an owner's sign-in must be for an
// action on a project's users.
func (c ProjectConsoleConfig) reauthenticationMaxAge() time.Duration {
	if c.ReauthenticationMaxAgeSeconds > 0 {
		return time.Duration(c.ReauthenticationMaxAgeSeconds) * time.Second
	}
	return defaultConsoleReauthMaxAgeSeconds * time.Second
}

// admits reports whether method is a way an owner may be appointed.
func (c ProjectConsoleConfig) admits(method string) bool {
	return slices.Contains(orDefault(c.OwnerAdmission, defaultOwnerAdmission), method)
}

// allowsUserAction reports whether an owner may take action on a user.
func (c ProjectConsoleConfig) allowsUserAction(action string) bool {
	return slices.Contains(orDefault(c.OwnerUserActions, defaultOwnerUserActions), action)
}

// allowedUserActions is the actions an owner may take on a user, in the order
// ownerUserActions lists them.
func (c ProjectConsoleConfig) allowedUserActions() []string {
	allowed := make([]string, 0, len(ownerUserActions))
	for _, action := range ownerUserActions {
		if c.allowsUserAction(action) {
			allowed = append(allowed, action)
		}
	}
	return allowed
}

// allowsNonHumanIdentityAction reports whether an owner may take action on a
// non-human identity.
func (c ProjectConsoleConfig) allowsNonHumanIdentityAction(action string) bool {
	return slices.Contains(orDefault(c.OwnerNonHumanIdentityActions, defaultNonHumanIdentityActions), action)
}

// allowedNonHumanIdentityActions is the actions an owner may take on a
// non-human identity, in the order nonHumanIdentityActions lists them.
func (c ProjectConsoleConfig) allowedNonHumanIdentityActions() []string {
	allowed := make([]string, 0, len(nonHumanIdentityActions))
	for _, action := range nonHumanIdentityActions {
		if c.allowsNonHumanIdentityAction(action) {
			allowed = append(allowed, action)
		}
	}
	return allowed
}

// allowsIntegration reports whether an owner may change integration from
// the console.
func (c ProjectConsoleConfig) allowsIntegration(integration string) bool {
	return slices.Contains(orDefault(c.OwnerIntegrations, ownerIntegrations), integration)
}

// editableSettings is the sections of their projects' config owners may edit.
func (c ProjectConsoleConfig) editableSettings() []string {
	return orDefault(c.OwnerEditableSettings, defaultOwnerEditableSettings)
}

// orDefault is set, or fallback when set is unset. An empty list is set.
func orDefault(set, fallback []string) []string {
	if set == nil {
		return fallback
	}
	return set
}
