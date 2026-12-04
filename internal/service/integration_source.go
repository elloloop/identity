package service

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/config"
)

// Where a project's integration gets its settings and credentials (ADR-0027).
// Every project belongs to a different person or organisation, so projects
// share nothing by default: an integration uses its own project's values, the
// host's default, or nothing, as the project's source for it says.
const (
	// IntegrationSourceNone is the default: the integration is off, and a
	// send through it is refused with an audited reason.
	IntegrationSourceNone = "none"
	// IntegrationSourceProject uses the project's own settings and secrets.
	// It is refused at config write unless they are complete, and a send
	// fails closed if a secret cannot be read.
	IntegrationSourceProject = "project"
	// IntegrationSourceHostDefault uses what the host configured for every
	// project that may use it (the server's GATEWAY_* values, or a sender an
	// embedder supplied). A send fails closed if the host has none.
	IntegrationSourceHostDefault = "host_default"
)

// integrationSources are the values a project's source setting takes. An
// absent or empty source is IntegrationSourceNone.
var integrationSources = []string{IntegrationSourceNone, IntegrationSourceProject, IntegrationSourceHostDefault}

// validateIntegrationSource holds a source setting to the values it takes.
func validateIntegrationSource(field, source string) error {
	if source != "" && !slices.Contains(integrationSources, source) {
		return fmt.Errorf("%w: %s: unknown source %q (want %q, %q or %q)",
			ErrInvalidArgument, field, source, IntegrationSourceNone, IntegrationSourceProject, IntegrationSourceHostDefault)
	}
	return nil
}

// integrationSourceSetting declares one integration's source setting, and
// the host's say over who may choose its host default. The host decides
// per integration: an operator can always assign the host default, and a
// project's owners can choose it for themselves only where the host's
// setting lets them.
type integrationSourceSetting struct {
	// Path is the source setting's path in config_json.
	Path string
	// Source reads the source from a parsed config.
	Source func(ProjectConfig) string
	// OwnersMayChooseHostDefault reports whether the host lets a project's
	// owners choose the host default for this integration.
	OwnersMayChooseHostDefault func(*config.Config) bool
	// Setting is the server setting behind OwnersMayChooseHostDefault, named
	// in the refusal. Empty where owners can never choose the host default.
	Setting string
	// OwnersMayChooseProject reports whether the host lets a project's owners
	// bring their own account, for an integration where that is the host's
	// decision: one a project's owners could use to pass a check the host
	// enforces. Nil where owners may always bring their own. Where it is set
	// and the host has not let them, the integration's own settings
	// (OwnedSettings) and secrets (Secrets) are the operator's to change.
	OwnersMayChooseProject func(*config.Config) bool
	// ProjectSetting is the server setting behind OwnersMayChooseProject.
	ProjectSetting string
	// OwnedSettings returns the integration's own settings other than its
	// source: everything a project on source project supplies, so that any
	// change to it can be told. Set with OwnersMayChooseProject.
	OwnedSettings func(ProjectConfig) any
	// Secrets names the project secrets that belong to the integration
	// (projectSecretDefs). Set with OwnersMayChooseProject.
	Secrets []string
	// InUse reports whether a project already uses the integration, so that
	// the upgrade that introduced sources leaves it working (AdoptHostDefaults).
	InUse func(ProjectConfig) bool
	// HostHasDefault reports whether the host has a default for the
	// integration.
	HostHasDefault func(HostDefaults) bool
	// AdoptionStep names the upgrade step that adopts the host default for
	// this setting. Each setting has its own, so a setting added by a later
	// release is adopted once on its own first boot, after a deployment has
	// already run the steps of the settings before it.
	AdoptionStep string
}

var integrationSourceSettings = append(append([]integrationSourceSetting{
	{
		Path:                       "phone.whatsapp.source",
		Source:                     func(c ProjectConfig) string { return c.Phone.WhatsApp.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.TemplateMessageOwnersMayChooseHostDefault },
		Setting:                    config.EnvTemplatemsgOwnersMayChooseHostDefault,
		InUse:                      func(c ProjectConfig) bool { return c.Phone.usesMessageChannel() },
		HostHasDefault:             func(h HostDefaults) bool { return h.TemplateMessages },
		AdoptionStep:               adoptionStepName,
	},
	{
		Path:                       "phone.sms.source",
		Source:                     func(c ProjectConfig) string { return c.Phone.SMS.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.SMSOwnersMayChooseHostDefault },
		Setting:                    config.EnvSmsOwnersMayChooseHostDefault,
		// Every project sent codes by SMS through the host's account, unless
		// it switched phone verification off or listed only other channels.
		InUse:          func(c ProjectConfig) bool { return c.Phone.usesSMS() },
		HostHasDefault: func(h HostDefaults) bool { return h.SMS },
		AdoptionStep:   adoptionStepSMS,
	},
	{
		Path:                       "assurance.web.source",
		Source:                     func(c ProjectConfig) string { return c.Assurance.Web.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.AssuranceWebOwnersMayChooseHostDefault },
		Setting:                    config.EnvAssuranceWebOwnersMayChooseHostDefault,
		OwnersMayChooseProject:     func(c *config.Config) bool { return c.AssuranceWebOwnersMayChooseOwn },
		ProjectSetting:             config.EnvAssuranceWebOwnersMayChooseOwn,
		OwnedSettings: func(c ProjectConfig) any {
			web := c.Assurance.Web
			web.Source = ""
			return web
		},
		Secrets: []string{ProjectSecretWebCaptchaSecret},
		// Every project's browsers were checked against the host's captcha.
		InUse:          func(ProjectConfig) bool { return true },
		HostHasDefault: func(h HostDefaults) bool { return h.WebCaptcha },
		AdoptionStep:   adoptionStepWebCaptcha,
	},
	{
		Path:                       "idv.required_source",
		Source:                     func(c ProjectConfig) string { return c.IDV.RequiredSource },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.IDVOwnersMayChooseHostDefault },
		Setting:                    config.EnvIdvOwnersMayChooseHostDefault,
		// Every project was held to GATEWAY_IDV_REQUIRED before the
		// requirement became the project's own, unless it now requires
		// verification itself.
		InUse:          func(c ProjectConfig) bool { return c.IDV.requirementUnset() },
		HostHasDefault: func(h HostDefaults) bool { return h.IDVRequired },
		AdoptionStep:   "host_default_sources.idv_required",
	},
	{
		Path:                       "email_delivery.source",
		Source:                     func(c ProjectConfig) string { return c.EmailDelivery.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.EmailOwnersMayChooseHostDefault },
		Setting:                    config.EnvEmailOwnersMayChooseHostDefault,
		// Every project sent through the host's relay before sources
		// existed, unless it switched email off.
		InUse:          func(c ProjectConfig) bool { return !c.EmailDelivery.Disabled },
		HostHasDefault: func(h HostDefaults) bool { return h.Email },
		AdoptionStep:   "host_default_sources.email",
	},
	{
		Path:                       "idv.source",
		Source:                     func(c ProjectConfig) string { return c.IDV.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.IDVProviderOwnersMayChooseHostDefault },
		Setting:                    config.EnvIdvProviderOwnersMayChooseHostDefault,
		// Every project could verify its people with the host's provider
		// before the provider became the project's own.
		InUse:          func(ProjectConfig) bool { return true },
		HostHasDefault: func(h HostDefaults) bool { return h.IDVProvider },
		AdoptionStep:   "host_default_sources.idv_provider",
	},
	{
		Path:                       "branding.source",
		Source:                     func(c ProjectConfig) string { return c.Branding.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.BrandingOwnersMayChooseHostDefault },
		Setting:                    config.EnvBrandingOwnersMayChooseHostDefault,
		// Every project's email carried the host's branding before it was
		// the project's own.
		InUse:          func(ProjectConfig) bool { return true },
		HostHasDefault: func(h HostDefaults) bool { return h.Branding },
		AdoptionStep:   adoptionStepBranding,
	},
	{
		Path:                       "cors.source",
		Source:                     func(c ProjectConfig) string { return c.CORS.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.CORSOwnersMayChooseHostDefault },
		Setting:                    config.EnvCorsOwnersMayChooseHostDefault,
		InUse:                      func(ProjectConfig) bool { return true },
		HostHasDefault:             func(h HostDefaults) bool { return h.CORSOrigins },
		AdoptionStep:               "host_default_sources.cors",
	},
	{
		Path:                       "passkey.source",
		Source:                     func(c ProjectConfig) string { return c.Passkey.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.PasskeyOwnersMayChooseHostDefault },
		Setting:                    config.EnvPasskeyOwnersMayChooseHostDefault,
		InUse:                      func(c ProjectConfig) bool { return !c.Passkey.hasOwnRelyingParty() },
		HostHasDefault:             func(h HostDefaults) bool { return h.Passkeys },
		AdoptionStep:               "host_default_sources.passkey",
	},
	{
		Path:                       "age_gate.source",
		Source:                     func(c ProjectConfig) string { return c.AgeGate.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.AgeGateOwnersMayChooseHostDefault },
		Setting:                    config.EnvAgegateOwnersMayChooseHostDefault,
		InUse:                      func(ProjectConfig) bool { return true },
		HostHasDefault:             func(h HostDefaults) bool { return h.AgeRules },
		AdoptionStep:               "host_default_sources.age_gate",
	},
	{
		Path:                       "jurisdictions.source",
		Source:                     func(c ProjectConfig) string { return c.Jurisdictions.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.AgeGateOwnersMayChooseHostDefault },
		Setting:                    config.EnvAgegateOwnersMayChooseHostDefault,
		InUse:                      func(c ProjectConfig) bool { return !c.Jurisdictions.configured() },
		HostHasDefault:             func(h HostDefaults) bool { return h.AgeBands },
		AdoptionStep:               "host_default_sources.jurisdictions",
	},
	{
		Path:                       "guardian.source",
		Source:                     func(c ProjectConfig) string { return c.Guardian.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.GuardianOwnersMayChooseHostDefault },
		Setting:                    config.EnvGuardianOwnersMayChooseHostDefault,
		InUse:                      func(c ProjectConfig) bool { return !c.Guardian.RequireStepUp },
		HostHasDefault:             func(h HostDefaults) bool { return h.GuardianNoPasswordStepUp },
		AdoptionStep:               "host_default_sources.guardian",
	},
	{
		Path:                       "return_urls.source",
		Source:                     func(c ProjectConfig) string { return c.ReturnURLs.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.OAuthReturnURLsOwnersMayChooseHostDefault },
		Setting:                    config.EnvOauthReturnUrlsOwnersMayChooseHostDefault,
		// Every project's sign-ins returned to the host's list before the
		// list became the project's own.
		InUse:          func(ProjectConfig) bool { return true },
		HostHasDefault: func(h HostDefaults) bool { return h.ReturnURLs },
		AdoptionStep:   "host_default_sources.return_urls",
	},
	{
		Path:   "saml_idp.key_source",
		Source: func(c ProjectConfig) string { return c.SAMLIDP.KeySource },
		// The section is above the owner ceiling, so owners can never choose
		// the host's key: only the operator assigns it.
		OwnersMayChooseHostDefault: func(*config.Config) bool { return false },
		InUse:                      func(c ProjectConfig) bool { return c.SAMLIDP.Enabled },
		HostHasDefault:             func(h HostDefaults) bool { return h.SAMLIDP },
		AdoptionStep:               adoptionStepSAMLIDP,
	},
	{
		Path:                       "links.source",
		Source:                     func(c ProjectConfig) string { return c.Links.Source },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.LinksOwnersMayChooseHostDefault },
		Setting:                    config.EnvLinksOwnersMayChooseHostDefault,
		// Every project's emails and QR codes were built on the host's
		// addresses before they were the project's own.
		InUse:          func(ProjectConfig) bool { return true },
		HostHasDefault: func(h HostDefaults) bool { return h.Links },
		AdoptionStep:   adoptionStepLinks,
	},
}, oauthSourceSettings()...), policyIntegrationSources()...)

// oauthSourceSettings are the OAuth providers' source settings: one per
// built-in provider, in the one adoption step of the area. The section is
// above the owner ceiling (ownerSettingsCeiling), so owners can never choose
// the host's provider: only the operator assigns it.
func oauthSourceSettings() []integrationSourceSetting {
	settings := make([]integrationSourceSetting, 0, len(oauthProviderKeys))
	for _, provider := range oauthProviderKeys {
		settings = append(settings, integrationSourceSetting{
			Path: "oauth." + provider + ".source",
			Source: func(c ProjectConfig) string {
				block, _ := c.OAuth.provider(provider)
				return declaredSource(block)
			},
			OwnersMayChooseHostDefault: func(*config.Config) bool { return false },
			// A project with no block of its own for the provider uses the
			// host's, where the host shares it.
			InUse: func(c ProjectConfig) bool {
				_, own := c.OAuth.provider(provider)
				return !own
			},
			HostHasDefault: func(h HostDefaults) bool { return slices.Contains(h.OAuthHubProviders, provider) },
			AdoptionStep:   adoptionStepOAuth,
		})
	}
	return settings
}

// The upgrade steps that adopt the host default of the SMS account and of the
// web CAPTCHA, each its own (see AdoptionStep).
const (
	adoptionStepSMS        = "host_default_sources.sms"
	adoptionStepWebCaptcha = "host_default_sources.web_captcha"
)

// sourceForProject is the source a project's setting resolves to, and the one
// place that decides it. A source the project stored, none, project or
// host_default, always wins. A project of the host's own (hostsOwnProject)
// takes host_default for a setting it uses and never chose a source for: the
// server's environment configures it, so where its stored config says
// nothing, an empty config included, the host's defaults are its own. Every
// other project gets its empty source back, which each setting reads as its
// own default, and shares nothing with the host unless its source says so.
// cfg is the server's configuration; nil names no project as the host's.
func sourceForProject(cfg *config.Config, projectID, stored string, inUse bool) string {
	if stored == "" && inUse && hostsOwnProject(cfg, projectID) {
		return IntegrationSourceHostDefault
	}
	return stored
}

// hostsOwnProject reports whether projectID is one of the projects the
// server's environment names, and so the host's own: the default project
// (GATEWAY_DEFAULT_PROJECT_ID), the developer project, whose accounts are the
// console's (GATEWAY_DEVELOPER_PROJECT_ID), and the staff project
// (GATEWAY_STAFF_PROJECT_ID). A request with no project of its own is the
// default project's, whatever its id, so that comparison is made as it
// stands; the developer and staff projects exist only where they are named.
func hostsOwnProject(cfg *config.Config, projectID string) bool {
	if cfg == nil {
		return false
	}
	if projectID == cfg.DefaultProjectID {
		return true
	}
	return projectID != "" && (projectID == cfg.DeveloperProjectID || projectID == cfg.StaffProjectID)
}

// resolvedSource is the source the setting resolves to in project projectID,
// whose config is c (sourceForProject).
func (s integrationSourceSetting) resolvedSource(c ProjectConfig, cfg *config.Config, projectID string) string {
	return sourceForProject(cfg, projectID, s.Source(c), s.InUse(c))
}

// ownersMayBringTheirOwn reports whether the host lets a project's owners
// supply the integration's own account and settings. Where the integration
// does not reserve that to the host, they always may. cfg is the server's
// configuration; nil permits nothing.
func (s integrationSourceSetting) ownersMayBringTheirOwn(cfg *config.Config) bool {
	if s.OwnersMayChooseProject == nil {
		return true
	}
	return cfg != nil && s.OwnersMayChooseProject(cfg)
}

// usesHostDefault reports whether a source setting chooses the host's default.
func usesHostDefault(source string) bool { return source == IntegrationSourceHostDefault }

// refuseUnpermittedHostDefaults refuses a change a project's member makes to
// what the host reserves. A source of host_default is refused for an
// integration whose host has not let owners choose it. For one whose host has
// not let owners bring their own (OwnersMayChooseProject), everything the
// integration holds is refused too, not only the choice of source: moving to
// project, and any change to its settings, which a project already on its own
// source, or about to be, could use to pass the check the host enforces.
// Moving to none or to the host default, with the settings as they were, is
// the one change left. A project keeps its source through unrelated edits. It
// compares the sources the project resolves to (sourceForProject), so in a
// project of the host's own, where an unset source is the host's default,
// clearing a source the project chose is moving it to host_default too.
// project is the member's project as its membership was resolved
// (requireMember), so its id is the canonical one: an id as the caller sent
// it, padded or otherwise spelled differently, would miss the host's own
// projects and let their owners clear their way to the host default. A nil
// project permits nothing. cfg is the server's configuration; nil permits
// nothing.
func refuseUnpermittedHostDefaults(project *MemberProject, current, next ProjectConfig, cfg *config.Config) error {
	if project == nil {
		return fmt.Errorf("%w: no resolved project", ErrPermissionDenied)
	}
	for _, setting := range integrationSourceSettings {
		if movesToHostDefault(setting, project.ID, current, next, cfg) && (cfg == nil || !setting.OwnersMayChooseHostDefault(cfg)) {
			if setting.Setting == "" {
				return fmt.Errorf("%w: %s %q is the operator's to assign", ErrPermissionDenied, setting.Path, IntegrationSourceHostDefault)
			}
			return fmt.Errorf("%w: %s %q is the operator's to assign unless the server sets %s",
				ErrPermissionDenied, setting.Path, IntegrationSourceHostDefault, setting.Setting)
		}
		if !setting.ownersMayBringTheirOwn(cfg) && (movesToProject(setting, current, next) || changesOwnSettings(setting, current, next)) {
			return fmt.Errorf("%w: %s is the operator's to change, other than to move it to %q or %q, unless the server sets %s",
				ErrPermissionDenied, strings.TrimSuffix(setting.Path, ".source"), IntegrationSourceNone, IntegrationSourceHostDefault, setting.ProjectSetting)
		}
	}
	return nil
}

// refuseUnpermittedSecret refuses a project member's write to a secret of an
// integration whose own account the host has not let owners bring
// (OwnersMayChooseProject). The secret is part of the account: one the owner
// controls is as good as a setting they do, whatever the source is now. cfg is
// the server's configuration; nil permits nothing.
func refuseUnpermittedSecret(name string, cfg *config.Config) error {
	for _, setting := range integrationSourceSettings {
		if slices.Contains(setting.Secrets, name) && !setting.ownersMayBringTheirOwn(cfg) {
			return fmt.Errorf("%w: %q is the operator's to set unless the server sets %s",
				ErrPermissionDenied, name, setting.ProjectSetting)
		}
	}
	return nil
}

// changesOwnSettings reports whether next changes the integration's own
// settings, the ones a project on its own account supplies (OwnedSettings).
func changesOwnSettings(setting integrationSourceSetting, current, next ProjectConfig) bool {
	return setting.OwnedSettings != nil && !reflect.DeepEqual(setting.OwnedSettings(current), setting.OwnedSettings(next))
}

// movesToHostDefault reports whether next gives the setting the host default
// where current did not.
func movesToHostDefault(setting integrationSourceSetting, projectID string, current, next ProjectConfig, cfg *config.Config) bool {
	return setting.resolvedSource(next, cfg, projectID) == IntegrationSourceHostDefault &&
		setting.resolvedSource(current, cfg, projectID) != IntegrationSourceHostDefault
}

// movesToProject reports whether next puts the setting on the project's own
// account, where current did not, for a setting the host reserves that choice
// of (OwnersMayChooseProject).
func movesToProject(setting integrationSourceSetting, current, next ProjectConfig) bool {
	return setting.OwnersMayChooseProject != nil &&
		setting.Source(next) == IntegrationSourceProject && setting.Source(current) != IntegrationSourceProject
}
