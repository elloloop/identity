package service

import (
	"fmt"
	"slices"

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
	// in the refusal.
	Setting string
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

var integrationSourceSettings = []integrationSourceSetting{
	{
		Path:                       "phone.whatsapp.source",
		Source:                     func(c ProjectConfig) string { return c.Phone.WhatsApp.source() },
		OwnersMayChooseHostDefault: func(c *config.Config) bool { return c.TemplateMessageOwnersMayChooseHostDefault },
		Setting:                    config.EnvTemplatemsgOwnersMayChooseHostDefault,
		InUse:                      func(c ProjectConfig) bool { return slices.Contains(c.Phone.Channels, PhoneChannelMessage) },
		HostHasDefault:             func(h HostDefaults) bool { return h.TemplateMessages },
		AdoptionStep:               adoptionStepName,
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
}

// sourceForProject is the source a project's setting resolves to: the one it
// stored, except that the default project takes host_default for a setting it
// uses and never chose a source for. The server's environment configured the
// default project before projects had settings of their own, so where its
// stored config says nothing, an empty config included, the host's defaults
// are its own. Every other project shares nothing unless its source says so.
func sourceForProject(stored string, defaultProject, inUse bool) string {
	if stored == "" && defaultProject && inUse {
		return IntegrationSourceHostDefault
	}
	return stored
}

// resolvedSource is the source the setting resolves to in a project whose
// config is c (sourceForProject).
func (s integrationSourceSetting) resolvedSource(c ProjectConfig, defaultProject bool) string {
	return sourceForProject(s.Source(c), defaultProject, s.InUse(c))
}

// refuseUnpermittedHostDefaults refuses a change a project's member makes to
// host_default for an integration whose host has not let owners choose it. A
// project already on the host default keeps it through unrelated edits. It
// compares the sources the project resolves to (sourceForProject), so in the
// default project, where an unset source is the host's default, clearing a
// source the project chose is moving it to host_default too.
// cfg is the server's configuration; nil permits nothing.
func refuseUnpermittedHostDefaults(current, next ProjectConfig, defaultProject bool, cfg *config.Config) error {
	for _, setting := range integrationSourceSettings {
		if setting.resolvedSource(next, defaultProject) != IntegrationSourceHostDefault ||
			setting.resolvedSource(current, defaultProject) == IntegrationSourceHostDefault {
			continue
		}
		if cfg != nil && setting.OwnersMayChooseHostDefault(cfg) {
			continue
		}
		return fmt.Errorf("%w: %s %q is the operator's to assign unless the server sets %s",
			ErrPermissionDenied, setting.Path, IntegrationSourceHostDefault, setting.Setting)
	}
	return nil
}
