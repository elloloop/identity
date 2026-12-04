package service

import (
	"strings"

	"github.com/elloloop/identity/internal/config"
)

// HostConfiguresPolicy reports, for each policy section, whether the server
// runs with a value in it other than the compiled default: where it does, the
// projects that existed before sources did were running on it, and the upgrade
// gives them the host default so they keep running on it.
func HostConfiguresPolicy(cfg *config.Config, section string) bool {
	for _, v := range config.PolicyValues() {
		if strings.HasPrefix(v.Path, section+settingPathSeparator) && v.HostValue(cfg) != v.Default {
			return true
		}
	}
	return false
}

// policyAdoptionStep is the upgrade step that records the adoption of one
// policy section's host default (section is login, sessions, lifetimes or
// cooldowns). Each section has its own, like every other source setting, so a
// section added by a later release is adopted once on its own first boot.
func policyAdoptionStep(section string) string {
	return adoptionStepName + settingPathSeparator + section
}

// policyIntegrationSources declares the source of each policy section for the
// shared source machinery: who may choose its host default, and the upgrade
// that records it for the projects already on the server's values.
func policyIntegrationSources() []integrationSourceSetting {
	const setting = config.EnvProjectPolicyOwnersMayChooseHostDefault
	owners := func(c *config.Config) bool { return c.ProjectPolicyOwnersMayChooseHostDefault }
	inUse := func(ProjectConfig) bool { return true }
	return []integrationSourceSetting{
		{
			Path:                       "login.source",
			Source:                     func(c ProjectConfig) string { return c.Login.Source },
			OwnersMayChooseHostDefault: owners, Setting: setting, InUse: inUse, AdoptionStep: policyAdoptionStep("login"),
			HostHasDefault: func(h HostDefaults) bool { return h.LoginPolicy },
		},
		{
			Path:                       "sessions.source",
			Source:                     func(c ProjectConfig) string { return c.Sessions.Source },
			OwnersMayChooseHostDefault: owners, Setting: setting, InUse: inUse, AdoptionStep: policyAdoptionStep("sessions"),
			HostHasDefault: func(h HostDefaults) bool { return h.Sessions },
		},
		{
			Path:                       "lifetimes.source",
			Source:                     func(c ProjectConfig) string { return c.Lifetimes.Source },
			OwnersMayChooseHostDefault: owners, Setting: setting, InUse: inUse, AdoptionStep: policyAdoptionStep("lifetimes"),
			HostHasDefault: func(h HostDefaults) bool { return h.Lifetimes },
		},
		{
			Path:                       "cooldowns.source",
			Source:                     func(c ProjectConfig) string { return c.Cooldowns.Source },
			OwnersMayChooseHostDefault: owners, Setting: setting, InUse: inUse, AdoptionStep: policyAdoptionStep("cooldowns"),
			HostHasDefault: func(h HostDefaults) bool { return h.Cooldowns },
		},
	}
}
