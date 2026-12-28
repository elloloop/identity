package service

import (
	"context"
)

// withProject returns a context carrying a resolved project scope, so
// signup auto-formation has a project to attribute the tenant to. The project
// is open-access (these tests exercise tenant auto-formation, not the access
// gate), which under default-DENY must be set explicitly.
func withProject(projectID string) context.Context {
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     projectID,
		Access:        ProjectAccessConfig{Mode: AccessModeOpen},
		AgeGate:       ProjectAgeGateConfig{Source: IntegrationSourceHostDefault},
	}))
}
