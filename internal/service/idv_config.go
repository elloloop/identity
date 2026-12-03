package service

import (
	"fmt"

	"github.com/elloloop/identity/internal/config"
)

// ProjectIDVConfig is a project's identity-verification policy: whether its
// people must have an approved identity verification before they are given a
// session. One project's requirement never reaches another's users.
//
// The requirement has a source of its own, RequiredSource, rather than the
// section's: the section is where a project's own verification provider
// would also be configured, and that is a different choice from whether
// verification is required.
type ProjectIDVConfig struct {
	// Required makes the project's people pass identity verification before
	// they are given a session. It is the project's own value, in force when
	// RequiredSource is empty or project.
	Required bool `json:"required"`
	// RequiredSource is where the requirement comes from (ADR-0027): project,
	// or empty, for Required; host_default for the server's
	// GATEWAY_IDV_REQUIRED; none for no requirement. Unlike an integration's
	// source, empty reads the project's own value, since a policy has one:
	// not required until the project says otherwise.
	RequiredSource string `json:"required_source"`
}

// validate refuses an unknown source, and Required with a source that does
// not read it: a requirement the operator sees in the config but that is not
// in force is the kind of inert setting the config refuses.
func (c ProjectIDVConfig) validate() error {
	if err := validateIntegrationSource("idv.required_source", c.RequiredSource); err != nil {
		return err
	}
	if c.Required && c.requiredSource() != IntegrationSourceProject {
		return fmt.Errorf("%w: idv.required is in force only with idv.required_source %q (it is %q)",
			ErrInvalidArgument, IntegrationSourceProject, c.RequiredSource)
	}
	return nil
}

// requiredSource is the source of the requirement: the project's own value
// when it named none.
func (c ProjectIDVConfig) requiredSource() string {
	if c.RequiredSource == "" {
		return IntegrationSourceProject
	}
	return c.RequiredSource
}

// requirementUnset reports whether the project has no requirement of its own,
// so the host's is the one it would take.
func (c ProjectIDVConfig) requirementUnset() bool {
	return !c.Required
}

// requires reports whether the people of project projectID, whose policy is
// c, must pass identity verification on a server configured by cfg
// (sourceForProject).
func (c ProjectIDVConfig) requires(cfg *config.Config, projectID string) bool {
	switch sourceForProject(cfg, projectID, c.RequiredSource, c.requirementUnset()) {
	case IntegrationSourceNone:
		return false
	case IntegrationSourceHostDefault:
		return cfg != nil && cfg.IDVRequired
	default:
		return c.Required
	}
}
