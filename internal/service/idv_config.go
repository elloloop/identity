package service

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/config"
)

// The identity-verification providers a project can bring as its own
// (idv.provider), and what each needs.
const (
	// IDVProviderAzure is Azure AI Face liveness, with the project's own
	// endpoint (idv.azure.endpoint) and key (idv.azure.key).
	IDVProviderAzure = "azure"
	// idvAzureEndpointSuffix is the host suffix every Azure AI services
	// resource's endpoint has. A project's endpoint is a URL this server
	// sends people's selfies to, so it is held to Azure's own hosts, and
	// every connection to it goes through the outbound address guard.
	idvAzureEndpointSuffix = ".cognitiveservices.azure.com"
	// maxIDVAzureEndpointLen bounds a project's endpoint.
	maxIDVAzureEndpointLen = 512
)

// idvProjectProviders are the values idv.provider takes.
var idvProjectProviders = []string{IDVProviderAzure}

// ProjectIDVAzureConfig is a project's own Azure AI Face resource.
type ProjectIDVAzureConfig struct {
	// Endpoint is the resource's endpoint, an https origin on
	// cognitiveservices.azure.com, such as
	// https://acme-face.cognitiveservices.azure.com.
	Endpoint string `json:"endpoint"`
	// KeyEnc is the resource's key, sealed (ProjectSecretVault). It is set
	// only through AdminSetProjectSecret and SetProjectSecret, and no read of
	// the config returns it.
	KeyEnc string `json:"key_enc"`
}

// validateIDVAzureEndpoint holds endpoint to an https origin, with no port,
// user info, path, query or fragment, on an Azure AI services host.
func validateIDVAzureEndpoint(endpoint string) error {
	parsed, err := url.Parse(endpoint)
	host := ""
	if err == nil {
		host = strings.ToLower(parsed.Hostname())
	}
	if err != nil || len(endpoint) > maxIDVAzureEndpointLen || parsed.Scheme != "https" || parsed.User != nil ||
		parsed.Port() != "" || strings.Trim(parsed.Path, "/") != "" || parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Fragment != "" || !strings.HasSuffix(host, idvAzureEndpointSuffix) || len(host) == len(idvAzureEndpointSuffix) {
		return fmt.Errorf("%w: idv.azure.endpoint must be the https origin of an Azure AI services resource, such as https://NAME%s, with no path, port or query",
			ErrInvalidArgument, idvAzureEndpointSuffix)
	}
	return nil
}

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
	// Source is whose provider verifies the project's people (ADR-0027):
	// project, its own (Provider and its settings); host_default, the
	// server's GATEWAY_IDV_PROVIDER, which the host pays for; none, no
	// identity verification. Empty is none, except in the host's own
	// projects, which take host_default (sourceForProject).
	Source string `json:"source"`
	// Provider is the project's own provider with Source project:
	// IDVProviderAzure.
	Provider string `json:"provider"`
	// Azure is the project's own Azure AI Face resource, with Provider
	// azure.
	Azure ProjectIDVAzureConfig `json:"azure,omitzero"`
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
	if c.Required && c.Source == IntegrationSourceNone {
		return fmt.Errorf("%w: idv.required needs a provider to verify with, and idv.source is %q",
			ErrInvalidArgument, IntegrationSourceNone)
	}
	return c.validateProvider()
}

// validateProvider holds the project's own provider to what a verification
// needs, so a project cannot be left half configured: with source project
// the provider, its endpoint and its key must all be there.
func (c ProjectIDVConfig) validateProvider() error {
	if err := validateIntegrationSource("idv.source", c.Source); err != nil {
		return err
	}
	if c.Provider != "" && !slices.Contains(idvProjectProviders, c.Provider) {
		return fmt.Errorf("%w: idv.provider: unknown provider %q (want %s)", ErrInvalidArgument, c.Provider, strings.Join(idvProjectProviders, ", "))
	}
	if c.Azure.Endpoint != "" {
		if err := validateIDVAzureEndpoint(c.Azure.Endpoint); err != nil {
			return err
		}
	}
	if c.Source != IntegrationSourceProject {
		return nil
	}
	if c.Provider == "" {
		return fmt.Errorf("%w: idv.source %q needs idv.provider (%s)", ErrInvalidArgument, IntegrationSourceProject, strings.Join(idvProjectProviders, ", "))
	}
	if c.Azure.Endpoint == "" {
		return fmt.Errorf("%w: idv.provider %q needs idv.azure.endpoint", ErrInvalidArgument, IDVProviderAzure)
	}
	if c.Azure.KeyEnc == "" {
		return fmt.Errorf("%w: idv.provider %q needs the key, set with AdminSetProjectSecret or SetProjectSecret as %q",
			ErrInvalidArgument, IDVProviderAzure, ProjectSecretIDVAzureKey)
	}
	return nil
}

// providerSource is the source of project projectID's provider on a server
// configured by cfg (sourceForProject). Every project could reach the host's
// provider before sources, so the host's own projects keep it while they
// name none.
func (c ProjectIDVConfig) providerSource(cfg *config.Config, projectID string) string {
	source := sourceForProject(cfg, projectID, c.Source, true)
	if source == "" {
		return IntegrationSourceNone
	}
	return source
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
