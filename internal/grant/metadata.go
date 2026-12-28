package grant

import (
	"slices"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
)

// deviceGrant is the kind of grant a program with no browser asks for (RFC 8628).
const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

// keysPath is where the public keys of the project's tokens are.
const keysPath = "/.well-known/jwks.json"

// metadata is what a program reads before it asks for anything (RFC 8414): where everything is, and what is taken.
//
// An address that a project's settings turn off is left out, as a program takes the first way it finds: one that is
// told of registration while it is off would try that, and fail, though it could have come by its own address.
func metadata(issuer string, settings identity.ProgramSettings, scopes []string) map[string]any {
	grants := []string{"authorization_code", "refresh_token"}
	says := map[string]any{
		"issuer":                                         issuer,
		"authorization_endpoint":                         issuer + AuthorizePath,
		"token_endpoint":                                 issuer + TokenPath,
		"revocation_endpoint":                            issuer + RevokePath,
		"introspection_endpoint":                         issuer + IntrospectPath,
		"jwks_uri":                                       issuer + keysPath,
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"code_challenge_methods_supported":               []string{"S256"},
		"authorization_response_iss_parameter_supported": true,
		"client_id_metadata_document_supported":          slices.Contains(settings.KnownBy, identity.ProgramByAddress),
		"token_endpoint_auth_methods_supported": []string{
			AuthNone, AuthKeys, "client_secret_basic", "client_secret_post",
		},
		"token_endpoint_auth_signing_alg_values_supported": slices.Clone(document.KeyAlgorithms),
		"scopes_supported": append(slices.Clone(scopes), offlineAccess),
	}
	if slices.Contains(settings.KnownBy, identity.ProgramByRegistration) {
		says["registration_endpoint"] = issuer + RegisterPath
	}
	if settings.Codes {
		says["device_authorization_endpoint"] = issuer + DevicePath
		grants = append(grants, deviceGrant)
	}
	says["grant_types_supported"] = grants
	return says
}
