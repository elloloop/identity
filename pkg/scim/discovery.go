package scim

import "net/http"

// The discovery endpoints (/ServiceProviderConfig, /ResourceTypes, /Schemas)
// let a SCIM client introspect what this server supports before provisioning.
// They describe exactly the surface this provider implements: User CRUD +
// PATCH, the same of Group where the host serves groups, filtering,
// pagination, and bearer-token auth — no PASSWORD change, no bulk, no ETag, no
// sort.

func (p *mount) handleServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "", "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, serviceProviderConfig(p.base))
}

func (p *mount) handleResourceTypes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "", "method not allowed")
		return
	}
	types := []any{userResourceType(p.base)}
	if p.groups != nil {
		types = append(types, groupResourceType(p.base))
	}
	writeDiscovered(w, types)
}

func (p *mount) handleSchemas(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "", "method not allowed")
		return
	}
	schemas := []any{userSchema(p.base)}
	if p.groups != nil {
		schemas = append(schemas, groupSchema(p.base))
	}
	writeDiscovered(w, schemas)
}

// writeDiscovered answers all there is at one discovery endpoint, on one page.
func writeDiscovered(w http.ResponseWriter, resources []any) {
	writeJSON(w, http.StatusOK, map[string]any{
		"schemas":      []string{SchemaListResponse},
		"totalResults": len(resources),
		"startIndex":   1,
		"itemsPerPage": len(resources),
		"Resources":    resources,
	})
}

func serviceProviderConfig(base string) map[string]any {
	return map[string]any{
		"schemas":               []string{SchemaServiceProviderConfig},
		"documentationUri":      "https://github.com/elloloop/identity",
		"patch":                 map[string]any{"supported": true},
		"bulk":                  map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":                map[string]any{"supported": true, "maxResults": maxPageSize},
		"changePassword":        map[string]any{"supported": false},
		"sort":                  map[string]any{"supported": false},
		"etag":                  map[string]any{"supported": false},
		"authenticationSchemes": []any{authenticationScheme()},
		"meta": map[string]any{
			"resourceType": "ServiceProviderConfig",
			"location":     base + pathServiceProviderConfig,
		},
	}
}

func authenticationScheme() map[string]any {
	return map[string]any{
		"type":        "oauthbearertoken",
		"name":        "OAuth Bearer Token",
		"description": "Authentication via the SCIM bearer token configured for the project.",
		"primary":     true,
	}
}

func userResourceType(base string) map[string]any {
	return map[string]any{
		"schemas":     []string{SchemaResourceTypeURN},
		"id":          resourceTypeUser,
		"name":        resourceTypeUser,
		"endpoint":    pathUsers,
		"description": "User Account",
		"schema":      SchemaUser,
		"meta": map[string]any{
			"resourceType": "ResourceType",
			"location":     base + pathResourceTypes + "/" + resourceTypeUser,
		},
	}
}

func groupResourceType(base string) map[string]any {
	return map[string]any{
		"schemas":     []string{SchemaResourceTypeURN},
		"id":          resourceTypeGroup,
		"name":        resourceTypeGroup,
		"endpoint":    pathGroups,
		"description": "Group",
		"schema":      SchemaGroup,
		"meta": map[string]any{
			"resourceType": "ResourceType",
			"location":     base + pathResourceTypes + "/" + resourceTypeGroup,
		},
	}
}

// attr describes a single-valued attribute that a client reads and writes.
func attr(name, typ string, required, caseExact bool) map[string]any {
	return map[string]any{
		"name":        name,
		"type":        typ,
		"multiValued": false,
		"required":    required,
		"caseExact":   caseExact,
		"mutability":  "readWrite",
		"returned":    "default",
		"uniqueness":  "none",
	}
}

// groupSchema describes a group. A member is added and removed, and never
// changed into another.
func groupSchema(base string) map[string]any {
	externalID := attr("externalId", "string", false, true)
	externalID["uniqueness"] = "server"
	value := attr("value", "string", true, true)
	ref := attr("$ref", "reference", false, true)
	ref["referenceTypes"] = []string{resourceTypeUser}
	kind := attr("type", "string", false, false)
	kind["canonicalValues"] = []string{resourceTypeUser}
	for _, a := range []map[string]any{value, ref, kind} {
		a["mutability"] = "immutable"
	}
	return map[string]any{
		"schemas":     []string{SchemaSchemaURN},
		"id":          SchemaGroup,
		"name":        resourceTypeGroup,
		"description": "Group",
		"attributes": []any{
			attr("displayName", "string", true, false),
			externalID,
			map[string]any{
				"name": "members", "type": "complex", "multiValued": true,
				"required": false, "mutability": "readWrite", "returned": "default",
				"subAttributes": []any{value, ref, kind},
			},
		},
		"meta": map[string]any{
			"resourceType": "Schema",
			"location":     base + pathSchemas + "/" + SchemaGroup,
		},
	}
}

func userSchema(base string) map[string]any {
	return map[string]any{
		"schemas":     []string{SchemaSchemaURN},
		"id":          SchemaUser,
		"name":        resourceTypeUser,
		"description": "User Account",
		"attributes": []any{
			func() map[string]any {
				a := attr("userName", "string", true, false)
				a["uniqueness"] = "server"
				return a
			}(),
			attr("externalId", "string", false, true),
			attr("active", "boolean", false, false),
			map[string]any{
				"name": "name", "type": "complex", "multiValued": false,
				"required": false, "mutability": "readWrite", "returned": "default",
				"subAttributes": []any{
					attr("givenName", "string", false, false),
					attr("familyName", "string", false, false),
					attr("formatted", "string", false, false),
				},
			},
			map[string]any{
				"name": "emails", "type": "complex", "multiValued": true,
				"required": false, "mutability": "readWrite", "returned": "default",
				"subAttributes": []any{
					attr("value", "string", false, false),
					attr("primary", "boolean", false, false),
					attr("type", "string", false, false),
				},
			},
		},
		"meta": map[string]any{
			"resourceType": "Schema",
			"location":     base + pathSchemas + "/" + SchemaUser,
		},
	}
}
