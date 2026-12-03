package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/samlidp"
)

const (
	samlTestDefaultProject = "proj_default"
	samlTestIssuer         = "https://id.example.test"
)

func samlTestConfig(gate bool) *config.Config {
	return &config.Config{SAMLIDPEnabled: gate, DefaultProjectID: samlTestDefaultProject, JWTIssuer: samlTestIssuer}
}

func samlScope(projectID, primaryDomain string, enabled bool) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID:         projectID,
		PrimaryAuthDomain: primaryDomain,
		SAMLIDP:           ProjectSAMLIDPConfig{Enabled: enabled},
	})
}

func TestSAMLIDPIdentities_IdentityFor(t *testing.T) {
	tests := []struct {
		name string
		gate bool
		ctx  context.Context
		want string // the origin the identity derives from; "" means disabled
	}{
		{"gate off serves nothing, even for an enabled project", false, samlScope("proj_a", "auth.a.example.test", true), ""},
		{"project that did not opt in serves nothing", true, samlScope("proj_a", "auth.a.example.test", false), ""},
		{"opted-in project serves its own origin", true, samlScope("proj_a", "auth.a.example.test", true), "https://auth.a.example.test"},
		{"opted-in project without an auth domain serves nothing, not the host's", true, samlScope("proj_a", "", true), ""},
		{"default project serves on the gate alone, on its auth domain", true, samlScope(samlTestDefaultProject, "auth.default.example.test", false), "https://auth.default.example.test"},
		{"default project without an auth domain serves the issuer origin", true, samlScope(samlTestDefaultProject, "", false), samlTestIssuer},
		{"no project scope is the default project", true, context.Background(), samlTestIssuer},
		{"unsafe auth domain serves nothing", true, samlScope("proj_a", "auth.a.example.test/evil", true), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NewSAMLIDPIdentities(samlTestConfig(tc.gate)).IdentityFor(tc.ctx)
			if tc.want == "" {
				if !errors.Is(err, ErrSAMLIDPDisabled) {
					t.Fatalf("IdentityFor = %+v, %v; want ErrSAMLIDPDisabled", got, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if want := samlidp.IdentityAt(tc.want); got != want {
				t.Fatalf("IdentityFor = %+v, want %+v", got, want)
			}
		})
	}
}

// TestSAMLIDPIdentities_ProjectsNeverShareAnIdentity is the regression for the
// server-wide entityID: two projects, each opted in, are published under
// their own origins, and a third that did not opt in under neither.
func TestSAMLIDPIdentities_ProjectsNeverShareAnIdentity(t *testing.T) {
	r := NewSAMLIDPIdentities(samlTestConfig(true))
	a, err := r.IdentityFor(samlScope("proj_a", "auth.a.example.test", true))
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.IdentityFor(samlScope("proj_b", "auth.b.example.test", true))
	if err != nil {
		t.Fatal(err)
	}
	if a == b || a.EntityID == b.EntityID || a.SSOURL == b.SSOURL || a.SLOURL == b.SLOURL {
		t.Fatalf("projects share an identity: %+v and %+v", a, b)
	}
	if _, err := r.IdentityFor(samlScope("proj_c", "auth.c.example.test", false)); !errors.Is(err, ErrSAMLIDPDisabled) {
		t.Fatalf("a project that did not opt in was served: %v", err)
	}
}

func TestProjectSAMLIDPConfig_ParsesAndDefaultsOff(t *testing.T) {
	off, err := ParseProjectConfig(`{}`)
	if err != nil || off.SAMLIDP.Enabled {
		t.Fatalf("an empty config must leave SAML off: %+v, %v", off.SAMLIDP, err)
	}
	on, err := ParseProjectConfig(`{"saml_idp":{"enabled":true}}`)
	if err != nil || !on.SAMLIDP.Enabled {
		t.Fatalf("saml_idp.enabled not read: %+v, %v", on.SAMLIDP, err)
	}
}

// Serving SAML as a project hands service providers an identity under the
// project's name, so owners do not switch it on unless the developer project
// says they may: it is not among the settings owners edit by default.
func TestSAMLIDPIsNotOwnerEditableByDefault(t *testing.T) {
	t.Parallel()
	assert.NotContains(t, defaultOwnerEditableSettings, "saml_idp")
	assert.Contains(t, ownerEditableChoices(), "saml_idp", "it is a section a developer project may grant")
}
