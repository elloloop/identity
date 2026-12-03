package service

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func parseConsole(t *testing.T, section string) (ProjectConsoleConfig, error) {
	t.Helper()
	cfg, err := ParseProjectConfig(`{"console": ` + section + `}`)
	return cfg.Console, err
}

func TestConsoleConfig_Defaults(t *testing.T) {
	for _, config := range []string{``, `{}`, `{"console": {}}`, `{"console": null}`, `{"console": {"owner_admission": null}}`} {
		cfg, err := ParseProjectConfig(config)
		if err != nil {
			t.Fatalf("ParseProjectConfig(%q): %v", config, err)
		}
		c := cfg.Console
		if c.SelfServiceProjects {
			t.Errorf("%q: self-service projects must default off", config)
		}
		if got := c.maxProjectsPerAccount(); got != defaultConsoleMaxProjectsPerAccount {
			t.Errorf("%q: max projects = %d, want %d", config, got, defaultConsoleMaxProjectsPerAccount)
		}
		if got := c.reauthenticationMaxAge(); got != defaultConsoleReauthMaxAgeSeconds*time.Second {
			t.Errorf("%q: reauthentication max age = %s", config, got)
		}
		for method, want := range map[string]bool{
			OwnerAdmissionInvitation: true, OwnerAdmissionExistingAccount: true, OwnerAdmissionVerifiedEmail: false,
		} {
			if got := c.admits(method); got != want {
				t.Errorf("%q: admits(%s) = %v, want %v", config, method, got, want)
			}
		}
		for _, action := range ownerUserActions {
			if got, want := c.allowsUserAction(action), action != OwnerUserActionDelete; got != want {
				t.Errorf("%q: allowsUserAction(%s) = %v, want %v", config, action, got, want)
			}
		}
		if got := c.editableSettings(); !reflect.DeepEqual(got, defaultOwnerEditableSettings) {
			t.Errorf("%q: editable settings = %v", config, got)
		}
	}
}

func TestConsoleConfig_SetValues(t *testing.T) {
	c, err := parseConsole(t, `{
		"self_service_projects": true,
		"max_projects_per_account": 3,
		"owner_admission": ["verified_email"],
		"owner_user_actions": ["delete", "invite"],
		"owner_editable_settings": ["access", "branding"],
		"reauthentication_max_age_seconds": 60
	}`)
	if err != nil {
		t.Fatalf("ParseProjectConfig: %v", err)
	}
	if !c.SelfServiceProjects || c.maxProjectsPerAccount() != 3 || c.reauthenticationMaxAge() != time.Minute {
		t.Fatalf("values not read: %+v", c)
	}
	if !c.admits(OwnerAdmissionVerifiedEmail) || c.admits(OwnerAdmissionInvitation) || c.admits(OwnerAdmissionExistingAccount) {
		t.Errorf("owner_admission = %v", c.OwnerAdmission)
	}
	if !c.allowsUserAction(OwnerUserActionDelete) || !c.allowsUserAction(OwnerUserActionInvite) || c.allowsUserAction(OwnerUserActionDeactivate) {
		t.Errorf("owner_user_actions = %v", c.OwnerUserActions)
	}
	if got := c.editableSettings(); !reflect.DeepEqual(got, []string{"access", "branding"}) {
		t.Errorf("editable settings = %v", got)
	}
}

// Delete is the one identity action left out by default, and the identity
// actions are a list of their own: setting owner_user_actions leaves them
// alone, and the reverse.
func TestConsoleConfig_NonHumanIdentityActions(t *testing.T) {
	c, err := parseConsole(t, `{}`)
	if err != nil {
		t.Fatalf("ParseProjectConfig: %v", err)
	}
	for _, action := range nonHumanIdentityActions {
		if got, want := c.allowsNonHumanIdentityAction(action), action != NonHumanIdentityActionDelete; got != want {
			t.Errorf("default: allowsNonHumanIdentityAction(%s) = %v, want %v", action, got, want)
		}
	}
	if len(c.allowedNonHumanIdentityActions()) != len(nonHumanIdentityActions)-1 {
		t.Errorf("default allowed = %v", c.allowedNonHumanIdentityActions())
	}

	c, err = parseConsole(t, `{"owner_user_actions": ["delete"], "owner_non_human_identity_actions": ["add_key"]}`)
	if err != nil {
		t.Fatalf("ParseProjectConfig: %v", err)
	}
	if !reflect.DeepEqual(c.allowedNonHumanIdentityActions(), []string{NonHumanIdentityActionAddKey}) || !c.allowsUserAction(OwnerUserActionDelete) {
		t.Errorf("the two lists are not independent: identities %v, users %v", c.allowedNonHumanIdentityActions(), c.allowedUserActions())
	}

	c, err = parseConsole(t, `{"owner_non_human_identity_actions": []}`)
	if err != nil || len(c.allowedNonHumanIdentityActions()) != 0 {
		t.Errorf("an empty list allows %v (err %v), want nothing", c.allowedNonHumanIdentityActions(), err)
	}
}

// An empty list is a choice, not an unset one: it allows nothing.
func TestConsoleConfig_EmptyListsAllowNothing(t *testing.T) {
	c, err := parseConsole(t, `{"owner_admission": [], "owner_user_actions": [], "owner_editable_settings": []}`)
	if err != nil {
		t.Fatalf("ParseProjectConfig: %v", err)
	}
	for _, method := range ownerAdmissionMethods {
		if c.admits(method) {
			t.Errorf("an empty owner_admission admits %s", method)
		}
	}
	for _, action := range ownerUserActions {
		if c.allowsUserAction(action) {
			t.Errorf("an empty owner_user_actions allows %s", action)
		}
	}
	if got := c.editableSettings(); len(got) != 0 {
		t.Errorf("an empty owner_editable_settings opens %v", got)
	}
}

func TestConsoleConfig_Validation(t *testing.T) {
	for name, tc := range map[string]struct {
		section string
		wantErr string
	}{
		"projects at the floor":           {`{"max_projects_per_account": 1}`, ""},
		"projects at the ceiling":         {`{"max_projects_per_account": 100}`, ""},
		"projects below the floor":        {`{"max_projects_per_account": -1}`, "console.max_projects_per_account"},
		"projects above the ceiling":      {`{"max_projects_per_account": 101}`, "console.max_projects_per_account"},
		"reauthentication at the floor":   {`{"reauthentication_max_age_seconds": 60}`, ""},
		"reauthentication at the ceiling": {`{"reauthentication_max_age_seconds": 3600}`, ""},
		"reauthentication too short":      {`{"reauthentication_max_age_seconds": 59}`, "console.reauthentication_max_age_seconds"},
		"reauthentication too long":       {`{"reauthentication_max_age_seconds": 3601}`, "console.reauthentication_max_age_seconds"},
		"reauthentication negative":       {`{"reauthentication_max_age_seconds": -1}`, "console.reauthentication_max_age_seconds"},
		"every admission method":          {`{"owner_admission": ["invitation", "verified_email", "existing_account"]}`, ""},
		"unknown admission method":        {`{"owner_admission": ["invitation", "sso"]}`, "console.owner_admission"},
		"admission method in other case":  {`{"owner_admission": ["Invitation"]}`, "console.owner_admission"},
		"admission method twice":          {`{"owner_admission": ["invitation", "invitation"]}`, "more than once"},
		"every user action":               {`{"owner_user_actions": ["invite", "deactivate", "reactivate", "send_password_reset", "set_role", "delete"]}`, ""},
		"unknown user action":             {`{"owner_user_actions": ["set_password"]}`, "console.owner_user_actions"},
		"user action twice":               {`{"owner_user_actions": ["delete", "delete"]}`, "more than once"},
		"every identity action":           {`{"owner_non_human_identity_actions": ["create", "update", "deactivate", "reactivate", "delete", "transfer", "add_key", "revoke_key", "revoke_sessions", "set_role", "set_allowed_networks", "suspend_all"]}`, ""},
		"unknown identity action":         {`{"owner_non_human_identity_actions": ["rotate_key"]}`, "console.owner_non_human_identity_actions"},
		"identity action twice":           {`{"owner_non_human_identity_actions": ["add_key", "add_key"]}`, "more than once"},
		"a section members get":           {`{"owner_editable_settings": ["access", "branding", "passkey", "products", "phone", "email_delivery"]}`, ""},
		"unknown section":                 {`{"owner_editable_settings": ["acess"]}`, "console.owner_editable_settings"},
		"section twice":                   {`{"owner_editable_settings": ["access", "access"]}`, "more than once"},
		"oauth is above the ceiling":      {`{"owner_editable_settings": ["access", "oauth"]}`, `cannot name "oauth"`},
		"assurance is above the ceiling":  {`{"owner_editable_settings": ["assurance"]}`, `cannot name "assurance"`},
		"console is above the ceiling":    {`{"owner_editable_settings": ["console"]}`, `cannot name "console"`},
		"a number where a list belongs":   {`{"owner_admission": 3}`, "parse project config"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseConsole(t, tc.section)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ParseProjectConfig: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one naming %q", err, tc.wantErr)
			}
			if verr := validateProjectConfigWithin("{}", `{"console": `+tc.section+`}`, HostBounds{}); !errors.Is(verr, ErrInvalidArgument) {
				t.Errorf("a config write: err = %v, want ErrInvalidArgument", verr)
			}
		})
	}
}

// The default list members edit and the ceiling never overlap, so no server
// ships with a section owners may edit that the ceiling refuses.
func TestConsoleConfig_DefaultsRespectTheCeiling(t *testing.T) {
	if err := (ProjectConsoleConfig{OwnerEditableSettings: defaultOwnerEditableSettings}).validate(); err != nil {
		t.Fatalf("the default editable settings do not validate: %v", err)
	}
	if err := (ProjectConsoleConfig{OwnerAdmission: defaultOwnerAdmission, OwnerUserActions: defaultOwnerUserActions}).validate(); err != nil {
		t.Fatalf("the default lists do not validate: %v", err)
	}
}
