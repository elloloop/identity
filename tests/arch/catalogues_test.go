// These tests keep the catalogues honest: a setting that is offered is read, and an event, a message or an audit type
// that is listed is written.
package arch_test

import (
	"go/ast"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/settings"
)

// readOnlyByTheSettings are the settings that the package of the settings itself acts on, each with its reason.
var readOnlyByTheSettings = map[string]string{
	"ways.times.digest_key_days": "the settings drop the digest key from before once it is this old",
}

func TestEverySettingOfAProjectIsRead(t *testing.T) {
	read := map[string]bool{}
	programSources(t, func(s source) {
		if s.dir == "internal/settings" || s.dir == "internal/config" || s.dir == "cmd/docsgen" {
			return
		}
		for _, name := range selectedNames(s.syntax) {
			read[name] = true
		}
	})
	rows := settings.Rows()
	require.NotEmpty(t, rows)
	var unread []string
	for _, row := range rows {
		field := settingField(t, row.Path)
		if !read[field] {
			unread = append(unread, row.Path)
		}
	}
	excepted := make([]string, 0, len(readOnlyByTheSettings))
	for path := range readOnlyByTheSettings {
		excepted = append(excepted, path)
	}
	assert.ElementsMatch(t, excepted, unread, "settings that nothing acts on")
}

// settingField is the name of the Go field that holds the value at path of a project's configuration.
func settingField(t *testing.T, path string) string {
	t.Helper()
	keys := strings.Split(path, ".")
	of := reflect.TypeFor[identity.ProjectWays]()
	if keys[0] == "look" {
		of = reflect.TypeFor[identity.ProjectLook]()
	}
	keys = keys[1:]
	tag := "json"
	// The rule a company starts with is kept as it is written, in the shape of a company's rule.
	if keys[0] == "default_rule" {
		of, tag, keys = reflect.TypeFor[identity.TenantRule](), "db", keys[1:]
		door := reflect.TypeFor[identity.DoorRule]()
		inside := map[string]reflect.Type{
			"members": door, "guests": door, "children": door, "ours": door,
			"non_human": reflect.TypeFor[identity.NonHumanRule](), "programs": reflect.TypeFor[identity.ProgramRule](),
		}
		if deeper, ok := inside[keys[0]]; ok {
			of, tag, keys = deeper, "json", keys[1:]
		}
	}
	var name string
	for _, key := range keys {
		for of.Kind() == reflect.Pointer || of.Kind() == reflect.Slice {
			of = of.Elem()
		}
		field, found := reflect.StructField{}, false
		for candidate := range of.Fields() {
			if tagged, _, _ := strings.Cut(candidate.Tag.Get(tag), ","); tagged == key {
				field, found = candidate, true
			}
		}
		require.True(t, found, "%s: %s has no field for %q", path, of, key)
		name, of = field.Name, field.Type
	}
	return name
}

// writtenByNobody are the audit types that are listed only so that older lines can be read. The list only gets shorter.
const writtenByNobody = `login_locked logout totp_verified email_canonicalized email_unverified anonymous_upgraded
	oauth_login phone_verification_requested phone_verified phone_removed recovery_email_added recovery_email_removed
	platform_admin_bootstrap_blocked login_policy_upserted login_policy_deleted platform_admin_refused
	resource_server_registered resource_server_deleted resource_server_secret_rotated resource_servers_imported
	non_human_identity_delegation_consent non_human_identity_delegation_issued non_human_identity_delegation_revoked
	oauth_client_created oauth_client_updated oidc_client_created oidc_client_updated oidc_client_secret_rotated
	oidc_authorization_decided oidc_authorization_refused oidc_token_issued oidc_code_reused
	oidc_client_authentication_failed oidc_session_ended non_human_identity_interactive_sign_in_refused
	tenant_admin_refused non_human_identity_call_refused tenant_admin_added tenant_member_added
	signup_admitted_by_invitation signup_admitted_by_domain_join tenant_ownership_recovered tenant_joined_by_domain
	tenant_member_removed tenant_member_suspended tenant_member_restored tenant_member_role_changed
	managed_account_reset managed_account_reset_owners_notified tenant_invitation_revoked managed_account_created
	managed_account_setup_resent managed_account_deleted tenant_operator_refused`

// The packages that list what can be written, and give words to it, write none of it.
var onlyListers = []string{"internal/identity", "cmd/docsgen", "internal/words", "internal/words/texts", "internal/refusal"}

const auditLogger = "pkg/audit/logger.go"

func TestEveryEventAndMessageIsWritten(t *testing.T) {
	// The values written out, and the names taken from another package, by the two ways a value can be written.
	written, outsideListers := map[string]bool{}, map[string]bool{}
	taken := map[string]bool{}
	listed, audited := map[string]string{}, map[string]string{}
	programSources(t, func(s source) {
		switch {
		case s.path == auditLogger:
			audited = s.textConstants("")
			return
		case s.dir == "internal/identity":
			for name, value := range s.textConstants("identity.") {
				listed[name] = value
			}
		}
		lister := slices.Contains(onlyListers, s.dir)
		for _, literal := range s.texts() {
			value, err := strconv.Unquote(literal.Value)
			require.NoError(t, err)
			if s.dir != "cmd/docsgen" {
				written[value] = true
			}
			if !lister {
				outsideListers[value] = true
			}
		}
		if lister {
			return
		}
		ast.Inspect(s.syntax, func(n ast.Node) bool {
			if selected, ok := n.(*ast.SelectorExpr); ok {
				if from, ok := selected.X.(*ast.Ident); ok {
					taken[from.Name+"."+selected.Sel.Name] = true
				}
			}
			return true
		})
	})
	for name, value := range listed {
		if taken[name] {
			outsideListers[value] = true
		}
	}

	kinds := make([]string, 0, len(identity.Kinds))
	for kind := range identity.Kinds {
		kinds = append(kinds, kind)
	}
	for what, words := range map[string][]string{
		"event": identity.EventTypes, "audit type": identity.AuditEventTypes, "kind of message": kinds,
	} {
		t.Run(what, func(t *testing.T) {
			require.NotEmpty(t, words)
			for _, word := range words {
				assert.True(t, outsideListers[word], "no program writes the %s %q", what, word)
			}
		})
	}

	t.Run("audit type of the library", func(t *testing.T) {
		require.NotEmpty(t, audited)
		var idle []string
		for name, value := range audited {
			if strings.HasPrefix(name, "Event") && !taken["audit."+name] && !written[value] {
				idle = append(idle, value)
			}
		}
		assert.ElementsMatch(t, strings.Fields(writtenByNobody), idle, "audit types that nobody writes")
	})
}
