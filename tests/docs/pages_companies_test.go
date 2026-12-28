package docs_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
)

// The pages about tenants: their doors, their people and their directory. Each test says what one page has to say, and fails while the page does not.

const (
	tenantsPage     = "docs-site/src/pages/docs/concepts/multi-tenancy.astro"
	rulePage        = "docs-site/src/pages/docs/tenants/rule.astro"
	connectionsPage = "docs-site/src/pages/docs/tenants/sign-in-connections.astro"
	membersPage     = "docs-site/src/pages/docs/tenants/members.astro"
	directoryPage   = "docs-site/src/pages/docs/operations/scim.astro"
	auditPage       = "docs-site/src/pages/docs/operations/audit-logging.astro"
	appsPage        = "docs-site/src/pages/docs/auth/single-sign-on.astro"
)

// TestPageMultiTenancy keeps the page on tenants to a place that hangs on an address, and to a door each tenant sets itself.
func TestPageMultiTenancy(t *testing.T) {
	t.Parallel()
	holds(t, tenantsPage, says{
		Calls: []string{
			"CreateTenant", "ListMyTenants", "RefreshToken", "VerifyDomain", "SetDomainJoin", "JoinTenantByDomain",
			"SetDomainAlias", "RemoveDomain", "AdminCreateTenant", "CreateDomain",
		},
		Sections: []string{
			"The Project is the isolation shard", "Self-service tenants", "A place hangs on an address",
			"Choosing a tenant for a token", "Domains", "Managed accounts", "Operating tenants",
		},
		Not: []string{"UpsertLoginPolicy", "GetLoginPolicy", "login by email"},
	})

	t.Run("a refusal with steps, and the call after it", func(t *testing.T) {
		t.Parallel()
		page := mustReadPage(t, tenantsPage)
		examples := extractCodeBlocks(pageSection(page, "Choosing a tenant for a token"), true)
		assert.True(t, slices.ContainsFunc(examples, companyAsksAgain),
			"no example refuses RefreshToken with steps, proves one of them and asks again")
	})
}

// companyAsksAgain says whether an example has RefreshToken refused with steps, a proof made, and RefreshToken again.
func companyAsksAgain(example string) bool {
	refused, proved := false, false
	for _, command := range splitCurlCommands(example) {
		call := protoMethodURLRe.FindStringSubmatch(command)
		switch {
		case call == nil:
		case call[1] == "RefreshToken" && refused && proved:
			return true
		case call[1] == "RefreshToken":
			refused = strings.Contains(command, `"steps"`)
		case call[1] == "FinishProof":
			proved = refused
		}
	}
	return false
}

// TestPageRule keeps the page on a tenant's rule complete, with every field and what it does at the door.
func TestPageRule(t *testing.T) {
	t.Parallel()
	holds(t, rulePage, says{
		Calls: []string{"GetTenantRule", "SetTenantRule", "EndTenantVisits", "RefreshToken"},
		Sections: []string{
			"Which door a person meets", "What a door asks", "Trying it first", "Who may change it",
			"When nobody can enter", "Signing people out", "From a login policy",
		},
		Words: []string{"unless_shut_out", "break_glass_user_ids", "guests_allowed", "address_ways"},
	})

	t.Run("every field of a rule and of a door", func(t *testing.T) {
		t.Parallel()
		rows := companyRowNames(pageSection(mustReadPage(t, rulePage), "What a door asks"))
		assert.ElementsMatch(t, slices.Concat(companyFields(t, "DoorRule"), companyFields(t, "TenantRule")), rows,
			"each field has one row, and each row is a field")
	})
}

// TestPageSignInConnections keeps the page on a tenant's own identity provider complete, from the draft to the only way in.
func TestPageSignInConnections(t *testing.T) {
	t.Parallel()
	holds(t, connectionsPage, says{
		Calls: []string{
			"ListSignInConnections", "SetSignInConnection", "RemoveSignInConnection", "StartProof", "FinishProof",
			"SetTenantRule",
		},
		Sections: []string{"OpenID Connect", "SAML", "Trying it", "Making it the only way", "After an upgrade"},
		Words:    []string{"must_match", "address_claim", "makes_accounts", "redirect_uri", "entity_id"},
	})

	t.Run("every field of a connection", func(t *testing.T) {
		t.Parallel()
		rows := companyRowNames(pageSection(mustReadPage(t, connectionsPage), "Every field"))
		assert.ElementsMatch(t, companyFields(t, "SignInConnection"), rows, "each field has one row, and each row is a field")
	})
}

// TestPageMembers keeps the page on a tenant's people complete, from the invitation to the day they leave.
func TestPageMembers(t *testing.T) {
	t.Parallel()
	calls := []string{
		"CreateTenantInvitation", "GetTenantInvitation", "AcceptTenantInvitation", "SignUpWithTenantInvitation",
		"RevokeTenantInvitation", "ListTenantMembers", "SetTenantMemberRole", "SuspendTenantMember",
		"RestoreTenantMember", "RemoveTenantMember", "SetMembershipAddress", "SetMembershipEnd", "GiveAddress",
		"TakeBackAddress", "ReleaseAccount", "ListTenantAddresses", "ResetManagedAccount", "SetTenantGroup",
		"RemoveTenantGroup", "ChangeTenantGroupMembers", "ListTenantGroups", "ListTenantGroupMembers",
	}
	holds(t, membersPage, says{
		Calls: calls,
		Sections: []string{
			"Inviting somebody", "Roles and duties", "The address a place hangs on", "Addresses on your domains",
			"Pausing, ending and leaving", "Groups", "Somebody without a mailbox",
		},
	})

	pieces := companyPieces(mustReadPage(t, membersPage))
	for _, call := range calls {
		t.Run(call+" says who may make it", func(t *testing.T) {
			t.Parallel()
			who := companyCaller(identity.Asks[call])
			require.NotEmpty(t, who, "the test does not know who may make a call that asks for %q", identity.Asks[call].Ask)
			assert.True(t, slices.ContainsFunc(pieces, func(piece string) bool {
				return namesWord(piece, call) && who.in(piece)
			}), "nothing that names %s says one of %q", call, []string(who))
		})
	}
}

// companyWho are the words of which one has to stand beside a call to say who may make it.
type companyWho []string

func (w companyWho) in(piece string) bool {
	piece = strings.ToLower(piece)
	return slices.ContainsFunc(w, func(word string) bool { return namesWord(piece, word) })
}

// companyCaller is who may make a call by what it asks, in the words of the pages.
func companyCaller(rule identity.Rule) companyWho {
	switch rule.Ask {
	case identity.AskTenant, identity.AskItsOwner:
		if rule.Role == identity.RoleOwner {
			return companyWho{"owner", "owners"}
		}
		return companyWho{"owner", "owners", "admin", "admins"}
	case identity.AskOwnSpace, identity.AskOwnSpaceRecent:
		return companyWho{"person", "their own", "own space"}
	case identity.AskNothing:
		return companyWho{"no session"}
	default:
		return nil
	}
}

// companyPieces are what a page says at once of one thing: a paragraph, an item of a list, or a whole row of a table.
func companyPieces(page docFile) []string {
	var pieces []string
	for _, m := range companyPieceRe.FindAllStringSubmatch(page.text, -1) {
		pieces = append(pieces, plainText(strings.ReplaceAll(m[2], "</td>", " ")))
	}
	return pieces
}

var companyPieceRe = regexp.MustCompile(`(?s)<(p|li|tr)\b[^>]*>(.*?)</(?:p|li|tr)>`)

// TestPageDirectory keeps the page on SCIM to a directory of each tenant.
func TestPageDirectory(t *testing.T) {
	t.Parallel()
	ofTenant := []string{"RotateDirectoryToken", "RevokeDirectoryToken"}
	ofProject := []string{"RotateProjectSCIMToken", "RevokeProjectSCIMToken"}
	holds(t, directoryPage, says{
		Calls: slices.Concat([]string{"GetDirectory", "SetDirectory"}, ofTenant, ofProject),
		Sections: []string{
			"A directory of a tenant", "What a directory may do", "When it asks for too much",
			"A directory of the project",
		},
	})

	t.Run("the two kinds of token are kept apart", func(t *testing.T) {
		t.Parallel()
		page := mustReadPage(t, directoryPage)
		for _, part := range []struct {
			section       string
			its, theOther []string
		}{
			{"A directory of a tenant", ofTenant, ofProject},
			{"A directory of the project", ofProject, ofTenant},
		} {
			section := pageSection(page, part.section)
			for _, call := range part.its {
				assert.True(t, namesWord(section, call), "%q does not name %s", part.section, call)
			}
			for _, call := range part.theOther {
				assert.False(t, namesWord(section, call), "%q names %s, which is of the other kind", part.section, call)
			}
		}
	})
}

// TestPageAuditLogging keeps the page on the audit trail to who may read which part of it.
func TestPageAuditLogging(t *testing.T) {
	t.Parallel()
	holds(t, auditPage, says{
		Calls:    []string{"ListTenantAuditEvents", "ListAuditEvents"},
		Sections: []string{"What a tenant reads", "What the staff read", "Why a session ended", "Retention"},
	})

	page := mustReadPage(t, auditPage)
	t.Run("every reason a session can end with", func(t *testing.T) {
		t.Parallel()
		assert.ElementsMatch(t, identity.EndReasons, companyRowNames(pageSection(page, "Why a session ended")))
	})
	t.Run("every type of event", func(t *testing.T) {
		t.Parallel()
		for _, event := range identity.AuditEventTypes {
			assert.Contains(t, page.text, "<code>"+event+"</code>")
		}
	})
}

// TestPageSingleSignOn keeps the page on apps that sign in here to who may open which app.
func TestPageSingleSignOn(t *testing.T) {
	t.Parallel()
	holds(t, appsPage, says{
		Calls: []string{
			"CreateProjectOIDCClient", "UpdateProjectOIDCClient", "ListProjectOIDCClients", "GetOIDCAuthorization",
			"DecideOIDCAuthorization", "SetTenantApp", "ListTenantApps", "RemoveTenantApp", "ListMyApps", "CheckAppAccess",
		},
		Sections: []string{
			"Turn it on", "Register an application", "Who opens it", "An app of a tenant", "Scopes and claims",
			"How a sign-in goes", "Logout", "A gate in front of a tool", "SAML", "Troubleshooting",
		},
		Words: []string{"launch_url", "ask_again_seconds"},
	})

	t.Run("the claims are those a token for an app gets", func(t *testing.T) {
		t.Parallel()
		given, err := companyClaims(filepath.Join(repoRoot(t), "internal", "apps", "claims.go"))
		require.NoError(t, err)
		said := companyClaimRows(pageSection(mustReadPage(t, appsPage), "Scopes and claims"))
		require.NotEmpty(t, given)
		assert.Equal(t, given, said)
	})
}

// companyIDToken is what the page calls the claims that an id token has whatever was asked for.
const companyIDToken = "Every ID token"

// companyScopes are the scopes by the names the source gives them.
var companyScopes = map[string]string{
	"ScopeOpenID": apps.ScopeOpenID, "ScopeProfile": apps.ScopeProfile, "ScopeEmail": apps.ScopeEmail,
	"ScopeGroups": apps.ScopeGroups, "ScopeRoles": apps.ScopeRoles,
}

// companyClaims reads from the source that fills a token which claims each scope adds, in the order of the alphabet.
func companyClaims(path string) (map[string][]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil, fmt.Errorf("read what a token says: %w", err)
	}
	claims := map[string][]string{}
	for _, decl := range file.Decls {
		fn, is := decl.(*ast.FuncDecl)
		if !is {
			continue
		}
		switch fn.Name.Name {
		case "claimsFor":
			companyClaimsIn(fn.Body, apps.ScopeOpenID, claims)
		case "idClaims":
			companyClaimsIn(fn.Body, companyIDToken, claims)
		}
	}
	for _, names := range claims {
		slices.Sort(names)
	}
	return claims, nil
}

// companyClaimsIn adds the claims that a piece of code sets: those inside the case of a scope to that scope, and the
// others to scope.
func companyClaimsIn(code ast.Node, scope string, claims map[string][]string) {
	add := func(name ast.Expr) {
		literal, is := name.(*ast.BasicLit)
		if !is || literal.Kind != token.STRING {
			return
		}
		if text, err := strconv.Unquote(literal.Value); err == nil {
			claims[scope] = append(claims[scope], text)
		}
	}
	ast.Inspect(code, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CaseClause:
			for _, of := range n.List {
				name, is := of.(*ast.Ident)
				if !is {
					continue
				}
				inside, known := companyScopes[name.Name]
				if !known {
					inside = name.Name
				}
				for _, line := range n.Body {
					companyClaimsIn(line, inside, claims)
				}
			}
			return false
		case *ast.CallExpr:
			if fn, is := n.Fun.(*ast.Ident); is && fn.Name == "say" && len(n.Args) > 0 {
				add(n.Args[0])
			}
		case *ast.IndexExpr:
			if of, is := n.X.(*ast.Ident); is && of.Name == "claims" {
				add(n.Index)
			}
		case *ast.KeyValueExpr:
			add(n.Key)
		}
		return true
	})
}

// companyClaimRows are the claims of a table of scopes. A row that names no scope belongs to the one above it.
func companyClaimRows(section string) map[string][]string {
	claims, scope := map[string][]string{}, ""
	for _, row := range companyRows(section) {
		if of := plainText(row[0]); of != "" {
			scope = of
		}
		if len(row) > 1 {
			claims[scope] = append(claims[scope], companyNames(row[1])...)
		}
	}
	for _, names := range claims {
		slices.Sort(names)
	}
	return claims
}

// companyRows are the rows of every table in a piece of a page, each with the markup of its cells. The row of a
// table's headings is none.
func companyRows(markup string) [][]string {
	var rows [][]string
	for _, row := range tableRowRe.FindAllStringSubmatch(markup, -1) {
		var cells []string
		for _, cell := range tableCellRe.FindAllStringSubmatch(row[1], -1) {
			cells = append(cells, cell[1])
		}
		if len(cells) > 0 {
			rows = append(rows, cells)
		}
	}
	return rows
}

var companyNameRe = regexp.MustCompile(`<code>\s*([A-Za-z0-9_.]+)\s*</code>`)

// companyNames are the names in a cell, as a page writes the name of a field, a claim or a setting.
func companyNames(cell string) []string {
	var names []string
	for _, name := range companyNameRe.FindAllStringSubmatch(cell, -1) {
		names = append(names, name[1])
	}
	return names
}

// companyRowNames are the names that the rows of a piece of a page are about: those in each row's first cell. A row
// that begins with a sentence is about none.
func companyRowNames(markup string) []string {
	var names []string
	for _, row := range companyRows(markup) {
		if firstCellCodeRe.MatchString(row[0]) {
			names = append(names, companyNames(row[0])...)
		}
	}
	return names
}

// companyParts are the parts of a tenant's rule that are no door for people. Each field of one has its own row.
var companyParts = []protoreflect.Name{"NonHumanRule", "ProgramRule"}

// companyFields are the fields of a message of the contract. A part of its own, such as a tenant's rule over its
// non-human identities, is there with each of its fields: "non_human", "non_human.may_add". A door is one field, as its
// own fields are the same for each.
func companyFields(t *testing.T, message string) []string {
	t.Helper()
	found, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName("identity.v1." + message))
	require.NoError(t, err)
	fields := found.(protoreflect.MessageDescriptor).Fields()
	var names []string
	for i := range fields.Len() {
		field := fields.Get(i)
		names = append(names, string(field.Name()))
		if part := field.Message(); part != nil && slices.Contains(companyParts, part.Name()) {
			for _, inside := range companyFields(t, string(part.Name())) {
				names = append(names, string(field.Name())+"."+inside)
			}
		}
	}
	return names
}

func TestCompanyAsksAgain(t *testing.T) {
	t.Parallel()
	call := func(name, answer string) string {
		return "curl -sX POST https://auth.example.com/identity.v1.IdentityService/" + name + " -d '{}'\n# -> " + answer + "\n"
	}
	refused, proved, given := call("RefreshToken", `{ "steps": [] }`), call("FinishProof", "{}"), call("RefreshToken", "{}")
	for _, tt := range []struct {
		name, example string
		want          bool
	}{
		{"refused, proved and asked again", refused + call("StartProof", "{}") + proved + given, true},
		{"asked once", refused + proved, false},
		{"nothing proved", refused + given, false},
		{"never refused", given + proved + given, false},
		{"no call", "echo RefreshToken", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, companyAsksAgain(tt.example))
		})
	}
}

func TestCompanyCaller(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		rule identity.Rule
		text string
		want bool
	}{
		{"an admin", identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin}, "Owner, admin", true},
		{"an owner alone", identity.Rule{Ask: identity.AskTenant, Role: identity.RoleOwner}, "An admin does it", false},
		{"the person", identity.Rule{Ask: identity.AskOwnSpace}, "The person does it", true},
		{"no session", identity.Rule{Ask: identity.AskNothing}, "It asks for no session.", true},
		{"nobody said", identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin}, "It ends the place.", false},
		{"a longer word", identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin}, "The administration", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, companyCaller(tt.rule).in(tt.text))
		})
	}
	assert.Empty(t, companyCaller(identity.Rule{Ask: identity.AskOperator}))
}

func TestCompanyRows(t *testing.T) {
	t.Parallel()
	page := docFile{relPath: "x.astro", text: `<p>Call <code>FindWays</code>.</p>
<table>
  <tr><th>Field</th><th>What it is</th></tr>
  <tr><td><code>id</code>, <code>non_human.may_add</code></td><td><code>of_it</code></td></tr>
  <tr><td>A sentence about <code>name</code></td><td>x</td></tr>
  <tr><td></td><td><code>more</code></td></tr>
</table>`}
	assert.Equal(t, []string{"id", "non_human.may_add"}, companyRowNames(page.text))
	assert.Equal(t, map[string][]string{"id, non_human.may_add": {"of_it"}, "A sentence about name": {"more"}}, companyClaimRows(page.text))
	assert.Contains(t, companyPieces(page), "Call FindWays.")
	assert.Contains(t, companyPieces(page), "id, non_human.may_add of_it")
	assert.Subset(t, companyFields(t, "TenantRule"), []string{"non_human.may_add", "programs", "programs.allowed"})
	assert.NotContains(t, companyFields(t, "TenantRule"), "members.ways")

	_, err := companyClaims(filepath.Join(t.TempDir(), "claims.go"))
	require.Error(t, err)
}
