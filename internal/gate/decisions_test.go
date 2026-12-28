package gate

import (
	"flag"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// writeDecisions is for whoever changes what a call asks. It writes the decisions anew, and what the file then differs
// in is who may do what now that could not before:
//
//	go test ./internal/gate -run TestTheTableDecidesAsWritten -write-decisions
var writeDecisions = flag.Bool("write-decisions", false, "write the file of who may make which call anew")

// rulesDecisions has a line for each call, and under it one for each decision with the callers it is about.
const rulesDecisions = "testdata/decisions.txt"

// rulesCaller is somebody the decisions are written for.
type rulesCaller struct {
	name   string
	caller identity.Caller
	// guardian says the child a request names is theirs, and platform that they are a platform admin.
	guardian, platform bool
	// kind is the kind of a machine credential, and ofRow says that it is the one the row itself names.
	kind  string
	ofRow bool
}

// rulesCallers are everybody the decisions are written for, in the order of the file.
func rulesCallers() []rulesCaller {
	noTenant := func(kind string) identity.Caller {
		caller := rulesOfProject("")
		caller.Claims.Kind = kind
		return caller
	}
	ofBeta := rulesHuman(identity.RoleAdmin)
	ofBeta.Claims.Tenant = rulesBeta
	pastRule := rulesHuman(identity.RoleOwner)
	pastRule.Claims.BreakGlass = true
	robotOfHost := rulesFrom(noTenant(identity.ClaimNonHuman), rulesStaff)
	credential := identity.Caller{Credential: rulesCredName, ProjectID: rulesShop}
	return []rulesCaller{
		{name: "nobody"},
		{name: "person with no tenant", caller: noTenant(identity.ClaimPerson), guardian: true},
		{name: "child", caller: noTenant(identity.ClaimChild)},
		{name: "visitor without an account", caller: noTenant(identity.ClaimAnonymous)},
		{name: "member", caller: rulesHuman(identity.RoleMember)},
		{name: "guest", caller: rulesHuman(identity.RoleGuest)},
		{name: "admin", caller: rulesHuman(identity.RoleAdmin)},
		{name: "admin with one duty", caller: rulesHuman(identity.RoleAdmin, identity.DutyPeople)},
		{name: "owner", caller: rulesHuman(identity.RoleOwner)},
		{name: "owner who came in past the rule", caller: pastRule},
		{name: "admin of another tenant", caller: ofBeta},
		{name: "admin of the project", caller: rulesOfProject(identity.RoleAdmin)},
		{name: "owner of the project", caller: rulesOfProject(identity.RoleOwner)},
		{name: "non-human member", caller: rulesNonHuman(identity.RoleMember)},
		{name: "non-human admin", caller: rulesNonHuman(identity.RoleAdmin)},
		{name: "non-human admin of the project", caller: rulesRobotOfProject()},
		{name: "platform admin", caller: rulesFrom(rulesOfProject(""), rulesStaff), platform: true},
		{name: "non-human platform admin", caller: robotOfHost, platform: true},
		{name: "credential tenant_operator", caller: credential, kind: tenantOperator},
		{name: "credential of the row's own kind", caller: credential, ofRow: true},
	}
}

// rulesIDs is what the requests name in each field: the callers' own project and tenant, and in it somebody else, who is
// a member. An owner and a ticket are left out, as most requests leave them out, and so is every field that is kept.
var rulesIDs = map[string]string{
	"project_id":            rulesShop,
	"tenant_id":             rulesAcme,
	"non_human_identity_id": rulesRobot,
	"user_id":               rulesBob,
	"address":               "bob@acme.example",
	"child_user_id":         rulesChild,
	"managed_child_user_id": rulesChild,
	"domain_id":             "domain-one",
	"alias_of_domain_id":    "domain-two",
	"invitation_id":         "invitation-one",
	"connection_id":         "connection-one",
	"id":                    "connection-one",
	"role":                  identity.RoleMember,
	"reason":                "asked by the owner",
}

// rulesNamed is what a request of a call names with each of its fields filled from rulesIDs.
func rulesNamed(t *testing.T, names *Names, call string) identity.Named {
	t.Helper()
	var named identity.Named
	for _, r := range names.calls[call].readers {
		field := string(r.field().Name())
		if id := rulesIDs[field]; id != "" {
			require.True(t, r.slot.put(&named, field, protoreflect.ValueOfString(id)), "%s names two in %s", call, field)
		}
	}
	return named
}

// rulesFound are the facts of what rulesNamed names: all of it is there, and is Acme's.
func rulesFound(named identity.Named) facts {
	f := rulesLive()
	f.AdminRolesAllowed, f.MayAddNonHuman = true, identity.NonHumanAddMembers
	f.TargetRole, f.TargetProjectRole = identity.RoleMember, identity.RoleMember
	if named.NonHumanID != "" {
		f.NonHumanKnown, f.NonHumanTenant = true, rulesAcme
	}
	return f
}

// rulesProofs says what each proof asks, after the word that a call passes.
var rulesProofs = map[proof]string{
	proofNone:         "",
	proofOwn:          ", their own space open",
	proofOwnRecent:    ", a way into their own space used recently",
	proofStrong:       ", a passkey or two steps of their own used recently",
	proofTenantStrong: ", a passkey or two steps that the tenant's rule counts used recently",
}

// rulesDecide says in words what a caller is answered. A credential that the row does not take is not looked at, and
// whoever then has no token is nobody.
func rulesDecide(t *testing.T, call string, named identity.Named, c rulesCaller) string {
	t.Helper()
	rule := identity.Asks[call]
	if rule.Ask == identity.AskNothing {
		return "passes"
	}
	refused := func(code connect.Code, reason refusal.Reason) string {
		return "refused: " + code.String() + " " + string(reason)
	}
	kinds, kind := credentialsAsked(rule, named), c.kind
	if c.ofRow && rule.Credential != "" {
		kind = kinds[0]
	}
	if c.caller.UserID == "" && !slices.Contains(kinds, kind) {
		return refused(connect.CodeUnauthenticated, refusal.MissingBearer)
	}

	f := rulesStands(c.caller, rulesFound(named))
	f.ManagesChild, f.AwaitsConsent, f.PlatformAdmin = c.guardian, c.guardian, c.platform
	a := rulesCall(rule, c.caller, named)
	a.procedure, a.credentialKind = call, kind
	v, err := decide(a, f)
	if err != nil {
		var no *identity.Refusal
		require.ErrorAs(t, err, &no, "%s by %s", call, c.name)
		return refused(no.Code, no.Reason)
	}
	var as []string
	if v.Staff {
		as = append(as, " as staff")
	}
	if v.Operator {
		as = append(as, " as the host")
	}
	require.Contains(t, rulesProofs, v.Proof)
	return "passes" + strings.Join(as, " and") + rulesProofs[v.Proof]
}

// rulesLines are the lines of one call, a decision each, in the order of the first caller who gets it.
func rulesLines(t *testing.T, names *Names, call string) string {
	t.Helper()
	named, callers := rulesNamed(t, names, call), rulesCallers()
	var decisions []string
	who := map[string][]string{}
	for _, c := range callers {
		decision := rulesDecide(t, call, named, c)
		if who[decision] == nil {
			decisions = append(decisions, decision)
		}
		who[decision] = append(who[decision], c.name)
	}
	var lines strings.Builder
	for _, decision := range decisions {
		whom := strings.Join(who[decision], ", ")
		if len(decisions) == 1 {
			whom = "everybody"
		}
		lines.WriteString("\t" + decision + ": " + whom + "\n")
	}
	return lines.String()
}

func TestTheTableDecidesAsWritten(t *testing.T) {
	t.Parallel()
	names := rulesNames(t)
	calls := slices.Sorted(maps.Keys(identity.Asks))
	decided := map[string]string{}
	var file strings.Builder
	for _, call := range calls {
		decided[call] = rulesLines(t, names, call)
		file.WriteString(call + "\n" + decided[call])
	}
	if *writeDecisions {
		require.NoError(t, os.WriteFile(rulesDecisions, []byte(file.String()), 0o600))
	}

	read, err := os.ReadFile(rulesDecisions)
	require.NoError(t, err)
	written, at := map[string]string{}, ""
	for line := range strings.Lines(string(read)) {
		if !strings.HasPrefix(line, "\t") {
			at = strings.TrimSpace(line)
			written[at] = ""
			continue
		}
		written[at] += line
	}
	const anew = "who may make this call is not what is written. If it is meant, write the file anew with -write-decisions"
	for _, call := range calls {
		assert.Equal(t, written[call], decided[call], "%s: %s", call, anew)
	}
	assert.Equal(t, calls, slices.Sorted(maps.Keys(written)), "the file has every call, and no other")
}

func TestNothingTellsWhatExists(t *testing.T) {
	t.Parallel()
	names := rulesNames(t)
	const theirs, nobodys = "one-that-is-theirs", "one-that-nobody-has"

	ofState := func(state string) func(*facts) {
		return func(f *facts) { f.TenantKnown, f.TenantState, f.HasMembers = state != "", state, state != "" }
	}
	noHuman := func(f *facts) { f.TargetRole, f.TargetProjectRole = "", "" }
	person := func(f *facts) { f.TargetProjectRole = identity.RoleOwner }
	identityOf := func(owner, tenant string) func(*facts) {
		return func(f *facts) {
			f.NonHumanKnown, f.NonHumanOwner, f.NonHumanTenant = true, owner, tenant
			f.NonHumanOutranks, f.SuspendedFromAbove = true, true
		}
	}
	noIdentity := func(f *facts) { f.NonHumanKnown, f.NonHumanTenant = false, "" }
	nothingRead := func(*facts) {}

	callers := map[string]identity.Caller{
		"a person with no tenant": rulesOfProject(""),
		"a member":                rulesHuman(identity.RoleMember),
		"an owner":                rulesHuman(identity.RoleOwner),
		"a non-human admin":       rulesNonHuman(identity.RoleAdmin),
		"somebody at the console": rulesFrom(rulesOfProject(""), rulesConsole),
	}
	// What is read of one that nobody has, and of each kind of one that is another's.
	for what, c := range map[string]struct {
		nobodys func(*facts)
		theirs  []func(*facts)
	}{
		"tenants":              {ofState(""), []func(*facts){ofState(tenantIsLive), ofState(tenantIsSuspended), ofState(tenantIsLatent)}},
		"accounts":             {noHuman, []func(*facts){person}},
		"addresses":            {noHuman, []func(*facts){person}},
		"non-human identities": {noIdentity, []func(*facts){identityOf(rulesBob, ""), identityOf("", rulesBeta)}},
		"owners":               {noHuman, []func(*facts){person}},
		"children":             {noHuman, []func(*facts){person}},
		"projects":             {nothingRead, []func(*facts){nothingRead}},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			refused := 0
			for _, call := range slices.Sorted(maps.Keys(names.calls)) {
				readers, rule := names.calls[call].readers, identity.Asks[call]
				i := slices.IndexFunc(readers, func(r reader) bool { return r.slot.what == what })
				if i < 0 || rule.Ask == identity.AskNothing {
					continue
				}
				answer := func(caller identity.Caller, id string, read func(*facts)) (verdict, error) {
					named := rulesNamed(t, names, call)
					if what == "owners" {
						// The list of somebody's identities, and no tenant's.
						named.TenantID, named.NonHumanID = "", ""
					}
					*readers[i].slot.one(&named) = id
					f := rulesFound(named)
					noHuman(&f)
					read(&f)
					a := rulesCall(rule, caller, named)
					a.procedure = call
					return decide(a, rulesStands(caller, f))
				}
				for name, caller := range callers {
					want, no := answer(caller, nobodys, c.nobodys)
					if no != nil {
						refused++
						rulesSilent(t, no, nobodys)
					}
					for _, read := range c.theirs {
						got, err := answer(caller, theirs, read)
						assert.Equal(t, no, err, "%s by %s", call, name)
						assert.Equal(t, want, got, "%s by %s", call, name)
					}
				}
			}
			assert.Positive(t, refused, "some call refuses it")
		})
	}
}

// rulesSilent asserts that a refusal does not repeat an id.
func rulesSilent(t *testing.T, err error, id string) {
	t.Helper()
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	assert.NotContains(t, no.Say, id)
	assert.Nil(t, no.Detail)
	assert.Empty(t, no.OfUserID)
	assert.Empty(t, no.Tried)
}
