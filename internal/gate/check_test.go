package gate

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// checkPasskey is what a session is told to do where a test has it lack something.
var checkPasskey = identity.Missing{{{Way: identity.WayPasskey}}}

// checkRefusedLine is the line of a refused call by the caller of ctx.
func checkRefusedLine(ctx context.Context, actor, tenantID, call string, why refusal.Reason) identity.AuditEvent {
	return identity.AuditEvent{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, EventType: "call_refused", Actor: actor, Target: call,
		Details: fmt.Appendf(nil, `{"reason":%q}`, why),
	}
}

// checkOperatorLine is the line of a call the host's staff make, in the list of their project.
func checkOperatorLine(w *checkWorld, actor, projectID, call string) identity.AuditEvent {
	return identity.AuditEvent{
		ProjectID: identity.ProjectOf(w.staff).ID, EventType: "operator_call", Actor: actor, Target: projectID, Success: true,
		Details: fmt.Appendf(nil, `{"call":%q}`, call),
	}
}

// called is the caller a handler gets for whoever made a call, before the gate says more.
func called(c identity.Caller, call string) identity.Caller {
	c.Procedure = call
	return c
}

func TestServiceCheck(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	inContext := checkHuman(w.shop, "alice")
	ctx := identity.WithCaller(w.shop, inContext)
	acme := identity.Named{TenantID: checkID(w.shop, "acme")}
	member, owner := checkInside(w.shop, "alice", identity.RoleMember), checkInside(w.shop, "alice", identity.RoleOwner)

	w.setRole(t, "alice", identity.RoleMember)
	missing, err := w.Check(ctx, "ChangeTenant", owner.Claims, acme)
	staffRefused(t, err, connect.CodePermissionDenied, refusal.CallerTenantRole)
	assert.Empty(t, missing)

	w.setRole(t, "alice", identity.RoleOwner)
	missing, err = w.Check(ctx, "ChangeTenant", member.Claims, acme)
	require.NoError(t, err)
	assert.Empty(t, missing)

	w.sessions.lacks = checkPasskey
	missing, err = w.Check(ctx, "ChangeTenant", owner.Claims, acme)
	require.NoError(t, err)
	assert.Equal(t, checkPasskey, missing)

	assert.Equal(t, inContext, identity.CallerOf(ctx), "the token that was asked about is not the caller's from then on")
}

// Whoever has no account passes where nothing is asked, or where a ticket stands in for one.
func TestServiceAdmitNobody(t *testing.T) {
	t.Parallel()
	w := checkApart(t)
	// Whatever somebody could say of themself beside a token is taken from them.
	claimed := checkFrom()
	claimed.Staff, claimed.Operator, claimed.Credential, claimed.Reason = true, true, "somebody", checkWhy
	ticket := identity.Named{Ticket: "ticket-one"}

	for _, c := range []struct {
		call  string
		named identity.Named
	}{{"Renew", identity.Named{}}, {"Enrol", ticket}} {
		admitted, err := w.Admit(w.shop, Call{
			Procedure: c.call, Named: c.named, Caller: claimed,
			Presented: Presented{Keys: map[string]string{tenantOperator: "of-no-use-here"}},
		})
		require.NoError(t, err, c.call)
		assert.Equal(t, Admitted{Caller: called(checkFrom(), c.call), ProjectID: rulesShop}, admitted, c.call)
	}
	assert.Zero(t, w.logs.Len())
	assert.Empty(t, w.counted())

	for _, c := range []struct {
		call  string
		named identity.Named
	}{{"ListMine", identity.Named{}}, {"ListMine", ticket}, {"Enrol", identity.Named{}}, {"ServeTenant", identity.Named{}}} {
		admitted, err := w.Admit(w.shop, Call{Procedure: c.call, Named: c.named, Caller: claimed})
		staffRefused(t, err, connect.CodeUnauthenticated, refusal.MissingBearer)
		assert.Empty(t, admitted, c.call)
	}
	assert.Empty(t, w.events.taken(), "a refusal of somebody nobody knows is only counted")
	assert.Equal(t, map[string]int64{
		"identity_gate_refusals_total procedure=ListMine reason=missing_bearer":    2,
		"identity_gate_refusals_total procedure=Enrol reason=missing_bearer":       1,
		"identity_gate_refusals_total procedure=ServeTenant reason=missing_bearer": 1,
	}, w.counted())
}

// An app whose calls do not come to its project's own host says by its product whose it is.
func TestServiceAdmitProduct(t *testing.T) {
	t.Parallel()
	w := checkApart(t)
	w.products.of = map[string]string{"acme-app": rulesOther, "gone-app": "project-gone"}
	w.projects.refuse = func(_ context.Context, projectID string) error {
		if projectID == rulesOther || projectID == rulesShop {
			return nil
		}
		return identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "there is no such product")
	}
	somebody := checkHuman(w.shop, "alice")

	for name, c := range map[string]struct {
		product string
		unnamed bool
		caller  identity.Caller
		want    string
	}{
		"none named":                                 {"", true, checkFrom(), rulesShop},
		"none but spaces":                            {" ", false, checkFrom(), rulesShop},
		"one that is claimed":                        {" acme-app ", true, checkFrom(), rulesOther},
		"a project's id":                             {rulesOther, true, checkFrom(), rulesOther},
		"the default project's id":                   {rulesShop, true, checkFrom(), rulesShop},
		"the project of the host":                    {rulesShop, false, checkFrom(), rulesShop},
		"somebody signed in, whose session decides":  {"acme-app", true, somebody, rulesShop},
		"somebody signed in, with one nobody claims": {"no-app", false, somebody, rulesShop},
	} {
		admitted, err := w.Admit(w.shop, Call{Procedure: "Renew", Caller: c.caller, Product: c.product, Unnamed: c.unnamed})
		require.NoError(t, err, name)
		assert.Equal(t, Admitted{Caller: called(c.caller, "Renew"), ProjectID: c.want}, admitted, name)
	}
	assert.Empty(t, w.counted())

	for name, c := range map[string]struct {
		product string
		unnamed bool
	}{
		"another project's than the host's":       {"acme-app", false},
		"another project's id than the host's":    {rulesOther, false},
		"one nobody claimed, at a host's":         {"no-app", false},
		"one nobody claimed":                      {"no-app", true},
		"one of a project that is not served now": {"gone-app", true},
	} {
		admitted, err := w.Admit(w.shop, Call{Procedure: "Renew", Caller: checkFrom(), Product: c.product, Unnamed: c.unnamed})
		staffRefused(t, err, connect.CodeInvalidArgument, refusal.ProductUnknown)
		require.EqualError(t, err, "unknown product", "%s: nobody is told which of them it is", name)
		assert.Empty(t, admitted, name)
	}
	assert.Equal(t, map[string]int64{"identity_gate_refusals_total procedure=Renew reason=product_unknown": 5}, w.counted())
	assert.Empty(t, w.events.taken(), "nobody is known, so only the count says it")

	// No other row reads it: whoever is known is in the project of their token.
	admitted, err := w.Admit(w.shop, Call{Procedure: "ListMine", Caller: somebody, Product: "acme-app", Unnamed: true})
	require.NoError(t, err)
	assert.Equal(t, rulesShop, admitted.ProjectID)

	failed := errors.New("it cannot be read")
	fault := func(product string) {
		t.Helper()
		admitted, err := w.Admit(w.shop, Call{Procedure: "Renew", Caller: checkFrom(), Product: product, Unnamed: true})
		require.ErrorIs(t, err, failed)
		var no *identity.Refusal
		require.NotErrorAs(t, err, &no)
		assert.Empty(t, admitted)
	}
	w.projects.refuse = func(context.Context, string) error { return failed }
	fault("acme-app")
	w.products.err = failed
	fault("acme-app")
}

func TestServiceAdmitHuman(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	shop, acme, beta := identity.ProjectOf(w.shop).ID, checkID(w.shop, "acme"), checkID(w.shop, "beta")
	carol := checkInside(w.shop, "carol", identity.RoleAdmin)
	onBob := Call{Procedure: "ActOnMember", Named: identity.Named{TenantID: acme, UserID: checkID(w.shop, "bob")}, Caller: carol}

	admitted, err := w.Admit(w.shop, onBob)
	require.NoError(t, err)
	// An admin with every duty has a place whose list of them is empty.
	counted := called(carol, "ActOnMember")
	counted.Claims.TenantDuties = []string{}
	assert.Equal(t, Admitted{Caller: counted, ProjectID: shop}, admitted)
	assert.Empty(t, w.events.taken())
	assert.Zero(t, w.logs.Len(), "a call of a tenant's own people is written by its handler alone")

	forged := onBob
	forged.Caller.Staff, forged.Caller.Operator, forged.Caller.Credential, forged.Caller.Reason = true, true, serverName, checkWhy
	admitted, err = w.Admit(w.shop, forged)
	require.NoError(t, err)
	assert.Equal(t, counted, admitted.Caller, "only the gate says as whom somebody calls")

	onAlice := onBob
	onAlice.Named.UserID = checkID(w.shop, "alice")
	admitted, err = w.Admit(w.shop, onAlice)
	staffRefused(t, err, connect.CodePermissionDenied, refusal.NamedAboveCaller)
	assert.Empty(t, admitted)
	otherTenant := onBob
	otherTenant.Named.TenantID = beta
	_, err = w.Admit(w.shop, otherTenant)
	staffRefused(t, err, connect.CodePermissionDenied, refusal.CallerOtherTenant)
	assert.Equal(t, []identity.AuditEvent{
		checkRefusedLine(w.shop, carol.UserID, acme, "ActOnMember", refusal.NamedAboveCaller),
		checkRefusedLine(w.shop, carol.UserID, beta, "ActOnMember", refusal.CallerOtherTenant),
	}, w.events.taken())

	// The steps a session lacks are asked for, and are no refusal.
	w.sessions.lacks = checkPasskey
	own := Call{Procedure: "ChangeOwn", Caller: carol}
	admitted, err = w.Admit(w.shop, own)
	require.NoError(t, err)
	assert.Equal(t, Admitted{Missing: checkPasskey}, admitted, "nobody may take such an answer for one that passes")
	assert.Equal(t, []string{"own " + shop + " " + carol.SID + " recent=true"}, w.sessions.asked)
	assert.Empty(t, w.events.taken())
	w.sessions.lacks = nil
	admitted, err = w.Admit(w.shop, own)
	require.NoError(t, err)
	assert.Equal(t, Admitted{Caller: called(counted, "ChangeOwn"), ProjectID: shop}, admitted)
}

// Whoever tries the ids of other tenants is answered as for one that nobody has, and the audit list has no line that
// tells the one from the other.
func TestServiceElsewhere(t *testing.T) {
	t.Parallel()
	w := checkApart(t)
	admin := rulesHuman(identity.RoleAdmin)
	a := rulesCall(identity.Rule{}, admin, identity.Named{TenantID: rulesAcme})

	require.NoError(t, w.elsewhere(w.shop, a, facts{}))
	assert.Zero(t, w.logs.Len())

	err := w.elsewhere(w.shop, a, facts{Seen: identity.Seen{Elsewhere: identity.NamedDomain}})
	assert.Equal(t, identity.NoSuchDomain(), err)
	assert.Empty(t, w.events.taken())
	assert.Equal(t, []map[string]any{{"call": "SetSomething", "by": rulesAlice, "what": identity.NamedDomain}}, w.lines("named_elsewhere"))
}

// A handler reads the role and the duties that were counted, and nothing its caller's token was made with.
func TestServiceAdmitHandsOnWhatCounts(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	carol := checkInside(w.shop, "carol", identity.RoleOwner, identity.DutyDomains)
	carol.Claims.Role = identity.RoleAdmin
	onBob := Call{
		Procedure: "ActOnMember", Named: identity.Named{TenantID: checkID(w.shop, "acme"), UserID: checkID(w.shop, "bob")}, Caller: carol,
	}

	w.exec(w.shop, t, `UPDATE tenant_memberships SET duties = '{people}' WHERE project_id = $1 AND user_id = $2`, checkID(w.shop, "carol"))
	admitted, err := w.Admit(w.shop, onBob)
	require.NoError(t, err)
	want := called(carol, "ActOnMember")
	want.Claims.TenantRole, want.Claims.TenantDuties, want.Claims.Role = identity.RoleAdmin, []string{identity.DutyPeople}, ""
	assert.Equal(t, want, admitted.Caller)

	w.exec(w.shop, t, `UPDATE users SET role = 'admin' WHERE project_id = $1 AND id = $2`, checkID(w.shop, "carol"))
	carol.Claims.Role = ""
	onBob.Caller = carol
	admitted, err = w.Admit(w.shop, onBob)
	require.NoError(t, err)
	assert.Equal(t, identity.RoleAdmin, admitted.Caller.Claims.Role)

	// Where no role is compared none was read, and what the token says is no answer in its place.
	admitted, err = w.Admit(w.shop, Call{Procedure: "ListMine", Caller: checkInside(w.shop, "carol", identity.RoleOwner, identity.DutyPeople)})
	require.NoError(t, err)
	assert.Empty(t, admitted.Caller.Claims.TenantRole)
	assert.Empty(t, admitted.Caller.Claims.TenantDuties)
	assert.Empty(t, admitted.Caller.Claims.Role)
}

// A handler reads the role that was counted for a non-human identity, whatever its place says.
func TestServiceAdmitNonHuman(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	acme := checkID(w.shop, "acme")
	robot := checkInside(w.shop, "robot", identity.RoleOwner)
	robot.Claims.Kind, robot.Claims.Role = identity.ClaimNonHuman, identity.RoleAdmin
	onBob := Call{Procedure: "ActOnMember", Named: identity.Named{TenantID: acme, UserID: checkID(w.shop, "bob")}, Caller: robot}

	w.setRole(t, "robot", identity.RoleOwner)
	w.exec(w.shop, t, `UPDATE users SET role = 'admin' WHERE project_id = $1 AND id = $2`, checkID(w.shop, "robot"))
	w.exec(w.shop, t, `
		UPDATE projects SET config_json = '{"non_human_identities": {"allow_admin_roles": true}}' WHERE id = $1`)
	admitted, err := w.Admit(w.shop, onBob)
	require.NoError(t, err)
	assert.Equal(t, identity.RoleAdmin, admitted.Caller.Claims.TenantRole)
	assert.Equal(t, identity.RoleAdmin, admitted.Caller.Claims.Role)
	onAlice := onBob
	onAlice.Named.UserID = checkID(w.shop, "alice")
	_, err = w.Admit(w.shop, onAlice)
	staffRefused(t, err, connect.CodePermissionDenied, refusal.NamedAboveCaller)

	w.exec(w.shop, t, `UPDATE projects SET config_json = '{}' WHERE id = $1`)
	_, err = w.Admit(w.shop, onBob)
	staffRefused(t, err, connect.CodePermissionDenied, refusal.CallerTenantRole)
	admitted, err = w.Admit(w.shop, Call{Procedure: "ReadTenant", Named: identity.Named{TenantID: acme}, Caller: robot})
	require.NoError(t, err)
	assert.Equal(t, identity.RoleMember, admitted.Caller.Claims.TenantRole)
	assert.Empty(t, admitted.Caller.Claims.Role)
}

func TestServiceAdmitCredential(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	shop := identity.ProjectOf(w.shop).ID
	operatorID, operatorKey := w.addKey(w.shop, t, tenantOperator, "active")
	readerID, readerKey := w.addKey(w.shop, t, directoryReader, "active")
	acme, why := checkID(w.shop, "acme"), " "+checkWhy+" "
	operatorsKey := map[string]string{tenantOperator: operatorKey}
	mailID, mailKey := w.addKey(w.shop, t, "mail_host", "active")
	client := func(id string) Presented { return Presented{ClientID: id, ClientSecret: checkSecret} }

	for name, c := range map[string]struct {
		// from is the project the request came to.
		from   context.Context
		call   string
		named  identity.Named
		sent   Presented
		by     string
		staff  bool
		reason string
	}{
		"the host of the product, for the project": {
			from: w.shop, call: "ServeTenant", named: identity.Named{Reason: &why}, sent: Presented{Keys: operatorsKey},
			by: operatorID, staff: true, reason: checkWhy,
		},
		"the same, sent to another project": {
			from: w.console, call: "ServeTenant", sent: Presented{Keys: operatorsKey}, by: operatorID, staff: true,
		},
		"the same, in place of a tenant's people": {
			from: w.shop, call: "ChangeTenant", named: identity.Named{TenantID: acme, Reason: &why}, sent: Presented{Keys: operatorsKey},
			by: operatorID, staff: true, reason: checkWhy,
		},
		"a reader of a directory": {
			from: w.shop, call: "ReadDirectory", named: identity.Named{TenantID: acme},
			sent: Presented{Keys: map[string]string{directoryReader: readerKey}}, by: readerID,
		},
		"the host of a company's mail": {
			from: w.shop, call: "HostMail", named: identity.Named{TenantID: acme},
			sent: Presented{Keys: map[string]string{"mail_host": mailKey}}, by: mailID,
		},
		"the host of the product, on the same row": {
			from: w.shop, call: "HostMail", named: identity.Named{TenantID: acme, Reason: &why}, sent: Presented{Keys: operatorsKey},
			by: operatorID, staff: true, reason: checkWhy,
		},
		"an app":            {from: w.shop, call: "AskForApp", sent: client("app-one"), by: "app-one"},
		"a resource server": {from: w.shop, call: "AskForResource", sent: client("resource-one"), by: "resource-one"},
	} {
		want := called(checkFrom(), c.call)
		want.Credential, want.Staff, want.Reason = c.by, c.staff, c.reason
		// A good token beside it says nothing about the caller, who is the credential.
		for _, caller := range []identity.Caller{checkFrom(), checkInside(w.shop, "alice", identity.RoleOwner)} {
			admitted, err := w.Admit(c.from, Call{Procedure: c.call, Named: c.named, Caller: caller, Presented: c.sent})
			require.NoError(t, err, name)
			assert.Equal(t, Admitted{Caller: want, ProjectID: shop}, admitted, name)
			assert.Equal(t, []map[string]any{{
				"call": c.call, "by": "credential:" + c.by, "staff": c.staff, "operator": false, "project_id": shop,
			}}, w.lines("call_admitted"), name)
			w.logs.TakeAll()
		}
	}
	assert.Empty(t, w.events.taken())
	assert.Empty(t, w.sessions.asked, "a credential has no session to prove anything in")

	// A wrong one is the answer, whoever's token came beside it, and nobody's name is written with it.
	admitted, err := w.Admit(w.shop, Call{
		Procedure: "ChangeTenant", Named: identity.Named{TenantID: acme}, Caller: checkInside(w.shop, "alice", identity.RoleOwner),
		Presented: Presented{Keys: map[string]string{tenantOperator: operatorID + ".something-else"}},
	})
	checkCredential(t, err)
	assert.Empty(t, admitted)
	assert.Empty(t, w.events.taken())
	assert.Equal(t, map[string]int64{
		"identity_gate_refusals_total procedure=ChangeTenant reason=credential_refused": 1,
	}, w.counted())

	// Two that the row takes each by itself are nobody's call, even where both are right.
	admitted, err = w.Admit(w.shop, Call{
		Procedure: "HostMail", Named: identity.Named{TenantID: acme, Reason: &why}, Caller: checkFrom(),
		Presented: Presented{Keys: map[string]string{"mail_host": mailKey, tenantOperator: operatorKey}},
	})
	checkCredential(t, err)
	assert.Empty(t, admitted)
	assert.Empty(t, w.events.taken())

	// What a credential is refused for is in the list of its project.
	_, err = w.Admit(w.console, Call{
		Procedure: "ChangeTenant", Named: identity.Named{TenantID: checkID(w.shop, "nobody"), Reason: &why}, Caller: checkFrom(),
		Presented: Presented{Keys: operatorsKey},
	})
	staffRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown)
	assert.Equal(t, []identity.AuditEvent{
		checkRefusedLine(w.shop, "credential:"+operatorID, "", "ChangeTenant", refusal.TenantUnknown),
	}, w.events.taken(), "an id somebody made up is not written")
}

func TestServiceAdmitStaff(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	shop, acme := identity.ProjectOf(w.shop).ID, checkID(w.shop, "acme")
	dana := checkOfProject(w.shop, "dana", identity.RoleAdmin)
	call := func(reason string) Call {
		return Call{Procedure: "ChangeTenant", Named: identity.Named{TenantID: acme, Reason: &reason}, Caller: dana}
	}

	w.sessions.lacks = checkPasskey
	admitted, err := w.Admit(w.shop, call(" "))
	staffRefused(t, err, connect.CodeInvalidArgument, refusal.CallReasonInvalid)
	assert.Empty(t, admitted)
	assert.Empty(t, w.sessions.asked, "a call without a reason asks nobody for a step")
	assert.Len(t, w.events.taken(), 1)

	admitted, err = w.Admit(w.shop, call(checkWhy))
	require.NoError(t, err)
	assert.Equal(t, Admitted{Missing: checkPasskey}, admitted)

	w.sessions.lacks = nil
	admitted, err = w.Admit(w.shop, call(" "+checkWhy+" "))
	require.NoError(t, err)
	want := called(dana, "ChangeTenant")
	want.Staff, want.Reason = true, checkWhy
	assert.Equal(t, Admitted{Caller: want, ProjectID: shop}, admitted)
	asked := "strong " + shop + " " + dana.SID + " tenant="
	assert.Equal(t, []string{asked, asked}, w.sessions.asked, "they prove it by ways of their own, and by none of the tenant's")
	assert.Equal(t, []map[string]any{{
		"call": "ChangeTenant", "by": dana.UserID, "staff": true, "operator": false, "project_id": shop,
	}}, w.lines("call_admitted"))
}

func TestServiceAdmitOperator(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	shop, staff := identity.ProjectOf(w.shop).ID, identity.ProjectOf(w.staff).ID
	ann := checkHuman(w.staff, "ann")
	first := Call{Procedure: firstPlatformAdmin, Caller: ann, Presented: Presented{AdminSecret: checkServerSecret}}

	// The server makes the first, whichever project the request came to and whoever's token came beside its secret.
	admitted, err := w.Admit(w.shop, first)
	require.NoError(t, err)
	server := called(checkFrom(), firstPlatformAdmin)
	server.Credential, server.Operator = serverName, true
	assert.Equal(t, Admitted{Caller: server, ProjectID: staff}, admitted)
	assert.Equal(t, []identity.AuditEvent{checkOperatorLine(w, "credential:server", "", firstPlatformAdmin)}, w.events.taken())

	// No other call takes the secret, and Ann is nobody yet.
	_, err = w.Admit(w.staff, Call{Procedure: "ChangeHost", Caller: ann, Presented: first.Presented})
	staffRefused(t, err, connect.CodePermissionDenied, refusal.CallerNotOperator)
	assert.Equal(t, []identity.AuditEvent{checkRefusedLine(w.staff, ann.UserID, "", "ChangeHost", refusal.CallerNotOperator)}, w.events.taken())

	// Whether there is a platform admin already is asked where the first is made, so the same call sent again gets there.
	w.grantAnn(t)
	admitted, err = w.Admit(w.shop, first)
	require.NoError(t, err)
	assert.Equal(t, Admitted{Caller: server, ProjectID: staff}, admitted)
	assert.Equal(t, []identity.AuditEvent{checkOperatorLine(w, "credential:server", "", firstPlatformAdmin)}, w.events.taken())

	w.logs.TakeAll()
	want := called(ann, "ChangeProject")
	want.Operator = true
	for _, c := range []struct {
		call, names, inside string
	}{{"ChangeProject", shop, shop}, {"ChangeProject", "", staff}, {"ChangeHost", "", staff}, {"ChangeHost", shop, shop}} {
		w.sessions.lacks, w.sessions.asked = checkPasskey, nil
		call := Call{Procedure: c.call, Named: identity.Named{ProjectID: c.names}, Caller: ann}
		admitted, err = w.Admit(w.staff, call)
		require.NoError(t, err)
		assert.Equal(t, Admitted{Missing: checkPasskey}, admitted)
		assert.Empty(t, w.events.taken(), "a call that did not run is not written as one that did")

		w.sessions.lacks = nil
		admitted, err = w.Admit(w.staff, call)
		require.NoError(t, err)
		want.Procedure = c.call
		assert.Equal(t, Admitted{Caller: want, ProjectID: c.inside}, admitted)
		asked := "strong " + staff + " " + ann.SID + " tenant="
		assert.Equal(t, []string{asked, asked}, w.sessions.asked, "the session is of the staff project, whichever is named")
		assert.Equal(t, []identity.AuditEvent{checkOperatorLine(w, ann.UserID, c.names, c.call)}, w.events.taken())
		assert.Equal(t, []map[string]any{{
			"call": c.call, "by": ann.UserID, "staff": false, "operator": true, "project_id": c.inside,
		}}, w.lines("call_admitted"))
		w.logs.TakeAll()
	}

	// An admin of one project calls about it from the console, and is no operator.
	cora := checkHuman(w.console, "cora")
	admitted, err = w.Admit(w.console, Call{Procedure: "ChangeProject", Named: identity.Named{ProjectID: shop}, Caller: cora})
	require.NoError(t, err)
	assert.Equal(t, Admitted{Caller: called(cora, "ChangeProject"), ProjectID: shop}, admitted)
	assert.Empty(t, w.events.taken())

	w.events.err = errors.New("the list cannot be written")
	admitted, err = w.Admit(w.staff, Call{Procedure: "ChangeHost", Caller: ann})
	require.ErrorIs(t, err, w.events.err)
	assert.Empty(t, admitted, "an operator's call that nobody could see is not made")
}

func TestServiceAdmitFault(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	_, key := w.addKey(w.shop, t, tenantOperator, "active")
	alice := checkInside(w.shop, "alice", identity.RoleOwner)
	acme := identity.Named{TenantID: checkID(w.shop, "acme")}
	faulty := func(ctx context.Context, name string, c Call) error {
		t.Helper()
		admitted, err := w.Admit(ctx, c)
		require.Error(t, err, name)
		var no *identity.Refusal
		assert.NotErrorAs(t, err, &no, name)
		assert.Empty(t, admitted, name)
		return err
	}
	keyed := Presented{Keys: map[string]string{tenantOperator: key}}
	first := Call{Procedure: firstPlatformAdmin, Caller: checkFrom(), Presented: Presented{AdminSecret: checkServerSecret}}

	err := faulty(w.shop, "a call without a row", Call{Procedure: "NoSuchCall", Caller: alice})
	assert.ErrorContains(t, err, "NoSuchCall")

	w.away(func() {
		_ = faulty(w.shop, "a token", Call{Procedure: "ActOnMember", Named: acme, Caller: alice})
		_ = faulty(w.shop, "a credential", Call{Procedure: "ServeTenant", Caller: checkFrom(), Presented: keyed})
	})

	failed := errors.New("it cannot be read")
	w.sessions.err = failed
	require.ErrorIs(t, faulty(w.shop, "what a session lacks", Call{Procedure: "ChangeTenant", Named: acme, Caller: alice}), failed)

	w.projects.refuse = func(context.Context, string) error { return failed }
	require.ErrorIs(t, faulty(w.shop, "a credential's project", Call{Procedure: "ServeTenant", Caller: checkFrom(), Presented: keyed}), failed)
	require.ErrorIs(t, faulty(w.shop, "the staff project", first), failed)

	assert.Empty(t, w.events.taken(), "a fault says nothing about the caller")
	assert.Equal(t, map[string]int64{
		"identity_operator_secret_total procedure=CreateFirstPlatformAdmin served=true": 1,
	}, w.counted(), "and is not counted as a refusal")
}

// A project is served to the host's staff while it is suspended, so whoever reads one is told first who asks.
func TestServiceAdmitSuspendedProject(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	_, key := w.addKey(w.shop, t, tenantOperator, "active")
	var askedBy []string
	w.projects.refuse = func(ctx context.Context, _ string) error {
		caller := identity.CallerOf(ctx)
		askedBy = append(askedBy, caller.By())
		if caller.Operator {
			return nil
		}
		return identity.Refuse(connect.CodePermissionDenied, refusal.TenantSuspended, "the project is suspended")
	}
	_, err := w.Admit(w.shop, Call{Procedure: "ServeTenant", Caller: checkFrom(), Presented: Presented{Keys: map[string]string{tenantOperator: key}}})
	staffRefused(t, err, connect.CodePermissionDenied, refusal.TenantSuspended)
	_, err = w.Admit(w.shop, Call{Procedure: firstPlatformAdmin, Caller: checkFrom(), Presented: Presented{AdminSecret: checkServerSecret}})
	require.NoError(t, err)
	require.NotEmpty(t, askedBy)
	assert.Contains(t, askedBy[0], tenantOperator)
	for _, by := range askedBy[1:] {
		assert.Equal(t, "credential:server", by)
	}
}

func TestProjectOfCall(t *testing.T) {
	t.Parallel()
	about := identity.Named{ProjectID: rulesOther}
	for name, c := range map[string]struct {
		ask   identity.Ask
		named identity.Named
		want  string
	}{
		"a project's":                {identity.AskProject, about, rulesOther},
		"an operator's":              {identity.AskOperator, about, rulesOther},
		"a project's, with none":     {identity.AskProject, identity.Named{}, rulesShop},
		"a tenant's":                 {identity.AskTenant, about, rulesShop},
		"a call that asks a session": {identity.AskSession, about, rulesShop},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, projectOfCall(rulesCall(identity.Rule{Ask: c.ask}, rulesHuman(identity.RoleMember), c.named)))
		})
	}
}

func TestServiceJudge(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	a := asked{
		procedure: "ActOnMember", rule: checkAsks["ActOnMember"], caller: checkInside(w.shop, "carol", identity.RoleAdmin),
		named:     identity.Named{TenantID: checkID(w.shop, "acme"), UserID: checkID(w.shop, "bob")},
		projectID: identity.ProjectOf(w.shop).ID, host: w.host,
	}
	v, f, err := w.judge(w.shop, a)
	require.NoError(t, err)
	assert.Equal(t, verdict{Role: identity.RoleAdmin, Duties: []string{}}, v)
	assert.True(t, f.TenantKnown)

	w.setRole(t, "bob", identity.RoleOwner)
	v, f, err = w.judge(w.shop, a)
	_ = rulesAnswer(t, err, refusal.NamedAboveCaller)
	assert.Empty(t, v)
	assert.True(t, f.TenantKnown, "a refusal is written with the tenant")

	w.away(func() { v, f, err = w.judge(w.shop, a) })
	require.Error(t, err)
	var no *identity.Refusal
	assert.NotErrorAs(t, err, &no)
	assert.Empty(t, v)
	assert.Empty(t, f)
}

func TestServiceMissing(t *testing.T) {
	t.Parallel()
	w := checkApart(t)
	a := rulesCall(identity.Rule{Ask: identity.AskTenant}, rulesHuman(identity.RoleOwner), identity.Named{TenantID: rulesAcme})
	a.caller.SID = "session-one"
	unnamed := a
	unnamed.named = identity.Named{NonHumanID: rulesRobot}
	ofAcme := facts{Seen: identity.Seen{NonHumanTenant: rulesAcme}}
	w.sessions.lacks = checkPasskey

	for name, c := range map[string]struct {
		a     asked
		f     facts
		proof proof
		asks  string
	}{
		"their own space":                   {a, facts{}, proofOwn, "own project-shop session-one recent=false"},
		"their own space, proved recently":  {a, facts{}, proofOwnRecent, "own project-shop session-one recent=true"},
		"two steps of their own":            {a, facts{}, proofStrong, "strong project-shop session-one tenant="},
		"two steps the tenant named counts": {a, ofAcme, proofTenantStrong, "strong project-shop session-one tenant=tenant-acme"},
		"two steps the identity's tenant counts": {
			unnamed, ofAcme, proofTenantStrong, "strong project-shop session-one tenant=tenant-acme",
		},
	} {
		w.sessions.asked = nil
		missing, err := w.missing(w.shop, c.a, verdict{Proof: c.proof}, c.f)
		require.NoError(t, err, name)
		assert.Equal(t, checkPasskey, missing, name)
		assert.Equal(t, []string{c.asks}, w.sessions.asked, name)
	}

	w.sessions.asked = nil
	missing, err := w.missing(w.shop, a, verdict{}, facts{})
	require.NoError(t, err)
	assert.Empty(t, missing)
	noSession := a
	noSession.caller.SID = ""
	missing, err = w.missing(w.shop, noSession, verdict{Proof: proofOwn}, facts{})
	staffRefused(t, err, connect.CodeUnauthenticated, refusal.CallerUnverified)
	assert.Empty(t, missing)
	missing, err = w.missing(w.shop, a, verdict{Proof: proofTenantStrong + 1}, facts{})
	require.Error(t, err, "a proof nobody knows lets nobody through")
	assert.Empty(t, missing)
	assert.Empty(t, w.sessions.asked)

	w.sessions.err = errors.New("the session cannot be read")
	missing, err = w.missing(w.shop, a, verdict{Proof: proofStrong}, facts{})
	require.ErrorIs(t, err, w.sessions.err)
	assert.Empty(t, missing)
}

func TestServiceRefused(t *testing.T) {
	t.Parallel()
	inAcme := identity.Named{TenantID: rulesAcme, UserID: rulesBob}
	known := facts{TenantKnown: true}
	why := identity.Refuse(connect.CodePermissionDenied, refusal.CallerTenantRole, "not you")
	const counted = "identity_gate_refusals_total procedure=SetSomething reason=caller_tenant_role"

	for name, c := range map[string]struct {
		caller identity.Caller
		f      facts
		err    error
		// line is who the line is of and which tenant it is about, or empty where there is none.
		actor, tenantID string
		counts          bool
	}{
		"a member, with the tenant":             {rulesHuman(identity.RoleMember), known, why, rulesAlice, rulesAcme, true},
		"a tenant that is not there":            {rulesHuman(identity.RoleMember), facts{}, why, rulesAlice, "", true},
		"an answer with more round it":          {rulesHuman(identity.RoleMember), known, fmt.Errorf("asking: %w", why), rulesAlice, rulesAcme, true},
		"a credential":                          {identity.Caller{Credential: rulesCredName}, known, why, "credential:" + rulesCredName, rulesAcme, true},
		"somebody nobody knows":                 {checkFrom(), known, why, "", "", true},
		"a fault, which is not the caller's do": {rulesHuman(identity.RoleMember), known, errors.New("it cannot be read"), "", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := checkApart(t)
			w.refused(identity.WithCaller(w.shop, c.caller), rulesCall(identity.Rule{}, c.caller, inAcme), c.f, c.err)
			var lines []identity.AuditEvent
			if c.actor != "" {
				lines = []identity.AuditEvent{checkRefusedLine(w.shop, c.actor, c.tenantID, "SetSomething", refusal.CallerTenantRole)}
			}
			assert.Equal(t, lines, w.events.taken())
			counts := map[string]int64{}
			if c.counts {
				counts[counted] = 1
			}
			assert.Equal(t, counts, w.counted())
		})
	}

	t.Run("the list cannot be written", func(t *testing.T) {
		t.Parallel()
		w := checkApart(t)
		w.events.err = errors.New("the list cannot be written")
		w.refused(identity.WithCaller(w.shop, rulesHuman(identity.RoleMember)), rulesCall(identity.Rule{}, rulesHuman(identity.RoleMember), inAcme), known, why)
		assert.Equal(t, map[string]int64{counted: 1}, w.counted())
		assert.Equal(t, []map[string]any{{
			"call": "SetSomething", "reason": "caller_tenant_role", "error": "the list cannot be written",
		}}, w.lines("refusal_not_audited"))
	})
}

// A refusal is written though the work it was found in is undone.
func TestServiceRefusedInTransaction(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	carol := checkInside(w.shop, "carol", identity.RoleAdmin)
	call := Call{
		Procedure: "ActOnMember", Caller: carol,
		Named: identity.Named{TenantID: checkID(w.shop, "acme"), UserID: checkID(w.shop, "alice")},
	}
	undone := errors.New("undone")
	require.ErrorIs(t, w.db.InTx(w.shop, func(ctx context.Context) error {
		_, err := w.Admit(ctx, call)
		staffRefused(t, err, connect.CodePermissionDenied, refusal.NamedAboveCaller)
		assert.Empty(t, w.events.taken(), "not before the transaction is over")
		return undone
	}), undone)
	assert.Equal(t, []identity.AuditEvent{
		checkRefusedLine(w.shop, carol.UserID, checkID(w.shop, "acme"), "ActOnMember", refusal.NamedAboveCaller),
	}, w.events.taken())
}

func TestServiceNoteOperator(t *testing.T) {
	t.Parallel()
	w := checkApart(t)
	robot := rulesFrom(rulesNonHuman(identity.RoleMember), rulesStaff)
	robot.UserID = rulesRobot
	for _, c := range []struct {
		caller           identity.Caller
		actor, projectID string
	}{
		{rulesFrom(rulesOfProject(""), rulesStaff), rulesAlice, rulesShop},
		{robot, rulesRobot, rulesShop},
		{identity.Caller{Credential: serverName}, "credential:server", ""},
	} {
		require.NoError(t, w.noteOperator(w.shop, called(c.caller, "ChangeHost"), c.projectID))
		assert.Equal(t, []identity.AuditEvent{checkOperatorLine(w, c.actor, c.projectID, "ChangeHost")}, w.events.taken())
	}

	w.events.err = errors.New("the list cannot be written")
	require.ErrorIs(t, w.noteOperator(w.shop, robot, rulesShop), w.events.err)
	failed := errors.New("the staff project cannot be read")
	w.projects.refuse = func(context.Context, string) error { return failed }
	require.ErrorIs(t, w.noteOperator(w.shop, robot, rulesShop), failed)
}

// Check says whether a call passes for the caller of the context with this token, and which steps its session still
// has to take. It looks at no credential, so it is for a caller that is a person or a non-human identity.
func (s *Service) Check(ctx context.Context, procedure string, token identity.Claims, named identity.Named) (identity.Missing, error) {
	caller := identity.CallerOf(ctx)
	caller.Claims = token
	admitted, err := s.Admit(ctx, Call{Procedure: procedure, Named: named, Caller: caller})
	return admitted.Missing, err
}
