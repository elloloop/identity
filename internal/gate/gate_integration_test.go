package gate

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// checkCalls makes every call of the service, each by somebody its row takes and about what is there.
type checkCalls struct {
	*checkWorld
	names *Names
	// keys are the machine credentials there are, by their kind, and granted says that Ann is a platform admin.
	keys    map[string]string
	granted bool
}

func newCheckCalls(t *testing.T, change ...func(*pgxpool.Config)) *checkCalls {
	t.Helper()
	w := &checkCalls{checkWorld: newCheckWorld(t, change...), names: rulesNames(t), keys: map[string]string{}}
	w.asks = identity.Asks
	return w
}

// procedures are all calls there are. The one that makes the first platform admin comes first, as it passes only while
// there is none.
func (w *checkCalls) procedures() []string {
	rest := maps.Clone(identity.Asks)
	delete(rest, firstPlatformAdmin)
	return append([]string{firstPlatformAdmin}, slices.Sorted(maps.Keys(rest))...)
}

// sends is what a request brings with a credential of a kind that is right.
func (w *checkCalls) sends(t *testing.T, kind string) Presented {
	t.Helper()
	switch kind {
	case appClient:
		return Presented{ClientID: "app-one", ClientSecret: checkSecret}
	case resourceServer:
		return Presented{ClientID: "resource-one", ClientSecret: checkSecret}
	}
	if w.keys[kind] == "" {
		_, w.keys[kind] = w.addKey(w.shop, t, kind, "active")
	}
	return Presented{Keys: map[string]string{checkHeader(kind): w.keys[kind]}}
}

// checkHeader is the kind whose header a credential is sent in.
func checkHeader(kind string) string {
	if kind == projectDirectoryReader {
		return directoryReader
	}
	return kind
}

// callOf is a call with each field of its request filled, and the project it comes to.
func (w *checkCalls) callOf(t *testing.T, procedure string) (context.Context, Call) {
	t.Helper()
	rule := identity.Asks[procedure]
	alice := checkInside(w.shop, "alice", identity.RoleOwner)
	alice.Claims.Role = identity.RoleMember
	c := Call{Procedure: procedure, Named: w.named(t, procedure), Caller: alice}
	switch {
	case procedure == firstPlatformAdmin:
		c.Caller, c.Presented = checkFrom(), Presented{AdminSecret: checkServerSecret}
	case rule.Ask == identity.AskNothing:
		c.Caller = checkFrom()
	case rule.Ask == identity.AskProject && rule.ProjectRole == "":
		c.Caller, c.Presented = checkFrom(), w.sends(t, credentialsAsked(rule, c.Named)[0])
	case rule.Ask == identity.AskProject:
		c.Caller = checkOfProject(w.shop, "dana", identity.RoleAdmin)
	case rule.Ask == identity.AskOperator:
		if !w.granted {
			w.grantAnn(t)
			w.granted = true
		}
		c.Caller = checkHuman(w.staff, "ann")
		return w.staff, c
	}
	return w.shop, c
}

// named is what rulesNamed names, with the ids of what checkFill put there.
func (w *checkCalls) named(t *testing.T, procedure string) identity.Named {
	t.Helper()
	ids := map[string]string{
		"": "", rulesShop: identity.ProjectOf(w.shop).ID, rulesAcme: checkID(w.shop, "acme"),
		rulesBob: checkID(w.shop, "bob"), rulesRobot: checkID(w.shop, "robot"), rulesChild: checkID(w.shop, "kid"),
		"domain-one": checkID(w.shop, "acme-domain"), "domain-two": checkID(w.shop, "acme-shop"),
		"invitation-one": checkID(w.shop, "acme-invitation"), "connection-one": checkID(w.shop, "acme-connection"),
	}
	named := rulesNamed(t, w.names, procedure)
	fields := []*string{
		&named.ProjectID, &named.TenantID, &named.NonHumanID, &named.UserID, &named.OwnerUserID, &named.ChildUserID,
		&named.InvitationID, &named.ConnectionID,
	}
	for i := range named.DomainIDs {
		fields = append(fields, &named.DomainIDs[i])
	}
	for _, field := range fields {
		require.Contains(t, ids, *field, procedure)
		*field = ids[*field]
	}
	return named
}

// checkSent keeps every query the gate decides by, with its values, and hands each statement on to whoever else
// watches them.
type checkSent struct {
	pgx.QueryTracer
	mu      sync.Mutex
	queries []pgx.TraceQueryStartData
}

func (s *checkSent) into(config *pgxpool.Config) {
	s.QueryTracer = config.ConnConfig.Tracer
	config.ConnConfig.Tracer = s
}

func (s *checkSent) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "named_account") {
		s.mu.Lock()
		s.queries = append(s.queries, data)
		s.mu.Unlock()
	}
	return s.QueryTracer.TraceQueryStart(ctx, conn, data)
}

func TestTheGateReadsWhatIsTrueNow(t *testing.T) {
	t.Parallel()
	acme := func(w *checkWorld) identity.Named { return identity.Named{TenantID: checkID(w.shop, "acme")} }
	onBob := func(w *checkWorld) (context.Context, Call) {
		named := acme(w)
		named.UserID = checkID(w.shop, "bob")
		return w.shop, Call{Procedure: "RemoveTenantMember", Named: named, Caller: checkInside(w.shop, "carol", identity.RoleAdmin)}
	}

	// An owner whom the rule names came in past it, and repairs it.
	repairs := func(w *checkWorld) (context.Context, Call) {
		past := checkInside(w.shop, "alice", identity.RoleOwner)
		past.Claims.BreakGlass = true
		return w.shop, Call{Procedure: "SetTenantRule", Named: acme(w), Caller: past}
	}

	// The place of whoever calls, changed as sql says.
	carols := func(sql string, more ...any) func(w *checkWorld) (context.Context, string, []any) {
		return func(w *checkWorld) (context.Context, string, []any) {
			return w.shop, sql + ` WHERE project_id = $1 AND user_id = $2`, append([]any{checkID(w.shop, "carol")}, more...)
		}
	}

	for name, c := range map[string]struct {
		call func(w *checkWorld) (context.Context, Call)
		// change is what somebody else writes in between, with the project it is in and the rows it is about.
		change func(w *checkWorld) (context.Context, string, []any)
		code   connect.Code
		reason refusal.Reason
	}{
		"a member is made an owner": {
			call: onBob,
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `UPDATE tenant_memberships SET role = 'owner' WHERE project_id = $1 AND user_id = $2`,
					[]any{checkID(w.shop, "bob")}
			},
			code: connect.CodePermissionDenied, reason: refusal.NamedAboveCaller,
		},
		"an admin is made a member": {
			call: onBob, change: carols(`UPDATE tenant_memberships SET role = 'member'`),
			code: connect.CodePermissionDenied, reason: refusal.CallerTenantRole,
		},
		"an admin loses a duty": {
			call: onBob, change: carols(`UPDATE tenant_memberships SET duties = '{domains}'`),
			code: connect.CodePermissionDenied, reason: refusal.CallerTenantDuty,
		},
		"an admin's place is suspended": {
			call: onBob, change: carols(`UPDATE tenant_memberships SET status = 'suspended'`),
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"an admin's place is paused": {
			call: onBob, change: carols(`UPDATE tenant_memberships SET status = 'paused'`),
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"an admin's place ends by itself": {
			call: onBob, change: carols(`UPDATE tenant_memberships SET ends_at_ms = $3`, checkNow),
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"an admin is taken out of the tenant": {
			call: onBob, change: carols(`DELETE FROM tenant_memberships`),
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"an admin's account is suspended": {
			call: onBob,
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `UPDATE users SET status = 'suspended' WHERE project_id = $1 AND id = $2`, []any{checkID(w.shop, "carol")}
			},
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"an owner who came in past the rule is named by it no more": {
			call: repairs,
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `UPDATE tenant_rules SET break_glass_user_ids = $3 WHERE project_id = $1 AND tenant_id = $2`,
					[]any{checkID(w.shop, "acme"), []string{checkID(w.shop, "bob")}}
			},
			code: connect.CodePermissionDenied, reason: refusal.CallerByGlass,
		},
		"an owner who came in past the rule is made an admin": {
			call: repairs,
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `UPDATE tenant_memberships SET role = 'admin' WHERE project_id = $1 AND user_id = $2`,
					[]any{checkID(w.shop, "alice")}
			},
			code: connect.CodePermissionDenied, reason: refusal.CallerByGlass,
		},
		"an admin of the project is made a member of it": {
			call: func(w *checkWorld) (context.Context, Call) {
				return w.shop, Call{Procedure: "GetProjectSettings", Caller: checkOfProject(w.shop, "dana", identity.RoleAdmin)}
			},
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `UPDATE users SET role = 'member' WHERE project_id = $1 AND id = $2`, []any{checkID(w.shop, "dana")}
			},
			code: connect.CodePermissionDenied, reason: refusal.CallerProjectRole,
		},
		"an admin of the project, who stands in for a tenant's people, is made a member of it": {
			call: func(w *checkWorld) (context.Context, Call) {
				named, why := acme(w), checkWhy
				named.DomainIDs, named.Reason = []string{checkID(w.shop, "acme-domain")}, &why
				return w.shop, Call{Procedure: "SetDomainJoin", Named: named, Caller: checkOfProject(w.shop, "dana", identity.RoleAdmin)}
			},
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `UPDATE users SET role = 'member' WHERE project_id = $1 AND id = $2`, []any{checkID(w.shop, "dana")}
			},
			code: connect.CodePermissionDenied, reason: refusal.CallerOtherTenant,
		},
		"a tenant is suspended": {
			call: onBob,
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
					[]any{checkID(w.shop, "acme")}
			},
			code: connect.CodePermissionDenied, reason: refusal.TenantSuspended,
		},
		"a domain moves to another tenant": {
			call: func(w *checkWorld) (context.Context, Call) {
				named := acme(w)
				named.DomainIDs = []string{checkID(w.shop, "acme-domain")}
				return w.shop, Call{Procedure: "SetDomainJoin", Named: named, Caller: checkInside(w.shop, "carol", identity.RoleAdmin)}
			},
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `UPDATE domains SET tenant_id = $3 WHERE project_id = $1 AND id = $2`,
					[]any{checkID(w.shop, "acme-domain"), checkID(w.shop, "beta")}
			},
			code: connect.CodeNotFound, reason: refusal.DomainUnknown,
		},
		"a non-human identity is raised above its owner": {
			call: func(w *checkWorld) (context.Context, Call) {
				return w.shop, Call{
					Procedure: "SetNonHumanIdentityAllowedNetworks", Named: identity.Named{NonHumanID: checkID(w.shop, "robot")},
					Caller: checkOfProject(w.shop, "alice", identity.RoleMember),
				}
			},
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `UPDATE users SET role = 'admin' WHERE project_id = $1 AND id = $2`,
					[]any{checkID(w.shop, "robot")}
			},
			code: connect.CodePermissionDenied, reason: refusal.NamedIdentityAbove,
		},
		"a child is taken off its guardian": {
			call: func(w *checkWorld) (context.Context, Call) {
				return w.shop, Call{
					Procedure: "DeactivateManagedChildAccount", Named: identity.Named{ChildUserID: checkID(w.shop, "kid")},
					Caller: checkHuman(w.shop, "alice"),
				}
			},
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `DELETE FROM guardian_edges WHERE project_id = $1 AND child_user_id = $2`,
					[]any{checkID(w.shop, "kid")}
			},
			code: connect.CodePermissionDenied, reason: refusal.NamedChildUnknown,
		},
		"an admin leaves a project": {
			call: func(w *checkWorld) (context.Context, Call) {
				return w.console, Call{
					Procedure: "GetProjectSettings", Named: identity.Named{ProjectID: identity.ProjectOf(w.shop).ID},
					Caller: checkHuman(w.console, "cora"),
				}
			},
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.shop, `DELETE FROM project_members WHERE project_id = $1 AND user_id = $2`,
					[]any{checkID(w.console, "cora")}
			},
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOfProject,
		},
		"a platform admin loses the role": {
			call: func(w *checkWorld) (context.Context, Call) {
				return w.staff, Call{Procedure: "AdminListProjects", Caller: checkHuman(w.staff, "ann")}
			},
			change: func(w *checkWorld) (context.Context, string, []any) {
				return w.staff, `DELETE FROM platform_admin_grants WHERE project_id = $1 AND user_id = $2`,
					[]any{checkID(w.staff, "ann")}
			},
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOperator,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCheckWorld(t)
			w.asks = identity.Asks
			w.grantAnn(t)
			ctx, call := c.call(w)
			admitted, err := w.Admit(ctx, call)
			require.NoError(t, err)
			require.Equal(t, call.Caller.UserID, admitted.Caller.UserID)

			in, sql, about := c.change(w)
			w.exec(in, t, sql, about...)
			admitted, err = w.Admit(ctx, call)
			staffRefused(t, err, c.code, c.reason)
			assert.Empty(t, admitted, "the same token, a moment later")
		})
	}

	t.Run("a member is made an admin", func(t *testing.T) {
		t.Parallel()
		w := newCheckWorld(t)
		w.asks = identity.Asks
		named := acme(w)
		named.UserID = checkID(w.shop, "carol")
		onCarol := Call{Procedure: "RemoveTenantMember", Named: named, Caller: checkInside(w.shop, "bob", identity.RoleMember)}
		_, err := w.Admit(w.shop, onCarol)
		staffRefused(t, err, connect.CodePermissionDenied, refusal.CallerTenantRole)
		w.setRole(t, "bob", identity.RoleAdmin)
		_, err = w.Admit(w.shop, onCarol)
		require.NoError(t, err, "the same token, a moment later")
	})

	t.Run("a recovery hold begins, and ends by the clock", func(t *testing.T) {
		t.Parallel()
		w := newCheckWorld(t)
		w.asks = identity.Asks
		recovered := checkHuman(w.shop, "alice")
		recovered.SID = checkID(w.shop, "recovered")
		changes := Call{Procedure: "AcceptTenantInvitation", Caller: recovered}
		began, ends := checkNow, checkNow+holdMs(checkHoldDays)

		_, err := w.Admit(w.shop, changes)
		require.NoError(t, err)
		w.exec(w.shop, t, `UPDATE identifiers SET hold_started_at_ms = $3 WHERE project_id = $1 AND id = $2`, checkID(w.shop, "alice-old"), began)

		for _, now := range []int64{began, ends - 1} {
			w.now = func() int64 { return now }
			_, err = w.Admit(w.shop, changes)
			staffRefused(t, err, connect.CodeFailedPrecondition, refusal.CallerInHold)
			var no *identity.Refusal
			require.ErrorAs(t, err, &no)
			detail, is := no.Detail.(*identitypb.RecoveryHoldDetails)
			require.True(t, is, "%T", no.Detail)
			assert.Equal(t, ends, detail.GetHoldUntil())

			reads := changes
			reads.Procedure = "GetCurrentUser"
			_, err = w.Admit(w.shop, reads)
			require.NoError(t, err, "a session in a hold still reads")
			before := changes
			before.Caller.SID = checkID(w.shop, "open")
			_, err = w.Admit(w.shop, before)
			require.NoError(t, err, "another session of theirs is in no hold")
		}
		w.now = func() int64 { return ends }
		_, err = w.Admit(w.shop, changes)
		require.NoError(t, err)
	})
}

// Nobody gets a token for a tenant that paused or suspended them, so they leave it from their own space.
func TestAPlaceIsLeftFromOutside(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	w.asks = identity.Asks
	bob := checkHuman(w.shop, "bob")
	leaves := Call{Procedure: "RemoveTenantMember", Named: identity.Named{TenantID: checkID(w.shop, "acme"), UserID: bob.UserID}, Caller: bob}
	const ofBob = ` WHERE project_id = $1 AND user_id = $2`

	for _, status := range []string{"active", "paused", "suspended", "inactive"} {
		w.exec(w.shop, t, `UPDATE tenant_memberships SET status = $3`+ofBob, bob.UserID, status)
		w.sessions.asked = nil
		admitted, err := w.Admit(w.shop, leaves)
		require.NoError(t, err, status)
		assert.Equal(t, called(bob, "RemoveTenantMember"), admitted.Caller, "%s: no role comes with it", status)
		assert.Equal(t, []string{"own " + bob.ProjectID + " " + bob.SID + " recent=false"}, w.sessions.asked, status)

		w.sessions.lacks = checkPasskey
		admitted, err = w.Admit(w.shop, leaves)
		require.NoError(t, err, status)
		assert.Equal(t, Admitted{Missing: checkPasskey}, admitted, status)
		w.sessions.lacks = nil
	}

	others := leaves
	others.Named.UserID = checkID(w.shop, "carol")
	_, err := w.Admit(w.shop, others)
	staffRefused(t, err, connect.CodePermissionDenied, refusal.CallerOtherTenant)
	robot := leaves
	robot.Caller, robot.Named.UserID = checkHuman(w.shop, "robot"), checkID(w.shop, "robot")
	robot.Caller.Claims.Kind = identity.ClaimNonHuman
	_, err = w.Admit(w.shop, robot)
	staffRefused(t, err, connect.CodePermissionDenied, refusal.CallerOtherTenant)

	w.exec(w.shop, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, checkID(w.shop, "acme"))
	_, err = w.Admit(w.shop, leaves)
	staffRefused(t, err, connect.CodePermissionDenied, refusal.TenantSuspended)
	w.exec(w.shop, t, `UPDATE tenants SET status = 'claimed' WHERE project_id = $1 AND id = $2`, checkID(w.shop, "acme"))

	w.exec(w.shop, t, `DELETE FROM tenant_memberships`+ofBob, bob.UserID)
	_, err = w.Admit(w.shop, leaves)
	staffRefused(t, err, connect.CodePermissionDenied, refusal.CallerOtherTenant)
	nowhere := leaves
	nowhere.Named.TenantID = checkID(w.shop, "nobody")
	_, errNowhere := w.Admit(w.shop, nowhere)
	assert.Equal(t, err, errNowhere, "they do not learn whether there is such a tenant")
}

// checkReads is how many statements the gate needs for a call: one for a credential, and one for everything a token
// cannot say. An app's own secret is looked up by whoever keeps the apps.
func checkReads(c Call) int {
	rule := identity.Asks[c.Procedure]
	reads := 0
	if len(c.Presented.Keys) > 0 {
		reads++
	}
	byHuman := c.Caller.UserID != ""
	switch {
	case rule.Ask == identity.AskNothing:
		return 0
	case byHuman && !rule.Held:
		// Whether the session is in a hold.
		return reads + 1
	case rule.Ask == identity.AskTenant, rule.Ask == identity.AskItsOwner, rule.Guardian != "",
		byHuman && rule.Ask == identity.AskProject:
		return reads + 1
	default:
		return reads
	}
}

func TestTheGateAsksOnce(t *testing.T) {
	t.Parallel()
	sent := &checkSent{}
	w := newCheckCalls(t, sent.into)
	passes := func(ctx context.Context, t *testing.T, c Call) {
		t.Helper()
		var admitted Admitted
		var err error
		statements := w.statements(func() { admitted, err = w.Admit(ctx, c) })
		require.NoError(t, err)
		assert.Empty(t, admitted.Missing)
		assert.Equal(t, c.Procedure, admitted.Caller.Procedure)
		assert.Equal(t, checkReads(c), statements)
	}
	for _, procedure := range w.procedures() {
		t.Run(procedure, func(t *testing.T) {
			ctx, c := w.callOf(t, procedure)
			passes(ctx, t, c)
			for _, kind := range credentialsAsked(identity.Asks[procedure], c.Named) {
				c.Caller, c.Presented = checkFrom(), w.sends(t, kind)
				passes(ctx, t, c)
			}
		})
	}
	require.NotEmpty(t, sent.queries)

	// Every one of those queries, once the project has 20,000 accounts.
	for _, sql := range []string{
		`INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms)
			SELECT $1::text || '/many-' || n, $1::text, 'Many', 1, 1 FROM generate_series(1, 20000) n`,
		`INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
			SELECT $1::text || '/many-' || n, $1::text, 'Many', 'claimed', 1, 1 FROM generate_series(0, 1999) n`,
		`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
			SELECT $1::text || '/many-' || n, $1::text, $1::text || '/many-' || n % 2000, $1::text || '/many-' || n,
				$1::text || '/many-' || n, 'added', 'member', 'active', 1, 1
			FROM generate_series(1, 20000) n`,
		`INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, state, added_at_ms)
			SELECT $1::text || '/many-' || n, $1::text, $1::text || '/many-' || n, 'email',
				'many-' || n || '@example.com', 'many-' || n || '@example.com', 'example.com', 'active', 1
			FROM generate_series(1, 20000) n`,
		`INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms)
			SELECT $1::text || '/many-' || n, $1::text, $1::text || '/many-' || n, $1::text || '/many-' || n, 1 FROM generate_series(1, 20000) n`,
		`INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms)
			SELECT $1::text, $1::text || '/many-' || n, 'a', $1::text || '/many-' || n, 'email_code', 1 FROM generate_series(1, 20000) n`,
	} {
		w.exec(w.shop, t, sql)
	}
	// A table with a few rows is read whole whatever its indexes, so only those that grow with the accounts are asked about.
	grown := []string{"users", "tenants", "tenant_memberships", "identifiers", "session_proofs"}
	_, err := w.db.Exec(w.shop, `ANALYZE `+strings.Join(grown, ", "))
	require.NoError(t, err)
	for _, query := range slices.Clone(sent.queries) {
		rows, err := w.db.Query(w.shop, `EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) `+query.SQL, query.Args...)
		require.NoError(t, err)
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		require.NotEmpty(t, lines)
		for _, line := range lines {
			for _, table := range grown {
				// What nobody asked for stays in the plan, and is not run.
				whole := strings.Contains(line, "Seq Scan on "+table+" ") && !strings.Contains(line, "(never executed)")
				require.False(t, whole, "%s, with the values %v of\n%s", line, query.Args, strings.Join(lines, "\n"))
			}
		}
	}
}

func TestAWrongCredentialIsOneAnswer(t *testing.T) {
	t.Parallel()
	// The tests of the credential itself say which reason each is. These send it through the whole gate.
	type wrong struct {
		from  context.Context
		named identity.Named
		sent  Presented
		why   refusal.Reason
	}
	refusedAlike := func(t *testing.T, w *checkWorld, procedure, kind string, all map[string]wrong) {
		t.Helper()
		for name, c := range all {
			for _, caller := range []identity.Caller{checkFrom(), checkInside(w.shop, "alice", identity.RoleOwner)} {
				w.logs.TakeAll()
				admitted, err := w.Admit(c.from, Call{Procedure: procedure, Named: c.named, Caller: caller, Presented: c.sent})
				checkCredential(t, err)
				assert.Empty(t, admitted, name)
				lines := w.lines("machine_credential_refused")
				require.Len(t, lines, 1, name)
				assert.Equal(t, string(c.why), lines[0]["reason"], name)
				assert.Equal(t, kind, lines[0]["kind"], name)
				for _, line := range w.logs.All() {
					written := fmt.Sprint(line.Message, line.ContextMap())
					assert.NotContains(t, written, checkSecret, name)
					assert.NotContains(t, written, "something-else", name)
				}
			}
		}
		assert.Empty(t, w.events.taken(), "nobody is known, so nobody is written down")
	}

	for kind, procedure := range map[string]string{
		tenantOperator: "AdminListTenants", directoryReader: "LookupUsers", projectDirectoryReader: "LookupUsers",
		"account_classifier": "ClassifyAccounts", "managed_child_reader": "GetManagedChildAuthorization",
		"delivery_reporter": "ReportDelivery", "mail_host": "ListTenantDomains",
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			w := newCheckWorld(t)
			w.asks = identity.Asks
			var named identity.Named
			if identity.Asks[procedure].Ask == identity.AskTenant || kind == directoryReader {
				named.TenantID = checkID(w.shop, "acme")
			}
			inShop, inConsole := named, named
			inShop.ProjectID, inConsole.ProjectID = identity.ProjectOf(w.shop).ID, identity.ProjectOf(w.console).ID
			other := tenantOperator
			if kind == tenantOperator {
				other = directoryReader
			}
			id, key := w.addKey(w.shop, t, kind, "active")
			_, revoked := w.addKey(w.shop, t, kind, "revoked")
			_, ofOther := w.addKey(w.shop, t, other, "active")
			keys := func(key string, byProjectKey bool) Presented {
				return Presented{Keys: map[string]string{checkHeader(kind): key}, ProjectKey: byProjectKey}
			}

			for _, c := range []struct {
				named identity.Named
				sent  Presented
			}{{named, keys(key, false)}, {inShop, keys(key, false)}, {named, keys(key, true)}} {
				admitted, err := w.Admit(w.shop, Call{Procedure: procedure, Named: c.named, Caller: checkFrom(), Presented: c.sent})
				require.NoError(t, err)
				assert.Equal(t, id, admitted.Caller.Credential)
				assert.Equal(t, inShop.ProjectID, admitted.ProjectID)
			}
			refusedAlike(t, w, procedure, kind, map[string]wrong{
				"another secret":                  {w.shop, named, keys(id+".something-else", false), refusal.CredentialSecret},
				"an id nobody has":                {w.shop, named, keys("nobody."+checkSecret, false), refusal.CredentialUnknown},
				"revoked":                         {w.shop, named, keys(revoked, false), refusal.CredentialRevoked},
				"of another kind":                 {w.shop, named, keys(ofOther, false), refusal.CredentialUnknown},
				"without a dot":                   {w.shop, named, keys(strings.ReplaceAll(key, ".", ""), false), refusal.CredentialUnknown},
				"with another project named":      {w.shop, inConsole, keys(key, false), refusal.CredentialOtherProject},
				"with the key of another project": {w.console, named, keys(key, true), refusal.CredentialOtherProject},
			})
		})
	}

	for kind, c := range map[string]struct{ procedure, id string }{
		appClient: {"CheckAppAccess", "app-one"}, resourceServer: {"CheckAppPassword", "resource-one"},
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			w := checkApart(t)
			w.asks = identity.Asks
			sent := func(id, secret string) Presented { return Presented{ClientID: id, ClientSecret: secret} }
			admitted, err := w.Admit(w.shop, Call{Procedure: c.procedure, Caller: checkFrom(), Presented: sent(c.id, checkSecret)})
			require.NoError(t, err)
			assert.Equal(t, c.id, admitted.Caller.Credential)
			assert.Equal(t, rulesShop, admitted.ProjectID)

			none := identity.Named{}
			refusedAlike(t, w, c.procedure, kind, map[string]wrong{
				"another secret":             {w.shop, none, sent(c.id, "something-else"), refusal.CredentialRefused},
				"an id nobody has":           {w.shop, none, sent("nobody", checkSecret), refusal.CredentialRefused},
				"without its secret":         {w.shop, none, sent(c.id, ""), refusal.CredentialRefused},
				"without its id":             {w.shop, none, sent("", checkSecret), refusal.CredentialRefused},
				"with another project named": {w.shop, identity.Named{ProjectID: rulesOther}, sent(c.id, checkSecret), refusal.CredentialOtherProject},
			})
		})
	}
}

func TestNobodyPassesWhileTheDatabaseIsAway(t *testing.T) {
	t.Parallel()
	w := newCheckCalls(t)
	away := errors.New("the database is away")
	for _, procedure := range w.procedures() {
		t.Run(procedure, func(t *testing.T) {
			ctx, c := w.callOf(t, procedure)
			// What a session proved, and an app's secret, are kept in the same database.
			w.sessions.err, w.secrets.err = away, away
			defer func() { w.sessions.err, w.secrets.err = nil, nil }()
			var admitted Admitted
			var err error
			w.away(func() { admitted, err = w.Admit(ctx, c) })

			rule := identity.Asks[procedure]
			switch {
			case procedure == firstPlatformAdmin:
				// The server's own secret is compared with the one it runs with. Whether there is a first admin already
				// is for the call itself to read.
				require.NoError(t, err)
				assert.Equal(t, serverName, admitted.Caller.Credential)
				assert.Len(t, w.events.taken(), 1)
				return
			case rule.Ask == identity.AskNothing, rule.Ask == identity.AskSession && rule.Held:
				require.NoError(t, err)
				assert.Equal(t, identity.ProjectOf(ctx).ID, admitted.ProjectID)
				return
			}
			require.Error(t, err)
			var no *identity.Refusal
			require.NotErrorAs(t, err, &no, "a fault is no answer about the caller")
			assert.Empty(t, admitted, "without an answer no handler runs")
		})
	}
	assert.Empty(t, w.events.taken())
}

// An admin of the staff project is not one of the host's own staff, and does not become one through an account or a
// non-human identity that is.
func TestAnAdminOfTheStaffProjectStaysOne(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	w.asks = identity.Asks
	w.grantAnn(t)
	w.addHuman(w.staff, t, "bob")
	w.addHuman(w.staff, t, "eve")
	w.exec(w.staff, t, `UPDATE users SET role = 'admin' WHERE project_id = $1 AND id = $2`, checkID(w.staff, "eve"))
	w.exec(w.staff, t, `
		INSERT INTO users (id, project_id, name, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
		VALUES ($2, $1, 'Setup', 'non_human', $3, 1, 1)`, checkID(w.staff, "setup"), checkID(w.staff, "ann"))
	w.exec(w.staff, t, `INSERT INTO non_human_identity_states (project_id, identity_id) VALUES ($1, $2)`, checkID(w.staff, "setup"))
	w.exec(w.staff, t, `INSERT INTO platform_admin_grants (project_id, user_id, created_at_ms) VALUES ($1, $2, 1)`, checkID(w.staff, "setup"))

	ann, eve := checkHuman(w.staff, "ann"), checkOfProject(w.staff, "eve", identity.RoleAdmin)
	passes := func(t *testing.T, caller identity.Caller, procedure string, named identity.Named) {
		t.Helper()
		_, err := w.Admit(w.staff, Call{Procedure: procedure, Caller: caller, Named: named})
		require.NoError(t, err, procedure)
	}
	for _, procedure := range []string{
		"DeactivateProjectUser", "DeactivateUser", "DeleteProjectUser", "DeleteUser", "ResetUserPassword",
		"SendProjectUserPasswordReset", "SetProjectUserRole", "UpdateUser",
	} {
		_, err := w.Admit(w.staff, Call{Procedure: procedure, Caller: eve, Named: identity.Named{UserID: checkID(w.staff, "ann")}})
		staffRefused(t, err, connect.CodePermissionDenied, refusal.NamedAboveCaller)
		passes(t, eve, procedure, identity.Named{UserID: checkID(w.staff, "bob")})
	}
	passes(t, ann, "ResetUserPassword", identity.Named{UserID: checkID(w.staff, "eve")})

	setup := identity.Named{NonHumanID: checkID(w.staff, "setup")}
	for _, procedure := range []string{
		"AddProjectNonHumanIdentityKey", "ReactivateProjectNonHumanIdentity", "SetProjectNonHumanIdentityAllowedNetworks",
		"SetProjectNonHumanIdentityRole", "TransferProjectNonHumanIdentity",
	} {
		_, err := w.Admit(w.staff, Call{Procedure: procedure, Caller: eve, Named: setup})
		staffRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityAbove)
		passes(t, ann, procedure, setup)
	}
	passes(t, ann, "AddNonHumanIdentityKey", setup)
	passes(t, eve, "DeactivateProjectNonHumanIdentity", setup)

	// The role of an identity is worth what its owner's is.
	robot := checkHuman(w.staff, "setup")
	robot.Claims.Kind = identity.ClaimNonHuman
	passes(t, robot, "AdminListProjects", identity.Named{})
	w.exec(w.staff, t, `DELETE FROM platform_admin_grants WHERE project_id = $1 AND user_id = $2`, checkID(w.staff, "ann"))
	_, err := w.Admit(w.staff, Call{Procedure: "AdminListProjects", Caller: robot})
	staffRefused(t, err, connect.CodePermissionDenied, refusal.CallerNotOperator)
	_, err = w.Admit(w.staff, Call{Procedure: "AddNonHumanIdentityKey", Caller: ann, Named: setup})
	staffRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityAbove)
}
