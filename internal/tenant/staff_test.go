package tenant

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// staffEarlier is when the companies here were made, and their domains verified, unless a test says otherwise.
const staffEarlier = makingNow - makingHour

// company adds a company with this name and nobody in it, changed by change.
func (b *makingBench) company(ctx context.Context, t *testing.T, name string, change ...func(*identity.Tenant)) identity.Tenant {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	row := identity.Tenant{
		ID: projectID + "-" + strings.ToLower(name), ProjectID: projectID, Name: name, Status: stateClaimed,
		CreatedAtMs: staffEarlier, UpdatedAtMs: staffEarlier,
	}
	for _, by := range change {
		by(&row)
	}
	require.NoError(t, b.d.Tenants.Add(ctx, row))
	return row
}

func staffIn(status string) func(*identity.Tenant) {
	return func(row *identity.Tenant) { row.Status = status }
}

func staffMadeBy(userID string) func(*identity.Tenant) {
	return func(row *identity.Tenant) { row.CreatedBy = userID }
}

func staffMadeAs(kind string) func(*identity.Tenant) {
	return func(row *identity.Tenant) { row.CreatorOperatorKind = kind }
}

func staffMadeAt(atMs int64) func(*identity.Tenant) {
	return func(row *identity.Tenant) { row.CreatedAtMs = atMs }
}

// verifies gives a company a domain it proved.
func (b *makingBench) verifies(ctx context.Context, t *testing.T, tenantID, domain string) {
	t.Helper()
	added, err := b.d.Domains.Add(ctx, identity.Domain{
		ID: tenantID + "-" + domain, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: domain,
		VerificationMethod: byDNS, Status: domainVerified, VerifiedAtMs: staffEarlier, CreatedAtMs: staffEarlier, UpdatedAtMs: staffEarlier,
	})
	require.NoError(t, err)
	require.True(t, added)
}

// joins gives somebody an active place in a company by their main address.
func (b *makingBench) joins(ctx context.Context, t *testing.T, tenantID string, p makingHuman, role string) {
	t.Helper()
	added, err := b.d.Places.Insert(ctx, identity.TenantMembership{
		ID: tenantID + "-" + p.id, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: p.id,
		IdentifierID: p.identifierID, Source: identity.ByAdding, Role: role, Status: identity.PlaceActive, Duties: []string{},
		CreatedAtMs: staffEarlier, UpdatedAtMs: staffEarlier,
	})
	require.NoError(t, err)
	require.True(t, added)
}

// closes makes an account one that cannot sign in any more.
func (b *makingBench) closes(ctx context.Context, t *testing.T, p makingHuman) {
	t.Helper()
	done, err := b.db.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, p.id, identity.StatusDeactivated)
	require.NoError(t, err)
	require.EqualValues(t, 1, done.RowsAffected())
}

// saves gives a company a rule of its own that asks nothing, and that these may come in past.
func (b *makingBench) saves(ctx context.Context, t *testing.T, tenantID string, named ...string) {
	t.Helper()
	saved, err := b.d.Rules.Save(ctx, ruleOf(func(rule *identity.TenantRule) {
		rule.ProjectID, rule.TenantID, rule.BreakGlassUserIDs = identity.ProjectOf(ctx).ID, tenantID, named
		rule.Version, rule.UpdatedBy, rule.UpdatedAtMs = 1, "an owner", staffEarlier
	}), 0)
	require.NoError(t, err)
	require.True(t, saved)
}

// rule returns the rule a company saved, or nil.
func (b *makingBench) rule(ctx context.Context, t *testing.T, tenantID string) *identity.TenantRule {
	t.Helper()
	rule, err := b.d.Rules.Of(ctx, tenantID)
	require.NoError(t, err)
	return rule
}

// opens puts somebody into an app of a company, and gives them an app password for their address.
func (b *makingBench) opens(ctx context.Context, t *testing.T, tenantID string, p makingHuman) {
	t.Helper()
	projectID, id := identity.ProjectOf(ctx).ID, identity.NewID()
	for _, add := range []struct {
		sql  string
		args []any
	}{
		{
			`INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, tenant_id, began_at_ms, expires_at_ms)
			VALUES ($1, $2, 'books', $3, $4, $5, $6, $7)`,
			[]any{id, projectID, p.id, p.sid, tenantID, makingNow, makingNow + makingHour},
		},
		{
			`INSERT INTO app_passwords (id, project_id, user_id, identifier_id, name, resource, secret_sha256, created_at_ms)
			VALUES ($1, $2, $3, $4, 'Phone', 'mail', $5, $6)`,
			[]any{id, projectID, p.id, p.identifierID, []byte(id), makingNow},
		},
	} {
		_, err := b.db.Exec(ctx, add.sql, add.args...)
		require.NoError(t, err)
	}
}

// staffOpen counts what still acts for people of one project: sessions of apps and app passwords.
type staffOpen struct{ sessions, passwords int }

func (b *makingBench) open(ctx context.Context, t *testing.T) staffOpen {
	t.Helper()
	var open staffOpen
	require.NoError(t, b.db.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM app_sessions WHERE project_id = $1 AND ended_at_ms = 0),
			(SELECT count(*) FROM app_passwords WHERE project_id = $1 AND ended_at_ms = 0)`,
		identity.ProjectOf(ctx).ID).Scan(&open.sessions, &open.passwords))
	return open
}

// staffSaying is ctx with another reason for the call.
func staffSaying(ctx context.Context, reason string) context.Context {
	caller := identity.CallerOf(ctx)
	caller.Reason = reason
	return identity.WithCaller(ctx, caller)
}

func TestOperatorKind(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		caller identity.Caller
		want   string
	}{
		"a credential":            {identity.Caller{Credential: "back office", Staff: true}, "tenant_operator"},
		"a person of the staff":   {identity.Caller{UserID: "carol", Staff: true}, "tenant_operator"},
		"the host":                {identity.Caller{Operator: true}, "admin_secret"},
		"a person of the host's":  {identity.Caller{UserID: "harriet", Operator: true}, "admin_secret"},
		"the host's in the staff": {identity.Caller{UserID: "harriet", Operator: true, Staff: true}, "admin_secret"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, operatorKind(test.caller))
		})
	}
}

func TestServiceGet(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	ctx := b.fresh(t)
	acme := b.company(ctx, t, "Acme", staffIn(stateSuspended), staffMadeAs(madeByStaff))

	got, err := b.Get(ctx, acme.ID)
	require.NoError(t, err)
	assert.Equal(t, acme, got)

	for name, test := range map[string]struct {
		ctx context.Context
		id  string
	}{
		"unknown":           {ctx, "nobody"},
		"no id":             {ctx, ""},
		"another project's": {b.fresh(t), acme.ID},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := b.Get(test.ctx, test.id)
			makingRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown)
			assert.Zero(t, got)
		})
	}
}

func TestServiceList(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	// page returns the names on a page of the list, and the cursor of the next one.
	page := func(ctx context.Context, t *testing.T, cursor string, limit int) (names []string, next string) {
		t.Helper()
		companies, next, err := b.List(ctx, cursor, limit)
		require.NoError(t, err)
		for _, company := range companies {
			names = append(names, company.Name)
		}
		return names, next
	}

	t.Run("in every status, the newest first", func(t *testing.T) {
		ctx := b.fresh(t)
		b.company(ctx, t, "Latent", staffMadeAt(1000), staffIn(stateLatent))
		b.company(ctx, t, "Claimed", staffMadeAt(3000))
		b.company(ctx, t, "Suspended", staffMadeAt(2000), staffIn(stateSuspended))
		names, next := page(ctx, t, "", 0)
		assert.Equal(t, []string{"Claimed", "Suspended", "Latent"}, names)
		assert.Empty(t, next)
	})

	t.Run("none", func(t *testing.T) {
		names, next := page(b.fresh(t), t, "", 10)
		assert.Empty(t, names)
		assert.Empty(t, next)
	})

	t.Run("page by page", func(t *testing.T) {
		ctx := b.fresh(t)
		for i, name := range []string{"A", "B", "C", "D"} {
			b.company(ctx, t, name, staffMadeAt(int64(1000*(i+1))))
		}
		names, next := page(ctx, t, "", 4)
		assert.Equal(t, []string{"D", "C", "B", "A"}, names)
		assert.Empty(t, next, "exactly a full page is the last one")

		names, next = page(ctx, t, "", 3)
		assert.Equal(t, []string{"D", "C", "B"}, names)
		require.NotEmpty(t, next)
		names, next = page(ctx, t, next, 3)
		assert.Equal(t, []string{"A"}, names)
		assert.Empty(t, next)
	})

	t.Run("one made between two pages", func(t *testing.T) {
		ctx := b.fresh(t)
		// All of one moment, so only the id says where a page ended.
		for _, name := range []string{"A", "B", "C"} {
			b.company(ctx, t, name)
		}
		first, next := page(ctx, t, "", 2)
		b.company(ctx, t, "New", staffMadeAt(makingNow))
		rest, next := page(ctx, t, next, 2)
		assert.Equal(t, []string{"C", "B", "A"}, append(first, rest...))
		assert.Empty(t, next)
	})

	t.Run("the cursor of another project's list", func(t *testing.T) {
		there, here := b.fresh(t), b.fresh(t)
		b.company(there, t, "Theirs", staffMadeAt(4000))
		b.company(there, t, "Older", staffMadeAt(3000))
		b.company(here, t, "Ours", staffMadeAt(2000))
		_, next := page(there, t, "", 1)
		require.NotEmpty(t, next)
		names, _ := page(here, t, next, 10)
		assert.Equal(t, []string{"Ours"}, names)
	})

	t.Run("a cursor that is none", func(t *testing.T) {
		companies, next, err := b.List(b.fresh(t), "!", 10)
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
		assert.Empty(t, companies)
		assert.Empty(t, next)
	})
}

// staffNotTurned checks what neither suspending nor restoring does, and that nothing is written then. other is the
// status a company has that turn would change.
func staffNotTurned(t *testing.T, b *makingBench, other string, turn func(ctx context.Context, tenantID string) (identity.Tenant, error)) {
	t.Helper()
	for name, test := range map[string]struct {
		status, reason string
		elsewhere      bool
		id             string // instead of the company's
		code           connect.Code
		refused        refusal.Reason
	}{
		"nobody claimed it": {status: stateLatent, reason: makingWhy, code: connect.CodeFailedPrecondition, refused: refusal.TenantLatent},
		"no such company":   {status: other, reason: makingWhy, id: "nobody", code: connect.CodeNotFound, refused: refusal.TenantUnknown},
		"another project's": {status: other, reason: makingWhy, elsewhere: true, code: connect.CodeNotFound, refused: refusal.TenantUnknown},
		"no reason":         {status: other, code: connect.CodeInvalidArgument, refused: refusal.TenantReasonInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := b.fresh(t)
			company := b.company(ctx, t, "Acme", staffIn(test.status), staffMadeBy("alice"))
			from, id := ctx, company.ID
			if test.elsewhere {
				from = b.fresh(t)
			}
			if test.id != "" {
				id = test.id
			}
			credential, _, _ := makingAsStaff(from)
			got, err := turn(staffSaying(credential, test.reason), id)
			makingRefused(t, err, test.code, test.refused)
			assert.Zero(t, got)
			assert.Zero(t, b.left(ctx, t).lines)
			kept, err := b.Get(ctx, company.ID)
			require.NoError(t, err)
			assert.Equal(t, company, kept)
		})
	}
}

func TestServiceSuspend(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("suspended, and again", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, _, _ := makingAsStaff(ctx)
		acme, beta := b.company(ctx, t, "Acme", staffMadeBy("alice")), b.company(ctx, t, "Beta", staffMadeBy("bob"))
		b.verifies(ctx, t, acme.ID, "acme.example")
		b.verifies(ctx, t, beta.ID, "beta.example")
		alice, bob := b.person(ctx, t, "alice@acme.example"), b.person(ctx, t, "bob@beta.example")
		b.joins(ctx, t, acme.ID, alice, identity.RoleOwner)
		b.joins(ctx, t, beta.ID, bob, identity.RoleOwner)
		b.opens(ctx, t, acme.ID, alice)
		b.opens(ctx, t, beta.ID, bob)
		require.Equal(t, staffOpen{sessions: 2, passwords: 2}, b.open(ctx, t))
		places := b.placesIn(ctx, t, acme.ID)

		got, err := b.Suspend(credential, acme.ID)
		require.NoError(t, err)
		want := acme
		want.Status, want.UpdatedAtMs = "suspended", makingNow
		assert.Equal(t, want, got)
		assert.Equal(t, staffOpen{sessions: 1, passwords: 1}, b.open(ctx, t), "what is Beta's stays")
		assert.Equal(t, []string{acme.ID}, b.machines.suspended)
		assert.Equal(t, places, b.placesIn(ctx, t, acme.ID))
		var why string
		require.NoError(t, b.db.QueryRow(ctx, `SELECT ended_why FROM app_sessions WHERE project_id = $1 AND tenant_id = $2`,
			acme.ProjectID, acme.ID).Scan(&why))
		assert.Equal(t, "tenant_suspended", why)

		lines := b.lines(ctx, t, "tenant_suspended")
		require.Len(t, lines, 1)
		assert.Equal(t, acme.ID, lines[0].TenantID)
		assert.JSONEq(t, `{"reason":"asked by phone"}`, string(lines[0].Details))
		told := b.teller.of(acme.ID)
		require.Len(t, told, 1)
		assert.Equal(t, "staff_acted", told[0].kind)
		assert.Equal(t, map[string]string{"what": "tenant_suspended", "reason": makingWhy}, told[0].about.Fields)
		assert.Equal(t, []string{alice.id}, told[0].to)

		left := b.left(ctx, t)
		defer func() { b.now = func() int64 { return makingNow } }()
		b.now = func() int64 { return makingNow + makingHour }
		again, err := b.Suspend(credential, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, got, again)
		assert.Equal(t, left, b.left(ctx, t))
		assert.Len(t, b.teller.of(acme.ID), 1)
		assert.Len(t, b.machines.suspended, 1)
	})

	staffNotTurned(t, b, stateClaimed, b.Suspend)

	t.Run("a fault while the non-human identities are stopped", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, _, _ := makingAsStaff(ctx)
		acme := b.company(ctx, t, "Acme", staffMadeBy("alice"))
		alice := b.person(ctx, t, "alice@acme.example")
		b.joins(ctx, t, acme.ID, alice, identity.RoleOwner)
		b.opens(ctx, t, acme.ID, alice)
		open, left := b.open(ctx, t), b.left(ctx, t)
		b.machines.fault = errMakingFault
		defer func() { b.machines.fault = nil }()
		got, err := b.Suspend(credential, acme.ID)
		require.ErrorIs(t, err, errMakingFault)
		assert.Zero(t, got)
		assert.Equal(t, open, b.open(ctx, t), "a company that is not suspended goes on whole")
		assert.Equal(t, left, b.left(ctx, t))
		kept, err := b.Get(ctx, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, acme, kept)
	})

	t.Run("two at once", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, admin, _ := makingAsStaff(ctx)
		acme := b.company(ctx, t, "Acme", staffMadeBy("alice"))
		by := func(ctx context.Context) func() error {
			return func() error {
				got, err := b.Suspend(ctx, acme.ID)
				assert.Equal(t, "suspended", got.Status)
				return err
			}
		}
		for _, err := range makingAtOnce(by(credential), by(admin)) {
			require.NoError(t, err)
		}
		assert.Len(t, b.lines(ctx, t, "tenant_suspended"), 1)
		assert.Len(t, b.teller.of(acme.ID), 1)
	})
}

func TestServiceRestore(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("restored, and again", func(t *testing.T) {
		ctx := b.fresh(t)
		_, _, host := makingAsStaff(ctx)
		acme := b.company(ctx, t, "Acme")
		b.verifies(ctx, t, acme.ID, "acme.example")
		alice := b.person(ctx, t, "alice@acme.example")
		b.joins(ctx, t, acme.ID, alice, identity.RoleAdmin)
		b.opens(ctx, t, acme.ID, alice)
		_, err := b.Suspend(host, acme.ID)
		require.NoError(t, err)

		got, err := b.Restore(host, acme.ID)
		require.NoError(t, err)
		want := acme
		want.UpdatedAtMs = makingNow
		assert.Equal(t, want, got)
		assert.Zero(t, b.open(ctx, t), "nothing that was stopped comes back by itself")
		lines := b.lines(ctx, t, "tenant_restored")
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"reason":"asked by phone"}`, string(lines[0].Details))
		told := b.teller.of(acme.ID)
		require.Len(t, told, 2)
		assert.Equal(t, map[string]string{"what": "tenant_restored", "reason": makingWhy}, told[1].about.Fields)

		left := b.left(ctx, t)
		again, err := b.Restore(host, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, got, again)
		assert.Equal(t, left, b.left(ctx, t))
	})

	staffNotTurned(t, b, stateSuspended, b.Restore)

	for name, test := range map[string]struct {
		made     func(*identity.Tenant)
		by       string // "credential", "admin" or "host"
		role     string // of somebody in it, or empty
		closed   bool   // whether their account cannot sign in
		answered bool
	}{
		"made by a credential, restored by one":         {made: staffMadeAs(madeByStaff), by: "credential", answered: true},
		"made by a credential, restored by the staff":   {made: staffMadeAs(madeByStaff), by: "admin", answered: true},
		"made by a credential, restored by the host":    {made: staffMadeAs(madeByStaff), by: "host"},
		"made by the host, restored by it":              {made: staffMadeAs(madeByHost), by: "host"},
		"made by the host, restored by a credential":    {made: staffMadeAs(madeByHost), by: "credential"},
		"nobody knows who made it":                      {made: staffMadeAs(""), by: "credential"},
		"somebody made it for themself":                 {made: staffMadeBy("alice"), by: "host", answered: true},
		"it has an owner":                               {made: staffMadeAs(madeByHost), by: "host", role: identity.RoleOwner, answered: true},
		"it has a member only":                          {made: staffMadeAs(madeByHost), by: "host", role: identity.RoleMember},
		"its only owner has an account that was closed": {made: staffMadeAs(madeByHost), by: "host", role: identity.RoleOwner, closed: true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := b.fresh(t)
			credential, admin, host := makingAsStaff(ctx)
			company := b.company(ctx, t, "Acme", staffIn(stateSuspended), test.made)
			if test.role != "" {
				bob := b.person(ctx, t, "bob@beta.example")
				b.joins(ctx, t, company.ID, bob, test.role)
				if test.closed {
					b.closes(ctx, t, bob)
				}
			}
			got, err := b.Restore(map[string]context.Context{"credential": credential, "admin": admin, "host": host}[test.by], company.ID)
			if test.answered {
				require.NoError(t, err)
				assert.Equal(t, "claimed", got.Status)
				return
			}
			makingRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantUnanswered)
			assert.Zero(t, b.left(ctx, t).lines)
			kept, err := b.Get(ctx, company.ID)
			require.NoError(t, err)
			assert.Equal(t, company, kept)
		})
	}
}

func TestAnswered(t *testing.T) {
	t.Parallel()
	credential, host := identity.Caller{Credential: "back office", Staff: true}, identity.Caller{UserID: "harriet", Operator: true}
	for name, test := range map[string]struct {
		company   identity.Tenant
		governors []string
		caller    identity.Caller
		want      bool
	}{
		"its maker":                          {identity.Tenant{CreatedBy: "alice"}, nil, host, true},
		"somebody who governs it":            {identity.Tenant{CreatorOperatorKind: madeByHost}, []string{"bob"}, host, true},
		"nobody":                             {identity.Tenant{}, nil, credential, false},
		"made by staff, asked by staff":      {identity.Tenant{CreatorOperatorKind: madeByStaff}, nil, credential, true},
		"made by staff, asked by the host":   {identity.Tenant{CreatorOperatorKind: madeByStaff}, nil, host, false},
		"made by the host, asked by staff":   {identity.Tenant{CreatorOperatorKind: madeByHost}, nil, credential, false},
		"made by the host and asked by it":   {identity.Tenant{CreatorOperatorKind: madeByHost}, nil, host, false},
		"made by staff, and it has an owner": {identity.Tenant{CreatorOperatorKind: madeByStaff}, []string{"bob"}, host, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, answered(test.company, test.governors, test.caller))
		})
	}
}

func TestServiceAppoint(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("somebody who was not in it, and again", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, _, _ := makingAsStaff(ctx)
		acme := b.company(ctx, t, "Acme", staffMadeAs(madeByHost))
		bob := b.person(ctx, t, "bob@beta.example")

		owner, err := b.Appoint(credential, acme.ID, bob.id)
		require.NoError(t, err)
		assert.Equal(t, bob.id, owner.UserID)
		assert.Equal(t, identity.RoleOwner, owner.Role)
		assert.Equal(t, identity.PlaceActive, owner.Status)
		assert.Equal(t, "bob@beta.example", owner.Through)
		lines := b.lines(ctx, t, "owner_appointed")
		require.Len(t, lines, 1)
		assert.Equal(t, bob.id, lines[0].Target)
		assert.JSONEq(t, `{"what":"owner_appointed","role":"owner","reason":"asked by phone"}`, string(lines[0].Details))
		assert.Nil(t, b.rule(ctx, t, acme.ID), "it has no rule of its own to be named in")

		left := b.left(ctx, t)
		again, err := b.Appoint(credential, acme.ID, bob.id)
		require.NoError(t, err)
		assert.Equal(t, owner, again)
		assert.Equal(t, left, b.left(ctx, t))
	})

	t.Run("a company that is suspended", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, _, _ := makingAsStaff(ctx)
		acme := b.company(ctx, t, "Acme", staffIn(stateSuspended))
		bob := b.person(ctx, t, "bob@beta.example")
		b.joins(ctx, t, acme.ID, bob, identity.RoleMember)
		owner, err := b.Appoint(credential, acme.ID, bob.id)
		require.NoError(t, err)
		assert.Equal(t, identity.RoleOwner, owner.Role)
		kept, err := b.Get(ctx, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, acme, kept)
	})

	t.Run("nobody on the list can sign in any more", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, _, _ := makingAsStaff(ctx)
		acme := b.company(ctx, t, "Acme")
		alice, bob := b.person(ctx, t, "alice@acme.example"), b.person(ctx, t, "bob@beta.example")
		b.joins(ctx, t, acme.ID, alice, identity.RoleOwner)
		b.saves(ctx, t, acme.ID, alice.id)
		b.closes(ctx, t, alice)
		_, err := b.Appoint(credential, acme.ID, bob.id)
		require.NoError(t, err)
		rule := b.rule(ctx, t, acme.ID)
		require.NotNil(t, rule)
		assert.Equal(t, []string{bob.id}, rule.BreakGlassUserIDs)
		assert.EqualValues(t, 1, rule.Version, "an admin who has the rule open can still save it")
	})

	t.Run("an owner already, and somebody on the list can sign in", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, _, _ := makingAsStaff(ctx)
		acme := b.company(ctx, t, "Acme")
		alice, bob := b.person(ctx, t, "alice@acme.example"), b.person(ctx, t, "bob@beta.example")
		b.joins(ctx, t, acme.ID, alice, identity.RoleOwner)
		b.joins(ctx, t, acme.ID, bob, identity.RoleOwner)
		b.saves(ctx, t, acme.ID, alice.id)
		left := b.left(ctx, t)
		owner, err := b.Appoint(credential, acme.ID, bob.id)
		require.NoError(t, err)
		assert.Equal(t, bob.id, owner.UserID)
		assert.Equal(t, []string{alice.id}, b.rule(ctx, t, acme.ID).BreakGlassUserIDs)
		assert.Equal(t, left, b.left(ctx, t))
	})

	for name, test := range map[string]struct {
		reason  string
		code    connect.Code
		refused refusal.Reason
	}{
		"an admin can still sign in": {makingWhy, connect.CodeFailedPrecondition, refusal.StaffTenantGoverned},
		"no reason":                  {"", connect.CodeInvalidArgument, refusal.TenantReasonInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := b.fresh(t)
			credential, _, _ := makingAsStaff(ctx)
			acme := b.company(ctx, t, "Acme")
			alice, bob := b.person(ctx, t, "alice@acme.example"), b.person(ctx, t, "bob@beta.example")
			b.joins(ctx, t, acme.ID, alice, identity.RoleAdmin)
			left := b.left(ctx, t)
			owner, err := b.Appoint(staffSaying(credential, test.reason), acme.ID, bob.id)
			makingRefused(t, err, test.code, test.refused)
			assert.Equal(t, store.Member{}, owner)
			assert.Equal(t, left, b.left(ctx, t))
		})
	}
}
