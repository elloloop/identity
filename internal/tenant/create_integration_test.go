package tenant

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestSomebodyMakesACompany(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b := newMakingBench(t, cut.Into)
	one := makingLeft{companies: 1, places: 1, lines: 1, events: 1}

	t.Run("one after the other, up to the limit", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example")
		call := makingCall(ctx, fay)

		first, err := b.Create(call, makingAsk("Fay Ltd", "", "one"))
		require.NoError(t, err)
		assert.Equal(t, "Fay Ltd", first.Tenant.Name)
		assert.Equal(t, "claimed", first.Tenant.Status)
		assert.Equal(t, makingToken(fay.sid, first.Tenant.ID), first.Token)
		places := b.placesIn(ctx, t, first.Tenant.ID)
		require.Len(t, places, 1)
		assert.Equal(t, first.Membership, places[0])
		assert.Equal(t, fay.id, places[0].UserID)
		assert.Equal(t, fay.identifierID, places[0].IdentifierID)
		assert.Equal(t, "created", places[0].Source)
		assert.Equal(t, "owner", places[0].Role)
		assert.Equal(t, "active", places[0].Status)
		lines := b.lines(ctx, t, "tenant_created")
		require.Len(t, lines, 1)
		assert.Equal(t, first.Tenant.ID, lines[0].TenantID)
		news := b.events.of(first.Tenant.ProjectID)
		require.Len(t, news, 1)
		assert.Equal(t, "member.joined", news[0].Type)
		assert.Equal(t, first.Tenant.ID, news[0].TenantID)
		assert.Equal(t, one, b.left(ctx, t))

		again, err := b.Create(call, makingAsk("Fay Ltd", "", "one"))
		require.NoError(t, err)
		assert.Equal(t, first, again)
		_, err = b.Create(call, makingAsk("Beta", "", "one"))
		makingRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
		assert.Equal(t, one, b.left(ctx, t))

		for _, name := range []string{"Second", "Third"} {
			made, err := b.Create(call, makingAsk(name, "", name))
			require.NoError(t, err, name)
			assert.NotEqual(t, first.Tenant.ID, made.Tenant.ID)
		}
		full := makingLeft{companies: 3, places: 3, lines: 3, events: 3}
		assert.Equal(t, full, b.left(ctx, t))
		_, err = b.Create(call, makingAsk("Fourth", "", "Fourth"))
		makingRefused(t, err, connect.CodeResourceExhausted, refusal.TenantTooManyMade)
		again, err = b.Create(call, makingAsk("Fay Ltd", "", "one"))
		require.NoError(t, err, "a call that was answered is answered the same, whatever was made since")
		assert.Equal(t, first, again)
		assert.Equal(t, full, b.left(ctx, t))
	})

	t.Run("sent twice at once", func(t *testing.T) {
		ctx := b.fresh(t)
		call := makingCall(ctx, b.person(ctx, t, "fay@mail.example"))
		var made [2]Made
		by := func(n int) func() error {
			return func() (err error) {
				made[n], err = b.Create(call, makingAsk("Fay Ltd", "", "one"))
				return err
			}
		}
		for _, err := range makingAtOnce(by(0), by(1)) {
			require.NoError(t, err)
		}
		assert.Equal(t, made[0], made[1])
		assert.Equal(t, one, b.left(ctx, t))
	})

	t.Run("the server stops once the company is written, and the call is sent again", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example")
		call, broken := makingCall(ctx, fay), false
		cut.When(func(sql string) storetest.Fate {
			if sql != "commit" || broken {
				return storetest.Answered
			}
			broken = true
			return storetest.Unanswered
		})
		_, err := b.Create(call, makingAsk("Fay Ltd", "", "one"))
		cut.When(nil)
		require.Error(t, err)
		require.True(t, broken)
		companies, err := b.d.Tenants.Page(ctx, 0, "", 10)
		require.NoError(t, err)
		require.Len(t, companies, 1)

		made, err := b.Create(call, makingAsk("Fay Ltd", "", "one"))
		require.NoError(t, err)
		assert.Equal(t, companies[0], made.Tenant)
		assert.Equal(t, makingToken(fay.sid, companies[0].ID), made.Token)
		left := b.left(ctx, t)
		assert.Equal(t, 1, left.companies)
		assert.Equal(t, 1, left.places)
		assert.Equal(t, 1, left.lines)
	})

	t.Run("an account a company made", func(t *testing.T) {
		ctx := b.fresh(t)
		kim := b.person(ctx, t, "kim@acme.example")
		_, err := b.db.Exec(ctx, `UPDATE users SET managed_by_tenant_id = 'acme' WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, kim.id)
		require.NoError(t, err)
		_, err = b.Create(makingCall(ctx, kim), makingAsk("Kim Ltd", "", "one"))
		makingRefused(t, err, connect.CodePermissionDenied, refusal.TenantNotMadeHere)
		assert.Zero(t, b.left(ctx, t))
	})

	t.Run("an account without a proved address, which then proves it", func(t *testing.T) {
		ctx := b.fresh(t)
		gil := b.person(ctx, t, "gil@mail.example", func(row *identity.Identifier) {
			row.State, row.ProvedAtMs = identity.IdentifierUnproved, 0
		})
		call := makingCall(ctx, gil)
		_, err := b.Create(call, makingAsk("Gil Ltd", "", "one"))
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantMakerNeedsAddress)
		assert.Zero(t, b.left(ctx, t))

		_, err = b.db.Exec(ctx, `UPDATE identifiers SET state = 'active', proved_at_ms = $3 WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, gil.identifierID, makingNow)
		require.NoError(t, err)
		_, err = b.Create(call, makingAsk("Gil Ltd", "", "one"))
		require.NoError(t, err, "a refusal is no result, so the id is still new")
		assert.Equal(t, one, b.left(ctx, t))
	})

	t.Run("a project where only staff make companies", func(t *testing.T) {
		ctx := b.fresh(t, makingBy("staff"))
		_, err := b.Create(makingCall(ctx, b.person(ctx, t, "fay@mail.example")), makingAsk("Fay Ltd", "", "one"))
		makingRefused(t, err, connect.CodePermissionDenied, refusal.TenantNotMadeHere)
		assert.Zero(t, b.left(ctx, t))
	})
}

func TestStaffMakeACompany(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	ctx := b.fresh(t, makingBy("staff"))
	credential, admin, host := makingAsStaff(ctx)
	for n, test := range []struct {
		name, kind string
		ctx        context.Context
	}{
		{"Acme", "tenant_operator", credential},
		{"Beta", "tenant_operator", admin},
		{"Gamma", "admin_secret", host},
	} {
		t.Run(test.name, func(t *testing.T) {
			company, err := b.StaffCreate(test.ctx, makingStaffAsk(ctx, test.name, "acme.example", "one"))
			require.NoError(t, err)
			assert.Equal(t, test.name, company.Name)
			assert.Equal(t, "acme.example", company.PrimaryDomain)
			assert.Equal(t, "claimed", company.Status)
			assert.Equal(t, test.kind, company.CreatorOperatorKind)
			assert.Empty(t, company.CreatedBy)
			assert.Empty(t, b.placesIn(ctx, t, company.ID))
			control, err := b.d.Domains.Control(ctx, "acme.example")
			require.NoError(t, err)
			assert.Nil(t, control, "the domain is a label and proves nothing")

			again, err := b.StaffCreate(test.ctx, makingStaffAsk(ctx, test.name, "acme.example", "one"))
			require.NoError(t, err)
			assert.Equal(t, company, again)
			assert.Equal(t, makingLeft{companies: n + 1, lines: n + 1}, b.left(ctx, t))
		})
	}

	t.Run("a project where nobody makes companies", func(t *testing.T) {
		ctx := b.fresh(t, makingBy("none"))
		credential, _, _ := makingAsStaff(ctx)
		_, err := b.StaffCreate(credential, makingStaffAsk(ctx, "Acme", "", "one"))
		makingRefused(t, err, connect.CodePermissionDenied, refusal.TenantNotMadeHere)
		assert.Zero(t, b.left(ctx, t))
	})
}
