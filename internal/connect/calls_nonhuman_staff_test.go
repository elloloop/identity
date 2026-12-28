package connect

import (
	"context"
	"reflect"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

// The checks of what the project's console and the server's operators have a call of their own for each. A check is
// given who calls, and do, which sends the request as an owner would, inside that call's own.

// nobodys checks that staff are told that an identity they name is not there.
func (b *nonHumanCallsBench) nobodys(t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, id string) error) {
	t.Helper()
	t.Run("one that is not there is NOT_FOUND", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		b.aHumans(ctx, t)
		err := do(staff.as(ctx), identity.NewID())
		tenantCallsRefused(t, err, connect.CodeNotFound, refusal.NamedIdentityUnknown)
	})
}

// companyRuns checks that staff cannot do to a company's own identity what only its company does.
func (b *nonHumanCallsBench) companyRuns(t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, id string) error) {
	t.Helper()
	t.Run("a company's own is FAILED_PRECONDITION", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, payroll := b.aCompanys(ctx, t)
		before := b.row(ctx, t, payroll)
		nonHumanCallsCompanysOwn(t, do(staff.as(ctx), payroll))
		assert.Equal(t, before, b.row(ctx, t, payroll), "nothing is changed")
	})
}

func (b *nonHumanCallsBench) staffCreate(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, asked *identitypb.CreateNonHumanIdentityRequest) (*identitypb.User, error),
) {
	t.Helper()
	t.Run("the project and every field of the inner request arrive", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		nonHumanCallsEachCounts(t, func(asked *identitypb.CreateNonHumanIdentityRequest) string {
			return b.makes(ctx, t, staff.receipt, asked, func(asked *identitypb.CreateNonHumanIdentityRequest) (*identitypb.User, error) {
				return do(staff.as(ctx), asked)
			})
		}, &identitypb.CreateNonHumanIdentityRequest{
			Name: "Reports", AvatarUrl: nonHumanCallsPicture, OwnerUserId: alice, ClientRequestId: "one of its own each time",
		}, &identitypb.CreateNonHumanIdentityRequest{
			Name: "Payroll", TenantId: b.company(ctx, t, "acme"), // It is refused, which another request would not be.
		})
	})
	t.Run("the record names who made it", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		made, err := do(staff.as(ctx), &identitypb.CreateNonHumanIdentityRequest{Name: "Reports", OwnerUserId: alice})
		require.NoError(t, err)
		line := b.line(ctx, t, audit.EventNonHumanIdentityCreated)
		assert.Equal(t, staff.actor, line.Actor)
		assert.Equal(t, made.GetId(), line.Target)
	})
	t.Run("no owner named is INVALID_ARGUMENT", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, err := do(staff.as(ctx), &identitypb.CreateNonHumanIdentityRequest{Name: "Reports"})
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
	})
	t.Run("a company's own is FAILED_PRECONDITION", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, err := do(staff.as(ctx), &identitypb.CreateNonHumanIdentityRequest{Name: "Payroll", TenantId: b.company(ctx, t, "acme")})
		nonHumanCallsCompanysOwn(t, err)
	})
}

func (b *nonHumanCallsBench) staffGet(t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, id string) (*identitypb.User, error)) {
	t.Helper()
	t.Run("a person's", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		found, err := do(staff.as(ctx), reports)
		require.NoError(t, err)
		assert.Equal(t, reports, found.GetId())
		assert.Equal(t, alice, found.GetOwnerUserId())
		assert.Empty(t, found.GetOwnerTenantId())
	})
	t.Run("a company's own with its company", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		acme, payroll := b.aCompanys(ctx, t)
		found, err := do(staff.as(ctx), payroll)
		require.NoError(t, err)
		assert.Equal(t, payroll, found.GetId())
		assert.Equal(t, acme, found.GetOwnerTenantId())
		assert.Empty(t, found.GetOwnerUserId())
	})
	b.nobodys(t, staff, func(ctx context.Context, id string) error {
		_, err := do(ctx, id)
		return err
	})
}

func (b *nonHumanCallsBench) staffUpdate(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, asked *identitypb.UpdateNonHumanIdentityRequest) (*identitypb.User, error),
) {
	t.Helper()
	t.Run("somebody's", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		changed, err := do(staff.as(ctx), &identitypb.UpdateNonHumanIdentityRequest{
			NonHumanIdentityId: reports, Name: "Monthly reports", AvatarUrl: nonHumanCallsPicture,
		})
		require.NoError(t, err)
		assert.Equal(t, "Monthly reports", changed.GetName())
		assert.Equal(t, nonHumanCallsPicture, changed.GetAvatarUrl())
		assert.Equal(t, "Monthly reports", b.row(ctx, t, reports).Name)
		assert.Equal(t, staff.actor, b.line(ctx, t, audit.EventNonHumanIdentityUpdated).Actor)
	})
	b.companyRuns(t, staff, func(ctx context.Context, id string) error {
		_, err := do(ctx, &identitypb.UpdateNonHumanIdentityRequest{NonHumanIdentityId: id, Name: "Ours"})
		return err
	})
}

func (b *nonHumanCallsBench) staffDeactivate(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, asked *identitypb.DeactivateNonHumanIdentityRequest) error,
) {
	t.Helper()
	t.Run("a person's and a company's own, and the reason arrives", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		_, payroll := b.aCompanys(ctx, t)
		for _, id := range []string{reports, payroll} {
			require.NoError(t, do(staff.as(ctx), &identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: id, Reason: "a leak"}))
			assert.Equal(t, staff.level, b.held(ctx, t, id))
		}
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityDeactivated)
		require.Len(t, lines, 2)
		for _, line := range lines {
			assert.Equal(t, staff.actor, line.Actor)
			assert.Equal(t, "a leak", nonHumanCallsDetail(t, line, "reason"))
		}
	})
}

func (b *nonHumanCallsBench) staffDelete(t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, id string) error) {
	t.Helper()
	t.Run("deleted", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		require.NoError(t, do(staff.as(ctx), reports))
		assert.Nil(t, b.row(ctx, t, reports))
		assert.Equal(t, staff.actor, b.line(ctx, t, audit.EventNonHumanIdentityDeleted).Actor)
	})
	b.nobodys(t, staff, do)
	b.companyRuns(t, staff, do)
}

func (b *nonHumanCallsBench) staffTransfer(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, asked *identitypb.TransferNonHumanIdentityRequest) (*identitypb.User, error),
) {
	t.Helper()
	t.Run("offered", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		bob := b.person(ctx, t, "bob")
		offered, err := do(staff.as(ctx), &identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: reports, NewOwnerUserId: bob})
		require.NoError(t, err)
		assert.Equal(t, alice, offered.GetOwnerUserId())
		assert.Equal(t, bob, offered.GetPendingOwnerUserId())
	})
	t.Run("one without an owner is given at once", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		bob := b.person(ctx, t, "bob")
		b.key(ctx, t, reports, alice)
		b.gone(ctx, t, alice)
		given, err := do(staff.as(ctx), &identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: reports, NewOwnerUserId: bob})
		require.NoError(t, err)
		assert.Equal(t, bob, given.GetOwnerUserId())
		assert.Empty(t, given.GetPendingOwnerUserId())
		assert.Nil(t, given.GetUnownedSince())
		assert.Equal(t, nonhuman.RevokedOwner, b.keys(ctx, t, reports)[0].RevocationReason, "whoever held its key holds nothing now")
	})
}

func (b *nonHumanCallsBench) staffAddKey(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, asked *identitypb.AddNonHumanIdentityKeyRequest) (*identitypb.NonHumanIdentityKey, error),
) {
	t.Helper()
	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		b.addsEach(ctx, t, b.person(ctx, t, "alice"), func(asked *identitypb.AddNonHumanIdentityKeyRequest) (*identitypb.NonHumanIdentityKey, error) {
			return do(staff.as(ctx), asked)
		})
	})
	t.Run("its owner is told", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		key, err := do(staff.as(ctx), nonHumanCallsNewKey(t, reports))
		require.NoError(t, err)
		assert.Equal(t, staff.actor, key.GetCreatedBy())
		assert.Equal(t, staff.actor, key.GetFirstAddedBy())
		told := b.teller.of(ctx)
		require.Len(t, told, 1)
		assert.Equal(t, alice, told[0].about.UserID)
		assert.Equal(t, key.GetKeyId(), told[0].about.EventID)
		assert.Contains(t, told[0].about.Fields["which"], "Reports")
	})
	b.companyRuns(t, staff, func(ctx context.Context, id string) error {
		_, err := do(ctx, nonHumanCallsNewKey(t, id))
		return err
	})
}

func (b *nonHumanCallsBench) staffListKeys(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, id string) ([]*identitypb.NonHumanIdentityKey, error),
) {
	t.Helper()
	t.Run("a person's and a company's own", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		_, payroll := b.aCompanys(ctx, t)
		for _, id := range []string{reports, payroll} {
			k := b.key(ctx, t, id, alice)
			keys, err := do(staff.as(ctx), id)
			require.NoError(t, err)
			require.Len(t, keys, 1)
			assert.Equal(t, k.id, keys[0].GetKeyId())
			assert.Equal(t, id, keys[0].GetNonHumanIdentityId())
			assert.Equal(t, alice, keys[0].GetFirstAddedBy())
		}
		for _, line := range b.lines(ctx, t, audit.EventNonHumanIdentityKeysListed) {
			assert.Equal(t, staff.actor, line.Actor)
		}
	})
	b.nobodys(t, staff, func(ctx context.Context, id string) error {
		_, err := do(ctx, id)
		return err
	})
}

func (b *nonHumanCallsBench) staffRevokeKey(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, asked *identitypb.RevokeNonHumanIdentityKeyRequest) (*identitypb.NonHumanIdentityKey, error),
) {
	t.Helper()
	t.Run("compromised", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports, _ := b.signedIn(ctx, t, 2)
		id := b.keys(ctx, t, reports)[0].ID
		key, err := do(staff.as(ctx), &identitypb.RevokeNonHumanIdentityKeyRequest{
			NonHumanIdentityId: reports, KeyId: id, Reason: nonHumanCallsCompromised,
		})
		require.NoError(t, err)
		assert.Equal(t, id, key.GetKeyId())
		assert.Equal(t, nonHumanCallsCompromised, key.GetRevocationReason())
		assert.Zero(t, b.open(ctx, t, reports), "its sessions end")
		told := b.events.of(ctx)
		require.Len(t, told, 1)
		assert.Equal(t, alice, told[0].UserID)
	})
	t.Run("a reason no caller may give", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		k := b.key(ctx, t, reports, alice)
		_, err := do(staff.as(ctx), &identitypb.RevokeNonHumanIdentityKeyRequest{
			NonHumanIdentityId: reports, KeyId: k.id, Reason: nonHumanCallsNewOwner,
		})
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		assert.Zero(t, b.keys(ctx, t, reports)[0].RevokedAtMs, "it works on")
	})
	t.Run("a company's own", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		_, payroll := b.aCompanys(ctx, t)
		k := b.key(ctx, t, payroll, alice)
		key, err := do(staff.as(ctx), &identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: payroll, KeyId: k.id})
		require.NoError(t, err)
		assert.Equal(t, nonHumanCallsRevoked, key.GetRevocationReason())
	})
}

func (b *nonHumanCallsBench) staffListSessions(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, id string) ([]*identitypb.NonHumanIdentitySession, error),
) {
	t.Helper()
	t.Run("two", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports, sids := b.signedIn(ctx, t, 2)
		open, err := do(staff.as(ctx), reports)
		require.NoError(t, err)
		require.Len(t, open, 2)
		assert.ElementsMatch(t, sids, []string{open[0].GetSessionId(), open[1].GetSessionId()})
		assert.Equal(t, staff.actor, b.line(ctx, t, audit.EventNonHumanIdentitySessionsListed).Actor)
	})
	b.nobodys(t, staff, func(ctx context.Context, id string) error {
		_, err := do(ctx, id)
		return err
	})
}

func (b *nonHumanCallsBench) staffRevokeSessions(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, asked *identitypb.RevokeNonHumanIdentitySessionsRequest) (int32, error),
) {
	t.Helper()
	for name, c := range map[string]struct {
		one   bool
		count int32
	}{
		"all, and the count": {count: 3},
		"one, and the count": {one: true, count: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			_, reports, sids := b.signedIn(ctx, t, 3)
			asked := &identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: reports}
			if c.one {
				asked.SessionId = sids[1]
			}
			ended, err := do(staff.as(ctx), asked)
			require.NoError(t, err)
			assert.Equal(t, c.count, ended)
			assert.EqualValues(t, 3-c.count, b.open(ctx, t, reports))
			assert.Equal(t, staff.actor, b.line(ctx, t, audit.EventNonHumanIdentitySessionsRevoked).Actor)
		})
	}
}

func (b *nonHumanCallsBench) staffSetRole(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, asked *identitypb.SetNonHumanIdentityRoleRequest) (*identitypb.User, error),
) {
	t.Helper()
	t.Run("admin", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		changed, err := do(staff.as(ctx), &identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: reports, Role: identity.RoleAdmin})
		require.NoError(t, err)
		assert.Equal(t, identity.RoleAdmin, changed.GetEffectiveRole())
		assert.Equal(t, identity.RoleAdmin, b.row(ctx, t, reports).Role)
	})
	t.Run("the setting is off", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		b.policies.change(ctx, nonHumanCallsNoAdminRole)
		_, err := do(staff.as(ctx), &identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: reports, Role: identity.RoleAdmin})
		tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.AdminRolesOff)
	})
	b.companyRuns(t, staff, func(ctx context.Context, id string) error {
		_, err := do(ctx, &identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: id, Role: identity.RoleAdmin})
		return err
	})
}

func (b *nonHumanCallsBench) staffSetNetworks(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, asked *identitypb.SetNonHumanIdentityAllowedNetworksRequest) (*identitypb.User, error),
) {
	t.Helper()
	t.Run("two, and none", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		for _, networks := range [][]string{{"192.0.2.0/24", "2001:db8::/32"}, nil} {
			changed, err := do(staff.as(ctx), &identitypb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: reports, AllowedNetworks: networks})
			require.NoError(t, err)
			assert.ElementsMatch(t, networks, changed.GetAllowedNetworks())
		}
		assert.JSONEq(t, `[]`, string(b.row(ctx, t, reports).AllowedNetworks))
	})
	b.companyRuns(t, staff, func(ctx context.Context, id string) error {
		_, err := do(ctx, &identitypb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: id, AllowedNetworks: []string{"192.0.2.0/24"}})
		return err
	})
}

func (b *nonHumanCallsBench) staffSuspend(
	t *testing.T, staff nonHumanCallsStaff, do func(ctx context.Context, asked *identitypb.SuspendNonHumanIdentitiesRequest) ([]string, error),
) {
	t.Helper()
	t.Run("the whole project", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		_, payroll := b.aCompanys(ctx, t)
		ids, err := do(staff.as(ctx), &identitypb.SuspendNonHumanIdentitiesRequest{
			Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: true}, Reason: "a leak",
		})
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{reports, payroll}, ids)
		for _, id := range ids {
			assert.Equal(t, staff.level, b.held(ctx, t, id))
		}
		line := b.line(ctx, t, audit.EventNonHumanIdentityKillSwitch)
		assert.Equal(t, staff.actor, line.Actor)
		assert.Equal(t, "a leak", nonHumanCallsDetail(t, line, "reason"))
	})
	t.Run("one person's", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		bobs := b.existing(ctx, t, b.person(ctx, t, "bob"), "Invoices")
		ids, err := do(staff.as(ctx), &identitypb.SuspendNonHumanIdentitiesRequest{
			Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: alice},
		})
		require.NoError(t, err)
		assert.Equal(t, []string{reports}, ids)
		assert.Equal(t, identity.NonHumanIdentityAuthorityNone, b.held(ctx, t, bobs))
	})
}

// TestStaffCallsNameTheirProject makes every call that has a project_id without one. The project such a call runs in is
// then the caller's own, and nothing of that is touched.
func TestStaffCallsNameTheirProject(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	ctx := nonHumanCallsConsole().as(b.fresh(t))
	calls, staffs := reflect.ValueOf(b.nonHumanCalls), 0
	for i := range calls.NumMethod() {
		request := reflect.New(calls.Method(i).Type().In(1).Elem())
		msg := request.Elem().FieldByName("Msg")
		msg.Set(reflect.New(msg.Type().Elem()))
		if _, named := msg.Interface().(interface{ GetProjectId() string }); !named {
			continue
		}
		staffs++
		t.Run(calls.Type().Method(i).Name, func(t *testing.T) {
			err, _ := calls.Method(i).Call([]reflect.Value{reflect.ValueOf(ctx), request})[1].Interface().(error)
			tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
		})
	}
	assert.Equal(t, 33, staffs, "the calls of the console and of the operators")
}
