package member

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

// joiningOffered returns the names of the companies somebody is offered.
func (b *madeBench) joiningOffered(ctx context.Context, t *testing.T) []string {
	t.Helper()
	companies, err := b.s.Joinable(ctx)
	require.NoError(t, err)
	return joiningNames(companies)
}

func TestJoiningByTheDomain(t *testing.T) {
	t.Parallel()

	t.Run("by an address on the domain, or on an alias of it", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, alice := newJoiningBench(t)
		b.domain(ctx, t, acme.ID, "acme.test", func(d *identity.Domain) { d.AliasOfDomainID = acme.ID + "-acme.example" })
		bob := b.person(ctx, t, "Bob")
		b.gives(ctx, t, bob, identity.KindEmail, "bob@acme.test", func(i *identity.Identifier) { i.Value = "bob@acme.example" })

		for _, userID := range []string{alice, bob} {
			as := madeAs(ctx, userID)
			assert.Equal(t, []string{"Acme"}, b.joiningOffered(as, t))

			got, err := b.s.JoinByDomain(as, acme.ID)

			require.NoError(t, err)
			assert.Equal(t, identity.PlaceActive, got.Status)
			assert.Equal(t, sourceDomain, got.Source)
			assert.Empty(t, b.joiningOffered(as, t), "nobody is offered where they are")
			assert.Equal(t, []string{"member.joined"}, b.eventsOf(userID))
		}
	})

	t.Run("an address from before the company came is proved again first", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newJoiningBench(t)
		bob := b.person(ctx, t, "Bob")
		old := b.gives(ctx, t, bob, identity.KindEmail, "bob@acme.example", func(i *identity.Identifier) {
			i.ProvedAtMs = madeNow - madeDay
		})
		as := madeAs(ctx, bob)
		assert.Empty(t, b.joiningOffered(as, t))
		_, err := b.s.JoinByDomain(as, acme.ID)
		madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.DomainJoinNotOffered)

		proved, err := b.ids.Prove(ctx, old, b.now(), b.now())
		require.NoError(t, err)
		require.True(t, proved)

		assert.Equal(t, []string{"Acme"}, b.joiningOffered(as, t))
		got, err := b.s.JoinByDomain(as, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, old, got.IdentifierID)
	})

	for name, tt := range map[string]struct {
		meanwhile func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant)
		code      connect.Code
		reason    refusal.Reason
	}{
		"the company stops letting people in": {
			meanwhile: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant) {
				t.Helper()
				b.joiningOff(ctx, t, acme.ID, "acme.example")
			},
			code: connect.CodePermissionDenied, reason: refusal.DomainJoinNotOffered,
		},
		// The call begins again, and is refused then like anybody's whose address opens nothing.
		"the company gives the domain up": {
			meanwhile: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant) {
				t.Helper()
				gone, err := b.domains.Delete(ctx, acme.ID+"-acme.example")
				require.NoError(t, err)
				require.True(t, gone)
			},
			code: connect.CodePermissionDenied, reason: refusal.DomainJoinNotOffered,
		},
		"the company is suspended": {
			meanwhile: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant) {
				t.Helper()
				b.turns(ctx, t, acme.ID, companySuspended)
			},
			code: connect.CodePermissionDenied, reason: refusal.DomainJoinNotOffered,
		},
	} {
		t.Run("while the call waits "+name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, userID := newJoiningBench(t, invitingConns)

			err := invitingInOrder(ctx, t, b.db, func(ctx context.Context) error {
				if _, err := b.companies.Lock(ctx, acme.ID); err != nil {
					return err
				}
				tt.meanwhile(ctx, t, b, acme)
				return nil
			}, func(ctx context.Context) error {
				_, err := b.s.JoinByDomain(ctx, acme.ID)
				return err
			})

			madeRefusedFor(t, err, tt.code, tt.reason)
			assert.Nil(t, b.place(ctx, t, acme.ID, userID))
			assert.Empty(t, b.eventsOf(userID))
			_, err = b.s.JoinByDomain(ctx, acme.ID)
			madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.DomainJoinNotOffered)
		})
	}

	t.Run("somebody the company removed stays out", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newJoiningBench(t)
		_, err := b.s.JoinByDomain(ctx, acme.ID)
		require.NoError(t, err)
		require.NoError(t, b.s.End(madeAs(ctx, "olive"), acme.ID, userID))

		assert.Empty(t, b.joiningOffered(ctx, t))
		_, err = b.s.JoinByDomain(ctx, acme.ID)
		madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.MemberRemoved)
		assert.Nil(t, b.place(ctx, t, acme.ID, userID))
	})

	t.Run("nobody learns which companies there are", func(t *testing.T) {
		t.Parallel()
		b, ctx, _, _ := newJoiningBench(t)
		elsewhere := storetest.Project(t, b.db)
		theirs := b.joiningCompany(elsewhere, t, "Theirs", "acme.example")
		closed := b.company(ctx, t, "Closed", "closed.example")

		_, unknown := b.s.JoinByDomain(ctx, "nobody")

		madeRefusedFor(t, unknown, connect.CodePermissionDenied, refusal.DomainJoinNotOffered)
		for _, tenantID := range []string{theirs.ID, closed.ID} {
			_, err := b.s.JoinByDomain(ctx, tenantID)
			assert.Equal(t, unknown, err)
		}
		assert.Equal(t, []string{"Acme"}, b.joiningOffered(ctx, t))
	})
}

func TestTheStaffPutAnOwnerInAnEmptyCompany(t *testing.T) {
	t.Parallel()
	b, ctx := newMadeBench(t)
	acme := b.company(ctx, t, "Acme", "acme.example")
	olive := b.person(ctx, t, "Olive", "olive@acme.example")
	alice := b.person(ctx, t, "Alice", "alice@acme.example")
	bob := b.person(ctx, t, "Bob", "bob@mail.example")
	b.joins(ctx, t, acme.ID, olive, identity.RoleOwner)
	b.joins(ctx, t, acme.ID, alice, identity.RoleMember)
	as := staffAs(ctx, identity.Caller{UserID: "sam", Staff: true})

	// Olive signs in with a passkey alone, and is still the one who decides.
	b.write(ctx, t, `UPDATE users SET password_hash = '' WHERE project_id = $1 AND id = $2`, olive)
	for _, asked := range []struct{ userID, role string }{
		{alice, identity.RoleOwner}, {bob, identity.RoleAdmin}, {olive, identity.RoleAdmin},
	} {
		_, err := b.s.AppointAdmin(as, acme.ID, asked.userID, asked.role, staffWhy)
		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
	}
	assert.Equal(t, identity.RoleOwner, b.place(ctx, t, acme.ID, olive).Role)
	assert.Empty(t, b.linesOf(ownerAppointed))

	// The staff suspend that account, and two of them appoint somebody at the same moment.
	done, err := b.users.SetStatus(ctx, olive, identity.StatusActive, identity.StatusDeactivated, b.now())
	require.NoError(t, err)
	require.True(t, done)
	people := []string{alice, bob}
	errs := madeAtOnce(2, func(i int) error {
		_, err := b.s.AppointAdmin(as, acme.ID, people[i], "", staffWhy)
		return err
	})
	won := 0
	if errs[0] != nil {
		won = 1
	}
	owner := people[won]
	require.NoError(t, errs[won])
	madeRefusedFor(t, errs[1-won], connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
	owners, err := b.d.Memberships.Owners(ctx, identity.ProjectOf(ctx).ID, acme.ID, b.now())
	require.NoError(t, err)
	assert.Equal(t, []string{owner}, owners)

	// One line, from which its owners and admins are told, and one message to the one appointed.
	lines := b.staffLines(t, ownerAppointed)
	require.Len(t, lines, 1)
	assert.Equal(t, ownerAppointed, lines[0].What)
	assert.Equal(t, staffWhy, lines[0].Reason)
	assert.Equal(t, owner, b.linesOf(ownerAppointed)[0].Target)
	told := b.mails(placeGiven)
	require.Len(t, told, 1)
	assert.Equal(t, owner, told[0].about.UserID)

	// A company that is suspended still gets a member from the staff, but nobody it took out.
	b.turns(ctx, t, acme.ID, companySuspended)
	carol := b.person(ctx, t, "Carol", "carol@acme.example")
	got, err := b.s.AddMemberByStaff(as, acme.ID, carol, staffWhy)
	require.NoError(t, err)
	assert.Equal(t, identity.RoleMember, got.Role)
	require.NoError(t, b.s.End(ctx, acme.ID, carol))
	_, err = b.s.AddMemberByStaff(as, acme.ID, carol, staffWhy)
	madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.MemberRemoved)
	assert.Nil(t, b.place(ctx, t, acme.ID, carol))
	assert.Len(t, b.linesOf("staff_change"), 1)
}
