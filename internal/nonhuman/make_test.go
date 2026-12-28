package nonhuman

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

func TestCreate(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	// Each case returns the context of the call, and who the audit line says made it.
	tests := map[string]struct {
		caller  func(ctx context.Context, t *testing.T, alice string) (calls context.Context, by string)
		surface Surface
		named   bool
	}{
		"for the caller": {
			caller: func(ctx context.Context, _ *testing.T, alice string) (context.Context, string) {
				return makingCaller(ctx, alice), alice
			},
			surface: SurfaceOwn,
		},
		"for the caller, who names their own account": {
			caller: func(ctx context.Context, _ *testing.T, alice string) (context.Context, string) {
				return makingCaller(ctx, alice), alice
			},
			surface: SurfaceOwn, named: true,
		},
		"by an admin of the project for somebody else": {
			caller: func(ctx context.Context, t *testing.T, _ string) (context.Context, string) {
				t.Helper()
				ada := b.person(ctx, t, "ada")
				return makingCaller(ctx, ada, makingAdmin), ada
			},
			surface: SurfaceOwn, named: true,
		},
		"from the console": {
			caller: func(ctx context.Context, _ *testing.T, _ string) (context.Context, string) {
				return makingConsole(ctx, "carol"), "carol"
			},
			surface: SurfaceProject, named: true,
		},
		"by an operator": {
			caller: func(ctx context.Context, _ *testing.T, _ string) (context.Context, string) {
				return makingOperator(ctx, "olga"), "olga"
			},
			surface: SurfaceOperator, named: true,
		},
		"with the server's own secret": {
			caller: func(ctx context.Context, _ *testing.T, _ string) (context.Context, string) {
				return makingOperator(ctx, ""), "credential:server"
			},
			surface: SurfaceOperator, named: true,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			alice := b.person(ctx, t, "alice")
			n := NewIdentity{Name: "  Reports ", AvatarURL: " https://example.com/reports.png "}
			if tc.named {
				n.OwnerUserID = alice
			}
			calls, by := tc.caller(ctx, t, alice)

			made, err := b.Create(calls, tc.surface, n)
			require.NoError(t, err)

			assert.NotEmpty(t, made.ID)
			assert.Equal(t, identity.UserKindNonHuman, made.Kind)
			assert.Equal(t, "Reports", made.Name)
			assert.Equal(t, "https://example.com/reports.png", made.AvatarURL)
			assert.Equal(t, identity.RoleMember, made.Role)
			assert.Equal(t, identity.RoleMember, made.EffectiveRole)
			assert.Equal(t, identity.StatusActive, made.Status)
			assert.Equal(t, alice, made.OwnerUserID)
			assert.Empty(t, made.OwnerTenantID)
			assert.Empty(t, made.Networks)
			assert.Equal(t, makingNow, made.CreatedAtMs)
			kept := b.row(ctx, t, made.ID)
			require.NotNil(t, kept)
			assert.Equal(t, *kept, made.NonHumanAccount, "the answer is what was kept")
			assert.Empty(t, b.placesOf(ctx, t, made.ID))

			assert.Equal(t, []string{"user.created"}, b.heard(ctx, made.ID))
			lines := b.lines(ctx, t, audit.EventNonHumanIdentityCreated)
			require.Len(t, lines, 1)
			assert.Equal(t, made.ID, lines[0].Target)
			assert.Equal(t, by, lines[0].Actor)
			assert.Equal(t, makingFrom, lines[0].IPAddress)
			assert.Empty(t, lines[0].TenantID)
			assert.True(t, lines[0].Success)
			assert.JSONEq(t, `{"owner_user_id": "`+alice+`"}`, string(lines[0].Details))
		})
	}

	t.Run("a company's own", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, alice, identity.RoleOwner)

		made, err := b.Create(makingCaller(ctx, alice, makingInside(acme)), SurfaceOwn, NewIdentity{Name: "Deploys", TenantID: acme})
		require.NoError(t, err)

		assert.Empty(t, made.OwnerUserID, "it hangs on no person")
		assert.Equal(t, acme, made.OwnerTenantID)
		kept := b.row(ctx, t, made.ID)
		require.NotNil(t, kept)
		assert.Equal(t, *kept, made.NonHumanAccount)
		assert.Equal(t, map[string]string{acme: identity.RoleMember}, b.placesOf(ctx, t, made.ID))

		assert.Equal(t, []string{"user.created"}, b.heard(ctx, made.ID))
		for _, one := range b.events.of(identity.ProjectOf(ctx).ID) {
			assert.Equal(t, acme, one.TenantID)
		}
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityCreated)
		require.Len(t, lines, 1)
		assert.Equal(t, acme, lines[0].TenantID, "the company finds it in its own list")
		assert.Equal(t, alice, lines[0].Actor)
		assert.JSONEq(t, `{}`, string(lines[0].Details))
	})
}

func TestCreateIsRefused(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	// Each case returns the call that is refused, once it changed what stands in its way. alice owns acme.
	type call struct {
		ctx     context.Context
		surface Surface
		n       NewIdentity
	}
	own := func(ctx context.Context, alice string) call {
		return call{makingCaller(ctx, alice), SurfaceOwn, NewIdentity{Name: "Reports", RequestID: "one"}}
	}
	tests := map[string]struct {
		refused func(ctx context.Context, t *testing.T, alice, acme string) call
		code    connect.Code
		reason  refusal.Reason
	}{
		"identities are switched off": {
			refused: func(ctx context.Context, _ *testing.T, alice, _ string) call {
				return own(makingPolicy(ctx, makingOff), alice)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.NonHumanOff,
		},
		"the project keeps creating from its console": {
			refused: func(ctx context.Context, _ *testing.T, alice, _ string) call {
				ctx = makingPolicy(ctx, makingOnlyReading)
				return call{makingConsole(ctx, "carol"), SurfaceProject, NewIdentity{Name: "Reports", OwnerUserID: alice}}
			},
			code: connect.CodeFailedPrecondition, reason: refusal.NonHumanConsoleOff,
		},
		"a name that is too long": {
			refused: func(ctx context.Context, _ *testing.T, alice, _ string) call {
				c := own(ctx, alice)
				c.n.Name = makingLong(maxNameRunes + 1)
				return c
			},
			code: connect.CodeInvalidArgument, reason: refusal.NonHumanInvalid,
		},
		"a request id that is too long": {
			refused: func(ctx context.Context, _ *testing.T, alice, _ string) call {
				c := own(ctx, alice)
				c.n.RequestID = makingLong(maxRequestIDBytes + 1)
				return c
			},
			code: connect.CodeInvalidArgument, reason: refusal.NonHumanInvalid,
		},
		"the console names nobody": {
			refused: func(ctx context.Context, _ *testing.T, _, _ string) call {
				return call{makingConsole(ctx, "carol"), SurfaceProject, NewIdentity{Name: "Reports"}}
			},
			code: connect.CodeInvalidArgument, reason: refusal.NonHumanInvalid,
		},
		"an operator names nobody": {
			refused: func(ctx context.Context, _ *testing.T, _, _ string) call {
				return call{makingOperator(ctx, "olga"), SurfaceOperator, NewIdentity{Name: "Reports"}}
			},
			code: connect.CodeInvalidArgument, reason: refusal.NonHumanInvalid,
		},
		"a person and a company named": {
			refused: func(ctx context.Context, _ *testing.T, alice, acme string) call {
				return call{makingCaller(ctx, alice, makingInside(acme)), SurfaceOwn, NewIdentity{Name: "Reports", OwnerUserID: alice, TenantID: acme}}
			},
			code: connect.CodeInvalidArgument, reason: refusal.NonHumanInvalid,
		},
		"only admins may": {
			refused: func(ctx context.Context, _ *testing.T, alice, _ string) call {
				return own(makingPolicy(ctx, makingByAdmins), alice)
			},
			code: connect.CodePermissionDenied, reason: refusal.NonHumanAdminsOnly,
		},
		"a guest of the project": {
			refused: func(ctx context.Context, t *testing.T, alice, _ string) call {
				t.Helper()
				b.becomes(ctx, t, alice, `role = 'guest'`)
				return own(ctx, alice)
			},
			code: connect.CodePermissionDenied, reason: refusal.NonHumanAdminsOnly,
		},
		"a company's own from the console": {
			refused: func(ctx context.Context, _ *testing.T, _, acme string) call {
				return call{makingConsole(ctx, "carol"), SurfaceProject, NewIdentity{Name: "Deploys", TenantID: acme}}
			},
			code: connect.CodeFailedPrecondition, reason: refusal.NonHumanCompanysOwn,
		},
		"a company's own by an operator": {
			refused: func(ctx context.Context, _ *testing.T, _, acme string) call {
				return call{makingOperator(ctx, "olga"), SurfaceOperator, NewIdentity{Name: "Deploys", TenantID: acme}}
			},
			code: connect.CodeFailedPrecondition, reason: refusal.NonHumanCompanysOwn,
		},
		"a company that is suspended": {
			refused: func(ctx context.Context, t *testing.T, alice, acme string) call {
				t.Helper()
				b.exec(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, acme)
				return call{makingCaller(ctx, alice, makingInside(acme)), SurfaceOwn, NewIdentity{Name: "Deploys", TenantID: acme}}
			},
			code: connect.CodeFailedPrecondition, reason: refusal.TenantSuspended,
		},
		"at the limit": {
			refused: func(ctx context.Context, t *testing.T, alice, _ string) call {
				t.Helper()
				b.existing(ctx, t, alice, "the first")
				return own(makingPolicy(ctx, makingMost(1)), alice)
			},
			code: connect.CodeResourceExhausted, reason: refusal.NonHumanLimit,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
			b.place(ctx, t, acme, alice, identity.RoleOwner)
			c := tc.refused(ctx, t, alice, acme)
			before := b.identities(ctx, t)

			_, err := b.Create(c.ctx, c.surface, c.n)
			makingRefused(t, err, tc.code, tc.reason)

			assert.Equal(t, before, b.identities(ctx, t))
			assert.Empty(t, b.events.of(identity.ProjectOf(ctx).ID))
			assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityCreated))
		})
	}

	t.Run("whoever may own none has one answer", func(t *testing.T) {
		t.Parallel()
		ctx, elsewhere := b.fresh(t), b.fresh(t)
		alice := b.person(ctx, t, "alice")
		owners := map[string]string{
			"another identity":   b.existing(ctx, t, alice, "Reports"),
			"nobody":             "nobody",
			"of another project": b.person(elsewhere, t, "eve"),
		}
		for name, becomes := range map[string]string{
			"deactivated": `status = 'deactivated'`,
			"waiting":     `status = 'invited'`,
			"anonymous":   `is_anonymous = true`,
			"merged":      `merged_into_user_id = 'somebody else'`,
			"a guest":     `role = 'guest'`,
		} {
			owners[name] = b.person(ctx, t, name)
			b.becomes(ctx, t, owners[name], becomes)
		}
		owners["a child in a guardian's care"] = b.person(ctx, t, "chris")
		_, err := store.NewGuardians(b.db).Add(ctx, alice, owners["a child in a guardian's care"], makingNow)
		require.NoError(t, err)
		for name, ownerID := range owners {
			_, err := b.Create(makingConsole(ctx, "carol"), SurfaceProject, NewIdentity{Name: "Deploys", OwnerUserID: ownerID})
			said := makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanOwnerUnfit)
			assert.Equal(t, "the owner must be an active human account in this project, no guest of it, and in no guardian's care", said, name)
		}
		assert.Equal(t, 1, b.identities(ctx, t))
	})
}

func TestCreateAgain(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	n := NewIdentity{Name: "Reports", RequestID: "one"}

	t.Run("the same request answers with the same identity", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := makingCaller(ctx, b.person(ctx, t, "alice"))
		first, err := b.Create(alice, SurfaceOwn, n)
		require.NoError(t, err)

		second, err := b.Create(alice, SurfaceOwn, n)
		require.NoError(t, err)

		assert.Equal(t, first, second)
		assert.Equal(t, 1, b.identities(ctx, t))
		assert.Equal(t, []string{"user.created"}, b.heard(ctx, first.ID), "nothing happened the second time")
		assert.Len(t, b.lines(ctx, t, audit.EventNonHumanIdentityCreated), 2, "that somebody was shown it is kept")
	})

	t.Run("the same id for something else is refused", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := makingCaller(ctx, b.person(ctx, t, "alice"))
		_, err := b.Create(alice, SurfaceOwn, n)
		require.NoError(t, err)

		_, err = b.Create(alice, SurfaceOwn, NewIdentity{Name: "Deploys", RequestID: n.RequestID})

		makingRefused(t, err, connect.CodeAlreadyExists, refusal.NonHumanRequestReused)
		assert.Equal(t, 1, b.identities(ctx, t))
	})

	t.Run("the same id of another caller is another request", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		first, err := b.Create(makingCaller(ctx, alice), SurfaceOwn, n)
		require.NoError(t, err)

		named := n
		named.OwnerUserID = alice
		second, err := b.Create(makingConsole(ctx, "carol"), SurfaceProject, named)
		require.NoError(t, err)
		third, err := b.Create(makingCaller(ctx, b.person(ctx, t, "bob")), SurfaceOwn, n)
		require.NoError(t, err)

		assert.NotEqual(t, first.ID, second.ID)
		assert.NotEqual(t, first.ID, third.ID)
		assert.Equal(t, 3, b.identities(ctx, t))
	})

	ends := map[string]func(ctx context.Context, t *testing.T, id, maker string){
		"the identity was deleted": func(ctx context.Context, t *testing.T, id, _ string) {
			t.Helper()
			deleted, err := b.d.Accounts.Delete(ctx, identity.ProjectOf(ctx).ID, id)
			require.NoError(t, err)
			require.True(t, deleted)
		},
		"the identity was given away": func(ctx context.Context, t *testing.T, id, _ string) {
			t.Helper()
			require.NoError(t, b.d.Accounts.SetOwner(ctx, identity.ProjectOf(ctx).ID, id, b.person(ctx, t, "bob"), makingNow))
		},
		"the identity was suspended": func(ctx context.Context, t *testing.T, id, _ string) {
			t.Helper()
			b.becomes(ctx, t, id, `status = 'deactivated'`)
		},
		"its maker is no admin any more": func(ctx context.Context, t *testing.T, _, maker string) {
			t.Helper()
			b.becomes(ctx, t, maker, `role = 'member'`)
		},
	}
	for name, end := range ends {
		t.Run("nothing once "+name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			named, ada := n, b.person(ctx, t, "ada")
			named.OwnerUserID = b.person(ctx, t, "alice")
			b.becomes(ctx, t, ada, `role = 'admin'`)
			made, err := b.Create(makingCaller(ctx, ada, makingAdmin), SurfaceOwn, named)
			require.NoError(t, err)

			end(ctx, t, made.ID, ada)
			left := b.identities(ctx, t)
			_, err = b.Create(makingCaller(ctx, ada, makingAdmin), SurfaceOwn, named)

			makingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanReceiptEnded)
			assert.Equal(t, left, b.identities(ctx, t), "nor is another one made")
		})
	}

	t.Run("two at once make one", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := makingCaller(ctx, b.person(ctx, t, "alice"))
		var made [2]Identity
		create := func(i int) func() error {
			return func() (err error) {
				made[i], err = b.Create(alice, SurfaceOwn, n)
				return err
			}
		}

		for _, err := range makingAtOnce(create(0), create(1)) {
			require.NoError(t, err)
		}

		assert.Equal(t, made[0], made[1])
		assert.Equal(t, 1, b.identities(ctx, t))
		assert.Equal(t, []string{"user.created"}, b.heard(ctx, made[0].ID))
	})

	t.Run("without an id each makes one", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := makingCaller(ctx, b.person(ctx, t, "alice"))

		first, err := b.Create(alice, SurfaceOwn, NewIdentity{Name: "Reports"})
		require.NoError(t, err)
		second, err := b.Create(alice, SurfaceOwn, NewIdentity{Name: "Reports"})
		require.NoError(t, err)

		assert.NotEqual(t, first.ID, second.ID)
		assert.Equal(t, 2, b.identities(ctx, t))
	})

	t.Run("one that was refused is carried out when it may be", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		aliceID := b.person(ctx, t, "alice")
		alice := makingCaller(makingPolicy(ctx, makingMost(1)), aliceID)
		had := b.existing(ctx, t, aliceID, "the first")
		_, err := b.Create(alice, SurfaceOwn, n)
		makingRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)

		_, err = b.d.Accounts.Delete(ctx, identity.ProjectOf(ctx).ID, had)
		require.NoError(t, err)
		made, err := b.Create(alice, SurfaceOwn, n)

		require.NoError(t, err)
		assert.NotNil(t, b.row(ctx, t, made.ID))
	})
}

func TestInsert(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	insert := func(ctx context.Context, b *makingBench, o owner) (who store.NonHumanAccount, err error) {
		policy, err := makingPolicies{}.NonHuman(ctx)
		if err != nil {
			return who, err
		}
		err = b.db.InTx(ctx, func(ctx context.Context) error {
			who, err = b.insert(ctx, policy, identity.NewID(), NewIdentity{Name: "Reports"}, o, makingNow)
			return err
		})
		return who, err
	}

	t.Run("up to the limit and not past it", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t, makingMost(2))
		alice := owner{userID: b.person(ctx, t, "alice")}
		b.existing(ctx, t, alice.userID, "the first")

		made, err := insert(ctx, b, alice)
		require.NoError(t, err)
		assert.Equal(t, alice.userID, made.OwnerUserID)

		_, err = insert(ctx, b, alice)
		makingRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)
		assert.Equal(t, 2, b.identities(ctx, t))
	})

	t.Run("a suspended one counts", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t, makingMost(1))
		alice := owner{userID: b.person(ctx, t, "alice")}
		b.existing(ctx, t, alice.userID, "the first", makingSuspended)

		_, err := insert(ctx, b, alice)

		makingRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)
	})

	t.Run("a company's own joins it as a member and counts for it alone", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t, makingMost(1))
		b.existing(ctx, t, b.person(ctx, t, "alice"), "somebody's")
		acme := owner{tenantID: b.company(ctx, t, "acme")}

		made, err := insert(ctx, b, acme)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{acme.tenantID: identity.RoleMember}, b.placesOf(ctx, t, made.ID))

		_, err = insert(ctx, b, acme)
		makingRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)
	})

	t.Run("without its place there is no identity", func(t *testing.T) {
		t.Parallel()
		b := newMakingBench(t)
		b.members.fault = errors.New("the database went away")
		ctx := b.fresh(t)

		_, err := insert(ctx, b, owner{tenantID: b.company(ctx, t, "acme")})

		require.ErrorIs(t, err, b.members.fault)
		assert.Zero(t, b.identities(ctx, t))
		assert.Empty(t, b.events.of(identity.ProjectOf(ctx).ID))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityCreated))
	})
}

func TestReplayed(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	ctx := b.fresh(t)
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	made, err := b.Create(makingCaller(ctx, alice), SurfaceOwn, NewIdentity{Name: "Reports", RequestID: "one"})
	require.NoError(t, err)
	gone, err := b.Create(makingCaller(ctx, alice), SurfaceOwn, NewIdentity{Name: "Reports", RequestID: "two"})
	require.NoError(t, err)
	b.becomes(ctx, t, gone.ID, `status = 'deactivated'`)
	theSame := fingerprint("Reports", "", owner{userID: alice})

	t.Run("the same", func(t *testing.T) {
		who, err := b.replayed(makingCaller(ctx, alice), alice, "one", theSame)
		require.NoError(t, err)

		assert.Equal(t, made.NonHumanAccount, who)
		assert.Equal(t, []string{"user.created"}, b.heard(ctx, made.ID), "the event was written once")
		again := 0
		for _, line := range b.lines(ctx, t, audit.EventNonHumanIdentityCreated) {
			if strings.Contains(string(line.Details), "replayed") {
				again++
				assert.Equal(t, made.ID, line.Target)
				assert.JSONEq(t, `{"owner_user_id": "`+alice+`", "replayed": true}`, string(line.Details))
			}
		}
		assert.Equal(t, 1, again)
	})

	tests := map[string]struct {
		requestID, print string
		code             connect.Code
		reason           refusal.Reason
	}{
		"another name": {
			"one", fingerprint("Deploys", "", owner{userID: alice}), connect.CodeAlreadyExists, refusal.NonHumanRequestReused,
		},
		"another avatar": {
			"one", fingerprint("Reports", "https://example.com/reports.png", owner{userID: alice}), connect.CodeAlreadyExists, refusal.NonHumanRequestReused,
		},
		"another owner": {
			"one", fingerprint("Reports", "", owner{userID: bob}), connect.CodeAlreadyExists, refusal.NonHumanRequestReused,
		},
		"what it answered has ended": {"two", theSame, connect.CodePermissionDenied, refusal.NonHumanReceiptEnded},
		"something else, and what it answered has ended": {
			"two", fingerprint("Deploys", "", owner{userID: alice}), connect.CodeAlreadyExists, refusal.NonHumanRequestReused,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			who, err := b.replayed(makingCaller(ctx, alice), alice, tc.requestID, tc.print)

			makingRefused(t, err, tc.code, tc.reason)
			assert.Empty(t, who)
		})
	}

	t.Run("a receipt nobody wrote is a fault", func(t *testing.T) {
		_, err := b.replayed(makingCaller(ctx, alice), alice, "three", theSame)

		require.Error(t, err)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
	})
}

func TestOwnerOf(t *testing.T) {
	t.Parallel()
	alice, nobody := identity.Caller{UserID: "alice"}, identity.Caller{}
	tests := map[string]struct {
		surface Surface
		caller  identity.Caller
		n       NewIdentity
		want    owner
		reason  refusal.Reason
	}{
		"nobody named, by a member":            {surface: SurfaceOwn, caller: alice, want: owner{userID: "alice"}},
		"only spaces, by a member":             {surface: SurfaceOwn, caller: alice, n: NewIdentity{OwnerUserID: "  ", TenantID: " "}, want: owner{userID: "alice"}},
		"a person, by a member":                {surface: SurfaceOwn, caller: alice, n: NewIdentity{OwnerUserID: " bob "}, want: owner{userID: "bob"}},
		"a company, by a member":               {surface: SurfaceOwn, caller: alice, n: NewIdentity{TenantID: " acme "}, want: owner{tenantID: "acme"}},
		"both, by a member":                    {surface: SurfaceOwn, caller: alice, n: NewIdentity{OwnerUserID: "alice", TenantID: "acme"}, reason: refusal.NonHumanInvalid},
		"nobody named, by nobody":              {surface: SurfaceOwn, caller: nobody, reason: refusal.NonHumanInvalid},
		"nobody named, from the console":       {surface: SurfaceProject, caller: alice, reason: refusal.NonHumanInvalid},
		"only spaces, from the console":        {surface: SurfaceProject, caller: alice, n: NewIdentity{OwnerUserID: " "}, reason: refusal.NonHumanInvalid},
		"a person, from the console":           {surface: SurfaceProject, caller: alice, n: NewIdentity{OwnerUserID: "bob"}, want: owner{userID: "bob"}},
		"a company, from the console":          {surface: SurfaceProject, caller: alice, n: NewIdentity{TenantID: "acme"}, reason: refusal.NonHumanCompanysOwn},
		"both, from the console":               {surface: SurfaceProject, caller: alice, n: NewIdentity{OwnerUserID: "bob", TenantID: "acme"}, reason: refusal.NonHumanInvalid},
		"nobody named, by an operator":         {surface: SurfaceOperator, caller: alice, reason: refusal.NonHumanInvalid},
		"a person, by an operator":             {surface: SurfaceOperator, caller: alice, n: NewIdentity{OwnerUserID: "bob"}, want: owner{userID: "bob"}},
		"a person, with the server's secret":   {surface: SurfaceOperator, caller: nobody, n: NewIdentity{OwnerUserID: "bob"}, want: owner{userID: "bob"}},
		"a company, by an operator":            {surface: SurfaceOperator, caller: alice, n: NewIdentity{TenantID: "acme"}, reason: refusal.NonHumanCompanysOwn},
		"both, by an operator":                 {surface: SurfaceOperator, caller: alice, n: NewIdentity{OwnerUserID: "bob", TenantID: "acme"}, reason: refusal.NonHumanInvalid},
		"nobody named, by the server's secret": {surface: SurfaceOperator, caller: nobody, reason: refusal.NonHumanInvalid},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o, err := ownerOf(tc.surface, tc.caller, tc.n)

			assert.Equal(t, tc.want, o)
			switch tc.reason {
			case "":
				require.NoError(t, err)
			case refusal.NonHumanCompanysOwn:
				makingRefused(t, err, connect.CodeFailedPrecondition, tc.reason)
			default:
				makingRefused(t, err, connect.CodeInvalidArgument, tc.reason)
			}
		})
	}
}

func TestMayCreate(t *testing.T) {
	t.Parallel()
	members, admins := Policy{WhoMayCreate: createMembers}, Policy{WhoMayCreate: createAdmins}
	account := func(role string) *store.NonHumanAccount { return &store.NonHumanAccount{ID: "alice", Role: role} }
	person, company := owner{userID: "alice"}, owner{tenantID: "acme"}
	tests := map[string]struct {
		policy  Policy
		surface Surface
		role    string
		account *store.NonHumanAccount
		o       owner
		may     bool
	}{
		"a member":                          {members, SurfaceOwn, identity.RoleMember, account(identity.RoleMember), person, true},
		"an admin":                          {members, SurfaceOwn, identity.RoleAdmin, account(identity.RoleAdmin), person, true},
		"a guest":                           {members, SurfaceOwn, identity.RoleGuest, account(identity.RoleGuest), person, false},
		"nobody the project knows":          {members, SurfaceOwn, identity.RoleMember, nil, person, false},
		"admins only, a member":             {admins, SurfaceOwn, identity.RoleMember, account(identity.RoleMember), person, false},
		"admins only, an admin":             {admins, SurfaceOwn, identity.RoleAdmin, account(identity.RoleAdmin), person, true},
		"admins only, an owner":             {admins, SurfaceOwn, identity.RoleOwner, account(identity.RoleOwner), person, true},
		"admins only, a guest":              {admins, SurfaceOwn, identity.RoleGuest, account(identity.RoleGuest), person, false},
		"admins only, a company's own":      {admins, SurfaceOwn, identity.RoleMember, account(identity.RoleMember), company, true},
		"admins only, from the console":     {admins, SurfaceProject, "", nil, person, true},
		"admins only, by an operator":       {admins, SurfaceOperator, "", nil, person, true},
		"from the console, everybody may":   {members, SurfaceProject, "", nil, person, true},
		"by an operator, where members may": {members, SurfaceOperator, "", nil, person, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			caller := identity.Caller{UserID: "alice", Claims: identity.Claims{Role: tc.role}}

			err := mayCreate(tc.policy, tc.surface, caller, tc.account, tc.o)

			if tc.may {
				require.NoError(t, err)
				return
			}
			makingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanAdminsOnly)
		})
	}
}

func TestReadProfile(t *testing.T) {
	t.Parallel()
	const picture = "https://example.com/"
	longest := picture + makingLong(maxAvatarBytes-len(picture))
	tests := map[string]struct {
		name, avatarURL         string
		wantName, wantAvatarURL string
		refused                 bool
	}{
		"trimmed":                          {name: " \tReports ", avatarURL: " https://example.com/a.png\n", wantName: "Reports", wantAvatarURL: "https://example.com/a.png"},
		"no picture":                       {name: "Reports", avatarURL: "  ", wantName: "Reports"},
		"the longest name":                 {name: strings.Repeat("ü", maxNameRunes), wantName: strings.Repeat("ü", maxNameRunes)},
		"the longest address":              {name: "Reports", avatarURL: longest, wantName: "Reports", wantAvatarURL: longest},
		"a joiner inside a word":           {name: "نامه\u200cها", wantName: "نامه\u200cها"},
		"no name":                          {refused: true},
		"only spaces":                      {name: " \n", refused: true},
		"a character too long":             {name: strings.Repeat("ü", maxNameRunes+1), refused: true},
		"a control character":              {name: "Rep\x07orts", refused: true},
		"a line break":                     {name: "Rep\u2028orts", refused: true},
		"written backwards":                {name: "Rep\u202eorts", refused: true},
		"a name that is not UTF-8":         {name: "Rep\xfforts", refused: true},
		"a name that reads as a mailbox":   {name: "reports@acme.example", refused: true},
		"a mailbox with the wide sign":     {name: "reports\uff20acme.example", refused: true},
		"a name behind the sign":           {name: "@reports", wantName: "@reports"},
		"an address anybody can listen to": {name: "Reports", avatarURL: "http://example.com/a.png", refused: true},
		"an address without a host":        {name: "Reports", avatarURL: "https:///a.png", refused: true},
		"a part of an address":             {name: "Reports", avatarURL: "/a.png", refused: true},
		"no address at all":                {name: "Reports", avatarURL: "https://exa mple.com", refused: true},
		"an address a byte too long":       {name: "Reports", avatarURL: longest + "a", refused: true},
		"an address that is not UTF-8":     {name: "Reports", avatarURL: "https://\xff", refused: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cleanName, cleanURL, err := readProfile(tc.name, tc.avatarURL)

			assert.Equal(t, tc.wantName, cleanName)
			assert.Equal(t, tc.wantAvatarURL, cleanURL)
			if tc.refused {
				makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestReadRequestID(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		id    string
		taken bool
	}{
		"none":                {"", true},
		"the longest":         {makingLong(maxRequestIDBytes), true},
		"letters of any kind": {"März-1", true},
		"a byte too long":     {makingLong(maxRequestIDBytes + 1), false},
		"bytes are counted":   {strings.Repeat("ü", maxRequestIDBytes/2) + "a", false},
		"a control character": {"one\ntwo", false},
		"not UTF-8":           {"one\xff", false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := readRequestID(tc.id)

			if tc.taken {
				require.NoError(t, err)
				return
			}
			makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		})
	}
}

func TestFingerprint(t *testing.T) {
	t.Parallel()
	const picture = "https://example.com/reports.png"
	alice := owner{userID: "alice"}

	t.Run("receipts that are kept already go on answering", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "1ee6cce9ec4dbbc0050501f06030805efd6a321c4ea03213f299f1f1fbe553a1", fingerprint("Reports", "", alice))
		assert.Equal(t, "b08dfa946d27d7db9f47b5a77b04c21a2e1822ff9539f67f7334b49233fb02af", fingerprint("Reports", picture, alice))
		assert.Equal(t, "4d2621331af217f63a8b7aacf6384a7aaaa28c44131abbaef64ae431e8a889fa", fingerprint("Zahlen für März", "", owner{userID: "bob"}))
		assert.Equal(t, "160e0113732ea6bc6104f7bb6a09e33c65db94dd90041674414bc5f5b4005c69", fingerprint("Reports", "", owner{tenantID: "acme"}))
	})

	t.Run("no two requests share one", func(t *testing.T) {
		t.Parallel()
		requests := map[string]string{
			"the request":               fingerprint("Reports", picture, alice),
			"another name":              fingerprint("Deploys", picture, alice),
			"another picture":           fingerprint("Reports", picture+"?2", alice),
			"another owner":             fingerprint("Reports", picture, owner{userID: "bob"}),
			"a company of that name":    fingerprint("Reports", picture, owner{tenantID: "alice"}),
			"another company":           fingerprint("Reports", picture, owner{tenantID: "acme"}),
			"a name cut elsewhere":      fingerprint("Report", "s"+picture, alice),
			"a picture cut elsewhere":   fingerprint("Reports", "https://example.com/reports.pn", owner{userID: "galice"}),
			"a person named as company": fingerprint("Reports", picture, owner{userID: "tenant:acme"}),
		}
		seen := map[string]string{}
		for name, print := range requests {
			assert.NotContains(t, seen, print, name)
			seen[print] = name
		}
		assert.Equal(t, requests["the request"], fingerprint("Reports", picture, alice), "the same request has the same one")
	})
}

func TestReceiptCaller(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		surface Surface
		userID  string
		want    string
	}{
		"a member of the project": {SurfaceOwn, "alice", "alice"},
		"the console":             {SurfaceProject, "alice", "console:alice"},
		"an operator":             {SurfaceOperator, "alice", "operator:alice"},
		"the server's own secret": {SurfaceOperator, "", "operator:admin-secret"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, receiptCaller(tc.surface, identity.Caller{UserID: tc.userID}))
		})
	}
}

func TestConsoleLeft(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	ctx := b.fresh(t)
	n := NewIdentity{Name: "Reports", RequestID: "one", OwnerUserID: b.person(ctx, t, "alice")}
	carol, dan := makingConsole(ctx, "carol"), makingConsole(ctx, "dan")
	carols, err := b.Create(carol, SurfaceProject, n)
	require.NoError(t, err)
	dans, err := b.Create(dan, SurfaceProject, n)
	require.NoError(t, err)

	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.ConsoleLeft(ctx, "carol") }))

	_, err = b.Create(carol, SurfaceProject, n)
	makingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanReceiptEnded)
	again, err := b.Create(dan, SurfaceProject, n)
	require.NoError(t, err)
	assert.Equal(t, dans, again)
	for _, made := range []Identity{carols, dans} {
		kept := b.row(ctx, t, made.ID)
		require.NotNil(t, kept)
		assert.Equal(t, made.NonHumanAccount, *kept, "the identities stay as they are")
	}
}
