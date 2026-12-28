package member

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// newJoiningBench is a bench with a company that lets everybody with an address on acme.example join, and a call that
// Alice makes, who proved to have one after the company verified it.
func newJoiningBench(t *testing.T, change ...func(*pgxpool.Config)) (b *madeBench, ctx context.Context, acme identity.Tenant, userID string) {
	t.Helper()
	b, ctx = newMadeBench(t, change...)
	acme = b.joiningCompany(ctx, t, "Acme", "acme.example")
	userID = b.person(ctx, t, "Alice", "alice@acme.example")
	return b, madeAs(ctx, userID), acme, userID
}

// joiningCompany adds a company that lets everybody on a domain of it join.
func (b *madeBench) joiningCompany(ctx context.Context, t *testing.T, name, domain string) identity.Tenant {
	t.Helper()
	company := b.company(ctx, t, name)
	b.domain(ctx, t, company.ID, domain, func(d *identity.Domain) { d.AllowJoin = true })
	return company
}

// joiningOff stops a company from letting people of one of its domains in.
func (b *madeBench) joiningOff(ctx context.Context, t *testing.T, tenantID, domain string) {
	t.Helper()
	done, err := b.domains.SetJoin(ctx, tenantID+"-"+domain, false, b.now())
	require.NoError(t, err)
	require.True(t, done)
}

// joiningPaused pauses somebody's place for a reason.
func (b *madeBench) joiningPaused(ctx context.Context, t *testing.T, tenantID, userID, reason string) {
	t.Helper()
	b.write(ctx, t, `
		UPDATE tenant_memberships SET status = 'paused', paused_reason = $2
		WHERE project_id = $1 AND tenant_id = $3 AND user_id = $4`, reason, tenantID, userID)
}

// joiningRemoved keeps that a company removed somebody.
func (b *madeBench) joiningRemoved(ctx context.Context, t *testing.T, tenantID, userID string) {
	t.Helper()
	require.NoError(t, b.d.MemberRemovals.Record(ctx, identity.ProjectOf(ctx).ID, tenantID, userID, b.now()))
}

// joiningNames returns the names of companies.
func joiningNames(companies []identity.Tenant) []string {
	names := make([]string, len(companies))
	for i, company := range companies {
		names[i] = company.Name
	}
	return names
}

func TestJoinByDomain(t *testing.T) {
	t.Parallel()

	t.Run("a member at once", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newJoiningBench(t)

		got, err := b.s.JoinByDomain(ctx, acme.ID)

		require.NoError(t, err)
		place := b.place(ctx, t, acme.ID, userID)
		require.NotNil(t, place)
		assert.Equal(t, identity.PlaceActive, place.Status)
		assert.Equal(t, identity.RoleMember, place.Role)
		assert.Equal(t, sourceDomain, place.Source)
		assert.Equal(t, place.ID, got.ID)
		ids, err := b.ids.Of(ctx, userID)
		require.NoError(t, err)
		assert.Equal(t, ids[0].ID, got.IdentifierID, "it hangs on the address that let them in")
		assert.Equal(t, []string{"member.joined"}, b.eventsOf(userID))
	})

	t.Run("already in", func(t *testing.T) {
		t.Parallel()
		for name, off := range map[string]bool{"while the company lets people in": false, "while it does not any more": true} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx, acme, userID := newJoiningBench(t)
				b.joins(ctx, t, acme.ID, userID, identity.RoleAdmin)
				if off {
					b.joiningOff(ctx, t, acme.ID, "acme.example")
				}
				before := b.place(ctx, t, acme.ID, userID)

				got, err := b.s.JoinByDomain(ctx, acme.ID)

				require.NoError(t, err)
				assert.Equal(t, identity.RoleAdmin, got.Role)
				assert.Equal(t, before, b.place(ctx, t, acme.ID, userID))
				assert.Empty(t, b.eventsOf(userID))
			})
		}
	})

	t.Run("twice at once gives one place", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newJoiningBench(t)

		errs := madeAtOnce(2, func(int) error {
			_, err := b.s.JoinByDomain(ctx, acme.ID)
			return err
		})

		require.NoError(t, errors.Join(errs...))
		assert.NotNil(t, b.place(ctx, t, acme.ID, userID))
		assert.Equal(t, []string{"member.joined"}, b.eventsOf(userID))
	})

	t.Run("paused for an address that was taken back, by a new one", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newJoiningBench(t)
		b.joins(ctx, t, acme.ID, userID, identity.RoleAdmin)
		old := b.place(ctx, t, acme.ID, userID).IdentifierID
		_, err := b.ids.End(ctx, []string{old}, takenAddress, acme.ID, b.now())
		require.NoError(t, err)
		b.joiningPaused(ctx, t, acme.ID, userID, pausedTakenBack)
		fresh := b.gives(ctx, t, userID, identity.KindEmail, "alice.ames@acme.example", func(*identity.Identifier) {})

		got, err := b.s.JoinByDomain(ctx, acme.ID)

		require.NoError(t, err)
		assert.Equal(t, identity.PlaceActive, got.Status)
		assert.Equal(t, fresh, got.IdentifierID)
		assert.Equal(t, identity.RoleAdmin, got.Role, "what they were there stays")
	})

	for name, tt := range map[string]struct {
		before func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string)
		code   connect.Code
		reason refusal.Reason
	}{
		"paused and without an address there": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joins(ctx, t, acme.ID, userID, identity.RoleMember)
				b.gives(ctx, t, userID, identity.KindEmail, "alice@mail.example", func(*identity.Identifier) {})
				_, err := b.ids.End(ctx, []string{b.place(ctx, t, acme.ID, userID).IdentifierID}, takenAddress, acme.ID, b.now())
				require.NoError(t, err)
				b.joiningPaused(ctx, t, acme.ID, userID, pausedTakenBack)
			},
			code: connect.CodePermissionDenied, reason: refusal.DomainJoinNotOffered,
		},
		"the place came to its end": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joins(ctx, t, acme.ID, userID, identity.RoleMember)
				b.joiningPaused(ctx, t, acme.ID, userID, pausedEnded)
			},
			code: connect.CodePermissionDenied, reason: refusal.MemberEnded,
		},
		"removed": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joiningRemoved(ctx, t, acme.ID, userID)
			},
			code: connect.CodePermissionDenied, reason: refusal.MemberRemoved,
		},
		"suspended": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joins(ctx, t, acme.ID, userID, identity.RoleMember)
				b.placed(ctx, t, acme.ID, userID, identity.PlaceSuspended)
			},
			code: connect.CodePermissionDenied, reason: refusal.MemberSuspended,
		},
		"an anonymous account": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE users SET is_anonymous = true WHERE project_id = $1 AND id = $2`, userID)
			},
			code: connect.CodePermissionDenied, reason: refusal.DomainJoinNotOffered,
		},
		"an address several people may read": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE identifiers SET value = $2, address = $2 WHERE project_id = $1 AND user_id = $3`,
					"support@acme.example", userID)
			},
			code: connect.CodePermissionDenied, reason: refusal.DomainJoinNotOffered,
		},
		"the mailboxes there open with this login": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
				t.Helper()
				b.write(ctx, t, `UPDATE domains SET mailboxes_here = TRUE, mailboxes_said_by = $2 WHERE project_id = $1 AND tenant_id = $3`,
					identity.MailboxesByTenant, acme.ID)
			},
			code: connect.CodePermissionDenied, reason: refusal.DomainJoinNotOffered,
		},
		"no address that was proved": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE identifiers SET proved_at_ms = 0 WHERE project_id = $1 AND user_id = $2`, userID)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.DomainJoinNoAddress,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, userID := newJoiningBench(t)
			tt.before(ctx, t, b, acme, userID)
			before := b.place(ctx, t, acme.ID, userID)

			got, err := b.s.JoinByDomain(ctx, acme.ID)

			madeRefusedFor(t, err, tt.code, tt.reason)
			assert.Empty(t, got)
			assert.Equal(t, before, b.place(ctx, t, acme.ID, userID))
			assert.Empty(t, b.eventsOf(userID))
		})
	}
}

// Whoever asks must not learn from the answer which companies there are, or how they are set.
func TestJoinByDomainTellsNothing(t *testing.T) {
	t.Parallel()
	b, ctx, _, userID := newJoiningBench(t)
	other := b.joiningCompany(ctx, t, "Beta", "beta.example")
	closed := b.company(ctx, t, "Closed", "closed.example")
	latent := b.joiningCompany(ctx, t, "Latent", "latent.example")
	b.turns(ctx, t, latent.ID, companyLatent)
	suspended := b.joiningCompany(ctx, t, "Suspended", "suspended.example")
	b.turns(ctx, t, suspended.ID, companySuspended)
	early := b.joiningCompany(ctx, t, "Early", "early.example")
	public := b.company(ctx, t, "Public")
	for _, address := range []string{"alice@closed.example", "alice@latent.example", "alice@suspended.example", "alice@mail.example"} {
		b.gives(ctx, t, userID, identity.KindEmail, address, func(*identity.Identifier) {})
	}
	b.gives(ctx, t, userID, identity.KindEmail, "alice@early.example", func(i *identity.Identifier) {
		i.ProvedAtMs = madeNow - 2*madeHour
	})

	_, unknown := b.s.JoinByDomain(ctx, "nobody")

	madeRefusedFor(t, unknown, connect.CodePermissionDenied, refusal.DomainJoinNotOffered)
	for name, tenantID := range map[string]string{
		"no id":                      "",
		"one of other people":        other.ID,
		"one that lets nobody in":    closed.ID,
		"one that nobody claimed":    latent.ID,
		"one that is suspended":      suspended.ID,
		"proved before it had it":    early.ID,
		"only a public mail address": public.ID,
		"an id that is no id":        "nobody' OR '1'='1",
	} {
		_, err := b.s.JoinByDomain(ctx, tenantID)
		madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.DomainJoinNotOffered)
		assert.EqualError(t, err, unknown.Error(), name)
	}
	assert.Empty(t, b.eventsOf(userID))
}

func TestJoinable(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		before func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string)
		want   []string
	}{
		"one": {
			before: func(context.Context, *testing.T, *madeBench, identity.Tenant, string) {},
			want:   []string{"Acme"},
		},
		"two addresses at two companies": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.joiningCompany(ctx, t, "Beta", "beta.example")
				b.gives(ctx, t, userID, identity.KindEmail, "alice@beta.example", func(*identity.Identifier) {})
			},
			want: []string{"Acme", "Beta"},
		},
		"already in": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joins(ctx, t, acme.ID, userID, identity.RoleMember)
			},
		},
		"suspended there": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joins(ctx, t, acme.ID, userID, identity.RoleMember)
				b.placed(ctx, t, acme.ID, userID, identity.PlaceSuspended)
			},
		},
		"removed": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joiningRemoved(ctx, t, acme.ID, userID)
			},
		},
		"it lets nobody in": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
				t.Helper()
				b.joiningOff(ctx, t, acme.ID, "acme.example")
			},
		},
		"the address was not proved": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE identifiers SET proved_at_ms = 0 WHERE project_id = $1 AND user_id = $2`, userID)
			},
		},
		"it was proved before the company verified the domain": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE identifiers SET proved_at_ms = $2 WHERE project_id = $1 AND user_id = $3`,
					madeNow-2*madeHour, userID)
			},
		},
		"an address several people may read": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE identifiers SET value = $2, address = $2 WHERE project_id = $1 AND user_id = $3`,
					"support@acme.example", userID)
			},
		},
		"an anonymous account": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE users SET is_anonymous = true WHERE project_id = $1 AND id = $2`, userID)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, userID := newJoiningBench(t)
			tt.before(ctx, t, b, acme, userID)

			got, err := b.s.Joinable(ctx)

			require.NoError(t, err)
			assert.ElementsMatch(t, tt.want, joiningNames(got))
		})
	}

	t.Run("an account that is gone", func(t *testing.T) {
		t.Parallel()
		b, ctx, _, _ := newJoiningBench(t)
		got, err := b.s.Joinable(madeAs(ctx, "gone"))
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

func TestJoinableByAddress(t *testing.T) {
	t.Parallel()

	t.Run("an alias opens what the domain it stands for does", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newJoiningBench(t)
		b.write(ctx, t, `DELETE FROM identifiers WHERE project_id = $1 AND user_id = $2`, userID)
		b.domain(ctx, t, acme.ID, "acme.test", func(d *identity.Domain) { d.AliasOfDomainID = acme.ID + "-acme.example" })
		id := b.gives(ctx, t, userID, identity.KindEmail, "alice@acme.test", func(i *identity.Identifier) {
			i.Value = "alice@acme.example"
		})

		found, proved, err := b.s.joinableFor(ctx, userID)
		require.NoError(t, err)
		assert.True(t, proved)
		require.Len(t, found, 1)
		assert.Equal(t, acme.ID, found[0].company.ID)
		assert.Equal(t, id, found[0].identifier.ID)

		b.joiningOff(ctx, t, acme.ID, "acme.example")
		found, _, err = b.s.joinableFor(ctx, userID)
		require.NoError(t, err)
		assert.Empty(t, found)
	})

	t.Run("an alias that was verified after the address was proved", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newJoiningBench(t)
		b.write(ctx, t, `DELETE FROM identifiers WHERE project_id = $1 AND user_id = $2`, userID)
		b.domain(ctx, t, acme.ID, "acme.test", func(d *identity.Domain) {
			d.AliasOfDomainID, d.VerifiedAtMs = acme.ID+"-acme.example", madeNow
		})
		b.gives(ctx, t, userID, identity.KindEmail, "alice@acme.test", func(i *identity.Identifier) { i.Value = "alice@acme.example" })

		found, proved, err := b.s.joinableFor(ctx, userID)

		require.NoError(t, err)
		assert.True(t, proved)
		assert.Empty(t, found, "whoever proved it then may have had it from somebody else")
	})

	t.Run("two addresses at one company", func(t *testing.T) {
		t.Parallel()
		b, ctx, _, userID := newJoiningBench(t)
		main := b.gives(ctx, t, userID, identity.KindEmail, "alice.ames@acme.example", func(*identity.Identifier) {})
		b.write(ctx, t, `UPDATE identifiers SET is_main = false WHERE project_id = $1 AND user_id = $2 AND is_main`, userID)
		b.write(ctx, t, `UPDATE identifiers SET is_main = true WHERE project_id = $1 AND id = $2`, main)

		found, _, err := b.s.joinableFor(ctx, userID)

		require.NoError(t, err)
		require.Len(t, found, 1)
		assert.Equal(t, main, found[0].identifier.ID, "the main one")
	})

	t.Run("one the company gave, which has no mailbox", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newJoiningBench(t)
		bob := b.person(ctx, t, "Bob")
		id := b.gives(ctx, t, bob, identity.KindEmail, "bob@acme.example", func(i *identity.Identifier) {
			i.ProvedAtMs, i.OfferedByTenantID = 0, acme.ID
		})

		found, proved, err := b.s.joinableFor(ctx, bob)

		require.NoError(t, err)
		assert.True(t, proved)
		require.Len(t, found, 1)
		assert.Equal(t, id, found[0].identifier.ID)
	})

	t.Run("none proved", func(t *testing.T) {
		t.Parallel()
		b, ctx, _, _ := newJoiningBench(t)
		bob := b.person(ctx, t, "Bob")
		b.gives(ctx, t, bob, identity.KindEmail, "bob@acme.example", func(i *identity.Identifier) {
			i.State, i.ProvedAtMs = identity.IdentifierUnproved, 0
		})
		b.gives(ctx, t, bob, identity.KindPhone, "+15550100", func(*identity.Identifier) {})

		found, proved, err := b.s.joinableFor(ctx, bob)

		require.NoError(t, err)
		assert.False(t, proved)
		assert.Empty(t, found)
	})

	t.Run("on a domain that no company controls", func(t *testing.T) {
		t.Parallel()
		b, ctx, _, _ := newJoiningBench(t)
		bob := b.person(ctx, t, "Bob", "bob@mail.example")

		found, proved, err := b.s.joinableFor(ctx, bob)

		require.NoError(t, err)
		assert.True(t, proved)
		assert.Empty(t, found)
	})
}

func TestMayJoin(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change func(d *identity.Domain, company *identity.Tenant, i *identity.Identifier)
		want   bool
	}{
		"all of it":              {func(*identity.Domain, *identity.Tenant, *identity.Identifier) {}, true},
		"it lets nobody in":      {func(d *identity.Domain, _ *identity.Tenant, _ *identity.Identifier) { d.AllowJoin = false }, false},
		"not verified":           {func(d *identity.Domain, _ *identity.Tenant, _ *identity.Identifier) { d.Status = "pending" }, false},
		"nobody claimed it":      {func(_ *identity.Domain, c *identity.Tenant, _ *identity.Identifier) { c.Status = companyLatent }, false},
		"suspended":              {func(_ *identity.Domain, c *identity.Tenant, _ *identity.Identifier) { c.Status = companySuspended }, false},
		"proved before":          {func(_ *identity.Domain, _ *identity.Tenant, i *identity.Identifier) { i.ProvedAtMs = madeNow - 1 }, false},
		"proved the same moment": {func(_ *identity.Domain, _ *identity.Tenant, i *identity.Identifier) { i.ProvedAtMs = madeNow }, false},
		"proved a moment after":  {func(_ *identity.Domain, _ *identity.Tenant, i *identity.Identifier) { i.ProvedAtMs = madeNow + 1 }, true},
		"given by the company, and never proved": {func(_ *identity.Domain, _ *identity.Tenant, i *identity.Identifier) {
			i.ProvedAtMs, i.OfferedByTenantID = 0, "acme"
		}, true},
		"given by it, and proved before": {func(_ *identity.Domain, _ *identity.Tenant, i *identity.Identifier) {
			i.ProvedAtMs, i.OfferedByTenantID = madeNow-1, "acme"
		}, true},
		"given by another company": {func(_ *identity.Domain, _ *identity.Tenant, i *identity.Identifier) {
			i.ProvedAtMs, i.OfferedByTenantID = 0, "beta"
		}, false},
		"given by a company that lets nobody in": {func(d *identity.Domain, _ *identity.Tenant, i *identity.Identifier) {
			d.AllowJoin, i.OfferedByTenantID = false, "acme"
		}, false},
		"an address that speaks for the domain": {func(_ *identity.Domain, _ *identity.Tenant, i *identity.Identifier) {
			i.Address = "support@acme.example"
		}, false},
		"such an address with a tag": {func(_ *identity.Domain, _ *identity.Tenant, i *identity.Identifier) {
			i.Address = "Support+42@acme.example"
		}, false},
		"such an address the company gave them": {func(_ *identity.Domain, _ *identity.Tenant, i *identity.Identifier) {
			i.Address, i.OfferedByTenantID = "help-desk@acme.example", "acme"
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			domain := identity.Domain{Status: domainVerified, AllowJoin: true, VerifiedAtMs: madeNow}
			company := identity.Tenant{ID: "acme", Status: companyClaimed}
			address := identity.Identifier{
				Address: "alice@acme.example", State: identity.IdentifierActive, ProvedAtMs: madeNow + madeHour,
			}
			tt.change(&domain, &company, &address)
			assert.Equal(t, tt.want, mayJoin(domain, company, address, nil))
		})
	}
}

func TestMayJoinWhereTheMailboxesOpenWithThisLogin(t *testing.T) {
	t.Parallel()
	signIn := identity.Identifier{
		Kind: identity.KindCompany, Address: "alice@acme.example", State: identity.IdentifierActive, ProvedAtMs: madeNow + 1,
	}
	changed := func(change func(*identity.Identifier)) []identity.Identifier {
		other := signIn
		change(&other)
		return []identity.Identifier{other}
	}
	for name, tt := range map[string]struct {
		ids   []identity.Identifier
		given string
		want  bool
	}{
		"a proof alone":                         {},
		"the company's own sign-in":             {ids: []identity.Identifier{signIn}, want: true},
		"given by the company":                  {given: "acme", want: true},
		"a sign-in that named another address":  {ids: changed(func(i *identity.Identifier) { i.Address = "bob@acme.example" })},
		"a sign-in from before it was verified": {ids: changed(func(i *identity.Identifier) { i.ProvedAtMs = madeNow - 1 })},
		"one used since": {
			ids:  changed(func(i *identity.Identifier) { i.ProvedAtMs, i.LastUsedAtMs = madeNow-1, madeNow+1 }),
			want: true,
		},
		"a sign-in that ended":      {ids: changed(func(i *identity.Identifier) { i.State = identity.IdentifierUnproved })},
		"a provider's, not its own": {ids: changed(func(i *identity.Identifier) { i.Kind = identity.KindProvider })},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			domain := identity.Domain{Status: domainVerified, AllowJoin: true, VerifiedAtMs: madeNow, MailboxesHere: true}
			company := identity.Tenant{ID: "acme", Status: companyClaimed}
			address := identity.Identifier{
				Address: "alice@acme.example", State: identity.IdentifierActive, ProvedAtMs: madeNow + madeHour,
				OfferedByTenantID: tt.given,
			}
			assert.Equal(t, tt.want, mayJoin(domain, company, address, tt.ids))
		})
	}
}

func TestStanding(t *testing.T) {
	t.Parallel()
	b, ctx, acme, _ := newJoiningBench(t)
	email := func(id, domain string, provedAtMs int64) identity.Identifier {
		return identity.Identifier{
			ID: id, Kind: identity.KindEmail, State: identity.IdentifierActive, Domain: domain, ProvedAtMs: provedAtMs,
		}
	}
	main, off, typed := email("main", "mail.example", 40), email("off", "mail.example", 1), email("typed", "acme.example", 0)
	main.IsMain, off.State, typed.State = true, identity.IdentifierSuspended, identity.IdentifierUnproved
	given, elsewhere, lost := email("given", "acme.example", 0), email("elsewhere", "acme.example", 0), email("lost", "mail.example", 0)
	given.OfferedByTenantID, elsewhere.OfferedByTenantID, lost.OfferedByTenantID = acme.ID, "another", acme.ID

	stand, err := b.s.standing(ctx, []identity.Identifier{
		given, email("late", "acme.example", 30),
		{ID: "phone", Kind: identity.KindPhone, State: identity.IdentifierActive, ProvedAtMs: 5},
		{ID: "username", Kind: identity.KindUsername, State: identity.IdentifierActive, ProvedAtMs: 5, Domain: "acme.example"},
		email("early", "mail.example", 10), email("never", "mail.example", 0), elsewhere, lost, typed, off, main,
	})

	require.NoError(t, err)
	var got []string
	for _, address := range stand {
		got = append(got, address.ID+" "+controllerID(address.controller))
	}
	assert.Equal(t, []string{"main ", "early ", "late " + acme.ID, "given " + acme.ID}, got)

	stand, err = b.s.standing(ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, stand)
}

func TestTrueFirst(t *testing.T) {
	t.Parallel()
	assert.Negative(t, trueFirst(true, false))
	assert.Positive(t, trueFirst(false, true))
	assert.Zero(t, trueFirst(true, true))
	assert.Zero(t, trueFirst(false, false))
}

func TestOwnsItself(t *testing.T) {
	t.Parallel()
	person := identity.User{Kind: identity.UserKindHuman, Status: identity.StatusActive}
	assert.True(t, ownsItself(person))
	for name, change := range map[string]func(u *identity.User){
		"no person":           func(u *identity.User) { u.Kind = identity.UserKindNonHuman },
		"anonymous":           func(u *identity.User) { u.IsAnonymous = true },
		"merged":              func(u *identity.User) { u.MergedIntoUserID = "bob" },
		"waits":               func(u *identity.User) { u.Status = identity.StatusInvited },
		"suspended":           func(u *identity.User) { u.Status = identity.StatusDeactivated },
		"about to be deleted": func(u *identity.User) { u.Status = identity.StatusPendingDeletion },
	} {
		u := person
		change(&u)
		assert.False(t, ownsItself(u), name)
	}
}

func TestKnows(t *testing.T) {
	t.Parallel()
	b, ctx, acme, userID := newJoiningBench(t)
	knows := func(tenantID string) bool {
		known, err := b.s.knows(ctx, tenantID, userID)
		require.NoError(t, err)
		return known
	}
	assert.False(t, knows(acme.ID))
	b.joiningRemoved(ctx, t, acme.ID, userID)
	assert.True(t, knows(acme.ID), "removed")

	beta := b.company(ctx, t, "Beta")
	assert.False(t, knows(beta.ID), "removed by another company")
	b.joins(ctx, t, beta.ID, userID, identity.RoleGuest)
	for _, status := range []string{identity.PlaceActive, identity.PlaceSuspended, identity.PlacePending} {
		b.placed(ctx, t, beta.ID, userID, status)
		assert.True(t, knows(beta.ID), status)
	}
}
