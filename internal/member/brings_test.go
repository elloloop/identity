package member

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestBrings(t *testing.T) {
	t.Parallel()

	const invited, onDomain = "alice@mail.example", "alice@beta.example"
	// invites has Acme invite somebody, and opens has Beta let the people of its domain join.
	invites := func(ctx context.Context, t *testing.T, b *invitingBench) {
		t.Helper()
		b.sends(ctx, t, b.to(invited))
	}
	opens := func(ctx context.Context, t *testing.T, b *invitingBench) identity.Tenant {
		t.Helper()
		return b.joiningCompany(ctx, t, "Beta", "beta.example")
	}
	byItself := func(ctx context.Context, t *testing.T, b *invitingBench, tenantID string) {
		t.Helper()
		b.write(ctx, t, `UPDATE tenants SET created_by = 'somebody' WHERE project_id = $1 AND id = $2`, tenantID)
	}

	for name, c := range map[string]struct {
		before                 func(ctx context.Context, t *testing.T, b *invitingBench)
		address                string
		byInvitation, byDomain bool
		want                   bool
	}{
		"an invitation waits": {before: invites, address: invited, byInvitation: true, want: true},
		"an invitation waits, where invitations bring nobody": {before: invites, address: invited, byDomain: true},
		"no invitation waits": {
			before: func(context.Context, *testing.T, *invitingBench) {}, address: invited, byInvitation: true, byDomain: true,
		},
		"an invitation of a company somebody made by themselves": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) {
				t.Helper()
				invites(ctx, t, b)
				byItself(ctx, t, b, b.acme.ID)
			},
			address: invited, byInvitation: true, byDomain: true,
		},
		"the company of the domain lets people join": {
			before:  func(ctx context.Context, t *testing.T, b *invitingBench) { t.Helper(); opens(ctx, t, b) },
			address: onDomain, byDomain: true, want: true,
		},
		"the company of the domain lets people join, where domains bring nobody": {
			before:  func(ctx context.Context, t *testing.T, b *invitingBench) { t.Helper(); opens(ctx, t, b) },
			address: onDomain, byInvitation: true,
		},
		"the company of the domain lets nobody join": {
			before:  func(context.Context, *testing.T, *invitingBench) {},
			address: "alice@acme.example", byInvitation: true, byDomain: true,
		},
		"the company of the domain was made by somebody by themselves": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) {
				t.Helper()
				byItself(ctx, t, b, opens(ctx, t, b).ID)
			},
			address: onDomain, byInvitation: true, byDomain: true,
		},
		"an address that speaks for the domain": {
			before:  func(ctx context.Context, t *testing.T, b *invitingBench) { t.Helper(); opens(ctx, t, b) },
			address: "postmaster@beta.example", byDomain: true,
		},
		"another name of the domain": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) {
				t.Helper()
				beta := opens(ctx, t, b)
				b.aliases["beta.test"] = "beta.example"
				b.domain(ctx, t, beta.ID, "beta.test", func(d *identity.Domain) { d.AliasOfDomainID = beta.ID + "-beta.example" })
			},
			address: "alice@beta.test", byDomain: true, want: true,
		},
		"a domain that is no company's": {
			before:  func(ctx context.Context, t *testing.T, b *invitingBench) { t.Helper(); opens(ctx, t, b) },
			address: invited, byDomain: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t)
			c.before(ctx, t, b)
			b.byInvitation, b.byDomain = c.byInvitation, c.byDomain

			brings, err := b.s.Brings(invitingNobody(ctx), b.name(ctx, t, c.address))

			require.NoError(t, err)
			assert.Equal(t, c.want, brings)
		})
	}

	t.Run("a name that is no address, and an address kept as a digest", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.byInvitation, b.byDomain = true, true
		opens(ctx, t, b)
		digest := b.name(ctx, t, onDomain)
		digest.KeyVersion = 1

		for _, n := range []identity.Name{{Kind: identity.KindUsername, Value: "alice", Domain: "beta.example"}, digest, {}} {
			brings, err := b.s.Brings(invitingNobody(ctx), n)
			require.NoError(t, err)
			assert.False(t, brings, "%v", n)
		}
	})

	t.Run("what the project says cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		invites(ctx, t, b)
		b.refuses["brings"] = errors.New("no connection")

		_, err := b.s.Brings(invitingNobody(ctx), b.name(ctx, t, invited))

		require.ErrorIs(t, err, b.refuses["brings"])
	})
}
