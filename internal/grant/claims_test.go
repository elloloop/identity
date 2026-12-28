package grant

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/jwt"
)

// tokenHour is an hour in the milliseconds the clock counts in.
const tokenHour = 60 * benchMinute

// tokenGrant is what Alice lets the editor do with her notes at Acme until three hours from now.
func tokenGrant(change ...func(g *identity.ProgramGrant)) identity.ProgramGrant {
	g := identity.ProgramGrant{
		ID: "grant", ProjectID: "project", UserID: "alice", TenantID: "acme", ClientID: "editor",
		Resource: "https://notes.example.com", Scopes: []string{"notes:read", "notes:write"}, EndsAtMs: benchAt + 3*tokenHour,
	}
	for _, apply := range change {
		apply(&g)
	}
	return g
}

func TestFactsOf(t *testing.T) {
	t.Parallel()
	read := []string{"notes:read"}
	atHome := func(g *identity.ProgramGrant) { g.TenantID = "" }
	place := func(endsAtMs int64) identity.Visitor {
		return identity.Visitor{Membership: identity.TenantMembership{
			Role: identity.RoleAdmin, Duties: []string{"billing"}, EndsAtMs: endsAtMs,
		}}
	}
	builder := &actor{ID: "builder", Role: identity.RoleMember, Duties: []string{"builds"}, EndsAtMs: benchAt + tokenHour}

	for name, tc := range map[string]struct {
		grant   identity.ProgramGrant
		visitor identity.Visitor
		actor   *actor
		want    facts
	}{
		"her own space, which has no role": {
			tokenGrant(atHome), place(benchAt + tokenHour), nil,
			facts{Subject: "alice", Kind: identity.ClaimPerson, EndsAtMs: benchAt + 3*tokenHour},
		},
		"a company, where her place ends first": {
			tokenGrant(), place(benchAt + 2*tokenHour), nil,
			facts{Subject: "alice", Kind: identity.ClaimPerson, Role: identity.RoleAdmin, Duties: []string{"billing"}, EndsAtMs: benchAt + 2*tokenHour},
		},
		"a company, where her place has no end": {
			tokenGrant(), place(0), nil,
			facts{Subject: "alice", Kind: identity.ClaimPerson, Role: identity.RoleAdmin, Duties: []string{"billing"}, EndsAtMs: benchAt + 3*tokenHour},
		},
		"a company, and nothing has an end": {
			tokenGrant(func(g *identity.ProgramGrant) { g.EndsAtMs = 0 }), place(0), nil,
			facts{Subject: "alice", Kind: identity.ClaimPerson, Role: identity.RoleAdmin, Duties: []string{"billing"}},
		},
		"an identity in her own space": {
			tokenGrant(atHome),
			identity.Visitor{},
			&actor{ID: "builder"},
			facts{Subject: "builder", Kind: identity.ClaimNonHuman, EndsAtMs: benchAt + 3*tokenHour},
		},
		"an identity in a company: its role and duties, never hers": {
			tokenGrant(), place(benchAt + 2*tokenHour), builder,
			facts{Subject: "builder", Kind: identity.ClaimNonHuman, Role: identity.RoleMember, Duties: []string{"builds"}, EndsAtMs: benchAt + tokenHour},
		},
		"an identity that stays longer than she does": {
			tokenGrant(), place(benchAt + tokenHour/2), builder,
			facts{Subject: "builder", Kind: identity.ClaimNonHuman, Role: identity.RoleMember, Duties: []string{"builds"}, EndsAtMs: benchAt + tokenHour/2},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.want.Grant, tc.want.Scopes = tc.grant, read
			got := factsOf(tc.grant, judged{query: query{Visitor: tc.visitor, Actor: tc.actor}, verdict: verdict{Scopes: read}})
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestSoonest(t *testing.T) {
	t.Parallel()
	for _, tc := range [][3]int64{{0, 0, 0}, {5, 0, 5}, {0, 5, 5}, {5, 7, 5}, {7, 5, 5}, {5, 5, 5}} {
		assert.Equal(t, tc[2], soonest(tc[0], tc[1]), "%d and %d", tc[0], tc[1])
	}
}

// Every service that is called reads the token, so the names in it are exactly these.
func TestAccessClaims(t *testing.T) {
	t.Parallel()
	const issuer, id, seconds = "https://login.example.com", "token", 300
	claims := func(more map[string]any) map[string]any {
		all := map[string]any{
			"iss": issuer, "sub": "alice", "aud": "https://notes.example.com", "client_id": "editor",
			"act": map[string]string{"sub": "editor"}, "grant": "grant", "scope": "notes:read notes:write",
			"kind": identity.ClaimPerson, "iat": benchAt / 1000, "exp": benchAt/1000 + seconds, "jti": id,
		}
		for name, value := range more {
			all[name] = value
		}
		return all
	}
	both := []string{"notes:read", "notes:write"}

	for name, tc := range map[string]struct {
		facts facts
		want  map[string]any
	}{
		"a person in their own space": {
			facts{
				Grant:   tokenGrant(func(g *identity.ProgramGrant) { g.TenantID = "" }),
				Subject: "alice", Kind: identity.ClaimPerson, Scopes: both,
			},
			claims(nil),
		},
		"a person in a company": {
			facts{Grant: tokenGrant(), Subject: "alice", Kind: identity.ClaimPerson, Role: identity.RoleMember, Scopes: both},
			claims(map[string]any{"tenant": "acme", "tenant_role": identity.RoleMember}),
		},
		"a person with duties": {
			facts{
				Grant: tokenGrant(), Subject: "alice", Kind: identity.ClaimPerson, Role: identity.RoleMember,
				Duties: []string{"billing"}, Scopes: both,
			},
			claims(map[string]any{"tenant": "acme", "tenant_role": identity.RoleMember, "tenant_duties": []string{"billing"}}),
		},
		"an identity in a company": {
			facts{
				Grant:   tokenGrant(func(g *identity.ProgramGrant) { g.ActsAsUserID = "builder" }),
				Subject: "builder", Kind: identity.ClaimNonHuman, Role: identity.RoleMember, Scopes: both,
			},
			claims(map[string]any{
				"sub": "builder", "kind": identity.ClaimNonHuman, "owner": "alice", "tenant": "acme", "tenant_role": identity.RoleMember,
			}),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, accessClaims(issuer, id, tc.facts, seconds, benchAt+999))
		})
	}
}

func TestSecondsLeft(t *testing.T) {
	t.Parallel()
	settings := identity.ProgramSettings{TokenSeconds: 300}
	for name, tc := range map[string]struct {
		endsAtMs int64
		want     int
	}{
		"no end":                      {0, 300},
		"an end in an hour":           {benchAt + tokenHour, 300},
		"an end in a minute":          {benchAt + benchMinute, 60},
		"an end in a second":          {benchAt + 1000, 1},
		"an end in half a second":     {benchAt + 500, 0},
		"an end now":                  {benchAt, 0},
		"an end a second ago":         {benchAt - 1000, 0},
		"an end longer ago than that": {1, 0},
	} {
		assert.Equal(t, tc.want, secondsLeft(settings, facts{EndsAtMs: tc.endsAtMs}, benchAt), name)
	}
}

// tokenSigner signs nothing.
type tokenSigner struct{ Signer }

var errTokenSigner = errors.New("the signer does not answer")

func (tokenSigner) SignProgramToken(context.Context, map[string]any) (string, error) {
	return "", errTokenSigner
}

// tokenOrigins knows no address.
type tokenOrigins struct{}

var errTokenOrigins = errors.New("the settings cannot be read")

func (tokenOrigins) Of(context.Context) (string, error) { return "", errTokenOrigins }

func TestSigned(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	f := facts{Grant: tokenGrant(), Subject: "alice", Kind: identity.ClaimPerson, Role: identity.RoleMember, Scopes: []string{"notes:read"}}

	token, seconds, err := b.signed(ctx, f)
	require.NoError(t, err)
	assert.Equal(t, identity.ProjectOf(ctx).Ways.Programs.TokenSeconds, seconds)
	says, err := jwt.VerifyProgramToken(token, b.d.Signer, benchOrigin)
	require.NoError(t, err)
	assert.NotEmpty(t, says.ID)
	assert.Equal(t, &jwt.ProgramClaims{
		Issuer: benchOrigin, Sub: "alice", Audience: f.Grant.Resource, ClientID: "editor", Act: map[string]string{"sub": "editor"},
		Grant: "grant", Scope: "notes:read", Kind: identity.ClaimPerson, Tenant: "acme", TenantRole: identity.RoleMember,
		IssuedAt: benchAt / 1000, ExpiresAt: benchAt/1000 + int64(seconds), ID: says.ID,
	}, says)

	again, _, err := b.signed(ctx, f)
	require.NoError(t, err)
	assert.NotEqual(t, token, again, "two of one moment are two tokens")

	t.Run("no whole second is left", func(t *testing.T) {
		over := f
		over.EndsAtMs = benchAt + 999
		_, _, err := b.signed(ctx, over)
		benchRefused(t, err, connect.CodePermissionDenied, refusal.ProgramNotLet)
	})
	t.Run("in a transaction every lock would wait for the signer", func(t *testing.T) {
		require.ErrorIs(t, b.db.InTx(ctx, func(ctx context.Context) error {
			_, _, err := b.signed(ctx, f)
			return err
		}), errSignedInside)
	})
	t.Run("the signer does not answer", func(t *testing.T) {
		deps := b.d
		deps.Signer = tokenSigner{deps.Signer}
		token, seconds, err := New(deps).signed(ctx, f)
		require.ErrorIs(t, err, errTokenSigner)
		assert.Empty(t, token)
		assert.Zero(t, seconds)
	})
	t.Run("nobody says whom it is from", func(t *testing.T) {
		deps := b.d
		deps.Origins = tokenOrigins{}
		_, _, err := New(deps).signed(ctx, f)
		require.ErrorIs(t, err, errTokenOrigins)
	})
}
