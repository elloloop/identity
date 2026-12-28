package nonhuman

import (
	"encoding/json"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// identitiesActions are all the actions there are.
var identitiesActions = []Action{
	ActionCreate, ActionUpdate, ActionDeactivate, ActionReactivate, ActionDelete, ActionTransfer, ActionAddKey, ActionRevokeKey,
	ActionRevokeSessions, ActionSetRole, ActionSetNetworks, ActionSuspendAll, ActionAddToTenant, ActionAnswerOffer, ActionRead,
}

// identitiesWords are the words of these actions, as a project's setting lists them.
func identitiesWords(actions ...Action) []string {
	words := make([]string, len(actions))
	for i, action := range actions {
		words[i] = string(action)
	}
	return words
}

func TestAuthority(t *testing.T) {
	t.Parallel()
	alices := store.NonHumanAccount{ID: "reports", Kind: identity.UserKindNonHuman, OwnerUserID: "alice"}
	acmes := store.NonHumanAccount{ID: "helper", Kind: identity.UserKindNonHuman, OwnerTenantID: "acme"}
	given := alices
	given.OwnerUserID = "bob"
	calls := func(userID string, claims identity.Claims) identity.Caller {
		return identity.Caller{UserID: userID, Claims: claims}
	}
	member := identity.Claims{Role: identity.RoleMember}
	admin := identity.Claims{Role: identity.RoleAdmin}
	in := func(tenantID, role string) identity.Claims {
		return identity.Claims{Role: role, Tenant: tenantID, TenantRole: identity.RoleAdmin}
	}

	for name, test := range map[string]struct {
		surface Surface
		caller  identity.Caller
		who     store.NonHumanAccount
		want    identity.NonHumanIdentityAuthority
	}{
		"an owner": {SurfaceOwn, calls("alice", member), alices, identity.NonHumanIdentityAuthorityOwner},
		"an owner who is an admin of the project": {SurfaceOwn, calls("alice", admin), alices, identity.NonHumanIdentityAuthorityOwner},
		"an owner from inside a company":          {SurfaceOwn, calls("alice", in("acme", identity.RoleMember)), alices, identity.NonHumanIdentityAuthorityOwner},
		"an admin of the company, for its own":    {SurfaceOwn, calls("carol", in("acme", identity.RoleMember)), acmes, identity.NonHumanIdentityAuthorityTenantAdmin},
		"the same from inside another company":    {SurfaceOwn, calls("carol", in("beta", identity.RoleMember)), acmes, identity.NonHumanIdentityAuthorityNone},
		"the same from inside no company":         {SurfaceOwn, calls("carol", member), acmes, identity.NonHumanIdentityAuthorityNone},
		"an admin of a company, for a person's":   {SurfaceOwn, calls("carol", in("acme", identity.RoleMember)), alices, identity.NonHumanIdentityAuthorityNone},
		"an admin of the project":                 {SurfaceOwn, calls("dana", admin), alices, identity.NonHumanIdentityAuthorityProjectAdmin},
		"an owner of the project":                 {SurfaceOwn, calls("dana", identity.Claims{Role: identity.RoleOwner}), alices, identity.NonHumanIdentityAuthorityProjectAdmin},
		"an admin of the project, for a company's own": {
			SurfaceOwn, calls("dana", admin), acmes, identity.NonHumanIdentityAuthorityNone,
		},
		"an admin of the project inside another company, for a company's own": {
			SurfaceOwn, calls("dana", in("beta", identity.RoleAdmin)), acmes, identity.NonHumanIdentityAuthorityNone,
		},
		"a member, for somebody else's":         {SurfaceOwn, calls("bob", member), alices, identity.NonHumanIdentityAuthorityNone},
		"somebody who owned it a moment ago":    {SurfaceOwn, calls("alice", member), given, identity.NonHumanIdentityAuthorityNone},
		"the console":                           {SurfaceProject, calls("dana", identity.Claims{}), alices, identity.NonHumanIdentityAuthorityProjectAdmin},
		"the console, for a company's own":      {SurfaceProject, calls("dana", identity.Claims{}), acmes, identity.NonHumanIdentityAuthorityProjectAdmin},
		"an operator":                           {SurfaceOperator, calls("olga", identity.Claims{}), alices, identity.NonHumanIdentityAuthorityOperator},
		"the server's own secret":               {SurfaceOperator, identity.Caller{Credential: "server"}, acmes, identity.NonHumanIdentityAuthorityOperator},
		"nobody":                                {SurfaceOwn, identity.Caller{}, alices, identity.NonHumanIdentityAuthorityNone},
		"nobody, for a company's own":           {SurfaceOwn, identity.Caller{}, acmes, identity.NonHumanIdentityAuthorityNone},
		"a credential that says it is an admin": {SurfaceOwn, calls("", admin), alices, identity.NonHumanIdentityAuthorityNone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want.String(), authority(test.surface, test.caller, test.who).String())
		})
	}
}

func TestUnknown(t *testing.T) {
	t.Parallel()
	missing := identity.Refuse(connect.CodeNotFound, refusal.NamedIdentityUnknown, "non-human identity not found")

	// What the gate answers for an id that is somebody else's.
	assert.Equal(t, identity.Refuse(connect.CodePermissionDenied, refusal.NamedIdentityUnknown,
		"caller may not manage this non-human identity"), unknown(SurfaceOwn))
	assert.Equal(t, missing, unknown(SurfaceProject))
	assert.Equal(t, missing, unknown(SurfaceOperator))
}

func TestAllowed(t *testing.T) {
	t.Parallel()
	surfaces := map[string]Surface{"own": SurfaceOwn, "the console": SurfaceProject, "operators": SurfaceOperator}
	alices := store.NonHumanAccount{ID: "reports", OwnerUserID: "alice"}
	acmes := store.NonHumanAccount{ID: "helper", OwnerTenantID: "acme"}
	everything := Policy{On: true, OwnerActions: identitiesWords(identitiesActions...)}

	t.Run("switched off", func(t *testing.T) {
		t.Parallel()
		off := everything
		off.On = false
		for _, surface := range surfaces {
			for _, action := range identitiesActions {
				for _, who := range []store.NonHumanAccount{{}, alices, acmes} {
					makingRefused(t, allowed(off, surface, action, who), connect.CodeFailedPrecondition, refusal.NonHumanOff)
				}
			}
		}
	})

	t.Run("the console, with a word on its list and without it", func(t *testing.T) {
		t.Parallel()
		for _, action := range identitiesActions {
			with := Policy{On: true, OwnerActions: identitiesWords(action)}
			without := Policy{On: true, OwnerActions: slices.DeleteFunc(identitiesWords(identitiesActions...),
				func(word string) bool { return word == string(action) })}
			for _, who := range []store.NonHumanAccount{{}, alices} {
				require.NoError(t, allowed(with, SurfaceProject, action, who), action)
				require.NoError(t, allowed(without, SurfaceOwn, action, who), "the list is about the console: %s", action)
				require.NoError(t, allowed(without, SurfaceOperator, action, who), "the list is about the console: %s", action)
				if err := allowed(without, SurfaceProject, action, who); action == ActionRead {
					require.NoError(t, err, "the console may always read")
				} else {
					makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanConsoleOff)
				}
			}
		}
	})

	t.Run("reading with an empty list", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, allowed(Policy{On: true}, SurfaceProject, ActionRead, alices))
		require.NoError(t, allowed(Policy{On: true}, SurfaceProject, ActionRead, acmes))
	})

	t.Run("a person's", func(t *testing.T) {
		t.Parallel()
		for name, surface := range surfaces {
			for _, action := range identitiesActions {
				require.NoError(t, allowed(everything, surface, action, alices), "%s: %s", name, action)
			}
		}
	})

	t.Run("a company's own", func(t *testing.T) {
		t.Parallel()
		staffs := []Action{ActionRead, ActionDeactivate, ActionReactivate, ActionRevokeKey, ActionRevokeSessions, ActionSuspendAll}
		neverIts := []Action{ActionTransfer, ActionAnswerOffer}
		for name, surface := range surfaces {
			for _, action := range identitiesActions {
				may := slices.Contains(staffs, action)
				if surface == SurfaceOwn {
					may = !slices.Contains(neverIts, action)
				}
				err := allowed(everything, surface, action, acmes)
				if may {
					require.NoError(t, err, "%s: %s", name, action)
					continue
				}
				makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
			}
		}
	})
}

func TestEffectiveRole(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		role       string
		adminRoles bool
		want       string
	}{
		"a member":                          {identity.RoleMember, true, identity.RoleMember},
		"a member, and no admins":           {identity.RoleMember, false, identity.RoleMember},
		"an admin":                          {identity.RoleAdmin, true, identity.RoleAdmin},
		"an admin, and no admins":           {identity.RoleAdmin, false, identity.RoleMember},
		"an owner is an admin":              {identity.RoleOwner, true, identity.RoleAdmin},
		"an owner, and no admins":           {identity.RoleOwner, false, identity.RoleMember},
		"a guest is no member for it":       {identity.RoleGuest, false, identity.RoleGuest},
		"a guest where there may be admins": {identity.RoleGuest, true, identity.RoleGuest},
		"none":                              {"", false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, effectiveRole(test.role, test.adminRoles))
		})
	}
}

func TestMayOwn(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change func(*store.NonHumanAccount)
		want   bool
	}{
		"a person": {func(*store.NonHumanAccount) {}, true},
		"with a status from before there was one": {func(a *store.NonHumanAccount) { a.Status = "" }, true},
		"anonymous":                             {func(a *store.NonHumanAccount) { a.IsAnonymous = true }, false},
		"merged into another":                   {func(a *store.NonHumanAccount) { a.MergedInto = "bob" }, false},
		"deactivated":                           {func(a *store.NonHumanAccount) { a.Status = identity.StatusDeactivated }, false},
		"waiting to be deleted":                 {func(a *store.NonHumanAccount) { a.Status = identity.StatusPendingDeletion }, false},
		"a child without consent":               {func(a *store.NonHumanAccount) { a.Status = identity.StatusPendingParentalConsent }, false},
		"made by a company and suspended there": {func(a *store.NonHumanAccount) { a.AtHome = false }, false},
		"a guest of the project":                {func(a *store.NonHumanAccount) { a.Role = identity.RoleGuest }, false},
		"a non-human identity":                  {func(a *store.NonHumanAccount) { a.Kind = identity.UserKindNonHuman }, false},
		"one that is not there":                 {func(a *store.NonHumanAccount) { *a = store.NonHumanAccount{} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			person := store.NonHumanAccount{
				ID: "alice", Kind: identity.UserKindHuman, Role: identity.RoleMember, Status: identity.StatusActive, AtHome: true,
			}
			test.change(&person)
			assert.Equal(t, test.want, mayOwn(&person))
		})
	}
	assert.False(t, mayOwn(nil), "none")
}

func TestDescribed(t *testing.T) {
	t.Parallel()
	reports := store.NonHumanAccount{
		ID: "reports", Role: identity.RoleAdmin, OwnerUserID: "alice", AllowedNetworks: json.RawMessage(`["192.0.2.0/24", "2001:db8::/32"]`),
	}
	helper := store.NonHumanAccount{ID: "helper", Role: identity.RoleMember, OwnerTenantID: "acme", AllowedNetworks: json.RawMessage(`[]`)}

	two, err := described(Policy{AdminRoles: true}, []store.NonHumanAccount{reports, helper})
	require.NoError(t, err)
	require.Len(t, two, 2)
	assert.Equal(t, Identity{
		NonHumanAccount: reports, EffectiveRole: identity.RoleAdmin, Networks: []string{"192.0.2.0/24", "2001:db8::/32"},
	}, two[0])
	assert.Equal(t, helper, two[1].NonHumanAccount)
	assert.Equal(t, identity.RoleMember, two[1].EffectiveRole)
	assert.Empty(t, two[1].Networks)

	none, err := described(Policy{}, nil)
	require.NoError(t, err)
	assert.Empty(t, none)

	lowered, err := described(Policy{}, []store.NonHumanAccount{reports})
	require.NoError(t, err)
	assert.Equal(t, identity.RoleMember, lowered[0].EffectiveRole, "the project lets no identity be an admin")
	assert.Equal(t, identity.RoleAdmin, lowered[0].Role, "what is stored is shown as it is")

	broken := helper
	broken.AllowedNetworks = json.RawMessage(`{"192.0.2.0/24": true}`)
	found, err := described(Policy{}, []store.NonHumanAccount{reports, broken})
	require.ErrorContains(t, err, "helper", "it says which")
	assert.Nil(t, found, "an answer without them would say that it may call from anywhere")
}

func TestNetworksOf(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		kept  string
		want  []string
		fails bool
	}{
		"nothing kept":      {kept: ""},
		"null":              {kept: "null"},
		"none":              {kept: "[]"},
		"two":               {kept: `["192.0.2.0/24", "2001:db8::/32"]`, want: []string{"192.0.2.0/24", "2001:db8::/32"}},
		"not JSON":          {kept: `["192.0.2.0/24"`, fails: true},
		"a list of numbers": {kept: `[1, 2]`, fails: true},
		"one text":          {kept: `"192.0.2.0/24"`, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			networks, err := networksOf(json.RawMessage(test.kept))
			if test.fails {
				require.Error(t, err)
				assert.Nil(t, networks)
				return
			}
			require.NoError(t, err)
			assert.Len(t, networks, len(test.want))
			for i, network := range networks {
				assert.Equal(t, test.want[i], network)
			}
		})
	}
}
