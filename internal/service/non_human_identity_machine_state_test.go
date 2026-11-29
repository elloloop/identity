package service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func machineGrantFixture() (*NonHumanIdentityMachine, NonHumanIdentityOAuthAuthority, *NonHumanIdentityAuthorization) {
	_, authority, _ := nonHumanIdentityOAuthFixture()
	authority.Client.Registration.GrantTypes = append(authority.Client.Registration.GrantTypes, OAuthGrantNonHumanIdentityMachine)
	authority.Client.Registration.Resources[0].Product = "files"
	machine := &NonHumanIdentityMachine{ID: "machine", OwnerID: authority.Owner.ID, ClientID: authority.Client.ID, ClientRevision: 1, Resource: "https://files.example.test", Product: "files", Scopes: []string{"files:read"}, DisplayName: "Example desktop", PublicKey: oauthHash("credential"), RegistrationSID: authority.HumanSession.SID, AllNonHumanIdentities: true, CreatedAtMs: 1000, Revision: 1}
	authority.Machine = machine
	grant := &NonHumanIdentityAuthorization{ID: "grant", MachineID: machine.ID, MachinePublicKey: oauthHash("non-human-identity-key"), ClientID: machine.ClientID, ClientRevision: 1, Resource: machine.Resource, Product: machine.Product, Scopes: []string{"files:read"}, CreatedAtMs: 2000, ConsentAtMs: 2000, Revision: 1, Decision: NonHumanIdentityAuthorizationApproved, OwnerID: machine.OwnerID, NonHumanIdentityID: authority.NonHumanIdentity.ID, SessionID: "non-human-identity-session"}
	return machine, authority, grant
}

func TestMachineAuthoritySurvivesHumanSessionLossButNeverOwnerOrNonHumanIdentityLoss(t *testing.T) {
	machine, authority, grant := machineGrantFixture()
	require.NoError(t, ValidateNonHumanIdentityMachine(machine))
	require.True(t, authority.ValidMachineRegistration(machine))
	authority.HumanSession = nil
	require.True(t, authority.ValidMachine(machine))
	require.True(t, authority.Valid(grant))
	require.False(t, authority.ValidMachineRegistration(machine))
	require.NoError(t, ValidateMachineDelegation(machine, authority, grant, machine.PublicKey, authority.Fingerprint()))
	next, err := ApplyNonHumanIdentityOAuthMutation(grant, authority, nil, NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthValidate, AtMs: 9999999999999, AuthorityFingerprint: authority.Fingerprint()})
	require.NoError(t, err)
	require.Equal(t, grant, next)
	for name, change := range map[string]func(*NonHumanIdentityOAuthAuthority){
		"transfer":                func(a *NonHumanIdentityOAuthAuthority) { a.NonHumanIdentity.OwnerUserID = "other" },
		"non-human identity paused":            func(a *NonHumanIdentityOAuthAuthority) { a.NonHumanIdentity.Status = "inactive" },
		"human suspended":         func(a *NonHumanIdentityOAuthAuthority) { a.Owner.Status = "inactive" },
		"human replaced by non-human identity": func(a *NonHumanIdentityOAuthAuthority) { a.Owner.Kind = UserKindNonHuman },
		"client revision":         func(a *NonHumanIdentityOAuthAuthority) { a.Client.Revision++ },
		"machine revoked":         func(a *NonHumanIdentityOAuthAuthority) { a.Machine.RevokedAtMs = 3000 },
		"non-human identity excluded":          func(a *NonHumanIdentityOAuthAuthority) { a.Machine.ExcludedNonHumanIdentityIDs = []string{grant.NonHumanIdentityID} },
		"scope widened":           func(a *NonHumanIdentityOAuthAuthority) { a.Machine.Scopes = append(a.Machine.Scopes, "files:write") },
	} {
		t.Run(name, func(t *testing.T) { _, a, g := machineGrantFixture(); change(&a); require.False(t, a.Valid(g)) })
	}
}

func TestMachineSelectionRevisionAndRevocation(t *testing.T) {
	machine, _, _ := machineGrantFixture()
	require.True(t, machine.Allows("future-non-human-identity"))
	selected, err := ApplyNonHumanIdentityMachineMutation(machine, NonHumanIdentityMachineMutation{Operation: NonHumanIdentityMachineSelect, OwnerID: machine.OwnerID, AtMs: 2000, ExpectedRevision: 1, AllNonHumanIdentities: false, NonHumanIdentityIDs: []string{"agent"}})
	require.NoError(t, err)
	require.True(t, selected.Allows("agent"))
	require.False(t, selected.Allows("future-non-human-identity"))
	require.True(t, machine.Allows("future-non-human-identity"))
	_, err = ApplyNonHumanIdentityMachineMutation(selected, NonHumanIdentityMachineMutation{Operation: NonHumanIdentityMachineSelect, OwnerID: machine.OwnerID, AtMs: 2001, ExpectedRevision: 1, AllNonHumanIdentities: true})
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthRevision)
	_, err = ApplyNonHumanIdentityMachineMutation(selected, NonHumanIdentityMachineMutation{Operation: NonHumanIdentityMachineRevoke, OwnerID: "other", AtMs: 2001})
	require.ErrorIs(t, err, ErrPermissionDenied)
	revoked, err := ApplyNonHumanIdentityMachineMutation(selected, NonHumanIdentityMachineMutation{Operation: NonHumanIdentityMachineRevoke, OwnerID: machine.OwnerID, AtMs: 2001})
	require.NoError(t, err)
	require.False(t, revoked.Allows("agent"))
	_, err = ApplyNonHumanIdentityMachineMutation(revoked, NonHumanIdentityMachineMutation{Operation: NonHumanIdentityMachineSelect, OwnerID: machine.OwnerID, AtMs: 2002, ExpectedRevision: revoked.Revision, AllNonHumanIdentities: true})
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
	again, err := ApplyNonHumanIdentityMachineMutation(revoked, NonHumanIdentityMachineMutation{Operation: NonHumanIdentityMachineRevoke, OwnerID: machine.OwnerID, AtMs: 2003})
	require.NoError(t, err)
	require.Equal(t, revoked, again)
}

func TestMachineInputAndCredentialBounds(t *testing.T) {
	for _, selection := range []struct {
		all           bool
		ids, excluded []string
	}{
		{true, []string{"agent"}, nil}, {false, []string{"agent", "agent"}, nil}, {false, []string{"agent"}, []string{"agent"}}, {true, nil, []string{"bad/id"}}, {false, make([]string, MaxNonHumanIdentityMachineSelection+1), nil},
	} {
		require.False(t, validMachineSelection(selection.all, selection.ids, selection.excluded))
	}
	require.True(t, validMachinePublicKey(strings.Repeat("a", 64)))
	for _, bad := range []string{"", strings.Repeat("A", 64), strings.Repeat("x", 64), strings.Repeat("a", 63), strings.Repeat("a", 65)} {
		require.False(t, validMachinePublicKey(bad))
	}
	machine, _, _ := machineGrantFixture()
	clone := machine.Clone()
	clone.Scopes[0] = "changed"
	require.Equal(t, "files:read", machine.Scopes[0])
	changed := machine.Clone()
	changed.RegistrationSID = "fresh-human-session"
	changed.CreatedAtMs++
	require.True(t, SameNonHumanIdentityMachineRegistration(machine, changed))
	changed.PublicKey = oauthHash("different")
	require.False(t, SameNonHumanIdentityMachineRegistration(machine, changed))
	changed = machine.Clone()
	changed.PublicKey = strings.Repeat("A", 64)
	require.ErrorIs(t, ValidateNonHumanIdentityMachine(changed), ErrInvalidArgument)
	require.False(t, SameNonHumanIdentityMachineRegistration(nil, machine))
}

func TestMachineExchangeCannotUseBrowserCodeOrRefreshPaths(t *testing.T) {
	_, authority, grant := machineGrantFixture()
	for _, operation := range []string{NonHumanIdentityOAuthRedeem, NonHumanIdentityOAuthRotate} {
		_, err := ApplyNonHumanIdentityOAuthMutation(grant, authority, nil, NonHumanIdentityOAuthMutation{Operation: operation, AtMs: 3000, AuthorityFingerprint: authority.Fingerprint()})
		require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
	}
}
