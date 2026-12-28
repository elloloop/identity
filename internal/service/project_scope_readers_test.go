package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
)

const (
	scopeHostProject = "project-main"
	scopeIssuer      = "https://id.example.com"
)

func scopeReaderConfig() *config.Config {
	cfg := testConfig()
	cfg.DefaultProjectID, cfg.JWTIssuer, cfg.PasskeyRPID = scopeHostProject, scopeIssuer, "example.com"
	return cfg
}

func scopeEmail(address string) identity.Name {
	return identity.Name{Kind: identity.KindEmail, Value: address, Address: address, Domain: emailDomain(address)}
}

func scopeAccess(t *testing.T, a ProjectAccessConfig) ProjectAccessConfig {
	t.Helper()
	kept, err := NewProjectAccessConfig(a)
	require.NoError(t, err)
	return kept
}

func TestScopeOrigin(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		scope   ProjectScope
		address string
		own     bool
	}{
		"a primary domain": {ProjectScope{ProjectID: "project-acme", PrimaryAuthDomain: "login.acme.example"}, "https://login.acme.example", true},
		"one that is not the primary": {
			ProjectScope{ProjectID: "project-acme", AuthDomains: []string{"login.acme.example"}}, "", false,
		},
		"none":                              {ProjectScope{ProjectID: "project-acme"}, "", false},
		"the server's own project":          {ProjectScope{ProjectID: scopeHostProject}, scopeIssuer, false},
		"the server's own, with one it has": {ProjectScope{ProjectID: scopeHostProject, PrimaryAuthDomain: "login.example.com"}, "https://login.example.com", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			address, own := tc.scope.Origin(scopeReaderConfig())
			assert.Equal(t, tc.address, address)
			assert.Equal(t, tc.own, own)
		})
	}
}

func TestScopePasskeyFault(t *testing.T) {
	t.Parallel()
	own := ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://login.acme.example"}
	verified := []string{"login.acme.example"}
	for name, tc := range map[string]struct {
		scope ProjectScope
		says  string
	}{
		"none":                     {ProjectScope{Passkey: ProjectPasskeyConfig{Source: IntegrationSourceNone}}, ""},
		"the server's":             {ProjectScope{Passkey: ProjectPasskeyConfig{Source: IntegrationSourceHostDefault}}, ""},
		"its own":                  {ProjectScope{Passkey: own, AuthDomains: verified}, ""},
		"no block":                 {ProjectScope{AuthDomains: verified}, "passkey.rp_id and passkey.origin must both be set"},
		"half a block":             {ProjectScope{Passkey: ProjectPasskeyConfig{RPID: "acme.example"}, AuthDomains: verified}, "must both be set"},
		"on somebody else's name":  {ProjectScope{Passkey: own, AuthDomains: []string{"login.beta.example"}}, "one of the project's verified auth domains"},
		"on the server's own name": {ProjectScope{Passkey: ProjectPasskeyConfig{RPID: "example.com", Origin: "https://a.example.com"}, AuthDomains: []string{"a.example.com"}}, "the host's relying party"},
		"an origin outside it": {
			ProjectScope{Passkey: ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://login.beta.example"}, AuthDomains: verified},
			"must be on passkey.rp_id",
		},
		"another project verified a name on it": {ProjectScope{Passkey: own, AuthDomains: verified, PasskeyRPIDShared: true}, "another project"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fault := tc.scope.PasskeyFault(scopeReaderConfig())
			if tc.says == "" {
				assert.Empty(t, fault)
				return
			}
			assert.Contains(t, fault, tc.says)
		})
	}
}

func TestScopeRefusesSignIn(t *testing.T) {
	t.Parallel()
	listed := scopeAccess(t, ProjectAccessConfig{Mode: AccessModeAllowlist, AllowedEmails: []string{"alice@acme.example.com"}, AllowedDomains: []string{"staff.example.com"}})
	blocking := scopeAccess(t, ProjectAccessConfig{
		Mode: AccessModeOpen, BlockPublicEmailDomains: true, BlockedDomains: []string{"beta.example.com"}, ExemptEmails: []string{"erin@beta.example.com"},
	})
	username := identity.Name{Kind: identity.KindUsername, Value: "alice"}
	digest := func(domain string) identity.Name {
		return identity.Name{Kind: identity.KindEmail, Value: "5d41402a", Domain: domain, KeyVersion: 1}
	}
	for name, tc := range map[string]struct {
		access ProjectAccessConfig
		name   identity.Name
		want   error
	}{
		"open":                                    {ProjectAccessConfig{Mode: AccessModeOpen}, scopeEmail("bob@beta.example.com"), nil},
		"invite":                                  {ProjectAccessConfig{Mode: AccessModeInvite}, scopeEmail("bob@beta.example.com"), nil},
		"closed":                                  {ProjectAccessConfig{Mode: AccessModeClosed}, scopeEmail("bob@beta.example.com"), ErrAccessNotAllowed},
		"unset":                                   {ProjectAccessConfig{}, scopeEmail("bob@beta.example.com"), ErrAccessNotAllowed},
		"on the list":                             {listed, scopeEmail("alice@acme.example.com"), nil},
		"on the list, written another way":        {listed, scopeEmail("Alice+news@ACME.example.com"), nil},
		"on a listed domain":                      {listed, scopeEmail("carol@staff.example.com"), nil},
		"off the list":                            {listed, scopeEmail("bob@acme.example.com"), ErrAccessNotAllowed},
		"a username, open":                        {ProjectAccessConfig{Mode: AccessModeOpen}, username, nil},
		"a username, invite":                      {ProjectAccessConfig{Mode: AccessModeInvite}, username, nil},
		"a username, listed":                      {listed, username, ErrAccessNotAllowed},
		"a username, closed":                      {ProjectAccessConfig{Mode: AccessModeClosed}, username, ErrAccessNotAllowed},
		"a username where domains are blocked":    {blocking, username, nil},
		"a blocked domain":                        {blocking, scopeEmail("bob@beta.example.com"), ErrAccessNotAllowed},
		"an exempt address on it":                 {blocking, scopeEmail("erin@beta.example.com"), nil},
		"a public domain":                         {blocking, scopeEmail("frank@gmail.com"), ErrAccessNotAllowed},
		"a provider's address on it":              {blocking, identity.Name{Kind: identity.KindProvider, Source: "google", Value: "1001", Address: "bob@beta.example.com"}, ErrAccessNotAllowed},
		"only a digest, on a blocked domain":      {blocking, digest("beta.example.com"), ErrAccessNotAllowed},
		"only a digest, on any other":             {blocking, digest("acme.example.com"), nil},
		"only a digest, on a listed domain":       {listed, digest("staff.example.com"), nil},
		"only a digest, of an address on no list": {listed, digest("acme.example.com"), ErrAccessNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scope := &ProjectScope{ProjectID: "project-acme", Access: tc.access}
			err := scope.RefusesSignIn(scopeReaderConfig(), tc.name)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.want)
		})
	}
}

func TestScopeRefusesSignUp(t *testing.T) {
	t.Parallel()
	open := ProjectAccessConfig{Mode: AccessModeOpen}
	invite := ProjectAccessConfig{Mode: AccessModeInvite}
	listed := scopeAccess(t, ProjectAccessConfig{Mode: AccessModeAllowlist, AllowedEmails: []string{"alice@acme.example.com"}})
	blocking := func(mode string) ProjectAccessConfig {
		return scopeAccess(t, ProjectAccessConfig{Mode: mode, BlockedDomains: []string{"beta.example.com"}})
	}
	accounts := func(email, username string) ProjectAccountsConfig {
		return ProjectAccountsConfig{EmailSignup: email, UsernameSignup: username}
	}
	alice, bob := scopeEmail("alice@acme.example.com"), scopeEmail("bob@beta.example.com")
	username := identity.Name{Kind: identity.KindUsername, Value: "alice"}
	phone := identity.Name{Kind: identity.KindPhone, Value: "+15550100"}
	for name, tc := range map[string]struct {
		access         ProjectAccessConfig
		accounts       ProjectAccountsConfig
		name           identity.Name
		alone, invited error
	}{
		"open":                                {access: open, name: bob},
		"open, a number":                      {access: open, name: phone},
		"on the list":                         {access: listed, name: alice},
		"off the list":                        {access: listed, name: bob, alone: ErrAccessNotAllowed, invited: ErrAccessNotAllowed},
		"invite":                              {access: invite, name: bob, alone: ErrSignupByInvitationOnly},
		"closed":                              {access: ProjectAccessConfig{Mode: AccessModeClosed}, name: bob, alone: ErrAccessNotAllowed, invited: ErrAccessNotAllowed},
		"unset":                               {name: bob, alone: ErrAccessNotAllowed, invited: ErrAccessNotAllowed},
		"by admins":                           {access: open, accounts: accounts(SignupAdmin, ""), name: bob, alone: ErrSignupByInvitationOnly},
		"by admins, a number":                 {access: open, accounts: accounts(SignupAdmin, ""), name: phone, alone: ErrSignupByInvitationOnly},
		"by admins, off the list":             {access: listed, accounts: accounts(SignupAdmin, ""), name: bob, alone: ErrAccessNotAllowed, invited: ErrAccessNotAllowed},
		"off":                                 {access: open, accounts: accounts(SignupOff, SignupSelf), name: bob, alone: ErrAccountKindOff, invited: ErrAccountKindOff},
		"off, invite":                         {access: invite, accounts: accounts(SignupOff, SignupSelf), name: bob, alone: ErrSignupByInvitationOnly, invited: ErrAccountKindOff},
		"a blocked domain":                    {access: blocking(AccessModeOpen), name: bob, alone: ErrAccessNotAllowed, invited: ErrAccessNotAllowed},
		"a blocked domain, invite":            {access: blocking(AccessModeInvite), name: bob, alone: ErrAccessNotAllowed, invited: ErrAccessNotAllowed},
		"another domain":                      {access: blocking(AccessModeOpen), name: alice},
		"a username":                          {access: open, accounts: accounts("", SignupSelf), name: username},
		"a username, emails off":              {access: open, accounts: accounts(SignupOff, SignupSelf), name: username},
		"a username, invite":                  {access: invite, accounts: accounts("", SignupSelf), name: username, alone: ErrSignupByInvitationOnly},
		"a username, listed":                  {access: listed, accounts: accounts("", SignupSelf), name: username, alone: ErrAccessNotAllowed, invited: ErrAccessNotAllowed},
		"a username, by admins":               {access: open, accounts: accounts("", SignupAdmin), name: username, alone: ErrSignupByInvitationOnly},
		"a username, there are none":          {access: open, name: username, alone: ErrAccountKindOff, invited: ErrAccountKindOff},
		"a username, with domains kept out":   {access: blocking(AccessModeOpen), accounts: accounts("", SignupSelf), name: username, alone: ErrAccessNotAllowed},
		"a username, closed, made for nobody": {access: ProjectAccessConfig{Mode: AccessModeClosed}, accounts: accounts("", SignupSelf), name: username, alone: ErrAccessNotAllowed, invited: ErrAccessNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scope := &ProjectScope{ProjectID: "project-acme", Access: tc.access, Accounts: tc.accounts}
			for invited, want := range map[bool]error{false: tc.alone, true: tc.invited} {
				err := scope.RefusesSignUp(scopeReaderConfig(), tc.name, invited)
				if want == nil {
					require.NoError(t, err, "invited: %t", invited)
					continue
				}
				require.ErrorIs(t, err, want, "invited: %t", invited)
			}
		})
	}
}

func TestScopeAdmits(t *testing.T) {
	t.Parallel()
	t.Run("invitations", func(t *testing.T) {
		t.Parallel()
		on := ProjectAccessConfig{Mode: AccessModeInvite, AdmitTenantInvitations: true}
		assert.True(t, (&ProjectScope{Access: on}).AdmitsTenantInvitations())
		assert.False(t, (&ProjectScope{Access: ProjectAccessConfig{Mode: AccessModeInvite}}).AdmitsTenantInvitations())
		assert.False(t, (&ProjectScope{Access: ProjectAccessConfig{Mode: AccessModeOpen, AdmitTenantInvitations: true}}).AdmitsTenantInvitations())
		for _, mode := range []string{SignupAdmin, SignupOff} {
			assert.False(t, (&ProjectScope{Access: on, Accounts: ProjectAccountsConfig{EmailSignup: mode}}).AdmitsTenantInvitations(), mode)
		}
	})
	t.Run("the people of a domain", func(t *testing.T) {
		t.Parallel()
		on := ProjectAccessConfig{Mode: AccessModeInvite, AdmitDomainJoin: true}
		assert.True(t, (&ProjectScope{Access: on}).AdmitsDomainJoin())
		assert.False(t, (&ProjectScope{Access: ProjectAccessConfig{Mode: AccessModeInvite, AdmitTenantInvitations: true}}).AdmitsDomainJoin())
		assert.False(t, (&ProjectScope{Access: ProjectAccessConfig{Mode: AccessModeOpen, AdmitDomainJoin: true}}).AdmitsDomainJoin())
		for _, mode := range []string{SignupAdmin, SignupOff} {
			assert.False(t, (&ProjectScope{Access: on, Accounts: ProjectAccountsConfig{EmailSignup: mode}}).AdmitsDomainJoin(), mode)
		}
	})
	t.Run("made accounts", func(t *testing.T) {
		t.Parallel()
		on, off := scopeReaderConfig(), scopeReaderConfig()
		on.ManagedAccountsEnabled, off.ManagedAccountsEnabled = true, false
		first := ProjectAccessConfig{AdmitManagedAccounts: true}
		both := ProjectAccessConfig{AdmitManagedAccounts: true, AdmitManagedAccountsSelfService: true}
		for name, tc := range map[string]struct {
			cfg       *config.Config
			access    ProjectAccessConfig
			createdBy string
			want      bool
		}{
			"a company the staff made":                  {on, first, "", true},
			"one its owner made":                        {on, first, "user-alice", false},
			"one its owner made, with the second":       {on, both, "user-alice", true},
			"the second switch alone":                   {on, ProjectAccessConfig{AdmitManagedAccountsSelfService: true}, "user-alice", false},
			"off in the project":                        {on, ProjectAccessConfig{}, "", false},
			"off on the server":                         {off, both, "", false},
			"a server that was given no configuration.": {nil, both, "", false},
		} {
			scope := &ProjectScope{Access: tc.access}
			assert.Equal(t, tc.want, scope.AdmitsManagedAccounts(tc.cfg, tc.createdBy), name)
			assert.True(t, scope.AdmitsDirectoryAccounts(tc.cfg, tc.createdBy), "by its directory: %s", name)
			scope.Access.Mode = AccessModeInvite
			assert.Equal(t, tc.want, scope.AdmitsDirectoryAccounts(tc.cfg, tc.createdBy), "by its directory, by invitation only: %s", name)
		}
	})
	t.Run("own usernames", func(t *testing.T) {
		t.Parallel()
		for mode, want := range map[string]bool{SignupSelf: true, SignupAdmin: false, SignupOff: false, "": false} {
			assert.Equal(t, want, ProjectAccountsConfig{UsernameSignup: mode}.OwnUsernames(), mode)
		}
	})
}

func TestScopeRequiresIdentityCheck(t *testing.T) {
	t.Parallel()
	cfg := scopeReaderConfig()
	cfg.IDVRequired = true
	for name, tc := range map[string]struct {
		projectID string
		idv       ProjectIDVConfig
		want      bool
	}{
		"its own":                   {"project-acme", ProjectIDVConfig{Required: true}, true},
		"the server's":              {"project-acme", ProjectIDVConfig{RequiredSource: IntegrationSourceHostDefault}, true},
		"none":                      {"project-acme", ProjectIDVConfig{RequiredSource: IntegrationSourceNone}, false},
		"nothing set":               {"project-acme", ProjectIDVConfig{}, false},
		"the server's, by its own":  {scopeHostProject, ProjectIDVConfig{}, true},
		"its own beside the server": {"project-acme", ProjectIDVConfig{RequiredSource: IntegrationSourceProject}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scope := &ProjectScope{ProjectID: tc.projectID, IDV: tc.idv}
			assert.Equal(t, tc.want, scope.RequiresIdentityCheck(cfg))
		})
	}
}

func TestPolicyCooldowns(t *testing.T) {
	t.Parallel()
	cfg := scopeReaderConfig()
	cfg.EmailSendCooldownSeconds, cfg.PhoneCodeCooldownSeconds = 45, 50
	own := &ProjectScope{ProjectID: "project-acme", Cooldowns: ProjectCooldownsConfig{EmailSendSeconds: 90, PhoneCodeSeconds: 120}}
	assert.Equal(t, 90*time.Second, own.AuthPolicy(cfg).EmailSendCooldown())
	assert.Equal(t, 2*time.Minute, own.AuthPolicy(cfg).PhoneCodeCooldown())

	server := hostPolicyScope(&ProjectScope{ProjectID: "project-acme"}).AuthPolicy(cfg)
	assert.Equal(t, 45*time.Second, server.EmailSendCooldown())
	assert.Equal(t, 50*time.Second, server.PhoneCodeCooldown())

	unset := (&ProjectScope{ProjectID: "project-acme"}).AuthPolicy(cfg)
	assert.Equal(t, config.DefaultEmailSendCooldownSeconds*time.Second, unset.EmailSendCooldown())
	assert.Equal(t, config.DefaultPhoneCodeCooldownSeconds*time.Second, unset.PhoneCodeCooldown())
}
