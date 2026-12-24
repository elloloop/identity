package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/audit"
)

// annSetup is an operator's request for t-2's first owner.
func annSetup() ManagedAccountRequest {
	return ManagedAccountRequest{
		TenantID: "t-2", Username: "Ann", Domain: "West.example", DisplayName: "Ann Lee",
		DeliveryEmail: "ann@home.example", Role: RoleOwner,
	}
}

// govern gives t-2 an owner who can sign in, as its first one completing a
// set-up link does.
func (f *tenantOperatorFixture) govern(t *testing.T) {
	t.Helper()
	_, err := f.members.UpsertMembership(context.Background(), &TenantMembership{
		ProjectID: "proj", TenantID: "t-2", UserID: "aide",
		Source: MembershipSourceAdded, Role: RoleOwner, Status: MembershipStatusActive,
	})
	require.NoError(t, err)
}

// A registration answers the record to publish, is audited as the
// operator's, and repeated is the same registration: nothing more is
// counted, written or recorded.
func TestAdminRegisterTenantDomain_RegistersOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTenantOperatorFixture(t, testAdminSecret)
	key := asTenantOperator(f.key.RawKey)

	got, err := f.svc.AdminRegisterTenantDomain(ctx, key, " proj ", " t-2 ", " North.Example. ", testOperatorIP, testOperatorUA)
	require.NoError(t, err)
	assert.Equal(t, "north.example", got.Domain.Domain)
	assert.Equal(t, DomainStatusPending, got.Domain.Status)
	assert.Equal(t, DomainVerificationDNSTXT, got.Domain.VerificationMethod)
	wantName, wantValue := dnsTXTChallenge("proj", "t-2", "north.example")
	assert.Equal(t, wantName, got.TXTName)
	assert.Equal(t, wantValue, got.TXTValue)

	again, err := f.svc.AdminRegisterTenantDomain(ctx, key, "proj", "t-2", "NORTH.example", testOperatorIP, testOperatorUA)
	require.NoError(t, err)
	assert.Equal(t, got, again)
	assert.Len(t, f.domains.byID, 2, "west.example and one north.example")
	assert.Len(t, f.domains.attempts, 1)
	records := f.records.byEvent(string(audit.EventTenantDomainRegistered))
	require.Len(t, records, 1)
	assert.Equal(t, projectAuditEntry{
		project: "proj", event: string(audit.EventTenantDomainRegistered), actor: f.actor(),
		client:  [2]string{testOperatorIP, testOperatorUA},
		details: map[string]any{"project_id": "proj", "tenant_id": "t-2", "domain_id": got.Domain.ID, "domain": "north.example"},
	}, records[0])
}

// A domain another tenant has verified is refused by name; one another
// tenant only registered is not, since nobody has proved it.
func TestAdminRegisterTenantDomain_AnotherTenantsDomain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTenantOperatorFixture(t, testAdminSecret)
	other := &Domain{ID: "dom-other", ProjectID: "proj", TenantID: "t-1", Domain: "north.example", VerificationMethod: DomainVerificationDNSTXT, Status: DomainStatusVerified}
	_, err := f.domains.CreateDomain(ctx, other)
	require.NoError(t, err)

	_, err = f.svc.AdminRegisterTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", "north.example", "", "")
	require.ErrorIs(t, err, ErrDomainVerifiedElsewhere)
	require.ErrorIs(t, err, ErrAlreadyExists)
	assert.Empty(t, f.records.byEvent(string(audit.EventTenantDomainRegistered)))

	f.domains.byID[f.domains.key("proj", "dom-other")].Status = DomainStatusPending
	_, err = f.svc.AdminRegisterTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", "north.example", "", "")
	require.NoError(t, err)
}

// Two registrations at once make one: the one that loses the insert answers
// the other's.
func TestAdminRegisterTenantDomain_ARegistrationBesideThisOne(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTenantOperatorFixture(t, testAdminSecret)
	f.domains.onCreate = func() {
		f.domains.onCreate = nil
		f.seedDomain(t, "dom-first", "north.example")
	}
	got, err := f.svc.AdminRegisterTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", "north.example", "", "")
	require.NoError(t, err)
	assert.Equal(t, "dom-first", got.Domain.ID)
	assert.Empty(t, f.records.byEvent(string(audit.EventTenantDomainRegistered)), "the other call recorded it")
}

// Verifying makes the domain verified and nobody a member, and is recorded
// as the operator's. Asked again, it answers the domain without a look-up.
func TestAdminVerifyTenantDomain_VerifiesAndMakesNobodyAMember(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTenantOperatorFixture(t, testAdminSecret)
	lookups := 0
	f.dns.onLookup = func() { lookups++ }

	got, err := f.svc.AdminVerifyTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", " "+westDomainID+" ", testOperatorIP, testOperatorUA)
	require.NoError(t, err)
	assert.Equal(t, DomainStatusVerified, got.Domain.Status)
	assert.NotZero(t, got.Domain.VerifiedAtMs)
	assert.NotEmpty(t, got.TXTValue)
	members, err := f.members.ListMembershipsForTenant(ctx, "proj", "t-2")
	require.NoError(t, err)
	assert.Empty(t, members)
	records := f.records.byEvent(string(audit.EventTenantDomainVerified))
	require.Len(t, records, 1)
	assert.Equal(t, projectAuditEntry{
		project: "proj", event: string(audit.EventTenantDomainVerified), actor: f.actor(),
		client:  [2]string{testOperatorIP, testOperatorUA},
		details: map[string]any{"project_id": "proj", "tenant_id": "t-2", "domain_id": westDomainID, "domain": "west.example"},
	}, records[0])

	again, err := f.svc.AdminVerifyTenantDomain(ctx, asAdmin(testAdminSecret), "proj", "t-2", westDomainID, "", "")
	require.NoError(t, err)
	assert.Equal(t, got, again)
	assert.Equal(t, 1, lookups)
	assert.Len(t, f.domains.attempts, 1)
	assert.Len(t, f.records.byEvent(string(audit.EventTenantDomainVerified)), 1)
}

// An unpublished record, a wrong one and a DNS failure are one refusal; the
// domain reads failed, and a later call verifies it.
func TestAdminVerifyTenantDomain_RecordNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	name, _ := dnsTXTChallenge("proj", "t-2", "west.example")
	for label, spoil := range map[string]func(f *tenantOperatorFixture){
		"unpublished": func(f *tenantOperatorFixture) { delete(f.dns.records, name) },
		"wrong":       func(f *tenantOperatorFixture) { f.dns.records[name] = []string{"something else"} },
		"DNS failure": func(f *tenantOperatorFixture) { f.dns.err = errors.New("SERVFAIL") },
	} {
		f := newTenantOperatorFixture(t, testAdminSecret)
		spoil(f)
		_, err := f.svc.AdminVerifyTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", westDomainID, "", "")
		require.ErrorIs(t, err, ErrDomainRecordNotFound, label)
		west, _ := f.domains.GetDomain(ctx, "proj", westDomainID)
		assert.Equal(t, DomainStatusFailed, west.Status, label)
		assert.Empty(t, f.records.byEvent(string(audit.EventTenantDomainVerified)), label)

		f.dns.err = nil
		f.publish("proj", "t-2", "west.example")
		got, err := f.svc.AdminVerifyTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", westDomainID, "", "")
		require.NoError(t, err, label)
		assert.Equal(t, DomainStatusVerified, got.Domain.Status, label)
	}
}

func TestAdminVerifyTenantDomain_Refusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, tc := range map[string]struct {
		domainID string
		arrange  func(f *tenantOperatorFixture)
		want     error
	}{
		"no domain id":   {domainID: " ", want: ErrInvalidArgument},
		"unknown domain": {domainID: "dom-none", want: ErrNotFound},
		"another tenant's domain": {domainID: "dom-east", want: ErrNotFound, arrange: func(f *tenantOperatorFixture) {
			_, _ = f.domains.CreateDomain(ctx, &Domain{ID: "dom-east", ProjectID: "proj", TenantID: "t-1", Domain: "east.example", VerificationMethod: DomainVerificationDNSTXT, Status: DomainStatusPending})
			f.publish("proj", "t-1", "east.example")
		}},
		"the email method": {domainID: westDomainID, want: ErrUnimplemented, arrange: func(f *tenantOperatorFixture) {
			f.domains.byID[f.domains.key("proj", westDomainID)].VerificationMethod = DomainVerificationEmail
		}},
		"verified by another tenant": {domainID: westDomainID, want: ErrDomainVerifiedElsewhere, arrange: func(f *tenantOperatorFixture) {
			f.domains.byID["rival"] = &Domain{ID: "rival", ProjectID: "proj", TenantID: "t-1", Domain: "WEST.example", Status: DomainStatusVerified}
		}},
	} {
		f := newTenantOperatorFixture(t, testAdminSecret)
		if tc.arrange != nil {
			tc.arrange(f)
		}
		_, err := f.svc.AdminVerifyTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", tc.domainID, "", "")
		require.ErrorIs(t, err, tc.want, name)
		assert.Empty(t, f.records.byEvent(string(audit.EventTenantDomainVerified)), name)
		west, _ := f.domains.GetDomain(ctx, "proj", westDomainID)
		assert.Equal(t, DomainStatusPending, west.Status, name)
	}
}

// Of two verifications at once, the one whose write changes nothing answers
// the domain verified and records nothing, even when its own look-up did not
// find the record.
func TestAdminVerifyTenantDomain_AnotherCallVerifiedIt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, published := range map[string]bool{"the record found": true, "the record not found": false} {
		f := newTenantOperatorFixture(t, testAdminSecret)
		if !published {
			f.dns.records = map[string][]string{}
		}
		f.dns.onLookup = func() {
			require.NoError(t, f.domains.SetDomainStatus(ctx, "proj", westDomainID, DomainStatusVerified, 5))
		}
		got, err := f.svc.AdminVerifyTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", westDomainID, "", "")
		require.NoError(t, err, name)
		assert.Equal(t, DomainStatusVerified, got.Domain.Status, name)
		assert.EqualValues(t, 5, got.Domain.VerifiedAtMs, name)
		assert.Empty(t, f.records.byEvent(string(audit.EventTenantDomainVerified)), name)
	}
}

// The listing is a read: it answers a governed or suspended tenant's domains
// too, each with its record, but for the email method, which has none.
func TestAdminListTenantDomains(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTenantOperatorFixture(t, testAdminSecret)
	f.govern(t)
	_, err := f.svc.AdminSuspendTenant(ctx, asAdmin(testAdminSecret), "proj", "t-2", "hold", "", "")
	require.NoError(t, err)

	got, err := f.svc.AdminListTenantDomains(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2")
	require.NoError(t, err)
	require.Len(t, got, 1)
	wantName, wantValue := dnsTXTChallenge("proj", "t-2", "west.example")
	assert.Equal(t, westDomainID, got[0].Domain.ID)
	assert.Equal(t, wantName, got[0].TXTName)
	assert.Equal(t, wantValue, got[0].TXTValue)

	f.domains.byID[f.domains.key("proj", westDomainID)].VerificationMethod = DomainVerificationEmail
	got, err = f.svc.AdminListTenantDomains(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2")
	require.NoError(t, err)
	assert.Empty(t, got[0].TXTName)
	assert.Empty(t, got[0].TXTValue)

	none, err := f.svc.AdminListTenantDomains(ctx, asTenantOperator(f.key.RawKey), "proj", "t-1")
	require.NoError(t, err)
	assert.Empty(t, none)
	_, err = f.svc.AdminListTenantDomains(ctx, asTenantOperator(f.key.RawKey), "proj", "t-none")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = f.svc.AdminListTenantDomains(ctx, asTenantOperator(f.key.RawKey), "proj", " ")
	require.ErrorIs(t, err, ErrInvalidArgument)
	boom := errors.New("read failed")
	f.domains.listErr = boom
	_, err = f.svc.AdminListTenantDomains(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2")
	require.ErrorIs(t, err, boom)
}

// The set-up link is an owner's own, issued by the operator: the same store
// request, email and audit record, under the operator's name, whichever role
// it grants.
func TestAdminCreateTenantInvitation_IssuesTheSetupLink(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTenantOperatorFixture(t, testAdminSecret)
	for i, role := range []string{RoleOwner, RoleAdmin, RoleMember} {
		req := annSetup()
		req.Role = map[string]string{RoleOwner: " Owner ", RoleAdmin: RoleAdmin, RoleMember: ""}[role]
		got, err := f.svc.AdminCreateTenantInvitation(ctx, asTenantOperator(f.key.RawKey), " proj ", req, testOperatorIP, testOperatorUA)
		require.NoError(t, err, role)
		assert.Equal(t, EmailSent, got.EmailStatus)
		assert.Empty(t, got.RawToken, "the token goes only into the email")
		require.Len(t, f.made, i+1)
		made := f.made[i]
		assert.Equal(t, "proj", made.ProjectID)
		assert.Equal(t, "t-2", made.TenantID)
		assert.Equal(t, "ann@west.example", made.Address)
		assert.Equal(t, "west.example", made.Domain)
		assert.Equal(t, "Ann Lee", made.DisplayName)
		assert.Equal(t, "ann@home.example", made.DeliveryEmail)
		assert.Equal(t, role, made.Role)
		assert.Equal(t, "operator:"+f.actor(), made.InvitedBy)
		assert.True(t, IsOperatorInviter(made.InvitedBy))
		assert.Positive(t, made.Limits.MaxPerTenant)
		assert.Equal(t, "ann@home.example", f.mailer.last().To)
	}
	records := f.records.byEvent(string(audit.EventManagedAccountCreated))
	require.Len(t, records, 3)
	assert.Equal(t, projectAuditEntry{
		project: "proj", event: string(audit.EventManagedAccountCreated), actor: f.actor(),
		client:  [2]string{testOperatorIP, testOperatorUA},
		details: map[string]any{"project_id": "proj", "tenant_id": "t-2", "role": RoleOwner, "invitation_id": "inv-ann"},
	}, records[0])

	_, err := f.svc.AdminCreateTenantInvitation(ctx, asAdmin(testAdminSecret), "proj", annSetup(), "", "")
	require.NoError(t, err)
	assert.Equal(t, "operator:admin_secret", f.made[3].InvitedBy, "the admin secret names nobody")
	assert.Empty(t, f.records.byEvent(string(audit.EventManagedAccountCreated))[3].actor)
}

// Whatever an owner's own request is refused for refuses the operator's.
func TestAdminCreateTenantInvitation_Refusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	storeAnswers := func(err error) func(f *tenantOperatorFixture) {
		return func(f *tenantOperatorFixture) {
			f.setups.create = func(ManagedSetup) (*ManagedSetupIssued, error) { return nil, err }
		}
	}
	for name, tc := range map[string]struct {
		edit    func(r *ManagedAccountRequest)
		arrange func(f *tenantOperatorFixture)
		want    error
	}{
		"no tenant":       {edit: func(r *ManagedAccountRequest) { r.TenantID = " " }, want: ErrInvalidArgument},
		"no username":     {edit: func(r *ManagedAccountRequest) { r.Username = "" }, want: ErrInvalidArgument},
		"a bad username":  {edit: func(r *ManagedAccountRequest) { r.Username = "a b" }, want: ErrInvalidArgument},
		"no display name": {edit: func(r *ManagedAccountRequest) { r.DisplayName = "" }, want: ErrInvalidArgument},
		"a bad email":     {edit: func(r *ManagedAccountRequest) { r.DeliveryEmail = "nowhere" }, want: ErrInvalidArgument},
		"a bad role":      {edit: func(r *ManagedAccountRequest) { r.Role = "king" }, want: ErrInvalidArgument},
		"no such tenant":  {edit: func(r *ManagedAccountRequest) { r.TenantID = "t-none" }, want: ErrNotFound},
		"no such project": {arrange: func(f *tenantOperatorFixture) { delete(f.scopes.byID, "proj") }, want: ErrNotFound},
		"a project without managed accounts": {arrange: func(f *tenantOperatorFixture) {
			f.scopes.byID["proj"].Access.AdmitManagedAccounts = false
		}, want: ErrManagedAccountsNotAdmitted},
		"a project that sends no email": {arrange: func(f *tenantOperatorFixture) {
			f.scopes.byID["proj"].EmailDelivery = ProjectEmailDeliveryConfig{Source: IntegrationSourceNone}
		}, want: ErrEmailDeliveryDisabled},
		"an unverified domain": {arrange: storeAnswers(ErrManagedDomainUnverified), want: ErrManagedDomainUnverified},
		"an address in use":    {arrange: storeAnswers(ErrManagedAddressUnavailable), want: ErrManagedAddressUnavailable},
		"a governor arriving":  {arrange: storeAnswers(ErrTenantStillGoverned), want: ErrTenantStillGoverned},
		"members changing":     {arrange: storeAnswers(ErrUnavailable), want: ErrUnavailable},
	} {
		f := newTenantOperatorFixture(t, testAdminSecret)
		req := annSetup()
		if tc.edit != nil {
			tc.edit(&req)
		}
		if tc.arrange != nil {
			tc.arrange(f)
		}
		_, err := f.svc.AdminCreateTenantInvitation(ctx, asTenantOperator(f.key.RawKey), "proj", req, "", "")
		require.ErrorIs(t, err, tc.want, name)
		assert.Zero(t, f.mailer.count(), name)
		assert.Empty(t, f.records.byEvent(string(audit.EventManagedAccountCreated)), name)
	}
}

// unreadableProjects is a project reader whose reads fail.
type unreadableProjects struct{ err error }

func (p unreadableProjects) ResolveByID(context.Context, string) (*ResolvedProject, error) {
	return nil, p.err
}

func TestAdminCreateTenantInvitation_UnreadableProject(t *testing.T) {
	t.Parallel()
	f := newTenantOperatorFixture(t, testAdminSecret)
	boom := errors.New("read failed")
	f.svc.setupScopes = unreadableProjects{err: boom}
	_, err := f.svc.AdminCreateTenantInvitation(context.Background(), asTenantOperator(f.key.RawKey), "proj", annSetup(), "", "")
	require.ErrorIs(t, err, boom)
	assert.Empty(t, f.made)
}

// Every write of a tenant's set-up ends with its first owner or admin, for
// every operator, before anything is counted, looked up or written. An owner
// who cannot sign in, a member, and a suspended owner leave it open.
func TestTenantSetup_EndsWithTheFirstGovernor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	writes := map[string]func(f *tenantOperatorFixture, c OperatorCredentials) error{
		"register": func(f *tenantOperatorFixture, c OperatorCredentials) error {
			_, err := f.svc.AdminRegisterTenantDomain(ctx, c, "proj", "t-2", "north.example", "", "")
			return err
		},
		"register again": func(f *tenantOperatorFixture, c OperatorCredentials) error {
			_, err := f.svc.AdminRegisterTenantDomain(ctx, c, "proj", "t-2", "west.example", "", "")
			return err
		},
		"verify": func(f *tenantOperatorFixture, c OperatorCredentials) error {
			_, err := f.svc.AdminVerifyTenantDomain(ctx, c, "proj", "t-2", westDomainID, "", "")
			return err
		},
		"invite": func(f *tenantOperatorFixture, c OperatorCredentials) error {
			_, err := f.svc.AdminCreateTenantInvitation(ctx, c, "proj", annSetup(), "", "")
			return err
		},
	}
	member := func(user, role, status string) func(f *tenantOperatorFixture) {
		return func(f *tenantOperatorFixture) {
			_, err := f.members.UpsertMembership(ctx, &TenantMembership{
				ProjectID: "proj", TenantID: "t-2", UserID: user, Source: MembershipSourceAdded, Role: role, Status: status,
			})
			require.NoError(t, err)
		}
	}
	status := func(s string) func(f *tenantOperatorFixture) {
		return func(f *tenantOperatorFixture) {
			f.tenants.put(&Tenant{ID: "t-2", ProjectID: "proj", Name: "Acme West", Status: s})
		}
	}
	for state, tc := range map[string]struct {
		arrange func(f *tenantOperatorFixture)
		want    error
	}{
		"an owner":                    {member("aide", RoleOwner, MembershipStatusActive), ErrTenantStillGoverned},
		"an admin":                    {member("aide", RoleAdmin, MembershipStatusActive), ErrTenantStillGoverned},
		"a suspended tenant":          {status(TenantStatusSuspended), ErrTenantStatusConflict},
		"a latent tenant":             {status(TenantStatusLatent), ErrTenantStatusConflict},
		"nobody":                      {func(*tenantOperatorFixture) {}, nil},
		"a member":                    {member("aide", RoleMember, MembershipStatusActive), nil},
		"a suspended owner":           {member("aide", RoleOwner, MembershipStatusSuspended), nil},
		"an owner who cannot sign in": {member("gone", RoleOwner, MembershipStatusActive), nil},
	} {
		for name, write := range writes {
			for _, secret := range []bool{false, true} {
				f := newTenantOperatorFixture(t, testAdminSecret)
				tc.arrange(f)
				lookups := 0
				f.dns.onLookup = func() { lookups++ }
				caller := asTenantOperator(f.key.RawKey)
				if secret {
					caller = asAdmin(testAdminSecret)
				}
				err := write(f, caller)
				if tc.want == nil {
					require.NoError(t, err, "%s: %s", state, name)
					continue
				}
				require.ErrorIs(t, err, tc.want, "%s: %s", state, name)
				assert.Zero(t, lookups)
				assert.Empty(t, f.domains.attempts, "%s: %s", state, name)
				assert.Len(t, f.domains.byID, 1)
				assert.Zero(t, f.domains.writes)
				assert.Empty(t, f.made)
				assert.Zero(t, f.mailer.count())
			}
		}
	}
}

// The store's own check decides when a first owner arrives during the call,
// and its refusal wins over a missing record.
func TestTenantSetup_TheStoresRefusalWins(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, refusal := range []error{ErrTenantStillGoverned, ErrTenantStatusConflict, ErrUnavailable} {
		f := newTenantOperatorFixture(t, testAdminSecret)
		f.domains.refuseUngoverned = refusal
		_, err := f.svc.AdminRegisterTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", "north.example", "", "")
		require.ErrorIs(t, err, refusal)
		_, err = f.svc.AdminVerifyTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", westDomainID, "", "")
		require.ErrorIs(t, err, refusal)
		f.dns.records = nil
		_, err = f.svc.AdminVerifyTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", westDomainID, "", "")
		require.ErrorIs(t, err, refusal)
		assert.Zero(t, f.domains.writes)
		assert.Empty(t, f.records.byEvent(string(audit.EventTenantDomainRegistered)))
		assert.Empty(t, f.records.byEvent(string(audit.EventTenantDomainVerified)))
	}
}

// Registrations and look-ups share the tenant's domain-attempt cap with its
// members' own.
func TestTenantSetup_DomainAttemptsAreCapped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTenantOperatorFixture(t, testAdminSecret)
	f.domains.attemptErr = ErrDomainAttemptsLimited
	_, err := f.svc.AdminRegisterTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", "north.example", "", "")
	require.ErrorIs(t, err, ErrDomainAttemptsLimited)
	_, err = f.svc.AdminVerifyTenantDomain(ctx, asTenantOperator(f.key.RawKey), "proj", "t-2", westDomainID, "", "")
	require.ErrorIs(t, err, ErrDomainAttemptsLimited)
	f.requireNothingCreated(t, 2)
}

func TestTenantSetup_BadReferences(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTenantOperatorFixture(t, testAdminSecret)
	key := asTenantOperator(f.key.RawKey)
	for name, tc := range map[string]struct {
		tenant, domain string
		want           error
	}{
		"no tenant":      {" ", "north.example", ErrInvalidArgument},
		"no domain":      {"t-2", " ", ErrInvalidArgument},
		"not a domain":   {"t-2", "north", ErrInvalidArgument},
		"no such tenant": {"t-none", "north.example", ErrNotFound},
	} {
		_, err := f.svc.AdminRegisterTenantDomain(ctx, key, "proj", tc.tenant, tc.domain, "", "")
		require.ErrorIs(t, err, tc.want, name)
	}
	_, err := f.svc.AdminVerifyTenantDomain(ctx, key, "proj", " ", westDomainID, "", "")
	require.ErrorIs(t, err, ErrInvalidArgument)
	_, err = f.svc.AdminVerifyTenantDomain(ctx, key, "proj", "t-none", westDomainID, "", "")
	require.ErrorIs(t, err, ErrNotFound)
	f.requireNothingCreated(t, 2)
}

// A deployment without the set-up services says so, after judging the
// caller.
func TestTenantSetup_NotWired(t *testing.T) {
	t.Parallel()
	f := newTenantOperatorFixture(t, testAdminSecret)
	f.svc.WithTenantSetup(nil, nil, nil)
	for _, op := range tenantOperations {
		switch op.name {
		case "AdminRegisterTenantDomain", "AdminVerifyTenantDomain", "AdminListTenantDomains", "AdminCreateTenantInvitation":
			require.ErrorIs(t, op.call(f.svc, asTenantOperator(f.key.RawKey), "proj"), ErrUnimplemented, op.name)
			require.ErrorIs(t, op.call(f.svc, asTenantOperator("ok_x.wrong"), "proj"), ErrPermissionDenied, op.name)
		}
	}
}

// A failed read is the store's error, and nothing is written.
func TestTenantSetup_ReadErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	boom := errors.New("read failed")
	key := func(f *tenantOperatorFixture) OperatorCredentials { return asTenantOperator(f.key.RawKey) }
	for name, tc := range map[string]struct {
		fail func(f *tenantOperatorFixture)
		call func(f *tenantOperatorFixture) error
	}{
		"registering, tenant": {func(f *tenantOperatorFixture) { f.tenants.getErr = boom }, func(f *tenantOperatorFixture) error {
			_, err := f.svc.AdminRegisterTenantDomain(ctx, key(f), "proj", "t-2", "north.example", "", "")
			return err
		}},
		"registering, domains": {func(f *tenantOperatorFixture) { f.domains.listErr = boom }, func(f *tenantOperatorFixture) error {
			_, err := f.svc.AdminRegisterTenantDomain(ctx, key(f), "proj", "t-2", "north.example", "", "")
			return err
		}},
		"registering, insert": {func(f *tenantOperatorFixture) { f.domains.createErr = boom }, func(f *tenantOperatorFixture) error {
			_, err := f.svc.AdminRegisterTenantDomain(ctx, key(f), "proj", "t-2", "north.example", "", "")
			return err
		}},
		"verifying, members": {func(f *tenantOperatorFixture) { f.members.listErr = boom }, func(f *tenantOperatorFixture) error {
			_, err := f.svc.AdminVerifyTenantDomain(ctx, key(f), "proj", "t-2", westDomainID, "", "")
			return err
		}},
		"verifying, domain": {func(f *tenantOperatorFixture) { f.domains.getErr = boom }, func(f *tenantOperatorFixture) error {
			_, err := f.svc.AdminVerifyTenantDomain(ctx, key(f), "proj", "t-2", westDomainID, "", "")
			return err
		}},
	} {
		f := newTenantOperatorFixture(t, testAdminSecret)
		tc.fail(f)
		require.ErrorIs(t, tc.call(f), boom, name)
		assert.Len(t, f.domains.byID, 1, name)
		assert.Zero(t, f.domains.writes, name)
	}
}
