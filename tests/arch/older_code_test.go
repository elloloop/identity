// These tests keep the older code out: its types and calls, the tables only it wrote, the store it was written over,
// and the files it leaves without anything in them.
package arch_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// programSources calls visit with every Go file of the module that is no test, made by nobody's generator and not part
// of the test suites.
func programSources(t *testing.T, visit func(source)) {
	t.Helper()
	walkSources(t, ".", func(s source) {
		if !strings.HasPrefix(s.path, "gen/") && !strings.HasPrefix(s.path, "tests/") {
			visit(s)
		}
	})
}

// declaredNames are the types and the exported functions a file declares. A method is named Type.Method.
func (s source) declaredNames() []string {
	var names []string
	for _, declared := range s.syntax.Decls {
		switch d := declared.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if typed, ok := spec.(*ast.TypeSpec); ok {
					names = append(names, typed.Name.Name)
				}
			}
		case *ast.FuncDecl:
			switch {
			case !d.Name.IsExported():
			case d.Recv == nil:
				names = append(names, d.Name.Name)
			default:
				names = append(names, receiverTypeName(d.Recv.List[0].Type)+"."+d.Name.Name)
			}
		}
	}
	return names
}

// olderNames are the types and calls that went, by the part of the server they belonged to.
var olderNames = []struct{ part, names string }{
	{"sign-in", `
AccountPurger AnonymousOAuthCredential AnonymousPasswordCredential AuthService.AcceptInvitation
AuthService.ApproveQrLogin AuthService.BeginHostedOAuth AuthService.BeginOAuthLogin
AuthService.BeginPasskeyLogin AuthService.BeginPasskeyRegistration AuthService.BeginPasskeySignup
AuthService.BeginReauthentication AuthService.BeginTotpSetup AuthService.CancelHostedOAuth
AuthService.CompleteHostedOAuth AuthService.CompletePasskeyLogin AuthService.CompletePasskeyRegistration
AuthService.CompletePasskeySignup AuthService.ConfirmPasswordReset AuthService.DisableTotp
AuthService.GetCurrentUser AuthService.GetQrLoginSession AuthService.InitiateQrLogin AuthService.Logout
AuthService.NativeOAuthLogin AuthService.OAuthLogin AuthService.PasswordLogin AuthService.PasswordSignup
AuthService.PasswordSignupEnabled AuthService.PollQrLogin AuthService.RedeemMagicLink
AuthService.RedeemOAuthCode AuthService.RefreshToken AuthService.RegenerateRecoveryCodes AuthService.RemovePhone
AuthService.RequestEmailLoginCode AuthService.RequestMagicLink AuthService.RequestPasswordReset
AuthService.RequestPhoneVerification AuthService.SendEmailVerification AuthService.SignInAnonymously
AuthService.UpgradeAnonymousUser AuthService.UpgradeAnonymousWithOAuth AuthService.UpgradeAnonymousWithPassword
AuthService.UsernameSignup AuthService.VerifyEmail AuthService.VerifyEmailLoginCode
AuthService.VerifyPasskeyEnrolmentTicket AuthService.VerifyPhoneCode AuthService.VerifyReauthentication
AuthService.VerifyTotp AuthService.VerifyTotpSetup AuthService.WithAccountPurger
AuthService.WithAsyncEmailDispatch AuthService.WithAsyncEmailDispatchWithMeter AuthService.WithConsoleLinks
AuthService.WithDomainJoin AuthService.WithEventPublisher AuthService.WithLoginGovernance
AuthService.WithNativeOAuth AuthService.WithOpenInvitations AuthService.WithOwnerInvitations
AuthService.WithTenantAutoFormer AuthService.WithTenantReach AuthService.WithTenantSelection
HostedOAuthBeginResult HostedOAuthCallbackResult HostedOAuthRefusalError InitiateQrLoginResult LoginPolicy
LoginResult MagicLinkResult NativeIDTokenVerifier NativeOAuthLoginParams OAuthBeginResult OAuthLoginParams
PasskeyInfo PasskeyReauthentication PollQrResult QrSessionInfo RevokingSessionRepository SessionSignIn UserKinds
UserListFilter credentialEnrollment externalProof guessBudget guessCount loginControls loginPolicyDecision
oauthExchangeError oneTimeCode postPasswordGateOpts resolveOrCreateOpts sessionGate sessionTimeoutBreach
signupAdmission voidedCredentials`},
	{"companies", `
AuthService.SignUpWithTenantInvitation AuthService.WithMailDelivery AuthService.WithManagedAccounts
AuthService.WithManagedMemberships ControlPlaneAdminService.AdminAddTenantMember
ControlPlaneAdminService.AdminGetTenant ControlPlaneAdminService.AdminListTenants
ControlPlaneAdminService.AdminRecoverTenantOwnership ControlPlaneAdminService.AdminRestoreTenant
ControlPlaneAdminService.AdminSuspendTenant ControlPlaneAdminService.WithSessionInvalidator CreatedDomain
CreatedInvitation CreatedTenant DomainAttempt DomainService DomainService.CreateDomain
DomainService.ListTenantDomains DomainService.SetDomainJoin DomainService.VerifyDomain
DomainService.WithAccounts DomainService.WithAudit EmailSendStatus GroupService.AddGroupMember
GroupService.CreateGroup GroupService.DeleteGroup GroupService.ListGroupMembers GroupService.ListGroups
GroupService.ListUserGroupNames GroupService.RemoveGroupMember GroupService.UpdateGroup InvitationAcceptance
InviteResult InviterAuthority JoinableTenant ManagedAccountRequest ManagedAccountReset ManagedAddressCheck
ManagedAddressQuery ManagedMemberChange ManagedMemberStore ManagedMembershipReader ManagedReset ManagedResetDone
ManagedSetup ManagedSetupCompleted ManagedSetupCompletion ManagedSetupIssued ManagedSetupRevoked
ManagedTenantStatusReader MemberRoleChange MembershipService MembershipService.AcceptTenantInvitation
MembershipService.CheckManagedAddresses MembershipService.CreateManagedSetupInvitation
MembershipService.CreateTenant MembershipService.CreateTenantInvitation MembershipService.GetTenantInvitation
MembershipService.JoinTenantByDomain MembershipService.ListJoinableTenants MembershipService.ListMyTenants
MembershipService.ListTenantInvitations MembershipService.ListTenantMembers MembershipService.RemoveTenantMember
MembershipService.ResetManagedAccount MembershipService.RestoreTenantMember
MembershipService.RevokeTenantInvitation MembershipService.SetTenantMemberRole
MembershipService.SuspendTenantMember MembershipService.TransferTenantOwnership MembershipService.WithAccounts
MembershipService.WithActiveProjects MembershipService.WithAudit MembershipService.WithDomains
MembershipService.WithManagedAddressCheckBudget MembershipService.WithManagedMembers
MembershipService.WithManagedSetups MembershipService.WithNoticeDispatch OperatorCredentials OwnedTenantRequest
OwnershipTransfer ProjectSCIM Restorer SCIMTokenImport SCIMTokenStatus SCIMTokenStore SCIMTokens
SessionInvalidator TenantInvitationView TenantInviterRule TenantListQuery TenantPage TenantPosition TenantRole
UserTenant invitationCase invitationLookup inviterNeed managedStanding managedStandingKey noticeDispatcher
repoSCIMStore repositoryUserDirectory scimBodyStore scimHandler scimRefusals scimSurface setUpState setupLink
singleProjectSCIMToken storedSCIMTokens tenantAct tenantAdminCheck tenantMove`},
	{"non-human identities", `
AuthService.AcceptNonHumanIdentityTransfer AuthService.AddNonHumanIdentityKey
AuthService.AuthorizeTenantMemberAdd AuthService.AuthorizeTenantRoleRaise
AuthService.CancelNonHumanIdentityTransfer AuthService.CreateNonHumanIdentity
AuthService.DeactivateNonHumanIdentity AuthService.DeclineNonHumanIdentityTransfer
AuthService.DeleteNonHumanIdentity AuthService.EndConsoleCreations AuthService.GetNonHumanIdentity
AuthService.ListIncomingNonHumanIdentityTransfers AuthService.ListNonHumanIdentities
AuthService.ListNonHumanIdentityKeys AuthService.ListNonHumanIdentitySessions
AuthService.ReactivateNonHumanIdentity AuthService.RecordRefusedNonHumanIdentityCall
AuthService.RenewNonHumanIdentitySession AuthService.RevokeNonHumanIdentityKey
AuthService.RevokeNonHumanIdentitySessions AuthService.RotateNonHumanIdentityKey
AuthService.SetNonHumanIdentityAllowedNetworks AuthService.SetNonHumanIdentityRole
AuthService.SignInNonHumanIdentity AuthService.SuspendNonHumanIdentities AuthService.SweepNonHumanIdentities
AuthService.TransferNonHumanIdentity AuthService.UpdateNonHumanIdentity AuthService.WithNonHumanIdentityLimiter
ControlPlaneAdminService.AdminAddNonHumanIdentityKey
ControlPlaneAdminService.AdminAddNonHumanIdentityTenantMember
ControlPlaneAdminService.AdminCreateNonHumanIdentity ControlPlaneAdminService.AdminDeactivateNonHumanIdentity
ControlPlaneAdminService.AdminDeleteNonHumanIdentity ControlPlaneAdminService.AdminGetNonHumanIdentity
ControlPlaneAdminService.AdminListNonHumanIdentities ControlPlaneAdminService.AdminListNonHumanIdentityKeys
ControlPlaneAdminService.AdminListNonHumanIdentitySessions
ControlPlaneAdminService.AdminReactivateNonHumanIdentity ControlPlaneAdminService.AdminRevokeNonHumanIdentityKey
ControlPlaneAdminService.AdminRevokeNonHumanIdentitySessions
ControlPlaneAdminService.AdminSetNonHumanIdentityAllowedNetworks
ControlPlaneAdminService.AdminSetNonHumanIdentityRole ControlPlaneAdminService.AdminSuspendNonHumanIdentities
ControlPlaneAdminService.AdminTransferNonHumanIdentity ControlPlaneAdminService.AdminUpdateNonHumanIdentity
ControlPlaneAdminService.WithNonHumanIdentities MembershipService.AddNonHumanIdentityTenantMember
MembershipService.SuspendNonHumanIdentityMemberships MembershipService.WithNonHumanIdentityReach
NonHumanIdentityAssertionUse NonHumanIdentityCaller NonHumanIdentityCreation NonHumanIdentityKeyRequest
NonHumanIdentityKeyRevocation NonHumanIdentityKeyRotated NonHumanIdentityKeyRotation NonHumanIdentityLimiter
NonHumanIdentityReach NonHumanIdentityRefusal NonHumanIdentityRefusals NonHumanIdentitySessionLimits
NonHumanIdentitySuspension NonHumanIdentitySweep NonHumanIdentityToken NonHumanState OperatorCall
ProfileService.LogoutNonHumanIdentity ProjectConsoleService.AddProjectNonHumanIdentityKey
ProjectConsoleService.CreateProjectNonHumanIdentity ProjectConsoleService.DeactivateProjectNonHumanIdentity
ProjectConsoleService.DeleteProjectNonHumanIdentity ProjectConsoleService.GetProjectNonHumanIdentity
ProjectConsoleService.ListProjectNonHumanIdentities ProjectConsoleService.ListProjectNonHumanIdentityKeys
ProjectConsoleService.ListProjectNonHumanIdentitySessions
ProjectConsoleService.ReactivateProjectNonHumanIdentity ProjectConsoleService.RevokeProjectNonHumanIdentityKey
ProjectConsoleService.RevokeProjectNonHumanIdentitySessions
ProjectConsoleService.SetProjectNonHumanIdentityAllowedNetworks
ProjectConsoleService.SetProjectNonHumanIdentityRole ProjectConsoleService.SuspendProjectNonHumanIdentities
ProjectConsoleService.TransferProjectNonHumanIdentity ProjectConsoleService.UpdateProjectNonHumanIdentity
ProjectNonHumanIdentitiesPage VerifiedCaller acceptedAssertion consolePrincipal hostedSignInPageSpec
humanAdminOnIdentity nonHumanEnv nonHumanIdentityAuthority nonHumanIdentityOperation nonHumanIdentityOperator
suspension verifiedCallerKey`},
	{"operators", `
AdminService.AccountByAddress AdminService.InviteOwner AuthService.VerifiedCaller BootstrappedAdmin
ControlPlaneAdminService.AdminAddTenantAdmin ControlPlaneAdminService.AdminCreateTenant
ControlPlaneAdminService.AdminCreateWebhookSubscription ControlPlaneAdminService.AdminDeleteWebhookSubscription
ControlPlaneAdminService.AdminGetProjectSCIMToken ControlPlaneAdminService.AdminGrantPlatformAdmin
ControlPlaneAdminService.AdminListPlatformAdmins ControlPlaneAdminService.AdminListWebhookSubscriptions
ControlPlaneAdminService.AdminRevokePlatformAdmin ControlPlaneAdminService.AdminRevokeProjectSCIMToken
ControlPlaneAdminService.AdminRotateProjectSCIMToken
ControlPlaneAdminService.AdminRotateWebhookSubscriptionSecret ControlPlaneAdminService.CreateFirstPlatformAdmin
ControlPlaneAdminService.DeleteLoginPolicy ControlPlaneAdminService.Enabled
ControlPlaneAdminService.GetLoginPolicy ControlPlaneAdminService.UpsertLoginPolicy
ControlPlaneAdminService.WithProjectRegistrations EventDelivery OutboundHostChecker OwnerInvitationRedeemer
OwnerMailer PasswordResetSender PlatformAdminGrant PlatformAdminView ProjectConsoleService.AdmitSettingsChange
ProjectConsoleService.CreateProjectWebhookSubscription ProjectConsoleService.DeleteProjectWebhookSubscription
ProjectConsoleService.GetProjectSCIMToken ProjectConsoleService.ListProjectWebhookSubscriptions
ProjectConsoleService.RevokeProjectSCIMToken ProjectConsoleService.RotateProjectSCIMToken
ProjectConsoleService.RotateProjectWebhookSubscriptionSecret ProjectConsoleService.WithProjectRegistrations
ProjectRecoveryEmailsConfig ProjectWebhooks StaffCaller WebhookSubscriptionImport WebhookSubscriptionRecord
WebhookSubscriptionStore consoleAccounts handlerAuthInfo operatorAccess projectRegistrations
registrationOperator singleProjectWebhookSubscriptions storedWebhookSubscriptions`},
	{"words and mail", `
AccountNotifier AdminHelpRouter AuthService.NotifyAccount AuthService.RouteAdminHelp AuthService.WithManagedHelp
AuthService.WithManagedHelpMetrics AuthService.WithManagedHelpMetricsWithMeter ConsoleEmailLinks EmailLinkParams
HelpService.ListHelpRequests HelpService.RequestAdminHelp HelpService.ResolveHelpRequest
HelpService.WithAdminHelpRouter LinkBaseChange ManagedHelpRecorded ManagedHelpRequest ManagedHelpStore
ProjectBrandingConfig ProjectConsoleService.ConsoleEmailLink ProjectLinksConfig Surfaces resolvedBranding
resolvedLinks`},
	{"apps", `
ControlPlaneAdminService.AdminCreateOIDCClient ControlPlaneAdminService.AdminGetOIDCClient
ControlPlaneAdminService.AdminListOIDCClients ControlPlaneAdminService.AdminRotateOIDCClientSecret
ControlPlaneAdminService.AdminRotateProjectSAMLKey ControlPlaneAdminService.AdminUpdateOIDCClient
ControlPlaneAdminService.WithOIDCProvider ControlPlaneAdminService.WithSAMLSigningKeys OIDCAuthorizationMutation
OIDCAuthorizationRequest OIDCAuthorizationView OIDCClientSettings OIDCDiscovery OIDCEndSession
OIDCEndSessionConfirm OIDCEndSessionConfirmation OIDCEndSessionResult OIDCHuman OIDCPendingCaps
OIDCProtocolError OIDCProviderRepository OIDCProviderService OIDCProviderService.AuthenticateClient
OIDCProviderService.AuthorizationClient OIDCProviderService.ConfirmEndSession OIDCProviderService.CreateClient
OIDCProviderService.DecideAuthorization OIDCProviderService.Discovery OIDCProviderService.Enabled
OIDCProviderService.EndSession OIDCProviderService.GetAuthorization OIDCProviderService.GetClient
OIDCProviderService.Issuer OIDCProviderService.ListClients OIDCProviderService.Origin
OIDCProviderService.RedeemCode OIDCProviderService.RotateClientSecret OIDCProviderService.StartAuthorization
OIDCProviderService.UpdateClient OIDCProviderService.UserInfo OIDCTokens
ProjectConsoleService.CreateProjectOIDCClient ProjectConsoleService.GetProjectOIDCClient
ProjectConsoleService.ListProjectOIDCClients ProjectConsoleService.RotateProjectOIDCClientSecret
ProjectConsoleService.UpdateProjectOIDCClient ProjectConsoleService.WithOIDCProvider SAMLIDPResolver
SAMLIDPServing SAMLKeyRotation SAMLKeyRotationRequest challengeWriter oidcOperator oidcProviderProtocol
oidcRelyingParty oidcSignOutPage projectIssuerEntry samlHandler`},
	{"accounts", `
AccountClassification AccountClassificationService AccountClassificationService.ClassifyAccounts AccountMerge
AdminService AdminService.CreateUsernameUser AdminService.DeactivateUser AdminService.DeleteUser
AdminService.GetUser AdminService.InviteUser AdminService.ListUsers AdminService.MergeUsers
AdminService.PurgeAccount AdminService.PurgeExpiredPendingDeletions AdminService.PurgeManagedChildAccount
AdminService.ReactivateUser AdminService.RepairStoredEmails AdminService.ResetUserPassword
AdminService.SetUserQuota AdminService.UpdateUser AdminService.WithEventPublisher AdminService.WithManagedSetups
AuditEventFilter AuthService.BeginPasskeyEligibilityVerification
AuthService.CompletePasskeyEligibilityVerification AuthService.CompleteRequiredPasswordChange
AuthService.ConfirmEmailChange AuthService.CreateManagedChildAccount AuthService.DeactivateManagedChildAccount
AuthService.DeleteManagedChildAccount AuthService.GetGuardians AuthService.GetManagedChildProfile
AuthService.GrantParentalConsent AuthService.LinkIdentity AuthService.ListManagedChildren
AuthService.ListRecoveryEmails AuthService.MergeAccounts AuthService.ReactivateManagedChildAccount
AuthService.RemoveRecoveryEmail AuthService.RequestEmailChange AuthService.RequestRecoveryEmail
AuthService.RevokeManagedChildSessions AuthService.RevokeParentalConsent AuthService.SetAccountMarket
AuthService.SetManagedChildPassword AuthService.SetManagedChildUsername AuthService.SubmitDateOfBirth
AuthService.VerifyRecoveryEmail BeginIdentityVerificationResult ClassifiedAccount DataExport DirectoryService
DirectoryService.LookupUsers DirectoryService.MatchTenantMemberPhones DirectoryService.WithTenantMemberPhones
DirectoryUser EmailRepairAction EmailRepairItem EmailRepairReport
IdentityVerificationService.BeginIdentityVerification IdentityVerificationService.GetIdentityVerificationStatus
IdentityVerificationService.WithMinorDataMinimizer ManagedChildAccountRequest ManagedChildAccountResult
ManagedChildAuthorizationService ManagedChildAuthorizationService.GetManagedChildAuthorization Merging
MinorDataMinimizer ParentalConsentFactor ProfileService.CancelAccountDeletion ProfileService.ChangePassword
ProfileService.DeleteMyAccount ProfileService.DeletePasskey ProfileService.ExportMyData
ProfileService.ListAuditEvents ProfileService.ListLinkedIdentities ProfileService.ListMyPasskeys
ProfileService.ListMySessions ProfileService.RevokeAllSessions ProfileService.RevokeSession
ProfileService.UnlinkIdentity ProfileService.UpdateProfile ProfileService.WithActiveProjects
ProfileService.WithHostBounds ProfileService.WithLoginGovernance ProfileService.WithManagedStanding
ProfileService.WithMinorDataMinimizer ProfileService.WithServerConfig
ProjectConsoleService.DeactivateProjectUser ProjectConsoleService.DeleteProjectUser
ProjectConsoleService.GetProjectUser ProjectConsoleService.InviteProjectUser
ProjectConsoleService.ListProjectUsers ProjectConsoleService.ReactivateProjectUser
ProjectConsoleService.SendProjectUserPasswordReset ProjectConsoleService.SetProjectUserRole ProjectUsersPage
RecoveryHoldError ResetPasswordResult StubDB StubRepository accountActor accountInvite accountNotice
accountPurger anonymousRetentionProject attachedCredential canonicalEmailRewrite directoryAddress emailRepairer
guardianOperation invitationMail issuedInvitation mailboxGroup mergeAnnouncer nodeTypeSweeper projectUsersCall
sweeper`},
}

func TestNothingIsLeftOfTheOlderCode(t *testing.T) {
	declared := map[string]string{}
	programSources(t, func(s source) {
		for _, name := range s.declaredNames() {
			declared[name] = s.path
		}
	})
	require.NotEmpty(t, declared)
	for _, older := range olderNames {
		t.Run(older.part, func(t *testing.T) {
			var back []string
			for name := range strings.FieldsSeq(older.names) {
				if path, is := declared[name]; is {
					back = append(back, path+": "+name)
				}
			}
			assert.Empty(t, back, "these went with the older code")
		})
	}
}

// stillName are the places whose statements may name a table that goes: the copy of the older data, and what the older
// calls keep of their proofs, which goes with those calls and so before the tables do.
var stillName = []string{
	"internal/repo/postgres/migrations/", "internal/older/", "internal/store/older_move.go", "internal/store/older_proofs.go",
}

func TestNoOlderTableIsWritten(t *testing.T) {
	dropped, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "older", "drop", "drop.sql"))
	require.NoError(t, err)
	var tables []string
	for _, statement := range regexp.MustCompile(`(?m)^DROP TABLE ([^;]+);`).FindAllStringSubmatch(string(dropped), -1) {
		for table := range strings.SplitSeq(statement[1], ",") {
			tables = append(tables, strings.TrimSpace(table))
		}
	}
	require.NotEmpty(t, tables, "drop.sql names the tables it drops")
	used := regexp.MustCompile(`(?i)\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM|FROM|JOIN)\s+(?:` +
		strings.Join(tables, "|") + `)\b`)

	var named []string
	programSources(t, func(s source) {
		if slices.ContainsFunc(stillName, func(may string) bool { return strings.HasPrefix(s.path, may) }) {
			return
		}
		for _, literal := range s.texts() {
			text, err := strconv.Unquote(literal.Value)
			require.NoError(t, err)
			for _, statement := range used.FindAllString(text, -1) {
				named = append(named, s.at(literal)+": "+strings.Join(strings.Fields(statement), " "))
			}
		}
	})
	assert.Empty(t, named, "these tables go with the older code")
}

// callersOfTheStore are the files that still call the older store. The list only gets shorter.
var callersOfTheStore = []string{
	"internal/middleware/session.go",
	"internal/service/assurance_service.go",
	"internal/service/projectscope.go",
}

// theStore matches what a call to the older store is made on.
var theStore = regexp.MustCompile(`(?i)(?:repo\w*|source)(?:\(\w*\))?$|\.WithProject\(\w+\)$`)

func TestNothingOlderIsLeft(t *testing.T) {
	store := reflect.TypeFor[service.Repository]()
	callers := map[string][]string{}
	programSources(t, func(s source) {
		if strings.HasPrefix(s.path, "internal/repo/") {
			return
		}
		ast.Inspect(s.syntax, func(n ast.Node) bool {
			selected, ok := n.(*ast.SelectorExpr)
			if ok && theStore.MatchString(types.ExprString(selected.X)) &&
				!slices.Contains(callers[selected.Sel.Name], s.path) {
				callers[selected.Sel.Name] = append(callers[selected.Sel.Name], s.path)
			}
			return true
		})
	})

	var files []string
	for method := range store.Methods() {
		assert.NotEmpty(t, callers[method.Name], "nobody calls %s of the older store", method.Name)
		files = append(files, callers[method.Name]...)
	}
	slices.Sort(files)
	assert.Equal(t, callersOfTheStore, slices.Compact(files), "the files that call the older store")
}

func TestNoFileIsLeftWithoutAnythingInIt(t *testing.T) {
	var empty []string
	walkSources(t, ".", func(s source) {
		if strings.HasPrefix(s.path, "gen/") || s.declaresSomething() {
			return
		}
		header, err := parser.ParseFile(token.NewFileSet(), filepath.Join(repoRoot(t), filepath.FromSlash(s.path)), nil,
			parser.ParseComments|parser.PackageClauseOnly)
		require.NoError(t, err)
		if header.Doc == nil {
			empty = append(empty, s.path)
		}
	})
	assert.Empty(t, empty, "these files declare nothing")
}

// declaresSomething reports whether the file declares anything, or imports a package for what that does by itself.
func (s source) declaresSomething() bool {
	for _, declared := range s.syntax.Decls {
		imports, ok := declared.(*ast.GenDecl)
		if !ok || imports.Tok != token.IMPORT {
			return true
		}
	}
	return slices.ContainsFunc(s.syntax.Imports, func(i *ast.ImportSpec) bool { return i.Name != nil && i.Name.Name == "_" })
}
