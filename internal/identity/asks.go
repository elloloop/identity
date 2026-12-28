package identity

// Ask is who a call is for.
type Ask string

const (
	// AskNothing: nobody signed in. The call is public, or carries its own proof: a code, a ticket, a key's signature.
	// Where such a call adds to a session, as StartProof and FinishProof may, it reads that session's token, also one
	// with a purpose.
	AskNothing Ask = "nothing"
	// AskSession: any session of a person, whatever it opens. These are the only calls a token with the purpose
	// "pick_tenant" is taken for. The calls that open another app are here, as the app's own door decides
	// (Apps.Open): a tenant's app asks that tenant's door, and a project's app the person's own space. So are the two
	// that let a program act for a person, AnswerProgram and CreateProgramToken: the place it may act in is the
	// person's own space in one request and a tenant in the next, and the function asks the door of the one that was
	// chosen. CreateProgramToken asks for a passkey or two steps within recent_seconds there too, as its answer has a
	// token in it.
	AskSession Ask = "session"
	// AskTenant: a token for the tenant the request names, so that tenant's rule was met, with the rule's Role. The
	// request names it in tenant_id, and Gate refuses a token for any other. The tenant must be live, and every
	// domain, invitation, connection, member and child the request names, also inside a message of it, must be that
	// tenant's or the caller's. A test fails for such a call whose request has no tenant_id.
	AskTenant Ask = "tenant"
	// AskItsOwner: whoever owns the non-human identity the call names or makes, or the set of them it names. A
	// person's: their own space, and the caller must be that person. A tenant's: as AskTenant, from inside it. The
	// project's own, and those of an owner the request names who is not the caller: the project's admin role. So
	// nobody manages one from outside the door it belongs behind. A test fails for such a call whose request names
	// neither an identity nor an owner.
	AskItsOwner Ask = "its_owner"
	// AskOwnSpace: the caller's own space, open now. A session that opens only tenants is told what is missing,
	// whichever tenant its token is for.
	AskOwnSpace Ask = "own_space"
	// AskOwnSpaceRecent: the caller's own space, and one of the ways that open it within the project's recent_seconds.
	// Every change to the ways in, and to what stands in for the person, asks this.
	AskOwnSpaceRecent Ask = "own_space_recent"
	// AskProject: the rule's ProjectRole in the project, by a person whose own space is open, or the project's
	// credential the rule names. The host's staff pass it for every project.
	AskProject Ask = "project"
	// AskOperator: the host's own staff, by name. A person of the staff project with the platform admin role, their
	// own space open, and for a call that changes something a passkey or two steps within recent_seconds. Or a
	// non-human identity of that project which such a person gave the role, for the work no person does by hand.
	// Each call is written to the audit list under that name. The server's one admin secret is taken only while no
	// platform admin exists, to make the first (CreateFirstPlatformAdmin), and by no call after.
	AskOperator Ask = "operator"
)

// Rule is what one call asks of whoever calls it. It is all data, so Gate decides who may call each call the same
// way, and no handler decides that again. A handler still refuses what the state of the thing makes wrong, such as a
// domain that is verified already or a tenant's last owner: that is not about who calls.
type Rule struct {
	Ask Ask
	// Role is the least role in the tenant: "admin" or "owner". Empty: any member. It is the role the caller has there
	// when they call, not the one their token was made with, and Duty and ProjectRole are read the same way. It is asked
	// whenever Ask is AskTenant, and for a tenant's own under AskItsOwner. Under AskOwnSpace it is asked only where it
	// is set and the request names a tenant: the token is then for that tenant too. An own-space row with no Role asks
	// no token of the tenant it names, so a person joins a tenant, and asks to come back to one, from outside it.
	Role string
	// Duty is the part of an admin's work the call belongs to: "people", "domains", "security" or "non_human". An
	// admin who was given duties passes only for those. An owner has them all.
	Duty string
	// ProjectRole is the least role in the project, under AskProject: "admin" or "owner". Where the request names a
	// project, it is the caller's role in that one, from a session of the host's console with their own space open.
	// Where it names none, it is their role in the token's own project. So a person who only uses a product passes none
	// of these, and a role in one project serves no call about another.
	ProjectRole string
	// Recent asks, inside a tenant, for two steps within recent_seconds: one that its rule takes, and beside it a
	// passkey or an authenticator of the caller's, whether the rule takes those or not. An unlocked passkey that the
	// rule takes is both. Where the rule asks for two steps itself, it says which. Under
	// AskProject and AskOperator it asks for a passkey or two steps of the person's own within that time, and
	// everywhere else outside a tenant what AskOwnSpaceRecent asks. A session in a
	// recovery hold never has it. A machine credential, a non-human caller and the server's one admin secret have no
	// steps: where a row lets them through at all, it asks nothing more of them. Under AskProject it lets a non-human
	// caller through only with NonHuman, or as one of the host's platform admins. Every call that changes something for
	// a whole project, or for the host, asks it of a person.
	Recent bool
	// NonHuman lets a non-human identity with the row's ProjectRole make a change that asks for something recent, which
	// it has no way to show. It is on the changes to a project's users and groups that hand nobody a way in. Every other
	// change to a project is made by a person, whose steps are asked for, or by one of the host's platform admins, whom
	// a person gave that role: a key that leaked would otherwise make itself credentials and owners.
	NonHuman bool
	// Over asks that the person the request names, by user_id or by an address they hold, stands no higher than the
	// caller. An owner is named only by an owner, and an admin only by an owner or by an admin who has every duty
	// that one has. So an admin with only some duties acts on members and guests, and on admins limited as they are.
	// Where the request names nobody and means everybody, it reaches only those the caller stands over. A non-human
	// caller acts on no other non-human identity. An invitation the request names counts as the role it carries. In a
	// project, outside any tenant, the same goes for project roles: an admin acts on users and other admins, and on
	// the project's owner nobody but the owner.
	Over bool
	// Self lets anybody with a place in the tenant through who names themself, whatever the row's Role and Duty: a
	// person leaves by themselves. They do it from their own space too, also where their place is paused or suspended, as
	// nobody gets a token for a tenant that lets them in no more. A non-human identity ends no place that was closed.
	Self bool
	// Other refuses a person who names their own account: the product's staff put somebody else into a tenant, never
	// themselves. A machine credential has no account to name.
	Other bool
	// Guardian asks about the child the request names. "manages": the child is the caller's (Seen.ManagesChild).
	// "awaits": the child waits for this caller's consent (Seen.AwaitsConsent). Where the row has a ProjectRole too,
	// a person with that role in the project passes in place of a guardian.
	Guardian string
	// Grants holds what the call gives to what its caller has: no role above their own, in the tenant or in the
	// project, and the admin role in a tenant only from an owner or an admin with every duty. A non-human caller
	// gives "member" and "guest" only, and no role in the project above "member".
	Grants bool
	// Reach asks that the non-human identity the request names holds no role above the caller's own, in the project
	// or in any tenant (Seen.NonHumanOutranks). So whoever owns an identity that somebody above them raised adds no
	// key to it, hands it to nobody, wakes it, widens its networks or raises it further. A platform admin's role is
	// above every other, so no admin of the staff project does any of that to an identity that has it. Nor does anybody
	// wake one that somebody above them suspended (Seen.SuspendedFromAbove).
	Reach bool
	// Owns asks that the non-human identity the request names is the caller's own, or the tenant's own with the
	// caller an admin who has the non_human duty. For the caller's own, the least role is what the tenant's rule says
	// (NonHumanRule.may_add): its owners and admins, any member, or nobody.
	Owns bool
	// Human refuses a non-human caller, whatever role it was given, the host's included: it makes, verifies and swaps
	// no domain, gives no address, changes no directory and no rule, does nothing that only a tenant's owner may,
	// manages no other non-human identity, and makes no sign-in, link or code for another account. Whoever runs it would
	// otherwise hold a person's sign-in. In its own space it passes only the rows without it: what it reads there, and
	// the end of its own sessions. AskOwnSpaceRecent refuses it without this, as it has nothing recent to show, and
	// under AskSession it only reads.
	Human bool
	// Staff lets the product's staff call in place of the tenant's people: the project's tenant_operator credential,
	// or a person with the project's owner or admin role, their own space open and two steps within recent_seconds.
	// Every owner and admin of the tenant is told.
	Staff bool
	// Glass lets the short token of an owner who came in past the rule through, and counts it as recent. That token
	// passes no other row that asks for a tenant: it reads the rule, repairs in it how people sign in, repairs the
	// tenant's own sign-in, and does nothing else there. It sets nothing that says who may pass or who may change the
	// rule, and it passes only while its owner is still one of those whom the rule lets in that way.
	Glass bool
	// Latent lets a person through where the tenant named is latent and has no member: nobody governs it yet, and the
	// first to prove its domain becomes its owner. It asks their own space, with a passkey or two steps within
	// recent_seconds, in place of a role. Every other row refuses a latent tenant.
	Latent bool
	// OwnerSets, StaffSets and AdminSets each name a field of the request that only an owner, only the product's
	// staff, or only a person with the project's admin role may send: a switch as true, a list with anything in it.
	// Anybody else who passes the row is refused when it is sent. HumanSets names the fields only a person may fill.
	OwnerSets string
	StaffSets string
	AdminSets string
	HumanSets []string
	// Credential names the project's machine credential that is taken in place of a person. On a row that asks for a
	// tenant it passes for any live tenant of its own project. "directory_reader" is taken only for a request that
	// names a tenant. One that names none asks for "project_directory_reader", which the host's staff give.
	// "account_classifier" is the one a service holds that only asks what kind accounts are. "delivery_reporter" is
	// the one a mail relay holds, to say that a message bounced. "mail_host" is the one the product's own mail service
	// holds, to say on which domains the mailboxes open with this login and which names nobody has. "app_client" is no
	// credential of the project: it is an app's own client id and secret, and passes only for that app's own sessions.
	// Where the product's staff may call too, their credential and this one each pass by themselves.
	Credential string
	// Ticket names a ticket in the request that stands in for the session: "enrolment" is the one a parent makes for
	// a child. Gate reads it from the request (Named.Ticket).
	Ticket string
	// NoChild refuses an account in a guardian's care (Guardians.Managed), as its guardian decides these. A child whom
	// no guardian here looks after is let through, as nobody else could do it.
	NoChild bool
	// Held lets a session in a recovery hold through. Such a session changes nothing, and takes no copy of the person's
	// data, until the hold ends. So only calls that read or check something have it, and ApproveQrLogin, which also
	// turns a device away: a person in a hold may say no to a sign-in that is not theirs, and the handler refuses their
	// yes.
	Held bool
	// Goes names the rollout stage after which the call is no longer served, and As the call it runs as until then:
	// on the same parts, opening what that call would. Such a row asks no less than the newer one, but for something
	// recent: an app that has not moved has no page for that, and works as it did. A test has each row that asks less,
	// and why. A mailed link is no longer enough by itself.
	Goes string
	As   string
}

// Asks says what every call of the service asks. Gate reads it before any handler runs. A test compares it with the
// contract and fails for a call that is not here, so a new call cannot be served until somebody has said what it asks.
// It fails too for a row that asks about a tenant, a person, a role, an identity or a ticket that its request does not
// name. The calls from before this design, each with Goes, are served until the rollout stage it says.
var Asks = map[string]Rule{
	"AcceptInvitation":                          {Ask: AskNothing},
	"AcceptNonHumanIdentityTransfer":            {Ask: AskOwnSpace, Human: true, NoChild: true},
	"AcceptGuardianInvitation":                  {Ask: AskOwnSpace, Human: true, NoChild: true},
	"AcceptTenantInvitation":                    {Ask: AskOwnSpace, Human: true},
	"AddGroupMember":                            {Ask: AskProject, ProjectRole: "admin", Recent: true, NonHuman: true},
	"AddIdentifier":                             {Ask: AskOwnSpaceRecent, NoChild: true},
	"AddNonHumanIdentityKey":                    {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Recent: true, Reach: true, Human: true, NoChild: true},
	"AddNonHumanIdentityTenantMember":           {Ask: AskTenant, Owns: true, Human: true, NoChild: true},
	"AddProjectAuthDomain":                      {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"AddProjectNonHumanIdentityKey":             {Ask: AskProject, ProjectRole: "admin", Recent: true, Reach: true},
	"AdminAddNonHumanIdentityKey":               {Ask: AskOperator, Recent: true},
	"AdminAddNonHumanIdentityTenantMember":      {Ask: AskOperator, Recent: true},
	"AdminAddProjectAuthDomain":                 {Ask: AskOperator, Recent: true},
	"AdminAddTenantAdmin":                       {Ask: AskProject, ProjectRole: "admin", Recent: true, Other: true, Credential: "tenant_operator"},
	"AdminAddTenantMember":                      {Ask: AskProject, ProjectRole: "admin", Recent: true, Other: true, Credential: "tenant_operator"},
	"AdminAppointProjectOwner":                  {Ask: AskOperator, Recent: true},
	"AdminClaimNativeProduct":                   {Ask: AskOperator, Recent: true},
	"AdminCreateNonHumanIdentity":               {Ask: AskOperator, Recent: true},
	"AdminCreateOIDCClient":                     {Ask: AskOperator, Recent: true},
	"AdminCreateProject":                        {Ask: AskOperator, Recent: true},
	"AdminCreateProjectCredential":              {Ask: AskOperator, Recent: true},
	"AdminCreateTenant":                         {Ask: AskProject, ProjectRole: "admin", Recent: true, Credential: "tenant_operator"},
	"AdminCreateWebhookSubscription":            {Ask: AskOperator, Recent: true},
	"AdminDeactivateNonHumanIdentity":           {Ask: AskOperator, Recent: true},
	"AdminDeleteNonHumanIdentity":               {Ask: AskOperator, Recent: true},
	"AdminDeleteProjectOAuthHostClient":         {Ask: AskOperator, Recent: true},
	"AdminDeleteProjectOAuthProvider":           {Ask: AskOperator, Recent: true},
	"AdminDeleteResourceServer":                 {Ask: AskOperator, Recent: true},
	"AdminDeleteWebhookSubscription":            {Ask: AskOperator, Recent: true},
	"AdminDescribeProjectSettings":              {Ask: AskOperator},
	"AdminGetNonHumanIdentity":                  {Ask: AskOperator},
	"AdminGetOIDCClient":                        {Ask: AskOperator},
	"AdminGetProjectAssurance":                  {Ask: AskOperator},
	"AdminGetProjectSCIMToken":                  {Ask: AskOperator},
	"AdminGetServerSettings":                    {Ask: AskOperator},
	"AdminGetTenant":                            {Ask: AskProject, ProjectRole: "admin", Credential: "tenant_operator", Held: true},
	"AdminGrantPlatformAdmin":                   {Ask: AskOperator, Recent: true},
	"AdminListNativeProducts":                   {Ask: AskOperator},
	"AdminListNonHumanIdentities":               {Ask: AskOperator},
	"AdminListNonHumanIdentityKeys":             {Ask: AskOperator},
	"AdminListNonHumanIdentitySessions":         {Ask: AskOperator},
	"AdminListOIDCClients":                      {Ask: AskOperator},
	"AdminListPlatformAdmins":                   {Ask: AskOperator},
	"AdminListProjectMembers":                   {Ask: AskOperator},
	"AdminListProjectOAuthProviders":            {Ask: AskOperator},
	"AdminListProjectSecrets":                   {Ask: AskOperator},
	"AdminListProjects":                         {Ask: AskOperator},
	"AdminListResourceServers":                  {Ask: AskOperator},
	"AdminListTenants":                          {Ask: AskProject, ProjectRole: "admin", Credential: "tenant_operator", Held: true},
	"AdminListWebhookSubscriptions":             {Ask: AskOperator},
	"AdminReactivateNonHumanIdentity":           {Ask: AskOperator, Recent: true},
	"AdminRecoverTenantOwnership":               {Ask: AskProject, ProjectRole: "admin", Recent: true, Other: true, Credential: "tenant_operator"},
	"AdminRegisterResourceServer":               {Ask: AskOperator, Recent: true},
	"AdminReleaseNativeProduct":                 {Ask: AskOperator, Recent: true},
	"AdminRemoveProjectMember":                  {Ask: AskOperator, Recent: true},
	"AdminRestoreTenant":                        {Ask: AskProject, ProjectRole: "admin", Recent: true, Credential: "tenant_operator"},
	"AdminRevokeNonHumanIdentityKey":            {Ask: AskOperator, Recent: true},
	"AdminRevokeNonHumanIdentitySessions":       {Ask: AskOperator, Recent: true},
	"AdminRevokePlatformAdmin":                  {Ask: AskOperator, Recent: true},
	"AdminRevokeProjectCredential":              {Ask: AskOperator, Recent: true},
	"AdminRevokeProjectSCIMToken":               {Ask: AskOperator, Recent: true},
	"AdminRotateOIDCClientSecret":               {Ask: AskOperator, Recent: true},
	"AdminRotateProjectSAMLKey":                 {Ask: AskOperator, Recent: true},
	"AdminRotateProjectSCIMToken":               {Ask: AskOperator, Recent: true},
	"AdminRotateResourceServerSecret":           {Ask: AskOperator, Recent: true},
	"AdminRotateWebhookSubscriptionSecret":      {Ask: AskOperator, Recent: true},
	"AdminSetNonHumanIdentityAllowedNetworks":   {Ask: AskOperator, Recent: true},
	"AdminSetNonHumanIdentityRole":              {Ask: AskOperator, Recent: true},
	"AdminSetProjectAssurance":                  {Ask: AskOperator, Recent: true},
	"AdminSetProjectOAuthHostClient":            {Ask: AskOperator, Recent: true},
	"AdminSetProjectOAuthProvider":              {Ask: AskOperator, Recent: true},
	"AdminSetProjectSecret":                     {Ask: AskOperator, Recent: true},
	"AdminSuspendNonHumanIdentities":            {Ask: AskOperator, Recent: true},
	"AdminSuspendTenant":                        {Ask: AskProject, ProjectRole: "admin", Recent: true, Credential: "tenant_operator"},
	"AdminTransferNonHumanIdentity":             {Ask: AskOperator, Recent: true},
	"AdminUpdateNonHumanIdentity":               {Ask: AskOperator, Recent: true},
	"AdminUpdateOIDCClient":                     {Ask: AskOperator, Recent: true},
	"AdminUpdateResourceServer":                 {Ask: AskOperator, Recent: true},
	"AnswerProgram":                             {Ask: AskSession, Human: true, NoChild: true},
	"ApproveQrLogin":                            {Ask: AskSession, Held: true},
	"AskTenantForProgram":                       {Ask: AskSession, Human: true, NoChild: true},
	"BeginIdentityVerification":                 {Ask: AskOwnSpace, Human: true},
	"BeginOAuthLogin":                           {Ask: AskNothing, Goes: "r5", As: "StartProof"},
	"BeginPasskeyEligibilityVerification":       {Ask: AskOwnSpace, Human: true},
	"BeginPasskeyLogin":                         {Ask: AskNothing, Goes: "r5", As: "StartProof"},
	"BeginPasskeyRegistration":                  {Ask: AskOwnSpaceRecent, Ticket: "enrolment"},
	"BeginPasskeySignup":                        {Ask: AskNothing},
	"BeginReauthentication":                     {Ask: AskOwnSpace, Human: true},
	"BeginTotpSetup":                            {Ask: AskOwnSpaceRecent, NoChild: true},
	"CancelAccountDeletion":                     {Ask: AskOwnSpace, Human: true},
	"CancelGuardianInvitation":                  {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"CancelNonHumanIdentityTransfer":            {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Human: true, NoChild: true},
	"ChangePassword":                            {Ask: AskOwnSpaceRecent},
	"ChangeTenantGroupMembers":                  {Ask: AskTenant, Role: "admin", Duty: "people", Recent: true},
	"CheckAppAccess":                            {Ask: AskProject, Credential: "app_client"},
	"CheckAppPassword":                          {Ask: AskProject, Credential: "resource_server"},
	"CheckManagedAddresses":                     {Ask: AskTenant, Role: "admin", Duty: "people", Held: true},
	"CheckSender":                               {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ClassifyAccounts":                          {Ask: AskProject, Credential: "account_classifier"},
	"CompletePasskeyEligibilityVerification":    {Ask: AskOwnSpace, Human: true},
	"CompletePasskeyLogin":                      {Ask: AskNothing, Goes: "r5", As: "FinishProof"},
	"CompletePasskeyRegistration":               {Ask: AskOwnSpaceRecent, Ticket: "enrolment"},
	"CompletePasskeySignup":                     {Ask: AskNothing},
	"CompleteRequiredPasswordChange":            {Ask: AskNothing},
	"ConfirmEmailChange":                        {Ask: AskOwnSpace, Human: true, NoChild: true, Goes: "r5", As: "UpdateIdentifier"},
	"ConfirmPasswordReset":                      {Ask: AskNothing},
	"CreateAppPassword":                         {Ask: AskOwnSpaceRecent, NoChild: true},
	"CreateAssuranceChallenge":                  {Ask: AskNothing},
	"CreateDomain":                              {Ask: AskTenant, Role: "admin", Duty: "domains", Human: true, Staff: true, Credential: "mail_host"},
	"CreateFirstPlatformAdmin":                  {Ask: AskOperator, Recent: true},
	"CreateGroup":                               {Ask: AskProject, ProjectRole: "admin", Recent: true, NonHuman: true},
	"CreateManagedChildAccount":                 {Ask: AskOwnSpace, Role: "admin", Duty: "people", Human: true, NoChild: true},
	"CreateNonHumanIdentity":                    {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Recent: true, Human: true, NoChild: true},
	"CreateProgramToken":                        {Ask: AskSession, Human: true, NoChild: true},
	"CreateProject":                             {Ask: AskOwnSpace, Human: true, NoChild: true},
	"CreateProjectNonHumanIdentity":             {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"CreateProjectOIDCClient":                   {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"CreateProjectWebhookSubscription":          {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"CreateTenant":                              {Ask: AskOwnSpace, Human: true, NoChild: true},
	"CreateTenantInvitation":                    {Ask: AskTenant, Role: "admin", Duty: "people", Grants: true, HumanSets: []string{"note", "account_username"}},
	"CreateTenantInvitations":                   {Ask: AskTenant, Role: "admin", Duty: "people"},
	"CreateUser":                                {Ask: AskProject, ProjectRole: "admin", Recent: true, Grants: true, HumanSets: []string{"username"}},
	"DeactivateManagedChildAccount":             {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"DeactivateNonHumanIdentity":                {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Human: true, NoChild: true},
	"DeactivateProjectNonHumanIdentity":         {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"DeactivateProjectUser":                     {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true},
	"DeactivateUser":                            {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true, NonHuman: true},
	"DecideOIDCAuthorization":                   {Ask: AskSession, NoChild: true},
	"DeclineNonHumanIdentityTransfer":           {Ask: AskOwnSpace, Human: true},
	"DeleteGroup":                               {Ask: AskProject, ProjectRole: "admin", Recent: true, NonHuman: true},
	"DeleteManagedChildAccount":                 {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"DeleteMyAccount":                           {Ask: AskOwnSpaceRecent, NoChild: true},
	"DeleteNonHumanIdentity":                    {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Human: true, NoChild: true},
	"DeletePasskey":                             {Ask: AskOwnSpaceRecent},
	"DeleteProjectNonHumanIdentity":             {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"DeleteProjectResourceServer":               {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"DeleteProjectUser":                         {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true},
	"DeleteProjectWebhookSubscription":          {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"DeleteUser":                                {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true, NonHuman: true},
	"DescribeProjectSettings":                   {Ask: AskProject, ProjectRole: "admin", Held: true},
	"DisableTotp":                               {Ask: AskOwnSpaceRecent, NoChild: true},
	"EndMyPrograms":                             {Ask: AskSession, Human: true},
	"EndProjectPrograms":                        {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"EndTenantPrograms":                         {Ask: AskTenant, Role: "admin", Duty: "security", Recent: true, Human: true, Staff: true},
	"EndTenantVisits":                           {Ask: AskTenant, Role: "admin", Duty: "security", Over: true},
	"ExportMyData":                              {Ask: AskOwnSpace},
	"FindWays":                                  {Ask: AskNothing},
	"FinishProof":                               {Ask: AskNothing},
	"FreeAddress":                               {Ask: AskTenant, Role: "admin", Duty: "people", Human: true, Staff: true, Credential: "mail_host"},
	"GetAskingProgram":                          {Ask: AskSession, Human: true, Held: true},
	"GetCurrentUser":                            {Ask: AskSession, Held: true},
	"GetDirectory":                              {Ask: AskTenant, Role: "admin", Held: true},
	"GetGuardianInvitation":                     {Ask: AskOwnSpace, Human: true, NoChild: true},
	"GetGuardians":                              {Ask: AskOwnSpace, ProjectRole: "admin", Guardian: "manages", Human: true, NoChild: true, Held: true},
	"GetIdentityVerificationStatus":             {Ask: AskOwnSpace, Human: true, Held: true},
	"GetLook":                                   {Ask: AskNothing},
	"GetManagedChildAuthorization":              {Ask: AskProject, Credential: "managed_child_reader"},
	"GetManagedChildProfile":                    {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true, Held: true},
	"GetMessagePreview":                         {Ask: AskProject, ProjectRole: "admin", Held: true},
	"GetOIDCAuthorization":                      {Ask: AskSession, Held: true},
	"GetProjectConfig":                          {Ask: AskOperator},
	"GetProjectEmailDelivery":                   {Ask: AskNothing},
	"GetProjectNonHumanIdentity":                {Ask: AskProject, ProjectRole: "admin", Held: true},
	"GetProjectOIDCClient":                      {Ask: AskProject, ProjectRole: "admin", Held: true},
	"GetProjectSCIMToken":                       {Ask: AskProject, ProjectRole: "admin", Held: true},
	"GetProjectSettings":                        {Ask: AskProject, ProjectRole: "admin", Held: true},
	"GetProjectUser":                            {Ask: AskProject, ProjectRole: "admin", Held: true},
	"GetQrLoginSession":                         {Ask: AskSession, Held: true},
	"GetTenantInvitation":                       {Ask: AskNothing},
	"GetTenantRule":                             {Ask: AskTenant, Role: "admin", Staff: true, Glass: true, Held: true},
	"GetUser":                                   {Ask: AskProject, ProjectRole: "admin", Held: true},
	"GiveAddress":                               {Ask: AskTenant, Role: "admin", Duty: "people", Over: true, Human: true, Staff: true},
	"GrantParentalConsent":                      {Ask: AskOwnSpace, Guardian: "awaits", Human: true, NoChild: true},
	"InitiateQrLogin":                           {Ask: AskNothing},
	"InviteGuardian":                            {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"InviteProjectUser":                         {Ask: AskProject, ProjectRole: "admin", Recent: true, Grants: true},
	"InviteUser":                                {Ask: AskProject, ProjectRole: "admin", Recent: true, Grants: true, Human: true},
	"IssueAssuranceToken":                       {Ask: AskNothing},
	"JoinTenantByDomain":                        {Ask: AskOwnSpace, Human: true},
	"KeepAddress":                               {Ask: AskTenant, Role: "admin", Duty: "people", Human: true, Staff: true, Credential: "mail_host"},
	"LinkIdentity":                              {Ask: AskOwnSpace, Human: true, NoChild: true, Goes: "r5", As: "AddIdentifier"},
	"ListAppPasswords":                          {Ask: AskOwnSpace, Human: true, Held: true},
	"ListAuditEvents":                           {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListGroupMembers":                          {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListGroups":                                {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListHelpRequests":                          {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListIdentifiers":                           {Ask: AskOwnSpace, Held: true},
	"ListIncomingNonHumanIdentityTransfers":     {Ask: AskOwnSpace, Human: true, Held: true},
	"ListJoinableTenants":                       {Ask: AskOwnSpace, Human: true, Held: true},
	"ListLinkedIdentities":                      {Ask: AskOwnSpace, Human: true, Held: true, Goes: "r5", As: "ListIdentifiers"},
	"ListManagedChildren":                       {Ask: AskOwnSpace, Human: true, Held: true},
	"ListMessageKinds":                          {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListMyApps":                                {Ask: AskSession, Held: true},
	"ListMyPrograms":                            {Ask: AskSession, Human: true, Held: true},
	"ListMyProjects":                            {Ask: AskOwnSpace, Held: true},
	"ListMySessions":                            {Ask: AskOwnSpace, Held: true},
	"ListMyTenants":                             {Ask: AskSession, Held: true},
	"ListNonHumanIdentities":                    {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Human: true, NoChild: true, Held: true},
	"ListNonHumanIdentityKeys":                  {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Human: true, NoChild: true, Held: true},
	"ListNonHumanIdentitySessions":              {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Human: true, NoChild: true, Held: true},
	"ListPasskeys":                              {Ask: AskOwnSpace, Held: true},
	"ListProgramServices":                       {Ask: AskSession, Human: true, Held: true},
	"ListProjectAuthDomains":                    {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListProjectNonHumanIdentities":             {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListProjectNonHumanIdentityKeys":           {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListProjectNonHumanIdentitySessions":       {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListProjectOIDCClients":                    {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListProjectPrograms":                       {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListProjectResourceServers":                {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListProjectSecrets":                        {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListProjectUsers":                          {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListProjectWebhookSubscriptions":           {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListRecoveryEmails":                        {Ask: AskOwnSpace, Human: true, Held: true, Goes: "r5", As: "ListIdentifiers"},
	"ListSignInConnections":                     {Ask: AskTenant, Role: "admin", Duty: "security", Glass: true, Held: true},
	"ListSurfaces":                              {Ask: AskProject, ProjectRole: "admin", Held: true},
	"ListTenantAddresses":                       {Ask: AskTenant, Role: "admin", Duty: "people", Held: true},
	"ListTenantApps":                            {Ask: AskTenant, Role: "admin", Duty: "security", Held: true},
	"ListTenantAuditEvents":                     {Ask: AskTenant, Role: "admin", Duty: "security", Held: true},
	"ListTenantDomains":                         {Ask: AskTenant, Role: "admin", Held: true, Credential: "mail_host"},
	"ListTenantGroupMembers":                    {Ask: AskTenant, Role: "admin", Duty: "people", Held: true, Credential: "directory_reader"},
	"ListTenantGroups":                          {Ask: AskTenant, Role: "admin", Duty: "people", Held: true, Credential: "directory_reader"},
	"ListTenantInvitations":                     {Ask: AskTenant, Role: "admin", Duty: "people", Held: true},
	"ListTenantMembers":                         {Ask: AskTenant, Role: "admin", Held: true},
	"ListTenantProgramGrants":                   {Ask: AskTenant, Role: "admin", Duty: "security", Held: true},
	"ListTenantPrograms":                        {Ask: AskTenant, Role: "admin", Duty: "security", Held: true},
	"ListUsers":                                 {Ask: AskProject, ProjectRole: "admin", Held: true},
	"Logout":                                    {Ask: AskNothing},
	"LookupUsers":                               {Ask: AskProject, Credential: "directory_reader"},
	"MatchTenantMemberPhones":                   {Ask: AskProject, Credential: "directory_reader"},
	"MergeAccounts":                             {Ask: AskOwnSpaceRecent, NoChild: true},
	"NativeOAuthLogin":                          {Ask: AskNothing, Goes: "r5", As: "FinishProof"},
	"OAuthLogin":                                {Ask: AskNothing, Goes: "r5", As: "FinishProof"},
	"PasswordLogin":                             {Ask: AskNothing, Goes: "r5", As: "FinishProof"},
	"PasswordSignup":                            {Ask: AskNothing},
	"PollQrLogin":                               {Ask: AskNothing},
	"ReactivateManagedChildAccount":             {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"ReactivateNonHumanIdentity":                {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Reach: true, Human: true, NoChild: true},
	"ReactivateProjectNonHumanIdentity":         {Ask: AskProject, ProjectRole: "admin", Recent: true, Reach: true},
	"ReactivateProjectUser":                     {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true},
	"ReactivateUser":                            {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true, NonHuman: true},
	"RedeemOAuthCode":                           {Ask: AskNothing, Goes: "r5", As: "FinishProof"},
	"RefreshAssuranceToken":                     {Ask: AskNothing},
	"RefreshToken":                              {Ask: AskNothing},
	"RegenerateRecoveryCodes":                   {Ask: AskOwnSpaceRecent, NoChild: true},
	"RegisterProjectResourceServer":             {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"ReleaseAccount":                            {Ask: AskTenant, Role: "admin", Duty: "people", Recent: true, Over: true},
	"RemoveAttachedLogin":                       {Ask: AskTenant, Role: "admin", Duty: "people", Recent: true, Over: true},
	"RemoveDomain":                              {Ask: AskTenant, Role: "owner", Recent: true, Human: true, Credential: "mail_host"},
	"RemoveGroupMember":                         {Ask: AskProject, ProjectRole: "admin", Recent: true, NonHuman: true},
	"RemoveGuardian":                            {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"RemoveIdentifier":                          {Ask: AskOwnSpaceRecent, NoChild: true},
	"RemovePhone":                               {Ask: AskOwnSpace, Human: true, NoChild: true, Goes: "r5", As: "RemoveIdentifier"},
	"RemoveRecoveryEmail":                       {Ask: AskOwnSpaceRecent, NoChild: true, Goes: "r5", As: "RemoveIdentifier"},
	"RemoveSignInConnection":                    {Ask: AskTenant, Role: "owner", Recent: true, Human: true},
	"RemoveTenantApp":                           {Ask: AskTenant, Role: "admin", Duty: "security", Recent: true, Human: true, Staff: true},
	"RemoveTenantGroup":                         {Ask: AskTenant, Role: "admin", Duty: "people", Recent: true},
	"RemoveTenantMember":                        {Ask: AskTenant, Role: "admin", Duty: "people", Over: true, Self: true, NoChild: true},
	"RenewNonHumanIdentitySession":              {Ask: AskNothing},
	"ReportDelivery":                            {Ask: AskProject, Credential: "delivery_reporter"},
	"ReportInvitation":                          {Ask: AskNothing},
	"RequestAdminHelp":                          {Ask: AskNothing},
	"RequestEmailChange":                        {Ask: AskOwnSpace, Human: true, Goes: "r5", As: "StartProof"},
	"RequestEmailLoginCode":                     {Ask: AskNothing, Goes: "r5", As: "StartProof"},
	"RequestPasswordReset":                      {Ask: AskNothing},
	"RequestPhoneVerification":                  {Ask: AskOwnSpace, Human: true, Goes: "r5", As: "StartProof"},
	"RequestRecoveryEmail":                      {Ask: AskOwnSpaceRecent, Goes: "r5", As: "StartProof"},
	"ResetManagedAccount":                       {Ask: AskTenant, Role: "admin", Duty: "people", Recent: true, Over: true, Human: true},
	"ResetManagedChildPasskeys":                 {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"ResetUserPassword":                         {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true, Human: true},
	"ResolveHelpRequest":                        {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"RestoreTenantMember":                       {Ask: AskTenant, Role: "admin", Duty: "people", Over: true},
	"RevokeAllSessions":                         {Ask: AskOwnSpace},
	"RevokeAppPassword":                         {Ask: AskOwnSpace, Human: true},
	"RevokeDirectoryToken":                      {Ask: AskTenant, Role: "owner", Recent: true, Human: true, Staff: true},
	"RevokeManagedChildSessions":                {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"RevokeNonHumanIdentityKey":                 {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Human: true, NoChild: true},
	"RevokeNonHumanIdentitySessions":            {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Human: true, NoChild: true},
	"RevokeParentalConsent":                     {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"RevokeProjectNonHumanIdentityKey":          {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"RevokeProjectNonHumanIdentitySessions":     {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"RevokeProjectSCIMToken":                    {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"RevokeSession":                             {Ask: AskOwnSpace},
	"RevokeTenantInvitation":                    {Ask: AskTenant, Role: "admin", Duty: "people", Over: true},
	"RotateDirectoryToken":                      {Ask: AskTenant, Role: "owner", Recent: true, Human: true, Staff: true},
	"RotateNonHumanIdentityKey":                 {Ask: AskNothing},
	"RotateProjectOIDCClientSecret":             {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"RotateProjectResourceServerSecret":         {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"RotateProjectSCIMToken":                    {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"RotateProjectWebhookSubscriptionSecret":    {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"SendEmailVerification":                     {Ask: AskSession, Goes: "r5", As: "StartProof"},
	"SendProjectUserPasswordReset":              {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true},
	"SendTestMessage":                           {Ask: AskProject, ProjectRole: "admin", Recent: true, Human: true},
	"SetAccountMarket":                          {Ask: AskOwnSpace, Human: true},
	"SetDirectory":                              {Ask: AskTenant, Role: "admin", Duty: "people", Human: true},
	"SetDomainAlias":                            {Ask: AskTenant, Role: "admin", Duty: "domains", Recent: true, Human: true},
	"SetDomainJoin":                             {Ask: AskTenant, Role: "admin", Duty: "domains", Human: true, Staff: true},
	"SetDomainMailboxes":                        {Ask: AskTenant, Role: "admin", Duty: "security", Recent: true, Human: true, Staff: true, Credential: "mail_host"},
	"SetManagedChildPassword":                   {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"SetManagedChildUsername":                   {Ask: AskOwnSpace, Guardian: "manages", Human: true, NoChild: true},
	"SetMembershipAddress":                      {Ask: AskOwnSpace, Human: true},
	"SetMembershipEnd":                          {Ask: AskTenant, Role: "admin", Duty: "people", Over: true},
	"SetMessageWords":                           {Ask: AskProject, ProjectRole: "admin", Recent: true, Human: true},
	"SetNonHumanIdentityAllowedNetworks":        {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Reach: true, Human: true, NoChild: true},
	"SetNonHumanIdentityRole":                   {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Recent: true, Grants: true, Reach: true, Human: true, NoChild: true},
	"SetPrimaryAuthDomain":                      {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"SetProjectNonHumanIdentityAllowedNetworks": {Ask: AskProject, ProjectRole: "admin", Recent: true, Reach: true},
	"SetProjectNonHumanIdentityRole":            {Ask: AskProject, ProjectRole: "admin", Recent: true, Grants: true, Reach: true},
	"SetProjectProgram":                         {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"SetProjectSecret":                          {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"SetProjectUserRole":                        {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true, Grants: true},
	"SetSignInConnection":                       {Ask: AskTenant, Role: "owner", Recent: true, Human: true, Staff: true, Glass: true},
	"SetTenantApp":                              {Ask: AskTenant, Role: "admin", Duty: "security", Recent: true, Human: true},
	"SetTenantGroup":                            {Ask: AskTenant, Role: "admin", Duty: "people", Recent: true},
	"SetTenantLook":                             {Ask: AskTenant, Role: "admin", Duty: "security", Human: true, Staff: true},
	"SetTenantMemberRole":                       {Ask: AskTenant, Role: "admin", Duty: "people", Recent: true, Over: true, Grants: true, OwnerSets: "duties"},
	"SetTenantProgram":                          {Ask: AskTenant, Role: "admin", Duty: "security", Recent: true, Human: true},
	"SetTenantRule":                             {Ask: AskTenant, Role: "admin", Duty: "security", Recent: true, Human: true, Staff: true, Glass: true, OwnerSets: "set_break_glass_user_ids", StaffSets: "set_admins_may_change"},
	"SetUserQuota":                              {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true, NonHuman: true},
	"SignInAnonymously":                         {Ask: AskNothing},
	"SignInNonHumanIdentity":                    {Ask: AskNothing},
	"SignOutEverywhere":                         {Ask: AskOwnSpace},
	"SignUpWithTenantInvitation":                {Ask: AskNothing},
	"StartProof":                                {Ask: AskNothing},
	"SubmitDateOfBirth":                         {Ask: AskNothing},
	"SuspendNonHumanIdentities":                 {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Human: true, AdminSets: "project", NoChild: true},
	"SuspendProjectNonHumanIdentities":          {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"SuspendTenantMember":                       {Ask: AskTenant, Role: "admin", Duty: "people", Over: true},
	"TakeBackAddress":                           {Ask: AskTenant, Role: "admin", Duty: "people", Recent: true, Over: true},
	"TransferNonHumanIdentity":                  {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Recent: true, Reach: true, Human: true, NoChild: true},
	"TransferProjectNonHumanIdentity":           {Ask: AskProject, ProjectRole: "admin", Recent: true, Reach: true},
	"TransferTenantOwnership":                   {Ask: AskTenant, Role: "owner", Recent: true, Human: true},
	"UnlinkIdentity":                            {Ask: AskOwnSpace, Human: true, NoChild: true, Goes: "r5", As: "RemoveIdentifier"},
	"UpdateGroup":                               {Ask: AskProject, ProjectRole: "admin", Recent: true, NonHuman: true},
	"UpdateIdentifier":                          {Ask: AskOwnSpaceRecent, NoChild: true},
	"UpdateNonHumanIdentity":                    {Ask: AskItsOwner, Role: "admin", Duty: "non_human", Human: true, NoChild: true},
	"UpdateProfile":                             {Ask: AskOwnSpace, Human: true},
	"UpdateProjectNonHumanIdentity":             {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"UpdateProjectOIDCClient":                   {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"UpdateProjectResourceServer":               {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"UpdateProjectSettings":                     {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"UpdateUser":                                {Ask: AskProject, ProjectRole: "admin", Recent: true, Over: true, Grants: true, NonHuman: true},
	"UpgradeAnonymousAccount":                   {Ask: AskOwnSpace, Human: true},
	"UpsertProjectConfig":                       {Ask: AskOperator, Recent: true},
	"UsernameSignup":                            {Ask: AskNothing},
	"VerifyDomain":                              {Ask: AskTenant, Role: "admin", Duty: "domains", Human: true, Staff: true, Latent: true},
	"VerifyEmail":                               {Ask: AskSession, Goes: "r5", As: "FinishProof"},
	"VerifyEmailLoginCode":                      {Ask: AskNothing, Goes: "r5", As: "FinishProof"},
	"VerifyPhoneCode":                           {Ask: AskOwnSpace, Human: true, NoChild: true, Goes: "r5", As: "AddIdentifier"},
	"VerifyProjectAuthDomain":                   {Ask: AskProject, ProjectRole: "admin", Recent: true},
	"VerifyReauthentication":                    {Ask: AskOwnSpace, Human: true},
	"VerifyRecoveryEmail":                       {Ask: AskOwnSpace, Human: true, NoChild: true, Goes: "r5", As: "AddIdentifier"},
	"VerifyTotp":                                {Ask: AskNothing, Goes: "r5", As: "FinishProof"},
	"VerifyTotpSetup":                           {Ask: AskOwnSpaceRecent, NoChild: true},
}
