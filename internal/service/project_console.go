package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// A project member's role. An owner created the project or was made one; an
// admin was added by an owner. Both may read and change the project's
// member-editable settings and manage its users.
const (
	ProjectRoleOwner = "owner"
	ProjectRoleAdmin = "admin"
)

// ConsoleMountPath is the console's bare root and ConsolePagePath the one
// address its page is served at.
const (
	ConsoleMountPath = "/console"
	ConsolePagePath  = ConsoleMountPath + "/"
)

// ProjectKeyParam is the query parameter a browser navigation names its
// project with, where it cannot send the X-Project-Key header: the value is a
// project's publishable key.
const ProjectKeyParam = "project_key"

// projectNameMaxRunes bounds a project's name as tenantNameMaxRunes bounds a
// tenant's.
const projectNameMaxRunes = 100

// auditReasonProjectLimit is the reason recorded when CreateProject is
// refused because the caller already owns as many projects as one account
// may.
const auditReasonProjectLimit = "project_limit"

var (
	// ErrSelfServiceProjectsDisabled is returned by CreateProject when the
	// developer project's console settings do not let accounts create
	// projects (console.self_service_projects). Mapped to
	// CodeFailedPrecondition.
	ErrSelfServiceProjectsDisabled = errors.New("this server does not let accounts create projects")

	// ErrProjectCreationLimited is returned by CreateProject when the caller
	// already owns console.max_projects_per_account projects. Mapped to
	// CodeResourceExhausted.
	ErrProjectCreationLimited = errors.New("this account owns as many projects as one account may")
)

// MemberProject is a project as one of its members sees it.
type MemberProject struct {
	ID   string
	Name string
	// Role is the member's role in the project (ProjectRoleOwner or
	// ProjectRoleAdmin).
	Role string
	// PublishableKey is the public id of the project's oldest active
	// publishable credential, or "" when it has none.
	PublishableKey string
	CreatedAtMs    int64
}

// OwnedProjectRequest is what CreateOwnedProject creates.
type OwnedProjectRequest struct {
	Name    string
	OwnerID string
	// MaxOwned is how many projects OwnerID may own, this one included.
	MaxOwned int
	// PublishableKey is the public id of the publishable credential the
	// project is created with.
	PublishableKey string
	// NowMs stamps the rows (now when 0).
	NowMs int64
}

// ProjectMember is a console account's membership of a project.
type ProjectMember struct {
	ProjectID   string
	UserID      string
	Role        string
	CreatedAtMs int64
}

// OwnerAdmission is an operator's appointment of a project's owner that
// waits on the human: an invitation they have not accepted, or a claim no
// account has proven the address of.
type OwnerAdmission struct {
	ID        string
	ProjectID string
	// Method is OwnerAdmissionInvitation or OwnerAdmissionVerifiedEmail.
	Method string
	// Email is the address appointed, in its canonical form.
	Email string
	// UserID is the developer account an invitation sets up; "" on a claim,
	// which names no account until one proves the address.
	UserID string
	// InvitationID is the account invitation whose link redeems an
	// invitation admission; "" on a claim.
	InvitationID string
	// ExpiresAtMs is when an invitation stops being redeemable; 0 on a
	// claim, which stands until it is redeemed or withdrawn.
	ExpiresAtMs int64
	CreatedAtMs int64
}

// ProjectMemberStore is the control-plane store of who belongs to which
// project. *pgrepo.ProjectStore satisfies it.
type ProjectMemberStore interface {
	// CreateOwnedProject creates a project, its creator's owner membership
	// and its first publishable credential in one transaction, and returns
	// ErrProjectCreationLimited when OwnerID already owns MaxOwned projects.
	// The count and the insert are serialized per owner, so concurrent
	// requests cannot both pass a limit only one fits under.
	CreateOwnedProject(ctx context.Context, req OwnedProjectRequest) (*MemberProject, error)
	// ListMemberProjects returns the ACTIVE projects userID is a member of,
	// oldest first.
	ListMemberProjects(ctx context.Context, userID string) ([]*MemberProject, error)
	// GetMemberProject returns projectID as userID sees it, or (nil, nil)
	// when userID is not a member of it, the project does not exist, or it is
	// suspended.
	GetMemberProject(ctx context.Context, projectID, userID string) (*MemberProject, error)
	// ProjectPublishableKey returns the public id of projectID's oldest
	// active publishable credential, or "" when it has none.
	ProjectPublishableKey(ctx context.Context, projectID string) (string, error)

	// AppointProjectOwner makes userID an owner of projectID and reports
	// whether that changed anything: an admin becomes an owner, an owner
	// stays one. ErrNotFound when there is no such project.
	AppointProjectOwner(ctx context.Context, projectID, userID string, nowMs int64) (appointed bool, err error)
	// ListProjectMembers returns projectID's members, oldest first.
	ListProjectMembers(ctx context.Context, projectID string) ([]*ProjectMember, error)
	// RemoveProjectMember ends userID's membership of projectID and returns
	// it as it stood, or (nil, nil) when there was none.
	RemoveProjectMember(ctx context.Context, projectID, userID string) (*ProjectMember, error)

	// SaveOwnerAdmission records adm, replacing the pending admission of the
	// same project, method and address, and writes its id back.
	SaveOwnerAdmission(ctx context.Context, adm *OwnerAdmission) error
	// ListOwnerAdmissions returns projectID's pending admissions, expired
	// invitations included, oldest first.
	ListOwnerAdmissions(ctx context.Context, projectID string) ([]*OwnerAdmission, error)
	// RemoveOwnerAdmission withdraws projectID's pending admission
	// admissionID and returns it as it stood, or (nil, nil) when there was
	// none.
	RemoveOwnerAdmission(ctx context.Context, projectID, admissionID string) (*OwnerAdmission, error)
	// OwnerInvitationAdmission returns the pending admission the account
	// invitation invitationID redeems, or (nil, nil).
	OwnerInvitationAdmission(ctx context.Context, invitationID string) (*OwnerAdmission, error)
	// RedeemOwnerInvitations makes userID an owner of every project that has
	// a pending invitation for that account at email, unexpired at nowMs, and
	// removes those admissions, in one transaction. It returns the projects.
	RedeemOwnerInvitations(ctx context.Context, userID, email string, nowMs int64) ([]string, error)
	// ClaimOwnerships makes userID an owner of every project that has a
	// pending claim for email and removes those claims, in one transaction.
	// A claim is taken by exactly one caller: of two accounts that prove the
	// address at once, one gets the project and the other gets nothing. It
	// returns the projects.
	ClaimOwnerships(ctx context.Context, userID, email string, nowMs int64) ([]string, error)
}

// ProjectSettingsStore is the part of the control-plane project store the
// console reads and writes a project's config through. See
// ControlPlaneProjectStore for the contract of its methods.
type ProjectSettingsStore interface {
	GetProjectConfig(ctx context.Context, projectID string) (configJSON string, version int64, err error)
	UpdateProjectConfig(ctx context.Context, projectID string, expectedVersion int64, configJSON string) (stored string, version int64, err error)
}

// ProjectScopeReader resolves a project by its id, as a request that named it
// would have resolved it. *pgrepo.ProjectStore satisfies it.
type ProjectScopeReader interface {
	// ResolveByID returns the active project projectID, read from the store
	// at the time of the call, or (nil, nil) when there is none or it is
	// suspended.
	ResolveByID(ctx context.Context, projectID string) (*ResolvedProject, error)
}

// PasswordResetSender mails an account of the request's project the link
// that lets its holder choose a new password. *AuthService satisfies it.
type PasswordResetSender interface {
	RequestPasswordReset(ctx context.Context, emailAddr string, params EmailLinkParams) error
}

// ProjectConsoleDeps is what the console service is built from.
type ProjectConsoleDeps struct {
	// DeveloperProjectID is the project whose accounts are console accounts
	// (GATEWAY_DEVELOPER_PROJECT_ID). Its config's console section is the
	// console's settings.
	DeveloperProjectID string
	// StaffProjectID is the project the host's own staff sign in to
	// (GATEWAY_STAFF_PROJECT_ID), "" when there is none. Like the developer
	// project it is the host's to manage and has no console members.
	StaffProjectID string
	Members        ProjectMemberStore
	Settings       ProjectSettingsStore
	// Projects reads the project an operator names: that it is active, and
	// what it is called.
	Projects ActiveProjectStore
	Scopes   ProjectScopeReader
	// AuthDomains reads a project's verified auth domains, which bound the
	// relying party an owner may give it.
	AuthDomains ProjectAuthDomainReader
	Users       UserDirectory
	// Accounts carries out what an owner does to a project's users, with the
	// logic the project's own admins use.
	Accounts *AdminService
	// Resets mails a user their password reset link.
	Resets PasswordResetSender
	// NonHumanIdentities carries out what an owner does to a project's
	// non-human identities, through the one chokepoint the project's own
	// callers and the operator pass. Nil leaves those RPCs unimplemented.
	NonHumanIdentities *AuthService
	// Repo is the boot repository; scoped to the developer project it is
	// where refuseHeldSession reads a session's recovery hold from.
	Repo Repository
	// MailDelivers reports whether the server's mailer delivers. An
	// invitation whose token goes only into its email is refused when it
	// does not.
	MailDelivers bool
	// Secrets writes and reports a project's integration secrets, for
	// SetProjectSecret and ListProjectSecrets. Nil leaves them unimplemented.
	Secrets *ProjectSecrets
	// ServerConfig is the configuration the server runs with, which decides
	// the choices a project's owners may make for their own project (the
	// host default of an integration) and the bounds their limits, caps and
	// retention must lie within. Nil lets them choose none of the former and
	// holds the latter to the compiled defaults.
	ServerConfig *config.Config
	// Notifier tells a project's owners, and whoever made the change, when it moves where its
	// emailed links point (see link_base_change.go). Nil tells no one.
	Notifier AccountNotifier
	Audit    *audit.Logger
	Logger   *zap.Logger
}

// ProjectConsoleService implements the project console (ADR-0022, ADR-0023):
// the RPCs a project's own members manage it with. Unlike
// ControlPlaneAdminService, which the operator's shared secret
// authenticates, every call here is made by a signed-in account of the
// developer project and authorized by that account's membership of the
// project it names. What the console allows beyond that is the console
// section of the developer project's config, read from the store on each
// call.
//
// It exists only where there is a control plane (postgres): on memory the app
// constructs none and the handler answers Unimplemented.
type ProjectConsoleService struct {
	// hostBounds is what the host lets a project choose for its limits and
	// retention: a member's settings write is held to it.
	hostBounds         HostBounds
	developerProjectID string
	staffProjectID     string
	members            ProjectMemberStore
	settings           ProjectSettingsStore
	projects           ActiveProjectStore
	scopes             ProjectScopeReader
	authDomains        ProjectAuthDomainReader
	users              UserDirectory
	accounts           *AdminService
	resets             PasswordResetSender
	nonHumanIdentities *AuthService
	// oidc runs the console's calls on a project's OpenID Connect clients
	// (WithOIDCProvider); nil makes them ErrOIDCProviderDisabled.
	oidc    *OIDCProviderService
	secrets *ProjectSecrets
	// webhooks and scim run the console's calls on a project's webhook
	// subscriptions and SCIM token (WithProjectRegistrations); nil leaves
	// them off.
	webhooks *ProjectWebhooks
	scim     *ProjectSCIM
	// resourceServers runs the console's calls on a project's resource
	// servers (WithResourceServers); nil makes them
	// ErrResourceServersUnmanaged.
	resourceServers *ProjectResourceServers
	serverConfig    *config.Config
	notifier        AccountNotifier
	repo            Repository
	mailDelivers    bool
	audit           *audit.Logger
	logger          *zap.Logger
	nowFunc         func() time.Time
}

// NewProjectConsoleService wires the console service. A nil logger or audit
// logger defaults to a no-op.
func NewProjectConsoleService(deps ProjectConsoleDeps) *ProjectConsoleService {
	logger := deps.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	auditLog := deps.Audit
	if auditLog == nil {
		auditLog = audit.NewLogger(nil, "", zap.NewNop())
	}
	return &ProjectConsoleService{
		hostBounds:         NewHostBounds(deps.ServerConfig),
		developerProjectID: deps.DeveloperProjectID,
		staffProjectID:     deps.StaffProjectID,
		members:            deps.Members,
		settings:           deps.Settings,
		projects:           deps.Projects,
		scopes:             deps.Scopes,
		authDomains:        deps.AuthDomains,
		users:              deps.Users,
		accounts:           deps.Accounts,
		resets:             deps.Resets,
		nonHumanIdentities: deps.NonHumanIdentities,
		secrets:            deps.Secrets,
		serverConfig:       deps.ServerConfig,
		notifier:           deps.Notifier,
		repo:               deps.Repo,
		mailDelivers:       deps.MailDelivers,
		audit:              auditLog,
		logger:             logger,
		nowFunc:            time.Now,
	}
}

// DeveloperProjectID is the project whose accounts are console accounts.
func (s *ProjectConsoleService) DeveloperProjectID() string {
	return s.developerProjectID
}

// PublishableKey is the developer project's publishable key: what the console
// page sends in X-Project-Key so its calls reach that project. "" when the
// project has none.
func (s *ProjectConsoleService) PublishableKey(ctx context.Context) (string, error) {
	return s.members.ProjectPublishableKey(ctx, s.developerProjectID)
}

// consoleSettings reads the console section of the developer project's stored
// config. It is read on each call, so a setting an operator changes governs
// the next one.
func (s *ProjectConsoleService) consoleSettings(ctx context.Context) (ProjectConsoleConfig, error) {
	configJSON, _, err := s.settings.GetProjectConfig(ctx, s.developerProjectID)
	if err != nil {
		return ProjectConsoleConfig{}, fmt.Errorf("reading the console settings: %w", err)
	}
	cfg, err := parseStoredConfig(configJSON)
	if err != nil {
		return ProjectConsoleConfig{}, err
	}
	return cfg.Console, nil
}

// consoleCaller is an account a console call was admitted for, with the
// console settings in force for the call.
type consoleCaller struct {
	user     *User
	settings ProjectConsoleConfig
}

// requireConsoleAccount admits callerID as a console account: a signed-in,
// active human of the developer project with a verified email. A project's
// settings decide who can sign in to it, so the rule is the one for owning a
// tenant (judgeTenantOwner), and an account another party controls, a
// tenant-managed one, is refused as on every path only a personal account
// may take.
//
// The request must have resolved to the developer project. A token is only
// ever checked against the project its request resolved to, so this is what
// stops an account of some other project, whose ids the developer project
// knows nothing of, from being read as a console account.
//
// An admitted account takes the projects an operator left for its address to
// claim (claimOwnerships) before the call goes on, so the call already sees
// them.
func (s *ProjectConsoleService) requireConsoleAccount(ctx context.Context, callerID string) (consoleCaller, error) {
	if callerID == "" {
		return consoleCaller{}, ErrUnauthenticated
	}
	scope := ProjectScopeFromContext(ctx)
	if scope == nil || scope.ProjectID != s.developerProjectID {
		return consoleCaller{}, fmt.Errorf("%w: the console takes an account of the server's developer project", ErrPermissionDenied)
	}
	caller, err := s.users.GetUserInProject(ctx, s.developerProjectID, callerID)
	if err != nil {
		return consoleCaller{}, err
	}
	if err := refuseManagedAccountPath(ctx, s.logger, s.developerProjectID, caller, "project_console"); err != nil {
		return consoleCaller{}, err
	}
	switch judgeTenantOwner(caller) {
	case notAnActiveHuman:
		return consoleCaller{}, fmt.Errorf("%w: only an active, signed-up human may use the console", ErrPermissionDenied)
	case ownerEmailUnverified:
		return consoleCaller{}, fmt.Errorf("%w: verify your email before using the console", ErrEmailVerificationRequired)
	}
	settings, err := s.consoleSettings(ctx)
	if err != nil {
		return consoleCaller{}, err
	}
	admitted := consoleCaller{user: caller, settings: settings}
	if err := s.claimOwnerships(ctx, admitted); err != nil {
		return consoleCaller{}, err
	}
	return admitted, nil
}

// requireConsoleChange is requireConsoleAccount for a call whose effect
// outlasts the session: creating a project, changing one's settings or
// acting on its users. A session a recovery hold binds, or whose recovery
// email is gone, is refused (refuseHeldSession), as it is for an admin's
// changes (requireAdminChange).
func (s *ProjectConsoleService) requireConsoleChange(ctx context.Context, callerID string, signIn SessionSignIn) (consoleCaller, error) {
	// The account check comes first: it is what establishes that the request
	// resolved to the developer project, whose repository holds the session.
	caller, err := s.requireConsoleAccount(ctx, callerID)
	if err != nil {
		return consoleCaller{}, err
	}
	repo := scopedRepository(ctx, s.repo, s.developerProjectID)
	if err := refuseHeldSession(ctx, repo, s.logger, callerID, signIn, s.nowFunc().UnixMilli()); err != nil {
		return consoleCaller{}, err
	}
	return caller, nil
}

// hostProject reports whether projectID is one of the projects the host
// keeps to itself: the developer project, whose accounts are the console's
// own, and the staff project, whose accounts are the host's staff. A member
// of either would manage who signs in to the console or to the host's own
// tools, so neither has members, whatever a row in the store says.
func (s *ProjectConsoleService) hostProject(projectID string) bool {
	return projectID == s.developerProjectID || (s.staffProjectID != "" && projectID == s.staffProjectID)
}

// requireMember returns projectID as its member callerID sees it. A project
// the caller does not belong to is refused exactly as one that does not
// exist, so the answer says nothing about other people's projects.
func (s *ProjectConsoleService) requireMember(ctx context.Context, callerID, projectID string) (*MemberProject, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	project, err := s.members.GetMemberProject(ctx, projectID, callerID)
	if err != nil {
		return nil, err
	}
	if project == nil || s.hostProject(projectID) {
		return nil, fmt.Errorf("%w: not a member of this project", ErrPermissionDenied)
	}
	return project, nil
}

// CreateProject creates a project callerID owns, with one publishable
// credential an application selects it by. The project has no access mode
// yet, and an unset mode denies all authentication (ProjectAccessConfig), so
// it serves nobody until its owner chooses one.
func (s *ProjectConsoleService) CreateProject(ctx context.Context, callerID string, signIn SessionSignIn, name, ip, userAgent string) (*MemberProject, error) {
	caller, err := s.requireConsoleChange(ctx, callerID, signIn)
	if err != nil {
		return nil, err
	}
	if !caller.settings.SelfServiceProjects {
		return nil, ErrSelfServiceProjectsDisabled
	}
	name, err = normalizeText("name", name, projectNameMaxRunes)
	if err != nil {
		return nil, err
	}

	project, err := s.members.CreateOwnedProject(ctx, OwnedProjectRequest{
		Name:           name,
		OwnerID:        callerID,
		MaxOwned:       caller.settings.maxProjectsPerAccount(),
		PublishableKey: NewPublishableKey(),
		NowMs:          s.nowFunc().UnixMilli(),
	})
	if errors.Is(err, ErrProjectCreationLimited) {
		s.auditProject(ctx, audit.EventProjectCreated, callerID, false, ip, userAgent, map[string]any{
			"reason": auditReasonProjectLimit,
		})
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	s.auditProject(ctx, audit.EventProjectCreated, callerID, true, ip, userAgent, map[string]any{
		"project_id": project.ID,
	})
	return project, nil
}

// NewPublishableKey mints the public id of a publishable credential: the key
// an application sends in X-Project-Key to select its project.
func NewPublishableKey() string {
	return publishableKeyPrefix + randomToken(adminPublicIDBytes)
}

// ListMyProjects returns the active projects callerID is a member of, and
// whether the console lets an account create one.
func (s *ProjectConsoleService) ListMyProjects(ctx context.Context, callerID string) (projects []*MemberProject, canCreate bool, err error) {
	caller, err := s.requireConsoleAccount(ctx, callerID)
	if err != nil {
		return nil, false, err
	}
	projects, err = s.members.ListMemberProjects(ctx, callerID)
	if err != nil {
		return nil, false, err
	}
	return projects, caller.settings.SelfServiceProjects, nil
}

// GetProjectSettings returns the member-editable part of projectID's config,
// the version it was read at, and the sections members may edit, so a caller
// can tell a section nobody has set from one that is not theirs.
func (s *ProjectConsoleService) GetProjectSettings(ctx context.Context, callerID, projectID string) (settingsJSON string, version int64, editable []string, err error) {
	caller, err := s.requireConsoleAccount(ctx, callerID)
	if err != nil {
		return "", 0, nil, err
	}
	project, err := s.requireMember(ctx, callerID, projectID)
	if err != nil {
		return "", 0, nil, err
	}
	configJSON, version, err := s.settings.GetProjectConfig(ctx, project.ID)
	if err != nil {
		return "", 0, nil, err
	}
	editable = editableSections(caller.settings.editableSettings())
	settingsJSON, err = MemberSettings(configJSON, editable)
	if err != nil {
		return "", 0, nil, err
	}
	return settingsJSON, version, editable, nil
}

// UpdateProjectSettings writes settingsJSON's sections into projectID's
// config, provided the config is still at expectedVersion, and returns the
// settings and version as stored. The merged config passes the same checks
// as an operator's UpsertProjectConfig before it is stored.
//
// The write is a single compare-and-swap on the version the member read, not
// the operator path's read-modify-write retry: a retry would re-apply the
// member's sections over a config they have not seen.
func (s *ProjectConsoleService) UpdateProjectSettings(
	ctx context.Context,
	callerID string, signIn SessionSignIn,
	projectID, settingsJSON string, expectedVersion int64,
	ip, userAgent string,
) (stored string, version int64, err error) {
	caller, err := s.requireConsoleChange(ctx, callerID, signIn)
	if err != nil {
		return "", 0, err
	}
	project, err := s.requireMember(ctx, callerID, projectID)
	if err != nil {
		return "", 0, err
	}
	editable := caller.settings.editableSettings()

	current, currentVersion, err := s.settings.GetProjectConfig(ctx, project.ID)
	if err != nil {
		return "", 0, err
	}
	if currentVersion != expectedVersion {
		return "", 0, ErrProjectConfigConflict
	}
	next, changed, err := ApplyMemberSettings(current, settingsJSON, editable)
	if err != nil {
		return "", 0, err
	}
	if err := validateProjectConfigWithin(current, next, s.hostBounds); err != nil {
		return "", 0, err
	}
	if err := s.refuseUnpermittedHostDefaults(project, current, next); err != nil {
		return "", 0, err
	}
	if err := refuseBoundSecretChanges(current, next); err != nil {
		return "", 0, err
	}
	if err := checkPasskeyWrite(ctx, s.authDomains, s.serverConfig, project.ID, current, next); err != nil {
		return "", 0, err
	}
	if err := checkNewHostKeys(current, next); err != nil {
		return "", 0, err
	}
	if err := checkNewEmailFromDomains(ctx, s.authDomains, project.ID, current, next); err != nil {
		return "", 0, err
	}
	movedBases, err := changedLinkBases(current, next)
	if err != nil {
		return "", 0, err
	}
	if len(movedBases) > 0 {
		if err := s.requireLinkBaseAuthority(ctx, ConsoleCall{CallerID: callerID, SignIn: signIn, ProjectID: project.ID}, project, caller); err != nil {
			return "", 0, err
		}
	}
	if len(changed) == 0 {
		// Nothing to store. Writing anyway would advance the version, and
		// with it refuse whoever else is editing for a change nobody made.
		stored, err = MemberSettings(current, editable)
		return stored, currentVersion, err
	}

	storedConfig, version, err := s.settings.UpdateProjectConfig(ctx, project.ID, expectedVersion, next)
	if err != nil {
		return "", 0, err
	}
	s.auditProject(ctx, audit.EventProjectSettingsUpdated, callerID, true, ip, userAgent, map[string]any{
		"project_id": project.ID,
		"sections":   changed,
	})
	auditLinkBaseChange(ctx, s.audit, project.ID, movedBases,
		audit.WithActor(callerID), audit.WithIP(ip), audit.WithUserAgent(userAgent))
	s.noticeOwners(ctx, project, callerID, caller.user, movedBases)
	stored, err = MemberSettings(storedConfig, editable)
	if err != nil {
		return "", 0, err
	}
	return stored, version, nil
}

// auditProject records a console event. The actor is the console account and
// the event lands under the developer project, where that account lives; the
// project acted on is in the details.
func (s *ProjectConsoleService) auditProject(ctx context.Context, event audit.EventType, callerID string, ok bool, ip, userAgent string, details map[string]any) {
	s.audit.Log(ctx, event,
		audit.WithActor(callerID), audit.WithTarget(callerID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent),
		audit.WithSuccess(ok), audit.WithDetails(details),
	)
}
