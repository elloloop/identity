package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/pkg/audit"
)

// A project member's role. An owner created the project or was made one; an
// admin was added by an owner. Both may read and change the project's
// member-editable settings and manage its users.
const (
	ProjectRoleOwner = "owner"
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
	// ID is the new project's id, or "" for one the store makes.
	ID string
	// ConfigJSON is the configuration the project starts with, or "" for an
	// empty one.
	ConfigJSON string
	Name       string
	OwnerID    string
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

// ProjectStarts is what a new project's settings start as. *settings.Service
// satisfies it.
type ProjectStarts interface {
	// NewConfig returns the configuration projectID is created with: what the
	// host gives every project, written out.
	NewConfig(projectID string) (string, error)
}

// SettingsTrier says what a change of settings would do. *settings.Service
// satisfies it.
type SettingsTrier interface {
	// Try judges next as a write of it over version was would be judged, and
	// returns how many tenants it would leave that nobody could enter. It
	// stores nothing.
	Try(ctx context.Context, projectID string, was int64, next string) (int, error)
}

// ConsoleLeavers ends what a console account made in a project, when its
// place among the project's members ends. *nonhuman.Service satisfies it.
type ConsoleLeavers interface {
	// ConsoleLeft ends what the console account accountID made in the project
	// of ctx, in the transaction ctx is inside of.
	ConsoleLeft(ctx context.Context, accountID string) error
}

// ProjectScopeReader resolves a project by its id, as a request that named it
// would have resolved it. *pgrepo.ProjectStore satisfies it.
type ProjectScopeReader interface {
	// ResolveByID returns the project projectID, read from the store at the
	// time of the call, or (nil, nil) when there is none. A suspended one
	// says that it is (ResolvedProject.Suspended).
	ResolveByID(ctx context.Context, projectID string) (*ResolvedProject, error)
}

// activeProject is the project projectID as scopes reads it, or nil when
// there is none or it is suspended.
func activeProject(ctx context.Context, scopes ProjectScopeReader, projectID string) (*ResolvedProject, error) {
	resolved, err := scopes.ResolveByID(ctx, projectID)
	if err != nil || resolved == nil || resolved.Suspended {
		return nil, err
	}
	return resolved, nil
}

// OwnerAccounts finds, makes and mails the accounts of the developer project,
// which ctx is scoped to, where an operator names somebody by their address.
type OwnerAccounts interface {
	// AccountByAddress returns the account that signs in by address and has
	// proven it, or nil when there is none.
	AccountByAddress(ctx context.Context, address string) (*User, error)
	// InviteOwner returns the account that waits for whoever reads address,
	// made when there is none, with a new invitation for it, which ends the
	// one before. ErrOwnerHasAccount for an account that is set up.
	InviteOwner(ctx context.Context, address string) (OwnerInvitation, error)
	// MailOwner mails that invitation to own project, in the developer
	// project's own words and to its own page. sent is false where the mail
	// did not go out.
	MailOwner(ctx context.Context, invitation OwnerInvitation, project string) (sent bool, err error)
}

// OwnerInvitation is an invitation to own a project that is kept and not yet
// mailed.
type OwnerInvitation struct {
	ID          string
	Token       string
	ExpiresAtMs int64
	// Address is the invited one in its canonical form, Typed the one the
	// operator typed.
	UserID  string
	Address string
	Typed   string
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
	// Owners finds and invites whoever an operator makes the owner of a
	// project.
	Owners OwnerAccounts
	// MailDelivers reports whether the server's mailer delivers. An
	// invitation whose token goes only into its email is refused when it
	// does not.
	MailDelivers bool
	// Secrets writes and reports a project's integration secrets, for
	// SetProjectSecret and ListProjectSecrets. Nil leaves them unimplemented.
	Secrets *ProjectSecrets
	// Starts gives the settings a new project is created with. Nil creates
	// it with none.
	Starts ProjectStarts
	// Tries judges a change of settings that is only tried. Nil leaves such a
	// call unimplemented.
	Tries SettingsTrier
	// Leavers ends what an account made in a project it is removed from, and
	// InProject runs the removal and that in one transaction, with the
	// project in its context: an error of either undoes both. Without Leavers
	// a removal ends nothing else.
	Leavers   ConsoleLeavers
	InProject func(ctx context.Context, projectID string, do func(ctx context.Context) error) error
	// ServerConfig is the configuration the server runs with, which decides
	// the choices a project's owners may make for their own project (the
	// host default of an integration) and the bounds their limits, caps and
	// retention must lie within. Nil lets them choose none of the former and
	// holds the latter to the compiled defaults.
	ServerConfig *config.Config
	Audit        *audit.Logger
	Logger       *zap.Logger
	// Now is the clock what the console records is told by. Nil is the machine's.
	Now func() time.Time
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
	owners             OwnerAccounts
	secrets            *ProjectSecrets
	starts             ProjectStarts
	tries              SettingsTrier
	leavers            ConsoleLeavers
	inProject          func(ctx context.Context, projectID string, do func(ctx context.Context) error) error
	serverConfig       *config.Config
	mailDelivers       bool
	audit              *audit.Logger
	logger             *zap.Logger
	nowFunc            func() time.Time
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
	now := deps.Now
	if now == nil {
		now = time.Now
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
		owners:             deps.Owners,
		secrets:            deps.Secrets,
		starts:             deps.Starts,
		tries:              deps.Tries,
		leavers:            deps.Leavers,
		inProject:          deps.InProject,
		serverConfig:       deps.ServerConfig,
		mailDelivers:       deps.MailDelivers,
		audit:              auditLog,
		logger:             logger,
		nowFunc:            now,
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

// AllowsUserAction reports whether the console lets the owners of projects
// take action, one of the OwnerUserAction values, on their projects' users.
// The console's own project says so, whichever project ctx is scoped to.
func (s *ProjectConsoleService) AllowsUserAction(ctx context.Context, action string) (bool, error) {
	if !slices.Contains(ownerUserActions, action) {
		return false, fmt.Errorf("the console knows no action %q on a project's users", action)
	}
	console, err := s.consoleSettings(ctx)
	if err != nil {
		return false, err
	}
	return console.allowsUserAction(action), nil
}

// AllowsIntegration reports whether the console lets the owners of projects
// change integration, one of the OwnerIntegration values. The console's own
// project says so, whichever project ctx is scoped to.
func (s *ProjectConsoleService) AllowsIntegration(ctx context.Context, integration string) (bool, error) {
	if !slices.Contains(ownerIntegrations, integration) {
		return false, fmt.Errorf("the console knows no integration %q", integration)
	}
	console, err := s.consoleSettings(ctx)
	if err != nil {
		return false, err
	}
	return console.allowsIntegration(integration), nil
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
// The caller's token must be one of the developer project
// (callerProjectID). This is what stops an account of some other project,
// whose ids the developer project knows nothing of, from being read as a
// console account.
//
// An admitted account takes the projects an operator left for its address to
// claim (claimOwnerships) before the call goes on, so the call already sees
// them.
func (s *ProjectConsoleService) requireConsoleAccount(ctx context.Context, callerID string) (consoleCaller, error) {
	if callerID == "" {
		return consoleCaller{}, ErrUnauthenticated
	}
	if projectID := callerProjectID(ctx); projectID == "" || projectID != s.developerProjectID {
		return consoleCaller{}, fmt.Errorf("%w: the console takes an account of the server's developer project", ErrPermissionDenied)
	}
	ctx, err := s.inConsole(ctx)
	if err != nil {
		return consoleCaller{}, err
	}
	caller, err := s.users.GetUserInProject(ctx, s.developerProjectID, callerID)
	if err != nil {
		return consoleCaller{}, err
	}
	if err := refuseManagedAccountPath(s.logger, s.developerProjectID, caller, "project_console"); err != nil {
		return consoleCaller{}, err
	}
	switch judgeTenantOwner(caller) {
	case notAnActiveHuman:
		return consoleCaller{}, fmt.Errorf("%w: only an active, signed-up human may use the console", ErrPermissionDenied)
	case ownerEmailUnverified:
		return consoleCaller{}, fmt.Errorf("%w: verify your email before using the console", ErrEmailVerificationRequired)
	}
	console, err := s.consoleSettings(ctx)
	if err != nil {
		return consoleCaller{}, err
	}
	admitted := consoleCaller{user: caller, settings: console}
	if err := s.claimOwnerships(ctx, admitted); err != nil {
		return consoleCaller{}, err
	}
	return admitted, nil
}

// callerProjectID is the project of the caller's token. A call can be about
// another project than the one its caller signed in to, and then ctx is
// scoped to the former and says of its caller which the latter is
// (identity.CallerOf). Where it names no caller, the token was checked
// against the project the request resolved to. "" where there is neither.
func callerProjectID(ctx context.Context) string {
	if caller := identity.CallerOf(ctx); caller.ProjectID != "" || caller.UserID != "" {
		return caller.ProjectID
	}
	if scope := ProjectScopeFromContext(ctx); scope != nil {
		return scope.ProjectID
	}
	return ""
}

// inConsole returns ctx scoped to the console's own project, where its
// accounts live and what they do is audited.
func (s *ProjectConsoleService) inConsole(ctx context.Context) (context.Context, error) {
	if scope := ProjectScopeFromContext(ctx); scope != nil && scope.ProjectID == s.developerProjectID {
		return ctx, nil
	}
	return s.projectContext(ctx, s.developerProjectID)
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
	if err := requireProjectNamed(projectID); err != nil {
		return nil, err
	}
	projectID = strings.TrimSpace(projectID)
	project, err := s.members.GetMemberProject(ctx, projectID, callerID)
	if err != nil {
		return nil, err
	}
	if project == nil || s.hostProject(projectID) {
		return nil, fmt.Errorf("%w: not a member of this project", ErrPermissionDenied)
	}
	return project, nil
}

// requireProjectNamed refuses a call that says not which project it is about.
// Each call that names one asks this before it reads the caller's account.
func requireProjectNamed(projectID string) error {
	if strings.TrimSpace(projectID) == "" {
		return fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	return nil
}

// newProjectConfig makes the id of a new project and the configuration
// starts gives it, both of which the store writes in one row, so the project
// is never there without its settings. Both are empty where starts is nil:
// the store then makes the id.
func newProjectConfig(starts ProjectStarts) (id, configJSON string, err error) {
	if starts == nil {
		return "", "", nil
	}
	id = identity.NewID()
	configJSON, err = starts.NewConfig(id)
	if err != nil {
		return "", "", fmt.Errorf("making the settings a project starts with: %w", err)
	}
	return id, configJSON, nil
}

// CreateProject creates a project callerID owns, with one publishable
// credential an application selects it by. The project has no access mode
// yet, and an unset mode denies all authentication (ProjectAccessConfig), so
// it serves nobody until its owner chooses one.
func (s *ProjectConsoleService) CreateProject(ctx context.Context, callerID, name, ip, userAgent string) (*MemberProject, error) {
	caller, err := s.requireConsoleAccount(ctx, callerID)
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

	id, configJSON, err := newProjectConfig(s.starts)
	if err != nil {
		return nil, err
	}
	project, err := s.members.CreateOwnedProject(ctx, OwnedProjectRequest{
		ID:             id,
		ConfigJSON:     configJSON,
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
// the version it was read at, and the sections a save may change now, so a
// caller can tell a section nobody has set from one that is not theirs.
func (s *ProjectConsoleService) GetProjectSettings(ctx context.Context, callerID, projectID string) (settingsJSON string, version int64, editable []string, err error) {
	if err := requireProjectNamed(projectID); err != nil {
		return "", 0, nil, err
	}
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
	editable, err = sectionsNow(configJSON, editable)
	if err != nil {
		return "", 0, nil, err
	}
	return settingsJSON, version, editable, nil
}

// settingsChange is one change of a project's settings, worked into its
// config and judged, and not stored.
type settingsChange struct {
	// current is the config the change was made to, and version its version.
	current string
	version int64
	next    string
	// sections are the ones that differ, and moved what the audit line says of
	// the address of the project's links (linkBaseMoved).
	sections []string
	moved    map[string]any
}

// judgeSettings works settingsJSON's sections into project's config, provided
// that is still at expectedVersion, and holds the result to the checks an
// operator's UpsertProjectConfig passes and to what the host keeps from
// owners. editable are the sections members may change.
func (s *ProjectConsoleService) judgeSettings(ctx context.Context, project *MemberProject, editable []string, settingsJSON string, expectedVersion int64) (settingsChange, error) {
	current, version, err := s.settings.GetProjectConfig(ctx, project.ID)
	if err != nil {
		return settingsChange{}, err
	}
	if version != expectedVersion {
		return settingsChange{}, ErrProjectConfigConflict
	}
	next, sections, err := ApplyMemberSettings(current, settingsJSON, editable)
	if err != nil {
		return settingsChange{}, err
	}
	if err := validateProjectConfigWithin(current, next, s.hostBounds); err != nil {
		return settingsChange{}, err
	}
	if err := refuseOwnersSettings(project, current, next); err != nil {
		return settingsChange{}, err
	}
	if err := s.refuseUnpermittedHostDefaults(project, current, next); err != nil {
		return settingsChange{}, err
	}
	if err := refuseBoundSecretChanges(current, next); err != nil {
		return settingsChange{}, err
	}
	if err := checkPasskeyWrite(ctx, s.authDomains, s.serverConfig, project.ID, current, next); err != nil {
		return settingsChange{}, err
	}
	if err := checkNewHostKeys(current, next); err != nil {
		return settingsChange{}, err
	}
	moved, err := linkBaseMoved(project.ID, current, next)
	if err != nil {
		return settingsChange{}, err
	}
	return settingsChange{current: current, version: version, next: next, sections: sections, moved: moved}, nil
}

// UpdateProjectSettings writes settingsJSON's sections into projectID's
// config, provided the config is still at expectedVersion, and returns the
// settings and version as stored. The merged config passes the same checks
// as an operator's UpsertProjectConfig before it is stored. With tryOnly it
// is judged and not stored: the settings and version returned are the ones
// there are, and left is how many tenants the change would leave that nobody
// could enter. A change that leaves any is refused, so without tryOnly left
// is 0.
//
// The write is a single compare-and-swap on the version the member read, not
// the operator path's read-modify-write retry: a retry would re-apply the
// member's sections over a config they have not seen.
func (s *ProjectConsoleService) UpdateProjectSettings(
	ctx context.Context,
	callerID, projectID, settingsJSON string, expectedVersion int64, tryOnly bool,
	ip, userAgent string,
) (stored string, version int64, left int, err error) {
	if err := requireProjectNamed(projectID); err != nil {
		return "", 0, 0, err
	}
	caller, err := s.requireConsoleAccount(ctx, callerID)
	if err != nil {
		return "", 0, 0, err
	}
	project, err := s.requireMember(ctx, callerID, projectID)
	if err != nil {
		return "", 0, 0, err
	}
	editable := caller.settings.editableSettings()
	change, err := s.judgeSettings(ctx, project, editable, settingsJSON, expectedVersion)
	if err != nil {
		return "", 0, 0, err
	}
	if tryOnly {
		if left, err = s.tryChange(ctx, project.ID, change); err != nil {
			return "", 0, 0, err
		}
	}
	if tryOnly || len(change.sections) == 0 {
		// Nothing to store. Writing what changes nothing would advance the
		// version, and with it refuse whoever else is editing.
		if stored, err = MemberSettings(change.current, editable); err != nil {
			return "", 0, 0, err
		}
		return stored, change.version, left, nil
	}

	console, err := s.inConsole(ctx)
	if err != nil {
		return "", 0, 0, err
	}
	storedConfig, version, err := s.settings.UpdateProjectConfig(ctx, project.ID, expectedVersion, change.next)
	if err != nil {
		return "", 0, 0, err
	}
	s.auditProject(console, audit.EventProjectSettingsUpdated, callerID, true, ip, userAgent, map[string]any{
		"project_id": project.ID,
		"sections":   change.sections,
	})
	auditLinkBaseMoved(console, s.audit, project.ID, change.moved,
		audit.WithActor(callerID), audit.WithIP(ip), audit.WithUserAgent(userAgent))
	if stored, err = MemberSettings(storedConfig, editable); err != nil {
		return "", 0, 0, err
	}
	return stored, version, 0, nil
}

// tryChange returns how many tenants of projectID change would leave that
// nobody could enter.
func (s *ProjectConsoleService) tryChange(ctx context.Context, projectID string, change settingsChange) (int, error) {
	if s.tries == nil {
		return 0, ErrUnimplemented
	}
	left, err := s.tries.Try(ctx, projectID, change.version, change.next)
	if errors.Is(err, settings.ErrConflict) {
		return 0, ErrProjectConfigConflict
	}
	return left, err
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

// UserDirectory reads one account of a project, for the console and for the
// staff. The request's project is named on every read: an account is found
// where it is, never in the deployment's default project.
type UserDirectory interface {
	GetUserInProject(ctx context.Context, projectID, userID string) (*User, error)
}

// ErrManagedAccount refuses, to an account a tenant manages, an operation
// only a human's own account may take: the tenant that manages it decides
// what it holds, where it belongs and when it ends. Mapped to
// CodePermissionDenied.
var ErrManagedAccount = errors.New("managed_account: this account is managed by its organization; ask one of its owners or admins")

// refuseManagedAccountPath refuses user, with ErrManagedAccount, when a
// tenant manages it, logging the refusal as managed_account_refused with
// path; nil for a personal account.
func refuseManagedAccountPath(logger *zap.Logger, projectID string, user *User, path string) error {
	if user == nil || user.ManagedByTenantID == "" {
		return nil
	}
	logManagedAccountRefused(logger, projectID, user.ManagedByTenantID, user.ID, path)
	return ErrManagedAccount
}

// logManagedAccountRefused records a refusal of a managed account: its
// project, tenant and id, and the path that refused it, nothing else.
func logManagedAccountRefused(logger *zap.Logger, projectID, tenantID, userID, path string) {
	logger.Info("managed_account_refused",
		zap.String("project_id", projectID), zap.String("tenant_id", tenantID),
		zap.String("user_id", userID), zap.String("surface", path))
}
