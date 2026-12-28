package connect

import (
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/apppassword"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/merging"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/tenant"
	"github.com/elloloop/identity/internal/words"
)

// ProjectSettings answers what an area asks about the sections of a project's settings that no area keeps.
type ProjectSettings = projectSettings

// NewProjectSettings reads the ways and the look from settings, and every other section through the services that keep
// it.
func NewProjectSettings(s *settings.Service, cfg *config.Config, auth *service.AuthService, console *service.ProjectConsoleService) *ProjectSettings {
	return &ProjectSettings{Service: s, cfg: cfg, auth: auth, console: console}
}

// NewProjectScopes puts the sections of one project in a context, for work that no request came with.
func NewProjectScopes(cfg *config.Config, resolver service.ProjectResolver) settings.Scopes {
	return projectScopes{cfg: cfg, resolver: resolver}
}

// ProjectApps reads how a project serves the apps of others.
type ProjectApps = projectApps

// NewProjectApps reads it from the project's scope, and for the host's own project from what is stored.
func NewProjectApps(cfg *config.Config, projects service.ProjectScopeReader, auth *service.AuthService) ProjectApps {
	return ProjectApps{cfg: cfg, projects: projects, auth: auth}
}

// NewOlderProving begins and finishes proofs for the calls of older apps.
func NewOlderProving(proofs *proof.Service) older.Proving { return olderProving{proofs: proofs} }

// Areas are the services whose calls this package answers.
type Areas struct {
	Accounts     *account.Service
	AppPasswords *apppassword.Service
	Apps         AppService
	Looks        AppLooks
	Assurance    Assurance
	Attached     identity.Attaching
	Connections  *connection.Service
	Directories  Directories
	Events       *event.Service
	Family       *family.Service
	Gate         *gate.Service
	Members      *member.Service
	Merging      *merging.Service
	Messages     messages
	NonHumans    *nonhuman.Service
	Offers       identity.Offers
	Older        *older.Service
	Programs     ProgramService
	Proofs       *proof.Service
	Sessions     *session.Service
	Settings     *settings.Service
	Tenants      *tenant.Service
	Words        *words.Service
	// Rows is asked about each row of a call that does the work of a smaller one for many.
	Rows *Edge
	// Console and Admin keep the projects themselves: making them, their credentials, their hostnames.
	Console *service.ProjectConsoleService
	Admin   *service.ControlPlaneAdminService
}

// areaCalls answers every call of the contract that an area serves. A handler that embeds it answers the rest itself:
// a method of its own wins, as it is one level nearer. A call that neither has is Unimplemented.
type areaCalls struct {
	unbuilt
	accountCalls
	appsCalls
	attachCalls
	connectionCalls
	directoryCalls
	familyCalls
	gateCalls
	memberCalls
	mergingCalls
	messageCalls
	nonHumanCalls
	olderCalls
	programCalls
	proofCalls
	sessionCalls
	settingsCalls
	tenantCalls
	wordsCalls
}

// Two areas that answer one call would hide each other, and this line would not compile.
var _ identityv1connect.IdentityServiceHandler = areaCalls{}

func newAreaCalls(a Areas) areaCalls {
	calls := areaCalls{
		accountCalls:    accountCalls{accounts: a.Accounts, sessions: a.Sessions, identities: a.NonHumans, assurance: a.Assurance},
		appsCalls:       appsCalls{apps: a.Apps, looks: a.Looks, offers: a.Offers},
		attachCalls:     attachCalls{attached: a.Attached},
		connectionCalls: connectionCalls{connections: a.Connections},
		directoryCalls:  directoryCalls{directories: a.Directories},
		familyCalls:     familyCalls{family: a.Family},
		gateCalls:       gateCalls{gate: a.Gate, events: a.Events, machines: a.NonHumans},
		memberCalls:     memberCalls{members: a.Members, words: a.Words, rows: a.Rows},
		mergingCalls:    mergingCalls{merging: a.Merging, appPasswords: a.AppPasswords},
		messageCalls:    messageCalls{messages: a.Messages},
		nonHumanCalls:   nonHumanCalls{nonHumans: a.NonHumans},
		olderCalls:      olderCalls{older: a.Older},
		programCalls:    programCalls{programs: a.Programs, looks: a.Words, offers: a.Offers, owners: ownersOf(a.Console)},
		proofCalls:      proofCalls{proof: a.Proofs},
		sessionCalls:    sessionCalls{sessions: a.Sessions},
		settingsCalls:   settingsCalls{settings: a.Settings, console: a.Console, admin: a.Admin},
		tenantCalls:     tenantCalls{tenants: a.Tenants},
		wordsCalls:      wordsCalls{words: a.Words},
	}
	calls.lists = struct {
		appsCalls
		mergingCalls
		programCalls
		sessionCalls
	}{calls.appsCalls, calls.mergingCalls, calls.programCalls, calls.sessionCalls}
	return calls
}
