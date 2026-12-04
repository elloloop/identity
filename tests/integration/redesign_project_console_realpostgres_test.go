//go:build integration && realpostgres

package integration

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

// consoleTestProjectLimit is the per-account project limit the console
// harness runs with, small enough for a test to reach.
const consoleTestProjectLimit = 2

// consoleHarness is the redesign harness with the project console on and a
// developer project beside the default one.
type consoleHarness struct {
	*RedesignHarness
	// DeveloperProjectID is the project console accounts belong to, and
	// DeveloperKey a publishable key of it.
	DeveloperProjectID string
	DeveloperKey       string
	operator           identityconnectgen.IdentityServiceClient
}

// startConsoleHarness boots the redesign harness with the project console
// on. The server creates the developer project at boot with no access mode;
// the operator then opens it and stores console as its console settings.
// Project resolution is uncached, so a setting saved governs the very next
// request rather than the first one after the cache's lifetime.
func startConsoleHarness(t *testing.T, console string) *consoleHarness {
	t.Helper()
	h := &consoleHarness{}
	h.RedesignHarness = startRedesignHarnessWith(t, func(c *config.Config) {
		c.ConsoleEnabled = true
		c.DeveloperProjectID = c.DefaultProjectID + "-developers"
		c.ProjectResolutionCacheTTLSeconds = 0
		h.DeveloperProjectID = c.DeveloperProjectID
	})
	h.operator = h.adminClient(harnessAdminSecret)
	minted, err := h.operator.AdminCreateProjectCredential(context.Background(), connect.NewRequest(&identitypb.AdminCreateProjectCredentialRequest{
		ProjectId: h.DeveloperProjectID, Kind: service.CredentialKindPublishable,
	}))
	if err != nil {
		t.Fatalf("minting a key for the developer project: %v", err)
	}
	h.DeveloperKey = minted.Msg.GetPublicId()
	h.configureDevelopers(t, "open", console)
	return h
}

// configureDevelopers stores the developer project's access mode and console
// settings, as an operator does.
func (h *consoleHarness) configureDevelopers(t *testing.T, accessMode, console string) {
	t.Helper()
	if _, err := h.operator.UpsertProjectConfig(context.Background(), connect.NewRequest(&identitypb.UpsertProjectConfigRequest{
		ProjectId:  h.DeveloperProjectID,
		ConfigJson: fmt.Sprintf(`{"access":{"mode":%q},"console":%s}`, accessMode, console),
	})); err != nil {
		t.Fatalf("configuring the developer project: %v", err)
	}
}

// developerClient is a client of the developer project: every call carries
// its key, as the console page's do, and token when one is given.
func (h *consoleHarness) developerClient(token string) identityconnectgen.IdentityServiceClient {
	return identityconnectgen.NewIdentityServiceClient(&redesignHTTPClient{
		base: h.HTTP, token: token, headers: map[string]string{middleware.ProjectKeyHeader: h.DeveloperKey},
	}, h.BaseURL)
}

// developer signs up a console account at addr, verifies its email and
// returns a client carrying its token, and its user id.
func (h *consoleHarness) developer(t *testing.T, addr string) (identityconnectgen.IdentityServiceClient, string) {
	t.Helper()
	anonymous := h.developerClient("")
	signup, err := anonymous.PasswordSignup(context.Background(), connect.NewRequest(&identitypb.PasswordSignupRequest{
		Email: addr, Password: validPassword,
	}))
	if err != nil {
		t.Fatalf("PasswordSignup(%s): %v", addr, err)
	}
	verifyMailedEmail(t, h.RedesignHarness, anonymous, addr)
	return h.developerClient(signup.Msg.GetAccessToken()), signup.Msg.GetUser().GetId()
}

func consoleAddress(label string) string {
	return fmt.Sprintf("%s-%d@example.com", label, time.Now().UnixNano())
}

// members returns what the operator sees on projectID: its members by user
// id, and its pending appointments.
func (h *consoleHarness) members(t *testing.T, projectID string) (map[string]string, []*identitypb.PendingProjectOwner) {
	t.Helper()
	listed, err := h.operator.AdminListProjectMembers(context.Background(), connect.NewRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: projectID}))
	if err != nil {
		t.Fatalf("AdminListProjectMembers(%s): %v", projectID, err)
	}
	roles := map[string]string{}
	for _, m := range listed.Msg.GetMembers() {
		roles[m.GetUserId()] = m.GetRole()
	}
	return roles, listed.Msg.GetPending()
}

// projectIDs are the ids of the projects client's account is a member of.
func projectIDs(t *testing.T, client identityconnectgen.IdentityServiceClient) []string {
	t.Helper()
	listed, err := client.ListMyProjects(context.Background(), connect.NewRequest(&identitypb.ListMyProjectsRequest{}))
	if err != nil {
		t.Fatalf("ListMyProjects: %v", err)
	}
	var ids []string
	for _, p := range listed.Msg.GetProjects() {
		ids = append(ids, p.GetProjectId())
	}
	return ids
}

// auditEventIn waits for an event of eventType about userID in projectID's
// audit log.
func auditEventIn(t *testing.T, h *consoleHarness, projectID, userID, eventType string) *service.AuditEvent {
	t.Helper()
	repo := h.Stores.users.WithProject(projectID)
	deadline := time.Now().Add(5 * time.Second)
	for {
		events, err := repo.ListAuditEventsForUser(context.Background(), userID, 100)
		if err != nil {
			t.Fatalf("ListAuditEventsForUser(%s): %v", userID, err)
		}
		for _, e := range events {
			if e.EventType == eventType {
				return e
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s audit event for %s in project %s within the deadline", eventType, userID, projectID)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestRedesign_ProjectConsole_EndToEnd: a console account, which is an
// account of the developer project and of no other, creates a project, which
// admits nobody until its owner sets an access mode through the console;
// after that an application selects the project by its publishable key and
// people sign up into it. Nobody but the project's members reaches its
// settings, and the operator's path sees what the owner stored.
func TestRedesign_ProjectConsole_EndToEnd(t *testing.T) {
	h := startConsoleHarness(t, fmt.Sprintf(`{"self_service_projects":true,"max_projects_per_account":%d}`, consoleTestProjectLimit))
	ctx := context.Background()
	owner, ownerID := h.developer(t, consoleAddress("console-owner"))

	listed, err := owner.ListMyProjects(ctx, connect.NewRequest(&identitypb.ListMyProjectsRequest{}))
	if err != nil {
		t.Fatalf("ListMyProjects: %v", err)
	}
	if len(listed.Msg.GetProjects()) != 0 || !listed.Msg.GetCanCreateProject() {
		t.Fatalf("a new console account: projects=%d can_create=%v, want none and true",
			len(listed.Msg.GetProjects()), listed.Msg.GetCanCreateProject())
	}

	// An account of the default project is not a console account.
	defaultAccount, _ := consoleAccount(t, h.RedesignHarness, "default-account")
	_, err = defaultAccount.ListMyProjects(ctx, connect.NewRequest(&identitypb.ListMyProjectsRequest{}))
	requireConnectCode(t, "a default-project account at the console", err, connect.CodePermissionDenied)

	created, err := owner.CreateProject(ctx, connect.NewRequest(&identitypb.CreateProjectRequest{Name: "Acme Storefront"}))
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	project := created.Msg.GetProject()
	if project.GetProjectId() == "" || project.GetProjectId() == h.ProjectID || project.GetProjectId() == h.DeveloperProjectID {
		t.Fatalf("project id = %q, want a new project", project.GetProjectId())
	}
	if project.GetName() != "Acme Storefront" || project.GetRole() != service.ProjectRoleOwner || project.GetPublishableKey() == "" {
		t.Fatalf("project = %+v, want the name, the owner role and a publishable key", project)
	}
	if got := projectIDs(t, owner); len(got) != 1 || got[0] != project.GetProjectId() {
		t.Fatalf("listed projects = %v, want the one just created", got)
	}

	// The application's view: the publishable key selects the project.
	app := h.ClientWithHost("", map[string]string{middleware.ProjectKeyHeader: project.GetPublishableKey()})
	signupInProject := func(label string) (*connect.Response[identitypb.PasswordSignupResponse], error) {
		return app.PasswordSignup(ctx, connect.NewRequest(&identitypb.PasswordSignupRequest{
			Email: consoleAddress(label), Password: validPassword,
		}))
	}
	// A new project holds to the compiled defaults, which require a verified
	// email, and sends none until its source says so: sign-up is refused for that
	// before its access mode is even read.
	_, err = signupInProject("too-early")
	requireConnectCode(t, "signing up to a project that sends no email and requires a verified one", err, connect.CodeFailedPrecondition)

	read, err := owner.GetProjectSettings(ctx, connect.NewRequest(&identitypb.GetProjectSettingsRequest{ProjectId: project.GetProjectId()}))
	if err != nil {
		t.Fatalf("GetProjectSettings: %v", err)
	}
	if read.Msg.GetSettingsJson() != "{}" {
		t.Fatalf("a new project's settings = %s, want {}", read.Msg.GetSettingsJson())
	}
	if got := strings.Join(read.Msg.GetEditableSections(), ","); !strings.Contains(got, "access") || strings.Contains(got, "oauth") {
		t.Fatalf("editable sections = %s, want the default list", got)
	}

	update := func(client identityconnectgen.IdentityServiceClient, settings string, version int64) (*connect.Response[identitypb.UpdateProjectSettingsResponse], error) {
		return client.UpdateProjectSettings(ctx, connect.NewRequest(&identitypb.UpdateProjectSettingsRequest{
			ProjectId: project.GetProjectId(), SettingsJson: settings, ExpectedVersion: version,
		}))
	}
	_, err = update(owner, `{"oauth":{"hub":true}}`, read.Msg.GetVersion())
	requireConnectCode(t, "writing an operator's section", err, connect.CodeInvalidArgument)
	_, err = update(owner, `{"accounts":{"domain":"example.com"}}`, read.Msg.GetVersion())
	requireConnectCode(t, "writing an operator's field", err, connect.CodeInvalidArgument)
	_, err = update(owner, `{"console":{"self_service_projects":true}}`, read.Msg.GetVersion())
	requireConnectCode(t, "writing the console's own settings", err, connect.CodeInvalidArgument)

	updated, err := update(owner, `{"access":{"mode":"open"},"tenants":{"self_service":true}}`, read.Msg.GetVersion())
	if err != nil {
		t.Fatalf("UpdateProjectSettings: %v", err)
	}
	if updated.Msg.GetVersion() <= read.Msg.GetVersion() {
		t.Fatalf("version %d did not advance past %d", updated.Msg.GetVersion(), read.Msg.GetVersion())
	}
	_, err = update(owner, `{"access":{"mode":"closed"}}`, read.Msg.GetVersion())
	requireConnectCode(t, "writing with the version read before the last write", err, connect.CodeAborted)

	// The owner's access choice now governs the project. The server's mail relay
	// and sign-in policy are the operator's to assign, so the operator does (the
	// owner's settings above stay as they are).
	if _, err := h.operator.UpsertProjectConfig(ctx, connect.NewRequest(&identitypb.UpsertProjectConfigRequest{
		ProjectId: project.GetProjectId(), ConfigJson: `{"access":{"mode":"open"},"tenants":{"self_service":true},"email_delivery":{"source":"host_default"},` + hostPolicySources + `}`,
	})); err != nil {
		t.Fatalf("giving the project the server's mail relay and sign-in policy: %v", err)
	}
	joined, err := signupInProject("customer")
	if err != nil {
		t.Fatalf("signing up to the project after its owner opened it: %v", err)
	}
	if got := decodeTokenProjectClaim(t, joined.Msg.GetAccessToken()); got != project.GetProjectId() {
		t.Fatalf("the customer signed up into project %q, want %q", got, project.GetProjectId())
	}

	// A customer of the project is not a console account: their token is the
	// new project's, and the console takes the developer project's only,
	// whichever project the request names.
	for name, key := range map[string]string{"its own project": project.GetPublishableKey(), "the developer project": h.DeveloperKey} {
		customer := identityconnectgen.NewIdentityServiceClient(&redesignHTTPClient{
			base: h.HTTP, token: joined.Msg.GetAccessToken(), headers: map[string]string{middleware.ProjectKeyHeader: key},
		}, h.BaseURL)
		_, err = customer.ListMyProjects(ctx, connect.NewRequest(&identitypb.ListMyProjectsRequest{}))
		if err == nil {
			t.Fatalf("a customer's token reached the console through %s", name)
		}
		if _, err = update(customer, `{"access":{"mode":"closed"}}`, updated.Msg.GetVersion()); err == nil {
			t.Fatalf("a customer changed the project's settings through %s", name)
		}
	}

	// Another console account is not a member of this project.
	stranger, _ := h.developer(t, consoleAddress("console-stranger"))
	_, err = stranger.GetProjectSettings(ctx, connect.NewRequest(&identitypb.GetProjectSettingsRequest{ProjectId: project.GetProjectId()}))
	requireConnectCode(t, "another account reading the settings", err, connect.CodePermissionDenied)
	_, err = update(stranger, `{"access":{"mode":"closed"}}`, updated.Msg.GetVersion())
	requireConnectCode(t, "another account changing the settings", err, connect.CodePermissionDenied)
	if got := projectIDs(t, stranger); len(got) != 0 {
		t.Fatalf("another account's projects = %v, want none", got)
	}

	// The operator's path is unchanged and sees what the owner stored.
	stored, err := h.operator.GetProjectConfig(ctx, connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: project.GetProjectId()}))
	if err != nil {
		t.Fatalf("operator GetProjectConfig: %v", err)
	}
	parsed, err := service.ParseProjectConfig(stored.Msg.GetConfigJson())
	if err != nil {
		t.Fatalf("stored config does not parse: %v", err)
	}
	if parsed.Access.Mode != "open" || !parsed.Tenants.SelfService {
		t.Fatalf("stored config = %s, want the owner's access mode and tenant setting", stored.Msg.GetConfigJson())
	}

	// The limit: one more project fits, a third does not.
	if _, err := owner.CreateProject(ctx, connect.NewRequest(&identitypb.CreateProjectRequest{Name: "Acme Support"})); err != nil {
		t.Fatalf("a second project under a limit of %d: %v", consoleTestProjectLimit, err)
	}
	_, err = owner.CreateProject(ctx, connect.NewRequest(&identitypb.CreateProjectRequest{Name: "Acme Labs"}))
	requireConnectCode(t, "a project past the account's limit", err, connect.CodeResourceExhausted)

	// The switch is the stored setting: turned off, it holds from the next
	// call, while signing in and the projects already owned are untouched.
	h.configureDevelopers(t, "open", `{"self_service_projects":false}`)
	_, err = stranger.CreateProject(ctx, connect.NewRequest(&identitypb.CreateProjectRequest{Name: "Acme Later"}))
	requireConnectCode(t, "creating a project with the setting off", err, connect.CodeFailedPrecondition)
	if got := projectIDs(t, owner); len(got) != consoleTestProjectLimit {
		t.Fatalf("the owner's projects after the setting went off = %v", got)
	}

	// Console events land in the developer project's log, where the actor
	// lives.
	event := auditEventIn(t, h, h.DeveloperProjectID, ownerID, string(audit.EventProjectSettingsUpdated))
	if event.ActorUserID != ownerID || !event.Success || event.Details["project_id"] != project.GetProjectId() {
		t.Fatalf("project_settings_updated = %+v, want a success by the owner naming the project", event)
	}
}

// TestRedesign_ProjectConsole_OwnerManagesUsers: a project's owner reads and
// acts on the project's users through the console, each action recorded in
// the project's own log; nobody else does, and the server's settings decide
// which actions an owner has.
func TestRedesign_ProjectConsole_OwnerManagesUsers(t *testing.T) {
	everything := `{"self_service_projects":true,"owner_user_actions":["invite","deactivate","reactivate","send_password_reset","set_role","delete"]}`
	h := startConsoleHarness(t, everything)
	ctx := context.Background()
	owner, ownerID := h.developer(t, consoleAddress("users-owner"))
	stranger, _ := h.developer(t, consoleAddress("users-stranger"))

	created, err := owner.CreateProject(ctx, connect.NewRequest(&identitypb.CreateProjectRequest{Name: "Acme Files"}))
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	projectID, projectKey := created.Msg.GetProject().GetProjectId(), created.Msg.GetProject().GetPublishableKey()
	if _, err := owner.UpdateProjectSettings(ctx, connect.NewRequest(&identitypb.UpdateProjectSettingsRequest{
		ProjectId: projectID, SettingsJson: `{"access":{"mode":"open"}}`,
	})); err != nil {
		t.Fatalf("opening the project: %v", err)
	}
	// A project sends email through the host's relay only once its source says
	// so, and which projects may is the operator's to assign. It has no address
	// to mail links on until it names one, and moving one takes an owner's
	// second-factor session. So the operator sets both (the owner's settings
	// above stay as they are).
	if _, err := h.operator.UpsertProjectConfig(ctx, connect.NewRequest(&identitypb.UpsertProjectConfigRequest{
		ProjectId: projectID,
		ConfigJson: `{"access":{"mode":"open"},"email_delivery":{"source":"host_default"},` +
			`"links":{"app_base_url":"https://app.acme.example.test"},` + hostPolicySources + `}`,
	})); err != nil {
		t.Fatalf("giving the project the host's mail relay and naming its app address: %v", err)
	}
	app := h.ClientWithHost("", map[string]string{middleware.ProjectKeyHeader: projectKey})
	customerAddr := consoleAddress("customer")
	signup, err := app.PasswordSignup(ctx, connect.NewRequest(&identitypb.PasswordSignupRequest{Email: customerAddr, Password: validPassword}))
	if err != nil {
		t.Fatalf("customer sign-up: %v", err)
	}
	customerID := signup.Msg.GetUser().GetId()

	listed, err := owner.ListProjectUsers(ctx, connect.NewRequest(&identitypb.ListProjectUsersRequest{ProjectId: projectID, Search: "customer"}))
	if err != nil {
		t.Fatalf("ListProjectUsers: %v", err)
	}
	if len(listed.Msg.GetUsers()) != 1 || listed.Msg.GetUsers()[0].GetUserId() != customerID || listed.Msg.GetUsers()[0].GetEmail() != customerAddr {
		t.Fatalf("users = %+v, want the customer", listed.Msg.GetUsers())
	}
	if len(listed.Msg.GetAllowedActions()) != 6 {
		t.Fatalf("allowed actions = %v, want all six", listed.Msg.GetAllowedActions())
	}
	// The project's users are its own: no console account is among them.
	all, err := owner.ListProjectUsers(ctx, connect.NewRequest(&identitypb.ListProjectUsersRequest{ProjectId: projectID}))
	if err != nil || all.Msg.GetTotalCount() != 1 {
		t.Fatalf("every user of the project: %+v (err %v), want the one customer", all.Msg.GetUsers(), err)
	}

	// Nobody but a member reads or acts on them.
	_, err = stranger.ListProjectUsers(ctx, connect.NewRequest(&identitypb.ListProjectUsersRequest{ProjectId: projectID}))
	requireConnectCode(t, "another console account listing the users", err, connect.CodePermissionDenied)
	_, err = stranger.DeactivateProjectUser(ctx, connect.NewRequest(&identitypb.DeactivateProjectUserRequest{ProjectId: projectID, UserId: customerID}))
	requireConnectCode(t, "another console account deactivating a user", err, connect.CodePermissionDenied)
	// An owner reaches only their own project's accounts: a console account's
	// id names nothing there.
	_, err = owner.GetProjectUser(ctx, connect.NewRequest(&identitypb.GetProjectUserRequest{ProjectId: projectID, UserId: ownerID}))
	requireConnectCode(t, "reading an account of another project", err, connect.CodeNotFound)

	role, err := owner.SetProjectUserRole(ctx, connect.NewRequest(&identitypb.SetProjectUserRoleRequest{ProjectId: projectID, UserId: customerID, Role: "admin"}))
	if err != nil || role.Msg.GetUser().GetRole() != "admin" {
		t.Fatalf("SetProjectUserRole: %+v, %v", role, err)
	}
	if event := auditEventIn(t, h, projectID, customerID, string(audit.EventUserRoleChanged)); event.ActorUserID != ownerID {
		t.Fatalf("user_role_changed actor = %q, want the owner %q", event.ActorUserID, ownerID)
	}

	if _, err := owner.DeactivateProjectUser(ctx, connect.NewRequest(&identitypb.DeactivateProjectUserRequest{ProjectId: projectID, UserId: customerID, Reason: "left"})); err != nil {
		t.Fatalf("DeactivateProjectUser: %v", err)
	}
	_, err = app.PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: customerAddr, Password: validPassword}))
	if err == nil {
		t.Fatal("a deactivated user signed in")
	}
	if event := auditEventIn(t, h, projectID, customerID, string(audit.EventUserDeactivated)); event.ActorUserID != ownerID {
		t.Fatalf("user_deactivated actor = %q, want the owner %q", event.ActorUserID, ownerID)
	}
	if _, err := owner.ReactivateProjectUser(ctx, connect.NewRequest(&identitypb.ReactivateProjectUserRequest{ProjectId: projectID, UserId: customerID})); err != nil {
		t.Fatalf("ReactivateProjectUser: %v", err)
	}
	if _, err := app.PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: customerAddr, Password: validPassword})); err != nil {
		t.Fatalf("a reactivated user signing in: %v", err)
	}

	// A reset is mailed to the user; the owner is handed nothing.
	h.Mailer.Reset()
	if _, err := owner.SendProjectUserPasswordReset(ctx, connect.NewRequest(&identitypb.SendProjectUserPasswordResetRequest{ProjectId: projectID, UserId: customerID})); err != nil {
		t.Fatalf("SendProjectUserPasswordReset: %v", err)
	}
	resetToken := extractMailedToken(t, h.RedesignHarness, customerAddr)
	if _, err := app.ConfirmPasswordReset(ctx, connect.NewRequest(&identitypb.ConfirmPasswordResetRequest{Token: resetToken, NewPassword: validPassword + "-new"})); err != nil {
		t.Fatalf("the user redeeming the mailed reset link: %v", err)
	}

	// An invitation creates the account and mails the link, which the
	// invitee redeems in the project it is for.
	invitee := consoleAddress("invitee")
	invited, err := owner.InviteProjectUser(ctx, connect.NewRequest(&identitypb.InviteProjectUserRequest{ProjectId: projectID, Email: invitee, Role: "guest"}))
	if err != nil {
		t.Fatalf("InviteProjectUser: %v", err)
	}
	if !invited.Msg.GetEmailSent() || invited.Msg.GetUser().GetStatus() != identitypb.UserStatus_USER_STATUS_INVITED {
		t.Fatalf("invited = %+v, want an account waiting, its email sent", invited.Msg)
	}
	accepted, err := app.AcceptInvitation(ctx, connect.NewRequest(&identitypb.AcceptInvitationRequest{
		InvitationToken: extractMailedToken(t, h.RedesignHarness, invitee), Password: validPassword, Name: "Ina Vitee",
	}))
	if err != nil {
		t.Fatalf("the invitee accepting: %v", err)
	}
	if accepted.Msg.GetUser().GetId() != invited.Msg.GetUser().GetUserId() {
		t.Fatalf("the invitation set up account %q, want %q", accepted.Msg.GetUser().GetId(), invited.Msg.GetUser().GetUserId())
	}
	// An invitation to a project is not one to the console.
	if members, _ := h.members(t, projectID); len(members) != 1 {
		t.Fatalf("members after a user's invitation = %v, want the owner alone", members)
	}

	if _, err := owner.DeleteProjectUser(ctx, connect.NewRequest(&identitypb.DeleteProjectUserRequest{ProjectId: projectID, UserId: customerID})); err != nil {
		t.Fatalf("DeleteProjectUser: %v", err)
	}
	_, err = owner.GetProjectUser(ctx, connect.NewRequest(&identitypb.GetProjectUserRequest{ProjectId: projectID, UserId: customerID}))
	requireConnectCode(t, "reading a deleted user", err, connect.CodeNotFound)

	// The server's settings decide what an owner may do, from the next call.
	h.configureDevelopers(t, "open", `{"owner_user_actions":["invite"]}`)
	_, err = owner.DeactivateProjectUser(ctx, connect.NewRequest(&identitypb.DeactivateProjectUserRequest{ProjectId: projectID, UserId: invited.Msg.GetUser().GetUserId()}))
	requireConnectCode(t, "an action the server stopped listing", err, connect.CodeFailedPrecondition)
	_, err = owner.DeleteProjectUser(ctx, connect.NewRequest(&identitypb.DeleteProjectUserRequest{ProjectId: projectID, UserId: invited.Msg.GetUser().GetUserId()}))
	requireConnectCode(t, "deleting while delete is not listed", err, connect.CodeFailedPrecondition)
	after, err := owner.ListProjectUsers(ctx, connect.NewRequest(&identitypb.ListProjectUsersRequest{ProjectId: projectID}))
	if err != nil || len(after.Msg.GetAllowedActions()) != 1 || after.Msg.GetAllowedActions()[0] != service.OwnerUserActionInvite {
		t.Fatalf("allowed actions after the change = %v (err %v), want invite alone", after.Msg.GetAllowedActions(), err)
	}
}

// TestRedesign_ProjectConsole_OwnerAdmission: an operator makes someone the
// owner of a project the operator created, by each of the three methods, and
// only by a method the developer project's settings list.
func TestRedesign_ProjectConsole_OwnerAdmission(t *testing.T) {
	every := `{"owner_admission":["invitation","verified_email","existing_account"]}`
	h := startConsoleHarness(t, every)
	ctx := context.Background()
	newProject := func(name string) string {
		t.Helper()
		made, err := h.operator.AdminCreateProject(ctx, connect.NewRequest(&identitypb.AdminCreateProjectRequest{
			Name: name, StorageScopeId: fmt.Sprintf("%s-%d", name, time.Now().UnixNano()),
		}))
		if err != nil {
			t.Fatalf("AdminCreateProject(%s): %v", name, err)
		}
		return made.Msg.GetProjectId()
	}
	appoint := func(projectID, method, email, userID string) (*identitypb.AdminAppointProjectOwnerResponse, error) {
		res, err := h.operator.AdminAppointProjectOwner(ctx, connect.NewRequest(&identitypb.AdminAppointProjectOwnerRequest{
			ProjectId: projectID, Method: method, Email: email, UserId: userID,
		}))
		if err != nil {
			return nil, err
		}
		return res.Msg, nil
	}
	contains := func(ids []string, id string) bool {
		for _, got := range ids {
			if got == id {
				return true
			}
		}
		return false
	}

	t.Run("an existing account", func(t *testing.T) {
		projectID := newProject("acme-existing")
		developer, developerID := h.developer(t, consoleAddress("existing"))
		if got := projectIDs(t, developer); len(got) != 0 {
			t.Fatalf("projects before the appointment = %v", got)
		}
		appointed, err := appoint(projectID, service.OwnerAdmissionExistingAccount, "", developerID)
		if err != nil || appointed.GetMember().GetUserId() != developerID {
			t.Fatalf("AdminAppointProjectOwner: %+v, %v", appointed, err)
		}
		if got := projectIDs(t, developer); !contains(got, projectID) {
			t.Fatalf("projects after the appointment = %v, want %s", got, projectID)
		}
		// An account of another project is not a developer account.
		_, outsiderID := consoleAccount(t, h.RedesignHarness, "outsider")
		_, err = appoint(projectID, service.OwnerAdmissionExistingAccount, "", outsiderID)
		requireConnectCode(t, "appointing an account of the default project", err, connect.CodeNotFound)

		// Removed, the account no longer reaches the project.
		if _, err := h.operator.AdminRemoveProjectMember(ctx, connect.NewRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: projectID, UserId: developerID})); err != nil {
			t.Fatalf("AdminRemoveProjectMember: %v", err)
		}
		if got := projectIDs(t, developer); contains(got, projectID) {
			t.Fatalf("projects after removal = %v", got)
		}
		_, err = developer.GetProjectSettings(ctx, connect.NewRequest(&identitypb.GetProjectSettingsRequest{ProjectId: projectID}))
		requireConnectCode(t, "a removed member reading the settings", err, connect.CodePermissionDenied)
	})

	t.Run("a verified email", func(t *testing.T) {
		projectID := newProject("acme-claim")
		addr := consoleAddress("claimant")
		claimed, err := appoint(projectID, service.OwnerAdmissionVerifiedEmail, addr, "")
		if err != nil || claimed.GetPending().GetMethod() != service.OwnerAdmissionVerifiedEmail || claimed.GetMember() != nil {
			t.Fatalf("AdminAppointProjectOwner: %+v, %v", claimed, err)
		}
		// Someone else's console calls take nothing.
		bystander, _ := h.developer(t, consoleAddress("bystander"))
		if got := projectIDs(t, bystander); contains(got, projectID) {
			t.Fatalf("an account with another address claimed the project: %v", got)
		}
		if roles, pending := h.members(t, projectID); len(roles) != 0 || len(pending) != 1 {
			t.Fatalf("before the claimant signs up: members %v, %d pending; want none and one", roles, len(pending))
		}
		// The first account to prove the address owns the project from its
		// first console call, and the claim is spent.
		claimant, claimantID := h.developer(t, addr)
		if got := projectIDs(t, claimant); !contains(got, projectID) {
			t.Fatalf("the claimant's projects = %v, want %s", got, projectID)
		}
		roles, pending := h.members(t, projectID)
		if roles[claimantID] != service.ProjectRoleOwner || len(pending) != 0 {
			t.Fatalf("after the claim: members %v, %d pending; want the claimant as owner and none", roles, len(pending))
		}
		if event := auditEventIn(t, h, h.DeveloperProjectID, claimantID, string(audit.EventProjectOwnerAppointed)); event.Details["method"] != service.OwnerAdmissionVerifiedEmail {
			t.Fatalf("project_owner_appointed = %+v, want the verified_email method", event)
		}
	})

	t.Run("an invitation", func(t *testing.T) {
		projectID := newProject("acme-invited")
		// Sign-up is closed: only accounts that exist sign in.
		h.configureDevelopers(t, "invite", every)
		t.Cleanup(func() { h.configureDevelopers(t, "open", every) })
		addr := consoleAddress("invited-owner")
		_, err := h.developerClient("").PasswordSignup(ctx, connect.NewRequest(&identitypb.PasswordSignupRequest{Email: addr, Password: validPassword}))
		if err == nil {
			t.Fatal("a stranger signed up to a developer project whose sign-up is closed")
		}

		h.Mailer.Reset()
		invited, err := appoint(projectID, service.OwnerAdmissionInvitation, addr, "")
		if err != nil {
			t.Fatalf("AdminAppointProjectOwner: %v", err)
		}
		if !invited.GetEmailSent() || invited.GetPending().GetEmail() != addr || invited.GetPending().GetExpiresAt() == nil {
			t.Fatalf("invitation = %+v, want a pending, expiring appointment whose email was sent", invited)
		}
		if strings.Contains(invited.String(), "token") {
			t.Fatalf("the operator's answer carries a token: %s", invited)
		}

		// The mailed link opens the console page for the developer project.
		link := mailedLink(t, h.RedesignHarness, addr)
		parsed, err := url.Parse(link)
		if err != nil || parsed.Path != ui.ConsolePath || parsed.Query().Get(middleware.ProjectKeyParam) == "" || parsed.Query().Get("token") == "" {
			t.Fatalf("mailed link = %q, want the console page with a token and the developer project's key", link)
		}
		if status, body := getConsole(t, h.RedesignHarness, "?"+parsed.RawQuery); status != http.StatusOK || !strings.Contains(body, parsed.Query().Get(middleware.ProjectKeyParam)) {
			t.Fatalf("the mailed link's page: status %d", status)
		}
		token := parsed.Query().Get("token")

		// The invitation is the developer project's: presented to another
		// project it is nothing.
		_, err = h.Client.AcceptInvitation(ctx, connect.NewRequest(&identitypb.AcceptInvitationRequest{InvitationToken: token, Password: validPassword}))
		if err == nil {
			t.Fatal("the invitation was accepted in the default project")
		}

		accepted, err := h.developerClient("").AcceptInvitation(ctx, connect.NewRequest(&identitypb.AcceptInvitationRequest{
			InvitationToken: token, Password: validPassword, Name: "Ina Vited",
		}))
		if err != nil {
			t.Fatalf("AcceptInvitation: %v", err)
		}
		if accepted.Msg.GetAccessToken() == "" {
			t.Fatal("accepting the invitation opened no session")
		}
		ownerID := accepted.Msg.GetUser().GetId()
		// The address is proven and the account is the project's owner: its
		// first console call needs no verification step.
		invitedOwner := h.developerClient(accepted.Msg.GetAccessToken())
		if got := projectIDs(t, invitedOwner); !contains(got, projectID) {
			t.Fatalf("the invited owner's projects = %v, want %s", got, projectID)
		}
		roles, pending := h.members(t, projectID)
		if roles[ownerID] != service.ProjectRoleOwner || len(pending) != 0 {
			t.Fatalf("after acceptance: members %v, %d pending; want the invitee as owner and none", roles, len(pending))
		}

		// Single use.
		_, err = h.developerClient("").AcceptInvitation(ctx, connect.NewRequest(&identitypb.AcceptInvitationRequest{InvitationToken: token, Password: validPassword + "-again"}))
		requireConnectCode(t, "accepting the invitation again", err, connect.CodeFailedPrecondition)
		if _, err := h.developerClient("").PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: addr, Password: validPassword})); err != nil {
			t.Fatalf("the owner's password after a second attempt on the link: %v", err)
		}

		// The account is set up now, so it is appointed as it is.
		other := newProject("acme-invited-again")
		_, err = appoint(other, service.OwnerAdmissionInvitation, addr, "")
		requireConnectCode(t, "inviting an address whose account is set up", err, connect.CodeFailedPrecondition)
		if _, err := appoint(other, service.OwnerAdmissionExistingAccount, addr, ""); err != nil {
			t.Fatalf("appointing the account by its address: %v", err)
		}

		// A withdrawn invitation's link stops working.
		withdrawnAddr := consoleAddress("withdrawn-owner")
		h.Mailer.Reset()
		pendingInvite, err := appoint(other, service.OwnerAdmissionInvitation, withdrawnAddr, "")
		if err != nil {
			t.Fatalf("AdminAppointProjectOwner: %v", err)
		}
		if _, err := h.operator.AdminRemoveProjectMember(ctx, connect.NewRequest(&identitypb.AdminRemoveProjectMemberRequest{
			ProjectId: other, AdmissionId: pendingInvite.GetPending().GetAdmissionId(),
		})); err != nil {
			t.Fatalf("withdrawing the invitation: %v", err)
		}
		_, err = h.developerClient("").AcceptInvitation(ctx, connect.NewRequest(&identitypb.AcceptInvitationRequest{
			InvitationToken: extractMailedToken(t, h.RedesignHarness, withdrawnAddr), Password: validPassword,
		}))
		requireConnectCode(t, "accepting a withdrawn invitation", err, connect.CodeFailedPrecondition)
	})

	t.Run("a method the server does not list", func(t *testing.T) {
		projectID := newProject("acme-default-methods")
		h.configureDevelopers(t, "open", `{}`)
		t.Cleanup(func() { h.configureDevelopers(t, "open", every) })
		_, err := appoint(projectID, service.OwnerAdmissionVerifiedEmail, consoleAddress("unlisted"), "")
		requireConnectCode(t, "a claim while verified_email is not listed", err, connect.CodeFailedPrecondition)
		_, err = appoint(h.DeveloperProjectID, service.OwnerAdmissionVerifiedEmail, consoleAddress("unlisted"), "")
		requireConnectCode(t, "appointing an owner of the developer project", err, connect.CodeInvalidArgument)
		if roles, pending := h.members(t, projectID); len(roles) != 0 || len(pending) != 0 {
			t.Fatalf("a refused appointment left members %v and %d pending", roles, len(pending))
		}
	})

	t.Run("the operator's secret", func(t *testing.T) {
		projectID := newProject("acme-secret")
		wrong := h.adminClient("not-the-secret")
		_, err := wrong.AdminListProjectMembers(ctx, connect.NewRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: projectID}))
		requireConnectCode(t, "listing members with a wrong secret", err, connect.CodePermissionDenied)
		_, err = wrong.AdminAppointProjectOwner(ctx, connect.NewRequest(&identitypb.AdminAppointProjectOwnerRequest{
			ProjectId: projectID, Method: service.OwnerAdmissionVerifiedEmail, Email: consoleAddress("wrong-secret"),
		}))
		requireConnectCode(t, "appointing with a wrong secret", err, connect.CodePermissionDenied)
	})
}

// TestRedesign_ProjectConsole_DeveloperProjectAtBoot: the server creates the
// developer project with no access mode, so nobody signs in to the console
// until the operator chooses one, and a second boot adopts it as it is.
func TestRedesign_ProjectConsole_DeveloperProjectAtBoot(t *testing.T) {
	var developerProject string
	withConsole := func(c *config.Config) {
		c.ConsoleEnabled = true
		c.DeveloperProjectID = c.DefaultProjectID + "-developers"
		c.ProjectResolutionCacheTTLSeconds = 0
		developerProject = c.DeveloperProjectID
	}
	h := startRedesignHarnessWith(t, withConsole)
	ctx := context.Background()
	operator := h.adminClient(harnessAdminSecret)

	stored, err := operator.GetProjectConfig(ctx, connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: developerProject}))
	if err != nil {
		t.Fatalf("the developer project after boot: %v", err)
	}
	if stored.Msg.GetConfigJson() != "{}" {
		t.Fatalf("the developer project's config = %s, want {}", stored.Msg.GetConfigJson())
	}
	minted, err := operator.AdminCreateProjectCredential(ctx, connect.NewRequest(&identitypb.AdminCreateProjectCredentialRequest{
		ProjectId: developerProject, Kind: service.CredentialKindPublishable,
	}))
	if err != nil {
		t.Fatalf("minting a key: %v", err)
	}
	developers := h.ClientWithHost("", map[string]string{middleware.ProjectKeyHeader: minted.Msg.GetPublicId()})
	_, err = developers.PasswordSignup(ctx, connect.NewRequest(&identitypb.PasswordSignupRequest{Email: consoleAddress("early"), Password: validPassword}))
	requireConnectCode(t, "signing up to a developer project with no access mode", err, connect.CodePermissionDenied)

	// The operator's settings survive a restart: the project is adopted, not
	// re-created.
	if _, err := operator.UpsertProjectConfig(ctx, connect.NewRequest(&identitypb.UpsertProjectConfigRequest{
		ProjectId: developerProject, ConfigJson: `{"access":{"mode":"open"},"console":{"self_service_projects":true}}`,
	})); err != nil {
		t.Fatalf("UpsertProjectConfig: %v", err)
	}
	again := bootRedesignHarnessOn(t, h.ProjectID, h.TenantID, h.BrandedAuthDomain, withConsole, NewRecordingMailer())
	kept, err := again.adminClient(harnessAdminSecret).GetProjectConfig(ctx, connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: developerProject}))
	if err != nil {
		t.Fatalf("the developer project after a restart: %v", err)
	}
	if parsed, err := service.ParseProjectConfig(kept.Msg.GetConfigJson()); err != nil || parsed.Access.Mode != "open" || !parsed.Console.SelfServiceProjects {
		t.Fatalf("config after a restart = %s (err %v), want what the operator stored", kept.Msg.GetConfigJson(), err)
	}
}

// TestRedesign_ProjectConsole_UnverifiedAccountIsRefused: an account whose
// email nobody has proven holds no project.
func TestRedesign_ProjectConsole_UnverifiedAccountIsRefused(t *testing.T) {
	h := startConsoleHarness(t, `{"self_service_projects":true}`)
	ctx := context.Background()
	signup, err := h.developerClient("").PasswordSignup(ctx, connect.NewRequest(&identitypb.PasswordSignupRequest{
		Email: consoleAddress("console-unverified"), Password: validPassword,
	}))
	if err != nil {
		t.Fatalf("PasswordSignup: %v", err)
	}
	if signup.Msg.GetAccessToken() == "" {
		t.Skip("this deployment issues no session before verification; the service-level test covers the rule")
	}
	unverified := h.developerClient(signup.Msg.GetAccessToken())
	_, err = unverified.CreateProject(ctx, connect.NewRequest(&identitypb.CreateProjectRequest{Name: "Acme"}))
	requireConnectCode(t, "an unverified account creating a project", err, connect.CodeFailedPrecondition)
}

// TestRedesign_ProjectConsole_OffByDefault: with the console off its RPCs
// are UNIMPLEMENTED and its page is not served.
func TestRedesign_ProjectConsole_OffByDefault(t *testing.T) {
	h := startRedesignHarness(t)
	ctx := context.Background()
	account, _ := consoleAccount(t, h, "console-off")

	_, err := account.ListMyProjects(ctx, connect.NewRequest(&identitypb.ListMyProjectsRequest{}))
	requireConnectCode(t, "ListMyProjects with the console off", err, connect.CodeUnimplemented)
	_, err = account.CreateProject(ctx, connect.NewRequest(&identitypb.CreateProjectRequest{Name: "Acme"}))
	requireConnectCode(t, "CreateProject with the console off", err, connect.CodeUnimplemented)
	_, err = account.ListProjectUsers(ctx, connect.NewRequest(&identitypb.ListProjectUsersRequest{ProjectId: h.ProjectID}))
	requireConnectCode(t, "ListProjectUsers with the console off", err, connect.CodeUnimplemented)
	_, err = h.adminClient(harnessAdminSecret).AdminListProjectMembers(ctx, connect.NewRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: h.ProjectID}))
	requireConnectCode(t, "AdminListProjectMembers with the console off", err, connect.CodeUnimplemented)

	if status, _ := getConsole(t, h, ""); status != http.StatusNotFound {
		t.Fatalf("console page with the console off: status = %d, want 404", status)
	}
}

// TestRedesign_ProjectConsole_PageIsServedForTheDeveloperProject: a browser
// loads the page before anyone has signed in, on a request that names the
// developer project; the page carries that project's key and admits only its
// own inline style and script. On the default project's address, or with
// another project's key, there is no console.
func TestRedesign_ProjectConsole_PageIsServedForTheDeveloperProject(t *testing.T) {
	h := startConsoleHarness(t, `{"self_service_projects":true}`)

	status, body := getConsole(t, h.RedesignHarness, "?"+middleware.ProjectKeyParam+"="+h.DeveloperKey)
	if status != http.StatusOK {
		t.Fatalf("console page: status = %d, want 200", status)
	}
	if !strings.Contains(body, `"projectKey":"pk_`) {
		t.Error("the page does not carry the developer project's publishable key")
	}
	if status, _ := getConsole(t, h.RedesignHarness, ""); status != http.StatusNotFound {
		t.Errorf("the console on the default project's address: status = %d, want 404", status)
	}
	if status, _ := getConsole(t, h.RedesignHarness, "?"+middleware.ProjectKeyParam+"=pk_no_such_key"); status != http.StatusUnauthorized {
		t.Errorf("the console with an unknown key: status = %d, want 401", status)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, h.BaseURL+ui.ConsolePath+"?"+middleware.ProjectKeyParam+"="+h.DeveloperKey, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := h.HTTP.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", ui.ConsolePath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	policy := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'nonce-", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(policy, want) {
			t.Errorf("Content-Security-Policy = %q, want it to contain %q", policy, want)
		}
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

// consoleAccount signs up an account of the default project with a verified
// email and returns a client carrying its token, and its user id.
func consoleAccount(t *testing.T, h *RedesignHarness, label string) (identityconnectgen.IdentityServiceClient, string) {
	t.Helper()
	addr := consoleAddress(label)
	signup, err := h.Client.PasswordSignup(context.Background(), connect.NewRequest(&identitypb.PasswordSignupRequest{
		Email: addr, Password: validPassword,
	}))
	if err != nil {
		t.Fatalf("PasswordSignup(%s): %v", label, err)
	}
	verifyMailedEmail(t, h, h.Client, addr)
	return h.AuthedClient(signup.Msg.GetAccessToken()), signup.Msg.GetUser().GetId()
}

// mailedLink returns the first http(s) link in the most recent email to addr.
func mailedLink(t *testing.T, h *RedesignHarness, addr string) string {
	t.Helper()
	for _, field := range strings.Fields(mailedText(t, h, addr)) {
		if strings.HasPrefix(field, "http://") || strings.HasPrefix(field, "https://") {
			return field
		}
	}
	t.Fatalf("no link in the email to %s", addr)
	return ""
}

// getConsole fetches the console page with no credentials, with query
// appended to its address, and returns the status and the body.
func getConsole(t *testing.T, h *RedesignHarness, query string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, h.BaseURL+ui.ConsolePath+query, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := h.HTTP.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", ui.ConsolePath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", ui.ConsolePath, err)
	}
	return resp.StatusCode, string(body)
}
