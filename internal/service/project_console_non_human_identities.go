package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/elloloop/identity/pkg/audit"
)

// ErrOwnerNonHumanIdentityActionDisabled refuses an action on a project's
// non-human identities that the developer project's console settings do not
// list (console.owner_non_human_identity_actions). Mapped to
// CodeFailedPrecondition, like ErrOwnerActionDisabled.
var ErrOwnerNonHumanIdentityActionDisabled = errors.New("owner_action_disabled: this server does not let a project's owners do this to its non-human identities")

// ConsoleCall is a call a console account makes on one of its projects: who
// is calling, from which session and address, and the project it names.
type ConsoleCall struct {
	CallerID  string
	SignIn    SessionSignIn
	ProjectID string
	IP        string
	UserAgent string
}

// ProjectNonHumanIdentitiesPage is one page of a project's non-human
// identities as a console member sees them.
type ProjectNonHumanIdentitiesPage struct {
	// Identities carry their state (allowed networks, last activity).
	Identities []*User
	// NextCursor is the cursor of the next page, "" on the last.
	NextCursor string
	// TotalCount is how many identities match the search, across every page.
	TotalCount int
	// AllowedActions are the actions the console settings let the caller
	// take on these identities (NonHumanIdentityAction* values), so a page
	// offers none the server would refuse.
	AllowedActions []string
}

// admitNonHumanIdentities admits a console call on a project's non-human
// identities, and returns the request scoped to the project with the caller
// the project's methods are run as.
//
// The account must be a console account and a member of the project, owner
// or admin (the same admission as the project's users, admitProjectUsers).
// An action, as opposed to a read, also needs a session no recovery hold
// binds, an action the console settings list for non-human identities, and a
// sign-in within console.reauthentication_max_age_seconds. Membership is the
// whole of the caller's authority: the project's own methods then admit it as
// they admit a project admin, through authorizeNonHumanIdentity.
//
// action is "" for a read.
func (s *ProjectConsoleService) admitNonHumanIdentities(ctx context.Context, call ConsoleCall, action string) (context.Context, NonHumanIdentityCaller, error) {
	if s.nonHumanIdentities == nil {
		return nil, NonHumanIdentityCaller{}, ErrUnimplemented
	}
	var (
		caller consoleCaller
		err    error
	)
	if action == "" {
		caller, err = s.requireConsoleAccount(ctx, call.CallerID)
	} else {
		caller, err = s.requireConsoleChange(ctx, call.CallerID, call.SignIn)
	}
	if err != nil {
		return nil, NonHumanIdentityCaller{}, err
	}
	projectCtx, admitted, err := s.admitProjectUsers(ctx, caller, call.ProjectID)
	if err != nil {
		return nil, NonHumanIdentityCaller{}, err
	}
	principal := consolePrincipal{
		accountID: call.CallerID, projectRole: admitted.project.Role, reauthMaxAge: caller.settings.reauthenticationMaxAge(),
		standing: func() error {
			_, err := s.requireMember(ctx, call.CallerID, call.ProjectID)
			return err
		},
	}
	if action != "" {
		if !caller.settings.allowsNonHumanIdentityAction(action) {
			return nil, NonHumanIdentityCaller{}, ErrOwnerNonHumanIdentityActionDisabled
		}
		if !signedInWithin(s.nowFunc(), call.SignIn.AuthTimeSec, principal.reauthMaxAge) {
			return nil, NonHumanIdentityCaller{}, ErrConsoleReauthenticationRequired
		}
	}
	if action == NonHumanIdentityActionAddKey {
		if principal.sessionLive, principal.secondFactor, err = s.consoleSession(ctx, call); err != nil {
			return nil, NonHumanIdentityCaller{}, err
		}
	}
	// The records an action makes without naming an actor name the console
	// account, which is no account of the project they land in.
	projectCtx = audit.ContextWithActor(projectCtx, call.CallerID)
	return projectCtx, consoleAccountCaller(principal, call.SignIn, call.IP, call.UserAgent), nil
}

// consoleSession reads the console session a call came from, in the
// developer project's store where it lives, for what enrolling a key needs
// of it: that it is still held, and whether it proved a second factor. The
// token does not say how the session was opened, so it is read from the
// store on the call.
func (s *ProjectConsoleService) consoleSession(ctx context.Context, call ConsoleCall) (live, secondFactor bool, err error) {
	if call.SignIn.SessionID == "" {
		return false, false, nil
	}
	session, err := s.repo.WithProject(s.developerProjectID).GetSessionBySid(ctx, call.SignIn.SessionID)
	if err != nil {
		return false, false, fmt.Errorf("read the console session: %w", err)
	}
	if session == nil || session.RevokedAtMs != 0 || session.UserID != call.CallerID || s.nonHumanIdentities.sessionPastLife(ctx, session) {
		return false, false, nil
	}
	return true, session.SecondFactor, nil
}

// ListProjectNonHumanIdentities returns one page of projectID's non-human
// identities whose name contains search, after cursor.
func (s *ProjectConsoleService) ListProjectNonHumanIdentities(ctx context.Context, call ConsoleCall, search, cursor string, limit int) (*ProjectNonHumanIdentitiesPage, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, "")
	if err != nil {
		return nil, err
	}
	// The listing is not a method of the project's own API, which lists one
	// owner's identities, so it passes the admission every one of them does
	// and is audited as a listing of someone else's identities is.
	if _, err := s.nonHumanIdentities.admitNonHumanIdentityCaller(ctx, nonHumanIdentityOpList, c, ""); err != nil {
		return nil, err
	}
	identities, next, total, err := s.accounts.listAccounts(ctx, "", search, cursor, min(limit, consoleUsersMaxPage), UserKindsNonHuman)
	if err != nil {
		return nil, err
	}
	if err := s.nonHumanIdentities.withNonHumanIdentityState(ctx, identities...); err != nil {
		return nil, err
	}
	DescribeUsers(ctx, identities...)
	s.nonHumanIdentities.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpList, c, "", true, nil)
	settings, err := s.consoleSettings(ctx)
	if err != nil {
		return nil, err
	}
	return &ProjectNonHumanIdentitiesPage{
		Identities: identities, NextCursor: next, TotalCount: total,
		AllowedActions: settings.allowedNonHumanIdentityActions(),
	}, nil
}

// GetProjectNonHumanIdentity returns one of projectID's non-human
// identities, with its state.
func (s *ProjectConsoleService) GetProjectNonHumanIdentity(ctx context.Context, call ConsoleCall, identityID string) (*User, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, "")
	if err != nil {
		return nil, err
	}
	identity, err := s.nonHumanIdentities.GetNonHumanIdentity(ctx, c, identityID)
	if err != nil {
		return nil, err
	}
	if err := s.nonHumanIdentities.withNonHumanIdentityState(ctx, identity); err != nil {
		return nil, err
	}
	DescribeUsers(ctx, identity)
	return identity, nil
}

// CreateProjectNonHumanIdentity creates a non-human identity in projectID
// owned by ownerUserID, an active human of the project
// (CreateNonHumanIdentity). The console member owns nothing in the project, so
// the owner is required.
func (s *ProjectConsoleService) CreateProjectNonHumanIdentity(ctx context.Context, call ConsoleCall, name, avatarURL, ownerUserID, clientRequestID string) (*User, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionCreate)
	if err != nil {
		return nil, err
	}
	return describedIn(ctx)(s.nonHumanIdentities.CreateNonHumanIdentity(ctx, c, name, avatarURL, ownerUserID, clientRequestID))
}

// UpdateProjectNonHumanIdentity replaces an identity's name and avatar.
func (s *ProjectConsoleService) UpdateProjectNonHumanIdentity(ctx context.Context, call ConsoleCall, identityID, name, avatarURL string) (*User, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionUpdate)
	if err != nil {
		return nil, err
	}
	return describedIn(ctx)(s.nonHumanIdentities.UpdateNonHumanIdentity(ctx, c, identityID, name, avatarURL))
}

// DeactivateProjectNonHumanIdentity suspends one identity and ends its
// sessions.
func (s *ProjectConsoleService) DeactivateProjectNonHumanIdentity(ctx context.Context, call ConsoleCall, identityID, reason string) error {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionDeactivate)
	if err != nil {
		return err
	}
	return s.nonHumanIdentities.DeactivateNonHumanIdentity(ctx, c, identityID, reason)
}

// ReactivateProjectNonHumanIdentity returns a suspended identity to active.
func (s *ProjectConsoleService) ReactivateProjectNonHumanIdentity(ctx context.Context, call ConsoleCall, identityID string) error {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionReactivate)
	if err != nil {
		return err
	}
	return s.nonHumanIdentities.ReactivateNonHumanIdentity(ctx, c, identityID)
}

// DeleteProjectNonHumanIdentity erases an identity. It cannot be undone.
func (s *ProjectConsoleService) DeleteProjectNonHumanIdentity(ctx context.Context, call ConsoleCall, identityID string) error {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionDelete)
	if err != nil {
		return err
	}
	return s.nonHumanIdentities.DeleteNonHumanIdentity(ctx, c, identityID)
}

// TransferProjectNonHumanIdentity offers an identity to newOwnerUserID, or
// gives an orphan to them at once (TransferNonHumanIdentity).
func (s *ProjectConsoleService) TransferProjectNonHumanIdentity(ctx context.Context, call ConsoleCall, identityID, newOwnerUserID string) (*User, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionTransfer)
	if err != nil {
		return nil, err
	}
	return describedIn(ctx)(s.nonHumanIdentities.TransferNonHumanIdentity(ctx, c, identityID, newOwnerUserID))
}

// AddProjectNonHumanIdentityKey enrolls a public key for an identity
// (AddNonHumanIdentityKey). It is the one approval a human gives, so on top
// of the settings and the sign-in every action needs, the console session
// must have proved a second factor and the sign-in must be within the
// stricter of the console's window and the project's
// enrollment_reauth_max_age_seconds. The identity's owner is emailed that
// someone else added it.
func (s *ProjectConsoleService) AddProjectNonHumanIdentityKey(ctx context.Context, call ConsoleCall, req NonHumanIdentityKeyRequest) (*NonHumanIdentityKey, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionAddKey)
	if err != nil {
		return nil, err
	}
	return s.nonHumanIdentities.AddNonHumanIdentityKey(ctx, c, req)
}

// ListProjectNonHumanIdentityKeys lists an identity's keys.
func (s *ProjectConsoleService) ListProjectNonHumanIdentityKeys(ctx context.Context, call ConsoleCall, identityID string) ([]*NonHumanIdentityKey, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, "")
	if err != nil {
		return nil, err
	}
	return s.nonHumanIdentities.ListNonHumanIdentityKeys(ctx, c, identityID)
}

// RevokeProjectNonHumanIdentityKey revokes one of an identity's keys.
func (s *ProjectConsoleService) RevokeProjectNonHumanIdentityKey(ctx context.Context, call ConsoleCall, identityID, keyID, reason string) (*NonHumanIdentityKey, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionRevokeKey)
	if err != nil {
		return nil, err
	}
	return s.nonHumanIdentities.RevokeNonHumanIdentityKey(ctx, c, identityID, keyID, reason)
}

// ListProjectNonHumanIdentitySessions lists an identity's live sessions.
func (s *ProjectConsoleService) ListProjectNonHumanIdentitySessions(ctx context.Context, call ConsoleCall, identityID string) ([]*NonHumanIdentitySession, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, "")
	if err != nil {
		return nil, err
	}
	return s.nonHumanIdentities.ListNonHumanIdentitySessions(ctx, c, identityID)
}

// RevokeProjectNonHumanIdentitySessions ends one of an identity's sessions,
// or all of them when sid is empty, and returns how many it ended.
func (s *ProjectConsoleService) RevokeProjectNonHumanIdentitySessions(ctx context.Context, call ConsoleCall, identityID, sid string) (int, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionRevokeSessions)
	if err != nil {
		return 0, err
	}
	return s.nonHumanIdentities.RevokeNonHumanIdentitySessions(ctx, c, identityID, sid)
}

// SetProjectNonHumanIdentityRole sets an identity's project role. Nobody
// gives a role above their own: the admin role needs the project's
// non_human_identities.allow_admin_roles, and a console member, who acts as
// a project admin, may give it where the project allows it.
func (s *ProjectConsoleService) SetProjectNonHumanIdentityRole(ctx context.Context, call ConsoleCall, identityID, role string) (*User, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionSetRole)
	if err != nil {
		return nil, err
	}
	return describedIn(ctx)(s.nonHumanIdentities.SetNonHumanIdentityRole(ctx, c, identityID, role))
}

// SetProjectNonHumanIdentityAllowedNetworks confines the networks an
// identity may sign in from.
func (s *ProjectConsoleService) SetProjectNonHumanIdentityAllowedNetworks(ctx context.Context, call ConsoleCall, identityID string, networks []string) (*User, error) {
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionSetAllowedNetwork)
	if err != nil {
		return nil, err
	}
	return describedIn(ctx)(s.nonHumanIdentities.SetNonHumanIdentityAllowedNetworks(ctx, c, identityID, networks))
}

// SuspendProjectNonHumanIdentities is the kill switch over projectID's
// identities: all of them, or the ones one owner owns. A tenant's
// memberships are not the console's to cut.
func (s *ProjectConsoleService) SuspendProjectNonHumanIdentities(ctx context.Context, call ConsoleCall, scope NonHumanIdentitySuspension) ([]string, error) {
	if strings.TrimSpace(scope.TenantID) != "" {
		return nil, fmt.Errorf("%w: the console suspends a project's identities or one owner's, not a tenant's", ErrInvalidArgument)
	}
	ctx, c, err := s.admitNonHumanIdentities(ctx, call, NonHumanIdentityActionSuspendAll)
	if err != nil {
		return nil, err
	}
	return SuspendNonHumanIdentitiesIn(ctx, s.nonHumanIdentities, nil, c, scope)
}

// describedIn sets the effective role of the identity a call answers with, in
// the project the call acted on, so the console shows the role the identity
// acts with beside the one it holds.
func describedIn(ctx context.Context) func(*User, error) (*User, error) {
	return func(identity *User, err error) (*User, error) {
		if err == nil {
			DescribeUsers(ctx, identity)
		}
		return identity, err
	}
}
