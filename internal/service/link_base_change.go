package service

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

// A link base decides where a project's emailed tokens and pages go. Whoever
// can change one can send a reset or a sign-in link to a page of their own, so
// a project owner's change to one is held to more than the rest of the
// config: a recent sign-in, an audit event naming what moved, and a notice to
// the project's owners and the account that made it. The operator's own change is audited but not
// noticed: the operator is the deployment, not a member of the project.

// LinkBaseChange is one link base that a config write moved.
type LinkBaseChange struct {
	// Path is the setting's path in config_json.
	Path string
	// From and To are its value before and after; empty is unset.
	From, To string
}

// changedLinkBases returns the link bases whose value differs between the
// stored config current and the config next, in path order. A stored config
// that does not parse holds none, so every base next names is a change.
func changedLinkBases(current, next string) ([]LinkBaseChange, error) {
	nextConfig, err := parseStoredConfig(next)
	if err != nil {
		return nil, err
	}
	var currentBases map[string]string
	if currentConfig, err := parseStoredConfig(current); err == nil {
		currentBases = currentConfig.linkBases()
	}
	nextBases := nextConfig.linkBases()
	paths := make([]string, 0, len(nextBases)+len(currentBases))
	for path := range nextBases {
		paths = append(paths, path)
	}
	for path := range currentBases {
		if _, ok := nextBases[path]; !ok {
			paths = append(paths, path)
		}
	}
	slices.Sort(paths)
	var changes []LinkBaseChange
	for _, path := range paths {
		if currentBases[path] != nextBases[path] {
			changes = append(changes, LinkBaseChange{Path: path, From: currentBases[path], To: nextBases[path]})
		}
	}
	return changes, nil
}

// linkBaseChangeDetails are the audit details of a change to link bases.
func linkBaseChangeDetails(projectID string, changes []LinkBaseChange) map[string]any {
	moved := make(map[string]any, len(changes))
	for _, c := range changes {
		moved[c.Path] = map[string]string{"from": c.From, "to": c.To}
	}
	return map[string]any{"project_id": projectID, "link_bases": moved}
}

// requireLinkBaseAuthority holds a move of a link base to the project's
// owners, on a recent sign-in and a live session that proved a second factor,
// as setting a project secret is. Where emailed reset and verification links
// point decides who receives the tokens that take an account over, so a
// password alone, or an admin's say, is not enough.
func (s *ProjectConsoleService) requireLinkBaseAuthority(ctx context.Context, call ConsoleCall, project *MemberProject, caller consoleCaller) error {
	if project.Role != ProjectRoleOwner {
		return fmt.Errorf("%w: only a project's owners can change where its emailed links point", ErrPermissionDenied)
	}
	// The session check reads the console session through the auth service,
	// so without it no session can be told to have a second factor.
	if s.nonHumanIdentities == nil {
		return ErrUnimplemented
	}
	return s.requireSecretSession(ctx, call, caller)
}

// auditLinkBaseChange records that a write moved link bases of projectID. The
// event's target is the project, not whoever made the change; the actor and
// request context come from opts.
func auditLinkBaseChange(ctx context.Context, log *audit.Logger, projectID string, changes []LinkBaseChange, opts ...audit.Option) {
	if len(changes) == 0 {
		return
	}
	opts = append(opts, audit.WithTarget(projectID), audit.WithSuccess(true), audit.WithDetails(linkBaseChangeDetails(projectID, changes)))
	log.Log(ctx, audit.EventProjectLinkBaseChanged, opts...)
}

// AccountNotifier tells a console account of something about its account or
// its projects, by the addresses the account holds. *AuthService satisfies it.
type AccountNotifier interface {
	// NotifyAccount mails the account userID of the request's project a
	// security notice with headline and detail. Best-effort and off the
	// request: a notice that cannot be sent is logged.
	NotifyAccount(ctx context.Context, userID, headline, detail string)
}

// NotifyAccount implements AccountNotifier.
func (s *AuthService) NotifyAccount(ctx context.Context, userID, headline, detail string) {
	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil || user == nil {
		observability.LoggerFor(ctx, s.logger).Warn("account_notice_user_unavailable", zap.String("user_id", userID), zap.Error(err))
		return
	}
	s.notifyAccountAddresses(ctx, user, nil, "", accountNotice{
		op:       "project_notice",
		headline: headline,
		detail:   detail,
		advice:   "If you know about this change, there is nothing to do. If you do not, sign in to the console and review the project's settings.",
	})
}

// noticeOwners tells each owner of the project, and whoever made the change,
// that its link bases moved. The one who made it is told too, so a change
// made from a stolen session shows up in the inbox of the account it was made
// as. Best-effort: the change stands, and an owner who cannot be told is
// logged.
func (s *ProjectConsoleService) noticeOwners(ctx context.Context, project *MemberProject, callerID string, actor *User, changes []LinkBaseChange) {
	if s.notifier == nil || len(changes) == 0 {
		return
	}
	members, err := s.members.ListProjectMembers(ctx, project.ID)
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("link_base_notice_members_unavailable", zap.String("project_id", project.ID), zap.Error(err))
		return
	}
	paths := make([]string, len(changes))
	for i, c := range changes {
		paths[i] = c.Path
	}
	headline := fmt.Sprintf("Where %s's emailed links point was changed", project.Name)
	detail := fmt.Sprintf("%s changed where the project %q sends its emailed links and pages (%s). Emails the project sends from now on use the new address.",
		displayNameOrEmail(actor), project.Name, strings.Join(paths, ", "))
	recipients := []string{callerID}
	for _, member := range members {
		if member.Role == ProjectRoleOwner && !slices.Contains(recipients, member.UserID) {
			recipients = append(recipients, member.UserID)
		}
	}
	for _, userID := range recipients {
		s.notifier.NotifyAccount(ctx, userID, headline, detail)
	}
}
