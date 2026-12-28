package gate

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// serverName is what the server itself is called wherever a row says who did something by its secret.
const serverName = "server"

// Call is one call as it arrived. Its Caller is who the verified token says, with nothing decided yet.
type Call struct {
	Procedure string
	Named     identity.Named
	Caller    identity.Caller
	Presented Presented
	// Product is the product the request names, by which an app says whose it is where its calls do not come to its
	// project's own host. Only a call that asks for nobody is asked for it.
	Product string
	// Unnamed says that neither the host nor a key of the request named a project, so that the one in the context is only
	// the one this server falls back to.
	Unnamed bool
}

// Admitted is what a handler runs with, once the gate let its call through.
type Admitted struct {
	// Caller says as whom it runs: Staff, Operator, Credential and Reason are set here and nowhere else.
	Caller identity.Caller
	// ProjectID is the project the call is about, which the handler runs in: the one named, the credential's, the token's,
	// or for nobody the one the request came to, or whose product it names.
	ProjectID string
	// Missing are the steps the caller still has to take. Where it is not empty the call must not run.
	Missing identity.Missing
}

// Admit decides one call before its handler runs. Every call of the service comes through here, whichever way it
// arrived, and an answer without an error and with nothing missing is the only way to a handler.
//
// Steps that are missing are no refusal: the caller is asked for them and sends the call again, so nothing is written.
func (s *Service) Admit(ctx context.Context, c Call) (Admitted, error) {
	rule, err := s.ruleOf(c.Procedure)
	if err != nil {
		return Admitted{}, err
	}
	c.Caller = undecided(c.Caller, c.Procedure)
	if rule.Ask == identity.AskNothing {
		return s.admittedNobody(ctx, c)
	}
	ctx, a, err := s.whoCalls(ctx, asked{procedure: c.Procedure, rule: rule, caller: c.Caller, named: c.Named, host: s.host}, c.Presented)
	a.projectID = identity.ProjectOf(ctx).ID
	if err != nil {
		s.refused(ctx, a, facts{}, err)
		return Admitted{}, err
	}
	v, f, err := s.judge(ctx, a)
	if err != nil {
		s.refused(ctx, a, f, err)
		return Admitted{}, err
	}
	missing, err := s.missing(ctx, a, v, f)
	if err != nil {
		s.refused(ctx, a, f, err)
		return Admitted{}, err
	}
	if len(missing) > 0 {
		return Admitted{Missing: missing}, nil
	}
	if err := s.elsewhere(ctx, a, f); err != nil {
		return Admitted{}, err
	}
	return s.admitted(ctx, a, v, f)
}

// elsewhere refuses a call that names what is another tenant's. It is asked last, after every step is taken, and no line
// of it is in the audit list, as the handler writes none for an id that nobody has: whoever tries ids cannot tell one
// from the other. The handlers look in the caller's tenant alone, and this stands in front of one that forgets to.
func (s *Service) elsewhere(ctx context.Context, a asked, f facts) error {
	err := namedIsTenants(f)
	if err != nil {
		observability.LoggerFor(ctx, s.log).Warn("named_elsewhere", zap.String("call", a.procedure),
			zap.String("by", a.caller.By()), zap.String("what", f.Elsewhere))
	}
	return err
}

// admittedNobody lets a call through that asks for nobody, and says which project it is in: the one it came to, or the
// one whose product it names. Somebody signed in is in the project of their session, whatever the request names.
func (s *Service) admittedNobody(ctx context.Context, c Call) (Admitted, error) {
	admitted := Admitted{Caller: c.Caller, ProjectID: identity.ProjectOf(ctx).ID}
	product := strings.TrimSpace(c.Product)
	if product == "" || c.Caller.UserID != "" {
		return admitted, nil
	}
	projectID, err := s.projectOfProduct(ctx, product)
	if err == nil && projectID != admitted.ProjectID && !c.Unnamed {
		// The app of one project at the host of another: whoever reads that host would think it is that one's.
		err = productUnknown()
	}
	if err != nil {
		s.refused(ctx, asked{procedure: c.Procedure}, facts{}, err)
		return Admitted{}, err
	}
	admitted.ProjectID = projectID
	return admitted, nil
}

// projectOfProduct is the project that claimed a product or, where none did, the one whose id was sent in its place. It
// is refused in the same words whether there is none, or one that is suspended.
func (s *Service) projectOfProduct(ctx context.Context, product string) (string, error) {
	projectID, err := s.products.ProjectOfProduct(ctx, product)
	if err != nil {
		return "", fmt.Errorf("finding the project of a product: %w", err)
	}
	if projectID == "" {
		projectID = product
	}
	in, err := s.projects.With(ctx, projectID)
	if _, refused := errors.AsType[*identity.Refusal](err); refused {
		return "", productUnknown()
	}
	if err != nil {
		return "", fmt.Errorf("reading the project of a product: %w", err)
	}
	return identity.ProjectOf(in).ID, nil
}

// productUnknown is the one answer for a product that is not one of the project the call came to, or of none.
func productUnknown() *identity.Refusal {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProductUnknown, "unknown product")
}

// admitted lets a call through. What the host's staff call is written first, and without that line it does not run.
//
// A handler that asks again who stands over whom reads the caller's role, so it gets the one that was counted here and
// not the one the token was made with. It gets none where the row compares none and so nothing was read.
func (s *Service) admitted(ctx context.Context, a asked, v verdict, f facts) (Admitted, error) {
	caller := a.caller
	caller.Staff, caller.Operator, caller.Reason = v.Staff, v.Operator, v.Reason
	caller.Claims.Role = projectRole(a, f)
	caller.Claims.TenantRole, caller.Claims.TenantDuties = roleInTenant(a, f)
	if v.Operator {
		if err := s.noteOperator(ctx, caller, a.named.ProjectID); err != nil {
			return Admitted{}, err
		}
	}
	projectID := projectOfCall(a)
	if v.Staff || v.Operator || caller.Credential != "" {
		observability.LoggerFor(ctx, s.log).Info("call_admitted", zap.String("call", a.procedure),
			zap.String("by", caller.By()), zap.Bool("staff", v.Staff), zap.Bool("operator", v.Operator),
			zap.String("project_id", projectID))
	}
	return Admitted{Caller: caller, ProjectID: projectID}, nil
}

// projectOfCall is the project a handler runs in. Another than the token's, or the credential's, is named only in a call
// about a project, and the decision was about that one.
func projectOfCall(a asked) string {
	ofProject := a.rule.Ask == identity.AskProject || a.rule.Ask == identity.AskOperator
	if ofProject && a.named.ProjectID != "" {
		return a.named.ProjectID
	}
	return a.projectID
}

// whoCalls says who makes a call: the server itself, a machine credential that came with it, or whoever its token is of,
// who is somebody without an account only where the request brings a ticket that its row takes.
//
// The context it returns is in that caller's own project and has the caller in it, as whether a project is open depends
// on who asks. With an error nobody is known, not even by a good token that came beside a wrong credential.
func (s *Service) whoCalls(ctx context.Context, a asked, p Presented) (context.Context, asked, error) {
	calls := identity.WithCaller(ctx, a.caller)
	nobody := a
	nobody.caller = withoutToken(a.caller)
	server, err := s.serverSecret(calls, a.procedure, p)
	if err != nil {
		return ctx, nobody, err
	}
	if server {
		a.caller = serverCaller(a.caller)
		inStaff, err := s.staffProject(identity.WithCaller(ctx, a.caller))
		if err != nil {
			return ctx, nobody, err
		}
		return inStaff, a, nil
	}
	found, err := s.credential(calls, a.rule, a.named, p)
	if err != nil {
		return ctx, nobody, err
	}
	if found != nil {
		a.caller = nobody.caller
		a.caller.Credential, a.credentialKind = found.name, found.kind
		inProject, err := s.projects.With(identity.WithCaller(ctx, a.caller), found.projectID)
		if err != nil {
			return ctx, nobody, fmt.Errorf("reading the project of a credential: %w", err)
		}
		return inProject, a, nil
	}
	// A ticket stands in for the account. Whoever keeps tickets looks at it, and refuses a wrong one.
	byTicket := a.rule.Ticket != "" && a.named.Ticket != ""
	if a.caller.UserID == "" && !byTicket {
		return ctx, nobody, identity.Refuse(connect.CodeUnauthenticated, refusal.MissingBearer, "this call takes a token")
	}
	return calls, a, nil
}

// undecided is the caller of a call with only what their token and their request say, as the rest is for the gate to
// decide. The roles the token was made with are not among it: they may be others by now.
func undecided(c identity.Caller, procedure string) identity.Caller {
	c.Procedure = procedure
	c.Staff, c.Operator, c.Credential, c.Reason = false, false, "", ""
	c.Claims.Role, c.Claims.TenantRole, c.Claims.TenantDuties = "", "", nil
	return c
}

// withoutToken is where a call came from, and nothing about who made it.
func withoutToken(c identity.Caller) identity.Caller {
	return identity.Caller{Procedure: c.Procedure, Network: c.Network, UserAgent: c.UserAgent, Language: c.Language}
}

// serverCaller is the server itself, calling from where c did.
func serverCaller(c identity.Caller) identity.Caller {
	c = withoutToken(c)
	c.Credential, c.Operator = serverName, true
	return c
}

// judge reads the facts of a call and decides it. It returns the facts too, as a refusal is written with the tenant
// only where there is one.
func (s *Service) judge(ctx context.Context, a asked) (verdict, facts, error) {
	f, err := s.read(ctx, a)
	if err != nil {
		return verdict{}, facts{}, err
	}
	v, err := decide(a, f)
	return v, f, err
}

// missing asks the caller's session for the steps a verdict still wants. The session is in the project of the token, so
// this is asked before the call moves to the project it names.
func (s *Service) missing(ctx context.Context, a asked, v verdict, f facts) (identity.Missing, error) {
	sid := a.caller.SID
	if v.Proof == proofNone {
		return nil, nil
	}
	if sid == "" {
		return nil, identity.Refuse(connect.CodeUnauthenticated, refusal.CallerUnverified,
			"this token is of no session, and the call asks what its session proved")
	}
	var missing identity.Missing
	var err error
	switch v.Proof {
	case proofOwn, proofOwnRecent:
		missing, err = s.sessions.Own(ctx, sid, v.Proof == proofOwnRecent)
	case proofStrong:
		missing, err = s.sessions.Strong(ctx, sid, "")
	case proofTenantStrong:
		tenantID := a.named.TenantID
		if tenantID == "" {
			tenantID = f.NonHumanTenant
		}
		missing, err = s.sessions.Strong(ctx, sid, tenantID)
	default:
		return nil, fmt.Errorf("asking for the proof %d, which is none", v.Proof)
	}
	if err != nil {
		return nil, fmt.Errorf("reading what the session still lacks for %s: %w", a.procedure, err)
	}
	return missing, nil
}

// refused writes that a call was refused: in the audit list, where who called is known, and in the numbers.
//
// A fault says nothing about the caller, so nothing is written of it here. A caller nobody knows is only counted, or
// whoever sends nonsense could fill the list. Whom or what else the request named is in no line either: an id somebody
// made up must not fill it with names.
func (s *Service) refused(ctx context.Context, a asked, f facts, why error) {
	var r *identity.Refusal
	if !errors.As(why, &r) {
		return
	}
	s.meters.Refused(ctx, a.procedure, string(r.Reason))
	if a.caller.UserID == "" && a.caller.Credential == "" {
		return
	}
	tenantID := ""
	if f.TenantKnown {
		tenantID = a.named.TenantID
	}
	s.auditRefusal(ctx, a.procedure, tenantID, r.Reason)
}

// auditRefusal writes a refusal to the audit list of the project in the context, in no transaction that is open, as a
// refused call commits none, but not more often than refusedLines lets one caller. A line that cannot be written changes
// nothing for the caller, who gets the same answer.
func (s *Service) auditRefusal(ctx context.Context, procedure, tenantID string, why refusal.Reason) {
	of := lineOf{projectID: identity.ProjectOf(ctx).ID, tenantID: tenantID, actor: identity.CallerOf(ctx).By()}
	if !s.refusals.take(of, s.now()) {
		return
	}
	line := identity.AuditEvent{
		TenantID: tenantID, EventType: callRefused, Target: procedure, Details: fmt.Appendf(nil, `{"reason":%q}`, why),
	}
	store.OnEnd(ctx, func(ctx context.Context) {
		if err := s.events.Audit(ctx, line); err != nil {
			observability.LoggerFor(ctx, s.log).Error("refusal_not_audited", zap.String("call", procedure),
				zap.String("reason", string(why)), zap.Error(err))
		}
	})
}

// noteOperator writes who of the host's staff makes which call, before it runs. An operator call nobody could see
// afterwards is not made.
func (s *Service) noteOperator(ctx context.Context, c identity.Caller, projectID string) error {
	inStaff, err := s.staffProject(identity.WithCaller(ctx, c))
	if err != nil {
		return err
	}
	line := identity.AuditEvent{
		EventType: operatorCall, Target: projectID, Success: true, Details: fmt.Appendf(nil, `{"call":%q}`, c.Procedure),
	}
	if err := s.events.Audit(inStaff, line); err != nil {
		return fmt.Errorf("writing down the operator's call %s: %w", c.Procedure, err)
	}
	return nil
}
