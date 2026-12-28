//go:build e2e

package ways

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
)

// attackProduct is the World's product, which Eve runs and Alice uses, and Meadow, another product of the same server,
// which Mallory owns and Gil runs. names is what a call can name of the first: Dana, who does nothing here, and what is
// hers.
type attackProduct struct {
	w                *World
	harbour, meadow  *Product
	alice, eve, dana *Device
	gil              *Device
	calls            []string
	names            attackNames
}

func newAttackProduct(w *World) *attackProduct {
	w.T.Helper()
	s := &attackProduct{
		w: w, harbour: w.Product, meadow: w.Another("Meadow"),
		alice: w.Person("alice@example.com").SignUp(),
		dana:  w.Person("dana@example.net").SignUp(),
		calls: attackCalls(w.T, identity.AskProject),
	}
	s.eve, s.gil = s.harbour.Staff(identity.RoleAdmin), s.meadow.Staff(identity.RoleAdmin)
	s.dana.MakePasskey("Laptop")
	s.names = attackNobodys().with(attackNames{
		"project_id": s.harbour.ID, "user_id": s.dana.Person.ID, "user_ids": s.dana.Person.ID,
		"address": s.dana.Person.Names[0], "non_human_identity_id": s.dana.AddNonHuman("Diary").ID,
		"client_id": s.harbour.AddApp("Notes", pb.AppKind_APP_KIND_OIDC).Client.GetClientId(),
		// The gate asks for these before it asks how the caller signed in.
		"role": identity.RoleMember, "reason": "They asked us to.",
	})
	return s
}

// attackRefusal is what a call by its row is refused with.
type attackRefusal func(call string, rule identity.Rule) (connect.Code, refusal.Reason)

// attackAlways is one refusal for every call.
func attackAlways(code connect.Code, reason refusal.Reason) attackRefusal {
	return func(string, identity.Rule) (connect.Code, refusal.Reason) { return code, reason }
}

// attackNoRole is what somebody without the role of a row is refused with. A row that only a machine credential opens
// says that one is missing.
func attackNoRole(_ string, rule identity.Rule) (connect.Code, refusal.Reason) {
	if rule.ProjectRole == "" {
		return connect.CodeUnauthenticated, refusal.CredentialNeeded
	}
	return connect.CodePermissionDenied, refusal.CallerProjectRole
}

// attackNotOfProject is what somebody with no part in the project that is named is refused with.
func attackNotOfProject(call string, rule identity.Rule) (connect.Code, refusal.Reason) {
	code, reason := attackNoRole(call, rule)
	if reason == refusal.CallerProjectRole {
		reason = refusal.CallerNotOfProject
	}
	return code, reason
}

// attackNoRobot is what a non-human identity without a role in the project is refused with.
func attackNoRobot(call string, rule identity.Rule) (connect.Code, refusal.Reason) {
	if attackClosedToNonHumans(call, rule) {
		return connect.CodePermissionDenied, refusal.CallerIsNonHuman
	}
	return attackNoRole(call, rule)
}

// isRefusedAll makes calls that run a product, and each is refused as its row says. It returns the refusals.
func (s *attackProduct) isRefusedAll(whoever attacker, calls []string, names attackNames, why attackRefusal) map[string]*Refusal {
	s.w.T.Helper()
	refusals := map[string]*Refusal{}
	for _, call := range calls {
		code, reason := why(call, identity.Asks[call])
		refusals[call] = whoever.isRefused(call, attackRequest(s.w.T, call, names), code, reason)
	}
	return refusals
}

// withProject are the calls that name the project they are about. Any other is about the project of the token.
func (s *attackProduct) withProject() []string {
	s.w.T.Helper()
	return slices.DeleteFunc(slices.Clone(s.calls), func(call string) bool {
		return !slices.Contains(attackPaths(s.w.T, call), "project_id")
	})
}

// spares runs an attack, and fails where anything of the product is another thing afterwards.
func (s *attackProduct) spares(what string, attack func()) {
	s.w.T.Helper()
	attackSpares(s.w, what, []string{s.harbour.ID, s.dana.Person.ID}, attack)
}

// atHost is somebody's token sent to a product's address, whichever product it was made for, with headers beside it.
func (s *attackProduct) atHost(p *Product, d *Device, who string, beside http.Header) attacker {
	return attacker{w: s.w, who: who, calls: s.w.client(p.Host, oneHeader("Authorization", "Bearer "+d.Access)), headers: beside}
}

// byUser has somebody who only uses the product run it.
func (s *attackProduct) byUser() {
	s.w.T.Helper()
	s.spares("somebody who uses the product", func() {
		s.isRefusedAll(attackerOn(s.alice, "somebody who uses the product"), s.calls, s.names, attackNoRole)
	})
}

// fromConsole has the owner of another product name this one, and one that nobody has. The answers are alike.
func (s *attackProduct) fromConsole() {
	s.w.T.Helper()
	mallory := attackerOn(s.meadow.signedInOwner(), "the owner of another product")
	named := s.withProject()
	s.spares("the owner of another product", func() {
		theirs := s.isRefusedAll(mallory, named, s.names, attackNotOfProject)
		nobodys := s.isRefusedAll(mallory, named, s.names.with(attackNames{"project_id": identity.NewID()}), attackNotOfProject)
		for _, call := range named {
			attackAlike(s.w, "the project of "+call, theirs[call], nobodys[call])
		}
	})
}

// withAnothersToken uses the tokens of one product for the other: at its address, with its publishable key, and with
// its name in the request.
func (s *attackProduct) withAnothersToken() {
	s.w.T.Helper()
	otherKey := oneHeader(middleware.ProjectKeyHeader, s.meadow.credential("publishable").GetPublicId())
	mismatch := attackAlways(connect.CodePermissionDenied, refusal.TokenProjectMismatch)
	s.spares("a token of another product", func() {
		s.isRefusedAll(s.atHost(s.harbour, s.gil, "an admin of another product, at this one's address", nil), s.calls, s.names, mismatch)
		s.isRefusedAll(s.atHost(s.harbour, s.meadow.signedInOwner(), "the owner of another product, with a console token", nil),
			s.calls, s.names, mismatch)
		s.isRefusedAll(s.atHost(s.harbour, s.eve, "an admin with another product's key beside the token", otherKey), s.calls, s.names, mismatch)
	})
	s.isRefusedAll(attackerOn(s.eve, "an admin who names another product"), s.withProject(),
		s.names.with(attackNames{"project_id": s.meadow.ID}), attackNotOfProject)
}

// byThePath has an admin of Meadow name the other product in the address of a call. That says nothing: the answer is
// about Meadow.
func (s *attackProduct) byThePath() {
	s.w.T.Helper()
	named := url.Values{"project_id": {s.harbour.ID}, "project_key": {s.harbour.credential("publishable").GetRawKey()}}
	answer := attackSignFetch(s.w, nil, http.MethodPost,
		"https://"+s.meadow.Host+identityv1connect.IdentityServiceListUsersProcedure+"?"+named.Encode(), "{}",
		http.Header{"Authorization": {"Bearer " + s.gil.Access}, "Content-Type": {"application/json"}})
	Equal(s.w.T, "the status of a list of people", answer.status, http.StatusOK)
	Equal(s.w.T, "the list has the people of the token's product", strings.Contains(answer.body, s.gil.Person.ID), true)
	for _, d := range []*Device{s.dana, s.alice, s.eve} {
		Equal(s.w.T, "the list has somebody of the product in the address", strings.Contains(answer.body, d.Person.ID), false)
	}
}

// byNonHuman has a non-human identity of an admin's run the product. What its owner may do says nothing about it.
func (s *attackProduct) byNonHuman() {
	s.w.T.Helper()
	report := s.eve.AddNonHuman("Report")
	report.SignInTo(nil)
	itself := attacker{w: s.w, who: "a non-human identity of an admin", calls: report.Client}
	s.spares("a non-human identity of an admin", func() { s.isRefusedAll(itself, s.calls, s.names, attackNoRobot) })
}

// withoutProof has the two who run the product call an hour after they signed in. They read, and change nothing.
func (s *attackProduct) withoutProof() {
	s.w.T.Helper()
	s.w.Pass(time.Hour)
	s.harbour.Owner.Renew()
	s.eve.Renew()
	owner := attackerOn(s.harbour.Owner, "an owner an hour after they signed in")
	admin := attackerOn(s.eve, "an admin an hour after they signed in")
	named := s.withProject()
	s.spares("an admin with an old proof", func() {
		for _, call := range s.calls {
			if call == "CheckSender" { // It looks at the records of a domain again, and keeps what it saw.
				continue
			}
			rule, whoever := identity.Asks[call], admin
			if slices.Contains(named, call) {
				whoever = owner
			}
			req := attackRequest(s.w.T, call, s.names)
			switch {
			case rule.ProjectRole == "":
			case rule.Recent:
				whoever.isRefused(call, req, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
			default:
				_, refused := whoever.tries(call, req)
				if refused != nil && refused.Code != connect.CodeNotFound && refused.Code != connect.CodeInvalidArgument {
					s.w.T.Errorf("%s only reads, and refused %s with %v (%s): %s", call, whoever.who, refused.Code, refused.Reason, refused.Says)
				}
			}
		}
	})
}

// lowered takes the role from Eve. The token she got while she had it opens nothing any more.
func (s *attackProduct) lowered() {
	s.w.T.Helper()
	s.eve.Recently()
	Do(s.w, s.eve.ListUsers, &pb.ListUsersRequest{})
	doorsSetsRole(s.harbour, s.eve.Person, identity.RoleMember)
	s.spares("an admin who is none any more", func() {
		s.isRefusedAll(attackerOn(s.eve, "an admin whose role was taken a moment ago"), s.calls, s.names, attackNoRole)
	})
	s.eve.Renew()
	s.isRefusedAll(attackerOn(s.eve, "the same with a newer token"), s.calls, s.names, attackNoRole)
}
