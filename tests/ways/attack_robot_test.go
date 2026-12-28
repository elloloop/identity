//go:build e2e

package ways

import (
	"maps"
	"slices"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attackRobotsBox is a mailbox that whoever runs the identities reads.
const attackRobotsBox = "build@example.net"

// attackRobot is Acme, with Alice in it, and what of hers and of Acme's a call can name. lena is an account that Acme
// made and that nobody set up yet.
type attackRobot struct {
	w     *World
	acme  *Company
	alice *Device
	lena  *kindsMade
	names attackNames
}

func newAttackRobot(w *World) *attackRobot {
	w.T.Helper()
	s := &attackRobot{w: w, acme: w.Company("Acme", w.Person("bob@acme.example"), "acme.example", "acme-post.example")}
	s.names = attackNobodys().with(attackNamesOf(s.acme)).with(attackNames{"project_id": w.Product.ID})
	s.alice = attackMember(s.acme, "alice@acme.example", identity.RoleMember)
	s.lena = kindsMakes(s.acme, "lena")
	return s
}

// attackRobotAdmin is a non-human identity that nothing more can be given to.
type attackRobotAdmin struct {
	n *NonHuman
	// what says whose it is.
	what string
	// at is the company it runs, and nil for one that runs the product.
	at *Company
}

// admins are Acme's own identity and one that its owner owns, both with every duty there, and one with the admin's role
// in the whole product.
func (s *attackRobot) admins() []attackRobotAdmin {
	s.w.T.Helper()
	bobs := s.acme.Founder.AddNonHuman("Assistant")
	Do(s.w, s.acme.Admin().AddNonHumanIdentityTenantMember, nonHumanInto(s.acme, bobs))
	gil := s.w.Product.Staff(identity.RoleAdmin)
	products := gil.AddNonHuman("Nightly")
	Do(s.w, gil.SetNonHumanIdentityRole, &pb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: products.ID, Role: identity.RoleAdmin})

	all := []attackRobotAdmin{
		{n: s.acme.Admin().AddNonHuman("Build"), what: "Acme's own identity", at: s.acme},
		{n: bobs, what: "an identity of Acme's owner", at: s.acme},
		{n: products, what: "an identity that runs the product"},
	}
	for _, one := range all {
		if one.at != nil {
			doorsGivesRole(one.at.Admin(), &Person{ID: one.n.ID}, identity.RoleAdmin)
		}
	}
	return all
}

// attackDeed is one call with what it sends.
type attackDeed struct {
	call string
	req  proto.Message
}

// signIns are the ways to hold somebody's sign-in, each with a request that is right but for who sends it: ask is an app
// that waits for Alice's yes, and shown is a device that waits to be let in.
func (s *attackRobot) signIns(ask *appAsk, shown attackSignQR) []attackDeed {
	alice := s.alice.Person
	return []attackDeed{
		{"ResetUserPassword", &pb.ResetUserPasswordRequest{UserId: alice.ID, GenerateTempPassword: true}},
		{"ResetManagedAccount", &pb.ResetManagedAccountRequest{TenantId: s.acme.ID, UserId: s.lena.ID, DeliveryAddress: attackRobotsBox}},
		{"ResetManagedAccount", &pb.ResetManagedAccountRequest{TenantId: s.acme.ID, UserId: s.lena.ID, HandOver: true}},
		{"MergeAccounts", &pb.MergeAccountsRequest{TakeAddress: true, ProofId: identity.NewID()}},
		{"InviteUser", &pb.InviteUserRequest{Email: attackRobotsBox, Name: "Alice Hill", CreateImmediately: true}},
		{"SetDomainAlias", &pb.SetDomainAliasRequest{
			TenantId: s.acme.ID, DomainId: s.names["domain_id"], AliasOfDomainId: s.names["alias_of_domain_id"], Swap: true,
		}},
		{"GiveAddress", &pb.GiveAddressRequest{TenantId: s.acme.ID, UserId: alice.ID, Address: "box@acme.example"}},
		{"ApproveQrLogin", shown.approval(shown.asked.GetNumber())},
		{"DecideOIDCAuthorization", ask.decision(0, true)},
	}
}

// signsNobodyIn has an identity make every call that is for people only, take each way to somebody's sign-in, begin a
// proof as Alice, and look at the app that waits for her.
func (s *attackRobot) signsNobodyIn(whoever attacker, ask *appAsk, shown attackSignQR) {
	s.w.T.Helper()
	for _, call := range slices.Sorted(maps.Keys(identity.Asks)) {
		if attackClosedToNonHumans(call, identity.Asks[call]) {
			whoever.isRefused(call, attackRequest(s.w.T, call, s.names), connect.CodePermissionDenied, refusal.CallerIsNonHuman)
		}
	}
	for _, deed := range s.signIns(ask, shown) {
		whoever.isRefused(deed.call, deed.req, connect.CodePermissionDenied, refusal.CallerIsNonHuman)
	}
	alice := s.alice.Person
	for _, use := range []pb.ProofUse{pb.ProofUse_PROOF_USE_SIGN_IN, pb.ProofUse_PROOF_USE_SESSION, pb.ProofUse_PROOF_USE_ONE_CALL} {
		whoever.isRefused("StartProof", s.alice.beginning(alice.Code(alice.Names[0]), use),
			connect.CodePermissionDenied, refusal.NonHumanIdentitySignIn)
	}
	whoever.isRefused("GetOIDCAuthorization", &pb.GetOIDCAuthorizationRequest{RequestId: ask.request},
		connect.CodePermissionDenied, refusal.AppPersonOnly)
}

// invites has an identity that runs Acme invite with more than a member's place: with words of its own, with an account
// that it would set up itself, and as an admin. What is refused alone is refused for the same reason among others.
func (s *attackRobot) invites(whoever attacker) {
	s.w.T.Helper()
	invitation := func(change func(*pb.CreateTenantInvitationRequest)) *pb.CreateTenantInvitationRequest {
		r := &pb.CreateTenantInvitationRequest{
			TenantId: s.acme.ID, Email: attackRobotsBox, Role: identity.RoleMember, ClientRequestId: randomHex(16),
		}
		change(r)
		return r
	}
	rows := []*pb.CreateTenantInvitationRequest{
		invitation(func(r *pb.CreateTenantInvitationRequest) { r.Note = "Call me about your account" }),
		invitation(func(r *pb.CreateTenantInvitationRequest) {
			r.AccountUsername, r.AccountDomain = "olga", s.acme.Domains[0]
		}),
		invitation(func(r *pb.CreateTenantInvitationRequest) { r.Role = identity.RoleAdmin }),
	}
	reasons := []refusal.Reason{refusal.FieldNotCallers, refusal.FieldNotCallers, refusal.GrantAboveCaller}
	for i, row := range rows {
		whoever.isRefused("CreateTenantInvitation", row, connect.CodePermissionDenied, reasons[i])
	}
	answer, refused := whoever.tries("CreateTenantInvitations", &pb.CreateTenantInvitationsRequest{TenantId: s.acme.ID, Invitations: rows})
	if refused != nil {
		s.w.T.Fatalf("a list of invitations is judged row by row, and %s was refused all: %v (%s)", whoever.who, refused.Code, refused.Reason)
	}
	results := answer.(*pb.CreateTenantInvitationsResponse).GetResults()
	Equal(s.w.T, "how many rows of a list have a result", len(results), len(rows))
	for i, result := range results {
		if result.GetMade() != nil || result.GetReason() != string(reasons[i]) {
			s.w.T.Errorf("row %d of a list by %s was made: %t, and is refused with %q, where %q is wanted",
				i, whoever.who, result.GetMade() != nil, result.GetReason(), reasons[i])
		}
	}
}

// byAdmins has each identity that runs something try to sign somebody in.
func (s *attackRobot) byAdmins() {
	s.w.T.Helper()
	admins := s.admins()
	ask, err := s.alice.asksFor(s.acme.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC), "/")
	if err != nil {
		s.w.T.Fatalf("Alice's browser asks for an app: %v", err)
	}
	shown := attackSignShows(s.w.Person("mallory@example.net").Device("Kiosk"), "Alice's telephone")
	for _, one := range admins {
		one.n.SignInTo(one.at)
		whoever := attacker{w: s.w, who: one.what, calls: one.n.Client}
		attackNothingAtAll(s.w, one.what, func() {
			s.signsNobodyIn(whoever, ask, shown)
			if one.at != nil {
				s.invites(whoever)
			}
		})
	}
	shown.gets(pb.QrLoginStatus_QR_LOGIN_STATUS_PENDING)
	Equal(s.w.T, "the letters in the box of whoever runs the identities", len(s.w.Post.To(attackRobotsBox)), 0)
}

// byPrograms has a program that Alice let act for her, and one that she let act as an identity of hers, make every call
// there is, those that ask nothing of anybody too.
func (s *attackRobot) byPrograms() {
	s.w.T.Helper()
	service := s.w.Product.AddProgramService("Messages")
	service.Changed(func(set *pb.ResourceServerSettings) { set.NonHuman = true })
	program := s.w.Product.NewProgram("Helper", ByItsAddress, service)
	diary := s.alice.AddNonHuman("Diary")
	for what, connected := range map[string]*Connected{
		"a program that acts for somebody":               program.Asks(s.alice, service).Yes(),
		"a program that acts as somebody's own identity": program.Asks(s.alice, service).Yes(AsNonHuman(diary)),
	} {
		whoever := attacker{
			w: s.w, who: what, calls: s.w.client(s.w.Product.Host, oneHeader("Authorization", "Bearer "+connected.Access)),
			headers: oneHeader("X-Forwarded-For", s.w.newNetwork()),
		}
		attackNothingAtAll(s.w, what, func() {
			for _, call := range slices.Sorted(maps.Keys(identity.Asks)) {
				whoever.isRefused(call, attackRequest(s.w.T, call, s.names), connect.CodeUnauthenticated, refusal.TokenOfAProgram)
			}
		})
	}
}

// attackNothingAtAll runs an attack, and fails where it wrote anything besides the lines of its refusals, or where
// anybody got a letter or an event for it.
func attackNothingAtAll(w *World, what string, attack func()) {
	w.T.Helper()
	w.Settle()
	rows, told := raceRowsOf(w), raceToldAll(w)
	attack()
	w.Settle()
	Equal(w.T, "what "+what+" changed", raceRowsOf(w).since(rows), map[string]string{})
	Equal(w.T, "what was sent for "+what, raceMore(raceToldAll(w), told), map[string]int{})
}
