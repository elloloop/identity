//go:build e2e

package ways

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// guestWork is the one address of Alice's that a host knows. Alice signs in with another.
const guestWork = "alice@acme.example"

// The words of the contract for an invitation whose time is over, and for a change to a company's people in its list.
const (
	guestExpired = "expired"
	guestChanged = "member_changed"
)

// guestPlace invites somebody as a guest.
func guestPlace(r *pb.CreateTenantInvitationRequest) { r.Role = identity.RoleGuest }

// guestAsking is the call that invites an address, which is another one each time it is made.
func guestAsking(c *Company, address, role string) *pb.CreateTenantInvitationRequest {
	return &pb.CreateTenantInvitationRequest{
		TenantId: c.ID, Email: address, Role: role, ClientRequestId: randomHex(16),
	}
}

// guestPage is what the page of an invitation shows whoever opens its link.
func guestPage(w *World, token string) *pb.GetTenantInvitationResponse {
	w.T.Helper()
	return Do(w, w.Person().Device("Library").GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: token})
}

// guestTaking is the call that accepts an invitation with a proof.
func guestTaking(i *Invitation, proofID string) *pb.AcceptTenantInvitationRequest {
	return &pb.AcceptTenantInvitationRequest{Token: i.Token, ProofId: proofID}
}

// guestListed is one invitation as the company's admins see it.
func guestListed(office *Visit, id string) *pb.TenantInvitation {
	w := office.w
	w.T.Helper()
	listed := Do(w, office.ListTenantInvitations, &pb.ListTenantInvitationsRequest{TenantId: office.Company.ID}).GetInvitations()
	at := slices.IndexFunc(listed, func(i *pb.TenantInvitation) bool { return i.GetId() == id })
	if at < 0 {
		w.T.Fatalf("%s sent an invitation that is not on its list", office.Company.Name)
	}
	return listed[at]
}

// guestLines are the lines of a company's audit list about one invitation, the newest first.
func guestLines(office *Visit, id string) []*pb.TenantAuditEvent {
	w := office.w
	w.T.Helper()
	lines := Do(w, office.ListTenantAuditEvents, &pb.ListTenantAuditEventsRequest{
		TenantId: office.Company.ID, Type: guestChanged,
	}).GetEvents()
	return slices.DeleteFunc(lines, func(line *pb.TenantAuditEvent) bool { return line.GetTargetUserId() != id })
}

// guestShownOnly checks that nothing the admins of a company can read has one of these addresses or names.
func guestShownOnly(office *Visit, others ...string) {
	w, id := office.w, office.Company.ID
	w.T.Helper()
	shown := map[string]string{
		"members":     inWords(Do(w, office.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: id})),
		"addresses":   inWords(Do(w, office.ListTenantAddresses, &pb.ListTenantAddressesRequest{TenantId: id})),
		"invitations": inWords(Do(w, office.ListTenantInvitations, &pb.ListTenantInvitationsRequest{TenantId: id})),
		"audit list":  inWords(Do(w, office.ListTenantAuditEvents, &pb.ListTenantAuditEventsRequest{TenantId: id})),
	}
	for list, words := range shown {
		for _, other := range others {
			if strings.Contains(words, other) {
				w.T.Errorf("the %s of %s name %q, which is not its to know", list, office.Company.Name, other)
			}
		}
	}
}

// guestHeard are the events of a type about one person, the oldest first.
func guestHeard(w *World, kind string, who *Person) []identity.Event {
	w.T.Helper()
	return slices.DeleteFunc(w.Events.Heard(kind), func(e identity.Event) bool { return e.UserID != who.ID })
}

// guestHeardJoined checks that the product's listeners were told once that somebody joined a company.
func guestHeardJoined(c *Company, who *Person, role string) {
	c.w.T.Helper()
	heard := guestHeard(c.w, "member.joined", who)
	if len(heard) != 1 || heard[0].TenantID != c.ID || heard[0].Role != role {
		c.w.T.Errorf("the product must hear once that somebody joined %s as %s, and heard %+v", c.Name, role, heard)
	}
}

// guestNotIn checks that a refusal added neither an address to an account nor a place in a company.
func guestNotIn(c *Company, d *Device, address string) {
	c.w.T.Helper()
	if d.Has(address) != nil {
		c.w.T.Errorf("the account got %s, although the invitation was refused", address)
	}
	if _, in := d.Opens()[c.ID]; in {
		c.w.T.Errorf("somebody has a place in %s, although the invitation was refused", c.Name)
	}
}

// TestAGuestIsInvitedByAddress invites somebody by the only address their host knows, before anybody knows whether
// that address has an account or a company.
func TestAGuestIsInvitedByAddress(t *testing.T) {
	t.Parallel()
	w := New(t)
	dana, alice := w.Person("dana@beta.example"), w.Person("alice@example.com", guestWork)
	beta := w.Company("Beta", dana, "beta.example")
	office := beta.Admin()

	var asked *pb.CreateTenantInvitationRequest
	first := office.Invite(guestWork, guestPlace, func(r *pb.CreateTenantInvitationRequest) { asked = r })
	guestLetter(w, first.Letter)

	listed := guestListed(office, first.ID)
	Equal(t, "the address on the list", listed.GetEmail(), guestWork)
	Equal(t, "who invited", listed.GetInvitedBy(), dana.ID)
	Equal(t, "the role on the list", listed.GetRole(), identity.RoleGuest)
	Equal(t, "how the invitation stands", listed.GetStatus(), identity.InvitationPending)
	Equal(t, "how long it lasts", listed.GetExpiresAt().AsTime().Sub(listed.GetCreatedAt().AsTime()), 7*Day)
	if listed.GetUserId() != "" || listed.GetAccountAddress() != "" {
		t.Errorf("the list says something of an account that may have the address: %s", inWords(listed))
	}

	again := Do(w, office.CreateTenantInvitation, asked)
	Equal(t, "the invitation that the same request answers with", again.GetInvitation().GetId(), first.ID)
	Equal(t, "whether the same request answers with what the link carries", again.GetRawToken(), "")
	Equal(t, "how many letters the same request sent", len(w.Post.To(guestWork)), 1)

	guestHeldOrNot(office)
	second := guestInvitedAnew(beta, first)
	laptop := alice.SignUp()
	Refused(w, laptop.AcceptTenantInvitation, guestTaking(first, ""), connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
	guestNotInvited(beta)
	guestKeptAtHome(beta, laptop, second)

	office = beta.Admin()
	revoking := &pb.RevokeTenantInvitationRequest{TenantId: beta.ID, InvitationId: second.ID}
	revoked := Do(w, office.RevokeTenantInvitation, revoking).GetInvitation()
	Equal(t, "how a revoked invitation stands", revoked.GetStatus(), identity.InvitationRevoked)
	Equal(t, "an invitation that is revoked twice", Do(w, office.RevokeTenantInvitation, revoking).GetInvitation(), revoked)
	Equal(t, "what the page of a revoked one says", guestPage(w, second.Token).GetStatus(), identity.InvitationRevoked)
	Refused(w, laptop.AcceptTenantInvitation, guestTaking(second, ""), connect.CodeFailedPrecondition, refusal.InvitationNotOpen)

	Equal(t, "how many lines the audit list has of the first invitation", len(guestLines(office, first.ID)), 1)
	lines := guestLines(office, second.ID)
	Equal(t, "how many lines it has of the second, which was made and revoked", len(lines), 2)
	for _, line := range lines {
		Equal(t, "who did it, by the audit list", line.GetActorUserId(), dana.ID)
	}

	guestTooLate(beta, laptop)
	guestInvitedTooOften(t)
}

// guestLetter checks the mail of an invitation from Beta: whom it is from, what it is about, and its two links.
func guestLetter(w *World, letter Letter) {
	w.T.Helper()
	for _, said := range []string{"dana@beta.example", "Beta", w.Product.Name, "guest"} {
		if !strings.Contains(letter.Text, said) {
			w.T.Errorf("the mail of an invitation does not say %q:\n%s", said, letter.Text)
		}
	}
	if !strings.Contains(letter.From, "@"+w.Product.Host) {
		w.T.Errorf("the mail of an invitation is from %q, and must be from the product", letter.From)
	}
	if letter.Link(w) == letter.Report(w) {
		w.T.Error("the button of an invitation goes where the link goes that says nobody wanted it")
	}
}

// guestHeldOrNot invites an address that has an account and one that nobody has. Whoever invites cannot tell which is
// which, and neither can whoever reads the subject line over a shoulder.
func guestHeldOrNot(office *Visit) {
	w := office.w
	w.T.Helper()
	w.Person("carol@example.com").SignUp()
	invited := func(address string) (*pb.CreateTenantInvitationResponse, *pb.TenantInvitation, Letter) {
		w.T.Helper()
		made := Do(w, office.CreateTenantInvitation, guestAsking(office.Company, address, identity.RoleGuest))
		listed := guestListed(office, made.GetInvitation().GetId())
		for _, i := range []*pb.TenantInvitation{made.GetInvitation(), listed} {
			Equal(w.T, "the address of an invitation", i.GetEmail(), address)
			i.Email = ""
		}
		return made, listed, signInLetter(w, address)
	}
	held, heldListed, heldLetter := invited("carol@example.com")
	free, freeListed, freeLetter := invited("nobody@example.com")
	Same(w.T, "an invitation to an address with an account and to one without", held, free)
	Same(w.T, "the two on the list", heldListed, freeListed)
	Equal(w.T, "the kinds of the two letters", heldLetter.Kind, freeLetter.Kind)
	Equal(w.T, "the subjects of the two letters", heldLetter.Subject, freeLetter.Subject)
}

// guestInvitedAnew invites the address of an open invitation once more. That must wait for five minutes, so nobody's
// mailbox is filled, and then the first link is over.
func guestInvitedAnew(beta *Company, first *Invitation) *Invitation {
	w := beta.w
	w.T.Helper()
	const wait = 5 * time.Minute
	soon := Refused(w, beta.Admin().CreateTenantInvitation, guestAsking(beta, guestWork, identity.RoleGuest),
		connect.CodeResourceExhausted, refusal.InvitationTooSoon)
	said, says := soon.Detail.(*errdetails.RetryInfo)
	if left := said.GetRetryDelay().AsDuration(); !says || left <= 0 || left > wait {
		w.T.Errorf("whoever invites the same address again too soon must be told when they may: %s", inWords(soon.Detail))
	}
	w.Pass(wait)
	second := beta.Admin().Invite(guestWork, guestPlace)
	Equal(w.T, "what the page of the first link says once there is a second", guestPage(w, first.Token).GetStatus(), identity.InvitationRevoked)
	Equal(w.T, "what the page of the second says", guestPage(w, second.Token).GetStatus(), identity.InvitationPending)
	return second
}

// guestNotInvited goes through who may not invite whom. None of it sends a mail.
func guestNotInvited(beta *Company) {
	w := beta.w
	w.T.Helper()
	const stranger = "frank@example.com"
	laptop := w.Person("erin@beta.example").SignUp()
	laptop.Join(beta)
	Refused(w, laptop.Enter(beta).CreateTenantInvitation, guestAsking(beta, stranger, identity.RoleGuest),
		connect.CodePermissionDenied, refusal.CallerTenantRole)

	office := beta.Admin()
	Do(w, office.SetTenantMemberRole, &pb.SetTenantMemberRoleRequest{
		TenantId: beta.ID, UserId: laptop.Person.ID, Role: identity.RoleAdmin,
	})
	Refused(w, laptop.Enter(beta).CreateTenantInvitation, guestAsking(beta, stranger, identity.RoleOwner),
		connect.CodePermissionDenied, refusal.GrantAboveCaller)
	Refused(w, office.CreateTenantInvitation, guestAsking(beta, "frank at example", identity.RoleGuest),
		connect.CodeInvalidArgument, refusal.InvitationAddressInvalid)

	office.SetRule(func(r *pb.TenantRule) { r.GuestsAllowed = false })
	Refused(w, beta.Admin().CreateTenantInvitation, guestAsking(beta, stranger, identity.RoleGuest),
		connect.CodeFailedPrecondition, refusal.GuestsNotTaken)
	beta.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsAllowed = true })
	Equal(w.T, "how many letters went to somebody nobody could invite", len(w.Post.To(stranger)), 0)
}

// guestKeptAtHome has Acme come to the product and keep its addresses to itself while an invitation to one of them is
// open. Whoever opens the link is told what to do, and not which company it was.
func guestKeptAtHome(beta *Company, laptop *Device, open *Invitation) {
	w := beta.w
	w.T.Helper()
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	acme.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsElsewhere = pb.GuestsElsewhere_GUESTS_ELSEWHERE_NOWHERE })
	laptop.Recently()
	refused := Refused(w, laptop.AcceptTenantInvitation, guestTaking(open, laptop.Shown(laptop.Person.Code(guestWork))),
		connect.CodeFailedPrecondition, refusal.GuestsNotLetElsewhere)
	if strings.Contains(refused.Says, acme.Name) {
		w.T.Errorf("a refused invitation names the company that keeps its addresses: %q", refused.Says)
	}
	guestNotIn(beta, laptop, guestWork)
	guestShownOnly(beta.Admin(), acme.Name, acme.ID)
}

// guestTooLate opens a link whose week is over.
func guestTooLate(c *Company, laptop *Device) {
	w := c.w
	w.T.Helper()
	invited := c.Admin().Invite("frank@example.com", guestPlace)
	laptop.Renew()
	for _, days := range []Span{4 * Day, 3 * Day} {
		w.Pass(days)
		c.Founder.Renew()
		laptop.Renew()
	}
	Equal(w.T, "what the page of an old invitation says", guestPage(w, invited.Token).GetStatus(), guestExpired)
	Refused(w, laptop.AcceptTenantInvitation, guestTaking(invited, ""), connect.CodeFailedPrecondition, refusal.InvitationExpired)
}

// guestInvitedTooOften sends more invitations in a day than the product lets a company send.
func guestInvitedTooOften(t *testing.T) {
	t.Helper()
	w := New(t, Set("invitations.max_per_tenant", 3))
	gamma := w.Company("Gamma", w.Person("gil@example.com"))
	for _, name := range []string{"hugo", "ines", "jan"} {
		gamma.Admin().Invite(name+"@example.com", guestPlace)
	}
	asked := guestAsking(gamma, "kim@example.com", identity.RoleGuest)
	refused := Refused(w, gamma.Admin().CreateTenantInvitation, asked, connect.CodeResourceExhausted, refusal.InvitationTooMany)
	wait, says := refused.Detail.(*errdetails.RetryInfo)
	if !says || wait.GetRetryDelay().AsDuration() != Day {
		t.Errorf("a company that sent all its invitations of a day must be told to wait for one: %s", inWords(refused.Detail))
	}
	Equal(t, "how many letters the refused one sent", len(w.Post.To("kim@example.com")), 0)
	w.Pass(Day)
	Do(w, gamma.Admin().CreateTenantInvitation, asked)
	Equal(t, "how many letters came a day later", len(w.Post.To("kim@example.com")), 1)
}

// TestAnInvitationIsAcceptedWithTheAccountOneHas accepts an invitation to a second address of somebody who has an
// account already. It takes one code, and makes no second account.
func TestAnInvitationIsAcceptedWithTheAccountOneHas(t *testing.T) {
	t.Parallel()
	w := New(t)
	const own = "alice@example.com"
	alice := w.Person(own, guestWork)
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	laptop := alice.Device("Laptop")
	laptop.SignUp(w.Provider("google").Account(own))

	invited := beta.Admin().Invite(guestWork, guestPlace)
	page := guestPage(w, invited.Token)
	Equal(t, "the company on the page", page.GetTenantName(), "Beta")
	Equal(t, "who invites, by the page", page.GetInviterEmail(), "dana@beta.example")
	Equal(t, "the address on the page", page.GetEmail(), guestWork)
	Equal(t, "the role on the page", page.GetRole(), identity.RoleGuest)
	Equal(t, "how the invitation stands", page.GetStatus(), identity.InvitationPending)
	Equal(t, "whether the address has an account", page.GetAccountExists(), false)
	guestLinkAlone(beta, invited)

	taken := Do(w, laptop.AcceptTenantInvitation, guestTaking(invited, laptop.Shown(alice.Code(guestWork))))
	w.gaveOut(taken.GetAccessToken())
	place := taken.GetMembership()
	laptop.sits(place)
	Equal(t, "the role of the place", place.GetRole(), identity.RoleGuest)
	Equal(t, "the address of the place", place.GetThrough(), guestWork)
	claims := w.Product.Reads(taken.GetAccessToken())
	Equal(t, "the company of the token that came with it", claims.Tenant, beta.ID)
	Equal(t, "the role in the token", claims.TenantRole, identity.RoleGuest)
	Equal(t, "the address in the token", claims.Email, guestWork)
	Equal(t, "the letters to the address: the invitation and one code", len(w.Post.To(guestWork)), 2)
	for _, address := range []string{own, guestWork} {
		if laptop.Has(address) == nil {
			t.Errorf("the account must have %s, and has not", address)
		}
	}
	Equal(t, "the page of an invitation that was accepted", guestPage(w, invited.Token).GetStatus(), identity.InvitationAccepted)
	guestShownOnly(beta.Admin(), own)
	guestHeardJoined(beta, alice, identity.RoleGuest)

	guestAsksFirst(beta)
	guestWithoutAccount(beta)
	guestOfAnotherAccount(beta)
	guestLinksOver(beta)
	guestTwiceAtOnce(beta)
	guestTooLate(beta, guestFromLastMonth(beta))
	guestOfSuspended(beta)
}

// guestLinkAlone gives the link of an open invitation to somebody it was not sent to. Without a code from the invited
// mailbox it is worth nothing, and they learn no more than the page says.
func guestLinkAlone(beta *Company, invited *Invitation) {
	w := beta.w
	w.T.Helper()
	const other = "mallory@fay.example"
	mallory := w.Person("mallory@example.com", other)
	laptop := mallory.SignUp()
	page := guestPage(w, invited.Token)
	Equal(w.T, "the page for somebody it was sent on to",
		Do(w, laptop.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: invited.Token}), page)

	bare := Refused(w, laptop.AcceptTenantInvitation, guestTaking(invited, ""),
		connect.CodePermissionDenied, refusal.InvitationOtherAddress)
	proved := Refused(w, laptop.AcceptTenantInvitation, guestTaking(invited, laptop.Shown(mallory.Code(other))),
		connect.CodePermissionDenied, refusal.InvitationOtherAddress)
	if !proved.Alike(bare) {
		w.T.Errorf("with a code from another mailbox the link says %q, and without any %q", proved.Says, bare.Says)
	}
	guestNotIn(beta, laptop, guestWork)
	guestNotIn(beta, laptop, other)
	Equal(w.T, "the page after somebody else tried the link", guestPage(w, invited.Token), page)
}

// guestAsksFirst opens an invitation on a device that is signed out. The service asks whether there is an account
// before it makes one, and the proof that was given then accepts the invitation.
func guestAsksFirst(beta *Company) {
	w := beta.w
	w.T.Helper()
	const own, work = "nora@example.com", "nora@acme.example"
	nora := w.Person(own, work)
	nora.SignUp()
	invited := beta.Admin().Invite(work, guestPlace)
	phone := nora.Device("Phone")
	proof := phone.Begin(nora.Code(work), pb.ProofUse_PROOF_USE_SIGN_IN, Invited(invited.Token))
	if !proof.Finish().GetUnheld().GetInvited() {
		w.T.Fatal("somebody invited by an address that no account has must be asked whether they have one")
	}
	w.Pass(time.Minute)
	phone.SignIn(nora.Code(own))
	taken := Do(w, phone.AcceptTenantInvitation, guestTaking(invited, proof.Asked.GetProofId()))
	w.gaveOut(taken.GetAccessToken())
	phone.sits(taken.GetMembership())
	if phone.Has(work) == nil {
		w.T.Errorf("the account that accepted must have %s", work)
	}
	Equal(w.T, "the letters to the address: the invitation and one code", len(w.Post.To(work)), 2)
}

// guestWithoutAccount accepts an invitation with an account that is made on the way. The role is the one Dana gave.
func guestWithoutAccount(beta *Company) {
	w := beta.w
	w.T.Helper()
	const work = "olaf@acme.example"
	olaf := w.Person(work)
	invited := beta.Admin().Invite(work, func(r *pb.CreateTenantInvitationRequest) { r.Role = identity.RoleAdmin })
	phone := olaf.Device("Phone")
	proof := phone.Begin(olaf.Code(work), pb.ProofUse_PROOF_USE_SIGN_IN, Invited(invited.Token))
	if !proof.Finish().GetUnheld().GetInvited() {
		w.T.Fatal("somebody invited by an address that no account has must be asked whether they have one")
	}
	session := proof.Finish(MakingAnAccount).GetSignedIn()
	if !session.GetNewAccount() {
		w.T.Fatal("somebody without an account said so, and none was made")
	}
	phone.keep(session, lead{proved: map[pb.Way]time.Time{pb.Way_WAY_EMAIL_CODE: w.Clock.Now()}}, nil)
	phone.Renew()
	Equal(w.T, "the role of somebody who was invited as an admin", beta.Admin().Place(olaf).GetRole(), identity.RoleAdmin)
	Equal(w.T, "the letters to the address: the invitation and one code", len(w.Post.To(work)), 2)
	guestHeardJoined(beta, olaf, identity.RoleAdmin)
	phone.Enter(beta)
}

// guestOfAnotherAccount reads the mailbox of an address that is another account's. The invitation is that one's.
func guestOfAnotherAccount(beta *Company) {
	w := beta.w
	w.T.Helper()
	const work = "rosa@acme.example"
	w.Person(work).SignUp()
	sam := w.Person("sam@example.com", work)
	laptop := sam.SignUp()
	invited := beta.Admin().Invite(work, guestPlace)
	Equal(w.T, "whether the address has an account", guestPage(w, invited.Token).GetAccountExists(), true)
	w.Pass(time.Minute)
	Refused(w, laptop.AcceptTenantInvitation, guestTaking(invited, laptop.Shown(sam.Code(work))),
		connect.CodeAlreadyExists, refusal.IdentifierHeld)
	guestNotIn(beta, laptop, work)
}

// guestLinksOver opens a link that was revoked, and one that went to another address than the one that is typed. The
// two are answered alike.
func guestLinksOver(beta *Company) {
	w := beta.w
	w.T.Helper()
	const work = "tara@acme.example"
	tara := w.Person("tara@example.com", work)
	office := beta.Admin()
	over, others := office.Invite(work, guestPlace), office.Invite("ugo@acme.example", guestPlace)
	Do(w, office.RevokeTenantInvitation, &pb.RevokeTenantInvitationRequest{TenantId: beta.ID, InvitationId: over.ID})

	phone := tara.Device("Phone")
	revoked := phone.CannotBegin(tara.Code(work), pb.ProofUse_PROOF_USE_SIGN_IN,
		connect.CodeNotFound, refusal.InvitationNotFound, Invited(over.Token))
	elsewhere := phone.CannotBegin(tara.Code(work), pb.ProofUse_PROOF_USE_SIGN_IN,
		connect.CodeNotFound, refusal.InvitationNotFound, Invited(others.Token))
	if !revoked.Alike(elsewhere) {
		w.T.Errorf("a revoked link says %q, and one to another address %q", revoked.Says, elsewhere.Says)
	}

	laptop := tara.SignUp()
	Refused(w, laptop.AcceptTenantInvitation, guestTaking(over, laptop.Shown(tara.Code(work))),
		connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
	guestNotIn(beta, laptop, work)
}

// guestTwiceAtOnce accepts one invitation from two devices at the same moment.
func guestTwiceAtOnce(beta *Company) {
	w := beta.w
	w.T.Helper()
	const own, work = "uma@example.com", "uma@acme.example"
	uma := w.Person(own, work)
	invited := beta.Admin().Invite(work, guestPlace)
	devices := []*Device{uma.SignUp(), uma.Device("Phone")}
	w.Pass(time.Minute)
	devices[1].SignIn(uma.Code(own))
	asked := make([]*pb.AcceptTenantInvitationRequest, len(devices))
	for i, d := range devices {
		w.Pass(time.Minute)
		asked[i] = guestTaking(invited, d.Shown(uma.Code(work)))
	}
	taken := AtOnce(w, len(devices), func(i int) *pb.AcceptTenantInvitationResponse {
		answer, refused := Try(w, devices[i].AcceptTenantInvitation, asked[i])
		if refused != nil {
			w.T.Errorf("accepting twice at once was refused on %q: %v, %s (%s)",
				devices[i].Name, refused.Code, refused.Says, refused.Reason)
		}
		return answer
	})
	for _, answer := range taken {
		w.gaveOut(answer.GetAccessToken())
	}
	devices[0].sits(taken[0].GetMembership())
	Equal(w.T, "the place the other device was answered with", taken[1].GetMembership(), taken[0].GetMembership())
	guestHeardJoined(beta, uma, identity.RoleGuest)
}

// guestFromLastMonth opens invitations in sessions that are a month old. An address is a way into the account, so each
// is asked for a way of its own first, and until then neither the address nor the place is added. It returns a session
// that is still open.
func guestFromLastMonth(beta *Company) *Device {
	w := beta.w
	w.T.Helper()
	const veraWork, wenWork = "vera@acme.example", "wen@acme.example"
	vera, wen := w.Person("vera@example.com", veraWork), w.Person("wen@example.com", wenWork)
	laptop, tablet := vera.SignUp(), wen.SignUp()
	beta.Founder.Renew()
	for range 5 {
		w.Pass(6 * Day)
		for _, d := range []*Device{laptop, tablet, beta.Founder} {
			d.Renew()
		}
	}

	invited := beta.Admin().Invite(veraWork, guestPlace)
	taking := guestTaking(invited, laptop.Shown(vera.Code(veraWork)))
	refused := Refused(w, laptop.AcceptTenantInvitation, taking, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(w.T, refused.Steps(), pb.Way_WAY_EMAIL_CODE)
	guestNotIn(beta, laptop, veraWork)
	laptop.Prove(vera.Code(vera.Names[0]))
	taken := Do(w, laptop.AcceptTenantInvitation, taking)
	w.gaveOut(taken.GetAccessToken())
	laptop.sits(taken.GetMembership())

	invited = beta.Admin().Invite(wenWork, guestPlace)
	first := tablet.Begin(wen.Code(wenWork), pb.ProofUse_PROOF_USE_SESSION, Invited(invited.Token)).Finish()
	Asks(w.T, []*pb.ProofStep{first.GetNext()}, pb.Way_WAY_EMAIL_CODE)
	guestNotIn(beta, tablet, wenWork)
	second := tablet.Begin(wen.Code(wen.Names[0]), pb.ProofUse_PROOF_USE_SESSION,
		func(r *pb.StartProofRequest) { r.AfterProofId = first.GetProofId() }).Finish()
	if second.GetProved() == nil {
		w.T.Fatalf("a code to the invited address and one to their own led to %s", ledTo(second))
	}
	tablet.Renew()
	Equal(w.T, "the address of a place that was accepted by proofs alone", beta.Admin().Place(wen).GetThrough(), wenWork)
	return laptop
}

// guestOfSuspended accepts an invitation of a company that the product's staff suspended meanwhile.
func guestOfSuspended(c *Company) {
	w := c.w
	w.T.Helper()
	const work = "ida@acme.example"
	laptop := w.Person(work).SignUp()
	invited := c.Admin().Invite(work, guestPlace)
	Do(w, w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{
		ProjectId: w.Product.ID, TenantId: c.ID, Reason: "The bill was not paid.",
	})
	Refused(w, laptop.AcceptTenantInvitation, guestTaking(invited, ""), connect.CodePermissionDenied, refusal.TenantNotMember)
	if _, in := laptop.Opens()[c.ID]; in {
		w.T.Errorf("somebody got a place in %s, which is suspended", c.Name)
	}
}

// TestAnAccountACompanyMadeIsAGuestElsewhere has a company's own account join another company, for as long as its
// company lets it.
func TestAnAccountACompanyMadeIsAGuestElsewhere(t *testing.T) {
	t.Parallel()
	w := New(t, Set("access.admit_managed_accounts", true), Set("access.admit_managed_accounts_self_service", true))
	const bob, dana = "bob@acme.example", "dana@beta.example"
	acme := w.Company("Acme", w.Person(bob), "acme.example")
	beta := w.Company("Beta", w.Person(dana), "beta.example")

	evan, desk := guestMade(acme, "evan")
	place := desk.Accept(beta.Admin().Invite(evan.name, guestPlace), evan.Code(evan.name))
	Equal(t, "the role of the place", place.GetRole(), identity.RoleGuest)
	Equal(t, "the address of the place", place.GetThrough(), evan.name)
	desk.Enter(beta)

	kept := acme.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsElsewhere = pb.GuestsElsewhere_GUESTS_ELSEWHERE_NOWHERE })
	Equal(t, "how many of its addresses Acme is told are in use elsewhere", kept.GetAddressesUsedElsewhere(), int32(1))
	paused := beta.Admin().Place(evan.Person)
	Equal(t, "the place once Acme keeps its addresses to itself", paused.GetStatus(), identity.PlacePaused)
	Equal(t, "why it is paused", paused.GetPausedReason(), identity.PausedNotTaken)
	desk.CannotEnter(beta, refusal.EntryAddressGone)
	Equal(t, "how often the product hears that it is paused", len(guestHeard(w, "member.paused", evan.Person)), 1)
	Equal(t, "how many letters tell its holder", guestMailed(w, evan.name, "place_paused"), 1)
	Equal(t, "how many letters tell Dana", guestMailed(w, dana, "guests_paused"), 1)
	Refused(w, beta.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: beta.ID, UserId: evan.ID},
		connect.CodeFailedPrecondition, refusal.GuestsNotLetElsewhere)
	guestNotTold(beta, dana, acme, bob)

	faye, tablet := guestMade(acme, "faye")
	invited := beta.Admin().Invite(faye.name, guestPlace)
	Refused(w, tablet.AcceptTenantInvitation, guestTaking(invited, tablet.Shown(faye.Code(faye.name))),
		connect.CodeFailedPrecondition, refusal.GuestsNotLetElsewhere)
	if _, in := tablet.Opens()[beta.ID]; in {
		t.Error("an account that Acme lets go nowhere got a place at Beta")
	}

	acme.Admin().SetRule(func(r *pb.TenantRule) {
		r.GuestsElsewhere, r.GuestsElsewhereTenantIds = pb.GuestsElsewhere_GUESTS_ELSEWHERE_NAMED, []string{beta.ID}
	})
	restored := beta.Admin().Place(evan.Person)
	Equal(t, "the place once Acme lets its people go to Beta", restored.GetStatus(), identity.PlaceActive)
	Equal(t, "whether it is the same place", restored.GetId(), place.GetId())
	Equal(t, "how often the product hears that it is open again", len(guestHeard(w, "member.restored", evan.Person)), 1)
	desk.Again()
	desk.Enter(beta)
	gamma := w.Company("Gamma", w.Person("gil@example.com"))
	w.Pass(time.Minute)
	desk.Renew()
	Refused(w, desk.AcceptTenantInvitation,
		guestTaking(gamma.Admin().Invite(evan.name, guestPlace), desk.Shown(evan.Code(evan.name))),
		connect.CodeFailedPrecondition, refusal.GuestsNotLetElsewhere)

	guestIsNotTheirs(acme, evan, desk)
	guestMadeAgain(acme, beta, evan, desk)
	guestNotTold(beta, dana, acme, bob)
	guestOwnsElsewhere(acme, gamma, faye)
}

// guestMade has a company make an account, and its holder set it up by the link and sign in with it.
func guestMade(c *Company, username string) (*kindsMade, *Device) {
	c.w.T.Helper()
	made := kindsMakes(c, username)
	desk := made.Device("Desk")
	kindsSetsUp(desk, kindsSetUp(made.token, "", "Nine grey geese cross the river! 7"))
	return made, desk
}

// guestMailed is how many letters of a kind came to an address.
func guestMailed(w *World, address, kind string) int {
	w.T.Helper()
	return len(slices.DeleteFunc(w.Post.To(address), func(l Letter) bool { return l.Kind != kind }))
}

// guestNotTold checks that nothing a host reads names the company that keeps its addresses to itself: neither its
// lists nor its admin's mail.
func guestNotTold(host *Company, admin string, keeper *Company, keepersAdmin string) {
	w := host.w
	w.T.Helper()
	guestShownOnly(host.Admin(), keeper.Name, keeper.ID, keepersAdmin)
	for _, letter := range w.Post.To(admin) {
		if strings.Contains(letter.Subject+letter.Text, keeper.Name) {
			w.T.Errorf("a letter of the kind %s tells %s which company it was", letter.Kind, admin)
		}
	}
}

// guestIsNotTheirs tries what only somebody can do whose account is their own.
func guestIsNotTheirs(acme *Company, evan *kindsMade, desk *Device) {
	w := acme.w
	w.T.Helper()
	const private = "evan@example.com"
	evan.NowReads(private)
	Refused(w, desk.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: desk.Shown(evan.Code(private)), Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN,
	}, connect.CodeFailedPrecondition, refusal.AttachedKindNotAllowed)
	if desk.Has(private) != nil {
		w.T.Errorf("an account of Acme's got %s, which is not Acme's", private)
	}
	Refused(w, desk.CreateTenant, &pb.CreateTenantRequest{
		Name: "Delta", IdentifierId: desk.Has(evan.name).GetId(), ClientRequestId: randomHex(16),
	}, connect.CodePermissionDenied, refusal.TenantNotMadeHere)
	Refused(w, desk.Enter(acme).RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: evan.ID},
		connect.CodeFailedPrecondition, refusal.MemberMadeByTenant)
}

// guestMadeAgain resets the account for somebody new, who finds no place at Beta, and then ends it while they have one.
func guestMadeAgain(acme, beta *Company, evan *kindsMade, desk *Device) {
	w := acme.w
	w.T.Helper()
	const mailbox = "bob@acme.example"
	Do(w, acme.Admin().ResetManagedAccount, &pb.ResetManagedAccountRequest{
		TenantId: acme.ID, UserId: evan.ID, DeliveryAddress: mailbox,
	})
	letter := signInLetter(w, mailbox)
	Equal(w.T, "the kind of letter that a reset sends", letter.Kind, "set_up_account")
	if place := beta.Admin().Place(evan.Person); place != nil {
		w.T.Errorf("the account was made for somebody new, and still has a place at Beta: %s", inWords(place))
	}
	left := guestHeard(w, "member.removed", evan.Person)
	if len(left) != 1 || left[0].TenantID != beta.ID {
		w.T.Errorf("the product must hear once that the account left Beta, and heard %+v", left)
	}
	desk.Over("account_reset")

	next := w.Person(evan.name)
	next.ID = evan.ID
	other := next.Device("Another desk")
	token := signInToken(w, letter.Link(w))
	w.secret("the link that sets an account up", token)
	kindsSetsUp(other, kindsSetUp(token, "", "Four brown bears climb a hill! 7"))
	other.CannotEnter(beta, refusal.TenantNotMember)

	w.Pass(5 * time.Minute) // An address is not invited more often.
	other.Renew()
	other.Accept(beta.Admin().Invite(evan.name, guestPlace), next.Code(evan.name))
	Do(w, acme.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: evan.ID})
	if place := beta.Admin().Place(next); place != nil {
		w.T.Errorf("Acme ended the account, which still has a place at Beta: %s", inWords(place))
	}
	ended := guestHeard(w, "member.ended", next)
	if !slices.ContainsFunc(ended, func(e identity.Event) bool { return e.TenantID == beta.ID }) {
		w.T.Errorf("the product must hear that the account is no more at Beta, and heard %+v", ended)
	}
	if _, refused := Try(w, other.GetCurrentUser, &pb.GetCurrentUserRequest{}); refused == nil {
		w.T.Error("Acme ended the account, and its session goes on")
	}
}

// guestOwnsElsewhere makes one of Acme's accounts the only owner of another company. Acme cannot take it from its
// holder until that company has another owner.
func guestOwnsElsewhere(acme, gamma *Company, faye *kindsMade) {
	w := acme.w
	w.T.Helper()
	acme.Admin().SetRule(func(r *pb.TenantRule) {
		r.GuestsElsewhere, r.GuestsElsewhereTenantIds = pb.GuestsElsewhere_GUESTS_ELSEWHERE_ANYWHERE, nil
	})
	w.Pass(time.Minute)
	phone := faye.Device("Phone")
	phone.SignIn(faye.Code(faye.name)) // Only somebody who proved an address may own a company.
	invited := gamma.Admin().Invite(faye.name)
	taken := Do(w, phone.AcceptTenantInvitation, guestTaking(invited, ""))
	w.gaveOut(taken.GetAccessToken())
	phone.sits(taken.GetMembership())
	Do(w, gamma.Admin().TransferTenantOwnership, &pb.TransferTenantOwnershipRequest{TenantId: gamma.ID, UserId: faye.ID})
	Refused(w, acme.Admin().ResetManagedAccount, &pb.ResetManagedAccountRequest{
		TenantId: acme.ID, UserId: faye.ID, DeliveryAddress: faye.name,
	}, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
	phone.Works()
	Equal(w.T, "who owns Gamma after a reset that was refused", phone.Enter(gamma).Claims().TenantRole, identity.RoleOwner)
}

// TestAGuestsPlaceEndsOnItsDay ends a guest's place by itself, and lets the host renew it.
func TestAGuestsPlaceEndsOnItsDay(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com", guestWork)
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	beta.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsEndAfterDays = 90 })
	laptop := alice.SignUp()
	place := laptop.Accept(beta.Admin().Invite(guestWork, guestPlace), alice.Code(guestWork))
	ends := place.GetEndsAt().AsTime()
	Equal(t, "how long a guest's place lasts", ends.Sub(w.Clock.Now()), 90*Day)
	Equal(t, "when it ends, by the guest's own list", laptop.Opens()[beta.ID].GetEndsAt().AsTime(), ends)

	w.Pass(90*Day - time.Minute)
	phone := alice.Device("Phone")
	phone.SignIn(alice.Code(guestWork))
	visit := phone.Enter(beta)
	beta.FounderBack()

	w.Clock.Pass(time.Minute) // Nothing swept the places yet.
	refused := phone.CannotEnter(beta, refusal.EntryEnded)
	Equal(t, "how many steps would open a door whose time is over", len(refused.Steps()), 0)
	before := phone.Opens()[beta.ID]
	Equal(t, "when it ended, by Dana's list", beta.Admin().Place(alice).GetEndsAt().AsTime(), ends)

	w.Settle()
	Equal(t, "the guest's own list after the place was swept", phone.Opens()[beta.ID], before)
	over := beta.Admin().Place(alice)
	Equal(t, "the place on Dana's list", over.GetStatus(), identity.PlacePaused)
	Equal(t, "why it is paused", over.GetPausedReason(), identity.PausedEnded)
	Equal(t, "when it ended", over.GetEndsAt().AsTime(), ends)
	phone.CannotEnter(beta, refusal.EntryEnded)
	w.Settle() // A second sweep finds nothing to end.
	Equal(t, "how often the product hears that it ended", len(guestHeard(w, "member.ended", alice)), 1)
	Equal(t, "how many letters go to the address the place hung on", guestMailed(w, guestWork, "place_ended"), 1)
	Equal(t, "how many go to another address of the guest's", guestMailed(w, "alice@example.com", "place_ended"), 0)
	w.Pass(5 * time.Minute)
	if w.Product.WouldServe(visit.Access, beta.ID) {
		t.Error("five minutes after a guest's time was over a service still serves them")
	}

	guestRenewed(beta, alice, phone, place)
	guestEndsBySet(t)
	guestEndsByRule(t)
}

// guestEnds sets when somebody's place ends, and never for a nil time. It returns the place.
func guestEnds(office *Visit, who *Person, at *timestamppb.Timestamp) *pb.TenantMembership {
	office.w.T.Helper()
	return Do(office.w, office.SetMembershipEnd, &pb.SetMembershipEndRequest{
		TenantId: office.Company.ID, UserId: who.ID, EndsAt: at,
	}).GetMembership()
}

// guestRenewed renews a place that is over for thirty days. The service is down when those end, and ends the place when
// it is back.
func guestRenewed(beta *Company, alice *Person, phone *Device, place *pb.TenantMembership) {
	w := beta.w
	w.T.Helper()
	office, until := beta.Admin(), w.Clock.Now().Add(30*Day)
	waits := guestEnds(office, alice, timestamppb.New(until))
	Equal(w.T, "whether a new end alone opens a place", waits.GetStatus(), identity.PlacePaused)
	renewed := Do(w, office.RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: beta.ID, UserId: alice.ID}).GetMembership()
	Equal(w.T, "the place once it is renewed", renewed.GetStatus(), identity.PlaceActive)
	Equal(w.T, "when it ends now", renewed.GetEndsAt().AsTime(), until)
	Equal(w.T, "whether it is the same place", renewed.GetId(), place.GetId())
	Equal(w.T, "its role", renewed.GetRole(), place.GetRole())
	Equal(w.T, "its address", renewed.GetThrough(), place.GetThrough())
	Equal(w.T, "since when it is there", renewed.GetCreatedAt().AsTime(), place.GetCreatedAt().AsTime())
	Equal(w.T, "how often the product hears that it is open again", len(guestHeard(w, "member.restored", alice)), 1)
	phone.Renew()
	phone.Prove(alice.Code(renewed.GetThrough())) // The door asks for a proof of it that is newer than thirty days.
	phone.Enter(beta)

	w.Clock.Pass(30 * Day)
	w.Restart()
	w.Settle()
	beta.FounderBack()
	over := beta.Admin().Place(alice)
	Equal(w.T, "a place whose day came while the service was down", over.GetStatus(), identity.PlacePaused)
	Equal(w.T, "why it is paused", over.GetPausedReason(), identity.PausedEnded)
	Equal(w.T, "how often the product heard by now that it ended", len(guestHeard(w, "member.ended", alice)), 2)
	phone.SignIn(alice.Code(guestWork))
	phone.CannotEnter(beta, refusal.EntryEnded)
}

// guestEndsBySet has an admin say when places end: a guest's later than the rule does and never, and a member's, whose
// place has no end by itself.
func guestEndsBySet(t *testing.T) {
	t.Helper()
	w := New(t)
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	beta.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsEndAfterDays = 90 })
	erin, ruth := w.Person("erin@beta.example"), w.Person("ruth@example.com")
	if joined := erin.SignUp().Join(beta); joined.GetEndsAt() != nil {
		t.Errorf("nobody set an end for a member, and their place ends on %v", joined.GetEndsAt().AsTime())
	}
	guest := ruth.SignUp()
	w.Pass(time.Minute)
	guest.Accept(beta.Admin().Invite("ruth@example.com", guestPlace), ruth.Code("ruth@example.com"))

	office, began := beta.Admin(), w.Clock.Now()
	later, erinsDay := began.Add(120*Day), began.Add(100*Day)
	Equal(t, "the end Dana chose for a guest", guestEnds(office, ruth, timestamppb.New(later)).GetEndsAt().AsTime(), later)
	Equal(t, "the end Dana chose for a member", guestEnds(office, erin, timestamppb.New(erinsDay)).GetEndsAt().AsTime(), erinsDay)
	Refused(w, office.SetMembershipEnd, &pb.SetMembershipEndRequest{
		TenantId: beta.ID, UserId: ruth.ID, EndsAt: &timestamppb.Timestamp{Seconds: -1},
	}, connect.CodeInvalidArgument, refusal.PlaceEndInvalid)
	Refused(w, office.SetMembershipEnd, &pb.SetMembershipEndRequest{
		TenantId: beta.ID, UserId: beta.Founder.Person.ID, EndsAt: timestamppb.New(later),
	}, connect.CodeFailedPrecondition, refusal.MemberLastOwner)

	w.Pass(95 * Day)
	guest.SignIn(ruth.Code("ruth@example.com"))
	guest.Enter(beta)
	desk := erin.Device("Desk")
	desk.SignIn(erin.Code("erin@beta.example"))
	desk.Enter(beta)

	w.Pass(5 * Day)
	desk.CannotEnter(beta, refusal.EntryEnded)
	guest.Enter(beta)
	beta.FounderBack()
	office = beta.Admin()
	Equal(t, "a member's place on the day Dana chose", office.Place(erin).GetPausedReason(), identity.PausedEnded)

	past := guestEnds(office, ruth, timestamppb.New(w.Clock.Now().Add(-Day)))
	Equal(t, "a place whose end is set to yesterday", past.GetStatus(), identity.PlacePaused)
	Equal(t, "why it is paused", past.GetPausedReason(), identity.PausedEnded)
	guest.CannotEnter(beta, refusal.EntryEnded)
	guestEnds(office, ruth, nil)
	forever := Do(w, office.RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: beta.ID, UserId: ruth.ID}).GetMembership()
	if forever.GetStatus() != identity.PlaceActive || forever.GetEndsAt() != nil {
		t.Errorf("Dana chose no end for a guest and let them in again, and the place is %s", inWords(forever))
	}
	guest.Again()
	guest.Enter(beta)
}

// guestEndsByRule changes how many days the rule gives a guest. More days wake no place that is over, and fewer end
// those that are past them, whom the try counts first.
func guestEndsByRule(t *testing.T) {
	t.Helper()
	w := New(t)
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	lasting := func(days int32) Change { return func(r *pb.TenantRule) { r.GuestsEndAfterDays = days } }
	joins := func(address string) *Device {
		t.Helper()
		d := w.Person(address).SignUp()
		w.Pass(time.Minute)
		d.Accept(beta.Admin().Invite(address, guestPlace), d.Person.Code(address))
		return d
	}
	beta.Admin().SetRule(lasting(3))
	early := joins("ruth@example.com")
	w.Pass(3 * Day)
	early.CannotEnter(beta, refusal.EntryEnded)

	beta.Admin().SetRule(lasting(30))
	Equal(t, "a place that was over before the rule gave more days", beta.Admin().Place(early.Person).GetPausedReason(), identity.PausedEnded)
	early.CannotEnter(beta, refusal.EntryEnded)

	old := joins("sven@example.com")
	w.Pass(5 * Day)
	fresh := joins("tilda@example.com")
	old.Renew()
	old.Enter(beta)
	tried := beta.Admin().TryRule(lasting(4))
	Equal(t, "how many guests four days would end, by the try", tried.GetGuestsWithoutAWay(), int32(1))
	old.Enter(beta)
	saved := beta.Admin().SetRule(lasting(4))
	Equal(t, "how many they ended", saved.GetGuestsWithoutAWay(), tried.GetGuestsWithoutAWay())

	old.CannotEnter(beta, refusal.EntryEnded)
	w.Settle()
	Equal(t, "the place of a guest who was past the days", beta.Admin().Place(old.Person).GetPausedReason(), identity.PausedEnded)
	left := beta.Admin().Place(fresh.Person)
	Equal(t, "when the place of one who just came ends", left.GetEndsAt().AsTime(), left.GetCreatedAt().AsTime().Add(4*Day))
	fresh.Enter(beta)
}
