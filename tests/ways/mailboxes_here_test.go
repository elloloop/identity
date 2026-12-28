//go:build e2e

package ways

import (
	"testing"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// A domain whose mailboxes open with this login. Whoever reads mail there is in the account already, so no code and no
// link goes to an address on it. Notices still do.

// TestMailboxesHereSendNoCodeThere has Alice, whose account Acme made, ask for a way in by mail once Acme says that its
// mailboxes open with this login. The answers are those for a name nobody has.
func TestMailboxesHereSendNoCodeThere(t *testing.T) {
	t.Parallel()
	const nobodyAt = "nobody@acme.example"
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := attachedMade(acme, "alice")
	mailboxesOpenHere(acme, "acme.example")
	w.Pass(codeEvery)

	d := w.Person("mallory@example.net").Device("Stranger's")
	offered := map[pb.Way]bool{}
	for _, way := range Do(w, d.FindWays, &pb.FindWaysRequest{Address: alice.work, Product: w.Product.ID}).GetOptions() {
		offered[way.GetWay()] = true
	}
	Equal(t, "whether the first page offers her password", offered[pb.Way_WAY_PASSWORD], true)
	Equal(t, "whether it offers a code", offered[pb.Way_WAY_EMAIL_CODE], false)

	refused := func(address string) *Refusal {
		return Refused(w, d.StartProof, attackedStarting(w, address), connect.CodeFailedPrecondition, refusal.ProofWayNotTaken)
	}
	if hers, nobodys := refused(alice.work), refused(nobodyAt); !hers.Alike(nobodys) {
		t.Errorf("a code for Alice is refused with %q, and one for nobody with %q", hers.Says, nobodys.Says)
	}

	before := len(w.Post.To(alice.work))
	for _, address := range []string{alice.work, nobodyAt} {
		reset := Do(w, d.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: address})
		Equal(t, "whether "+address+" is told to ask an admin", reset.GetAskAdmin(), true)
	}
	w.Settle()
	Equal(t, "how many links came to Alice", len(w.Post.To(alice.work))-before, 0)
	Equal(t, "how many letters came to nobody", len(w.Post.To(nobodyAt)), 0)
	Do(w, d.RequestAdminHelp, &pb.RequestAdminHelpRequest{Email: alice.work, Reason: "I forgot my password"})
}

// TestMailboxesHereEndWhatWasSentBefore has Erin ask for a code and a link for a new password just before the mark.
// Neither does anything after it.
func TestMailboxesHereEndWhatWasSentBefore(t *testing.T) {
	t.Parallel()
	const erinAt = "erin@acme.example"
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	erin := w.Person(erinAt)
	laptop := erin.SignUp()
	password := laptop.SetPassword(attackedSecret)
	w.Pass(codeEvery)

	before := len(w.Post.To(erinAt))
	Do(w, laptop.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: erinAt})
	w.Settle()
	letters := w.Post.To(erinAt)
	Equal(t, "how many links came", len(letters)-before, 1)
	token := signInToken(w, letters[len(letters)-1].Link(w))
	w.secret("the link for a new password", token)
	w.Pass(codeEvery)
	coded := erin.Device("Phone").Begin(erin.Code(erinAt), pb.ProofUse_PROOF_USE_SIGN_IN)
	mailboxesOpenHere(acme, "acme.example")

	if _, refused := coded.Try(); refused == nil {
		t.Error("a code that was sent before the mark still signs in")
	}
	if _, refused := Try(w, laptop.ConfirmPasswordReset, &pb.ConfirmPasswordResetRequest{
		Token: token, NewPassword: "Another password of her own! 9",
	}); refused == nil {
		t.Error("a link that was sent before the mark still sets a password")
	}
	erin.Device("Tablet").SignIn(password)
}

// TestMailboxesHereSignNobodyUp has people try to sign up with addresses on the domain: a new one, one that another
// company invited, and the help desk's.
func TestMailboxesHereSignNobodyUp(t *testing.T) {
	t.Parallel()
	const erinAt, fayAt, deskAt = "erin@acme.example", "fay@acme.example", "support@acme.example"
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	w.Pass(codeEvery)
	invitation := beta.Admin().Invite(fayAt)
	mailboxesOpenHere(acme, "acme.example")
	w.Pass(codeEvery)

	accounts := w.Database.Kept("users", "")
	for _, address := range []string{erinAt, fayAt, deskAt} {
		d := w.Person(address).Device("Phone")
		letters := len(w.Post.To(address))
		Refused(w, d.PasswordSignup, &pb.PasswordSignupRequest{Email: address, Password: attackedSecret, Product: w.Product.ID},
			connect.CodeFailedPrecondition, refusal.MailboxBehindLogin)
		Refused(w, d.StartProof, attackedStarting(w, address), connect.CodeFailedPrecondition, refusal.ProofWayNotTaken)
		w.Settle()
		Equal(t, "how many letters came to "+address, len(w.Post.To(address))-letters, 0)
	}
	invited := attackedStarting(w, fayAt)
	invited.InvitationToken = invitation.Token
	Refused(w, w.Person(fayAt).Device("Laptop").StartProof, invited, connect.CodeFailedPrecondition, refusal.ProofWayNotTaken)
	Equal(t, "how many accounts were made", w.Database.Kept("users", "")-accounts, 0)
}

// TestMailboxesHereTakeASignInAsTheCompanysProof has Alice, who has a password alone, enter Acme where its rule asks
// for a proof of the company's address. Her sign-in is that proof for as long as the rule takes it.
func TestMailboxesHereTakeASignInAsTheCompanysProof(t *testing.T) {
	t.Parallel()
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := attachedMade(acme, "alice")
	mailboxesOpenHere(acme, "acme.example")
	acme.Admin().SetRule(Members(doorsOwnAddresses, AskedAgainAfter(Day)))
	w.Pass(codeEvery)

	laptop := alice.Device("Laptop")
	laptop.SignIn(alice.password)
	laptop.Enter(acme)

	w.Pass(Day + codeEvery)
	laptop.Renew()
	laptop.CannotEnter(acme, refusal.EntryMoreProof)
}

// TestMailboxesHereTakeNoLinkThatSetsAnAccountUp has an admin try to mail a set-up link to a mailbox on the domain. A
// code to hand over, which is refused for whoever still gets mail at an address of theirs, is given from then on.
func TestMailboxesHereTakeNoLinkThatSetsAnAccountUp(t *testing.T) {
	t.Parallel()
	const bobAt = "bob@acme.example"
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person(bobAt), "acme.example")
	alice := attachedMade(acme, "alice")
	w.Pass(codeEvery)
	alice.Device("Phone").SignIn(alice.Code(alice.work))
	Refused(w, acme.Admin().ResetManagedAccount, &pb.ResetManagedAccountRequest{TenantId: acme.ID, UserId: alice.ID, HandOver: true},
		connect.CodeFailedPrecondition, refusal.MadeCodeForProved)
	mailboxesOpenHere(acme, "acme.example")
	w.Pass(codeEvery)

	making := &pb.CreateTenantInvitationRequest{
		TenantId: acme.ID, Email: bobAt, Role: identity.RoleMember, ClientRequestId: randomHex(16),
		AccountUsername: "lena", AccountDomain: "acme.example", DisplayName: "Lena Park",
	}
	admin := acme.Admin()
	Refused(w, admin.CreateTenantInvitation, making, connect.CodeInvalidArgument, refusal.MailboxBehindLogin)
	row := Do(w, admin.CreateTenantInvitations, &pb.CreateTenantInvitationsRequest{
		TenantId: acme.ID, Invitations: []*pb.CreateTenantInvitationRequest{making},
	}).GetResults()[0]
	Equal(t, "why the row is refused", row.GetReason(), string(refusal.MailboxBehindLogin))
	Equal(t, "the field of the row that is wrong", row.GetField(), "email")
	Refused(w, admin.ResetManagedAccount, &pb.ResetManagedAccountRequest{
		TenantId: acme.ID, UserId: alice.ID, DeliveryAddress: bobAt,
	}, connect.CodeInvalidArgument, refusal.MailboxBehindLogin)

	handed := Do(w, admin.ResetManagedAccount, &pb.ResetManagedAccountRequest{TenantId: acme.ID, UserId: alice.ID, HandOver: true})
	w.secret("the code that sets an account up", handed.GetSetupCode())
	if handed.GetSetupCode() == "" {
		t.Error("Alice is to be handed a code, and there is none")
	}
}

// TestMailboxesHereStillGetNotices has Erin change her password once her mailbox opens with this login. She is told of
// it there.
func TestMailboxesHereStillGetNotices(t *testing.T) {
	t.Parallel()
	const erinAt = "erin@acme.example"
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	erin := w.Person(erinAt)
	laptop := erin.SignUp()
	laptop.SetPassword(attackedSecret)
	laptop.MakePasskey("Laptop")
	mailboxesOpenHere(acme, "acme.example")
	w.Pass(codeEvery)

	before := len(w.Post.To(erinAt))
	laptop.Recently()
	laptop.SetPassword("Another password of her own! 9")
	w.Settle()
	if len(w.Post.To(erinAt)) == before {
		t.Error("Erin changed her password, and no notice came to her")
	}
}

// TestMailboxesHereAreSaidOfOneDomainAtATime has a company with a second domain that is not marked. A code goes there.
func TestMailboxesHereAreSaidOfOneDomainAtATime(t *testing.T) {
	t.Parallel()
	const oldAt = "alice@acme-old.example"
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	acme.Admin().Verify("acme-old.example")
	mailboxesOpenHere(acme, "acme.example")
	w.Pass(codeEvery)

	before := len(w.Post.To(oldAt))
	w.Person(oldAt).Device("Phone").Begin(w.Person(oldAt).Code(oldAt), pb.ProofUse_PROOF_USE_SIGN_IN)
	w.Settle()
	Equal(t, "how many codes came to the other domain", len(w.Post.To(oldAt))-before, 1)
}

// TestNobodySignsUpOnADomainOfTheProduct has people try to sign up under the product's own mail domain. On a name that
// the mail service gave to a company the answer is that the mail opens with the login, and on a name no company has it
// is that the domain is the product's. The company makes accounts there.
func TestNobodySignsUpOnADomainOfTheProduct(t *testing.T) {
	t.Parallel()
	w := New(t, append(attackedMayMakeAccounts(), Set("ways.mail_domains", []string{"post.example"}))...)
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	Do(w, w.Product.Service("mail_host").CreateDomain, &pb.CreateDomainRequest{
		TenantId: acme.ID, Domain: "acme.post.example", VerificationMethod: "product",
	})

	refused := func(address string, code connect.Code, reason refusal.Reason) {
		d := w.Person(address).Device("Phone")
		request := &pb.PasswordSignupRequest{Email: address, Password: attackedSecret, Product: w.Product.ID}
		Refused(w, d.PasswordSignup, request, code, reason)
		Equal(t, "how many letters came to "+address, len(w.Post.To(address)), 0)
	}
	// The product's mail service gave this one to the company, so its mailboxes open with the company's login.
	refused("erin@acme.post.example", connect.CodeFailedPrecondition, refusal.MailboxBehindLogin)
	// No company has these.
	for _, address := range []string{"erin@post.example", "erin@beta.post.example"} {
		refused(address, connect.CodePermissionDenied, refusal.DomainOfTheProduct)
	}

	made := Do(w, acme.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: acme.ID, Email: "lena.home@example.net", Role: identity.RoleMember, ClientRequestId: randomHex(16),
		AccountUsername: "lena", AccountDomain: "acme.post.example", DisplayName: "Lena Park",
	})
	if made.GetInvitation().GetUserId() == "" {
		t.Error("Acme made an account under the product's domain, and there is none")
	}
}

// mailboxesOpenHere has the company's admin say that the mailboxes on a domain open with this login.
func mailboxesOpenHere(c *Company, domain string) {
	c.w.T.Helper()
	admin := c.Admin()
	Do(c.w, admin.SetDomainMailboxes, &pb.SetDomainMailboxesRequest{
		TenantId: c.ID, DomainId: connectionDomain(admin, domain), MailboxesHere: true,
	})
}
