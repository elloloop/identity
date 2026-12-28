//go:build e2e

package ways

import (
	"testing"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestTheProductsMailServiceGivesACompanyADomain has a product run mail under a domain of its own and give a company a
// name there. The mailboxes open with this login, so no code is sent to one. Only the mail service makes such a domain
// and takes it back.
func TestTheProductsMailServiceGivesACompanyADomain(t *testing.T) {
	t.Parallel()
	const byProduct = "product"
	w := New(t, Set("ways.mail_domains", []string{"post.example"}))
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	admin := acme.Admin()
	mail := w.Product.Service("mail_host")

	adds := func(domain, method string) *pb.CreateDomainRequest {
		return &pb.CreateDomainRequest{TenantId: acme.ID, Domain: domain, VerificationMethod: method}
	}
	given := Do(w, mail.CreateDomain, adds("Acme.Post.Example", byProduct)).GetDomain()
	Equal(t, "the domain that was given", given.GetDomain(), "acme.post.example")
	Equal(t, "its state", given.GetStatus(), domainVerified)
	Equal(t, "whose word it is", given.GetMailboxesSaidBy(), identity.MailboxesByProduct)
	if !given.GetMailboxesHere() {
		t.Error("the mailboxes on a domain of the mail service open with this login, and it does not say so")
	}

	// Whoever reads the mailbox is in the account already, so no code goes there. One to another address does.
	bob := w.Person("bob@acme.post.example").Device("a laptop")
	code := func(address string) *pb.StartProofRequest {
		return &pb.StartProofRequest{Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: pb.Way_WAY_EMAIL_CODE, Address: address, Product: w.Product.ID}
	}
	Refused(w, bob.StartProof, code("bob@acme.post.example"), connect.CodeFailedPrecondition, refusal.ProofWayNotTaken)
	Do(w, bob.StartProof, code("bob@acme.example"))
	for _, way := range Do(w, bob.FindWays, &pb.FindWaysRequest{Address: "bob@acme.post.example", Product: w.Product.ID}).GetOptions() {
		if way.GetWay() == pb.Way_WAY_EMAIL_CODE {
			t.Error("a code by mail is offered to a mailbox that opens with the account")
		}
	}

	// The company has the domain, and does not decide about it.
	gone := &pb.RemoveDomainRequest{TenantId: acme.ID, DomainId: given.GetId()}
	Refused(w, admin.CreateDomain, adds("beta.post.example", byRecord), connect.CodePermissionDenied, refusal.DomainOfTheProduct)
	Refused(w, admin.RemoveDomain, gone, connect.CodePermissionDenied, refusal.DomainOfTheProduct)
	Refused(w, admin.SetDomainMailboxes, &pb.SetDomainMailboxesRequest{TenantId: acme.ID, DomainId: given.GetId()},
		connect.CodePermissionDenied, refusal.MailboxesNotYours)

	// The mail service gives one name under the product's domain, and takes back nothing else.
	own := connectionDomain(admin, "acme.example")
	Refused(w, mail.CreateDomain, adds("post.example", byProduct), connect.CodePermissionDenied, refusal.DomainOfTheProduct)
	Refused(w, mail.CreateDomain, adds("a.b.post.example", byProduct), connect.CodePermissionDenied, refusal.DomainOfTheProduct)
	Refused(w, mail.RemoveDomain, &pb.RemoveDomainRequest{TenantId: acme.ID, DomainId: own}, connect.CodePermissionDenied, refusal.DomainOfTheProduct)

	// Another product's mail service has no say here, whichever door it comes to: there is no such company in its own.
	other := w.Another("Quay", Setting{"ways.mail_domains", []string{"post.example"}})
	key := other.credential("mail_host").GetRawKey()
	Refused(w, w.Product.serves("mail_host", key).RemoveDomain, gone, connect.CodeNotFound, refusal.TenantUnknown)
	Refused(w, other.serves("mail_host", key).RemoveDomain, gone, connect.CodeNotFound, refusal.TenantUnknown)

	// The domain above it stays the product's while the company has the name.
	Equal(t, "why the domain stays on the list", w.Product.RefusedSetting("ways.mail_domains", []string{}).Reason, refusal.SettingInUse)
	Do(w, mail.RemoveDomain, gone)
	w.Product.SetSetting("ways.mail_domains", []string{})
	Refused(w, mail.CreateDomain, adds("acme.post.example", byProduct), connect.CodePermissionDenied, refusal.DomainOfTheProduct)
}
