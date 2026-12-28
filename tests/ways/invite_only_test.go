//go:build e2e

package ways

import (
	"testing"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Who gets into a product that takes people by invitation. Each story makes its people and companies while the product
// takes everybody, and closes it after.

// TestInvitationOnlyKeepsAStrangerOut has somebody nobody invited ask to sign up. The answer looks as it does for
// somebody who has an account, no mail goes and no account is made.
func TestInvitationOnlyKeepsAStrangerOut(t *testing.T) {
	t.Parallel()
	const bobAt, erinAt = "bob@acme.example", "erin@example.net"
	w := New(t)
	w.Company("Acme", w.Person(bobAt), "acme.example")
	w.Product.SetSetting("access.mode", "invite")

	attackedTellsNobody(w, bobAt, erinAt, attackedAsksForACode(w))
	w.Pass(codeEvery)
	inviteKeptOut(w, erinAt)
}

// TestInvitationOnlyTakesTheInvited invites somebody by two companies, one that the staff made and one that somebody
// made for themselves. Only the first one's invitation gets its reader in, and only where the product lets companies
// bring people: anybody can make a company, and would so let in whom the product keeps out.
func TestInvitationOnlyTakesTheInvited(t *testing.T) {
	t.Parallel()
	const erinAt, fayAt = "erin@example.net", "fay@example.net"
	w := New(t)
	acme := inviteStaffCompany(w, "Acme", "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	w.Product.SetSetting("access.mode", "invite")
	w.Product.SetSetting("access.admit_tenant_invitations", false)

	byAcme := acme.Admin().Invite(erinAt)
	beta.Admin().Invite(fayAt)
	w.Pass(codeEvery)
	inviteKeptOut(w, erinAt)
	inviteKeptOut(w, fayAt)

	w.Product.SetSetting("access.admit_tenant_invitations", true)
	w.Pass(codeEvery)
	inviteKeptOut(w, fayAt)

	w.Pass(codeEvery)
	erin := w.Person(erinAt)
	d := erin.Device("Laptop")
	d.SignUp(erin.Code(erinAt))
	w.Pass(codeEvery)
	d.Accept(byAcme, erin.Code(erinAt))
	if d.Opens()[acme.ID] == nil {
		t.Errorf("%s accepted the invitation of %s, and is not in it", erinAt, acme.Name)
	}
}

// TestInvitationOnlyTakesThePeopleOfADomain has people on a company's domain sign up. They get in only where the product
// lets a domain bring people in, the staff made the company and the address is no role's.
func TestInvitationOnlyTakesThePeopleOfADomain(t *testing.T) {
	t.Parallel()
	const erinAt = "erin@acme.example"
	w := New(t)
	acme := inviteStaffCompany(w, "Acme", "acme.example")
	w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	w.Product.SetSetting("access.mode", "invite")

	w.Product.SetSetting("access.admit_domain_join", false)
	inviteKeptOut(w, erinAt)

	w.Product.SetSetting("access.admit_domain_join", true)
	inviteKeptOut(w, "frank@beta.example")
	inviteKeptOut(w, "info@acme.example")

	w.Pass(codeEvery)
	erin := w.Person(erinAt)
	d := erin.Device("Laptop")
	d.SignUp(erin.Code(erinAt))
	d.Join(acme)
}

// TestInvitationOnlyWhereOnlyAnAdminMakesAccounts has a product whose accounts an admin makes. Neither an invitation
// nor a domain lets anybody make one.
func TestInvitationOnlyWhereOnlyAnAdminMakesAccounts(t *testing.T) {
	t.Parallel()
	const erinAt, frankAt = "erin@example.net", "frank@acme.example"
	w := New(t)
	acme := inviteStaffCompany(w, "Acme", "acme.example")
	w.Product.SetSetting("access.mode", "invite")
	w.Product.SetSetting("access.admit_tenant_invitations", true)
	w.Product.SetSetting("access.admit_domain_join", true)
	acme.Admin().Invite(erinAt)
	w.Product.SetSetting("accounts.email_signup", "admin")

	w.Pass(codeEvery)
	inviteKeptOut(w, erinAt)
	inviteKeptOut(w, frankAt)
}

// TestInvitationOnlyAndTheDirectoryOfACompanyTheStaffMade has the directory send somebody new. They get an invitation,
// and an account only where the product lets companies make accounts.
func TestInvitationOnlyAndTheDirectoryOfACompanyTheStaffMade(t *testing.T) {
	t.Parallel()
	const erinAt, frankAt = "erin@acme.example", "frank@acme.example"
	w := New(t)
	acme := inviteStaffCompany(w, "Acme", "acme.example")
	directory := acme.Admin().ConnectDirectory(Okta)
	w.Product.SetSetting("access.mode", "invite")
	w.Product.SetSetting("access.admit_managed_accounts", false)

	before := w.Database.Kept("users", "")
	directory.Sends(Listed{ExternalID: "1", Address: erinAt, Name: "Erin", Active: true})
	w.Settle()
	Equal(t, "how many invitations went to Erin", len(doorsLetters(w, erinAt, invitationLetter)), 1)
	Equal(t, "how many accounts were made", w.Database.Kept("users", "")-before, 0)

	w.Product.SetSetting("access.admit_managed_accounts", true)
	directory.Sends(Listed{ExternalID: "2", Address: frankAt, Name: "Frank", Active: true})
	w.Settle()
	Equal(t, "how many accounts of Acme's there are", inviteAccountsOf(acme), 1)
}

// TestInvitationOnlyAndTheDirectoryOfACompanySomebodyMade has the directory of a company that somebody made for
// themselves. It makes accounts only where the product lets such a company make them too.
func TestInvitationOnlyAndTheDirectoryOfACompanySomebodyMade(t *testing.T) {
	t.Parallel()
	const erinAt, frankAt = "erin@acme.example", "frank@acme.example"
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	directory := acme.Admin().ConnectDirectory(Entra)
	w.Product.SetSetting("access.mode", "invite")
	w.Product.SetSetting("access.admit_managed_accounts", true)
	w.Product.SetSetting("access.admit_managed_accounts_self_service", false)

	before := w.Database.Kept("users", "")
	directory.Sends(Listed{ExternalID: "1", Address: erinAt, Name: "Erin", Active: true})
	w.Settle()
	Equal(t, "how many accounts were made", w.Database.Kept("users", "")-before, 0)

	w.Product.SetSetting("access.admit_managed_accounts_self_service", true)
	directory.Sends(Listed{ExternalID: "2", Address: frankAt, Name: "Frank", Active: true})
	w.Settle()
	Equal(t, "how many accounts of Acme's there are", inviteAccountsOf(acme), 1)
}

// TestAnOpenProductTakesWhoeverTheDirectorySends has a product that takes everybody. A directory makes accounts there
// with neither switch of invitation on.
func TestAnOpenProductTakesWhoeverTheDirectorySends(t *testing.T) {
	t.Parallel()
	w := New(t, Set("access.admit_managed_accounts", false), Set("access.admit_managed_accounts_self_service", false))
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	directory := acme.Admin().ConnectDirectory(Okta)

	before := w.Database.Kept("users", "")
	directory.Sends(Listed{ExternalID: "1", Address: "erin@acme.example", Name: "Erin", Active: true})
	w.Settle()
	Equal(t, "how many accounts were made", w.Database.Kept("users", "")-before, 1)
}

// inviteStaffCompany is a company that the product's staff made, with Alice on its domain as its owner.
func inviteStaffCompany(w *World, name, domain string) *Company {
	w.T.Helper()
	staff := w.Product.Staff(identity.RoleAdmin)
	c := doorsMadeByStaff(w, staff, name, domain)
	w.Pass(codeEvery)
	desk := w.Person("alice@" + domain).SignUp()
	desk.Join(c)
	staff.Recently()
	kindsAppoints(staff, c, desk)
	desk.Prove(desk.MakePasskey("Office"))
	return c
}

// inviteKeptOut has somebody ask for a code to sign up with an address. The answer says that one went: none does, and
// no guess makes an account.
func inviteKeptOut(w *World, address string) {
	w.T.Helper()
	accounts, letters := w.Database.Kept("users", ""), len(w.Post.To(address))
	d := w.Person(address).Device("Phone")
	asked := Do(w, d.StartProof, attackedStarting(w, address))
	w.Settle()
	Equal(w.T, "how many letters came to "+address, len(w.Post.To(address))-letters, 0)
	Refused(w, d.FinishProof, &pb.FinishProofRequest{
		ProofId: asked.GetProofId(), Answer: &pb.FinishProofRequest_Code{Code: "123456"}, MakeAccount: true,
	}, connect.CodeUnauthenticated, refusal.CodeWrong)
	Equal(w.T, "how many accounts were made for "+address, w.Database.Kept("users", "")-accounts, 0)
}

// inviteAccountsOf is how many accounts a company has had made for it.
func inviteAccountsOf(c *Company) int {
	c.w.T.Helper()
	return c.w.Database.Kept("users", "managed_by_tenant_id = '"+c.ID+"'")
}
