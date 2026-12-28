//go:build e2e

package ways

import (
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// kindsPart is one thing that a kind of company is about. Each part has a world of its own.
type kindsPart struct {
	what  string
	shows func(*testing.T)
}

// kindsShow runs the parts of a story beside each other.
func kindsShow(t *testing.T, parts ...kindsPart) {
	t.Helper()
	for _, part := range parts {
		t.Run(part.what, func(t *testing.T) {
			t.Parallel()
			part.shows(t)
		})
	}
}

// kindsFounded makes a company by the main name of a device's holder. The call is sent twice, as after an answer that
// was lost, and makes one company.
func kindsFounded(d *Device, name string) *Company {
	w := d.w
	w.T.Helper()
	asked := &pb.CreateTenantRequest{
		Name: name, IdentifierId: d.Has(d.Person.Names[0]).GetId(), ClientRequestId: randomHex(16),
	}
	made := Do(w, d.CreateTenant, asked)
	again := Do(w, d.CreateTenant, asked)
	w.gaveOut(made.GetAccessToken())
	w.gaveOut(again.GetAccessToken())
	Equal(w.T, "the company that the same request answers with", again.GetTenantId(), made.GetTenantId())
	return &Company{w: w, product: d.Person.product, ID: made.GetTenantId(), Name: name, Founder: d}
}

// kindsJoins signs somebody up with their first name, and gives them a place in a company by an invitation to the first
// of their names that takes a letter.
func kindsJoins(c *Company, who *Person, inviting ...Inviting) *Device {
	c.w.T.Helper()
	at := slices.IndexFunc(who.Names, func(name string) bool { return !isNumber(name) })
	if at < 0 {
		c.w.T.Fatalf("an invitation goes to an address, and somebody has only %v", who.Names)
	}
	d := who.SignUp()
	doorsJoins(c.Admin(), d, who.Names[at], inviting...)
	return d
}

// kindsGives gives a member an address on a domain of the company's.
func kindsGives(admin *Visit, who *Person, address string) *pb.TenantAddress {
	admin.w.T.Helper()
	return Do(admin.w, admin.GiveAddress, &pb.GiveAddressRequest{
		TenantId: admin.Company.ID, UserId: who.ID, Address: address,
	}).GetAddress()
}

// kindsTakes takes an address that a company offered, from somebody's own space.
func kindsTakes(d *Device, address string) {
	d.w.T.Helper()
	d.Recently()
	taken := Do(d.w, d.UpdateIdentifier, &pb.UpdateIdentifierRequest{
		IdentifierId: d.Has(address).GetId(), Accept: proto.Bool(true),
	}).GetIdentifier()
	Equal(d.w.T, "whether "+address+" is only offered once it was taken", taken.GetOffered(), false)
	if !slices.Contains(d.Person.Names, address) {
		d.Person.NowReads(address)
	}
}

// kindsTakesBack takes an address back for the company, as its admin does.
func kindsTakesBack(c *Company, address string) *pb.TakeBackAddressResponse {
	c.w.T.Helper()
	admin := c.Admin()
	return Do(c.w, admin.TakeBackAddress, &pb.TakeBackAddressRequest{
		TenantId: c.ID, Address: address, ClientRequestId: randomHex(16),
	})
}

// kindsMoveTo asks for somebody's place in a company to hang on another of their addresses.
func kindsMoveTo(d *Device, c *Company, address string) *pb.SetMembershipAddressRequest {
	d.w.T.Helper()
	return &pb.SetMembershipAddressRequest{TenantId: c.ID, IdentifierId: d.Has(address).GetId()}
}

// kindsMoves moves somebody's place in a company to another of their addresses, and checks that their own list and the
// company's both have it.
func kindsMoves(d *Device, c *Company, address string) {
	w := d.w
	w.T.Helper()
	d.Renew()
	moved := Do(w, d.SetMembershipAddress, kindsMoveTo(d, c, address)).GetTenant()
	Equal(w.T, "the address a place was moved to", moved.GetThrough(), address)
	Equal(w.T, "the address on their own list after a move", d.Opens()[c.ID].GetThrough(), address)
	Equal(w.T, "the address on the company's list after a move", c.Admin().Place(d.Person).GetThrough(), address)
}

// kindsHolds says whether an account has a name that it may use: one that is neither only offered nor taken back.
func kindsHolds(d *Device, name string) bool {
	d.w.T.Helper()
	i := d.Has(name)
	return i != nil && !i.GetOffered() && i.GetTakenBackAt() == nil
}

// kindsHeard is how many events of a type told of an address, or of a domain.
func kindsHeard(w *World, kind, address string) int {
	w.T.Helper()
	heard := 0
	for _, event := range w.Events.Heard(kind) {
		if event.Address == address {
			heard++
		}
	}
	return heard
}

// kindsDomain is one of a company's domains as its admins see it, or nil.
func kindsDomain(admin *Visit, name string) *pb.Domain {
	admin.w.T.Helper()
	domains := Do(admin.w, admin.ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: admin.Company.ID}).GetDomains()
	at := slices.IndexFunc(domains, func(d *pb.Domain) bool { return d.GetDomain() == name })
	if at < 0 {
		return nil
	}
	return domains[at]
}

// kindsMade is an account that a company made at its first domain, for somebody who has nothing there yet.
type kindsMade struct {
	*Person
	// name is the address of the account, and username the part before the "@".
	name, username string
	// token is what the link carries that sets the account up.
	token string
}

// kindsMakes makes an account. The link that sets it up is mailed to an address where the admin knows to find them.
func kindsMakes(c *Company, username string) *kindsMade {
	w := c.w
	w.T.Helper()
	made := &kindsMade{name: username + "@" + c.Domains[0], username: username}
	made.Person = c.product.Person(made.name)
	delivery := username + ".home@example.net"
	made.ID = Do(w, c.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: c.ID, Email: delivery, Role: identity.RoleMember, ClientRequestId: randomHex(16),
		AccountUsername: username, AccountDomain: c.Domains[0], DisplayName: "Lena Park",
	}).GetInvitation().GetUserId()
	letter := signInLetter(w, delivery)
	Equal(w.T, "the kind of letter that sets an account up", letter.Kind, "set_up_account")
	made.token = signInToken(w, letter.Link(w))
	w.secret("the link that sets an account up", made.token)
	return made
}

// kindsSetUp is the call that sets an account up: with what a link carries, or with a code and the account's name.
func kindsSetUp(token, name, password string) *pb.SignUpWithTenantInvitationRequest {
	return &pb.SignUpWithTenantInvitationRequest{Token: token, AccountName: name, Password: password}
}

// kindsSetsUp sets an account up on a device, which is signed in by it.
func kindsSetsUp(d *Device, asked *pb.SignUpWithTenantInvitationRequest) {
	w := d.w
	w.T.Helper()
	w.secret("the password of an account a company made", asked.GetPassword())
	in := Do(w, d.SignUpWithTenantInvitation, asked)
	if d.Person.ID != "" {
		Equal(w.T, "the account that was set up", in.GetUser().GetId(), d.Person.ID)
	}
	d.Person.ID = in.GetUser().GetId()
	d.holds(in.GetAccessToken(), in.GetRefreshToken())
	d.Renew() // The first token is for the company's data. This one is for what the session opens by itself.
}
