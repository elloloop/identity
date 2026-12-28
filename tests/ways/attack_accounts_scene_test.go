//go:build e2e

package ways

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
)

// attackedMember is somebody with an account of their own and places at two companies, one of which attacks them.
type attackedMember struct {
	w *World
	// acme runs the mail, the sign-in and the directory of its domain. beta is no business of acme's.
	acme, beta *Company
	alice      *Person
	laptop     *Device
	passkey    *Passkey
	// own is the address she signed up with, and work the one she belongs to acme by.
	own, work string
	// mailbox is whoever reads the mail to work, which acme does as well as she.
	mailbox *Person
}

// newAttackedMember signs Alice up with an address of her own and a passkey. She belongs to Acme by an address on its
// domain, proved after Acme verified it, and to Beta by her own.
func newAttackedMember(t testing.TB, options ...Option) *attackedMember {
	t.Helper()
	w := New(t, options...)
	s := &attackedMember{w: w, own: "alice@example.com", work: "alice@acme.example"}
	s.acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	s.beta = w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	w.Pass(time.Minute)

	s.alice = w.Person(s.own, s.work)
	s.laptop = s.alice.SignUp()
	s.passkey = s.laptop.MakePasskey("Laptop")
	s.laptop.Accept(s.acme.Admin().Invite(s.work), s.alice.Code(s.work))
	w.Pass(time.Minute)
	s.laptop.Accept(s.beta.Admin().Invite(s.own), s.alice.Code(s.own))
	w.Pass(time.Minute)

	s.mailbox = w.Person(s.work)
	return s
}

// attackedMayMakeAccounts lets the companies of a product make accounts for their people.
func attackedMayMakeAccounts() []Option {
	return []Option{Set("access.admit_managed_accounts", true), Set("access.admit_managed_accounts_self_service", true)}
}

// unknown are the words that Acme must not learn of Alice: any address of her own, and where else she is.
func (s *attackedMember) unknown() []string { return []string{"@example.com", s.beta.Name, s.beta.ID} }

// byMail signs in as Alice with a code from Acme's mail.
func (s *attackedMember) byMail() *Device {
	s.w.T.Helper()
	d := s.mailbox.Device("Mail reader's")
	d.SignIn(s.mailbox.Code(s.work))
	return d
}

// asBefore checks that Alice has what she had, and signs in as she did.
func (s *attackedMember) asBefore(had []string) {
	s.w.T.Helper()
	s.laptop.Works()
	Equal(s.w.T, "what Alice's account has", attackedHolds(s.laptop), had)
	phone := s.alice.Device("Phone")
	Equal(s.w.T, "what her passkey opens", phone.SignIn(s.passkey).GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	phone.Works()
}

// attackedHolds is what an account has: the names it signs in by, its passkeys and its companies. An account at a
// company's own sign-in and an address that is only offered are left out, as those are the company's to add.
func attackedHolds(d *Device) []string {
	d.w.T.Helper()
	d.Renew()
	var has []string
	for _, name := range d.identifiers() {
		if name.GetOffered() || name.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_COMPANY {
			continue
		}
		name.LastUsedAt, name.StopsAt = nil, nil // Both move whenever somebody signs in.
		has = append(has, inWords(name))
	}
	for _, passkey := range Do(d.w, d.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials() {
		has = append(has, "the passkey "+passkey.GetCredentialId())
	}
	for company := range d.Opens() {
		has = append(has, "a place at "+company)
	}
	slices.Sort(has)
	return has
}

// attackedLearns fails the test where an answer has a word that whoever asked must not learn. It names the word and not
// the answer, which may hold a token.
func attackedLearns(w *World, what, told string, unknown ...string) {
	w.T.Helper()
	told = strings.ToLower(told)
	for _, word := range unknown {
		if strings.Contains(told, strings.ToLower(word)) {
			w.T.Errorf("%s says %q, which is not for whoever asked", what, word)
		}
	}
}

// attackedNeedsMore makes a call that a session must be refused for want of a proof, and must learn nothing from.
func attackedNeedsMore[Req, Res any](w *World, call Call[Req, Res], req *Req, unknown ...string) *Refusal {
	w.T.Helper()
	refused := Refused(w, call, req, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	attackedLearns(w, fmt.Sprintf("the refusal of %T", req), refused.Says+inWords(refused.Detail), unknown...)
	return refused
}

// attackedOlderNeedsMore is attackedNeedsMore for a call of an older app, which knows of no proofs. It is told what it
// does something about: that the session is over.
func attackedOlderNeedsMore[Req, Res any](w *World, call Call[Req, Res], req *Req, unknown ...string) {
	w.T.Helper()
	refused := Refused(w, call, req, connect.CodeUnauthenticated, refusal.MoreProofNeeded)
	attackedLearns(w, fmt.Sprintf("the refusal of %T", req), refused.Says+inWords(refused.Detail), unknown...)
}

// attackedAlike makes one call twice, with something of the victim's and with something of nobody's, and wants the two
// refused in the same words.
func attackedAlike[Req, Res any](w *World, what string, call Call[Req, Res], theirs, nobodys *Req) *Refusal {
	w.T.Helper()
	_, one := Try(w, call, theirs)
	_, other := Try(w, call, nobodys)
	switch {
	case one == nil || other == nil:
		w.T.Fatalf("%s: both must be refused, and the one of theirs was: %t, the one of nobody's was: %t", what, one != nil, other != nil)
	case !one.Alike(other):
		w.T.Errorf("%s: one of theirs is refused with %v, %q, %s, and one of nobody's with %v, %q, %s",
			what, one.Code, one.Says, inWords(one.Detail), other.Code, other.Says, inWords(other.Detail))
	}
	return one
}

// attackedHeld is somebody whose only way in is an address of their company's, and whoever reads that company's mail.
type attackedHeld struct {
	w     *World
	acme  *Company
	carol *Person
	hers  *Device
	// mallory runs Acme's mail, and has names of his own. his is a session of his in Carol's account.
	mallory *Person
	his     *Device
	work    string
}

// newAttackedHeld signs Carol up with nothing but an address on Acme's domain, which she belongs to Acme by. Then
// Mallory signs in as her with a code from Acme's mail.
func newAttackedHeld(t testing.TB, options ...Option) *attackedHeld {
	t.Helper()
	w := New(t, options...)
	s := &attackedHeld{w: w, work: "carol@acme.example"}
	s.acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	w.Pass(time.Minute)

	s.carol = w.Person(s.work, "carol@example.com")
	s.hers = s.carol.SignUp()
	invited := s.acme.Admin().Invite(s.work)
	w.Pass(time.Minute)
	s.hers.Accept(invited, s.carol.Code(s.work))
	w.Pass(time.Minute)

	s.mallory = w.Person(s.work, "mallory@example.net", "+15550123456")
	s.his = s.mallory.Device("Mail reader's")
	s.his.SignIn(s.mallory.Code(s.work))
	return s
}

// adds has Mallory put one of his own names on Carol's account, and returns it as a key.
func (s *attackedHeld) adds(name string) Key {
	s.w.T.Helper()
	key := s.mallory.Code(name)
	s.his.Add(key)
	return key
}

// attackedCannotChange makes every call that changes how somebody signs in, or what stands in for them, and wants each
// refused for the same reason. name is an identifier of the account. The refusals come back, for what they ask.
func attackedCannotChange(d *Device, name string, code connect.Code, reason refusal.Reason) []*Refusal {
	d.w.T.Helper()
	return attackedCannotChangeBy(d.w, d, name, code, reason)
}

// attackedCannotChangeBy is attackedCannotChange for any token of a session, that for a company too.
func attackedCannotChangeBy(w *World, by Client, name string, code connect.Code, reason refusal.Reason) []*Refusal {
	w.T.Helper()
	const password = "A password of the thief's own! 7"
	return []*Refusal{
		Refused(w, by.AddIdentifier, &pb.AddIdentifierRequest{Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN}, code, reason),
		Refused(w, by.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: name, Main: proto.Bool(true)}, code, reason),
		Refused(w, by.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: name}, code, reason),
		Refused(w, by.BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: "His"}, code, reason),
		Refused(w, by.CompletePasskeyRegistration, &pb.CompletePasskeyRegistrationRequest{DeviceName: "His"}, code, reason),
		Refused(w, by.DeletePasskey, &pb.DeletePasskeyRequest{}, code, reason),
		Refused(w, by.BeginTotpSetup, &pb.BeginTotpSetupRequest{}, code, reason),
		Refused(w, by.VerifyTotpSetup, &pb.VerifyTotpSetupRequest{Code: "123456"}, code, reason),
		Refused(w, by.DisableTotp, &pb.DisableTotpRequest{}, code, reason),
		Refused(w, by.RegenerateRecoveryCodes, &pb.RegenerateRecoveryCodesRequest{}, code, reason),
		Refused(w, by.ChangePassword, &pb.ChangePasswordRequest{NewPassword: password}, code, reason),
		Refused(w, by.CreateAppPassword, &pb.CreateAppPasswordRequest{Name: "Mail", IdentifierId: name}, code, reason),
		Refused(w, by.MergeAccounts, &pb.MergeAccountsRequest{}, code, reason),
		Refused(w, by.DeleteMyAccount, &pb.DeleteMyAccountRequest{}, code, reason),
	}
}

// attackedNumber is the phone number of whoever is attacked, which no company gave them.
const attackedNumber = "+15550123456"

// attackedSecret is the password of somebody who is attacked.
const attackedSecret = "The last ferry leaves at nine! 7"

// attackedPhone is somebody who works on an account that a company made, with their own phone attached to it.
type attackedPhone struct {
	w    *World
	acme *Company
	evan *Person
	// desk is where he is signed in as his company has him do it, with his work address and its password.
	desk     *Device
	work     string
	password Password
	attached *pb.Identifier
}

// attackedAttaches has a company let its people attach phones, and make an account for somebody who attaches theirs.
func attackedAttaches(c *Company, username, number string) *attackedPhone {
	c.w.T.Helper()
	c.Admin().SetRule(func(r *pb.TenantRule) { r.AttachedPhonesAllowed = true })
	made := kindsMakes(c, username)
	s := &attackedPhone{
		w: c.w, acme: c, evan: made.Person, work: made.name, desk: made.Device("Desk"),
		password: Password{Name: made.name, Secret: attackedSecret},
	}
	kindsSetsUp(s.desk, kindsSetUp(made.token, "", attackedSecret))
	s.evan.NowReads(number)
	s.attached = s.desk.Add(s.evan.Code(number))
	Equal(c.w.T, "whether a phone is only attached to an account that a company made", s.attached.GetAttached(), true)
	return s
}

// attackedAudit is the whole audit list of a company, the newest line first.
func attackedAudit(v *Visit) []*pb.TenantAuditEvent {
	v.w.T.Helper()
	var all []*pb.TenantAuditEvent
	for cursor := ""; ; {
		page := Do(v.w, v.ListTenantAuditEvents, &pb.ListTenantAuditEventsRequest{TenantId: v.Company.ID, Cursor: cursor, Limit: 500})
		all = append(all, page.GetEvents()...)
		if cursor = page.GetNextCursor(); cursor == "" {
			return all
		}
	}
}

// attackedReads is everything the owner of a company reads about its people: its lists, the mail that comes to them,
// and what the product is told of the company. Each is there by what it is.
func attackedReads(c *Company) map[string]string {
	w, id := c.w, c.ID
	w.T.Helper()
	v := c.Admin()
	var letters, heard strings.Builder
	for _, letter := range w.Post.To(c.Founder.Person.Names[0]) {
		letters.WriteString(letter.Subject + "\n" + letter.Text + "\n" + letter.HTML + "\n")
	}
	for _, event := range w.Events.Heard("") {
		if event.TenantID == id {
			fmt.Fprintf(&heard, "%+v\n", event)
		}
	}
	return map[string]string{
		"rule":                 inWords(v.rule()),
		"members":              inWords(Do(w, v.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: id})),
		"addresses":            inWords(v.addresses()),
		"invitations":          inWords(Do(w, v.ListTenantInvitations, &pb.ListTenantInvitationsRequest{TenantId: id})),
		"domains":              inWords(Do(w, v.ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: id})),
		"groups":               inWords(Do(w, v.ListTenantGroups, &pb.ListTenantGroupsRequest{TenantId: id})),
		"apps":                 inWords(Do(w, v.ListTenantApps, &pb.ListTenantAppsRequest{TenantId: id})),
		"sign-ins":             inWords(Do(w, v.ListSignInConnections, &pb.ListSignInConnectionsRequest{TenantId: id})),
		"directory":            inWords(Do(w, v.GetDirectory, &pb.GetDirectoryRequest{TenantId: id})),
		"non-human identities": inWords(Do(w, v.ListNonHumanIdentities, &pb.ListNonHumanIdentitiesRequest{TenantId: id})),
		"audit list":           inWords(attackedAudit(v)),
		"owner's mail":         letters.String(),
		"events":               heard.String(),
	}
}

// attackedNeverReads fails the test where anything the owner of a company reads has a word that is not for them.
func attackedNeverReads(c *Company, unknown ...string) {
	c.w.T.Helper()
	for what, says := range attackedReads(c) {
		attackedLearns(c.w, "the "+what+" of "+c.Name, says, unknown...)
	}
}
