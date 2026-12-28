//go:build e2e

package ways

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

// TestSomebodySwitchesBetweenTwoCompanies has one person in two companies, who goes from one to the other without
// signing in again.
func TestSomebodySwitchesBetweenTwoCompanies(t *testing.T) {
	t.Parallel()
	w := New(t)

	// Alice has one account. Acme knows her by the address it gave her, and Beta, where she is a guest, by her own.
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"))
	gamma := w.Company("Gamma", w.Person("carol@gamma.example"))
	alice := w.Person("alice@example.com", "alice@acme.example")
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, "alice@acme.example")
	joinedAcme := w.Clock.Now()
	doorsJoins(beta.Admin(), laptop, "alice@example.com", doorsAsGuest)
	joinedBeta := w.Clock.Now()

	// Her list has both, by name, with what each knows of her and nothing left to prove.
	inList := func(c *Company, role, through string, lastIn time.Time) *pb.UserTenant {
		listed := &pb.UserTenant{TenantId: c.ID, Name: c.Name, Role: role, Through: through, LastEnteredAt: timestamppb.New(lastIn)}
		if len(c.Domains) > 0 {
			listed.Domain = c.Domains[0]
		}
		return listed
	}
	Equal(t, "her companies", doorsCompanies(laptop), []*pb.UserTenant{
		inList(acme, identity.RoleMember, "alice@acme.example", joinedAcme),
		inList(beta, identity.RoleGuest, "alice@example.com", joinedBeta),
	})

	// A phone that signed in with nothing but the address Acme gave her opens Acme alone, and is told of no other.
	phone := alice.Device("Phone")
	phone.SignIn(alice.Code("alice@acme.example"))
	Equal(t, "what a session opens that a company's address signed in", phone.Session.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	Equal(t, "the companies on her phone", doorsCompanies(phone), []*pb.UserTenant{
		inList(acme, identity.RoleMember, "alice@acme.example", joinedAcme),
	})
	onPhone := phone.Enter(acme)

	// She goes from one company to the other. Nobody asks her for anything, and nothing is mailed.
	letters := func() int { return len(w.Post.To("alice@example.com")) + len(w.Post.To("alice@acme.example")) }
	proofs := func() int { return w.Database.Kept("proof_attempts", "project_id = '"+w.Product.ID+"'") }
	lettersBefore, proofsBefore := letters(), proofs()
	inAcme, inBeta := laptop.Enter(acme), laptop.Enter(beta)
	Equal(t, "letters to her once she went from one company to the other", letters(), lettersBefore)
	Equal(t, "proofs that were started by then", proofs(), proofsBefore)

	// Each token is for its company alone, and says nothing of the other.
	for _, at := range []struct {
		visit         *Visit
		role, address string
		other         *Company
		otherAddress  string
	}{
		{inAcme, identity.RoleMember, "alice@acme.example", beta, "alice@example.com"},
		{inBeta, identity.RoleGuest, "alice@example.com", acme, "alice@acme.example"},
	} {
		of := " in the token of " + at.visit.Company.Name
		claims := at.visit.Claims()
		Equal(t, "the company"+of, claims.Tenant, at.visit.Company.ID)
		Equal(t, "her role"+of, claims.TenantRole, at.role)
		Equal(t, "her address"+of, claims.Email, at.address)
		said := doorsSaid(t, at.visit.Access)
		for _, foreign := range []string{at.other.ID, at.other.Name, at.otherAddress} {
			if strings.Contains(said, foreign) {
				t.Errorf("the token of %s tells of the other company: it has %q", at.visit.Company.Name, foreign)
			}
		}
		Equal(t, "whether the data of "+at.visit.Company.Name+" is served", w.Product.WouldServe(at.visit.Access, at.visit.Company.ID), true)
		Equal(t, "whether the data of "+at.other.Name+" is served to a token of "+at.visit.Company.Name,
			w.Product.WouldServe(at.visit.Access, at.other.ID), false)
		Equal(t, "whether her own data is served", w.Product.WouldServe(at.visit.Access, ""), true)
	}
	Equal(t, "whether Acme's data is served to her phone", w.Product.WouldServe(onPhone.Access, acme.ID), true)
	Equal(t, "whether her own data is served to a session of a company's address", w.Product.WouldServe(onPhone.Access, ""), false)

	// The next day the app opens the company she was in last.
	w.Pass(time.Minute)
	laptop.Enter(beta)
	lastInAcme, lastInBeta := w.Clock.Now().Add(-time.Minute), w.Clock.Now()
	w.Pass(Day)
	laptop.Renew()
	next := doorsCompanies(laptop)
	Equal(t, "her companies the next day", next, []*pb.UserTenant{
		inList(acme, identity.RoleMember, "alice@acme.example", lastInAcme),
		inList(beta, identity.RoleGuest, "alice@example.com", lastInBeta),
	})
	last := slices.MaxFunc(next, func(one, other *pb.UserTenant) int {
		return one.GetLastEnteredAt().AsTime().Compare(other.GetLastEnteredAt().AsTime())
	})
	Equal(t, "the company she was in last", last.GetTenantId(), beta.ID)

	// The product's staff suspend Beta. It is as if it had never been there, and Acme is as before.
	Do(w, w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{
		ProjectId: w.Product.ID, TenantId: beta.ID, Reason: "An invoice is open",
	})
	Equal(t, "her companies while Beta is suspended", doorsCompanies(laptop), next[:1])
	suspended := laptop.CannotEnter(beta, refusal.TenantNotMember)
	stranger := laptop.CannotEnter(gamma, refusal.TenantNotMember)
	nobodys := Refused(w, laptop.RefreshToken, laptop.entering(&Company{ID: identity.NewID()}), connect.CodePermissionDenied, refusal.TenantNotMember)
	if !suspended.Alike(nobodys) || !stranger.Alike(nobodys) {
		t.Errorf("a suspended company, one she is not in and one nobody has are told apart: %v, %v and %v", suspended, stranger, nobodys)
	}
	Do(w, w.Staffed().AdminRestoreTenant, &pb.AdminRestoreTenantRequest{
		ProjectId: w.Product.ID, TenantId: beta.ID, Reason: "The invoice is paid",
	})
	Equal(t, "her companies once Beta is back", doorsCompanies(laptop), next)
	laptop.Enter(acme)
	laptop.Enter(beta)

	// A role changed meanwhile is in the next token of that company, and in no other.
	doorsGivesRole(acme.Admin(), alice, identity.RoleAdmin)
	Equal(t, "her role at Acme once it was changed", laptop.Enter(acme).Claims().TenantRole, identity.RoleAdmin)
	Equal(t, "her role at Beta after it", laptop.Enter(beta).Claims().TenantRole, identity.RoleGuest)

	// Two devices of hers ask for two companies at the same moment. Each gets the one it asked for.
	tablet := alice.Device("Tablet")
	tablet.SignIn(alice.Code("alice@example.com"))
	devices, into := []*Device{laptop, tablet}, []*Company{acme, beta}
	type renewal struct {
		tokens  *pb.RefreshTokenResponse
		refused *Refusal
	}
	for i, one := range AtOnce(w, len(devices), func(i int) renewal {
		tokens, refused := Try(w, devices[i].RefreshToken, devices[i].entering(into[i]))
		return renewal{tokens, refused}
	}) {
		if one.refused != nil {
			t.Fatalf("%s was refused to %q while another device entered another company: %v", into[i].Name, devices[i].Name, one.refused)
		}
		w.gaveOut(one.tokens.GetAccessToken())
		Equal(t, "the company of a token asked for at the same moment as another",
			w.Product.Reads(one.tokens.GetAccessToken()).Tenant, into[i].ID)
		devices[i].holds(devices[i].Access, one.tokens.GetRefreshToken())
	}

	// Bob takes her place at Acme away, and with it the address. The session that came in by it alone is over.
	removed := Do(w, acme.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
	Equal(t, "what was taken back with her place", removed, &pb.RemoveTenantMemberResponse{AddressesTakenBack: 1, SessionsEnded: 1})
	phone.Over("way_taken_back")

	// Her laptop is told that Acme is closed to her and that its refresh token is kept. The same one opens Beta.
	kept := laptop.Refresh
	gone := Refused(w, laptop.RefreshToken, laptop.entering(acme), connect.CodePermissionDenied, refusal.TenantNotMember)
	Equal(t, "what the refusal says of the session", gone.Detail, &pb.TenantSelectionRefusedDetails{
		Reason: pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER,
	})
	if !gone.Alike(nobodys) {
		t.Errorf("a company that let her go and one nobody has are told apart: %v and %v", gone, nobodys)
	}
	Equal(t, "the refresh token after a refusal", laptop.Refresh, kept)
	laptop.Enter(beta)
	laptop.Works()
	left := laptop.Opens()
	Equal(t, "how many companies she has left", len(left), 1)
	Equal(t, "her role at Beta in the end", left[beta.ID].GetRole(), identity.RoleGuest)
}

// TestACompanyAsksForMoreThanWasShown has somebody signed in with a provider, at the door of a company that takes
// only its own addresses.
func TestACompanyAsksForMoreThanWasShown(t *testing.T) {
	t.Parallel()
	w := New(t)

	// Alice has her own Google account and the address Acme gave her at one account. Carol is in Acme by an address
	// that is not on its domain.
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"))
	alice := w.Person("alice@example.com", "alice@acme.example")
	laptop := alice.SignUp()
	google := w.Provider("google").Account("alice@example.com")
	laptop.Add(google)
	doorsJoins(acme.Admin(), laptop, "alice@acme.example")
	doorsJoins(beta.Admin(), laptop, "alice@example.com")
	carols := w.Person("carol@example.com").SignUp()
	doorsJoins(acme.Admin(), carols, "carol@example.com")

	// Acme takes a code to an address of its own, or a passkey, and asks again after twelve hours.
	acme.Admin().SetRule(Members(Ways(pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PASSKEY), doorsOwnAddresses, AskedAgainAfter(12*time.Hour)))
	w.Pass(time.Minute)

	// She signs in with Google on two devices. That opens her own space and Beta, and Acme asks for one thing more: a
	// code to the address it knows her by, of which no more is shown than she knows it by. It takes a passkey as well, so
	// she is offered to make one.
	browser, tablet := alice.Device("Browser"), alice.Device("Tablet")
	browser.SignIn(google)
	tablet.SignIn(google)
	addressID := browser.Has("alice@acme.example").GetId()
	oneCode := []*pb.ProofStep{{AnyOf: []*pb.WayOption{
		{Way: pb.Way_WAY_EMAIL_CODE, IdentifierId: addressID, Shown: "a•••@acme.example"},
		{Way: pb.Way_WAY_PASSKEY, Add: true},
	}}}
	asked := browser.CannotEnter(acme, refusal.EntryMoreProof)
	Equal(t, "what Acme asks for", asked.Steps(), oneCode)
	Equal(t, "what her list says that Acme asks for", browser.Opens()[acme.ID].GetSteps(), oneCode)
	Equal(t, "what Acme asks for on her tablet", tablet.CannotEnter(acme, refusal.EntryMoreProof).Steps(), oneCode)

	// She takes the offer: the proof is for this session and names Acme. A wrong code is refused, and so is the right
	// one from another session, which has not asked for it.
	session := doorsSession(browser)
	p := browser.Begin(alice.Code("alice@acme.example"), pb.ProofUse_PROOF_USE_SESSION, At(acme), doorsOffered(addressID))
	letters := w.Post.To("alice@acme.example")
	code := letters[len(letters)-1].Code(w)
	typed := func(code string) *pb.FinishProofRequest {
		return &pb.FinishProofRequest{ProofId: p.Asked.GetProofId(), Answer: &pb.FinishProofRequest_Code{Code: code}}
	}
	Refused(w, browser.FinishProof, typed(doorsOtherCode(code)), connect.CodeUnauthenticated, refusal.CodeWrong)
	Refused(w, tablet.FinishProof, typed(code), connect.CodeUnauthenticated, refusal.ProofOfAnotherSession)
	proved := p.Finish().GetProved()
	if proved == nil {
		t.Fatal("the code to her address at Acme proved nothing")
	}

	openedAt := w.Clock.Now()
	w.gaveOut(proved.GetAccessToken())

	// The token for Acme comes with it, and the session is the one it was.
	claims := w.Product.Reads(proved.GetAccessToken())
	Equal(t, "the company the proof opened", proved.GetTenantId(), acme.ID)
	Equal(t, "the company in the token", claims.Tenant, acme.ID)
	Equal(t, "her role in the token", claims.TenantRole, identity.RoleMember)
	Equal(t, "her address in the token", claims.Email, "alice@acme.example")
	Equal(t, "her session after the proof", doorsSession(browser), session)

	// Her own space and Beta are open as before, and what she proved here opens nothing on her tablet.
	browser.Works()
	browser.Enter(beta)
	Equal(t, "what Acme still asks for on her tablet", tablet.CannotEnter(acme, refusal.EntryMoreProof).Steps(), oneCode)

	// An hour later nothing is asked. After the hours the rule names that one step is asked for again.
	w.Pass(time.Hour)
	browser.Enter(acme)
	w.Pass(12 * time.Hour)
	Equal(t, "what Acme asks for after twelve hours", browser.CannotEnter(acme, refusal.EntryMoreProof).Steps(), oneCode)
	browser.Enter(beta)
	browser.Works()

	// A code to another address of hers is no answer to it.
	browser.Prove(alice.Code("alice@example.com"))
	Equal(t, "what Acme asks for after a code to another address",
		browser.CannotEnter(acme, refusal.EntryMoreProof).Steps(), oneCode)
	browser.Prove(alice.Code("alice@acme.example"))
	browser.Enter(acme)

	// Nothing Carol could prove would do. She is told so, and not which address would.
	closed := carols.CannotEnter(acme, refusal.EntryAddressGone)
	Equal(t, "what Acme asks of somebody by another address", closed.Steps(), []*pb.ProofStep(nil))
	hers := carols.Opens()[acme.ID]
	Equal(t, "whether her place is paused", hers.GetPaused(), true)
	Equal(t, "why her place is paused", hers.GetPausedReason(), identity.PausedNotTaken)
	Equal(t, "what her list says that Acme asks for", hers.GetSteps(), []*pb.ProofStep(nil))
	if strings.Contains(closed.Says, "acme.example") {
		t.Errorf("somebody with no address of Acme's is told which one would do: %q", closed.Says)
	}

	// Acme's admins read each refusal with its reason, and when she came in, by the address Acme knows her by. Proving
	// the address again does not begin another visit.
	admin := acme.Admin()
	refused := doorsOf(alice, doorsAudit(admin, "refused"))
	Equal(t, "refusals in Acme's list", len(refused), 3) // One on each device, and one after twelve hours.
	for _, line := range refused {
		Equal(t, "why she was refused", line.GetReason(), "more_proof_needed")
		Equal(t, "that a refusal let nobody in", line.GetSuccess(), false)
	}
	entered := doorsOf(alice, doorsAudit(admin, "entered"))
	Equal(t, "entries in Acme's list", len(entered), 2) // When she joined on her laptop, and with the first code.
	for _, line := range slices.Concat(refused, entered) {
		Equal(t, "the address in Acme's list", line.GetActorAddress(), "alice@acme.example")
	}
	Equal(t, "where she entered from last", entered[0].GetIpAddress(), browser.Network)
	Equal(t, "when she entered last", entered[0].GetAt().AsTime(), openedAt)
}

// TestACompanyWantsTwoStepsAndANumber has a guest at a door that wants two steps and a phone of certain countries.
func TestACompanyWantsTwoStepsAndANumber(t *testing.T) {
	t.Parallel()
	w := New(t)

	// Alice is a guest of Beta, and Evan a member who signs in with a password alone. Dana can meet what she is about
	// to ask for.
	const (
		british = "+447700900123"
		french  = "+33612345678"
	)
	dana := w.Person("dana@beta.example", "+447700900111")
	beta := w.Company("Beta", dana)
	beta.Founder.Recently()
	beta.Founder.Add(dana.Code("+447700900111"))
	acme := w.Company("Acme", w.Person("bob@acme.example"))
	alice := w.Person("alice@example.com", "alice@example.net", british, french)
	laptop := alice.SignUp()
	doorsJoins(beta.Admin(), laptop, "alice@example.com", doorsAsGuest)
	doorsJoins(acme.Admin(), laptop, "alice@example.com")
	evan := w.Person("evan@example.com", "+447700900222")
	desk := evan.SignUp()
	doorsJoins(beta.Admin(), desk, "evan@example.com")
	password := desk.SetPassword("A-long-walk-to-the-harbour! 7")

	// The same is asked of guests and of members: two steps, a number of one country, and both again after twelve hours.
	strict := []func(*pb.DoorRule){TwoSteps, doorsNumbersOf("44"), AskedAgainAfter(12 * time.Hour)}
	beta.Admin().SetRule(Members(strict...), Guests(strict...))

	// Alice signed in with a code. Beta says at once all that is missing.
	secondStep := &pb.ProofStep{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_PASSKEY, Add: true}, {Way: pb.Way_WAY_AUTHENTICATOR, Add: true}}}
	number := &pb.ProofStep{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_PHONE_CODE, PhoneCallingCodes: []string{"44"}, Add: true}}}
	betaAsks := func(d *Device, when string, steps ...*pb.ProofStep) {
		t.Helper()
		Equal(t, "what Beta asks for "+when, d.CannotEnter(beta, refusal.EntryMoreProof).Steps(), steps)
		Equal(t, "what the list says that Beta asks for "+when, d.Opens()[beta.ID].GetSteps(), steps)
	}
	betaAsks(laptop, "beside a mailed code", secondStep, number)

	// A number of another country may be added to the account, and does not meet the step. One of the country does.
	laptop.Recently()
	laptop.Add(alice.Code(french))
	betaAsks(laptop, "beside a number of another country", secondStep, number)
	added := laptop.Add(alice.Code(british))
	laptop.Add(alice.Code("alice@example.net"))
	betaAsks(laptop, "once she has the number", secondStep)

	// No code makes a second step beside another code: not one to the same address, nor to another, nor a texted one.
	w.Pass(time.Minute)
	for _, name := range []string{"alice@example.com", "alice@example.net", british} {
		laptop.Prove(alice.Code(name))
		betaAsks(laptop, "after a code to "+name+" as well", secondStep)
	}

	// Her passkey is both steps by itself.
	key := laptop.MakePasskey("Laptop")
	passkey := &pb.ProofStep{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_PASSKEY}}}
	betaAsks(laptop, "once she has a passkey", passkey)
	laptop.Prove(key)
	Equal(t, "that a passkey is two steps", slices.Contains(laptop.Enter(beta).Claims().AMR, "mfa"), true)

	// After twelve hours it asks for what is too old, and not for the number. Nothing else asks for anything.
	w.Pass(12*time.Hour + time.Minute)
	betaAsks(laptop, "after twelve hours", passkey)
	laptop.Works()
	laptop.Enter(acme)
	laptop.Prove(key)
	inBeta := laptop.Enter(beta)

	// She takes the number off her account. Whoever is inside stays until the token ends, and then the number is asked
	// for.
	Do(w, laptop.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: added.GetId()})
	betaAsks(laptop, "without the number", number)
	w.Pass(time.Hour)
	Equal(t, "whether her visit of before is still served", w.Product.WouldServe(inBeta.Access, beta.ID), false)
	betaAsks(laptop, "an hour later", number)

	// Evan has a password alone, and is told of both things they have to add.
	desk.Renew()
	desk.Recently()
	betaAsks(desk, "beside a password", secondStep, number)
	desk.Add(evan.Code("+447700900222"))
	betaAsks(desk, "beside a password and a number", secondStep)

	// An authenticator beside the password lets them in, and so does a recovery code on another device.
	app := desk.MakeAuthenticator()
	either := &pb.ProofStep{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_AUTHENTICATOR}, {Way: pb.Way_WAY_RECOVERY_CODE}}}
	betaAsks(desk, "once there is an authenticator", either)
	desk.Prove(app)
	Equal(t, "the ways of a password and an authenticator", desk.Enter(beta).Claims().AMR, []string{"pwd", "otp", "mfa"})
	phone := evan.Device("Phone")
	phone.SignIn(password, RecoveryCode(app.Recovery[0]))
	Equal(t, "the ways of a password and a recovery code", phone.Enter(beta).Claims().AMR, []string{"pwd", "recovery_code", "mfa"})
}

// TestAWorkAddressAloneOpensNothing is a product where colleagues talk without names. The company they are of is
// known, and who they are is not.
func TestAWorkAddressAloneOpensNothing(t *testing.T) {
	t.Parallel()

	// The product keeps of a work address only its domain and a digest, and shows it to nobody. A company is entered by
	// the address it gave, proved again after thirty days, beside a way of the person's own.
	w := New(t,
		Set("accounts.username_signup", "self"),
		Set("ways.own_addresses", "public_mail"),
		Set("ways.address_in_tokens", false),
		Set("ways.addresses_listed", false),
		Set("ways.addresses_kept", "digest_of_work"),
		Set("ways.companies", "staff"),
		Set("ways.default_rule.members.ways", []string{identity.WayEmailCode}),
		Set("ways.default_rule.members.address", identity.AddressTheOneTheyBelong),
		Set("ways.default_rule.members.own_way_too", true),
		Set("ways.default_rule.members.again_after_seconds", int64(30*Day/time.Second)),
	)
	const aliceAt, bobAt = "alice@acme.example", "bob@acme.example"

	// The product's staff make Acme and vouch for its domain. Bob, whom they appoint, runs it.
	staff := w.Product.Service("tenant_operator")
	acme := doorsMadeByStaff(w, staff, "Acme", "acme.example")
	w.Pass(time.Minute)
	alice, bob := w.Person(aliceAt), w.Person(bobAt)
	laptop := doorsUnnamed(alice, "quiet-heron")
	acme.Founder = doorsUnnamed(bob, "steady-oak")
	for _, d := range []*Device{laptop, acme.Founder} {
		added := Do(w, d.AddIdentifier, doorsWorkAddress(d))
		Equal(t, "a work address on its holder's own list", added.GetIdentifier().GetValue(), "")
	}
	Do(w, staff.AdminRecoverTenantOwnership, &pb.AdminRecoverTenantOwnershipRequest{
		ProjectId: w.Product.ID, TenantId: acme.ID, UserId: bob.ID, Reason: "They signed the order",
	})

	// The proof for one call had Acme offered to her, and she joins. The address itself is asked for at the door, by its
	// domain alone.
	place := laptop.Join(acme)
	Equal(t, "the address in the place of somebody who joined", place.GetThrough(), "")
	workAddress := []*pb.ProofStep{{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_EMAIL_CODE, Shown: "acme.example"}}}}
	Equal(t, "what Acme asks of somebody who joined", laptop.CannotEnter(acme, refusal.EntryMoreProof).Steps(), workAddress)
	w.Pass(time.Minute)
	acme.Founder.Prove(bob.Code(bobAt))
	laptop.Prove(alice.Code(aliceAt))

	// She is inside as a member, and no token says by which address.
	inAcme := laptop.Enter(acme)
	claims := inAcme.Claims()
	Equal(t, "the company in her token", claims.Tenant, acme.ID)
	Equal(t, "her role in her token", claims.TenantRole, identity.RoleMember)
	Equal(t, "the address in her token", claims.Email, "")
	for _, token := range []string{inAcme.Access, laptop.Access} {
		if strings.Contains(doorsSaid(t, token), "@acme.example") {
			t.Error("a token has a work address")
		}
	}

	// Nothing that an admin of Acme reads names anybody, and neither does an event.
	admin := acme.Admin()
	members := Do(w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: acme.ID}).GetMembers()
	Equal(t, "how many people are at Acme", len(members), 2)
	for _, member := range members {
		Equal(t, "the address of a member on Acme's list", member.GetThrough(), "")
	}
	for _, one := range Do(w, admin.ListTenantAddresses, &pb.ListTenantAddressesRequest{TenantId: acme.ID}).GetAddresses() {
		Equal(t, "an address on Acme's list of them", one.GetAddress(), "")
		Equal(t, "how many more forms of it are on the list", len(one.GetAlso()), 0)
	}
	for _, line := range doorsAudit(admin, "") {
		if by := line.GetActorAddress(); by != "" && by != staffActor {
			t.Errorf("a line of the kind %q in Acme's audit list names %q", line.GetType(), by)
		}
	}
	for _, event := range w.Events.Heard("") {
		if strings.HasPrefix(event.Type, "domain.") {
			continue // It names the domain, which is Acme's own.
		}
		Equal(t, "the address in the event "+event.Type, event.Address, "")
	}

	// For thirty days nothing more is asked. Then her passkey alone meets that one step again. She types the whole
	// address, as nothing shows it to her, and is in for another month.
	doorsUsedFor(25*Day, laptop, acme.Founder)
	laptop.Enter(acme)
	doorsUsedFor(10*Day, laptop, acme.Founder)
	laptop.Recently()
	Equal(t, "what Acme asks for after a month", laptop.CannotEnter(acme, refusal.EntryMoreProof).Steps(), workAddress)
	acme.Founder.Prove(bob.Code(bobAt))
	laptop.Prove(alice.Code(aliceAt))
	laptop.Enter(acme)
	w.Pass(Day)
	laptop.Enter(acme)

	// Whoever runs Acme's mail reads her code too. It opens neither Acme nor anything of hers: only that she is there,
	// and that a way of her own is missing, which is not said to be any one of hers.
	mailbox := w.Person(aliceAt).Device("Mailbox")
	opened := mailbox.SignIn(mailbox.Person.Code(aliceAt))
	Equal(t, "whose account the address alone names", mailbox.Person.ID, alice.ID)
	Equal(t, "what the address alone opens", opened.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	asked := mailbox.CannotEnter(acme, refusal.EntryMoreProof)
	Asks(t, asked.Steps(), pb.Way_WAY_PASSKEY)
	for _, step := range asked.Steps() {
		for _, option := range step.GetAnyOf() {
			Equal(t, "a way of her own, as somebody else is told of it", option, &pb.WayOption{Way: option.GetWay(), Add: option.GetAdd()})
		}
	}
	companies := doorsCompanies(mailbox)
	Equal(t, "how many companies the address alone names", len(companies), 1)
	for _, said := range []string{inWords(opened), inWords(companies), inWords(asked.Detail)} {
		if strings.Contains(said, "quiet-heron") {
			t.Errorf("whoever reads her work mail is told what she is called: %s", said)
		}
	}
	Refused(w, mailbox.ListIdentifiers, &pb.ListIdentifiersRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)
	Refused(w, mailbox.ListMySessions, &pb.ListMySessionsRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)
	Refused(w, mailbox.ExportMyData, &pb.ExportMyDataRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)

	// Nobody is invited to a work address, as there would be nowhere to keep it. The admin is told how people join.
	const invited = "carol@acme.example"
	unkept := Refused(w, acme.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: acme.ID, Email: invited, Role: identity.RoleMember, ClientRequestId: randomHex(16),
	}, connect.CodeFailedPrecondition, refusal.InvitationAddressUnkept)
	if !strings.Contains(unkept.Says, "join") {
		t.Errorf("an admin who may not invite is not told how people join: %q", unkept.Says)
	}
	Equal(t, "letters to somebody who was not invited", len(w.Post.To(invited)), 0)

	// The address is one person's. A second account that proves it is refused, under the key its digest was made with and
	// under a new one.
	second := doorsUnnamed(w.Person(aliceAt), "loud-gull")
	heldAlready := func() {
		t.Helper()
		w.Pass(time.Minute)
		held := Refused(w, second.AddIdentifier, doorsWorkAddress(second), connect.CodeAlreadyExists, refusal.IdentifierHeld)
		if strings.Contains(inWords(held.Detail), "quiet-heron") {
			t.Errorf("a second account is told who has the address: %s", inWords(held.Detail))
		}
	}
	heldAlready()
	newKey := &pb.AdminSetProjectSecretRequest{ProjectId: w.Product.ID, Name: settings.SecretAddressKey}
	Do(w, w.Staffed().AdminSetProjectSecret, newKey)
	Refused(w, w.Staffed().AdminSetProjectSecret, newKey, connect.CodeFailedPrecondition, refusal.AddressKeyTooSoon)
	heldAlready()
	w.Pass(time.Minute)
	laptop.Renew()
	laptop.Prove(alice.Code(aliceAt))
	laptop.Enter(acme)

	// Acme's directory asks for her and sends Bob. It never sent her, so it is told of nobody, and its own word for Bob
	// is not repeated to it.
	acme.Founder.Renew()
	acme.Founder.Prove(bob.Code(bobAt))
	directory := acme.Admin().ConnectDirectory(Entra)
	if found := directory.looksUp("userName", aliceAt); found != nil {
		t.Errorf("a directory that never sent somebody finds them: %+v", *found)
	}
	sent := directory.Calls(http.MethodPost, scimUsers, w.asJSON(directory.whole(Listed{
		ExternalID: "staff-7", Address: bobAt, Name: "Bob Birch", Active: true,
	}, "")))
	Equal(t, "the answer to a directory that sends a member", sent.Status, http.StatusCreated)
	if strings.Contains(string(sent.Body), bobAt) {
		t.Errorf("a directory is answered with a work address: %s", sent.Body)
	}

	// After all of it no address is in any table or line of the log, and their domain is.
	w.Settle()
	for _, address := range []string{aliceAt, bobAt, invited} {
		if in := w.Database.Holds(address); len(in) > 0 {
			t.Errorf("the work address %s is kept in %v", address, in)
		}
		if line := w.Log.Holds(address); line != "" {
			t.Errorf("the work address %s is in the log: %s", address, line)
		}
	}
	if len(w.Database.Holds("acme.example")) == 0 {
		t.Error("the domain of the work addresses is kept nowhere")
	}

	// She leaves. The session that came by the address alone is over, and her own goes on without Acme.
	left := Do(w, doorsAt(laptop, acme).RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
	Equal(t, "what went with her place", left, &pb.RemoveTenantMemberResponse{AddressesTakenBack: 1, SessionsEnded: 1})
	mailbox.Over("way_taken_back")
	laptop.CannotEnter(acme, refusal.TenantNotMember)
	Equal(t, "how many companies she has left", len(laptop.Opens()), 0)
	Equal(t, "her places once she left", w.Database.Kept("tenant_memberships", "user_id = '"+alice.ID+"'"), 0)
	Equal(t, "the addresses that still sign her in",
		w.Database.Kept("identifiers", "user_id = '"+alice.ID+"' AND kind = 'email' AND state <> 'taken_back'"), 0)

	// Her visits go with the sessions they were made in. Whoever gets the mailbox next is somebody new.
	laptop.SignOut()
	w.Pass(31 * Day)
	Equal(t, "her visits a month after she left", w.Database.Kept("tenant_visits", "membership_id = '"+place.GetId()+"'"), 0)
	next := w.Person(aliceAt)
	nexts := next.SignUp()
	if next.ID == alice.ID {
		t.Error("whoever got her mailbox got her account with it")
	}
	Equal(t, "how many companies the next holder of the mailbox is in", len(nexts.Opens()), 0)
}

// doorsMadeByStaff is a company that the product's staff made and vouched for, with nobody in it. Whoever proves an
// address on its domain from now on may join.
func doorsMadeByStaff(w *World, staff Client, name, domain string) *Company {
	w.T.Helper()
	const reason = "They signed the order"
	id := Do(w, staff.AdminCreateTenant, &pb.AdminCreateTenantRequest{
		ProjectId: w.Product.ID, Name: name, PrimaryDomain: domain, ClientRequestId: randomHex(16),
	}).GetTenantId()
	vouched := Do(w, staff.CreateDomain, &pb.CreateDomainRequest{
		TenantId: id, Domain: domain, VerificationMethod: byRecord, Reason: reason,
	}).GetDomain()
	Equal(w.T, "a domain the product's staff vouch for", vouched.GetStatus(), domainVerified)
	Do(w, staff.SetDomainJoin, &pb.SetDomainJoinRequest{DomainId: vouched.GetId(), TenantId: id, AllowJoin: true, Reason: reason})
	w.Pass(time.Second) // An address opens the company only to whoever proves it from now on.
	return &Company{w: w, product: w.Product, ID: id, Name: name, Domains: []string{domain}}
}

// doorsUnnamed makes an account that has a name somebody made up and a passkey, and no address. The device it returns
// has just proved the passkey.
func doorsUnnamed(who *Person, username string) *Device {
	w := who.w
	w.T.Helper()
	d, password := who.Device("Laptop"), "A made-up one: "+randomHex(16)
	w.secret("the password of a made-up name", password)
	made := Do(w, d.UsernameSignup, &pb.UsernameSignupRequest{Username: username, Password: password})
	w.secret("an access token", made.GetAccessToken())
	w.secret("a refresh token", made.GetRefreshToken())
	d.SignIn(Password{Name: username, Secret: password})
	Equal(w.T, "the account a made-up name signs in to", who.ID, made.GetUser().GetId())
	d.MakePasskey("Laptop")
	d.Recently()
	return d
}

// doorsWorkAddress proves the address somebody has from their company, for the one call that adds it to their account.
func doorsWorkAddress(d *Device) *pb.AddIdentifierRequest {
	d.w.T.Helper()
	d.Recently()
	return &pb.AddIdentifierRequest{
		ProofId: d.Shown(d.Person.Code(d.Person.Names[0])), Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN,
	}
}

// doorsUsedFor lets days pass in which these devices are used, so none of their sessions runs out. all is a whole
// number of five days.
func doorsUsedFor(all Span, devices ...*Device) {
	const used = 5 * Day
	for range all / used {
		devices[0].w.Pass(used)
		for _, d := range devices {
			d.Renew()
		}
	}
}

// doorsAsGuest invites somebody as a guest.
func doorsAsGuest(r *pb.CreateTenantInvitationRequest) { r.Role = identity.RoleGuest }

// doorsCompanies is the list of companies a device is shown, in the order it comes in.
func doorsCompanies(d *Device) []*pb.UserTenant {
	d.w.T.Helper()
	return Do(d.w, d.ListMyTenants, &pb.ListMyTenantsRequest{}).GetTenants()
}

// doorsSaid is what a token says, as the text it was signed over. Anybody who holds the token can read it.
func doorsSaid(t testing.TB, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("a token has %d parts, and must have 3", len(parts))
	}
	said, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("reading what a token says: %v", err)
	}
	return string(said)
}

// doorsOwnAddresses has a door take nobody but by an address on the company's domains.
func doorsOwnAddresses(d *pb.DoorRule) { d.Address = pb.AddressRule_ADDRESS_RULE_ON_OUR_DOMAINS }

// doorsNumbersOf has a door ask for a phone whose number begins with one of these calling codes.
func doorsNumbersOf(codes ...string) func(*pb.DoorRule) {
	return func(d *pb.DoorRule) { d.VerifiedPhone, d.PhoneCallingCodes = true, codes }
}

// doorsSession is the id of a device's session, as the person's own list has it.
func doorsSession(d *Device) string {
	d.w.T.Helper()
	for _, session := range Do(d.w, d.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions() {
		if session.GetCurrent() {
			return session.GetSessionId()
		}
	}
	d.w.T.Fatalf("the list of sessions that %q is shown does not have its own", d.Name)
	return ""
}

// doorsOffered asks for a code to an address the way a step offers it: by its id, as only a part of it is shown.
func doorsOffered(identifierID string) Asking {
	return func(r *pb.StartProofRequest) { r.Address, r.IdentifierId = "", identifierID }
}

// doorsOtherCode is a code that differs from another in its last digit.
func doorsOtherCode(code string) string {
	last := len(code) - 1
	return code[:last] + string('0'+(code[last]-'0'+1)%10)
}

// doorsOf are the lines of an audit list that tell what one person did.
func doorsOf(who *Person, lines []*pb.TenantAuditEvent) []*pb.TenantAuditEvent {
	var theirs []*pb.TenantAuditEvent
	for _, line := range lines {
		if line.GetActorUserId() == who.ID {
			theirs = append(theirs, line)
		}
	}
	return theirs
}
