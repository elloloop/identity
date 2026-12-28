//go:build e2e

package ways

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

// attachedNumber is the phone number that somebody attaches to the account their company made.
const attachedNumber = "+15550104821"

// attachedAccount is somebody at work on an account that their company made for them.
type attachedAccount struct {
	*Person
	// work is the address of the account, and password what it was set up with.
	work     string
	password Password
	// desk is where they are signed in with both.
	desk *Device
}

// attachedMade has a company make an account, and somebody set it up with a password.
func attachedMade(c *Company, username string) *attachedAccount {
	c.w.T.Helper()
	made := kindsMakes(c, username)
	a := &attachedAccount{
		Person: made.Person, work: made.name, desk: made.Device("Desk"),
		password: Password{Name: made.name, Secret: attackedSecret},
	}
	kindsSetsUp(a.desk, kindsSetUp(made.token, "", attackedSecret))
	return a
}

// provesWork shows the desk's session the password of the account, which is the company's way in.
func (a *attachedAccount) provesWork() {
	a.w.T.Helper()
	a.desk.Renew()
	a.desk.Prove(a.password)
}

// attaches adds a number or an address to the account from the desk. The service sends a name one code a minute, so one
// passes first.
func (a *attachedAccount) attaches(name string) *pb.Identifier {
	a.w.T.Helper()
	a.w.Pass(time.Minute)
	a.provesWork()
	added := a.desk.Add(a.Code(name))
	Equal(a.w.T, "whether "+name+" is only attached to an account that a company made", added.GetAttached(), true)
	return added
}

// attachedKinds says what a company's people may attach to the accounts it made for them.
func attachedKinds(phones, addresses bool) Change {
	return func(r *pb.TenantRule) { r.AttachedPhonesAllowed, r.AttachedAddressesAllowed = phones, addresses }
}

// attachedAdds is the call that adds a name to an account, with a proof of it from this device.
func attachedAdds(d *Device, key Key) *pb.AddIdentifierRequest {
	d.w.T.Helper()
	return &pb.AddIdentifierRequest{ProofId: d.Shown(key), Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN}
}

// attachedOwnNumber gives somebody's own account a number, which is theirs and not attached.
func attachedOwnNumber(d *Device, number string) *pb.Identifier {
	d.w.T.Helper()
	d.Person.NowReads(number)
	d.Recently()
	added := d.Add(d.Person.Code(number))
	Equal(d.w.T, "whether a number is only attached to an account of somebody's own", added.GetAttached(), false)
	return added
}

// attachedOpened keeps the session that a choice, or a code alone, opened on the device it was proved on.
func attachedOpened(d *Device, answer *pb.FinishProofResponse) *pb.SignedIn {
	d.w.T.Helper()
	in := answer.GetSignedIn()
	if in == nil {
		d.w.T.Fatalf("a session was to open on %q, and the proof led to %s", d.Name, ledTo(answer))
	}
	Equal(d.w.T, "the account that opened on "+d.Name, in.GetUser().GetId(), d.Person.ID)
	d.Session = in
	d.holds(in.GetAccessToken(), in.GetRefreshToken())
	return in
}

// attachedChoice is a code to a name that opens more than one account, right and not chosen yet, with the ids of the
// accounts in the order they are shown.
func attachedChoice(d *Device, name string) (*Proof, []string) {
	d.w.T.Helper()
	asked := d.Begin(d.Person.Code(name), pb.ProofUse_PROOF_USE_SIGN_IN)
	accounts := asked.Finish().GetPick().GetAccounts()
	if len(accounts) == 0 {
		d.w.T.Fatalf("a code to %s must ask whose account it opens", name)
	}
	ids := make([]string, len(accounts))
	for i, account := range accounts {
		ids[i] = account.GetUserId()
	}
	return asked, ids
}

// attachedAsked is what the page is told of a code that was sent to a number, without the number, which is shown as it
// was typed.
func attachedAsked(p *Proof, number string) *pb.StartProofResponse {
	p.d.w.T.Helper()
	asked := proto.CloneOf(p.Asked)
	if asked.GetCodeSent() == nil {
		p.d.w.T.Fatalf("a code was to go to %s, and the page was told: %s", number, inWords(asked))
	}
	Equal(p.d.w.T, "where the page says a code went", asked.GetCodeSent().GetShown(), number)
	asked.GetCodeSent().Shown = ""
	return asked
}

// attachedWrong answers a code that was sent to a number with another one.
func attachedWrong(p *Proof, number string) *pb.FinishProofRequest {
	p.d.w.T.Helper()
	return &pb.FinishProofRequest{
		ProofId: p.Asked.GetProofId(),
		Answer:  &pb.FinishProofRequest_Code{Code: doorsOtherCode(signInLetter(p.d.w, number).Code(p.d.w))},
	}
}

// attachedShows is everything an account shows its holder of its ways in and of its sessions.
func attachedShows(d *Device) string {
	d.w.T.Helper()
	return inWords(doorsHerWays(d)) + inWords(Do(d.w, d.ListMySessions, &pb.ListMySessionsRequest{}))
}

// TestACompanyLetsItsPeopleAttachAPhone turns on what a company's own accounts may have beside its address, and
// shows what turning it off would take.
func TestACompanyLetsItsPeopleAttachAPhone(t *testing.T) {
	t.Parallel()
	const personal, hers = "evan@example.org", "+15550101111"
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	attachedOwnNumber(acme.Founder, "+15550102222")
	evan := attachedMade(acme, "evan")
	laptop := doorsColleague(acme, "alice@example.com", "alice@acme.example")
	attachedOwnNumber(laptop, hers)
	doorsGivesRole(acme.Admin(), laptop.Person, identity.RoleAdmin, identity.DutyPeople)

	// A company allows neither until it says so. The sentence says that it is the company that does not.
	evan.NowReads(attachedNumber)
	evan.NowReads(personal)
	evan.provesWork()
	byPhone, byMail := attachedAdds(evan.desk, evan.Code(attachedNumber)), attachedAdds(evan.desk, evan.Code(personal))
	for what, asked := range map[string]*pb.AddIdentifierRequest{"a number": byPhone, "an address": byMail} {
		refused := Refused(w, evan.desk.AddIdentifier, asked, connect.CodeFailedPrecondition, refusal.AttachedKindNotAllowed)
		if !strings.Contains(refused.Says, "Your company") {
			t.Errorf("attaching %s was refused without a word of whose rule it is: %q", what, refused.Says)
		}
	}

	// A phone that no door takes a code from would open nothing, so it cannot be turned on. An admin who only looks after
	// people does not change it at all.
	withoutPhones := Members(Ways(pb.Way_WAY_PASSKEY, pb.Way_WAY_PASSWORD, pb.Way_WAY_EMAIL_CODE))
	acme.Admin().SetRule(withoutPhones)
	useless := acme.Admin().CannotSetRule(refusal.RuleInvalid, attachedKinds(true, false))
	if !strings.Contains(useless.Says, "attached_phones_allowed") {
		t.Errorf("a rule was refused and does not say which part of it is wrong: %q", useless.Says)
	}
	doorsAt(laptop, acme).CannotSetRule(refusal.CallerTenantDuty, attachedKinds(true, false))

	// With such a door phones are on, and addresses stay off. What was refused before is taken now, with the same proof.
	withPhones := Members(Ways(pb.Way_WAY_PASSKEY, pb.Way_WAY_PASSWORD, pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PHONE_CODE))
	saved := acme.Admin().SetRule(withPhones, attachedKinds(true, false))
	Equal(t, "what turning phones on takes from anybody", doorsCounts(saved), &pb.SetTenantRuleResponse{})
	attached := Do(w, evan.desk.AddIdentifier, byPhone).GetIdentifier()
	Equal(t, "whether the number is only attached", attached.GetAttached(), true)
	Refused(w, evan.desk.AddIdentifier, byMail, connect.CodeFailedPrecondition, refusal.AttachedKindNotAllowed)
	if evan.desk.Has(personal) != nil {
		t.Error("an address is on the account of a company that allows only phones")
	}

	// Acme asks everybody for a proved phone. Evan has one now. Turning phones off is tried first: one number would go,
	// and one person would have no way left. Nothing happens by trying.
	acme.Admin().SetRule(Members(func(d *pb.DoorRule) { d.VerifiedPhone = true }))
	w.Pass(time.Minute)
	phone := evan.Device("Phone")
	phone.SignIn(evan.Code(attachedNumber))
	phone.Enter(acme)
	evan.desk.Enter(acme)
	evan.desk.Renew()
	takes := &pb.SetTenantRuleResponse{MembersWithoutAWay: 1, AttachedRemoved: 1}
	Equal(t, "what turning phones off would take", doorsCounts(acme.Admin().TryRule(attachedKinds(false, false))), takes)
	if evan.desk.Has(attachedNumber) == nil {
		t.Error("a change that was only tried took the number")
	}

	// Saved, it takes what it said: the number, and the session that it alone opened. Evan is told once, at Acme's
	// address, that its door is closed to him, and Acme's list says who took the number.
	before := len(w.Post.To(evan.work))
	Equal(t, "what turning phones off took", doorsCounts(acme.Admin().SetRule(attachedKinds(false, false))), takes)
	if evan.desk.Has(attachedNumber) != nil {
		t.Error("phones are off, and the number is still on the account")
	}
	phone.Over("attached_removed")
	Equal(t, "the letters that came of turning phones off", doorsKinds(w.Post.To(evan.work)[before:]), []string{"door_closed"})
	line := acme.Admin().Audited("attached_removed", evan.Person, nil)
	Equal(t, "who took the number", line.GetActorUserId(), acme.Founder.Person.ID)
	Equal(t, "whose number was taken", line.GetTargetUserId(), evan.ID)
	evan.desk.CannotEnter(acme, refusal.EntryMoreProof)

	// Alice's account is her own, and so is her number, whatever Acme allows on the accounts it made.
	laptop.Renew()
	if number := laptop.Has(hers); number == nil || number.GetAttached() {
		t.Errorf("Alice's own number must be as it was, and is %s", inWords(number))
	}
	laptop.Person.Device("Phone").SignIn(laptop.Person.Code(hers))
	doorsAt(laptop, acme)

	// Turned on again, nothing comes back by itself. Evan attaches the number once more.
	acme.Admin().SetRule(Members(func(d *pb.DoorRule) { d.VerifiedPhone = false }), attachedKinds(true, false))
	if evan.desk.Has(attachedNumber) != nil {
		t.Error("the number came back when phones were turned on again")
	}
	if seen := acme.Admin().Sees(evan.work); seen == nil || len(seen.GetAttached()) > 0 {
		t.Errorf("Acme must see Evan's address with nothing attached, and sees %s", inWords(seen))
	}
	evan.attaches(attachedNumber)

	// The two kinds are turned on and off by themselves: with addresses alone the number goes, and an address signs in.
	Equal(t, "what allowing addresses alone took", doorsCounts(acme.Admin().SetRule(attachedKinds(false, true))),
		&pb.SetTenantRuleResponse{AttachedRemoved: 1})
	w.Pass(time.Minute)
	evan.provesWork()
	Refused(w, evan.desk.AddIdentifier, attachedAdds(evan.desk, evan.Code(attachedNumber)),
		connect.CodeFailedPrecondition, refusal.AttachedKindNotAllowed)
	evan.attaches(personal)
	w.Pass(time.Minute)
	home := evan.Device("Home")
	Equal(t, "what a personal address opens", home.SignIn(evan.Code(personal)).GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	home.Enter(acme)

	// While the product takes no codes by text, the number starts no sign-in, and the address does. The number is still
	// attached, so it signs in once the product takes them again.
	acme.Admin().SetRule(Members(Ways()), attachedKinds(true, true))
	evan.attaches(attachedNumber)
	usual := settings.DefaultWays().Allowed
	withoutTexts := slices.DeleteFunc(slices.Clone(usual), func(way string) bool { return way == identity.WayPhoneCode })
	w.Product.SetSetting("ways.allowed", withoutTexts)
	w.Pass(time.Minute)
	tablet := evan.Device("Tablet")
	tablet.CannotBegin(evan.Code(attachedNumber), pb.ProofUse_PROOF_USE_SIGN_IN,
		connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed)
	tablet.SignIn(evan.Code(personal))
	tablet.Enter(acme)
	w.Product.SetSetting("ways.allowed", usual)
	w.Pass(time.Minute)
	again := evan.Device("New phone")
	again.SignIn(evan.Code(attachedNumber))
	again.Enter(acme)

	// Nor can a company turn on phones that its product takes no codes from.
	acme.Admin().SetRule(attachedKinds(false, true))
	w.Product.SetSetting("ways.allowed", withoutTexts)
	acme.Admin().CannotSetRule(refusal.RuleInvalid, attachedKinds(true, true))
}

// TestSomebodyAttachesAPhoneToACompanysAccount adds a number to an account a company made. It signs in, and the
// account stays the company's.
func TestSomebodyAttachesAPhoneToACompanysAccount(t *testing.T) {
	t.Parallel()
	const personal, spare, second, third = "evan@example.org", "+15550104822", "+15550104823", "+15550104824"
	w := New(t, append(attackedMayMakeAccounts(),
		Set("ways.merge_accounts", true), Set("phone.allowed_calling_codes", []string{"1"}))...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	acme.Admin().SetRule(attachedKinds(true, false))
	evan := attachedMade(acme, "evan")
	desk := evan.desk
	for _, name := range []string{attachedNumber, personal, spare, second, third} {
		evan.NowReads(name)
	}

	// A quarter of an hour and a second after he signed in, a code to the number is not enough: Acme's own way must be
	// proved again. The code he typed already serves once it is.
	w.Pass(15*time.Minute + time.Second)
	desk.Renew()
	adding := attachedAdds(desk, evan.Code(attachedNumber))
	late := Refused(w, desk.AddIdentifier, adding, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(t, late.Steps(), pb.Way_WAY_PASSWORD)
	desk.Prove(evan.Code(evan.work))
	before, at := len(w.Post.To(evan.work)), w.Clock.Now()
	number := Do(w, desk.AddIdentifier, adding).GetIdentifier()
	Equal(t, "the number that was attached", number, &pb.Identifier{
		Id: number.GetId(), Kind: pb.IdentifierKind_IDENTIFIER_KIND_PHONE, Value: attachedNumber,
		Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN, AddedAt: timestamppb.New(at), LastUsedAt: timestamppb.New(at),
		Attached: true, UnderTenantId: acme.ID, StopsAt: timestamppb.New(at.Add(90 * Day)),
	})
	Equal(t, "the number on the account's own list", desk.Has(attachedNumber), number)
	Equal(t, "the answer to the same request once more", Do(w, desk.AddIdentifier, adding).GetIdentifier(), number)

	// Acme's address has one mail of it, though he asked twice. The mailbox is Acme's, so the mail does not say which
	// number it is. Acme's list says who attached something.
	came := w.Post.To(evan.work)[before:]
	Equal(t, "the letters that came of attaching a number", doorsKinds(came), []string{"way_added"})
	for _, letter := range came {
		attackedLearns(w, "the mail about a new number", letter.Subject+letter.Text+letter.HTML,
			attachedNumber, identity.Hidden(identity.KindPhone, attachedNumber))
	}
	line := acme.Admin().Audited("login_attached", evan.Person, nil)
	Equal(t, "who attached the number", line.GetActorUserId(), evan.ID)
	Equal(t, "to whose account it was attached", line.GetTargetUserId(), evan.ID)

	// The number opens the same account, and of it only Acme. Acme's rule counts it as a code to a phone: where that is
	// asked for, it is enough, and the password is not.
	w.Pass(time.Minute)
	phone := evan.Device("Phone")
	in := phone.SignIn(evan.Code(attachedNumber))
	Equal(t, "what an attached number opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	Equal(t, "the companies it opens", doorsIDs(in.GetTenants()), []string{acme.ID})
	Equal(t, "his role by the number", phone.Enter(acme).Claims().TenantRole, identity.RoleMember)
	acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSKEY, pb.Way_WAY_PHONE_CODE)))
	phone.Enter(acme)
	Asks(t, desk.CannotEnter(acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PHONE_CODE)

	// A personal address goes the same way, by a code. An account at a provider with that address is no code to it.
	acme.Admin().SetRule(Members(Ways()), attachedKinds(true, true))
	evan.provesWork()
	Refused(w, desk.AddIdentifier, attachedAdds(desk, w.Provider("google").Account(personal)),
		connect.CodeFailedPrecondition, refusal.AttachedNotByCode)
	evan.attaches(personal)
	w.Pass(time.Minute)
	home := evan.Device("Home")
	Equal(t, "what a personal address opens", home.SignIn(evan.Code(personal)).GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	home.Enter(acme)

	attachedStaysTheirs(acme, evan, number, personal)

	// Signed in by the number alone, he sees nothing of the account's own page, and adds no other way in. At Acme he is
	// asked for Acme's way first.
	w.Pass(time.Minute)
	phone.Renew()
	Refused(w, phone.ListIdentifiers, &pb.ListIdentifiersRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)
	inside, more := phone.Enter(acme), attachedAdds(phone, evan.Code(spare))
	Asks(t, attackedNeedsMore(w, inside.AddIdentifier, more).Steps(), pb.Way_WAY_PASSWORD)
	Asks(t, attackedNeedsMore(w, inside.ChangePassword, &pb.ChangePasswordRequest{
		CurrentPassword: attackedSecret, NewPassword: "The first tram leaves at five! 7",
	}).Steps(), pb.Way_WAY_PASSWORD)

	// A colleague's account cannot have the number as well, and nothing offers to join the two. Once Acme's admin took it
	// off, the proof that was refused serves. It goes with the colleague's account.
	lena := attachedMade(acme, "lena")
	lena.NowReads(attachedNumber)
	w.Pass(time.Minute)
	lena.provesWork()
	theirs := attachedAdds(lena.desk, lena.Code(attachedNumber))
	elsewhere := Refused(w, lena.desk.AddIdentifier, theirs, connect.CodeAlreadyExists, refusal.AttachedElsewhere)
	if elsewhere.Detail != nil {
		t.Errorf("a number of a colleague's was refused with something to go on by: %s", inWords(elsewhere.Detail))
	}
	Do(w, acme.Admin().RemoveAttachedLogin, &pb.RemoveAttachedLoginRequest{
		TenantId: acme.ID, UserId: evan.ID, AttachedLoginId: number.GetId(),
	})
	phone.Over("attached_removed")
	Equal(t, "whether the number is attached to her account", Do(w, lena.desk.AddIdentifier, theirs).GetIdentifier().GetAttached(), true)
	Equal(t, "how many logins are attached to her account", attachedKept(lena), 1)
	Do(w, acme.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: lena.ID})
	w.Settle()
	Equal(t, "how many are attached once Acme ended her account", attachedKept(lena), 0)

	// The product allows two numbers on an account, and texts one country.
	evan.attaches(spare)
	evan.attaches(second)
	evan.provesWork()
	Refused(w, desk.AddIdentifier, attachedAdds(desk, evan.Code(third)), connect.CodeFailedPrecondition, refusal.AttachedTooMany)
	desk.CannotBegin(Typed{Name: "+447700900123"}, pb.ProofUse_PROOF_USE_ONE_CALL,
		connect.CodeFailedPrecondition, refusal.PhoneCountryNotAllowed)

	attachedGoesQuiet(acme, evan, spare, second, personal)

	// A reset takes off whatever was attached, and ends every session of the account.
	w.Pass(time.Minute)
	fresh := evan.Device("Newest phone")
	fresh.SignIn(evan.Code(spare))
	Do(w, acme.Admin().ResetManagedAccount, &pb.ResetManagedAccountRequest{
		TenantId: acme.ID, UserId: evan.ID, DeliveryAddress: "bob@acme.example",
	})
	fresh.Over("account_reset")
	Equal(t, "how many logins are attached after a reset", attachedKept(evan), 0)
}

// attachedKept is how many logins the service keeps that are attached to an account.
func attachedKept(a *attachedAccount) int {
	a.w.T.Helper()
	return a.w.Database.Kept("attached_logins", "user_id = '"+a.ID+"'")
}

// attachedStaysTheirs tries what somebody does with an account of their own. What is attached to an account that a
// company made is no way of the holder's own, so nothing of it is merged, moved, released or taken along, and it joins
// no other company.
func attachedStaysTheirs(acme *Company, evan *attachedAccount, number *pb.Identifier, personal string) {
	w, desk := acme.w, evan.desk
	w.T.Helper()
	const other = "evan@example.com"
	own := w.Person(other)
	home := own.SignUp()
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	w.Pass(time.Minute)

	home.Recently()
	Refused(w, home.MergeAccounts, &pb.MergeAccountsRequest{ProofId: home.Shown(evan.Code(evan.work))},
		connect.CodeFailedPrecondition, refusal.MergeHeldByTenant)
	w.Pass(time.Minute)
	evan.provesWork()
	Refused(w, desk.MergeAccounts, &pb.MergeAccountsRequest{ProofId: desk.Shown(own.Code(other))},
		connect.CodeFailedPrecondition, refusal.MergeTenantsOwn)

	Refused(w, desk.SetMembershipAddress, &pb.SetMembershipAddressRequest{TenantId: acme.ID, IdentifierId: number.GetId()},
		connect.CodeFailedPrecondition, refusal.PlaceAddressNotOwn)
	Refused(w, desk.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: number.GetId(), AskRelease: proto.Bool(true)},
		connect.CodeNotFound, refusal.IdentifierUnknown)
	Refused(w, acme.Admin().ReleaseAccount, &pb.ReleaseAccountRequest{
		TenantId: acme.ID, UserId: evan.ID, IdentifierId: number.GetId(),
	}, connect.CodeFailedPrecondition, refusal.ReleaseMadeByTenant)

	Refused(w, desk.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: beta.ID},
		connect.CodePermissionDenied, refusal.DomainJoinNotOffered)
	invited := beta.Admin().Invite(personal)
	Refused(w, desk.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{
		Token: invited.Token, ProofId: desk.Shown(evan.Code(personal)),
	}, connect.CodeFailedPrecondition, refusal.AccountOfCompany)
}

// attachedGoesQuiet lets ninety days pass, in which one number is used and the rest is not. What was not used signs in
// no more, and whoever has that number by then gets an account of their own.
func attachedGoesQuiet(acme *Company, evan *attachedAccount, used, unused, personal string) {
	w := acme.w
	w.T.Helper()
	doorsUsedFor(60*Day, acme.Founder)
	evan.Device("Phone").SignIn(evan.Code(used))
	doorsUsedFor(30*Day, acme.Founder)

	later := evan.Device("Later")
	later.SignIn(evan.password)
	for _, name := range []string{unused, personal} {
		if left := later.Has(name); left != nil {
			w.T.Errorf("%s went unused for ninety days, and is still attached: %s", name, inWords(left))
		}
	}
	if later.Has(used) == nil {
		w.T.Errorf("%s was used thirty days ago, and is not attached any more", used)
	}
	stranger := w.Person(unused)
	stranger.SignUp()
	if stranger.ID == evan.ID {
		w.T.Errorf("a code to %s opened the account it was attached to ninety days ago", unused)
	}
}

// TestOneNumberOnTwoAccountsAsksWhich signs in with a number that is somebody's own on one account and attached to
// another.
func TestOneNumberOnTwoAccountsAsksWhich(t *testing.T) {
	t.Parallel()
	const ownAddress, nobodys, alone = "evan@example.com", "+15550194821", "+15550104822"
	const mark = "https://marks.example.com/acme.png"
	const signIn = pb.ProofUse_PROOF_USE_SIGN_IN
	w := New(t, append(attackedMayMakeAccounts(), Set("look.logo_hosts", []string{"marks.example.com"}))...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	Do(w, acme.Admin().SetTenantLook, &pb.SetTenantLookRequest{TenantId: acme.ID, Look: &pb.TenantLook{LogoUrl: mark}})
	acme.Admin().SetRule(attachedKinds(true, false))
	own := w.Person(ownAddress)
	home := own.SignUp()
	attachedOwnNumber(home, attachedNumber)
	evan := attachedMade(acme, "evan")
	evan.NowReads(attachedNumber)
	evan.attaches(attachedNumber)
	w.Pass(time.Minute)

	// Before the code is typed, the page is told no more than of a number nobody has. A wrong code is refused as there, and
	// says nothing of two accounts.
	phone := evan.Device("Phone")
	asked, nobody := phone.Begin(evan.Code(attachedNumber), signIn), phone.Begin(w.Person(nobodys).Code(nobodys), signIn)
	Same(t, "a code to a number on two accounts, and to one on none",
		attachedAsked(asked, attachedNumber), attachedAsked(nobody, nobodys))
	wrong := attackedAlike(w, "a wrong code to a number on two accounts", phone.FinishProof,
		attachedWrong(asked, attachedNumber), attachedWrong(nobody, nobodys))
	Equal(t, "why a wrong code is refused", wrong.Reason, refusal.CodeWrong)
	if wrong.Detail != nil {
		t.Errorf("a wrong code was refused with more than a sentence: %s", inWords(wrong.Detail))
	}

	// The right code shows both, his own first, and opens neither. Acme's has its name and mark. No address and no number
	// of either is there.
	evan.provesWork()
	home.Renew()
	me := Do(w, home.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser()
	made := Do(w, evan.desk.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser()
	answer := asked.Finish()
	Equal(t, "the accounts to choose from", answer.GetPick().GetAccounts(), []*pb.AccountChoice{
		{UserId: own.ID, Name: me.GetName(), PictureUrl: me.GetAvatarUrl()},
		{
			UserId: evan.ID, Name: made.GetName(), PictureUrl: made.GetAvatarUrl(),
			TenantId: acme.ID, TenantName: "Acme", LogoUrl: mark,
		},
	})
	attackedLearns(w, "the choice between two accounts", inWords(answer), "@", attachedNumber[1:])

	// An account that was not offered is refused as one that does not exist, and the choice is still there.
	alice := w.Person("alice@example.com")
	alice.SignUp()
	picking := func(userID string) *pb.FinishProofRequest {
		return &pb.FinishProofRequest{ProofId: asked.Asked.GetProofId(), PickUserId: userID}
	}
	unlisted := attackedAlike(w, "choosing an account that was not offered", phone.FinishProof,
		picking(alice.ID), picking(identity.NewID()))
	Equal(t, "the code of such a refusal", unlisted.Code, connect.CodePermissionDenied)
	Equal(t, "why it is refused", unlisted.Reason, refusal.ProofAccountNotListed)

	// He chooses Acme's. The proof is used up with that, and does not open his own. Another code does.
	attachedOpened(phone, asked.Finish(As(evan.Person)))
	phone.Enter(acme)
	_, used := asked.Try(As(own))
	if used == nil || used.Code != connect.CodeUnauthenticated || used.Reason != refusal.ProofUsed {
		t.Errorf("one code opened an account, and choosing the other one after it must be refused as used, and was: %+v", used)
	}
	w.Pass(time.Minute)
	mine := own.Device("Phone")
	Equal(t, "what the number opens of his own account", mine.SignIn(own.Code(attachedNumber)).GetOpens(),
		pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	mine.Works()

	// Neither account, nor anybody at Acme, has a word of the other.
	attackedNeverReads(acme, own.ID, ownAddress, attachedNumber[2:])
	home.Renew()
	attackedLearns(w, "what his own account shows", attachedShows(home), acme.ID, evan.ID, evan.work)
	evan.provesWork()
	attackedLearns(w, "what the account at Acme shows", attachedShows(evan.desk), own.ID, ownAddress)

	// A number that only the account at Acme has opens it without a question.
	evan.NowReads(alone)
	evan.attaches(alone)
	w.Pass(time.Minute)
	other := evan.Device("Other phone")
	attachedOpened(other, other.Begin(evan.Code(alone), signIn).Finish())
	other.Enter(acme)

	attachedOnThree(acme, own, evan)
}

// attachedOnThree adds an account at a second company that has the same number, and goes on with all three.
func attachedOnThree(acme *Company, own *Person, evan *attachedAccount) {
	const personal = "evan@example.org"
	w := acme.w
	w.T.Helper()

	// The three come in one order: his own, then the companies' by their names.
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	beta.Admin().SetRule(attachedKinds(true, false))
	there := attachedMade(beta, "evan")
	there.NowReads(attachedNumber)
	there.attaches(attachedNumber)
	w.Pass(time.Minute)
	_, ids := attachedChoice(evan.Device("Third phone"), attachedNumber)
	Equal(w.T, "the accounts of a number on three", ids, []string{own.ID, evan.ID, there.ID})

	// Acme's door asks for a code to a phone. A session that is open already says whose number is meant, so nobody is asked.
	acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSKEY, pb.Way_WAY_PHONE_CODE)))
	w.Pass(time.Minute)
	evan.provesWork()
	Asks(w.T, evan.desk.CannotEnter(acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PHONE_CODE)
	evan.desk.Prove(evan.Code(attachedNumber))
	evan.desk.Enter(acme)

	// An app that signs in the older way cannot ask which. An address that is attached at two companies opens neither
	// there, and the sentence leads to the page. Where one of the accounts is somebody's own, it opens that one.
	for _, one := range []struct {
		at  *Company
		who *attachedAccount
	}{{acme, evan}, {beta, there}} {
		one.at.Admin().SetRule(Members(Ways()), attachedKinds(true, true))
		one.who.NowReads(personal)
		one.who.attaches(personal)
	}
	w.Pass(time.Minute)
	old := w.Person(personal, own.Names[0]).Device("Old app")
	Do(w, old.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: personal})
	refused := Refused(w, old.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{
		Email: personal, Code: signInLetter(w, personal).Code(w),
	}, connect.CodeFailedPrecondition, refusal.ProofAccountNotListed)
	if !strings.Contains(refused.Says, "sign-in page") {
		w.T.Errorf("an older app was refused, and the sentence does not say where to go on: %q", refused.Says)
	}
	evan.NowReads(own.Names[0])
	evan.attaches(own.Names[0])
	w.Pass(time.Minute)
	Do(w, old.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: own.Names[0]})
	in := Do(w, old.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{
		Email: own.Names[0], Code: signInLetter(w, own.Names[0]).Code(w),
	})
	Equal(w.T, "the account an older app opens", in.GetUser().GetId(), own.ID)
	w.secret("an access token", in.GetAccessToken())
	w.secret("a refresh token", in.GetRefreshToken())

	// Beta turns phones off, and two are left to choose from. Once Acme does too, only his own is, and nobody asks.
	beta.Admin().SetRule(attachedKinds(false, true))
	w.Pass(time.Minute)
	_, ids = attachedChoice(evan.Device("Fourth phone"), attachedNumber)
	Equal(w.T, "the accounts of the number without Beta's", ids, []string{own.ID, evan.ID})
	acme.Admin().SetRule(attachedKinds(false, true))
	w.Pass(time.Minute)
	last := own.Device("Last phone")
	attachedOpened(last, last.Begin(own.Code(attachedNumber), pb.ProofUse_PROOF_USE_SIGN_IN).Finish())
	last.Works()
}

// TestAnAdminTakesALostPhoneOff removes a number from an account the company made.
func TestAnAdminTakesALostPhoneOff(t *testing.T) {
	t.Parallel()
	const ownAddress = "evan@example.com"
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	acme.Admin().SetRule(attachedKinds(true, false))
	own := w.Person(ownAddress)
	home := own.SignUp()
	attachedOwnNumber(home, attachedNumber)
	evan := attachedMade(acme, "evan")
	evan.NowReads(attachedNumber)
	number := evan.attaches(attachedNumber)
	at := w.Clock.Now()

	// The number alone opened the lost phone. The tablet was opened by it too, and the password was proved there since.
	// His own account is signed in by the same number.
	w.Pass(time.Minute)
	lost := evan.Device("Lost phone")
	lost.SignIn(evan.Code(attachedNumber))
	w.Pass(time.Minute)
	tablet := evan.Device("Tablet")
	tablet.SignIn(evan.Code(attachedNumber))
	tablet.Prove(evan.password)
	w.Pass(time.Minute)
	mine := own.Device("Phone")
	mine.SignIn(own.Code(attachedNumber))

	// Bob reads which number it is by its last digits, and since when it is there. No answer to him has more of it, nor a
	// word of the account that is Evan's own.
	Equal(t, "what Acme sees attached to Evan's address", acme.Admin().Sees(evan.work).GetAttached(), []*pb.AttachedLogin{{
		Id: number.GetId(), Kind: pb.IdentifierKind_IDENTIFIER_KIND_PHONE, Shown: "•••• 4821", AddedAt: timestamppb.New(at),
	}})
	attackedNeverReads(acme, attachedNumber[2:], own.ID, ownAddress)

	// Whoever has the phone signs in once more in its browser. They typed one code and did not choose yet, and have the
	// next one on the screen, when Bob takes the number off. What the number alone opened is over. The desk and the tablet
	// go on.
	w.Pass(time.Minute)
	browser := evan.Device("Lost phone's browser")
	choosing, ids := attachedChoice(browser, attachedNumber)
	Equal(t, "the accounts to choose from before the number is taken off", ids, []string{own.ID, evan.ID})
	w.Pass(time.Minute)
	begun := browser.Begin(evan.Code(attachedNumber), pb.ProofUse_PROOF_USE_SIGN_IN)
	before := len(w.Post.To(evan.work))
	off := &pb.RemoveAttachedLoginRequest{TenantId: acme.ID, UserId: evan.ID, AttachedLoginId: number.GetId()}
	Do(w, acme.Admin().RemoveAttachedLogin, off)
	lost.Over("attached_removed")
	evan.desk.Works()
	evan.desk.Enter(acme)
	tablet.Enter(acme)

	// Neither of the two codes opens Acme's account any more. The second one opens what is left, which is his own.
	_, refused := choosing.Try(As(evan.Person))
	if refused == nil || refused.Code != connect.CodePermissionDenied || refused.Reason != refusal.ProofAccountNotListed {
		t.Errorf("a number was taken off before its account was chosen, and choosing it must be refused, and was: %+v", refused)
	}
	Equal(t, "the account that a code opens which was sent before", begun.Finish().GetSignedIn().GetUser().GetId(), own.ID)

	// Evan is told once, and Acme's list has it once, however often Bob sends the same request.
	Do(w, acme.Admin().RemoveAttachedLogin, off)
	Equal(t, "the letters that came of taking the number off", doorsKinds(w.Post.To(evan.work)[before:]), []string{"way_removed"})
	Equal(t, "how many lines Acme's list has of it", len(doorsAudit(acme.Admin(), "attached_removed")), 1)
	line := acme.Admin().Audited("attached_removed", evan.Person, nil)
	Equal(t, "who took it off", line.GetActorUserId(), acme.Founder.Person.ID)
	Equal(t, "whose account it was on", line.GetTargetUserId(), evan.ID)

	// His own account has the number as before, and his own phone goes on.
	home.Renew()
	if held := home.Has(attachedNumber); held == nil || held.GetAttached() {
		t.Errorf("the number on Evan's own account must be as it was, and is %s", inWords(held))
	}
	mine.Works()

	attachedChosenMeanwhile(acme, own, evan)
	attachedTakenOffByHimself(acme, evan)
	attachedNotForThem(acme)
}

// attachedChosenMeanwhile has somebody choose the company's account at the very moment its admin takes the number off.
// Whichever comes first, no session of that number is left.
func attachedChosenMeanwhile(acme *Company, own *Person, evan *attachedAccount) {
	w := acme.w
	w.T.Helper()
	number := evan.attaches(attachedNumber)
	w.Pass(time.Minute)
	racing := evan.Device("Racing phone")
	choosing, ids := attachedChoice(racing, attachedNumber)
	Equal(w.T, "the accounts of a number that was attached again", ids, []string{own.ID, evan.ID})
	admin := acme.Admin()

	var answer *pb.FinishProofResponse
	refused := AtOnce(w, 2, func(i int) *Refusal {
		var no *Refusal
		if i == 0 {
			answer, no = choosing.Try(As(evan.Person))
		} else {
			_, no = Try(w, admin.RemoveAttachedLogin, &pb.RemoveAttachedLoginRequest{
				TenantId: acme.ID, UserId: evan.ID, AttachedLoginId: number.GetId(),
			})
		}
		return no
	})
	if refused[1] != nil {
		w.T.Errorf("taking a number off was refused while somebody signed in by it: %+v", refused[1])
	}
	switch no := refused[0]; {
	case no == nil:
		attachedOpened(racing, answer)
		racing.Over("attached_removed")
	case no.Reason != refusal.ProofAccountNotListed && no.Reason != refusal.AttachedOpensNoMore:
		w.T.Errorf("choosing an account while its number was taken off was refused for another reason: %+v", no)
	}
	evan.desk.Renew()
	if left := evan.desk.Has(attachedNumber); left != nil {
		w.T.Errorf("a number was taken off while somebody signed in by it, and is still attached: %s", inWords(left))
	}
}

// attachedTakenOffByHimself has the holder take the number off, without an admin. The number of a colleague is not his
// to take: he is told nothing of it, and it stays.
func attachedTakenOffByHimself(acme *Company, evan *attachedAccount) {
	const others = "+15550104825"
	w := acme.w
	w.T.Helper()
	lena := attachedMade(acme, "lena")
	lena.NowReads(others)
	theirs := lena.attaches(others)

	number := evan.attaches(attachedNumber)
	w.Pass(time.Minute)
	phone := evan.Device("Another phone")
	phone.SignIn(evan.Code(attachedNumber))
	evan.provesWork()
	his, hers := len(w.Post.To(evan.work)), len(w.Post.To(lena.work))
	Do(w, evan.desk.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: number.GetId()})
	if left := evan.desk.Has(attachedNumber); left != nil {
		w.T.Errorf("Evan took the number off, and it is still there: %s", inWords(left))
	}
	phone.Over("attached_removed")
	Equal(w.T, "the letters that came of taking it off himself", doorsKinds(w.Post.To(evan.work)[his:]), []string{"way_removed"})
	line := acme.Admin().Audited("attached_removed", evan.Person, nil)
	Equal(w.T, "who took it off this time", line.GetActorUserId(), evan.ID)

	Do(w, evan.desk.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: theirs.GetId()})
	lena.desk.Renew()
	if lena.desk.Has(others) == nil {
		w.T.Error("somebody took a number off a colleague's account")
	}
	Equal(w.T, "how many letters came to the colleague", len(w.Post.To(lena.work))-hers, 0)
}

// attachedNotForThem has an admin try numbers that are not theirs to take off: one on an account of somebody's own, one
// at another company, and one of an owner's.
func attachedNotForThem(acme *Company) {
	const hers, elsewhere, owners = "+15550101111", "+15550104826", "+15550104827"
	w := acme.w
	w.T.Helper()
	laptop := doorsColleague(acme, "alice@example.com", "alice@acme.example")
	ownNumber := attachedOwnNumber(laptop, hers)
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	beta.Admin().SetRule(attachedKinds(true, false))
	there := attachedMade(beta, "evan")
	there.NowReads(elsewhere)
	betas := there.attaches(elsewhere)

	// Of both he is told the same: Acme made no such account.
	taking := func(who *Person, id string) *pb.RemoveAttachedLoginRequest {
		return &pb.RemoveAttachedLoginRequest{TenantId: acme.ID, UserId: who.ID, AttachedLoginId: id}
	}
	refused := attackedAlike(w, "taking a number off an account that Acme did not make", acme.Admin().RemoveAttachedLogin,
		taking(laptop.Person, ownNumber.GetId()), taking(there.Person, betas.GetId()))
	Equal(w.T, "the code of such a refusal", refused.Code, connect.CodeNotFound)
	Equal(w.T, "why it is refused", refused.Reason, refusal.AttachedAccountUnknown)
	laptop.Renew()
	there.desk.Renew()
	if laptop.Has(hers) == nil || there.desk.Has(elsewhere) == nil {
		w.T.Error("Acme's admin took a number off an account that Acme did not make")
	}

	// Bob hands Acme over to somebody whose account it made, who proved their address, as an owner must have. He is an
	// admin after that, and the number of an owner is not his to take off.
	grace := attachedMade(acme, "grace")
	grace.NowReads(owners)
	number := grace.attaches(owners)
	grace.Device("Phone").SignIn(grace.Code(grace.work))
	Do(w, acme.Admin().TransferTenantOwnership, &pb.TransferTenantOwnershipRequest{TenantId: acme.ID, UserId: grace.ID})
	Refused(w, acme.Admin().RemoveAttachedLogin, taking(grace.Person, number.GetId()),
		connect.CodePermissionDenied, refusal.NamedAboveCaller)
	if grace.desk.Has(owners) == nil {
		w.T.Error("an admin took a number off the account of an owner")
	}
}
