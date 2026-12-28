//go:build e2e

package ways

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestACompanyChangesItsRule changes how people enter, first as a try. It says whom it would keep out, is saved only
// by somebody who passes it, and is met at the next entry.
func TestACompanyChangesItsRule(t *testing.T) {
	t.Parallel()
	w := New(t, Set("ways.rule_tries_a_day", 3))

	// Bob runs Acme with Fay, and signs in with Google too. Alice and Evan are there by addresses of Acme's and have no
	// passkey, and both use those addresses at Beta as well. Carol is there by an address of her own.
	bob := w.Person("bob@acme.example")
	acme := w.Company("Acme", bob, "acme.example")
	google := w.Provider("google").Account("bob@mail.example")
	acme.Founder.Add(google)
	beta := w.Company("Beta", w.Person("dana@beta.example"))
	fays := doorsColleague(acme, "fay@example.com", "fay@acme.example")
	fays.MakePasskey("Laptop")
	doorsGivesRole(acme.Admin(), fays.Person, identity.RoleAdmin)
	laptop := doorsColleague(acme, "alice@example.com", "alice@acme.example")
	doorsJoins(beta.Admin(), laptop, "alice@acme.example", doorsAsGuest)
	evans := doorsColleague(acme, "evan@example.com", "evan@acme.example")
	doorsJoins(beta.Admin(), evans, "evan@acme.example")
	carols := w.Person("carol@example.com").SignUp()
	doorsJoins(acme.Admin(), carols, "carol@example.com")

	// He tries a rule that takes Acme's own addresses alone, by two steps that are no older than twelve hours. The
	// answer counts whom it would keep out, and says that addresses of Acme's are used at other companies: how many, and
	// neither whose nor where.
	strict := Members(Ways(pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PASSKEY), TwoSteps, doorsOwnAddresses, AskedAgainAfter(12*time.Hour))
	three := &pb.SetTenantRuleResponse{MembersWithoutAWay: 3, AddressesUsedElsewhere: 2}
	tried := acme.Admin().TryRule(strict)
	Equal(t, "whom the rule would keep out", doorsCounts(tried), three)
	for _, foreign := range []string{beta.ID, beta.Name, "alice@", "evan@", "carol@"} {
		if strings.Contains(inWords(tried), foreign) {
			t.Errorf("the answer to a try tells %q: %s", foreign, inWords(tried))
		}
	}

	// It was only tried: Alice comes in as before.
	laptop.Enter(acme)

	// In his browser he signed in with Google. A change of the rule asks for his passkey first, and a rule he does not
	// pass himself for the step that would do.
	browser := bob.Device("Browser")
	browser.SignIn(google)
	inBrowser := browser.Enter(acme)
	Asks(t, inBrowser.CannotSetRule(refusal.MoreProofNeeded, strict).Steps(), pb.Way_WAY_PASSKEY)
	browser.Recently()
	shutOut := inBrowser.CannotSetRule(refusal.RuleCallerShutOut, Members(Ways(pb.Way_WAY_EMAIL_CODE), doorsOwnAddresses))
	Equal(t, "what he is asked for before he may save a rule of codes alone", shutOut.Steps(), []*pb.ProofStep{{AnyOf: []*pb.WayOption{{
		Way: pb.Way_WAY_EMAIL_CODE, IdentifierId: browser.Has("bob@acme.example").GetId(), Shown: "b•••@acme.example",
	}}}})
	browser.Prove(bob.Code("bob@acme.example"))
	before := laptop.Enter(acme)
	saved := inBrowser.SetRule(strict)
	savedAt := w.Clock.Now()
	Equal(t, "whom the rule keeps out once it is saved", doorsCounts(saved), three)

	// Whoever was kept out is told so by mail, and whoever runs Acme is told that the rule changed and by whom.
	for address, kinds := range map[string]map[string]int{
		"alice@acme.example": {"door_closed": 1, "rule_changed": 0},
		"evan@acme.example":  {"door_closed": 1, "rule_changed": 0},
		"carol@example.com":  {"door_closed": 1, "rule_changed": 0},
		"bob@acme.example":   {"door_closed": 0, "rule_changed": 1},
		"fay@acme.example":   {"door_closed": 0, "rule_changed": 1},
		"dana@beta.example":  {"door_closed": 0, "rule_changed": 0, "guests_paused": 0},
	} {
		for kind, count := range kinds {
			letters := doorsLetters(w, address, kind)
			Equal(t, "letters of the kind "+kind+" to "+address, len(letters), count)
			for _, letter := range letters {
				if kind == "rule_changed" && !strings.Contains(letter.Text, "bob@acme.example") {
					t.Errorf("the letter to %s does not say who changed the rule: %s", address, letter.Text)
				}
			}
		}
	}
	changed := w.Events.Heard("rule.changed")
	if len(changed) != 1 {
		t.Fatalf("the product heard %d times that a rule changed, and must hear it once", len(changed))
	}
	Equal(t, "the company whose rule changed", changed[0].TenantID, acme.ID)
	Equal(t, "who changed it", changed[0].UserID, bob.ID)
	Equal(t, "companies that lost somebody by it", len(w.Events.Heard("rule.shuts_out")), 0)

	// Nobody is thrown out: Alice's visit goes on until its token ends. Then she is asked for what is missing, and so is
	// Evan. Carol could prove nothing that would do.
	Equal(t, "whether a visit of before goes on", w.Product.WouldServe(before.Access, acme.ID), true)
	w.Pass(5 * time.Minute)
	Equal(t, "whether it goes on once its token ended", w.Product.WouldServe(before.Access, acme.ID), false)
	aPasskey := []*pb.ProofStep{{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_PASSKEY, Add: true}}}}
	Equal(t, "what Acme asks Alice for", laptop.CannotEnter(acme, refusal.EntryMoreProof).Steps(), aPasskey)
	Equal(t, "what Acme asks Evan for", evans.CannotEnter(acme, refusal.EntryMoreProof).Steps(), aPasskey)
	carols.CannotEnter(acme, refusal.EntryAddressGone)

	// Her own space and Beta are open as before, and so is Acme once she has a passkey.
	laptop.Works()
	laptop.Enter(beta)
	laptop.Recently()
	laptop.Prove(laptop.MakePasskey("Laptop"))
	laptop.Enter(acme)

	// Bob and Fay change the rule at the same moment, each from the same version. One is saved. The other is refused,
	// reads the newer rule, and changes that.
	admins := []*Visit{acme.Admin(), doorsAt(fays, acme)}
	changes := []Change{Guests(AskedAgainAfter(Day)), func(r *pb.TenantRule) { r.GuestsEndAfterDays = 90 }}
	read := admins[0].rule()
	sent := make([]*pb.SetTenantRuleRequest, len(admins))
	for i, admin := range admins {
		sent[i] = admin.changing(read, changes[i:i+1])
	}
	refusals := AtOnce(w, len(admins), func(i int) *Refusal {
		_, refused := Try(w, admins[i].SetTenantRule, sent[i])
		return refused
	})
	lost := slices.IndexFunc(refusals, func(refused *Refusal) bool { return refused != nil })
	if lost < 0 || refusals[1-lost] != nil {
		t.Fatalf("of two changes to one version exactly one must be saved: %v", refusals)
	}
	Equal(t, "the code the later change is refused with", refusals[lost].Code, connect.CodeAborted)
	Equal(t, "why the later change is refused", refusals[lost].Reason, refusal.RuleStale)
	newer := admins[lost].rule()
	Equal(t, "the rule after two changes at the same moment", asSaved(newer), asSaved(sent[1-lost].GetRule()))
	Equal(t, "its version", newer.GetVersion(), read.GetVersion()+1)
	admins[lost].SetRule(changes[lost])

	// A rule by a way that nobody but Bob has is not saved where he asked for that, and says how many it would keep out.
	// Sent again without the question it is saved, with the same count.
	acme.Founder.Renew()
	app := acme.Founder.MakeAuthenticator()
	w.Pass(time.Minute)
	acme.Founder.Prove(bob.Code("bob@acme.example"))
	acme.Founder.Prove(app)
	admin := acme.Admin()
	withApp := Members(Ways(pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_AUTHENTICATOR))
	four := &pb.SetTenantRuleResponse{MembersWithoutAWay: 4, AddressesUsedElsewhere: 2}
	now := admin.rule()
	asking := admin.changing(now, []Change{withApp})
	asking.UnlessShutOut = true
	answered := Do(w, admin.SetTenantRule, asking)
	Equal(t, "that a rule which keeps somebody out is not saved", answered.GetSaved(), false)
	Equal(t, "whom it would keep out", doorsCounts(answered), four)
	Equal(t, "Acme's rule after it", admin.rule(), now)
	Equal(t, "whom it keeps out once it is saved on purpose", doorsCounts(admin.SetRule(withApp)), four)
	admin.SetRule(strict)

	// He asked twice today what a change would do, as an answer that saved nothing is a try too. The product allows three
	// in a day. A change that is saved is no try, and the next day he may ask again.
	oneStep := Members(func(d *pb.DoorRule) { d.TwoSteps = false })
	admin.TryRule(oneStep)
	oneMore := admin.changing(admin.rule(), []Change{oneStep})
	oneMore.TryOnly = true
	Refused(w, admin.SetTenantRule, oneMore, connect.CodeResourceExhausted, refusal.RuleTriedTooOften)
	admin.SetRule(Guests(AskedAgainAfter(2 * Day)))
	w.Pass(Day + time.Minute)
	admin = acme.Admin()
	admin.TryRule(oneStep)

	// No company allows what its product does not.
	admin.CannotSetRule(refusal.RuleInvalid, func(r *pb.TenantRule) { r.PasswordMinLength = 1 })

	// Acme lets its addresses be used nowhere else. Beta hears that this pauses two of its people, and neither whom nor
	// which company it was.
	admin.SetRule(func(r *pb.TenantRule) { r.GuestsElsewhere = pb.GuestsElsewhere_GUESTS_ELSEWHERE_NOWHERE })
	shuts := w.Events.Heard("rule.shuts_out")
	if len(shuts) != 1 {
		t.Fatalf("the product heard %d times that a rule pauses people elsewhere, and must hear it once", len(shuts))
	}
	Equal(t, "the company whose people are paused", shuts[0].TenantID, beta.ID)
	Equal(t, "how many of its people are paused", shuts[0].Count, 2)
	Equal(t, "who they are", shuts[0].UserID+shuts[0].Address, "")
	paused := doorsLetters(w, "dana@beta.example", "guests_paused")
	if len(paused) != 1 {
		t.Fatalf("Beta's owner got %d letters that people are paused, and must get one", len(paused))
	}
	for _, foreign := range []string{"Acme", "acme.example", "alice@", "evan@"} {
		if strings.Contains(paused[0].Subject+paused[0].Text+paused[0].HTML, foreign) {
			t.Errorf("the letter to Beta tells %q: %s", foreign, paused[0].Text)
		}
	}
	laptop.CannotEnter(beta, refusal.EntryAddressGone)
	Equal(t, "why her place at Beta is paused", laptop.Opens()[beta.ID].GetPausedReason(), identity.PausedNotTaken)

	// Fay keeps the care of people alone, and changes no rule any more.
	doorsGivesRole(admin, fays.Person, identity.RoleAdmin, identity.DutyPeople)
	doorsAt(fays, acme).CannotSetRule(refusal.CallerTenantDuty, oneStep)

	// The audit list has every change and every try, and whose it was. What was refused is neither.
	saves, tries := doorsAudit(admin, "rule_changed"), doorsAudit(admin, "rule_tried")
	Equal(t, "changes of the rule in the list", len(saves), 7)
	Equal(t, "how many of them were Fay's", len(doorsOf(fays.Person, saves)), 1)
	Equal(t, "how many of them were Bob's", len(doorsOf(bob, saves)), 6)
	Equal(t, "tries in the list", len(tries), 4)
	Equal(t, "how many of them were Bob's", len(doorsOf(bob, tries)), 4)
	for _, line := range slices.Concat(saves, tries) {
		by := "bob@acme.example"
		if line.GetActorUserId() == fays.Person.ID {
			by = "fay@acme.example"
		}
		Equal(t, "the address of who changed or tried a rule", line.GetActorAddress(), by)
	}
	first := saves[len(saves)-1]
	Equal(t, "when the rule was first changed", first.GetAt().AsTime(), savedAt)
	Equal(t, "from where it was first changed", first.GetIpAddress(), browser.Network)
}

// TestACompanyOpensOnlyToItsNetworks names the networks a company opens to. From anywhere else it is listed and
// closed.
func TestACompanyOpensOnlyToItsNetworks(t *testing.T) {
	t.Parallel()
	w := New(t)

	// Dana sits in Beta's office. Alice, a member, and Evan, a guest, are at home, and Alice is at Acme too.
	const office = "203.0.113.10"
	dana := w.Person("dana@beta.example")
	beta := w.Company("Beta", dana)
	beta.Founder.Network = office
	acme := w.Company("Acme", w.Person("bob@acme.example"))
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()
	home := laptop.Network
	doorsJoins(beta.Admin(), laptop, "alice@example.com")
	doorsJoins(acme.Admin(), laptop, "alice@example.com")
	evans := w.Person("evan@example.com").SignUp()
	doorsJoins(beta.Admin(), evans, "evan@example.com", doorsAsGuest)

	// She opens Beta to the office alone. Her phone is on another network, where that would shut her out: it is not
	// saved, and nothing is asked of her, as no proof would change it.
	networks := From("203.0.113.0/24", "2001:db8:1::/48")
	onlyOffice := []Change{Members(networks), Guests(networks)}
	phone := dana.Device("Phone")
	phone.SignIn(dana.Code("dana@beta.example"))
	shutOut := doorsAt(phone, beta).CannotSetRule(refusal.RuleCallerShutOut, onlyOffice...)
	Equal(t, "what she could prove to save it from outside", shutOut.Steps(), []*pb.ProofStep(nil))
	if !strings.Contains(shutOut.Says, "network") {
		t.Errorf("she is not told that it is her network: %q", shutOut.Says)
	}

	// What is no network is refused, and so is every address there is. From the office the rule is saved, and it leaves
	// nobody without a way in: where somebody sits is no way.
	inOffice := beta.Admin()
	for _, wrong := range []string{"the office", "203.0.113.0/33", "0.0.0.0/0", "::/0"} {
		inOffice.CannotSetRule(refusal.RuleInvalid, Members(From(wrong)))
	}
	Equal(t, "whom the office alone keeps out", doorsCounts(inOffice.SetRule(onlyOffice...)), &pb.SetTenantRuleResponse{})

	// At home Beta is on Alice's list and closed, to her as to a guest. No proof is asked for, and none helps.
	closed := laptop.CannotEnter(beta, refusal.EntryNetwork)
	Equal(t, "what Beta asks for at home", closed.Steps(), []*pb.ProofStep(nil))
	evans.CannotEnter(beta, refusal.EntryNetwork)
	laptop.Recently()
	laptop.Prove(laptop.MakePasskey("Laptop"))
	laptop.CannotEnter(beta, refusal.EntryNetwork)
	proved := laptop.Begin(alice.Code("alice@example.com"), pb.ProofUse_PROOF_USE_SESSION, At(beta)).Finish().GetProved()
	Equal(t, "the company that a proof made for Beta opens at home", proved.GetTenantId(), "")
	w.gaveOut(proved.GetAccessToken())

	// Somebody new gets their place from home, and no token for it.
	carols := w.Person("carol@example.com").SignUp()
	invitation := beta.Admin().Invite("carol@example.com")
	page := Do(w, carols.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: invitation.Token})
	w.Pass(time.Minute)
	carols.Renew()
	accepted := Do(w, carols.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{
		Token: invitation.Token, ProofId: carols.Shown(carols.Person.Code("carol@example.com")),
	})
	Equal(t, "the company somebody has a place in", accepted.GetMembership().GetTenantId(), beta.ID)
	Equal(t, "the token somebody gets who accepts at home", accepted.GetAccessToken(), "")
	carols.CannotEnter(beta, refusal.EntryNetwork)

	// Nobody outside is told which networks would do.
	for what, said := range map[string]string{
		"the refusal":                   closed.Says + inWords(closed.Detail),
		"her list of companies":         inWords(doorsCompanies(laptop)),
		"the answer to a proof":         inWords(proved),
		"the page of an invitation":     inWords(page),
		"the answer to who accepted it": inWords(accepted),
	} {
		for _, network := range []string{"203.0.113", "2001:db8:1"} {
			if strings.Contains(said, network) {
				t.Errorf("%s tells which network would do: %s", what, said)
			}
		}
	}

	// Her own space and Acme do not ask where she is.
	laptop.Works()
	laptop.Enter(acme)

	// In the office Beta opens, on either network. Next door it does not.
	evans.Network = "203.0.113.77"
	evans.Enter(beta)
	for _, nextDoor := range []string{"203.0.114.10", "2001:db8:2::10"} {
		evans.Network = nextDoor
		evans.CannotEnter(beta, refusal.EntryNetwork)
	}
	laptop.Network = "2001:db8:1::10"
	inBeta := laptop.Enter(beta)

	// She takes the visit home. Its token ends when it ends and is not renewed there, and being refused costs her
	// nothing else.
	laptop.Network = home
	Equal(t, "whether her visit goes on at home", w.Product.WouldServe(inBeta.Access, beta.ID), true)
	laptop.CannotEnter(beta, refusal.EntryNetwork)
	laptop.Enter(acme)
	w.Pass(5 * time.Minute)
	Equal(t, "whether it goes on once its token ended", w.Product.WouldServe(inBeta.Access, beta.ID), false)

	// A header that claims the office changes nothing: the proxy in front of the service adds where the call came from,
	// and that is what counts.
	w.Pass(10 * time.Minute)
	for _, header := range []string{"X-Forwarded-For", "X-Real-Ip", "X-Client-Ip", "Forwarded"} {
		claiming := identityv1connect.NewIdentityServiceClient(
			&http.Client{Transport: doorsClaiming{laptop, header, office}}, "https://"+w.Product.Host,
		)
		Refused(w, claiming.RefreshToken, laptop.entering(beta), connect.CodePermissionDenied, refusal.EntryNetwork)
	}

	// Beta's admins read that she was refused, why, and from which network: once for as long as the app goes on asking.
	refused := doorsOf(alice, doorsAudit(beta.Admin(), "refused"))
	Equal(t, "her refusals in Beta's list", len(refused), 2)
	for _, line := range refused {
		Equal(t, "why she was refused", line.GetReason(), "network")
		Equal(t, "the network she was refused on", line.GetIpAddress(), home)
		Equal(t, "the address she was refused by", line.GetActorAddress(), "alice@example.com")
		Equal(t, "that a refusal let nobody in", line.GetSuccess(), false)
	}

	// Where no proxy is trusted, nobody can say where they are. The service goes by the connection alone, which comes from
	// this machine.
	alone := New(t, Host(func(c *identityserver.Config) { c.TrustedProxies = "" }))
	gamma := alone.Company("Gamma", alone.Person("carol@gamma.example"))
	gamma.Founder.Network = office
	gamma.Admin().CannotSetRule(refusal.RuleCallerShutOut, onlyOffice...)
	gamma.Admin().SetRule(Members(From("127.0.0.0/8")))
	gamma.Founder.Enter(gamma)
}

// TestAMemberIsSignedOutOfOneCompany ends somebody's visits to one company from the company's side. Nothing else of
// theirs is signed out.
func TestAMemberIsSignedOutOfOneCompany(t *testing.T) {
	t.Parallel()
	w := New(t)

	// Bob owns Acme. Fay is an admin with every duty, Omar has the care of its people and Gus that of its security.
	bob := w.Person("bob@acme.example")
	acme := w.Company("Acme", bob)
	fays := doorsAdmin(acme, "fay@acme.example")
	omars := doorsAdmin(acme, "omar@acme.example", identity.DutyPeople)
	guss := doorsAdmin(acme, "gus@acme.example", identity.DutySecurity)

	// Alice is a member there and at Beta. She is in Acme on a laptop and on a phone, and in Beta, each with an app open.
	beta := w.Company("Beta", w.Person("dana@beta.example"))
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, "alice@example.com")
	doorsJoins(beta.Admin(), laptop, "alice@example.com")
	w.Pass(time.Minute)
	phone := alice.Device("Phone")
	phone.SignIn(alice.Code("alice@example.com"))
	board := acme.Admin().AddApp("Board", pb.AppKind_APP_KIND_OIDC)
	ledger := beta.Admin().AddApp("Ledger", pb.AppKind_APP_KIND_OIDC)
	laptop.Enter(acme)
	phone.Enter(acme)
	laptop.Enter(beta)
	atBoard, atLedger := laptop.Open(board), laptop.Open(ledger)
	w.Pass(time.Minute)

	// Bob ends her visits. Both are counted, and his list says that he did it, to whom and when.
	admin := acme.Admin()
	ending := &pb.EndTenantVisitsRequest{TenantId: acme.ID, UserId: alice.ID}
	letters := len(w.Post.To("alice@example.com"))
	Equal(t, "visits that ended", Do(w, admin.EndTenantVisits, ending).GetVisitsEnded(), int32(2))
	admin.Audited("member_changed", alice, func(line *pb.TenantAuditEvent) {
		Equal(t, "who ended her visits", line.GetActorUserId(), bob.ID)
		Equal(t, "whose visits ended", line.GetTargetUserId(), alice.ID)
		Equal(t, "when they ended", line.GetAt().AsTime(), w.Clock.Now())
		Equal(t, "whether it was done", line.GetSuccess(), true)
	})

	// Acme asks both devices for a sign-in as if they were new, whatever they proved before. Its app ended her session and
	// was told.
	for _, d := range []*Device{laptop, phone} {
		Asks(t, d.CannotEnter(acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_EMAIL_CODE)
	}
	Equal(t, "what Acme's app was told", board.Told(), []Notice{{Session: atBoard.Session, User: atBoard.User}})
	status, _ := atBoard.Loads()
	Equal(t, "the answer of Acme's app to her", status, http.StatusFound)

	// Her own space, Beta and its app are open as before, and nobody wrote to her.
	laptop.Works()
	laptop.Enter(beta)
	Equal(t, "sign-outs that Beta's app was told of", len(ledger.Told()), 0)
	status, _ = atLedger.Loads()
	Equal(t, "the answer of Beta's app to her", status, http.StatusOK)
	Equal(t, "letters she got", len(w.Post.To("alice@example.com")), letters)

	// Done again it ends nothing, writes nothing down and is no error.
	written := len(doorsAudit(admin, "member_changed"))
	Equal(t, "visits that ended the second time", Do(w, admin.EndTenantVisits, ending).GetVisitsEnded(), int32(0))
	Equal(t, "lines in the list after the second time", len(doorsAudit(admin, "member_changed")), written)

	// A code on her laptop opens Acme there. Her phone has to prove its own.
	w.Pass(time.Minute)
	laptop.Prove(alice.Code("alice@example.com"))
	atAcme := laptop.Enter(acme)
	phone.CannotEnter(acme, refusal.EntryMoreProof)

	// Whoever has the care of security ends the visits of members, and not those of the owner or of an admin who may do
	// more. An admin without that care ends nobody's, and neither does a member, also not their own.
	atGus := doorsAt(guss, acme)
	for _, above := range []*Person{bob, fays.Person} {
		Refused(w, atGus.EndTenantVisits, &pb.EndTenantVisitsRequest{TenantId: acme.ID, UserId: above.ID},
			connect.CodePermissionDenied, refusal.NamedAboveCaller)
	}
	Refused(w, doorsAt(omars, acme).EndTenantVisits, ending, connect.CodePermissionDenied, refusal.CallerTenantDuty)
	Refused(w, atAcme.EndTenantVisits, ending, connect.CodePermissionDenied, refusal.CallerTenantRole)

	// Gus ends everybody's: his own and Alice's. The owner, and the admins who may do what he may not, stay inside.
	everybody := &pb.EndTenantVisitsRequest{TenantId: acme.ID}
	doorsAt(fays, acme)
	Equal(t, "visits that Gus ended", Do(w, atGus.EndTenantVisits, everybody).GetVisitsEnded(), int32(2))
	for _, d := range []*Device{acme.Founder, fays, omars} {
		d.Enter(acme)
	}
	for _, d := range []*Device{guss, laptop} {
		d.CannotEnter(acme, refusal.EntryMoreProof)
	}

	// The owner ends everybody's, and is asked like the others. The list has a line for each whose visit ended.
	w.Pass(time.Minute)
	admin = acme.Admin()
	before := len(doorsOf(bob, doorsAudit(admin, "member_changed")))
	Equal(t, "visits that the owner ended", Do(w, admin.EndTenantVisits, everybody).GetVisitsEnded(), int32(3))
	for _, d := range []*Device{acme.Founder, fays, omars, guss, laptop, phone} {
		d.CannotEnter(acme, refusal.EntryMoreProof)
	}
	w.Pass(time.Minute)
	key, has := newestKey[*Passkey](bob)
	if !has {
		t.Fatal("whoever made a company has no passkey")
	}
	acme.Founder.Prove(key)
	admin = acme.Founder.Enter(acme)
	Equal(t, "lines of what the owner did", len(doorsOf(bob, doorsAudit(admin, "member_changed"))), before+3)

	// Alice comes back on both devices, and both renew their visit at the moment Bob ends them. Whichever comes first, no
	// visit goes on past it.
	devices := []*Device{laptop, phone}
	for _, d := range devices {
		d.Prove(alice.Code("alice@example.com"))
		d.Enter(acme)
		w.Pass(time.Minute)
	}
	type renewal struct {
		opened  *pb.RefreshTokenResponse
		refused *Refusal
	}
	renewals := AtOnce(w, len(devices)+1, func(i int) renewal {
		if i == len(devices) {
			_, refused := Try(w, admin.EndTenantVisits, ending)
			return renewal{refused: refused}
		}
		opened, refused := Try(w, devices[i].RefreshToken, devices[i].entering(acme))
		return renewal{opened: opened, refused: refused}
	})
	if refused := renewals[len(devices)].refused; refused != nil {
		t.Fatalf("Bob ended her visits while she renewed them, and was refused: %s (%s)", refused.Says, refused.Reason)
	}
	for i, d := range devices {
		if refused := renewals[i].refused; refused != nil {
			Equal(t, "why a visit that had just ended was not renewed", refused.Reason, refusal.EntryMoreProof)
		} else {
			w.gaveOut(renewals[i].opened.GetAccessToken())
			d.holds(d.Access, renewals[i].opened.GetRefreshToken())
		}
		d.CannotEnter(acme, refusal.EntryMoreProof)
	}
}

// TestAnAdminReadsWhoCameIn reads one company's own list: every entry, every refusal with its reason, and every
// change to its settings.
func TestAnAdminReadsWhoCameIn(t *testing.T) {
	t.Parallel()
	w := New(t, Set("ways.times.audit_kept_days", 30))

	// Bob owns Acme, where Alice and Evan are by addresses of Acme's, Gina is a guest, and Omar has the care of people.
	// Dana owns Beta, where Alice is by an address of her own. Both companies ask their members for a passkey, and only
	// Alice has one.
	bob := w.Person("bob@acme.example")
	acme := w.Company("Acme", bob, "acme.example")
	laptop := doorsColleague(acme, "alice@example.com", "alice@acme.example")
	alice := laptop.Person
	laptop.MakePasskey("Laptop")
	evan := doorsColleague(acme, "evan@example.com", "evan@acme.example").Person
	ginas := w.Person("gina@example.com").SignUp()
	doorsJoins(acme.Admin(), ginas, "gina@example.com", doorsAsGuest)
	omars := doorsAdmin(acme, "omar@example.com", identity.DutyPeople)
	beta := w.Company("Beta", w.Person("dana@beta.example"))
	doorsJoins(beta.Admin(), laptop, "alice@example.com")
	for _, company := range []*Company{acme, beta} {
		company.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSKEY)))
	}

	// At 23:10 Evan signs in on his tablet with a code, and Acme asks him for a passkey. Seconds later Alice signs in
	// with a code on another computer, and neither company lets her in.
	day := w.Clock.Now().Truncate(Day)
	late := day.Add(23*time.Hour + 10*time.Minute)
	w.Pass(late.Sub(w.Clock.Now()))
	tablet := evan.Device("Tablet")
	tablet.SignIn(evan.Code("evan@example.com"))
	Asks(t, tablet.CannotEnter(acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PASSKEY)
	w.Pass(10 * time.Second)
	browser := alice.Device("Browser")
	browser.SignIn(alice.Code("alice@example.com"))
	tenLater := w.Clock.Now()
	browser.CannotEnter(acme, refusal.EntryMoreProof)
	browser.CannotEnter(beta, refusal.EntryMoreProof)

	// The next morning he makes a passkey and comes in, and she shows hers.
	w.Pass(day.Add(Day + 8*time.Hour + 30*time.Minute).Sub(w.Clock.Now()))
	tablet.Recently()
	tablet.Prove(tablet.MakePasskey("Tablet"))
	morning := w.Clock.Now()
	tablet.Enter(acme)
	w.Pass(10 * time.Second)
	browser.Recently()
	afterHim := w.Clock.Now()
	browser.Enter(acme)
	w.Pass(10 * time.Second)

	// Bob changes the rule, invites Fay and lets Gina's place end within the hour.
	began := w.Clock.Now()
	admin := acme.Admin()
	admin.SetRule(Guests(AskedAgainAfter(Day)))
	w.Pass(10 * time.Second)
	admin.Invite("fay@acme.example")
	w.Pass(10 * time.Second)
	Do(w, admin.SetMembershipEnd, &pb.SetMembershipEndRequest{
		TenantId: acme.ID, UserId: ginas.Person.ID, EndsAt: timestamppb.New(w.Clock.Now().Add(time.Hour)),
	})
	w.Pass(2 * time.Hour)

	// He reads who was refused, by which address, from where, when and what was missing, and then who came in.
	admin = acme.Admin()
	ofType := func(kind string) *pb.ListTenantAuditEventsRequest {
		return &pb.ListTenantAuditEventsRequest{TenantId: acme.ID, Type: kind, From: timestamppb.New(late), To: timestamppb.New(began)}
	}
	evanRefused := doorsAtTheDoor(tablet, "evan@acme.example", late, "more_proof_needed")
	aliceRefused := doorsAtTheDoor(browser, "alice@acme.example", tenLater, "more_proof_needed")
	evanEntered := doorsAtTheDoor(tablet, "evan@acme.example", morning, "")
	aliceEntered := doorsAtTheDoor(browser, "alice@acme.example", afterHim, "")
	Equal(t, "who was refused", doorsWithoutIDs(doorsListed(admin, ofType("refused"))),
		[]*pb.TenantAuditEvent{aliceRefused, evanRefused})
	Equal(t, "who came in", doorsWithoutIDs(doorsListed(admin, ofType("entered"))),
		[]*pb.TenantAuditEvent{aliceEntered, evanEntered})

	// By person he finds what one of them did. A time he reads from is in what he reads, and one he reads to is not.
	Equal(t, "what Evan did since the evening", doorsWithoutIDs(doorsListed(admin, &pb.ListTenantAuditEventsRequest{
		TenantId: acme.ID, UserId: evan.ID, From: timestamppb.New(late),
	})), []*pb.TenantAuditEvent{evanEntered, evanRefused})
	Equal(t, "who was refused before Alice was", doorsWithoutIDs(doorsListed(admin, &pb.ListTenantAuditEventsRequest{
		TenantId: acme.ID, Type: "refused", From: timestamppb.New(late), To: timestamppb.New(tenLater),
	})), []*pb.TenantAuditEvent{evanRefused})
	Refused(w, admin.ListTenantAuditEvents, &pb.ListTenantAuditEventsRequest{
		TenantId: acme.ID, From: timestamppb.New(late), To: timestamppb.New(late),
	}, connect.CodeInvalidArgument, refusal.TenantRequestInvalid)

	// Each change has who made it and from where. What ended by itself was nobody's doing.
	changes := doorsListed(admin, &pb.ListTenantAuditEventsRequest{TenantId: acme.ID, Type: "rule_changed", From: timestamppb.New(began)})
	Equal(t, "changes of the rule", doorsWithoutIDs(changes), []*pb.TenantAuditEvent{{
		Type: "rule_changed", ActorUserId: bob.ID, ActorAddress: "bob@acme.example", Success: true,
		IpAddress: acme.Founder.Network, At: timestamppb.New(began),
		Changes: []*pb.AuditChange{{Field: "guests.again_after_seconds", Was: "0", Now: "86400"}},
	}})
	people := doorsListed(admin, &pb.ListTenantAuditEventsRequest{TenantId: acme.ID, Type: "member_changed", From: timestamppb.New(began)})
	if len(people) != 3 {
		t.Fatalf("the list has %d changes of Acme's people, and must have an invitation, an end that was set and one that came: %v", len(people), people)
	}
	ended, setToEnd, invited := people[0], people[1], people[2]
	Equal(t, "who invited Fay", invited.GetActorUserId(), bob.ID)
	Equal(t, "who set an end to Gina's place", setToEnd.GetActorUserId(), bob.ID)
	Equal(t, "whose place was to end", setToEnd.GetTargetUserId(), ginas.Person.ID)
	Equal(t, "whose place ended", ended.GetTargetUserId(), ginas.Person.ID)
	Equal(t, "the address and the network of a place that ended by itself", ended.GetActorAddress()+ended.GetIpAddress(), "")

	// He reads page by page while the list grows. What is new is before what he read, so he misses nothing and reads
	// nothing twice.
	since := &pb.ListTenantAuditEventsRequest{TenantId: acme.ID, From: timestamppb.New(late), Limit: 2}
	all := doorsListed(admin, since)
	first := Do(w, admin.ListTenantAuditEvents, since)
	Equal(t, "lines on a page of two", len(first.GetEvents()), 2)
	w.Pass(10 * time.Second)
	admin.SetRule(Guests(AskedAgainAfter(2 * Day)))
	since.Cursor = first.GetNextCursor()
	Equal(t, "the list read page by page while it grew", slices.Concat(first.GetEvents(), doorsListed(admin, since)), all)

	// Nothing of Alice's own is in it: neither where else she was refused, nor the address she has there.
	whole := inWords(doorsListed(admin, &pb.ListTenantAuditEventsRequest{TenantId: acme.ID}))
	for _, foreign := range []string{"alice@example.com", "evan@example.com", "beta.example", beta.ID} {
		if strings.Contains(whole, foreign) {
			t.Errorf("Acme's list tells %q", foreign)
		}
	}

	// Dana reads the same at Beta, where Alice was refused in the same minute, and finds nothing of Acme's.
	atBeta := beta.Admin()
	Equal(t, "who was refused at Beta", doorsWithoutIDs(doorsAudit(atBeta, "refused")), []*pb.TenantAuditEvent{
		doorsAtTheDoor(browser, "alice@example.com", tenLater, "more_proof_needed"),
	})
	whole = inWords(doorsListed(atBeta, &pb.ListTenantAuditEventsRequest{TenantId: beta.ID}))
	for _, foreign := range []string{"acme.example", acme.ID, bob.ID, evan.ID} {
		if strings.Contains(whole, foreign) {
			t.Errorf("Beta's list tells %q", foreign)
		}
	}

	// An admin without the care of security does not read it, and a member does not either.
	reading := &pb.ListTenantAuditEventsRequest{TenantId: acme.ID}
	Refused(w, doorsAt(omars, acme).ListTenantAuditEvents, reading, connect.CodePermissionDenied, refusal.CallerTenantDuty)
	Refused(w, browser.Enter(acme).ListTenantAuditEvents, reading, connect.CodePermissionDenied, refusal.CallerTenantRole)

	// Somebody tries a password with an address at Acme that nobody has. The product counts the try, and what was typed
	// is written nowhere. Acme's list has nothing of it, as it was nobody of Acme's.
	const typed, tried = "nobody.at.all@acme.example", "wrong horse battery staple"
	w.secret("a password that was tried", tried)
	stranger, triedAt := w.Person().Device("Kiosk"), w.Clock.Now()
	asked := stranger.Begin(Password{Name: typed, Secret: tried}, pb.ProofUse_PROOF_USE_SIGN_IN, At(acme))
	Refused(w, stranger.FinishProof, &pb.FinishProofRequest{
		ProofId: asked.Asked.GetProofId(), Answer: &pb.FinishProofRequest_Password{Password: tried},
	}, connect.CodeUnauthenticated, refusal.PasswordAnswerWrong)
	counted := Do(w, w.Product.Staff(identity.RoleAdmin).ListAuditEvents, &pb.ListAuditEventsRequest{
		EventType: "refused", StartTimeMs: triedAt.UnixMilli(),
	}).GetEvents()
	if len(counted) != 1 {
		t.Fatalf("the product's list has %d tries that were refused just now, and must have 1: %v", len(counted), counted)
	}
	if strings.Contains(inWords(counted[0]), "nobody") {
		t.Errorf("the product's list has the address that was typed: %s", inWords(counted[0]))
	}
	Equal(t, "a line of the log with the address that was typed", w.Log.Holds(typed), "")
	Equal(t, "who was refused at Acme", len(doorsAudit(acme.Admin(), "refused")), 2)

	// The product keeps its lines for thirty days. Thirty days after that evening the refusals are gone, and who came in
	// the next morning is still there.
	doorsUsedFor(25*Day, acme.Founder)
	w.Pass(late.Add(30*Day + time.Hour).Sub(w.Clock.Now()))
	admin = acme.Admin()
	Equal(t, "refusals past their time", len(doorsAudit(admin, "refused")), 0)
	Equal(t, "the oldest entries that are left", doorsWithoutIDs(doorsListed(admin, &pb.ListTenantAuditEventsRequest{
		TenantId: acme.ID, Type: "entered", To: timestamppb.New(began),
	})), []*pb.TenantAuditEvent{aliceEntered, evanEntered})
}

// TestAnAdminHasOneDutyAndNoOther gives a colleague the care of people, and nothing else.
func TestAnAdminHasOneDutyAndNoOther(t *testing.T) {
	t.Parallel()
	w := New(t)

	// Dana owns Beta. She gives Omar the care of its people, and makes Fay an admin without naming what for.
	dana := w.Person("dana@beta.example")
	beta := w.Company("Beta", dana, "beta.example")
	omars := doorsAdmin(beta, "omar@example.com", identity.DutyPeople)
	fays := doorsAdmin(beta, "fay@example.com")
	omar := doorsAt(omars, beta)
	Equal(t, "the role in Omar's token", omar.Claims().TenantRole, identity.RoleAdmin)
	Equal(t, "the duties in Omar's token", omar.Claims().TenantDuties, []string{identity.DutyPeople})

	// He invites a member and a guest, reads the list of addresses, takes the guest on as a member and lets them go.
	carols := w.Person("carol@example.com", "carol@beta.example").SignUp()
	doorsJoins(omar, carols, "carol@beta.example")
	evans := w.Person("evan@example.com").SignUp()
	doorsJoins(doorsAt(omars, beta), evans, "evan@example.com", doorsAsGuest)
	omar = doorsAt(omars, beta)
	people := map[string]string{
		dana.ID: identity.RoleOwner, fays.Person.ID: identity.RoleAdmin, omars.Person.ID: identity.RoleAdmin,
		carols.Person.ID: identity.RoleMember, evans.Person.ID: identity.RoleGuest,
	}
	Equal(t, "Beta's people once Omar has invited two", doorsRoles(omar), people)
	Equal(t, "whether the list of addresses says that Carol is a member", omar.Sees("carol@beta.example").GetIsMember(), true)
	doorsGivesRole(omar, evans.Person, identity.RoleMember)
	Do(w, omar.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: beta.ID, UserId: evans.Person.ID})
	evans.CannotEnter(beta, refusal.TenantNotMember)
	delete(people, evans.Person.ID)

	// Beta's rule, its domains, its own sign-ins, its apps, its non-human identities and its audit list are none of his.
	kept := func() []proto.Message {
		admin := beta.Admin()
		return []proto.Message{
			admin.rule(),
			Do(w, admin.ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: beta.ID}),
			Do(w, admin.ListSignInConnections, &pb.ListSignInConnectionsRequest{TenantId: beta.ID}),
			Do(w, admin.ListTenantApps, &pb.ListTenantAppsRequest{TenantId: beta.ID}),
			Do(w, admin.ListNonHumanIdentities, &pb.ListNonHumanIdentitiesRequest{TenantId: beta.ID}),
		}
	}
	before := kept()
	domains := Do(w, omar.ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: beta.ID}).GetDomains()
	if len(domains) != 1 {
		t.Fatalf("Beta has %d domains, and must have the one it verified: %v", len(domains), domains)
	}
	const denied = connect.CodePermissionDenied
	omar.CannotSetRule(refusal.CallerTenantDuty, Members(TwoSteps))
	Refused(w, omar.ListTenantAuditEvents, &pb.ListTenantAuditEventsRequest{TenantId: beta.ID}, denied, refusal.CallerTenantDuty)
	Refused(w, omar.SetTenantApp, &pb.SetTenantAppRequest{
		TenantId: beta.ID, Type: pb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, ClientRequestId: randomHex(16),
		Settings: &pb.OIDCClientSettings{Name: "Board", RedirectUris: []string{"https://board.beta.example/back"}},
	}, denied, refusal.CallerTenantDuty)
	Refused(w, omar.CreateDomain, &pb.CreateDomainRequest{
		TenantId: beta.ID, Domain: "beta.example.org", VerificationMethod: byRecord,
	}, denied, refusal.CallerTenantDuty)
	Refused(w, omar.CreateNonHumanIdentity, &pb.CreateNonHumanIdentityRequest{
		TenantId: beta.ID, Name: "Builder", ClientRequestId: randomHex(16),
	}, denied, refusal.CallerTenantDuty)

	// These no admin does, whatever their duties: they are the owner's.
	Refused(w, omar.RemoveDomain, &pb.RemoveDomainRequest{TenantId: beta.ID, DomainId: domains[0].GetId()},
		denied, refusal.CallerTenantRole)
	Refused(w, omar.SetSignInConnection, &pb.SetSignInConnectionRequest{
		TenantId: beta.ID, ClientRequestId: randomHex(16), ClientSecret: randomHex(16),
		Connection: &pb.SignInConnection{Name: "Beta's own", Provider: &pb.SignInConnection_Oidc{
			Oidc: &pb.OidcConnection{Issuer: "https://login.beta.example", ClientId: "beta"},
		}},
	}, denied, refusal.CallerTenantRole)
	Refused(w, omar.RotateDirectoryToken, &pb.RotateDirectoryTokenRequest{TenantId: beta.ID}, denied, refusal.CallerTenantRole)
	Equal(t, "what Omar has no care of, after he tried to change it", kept(), before)

	// People are his care, and nobody above him is. He makes no admin, and neither lowers, resets nor removes Fay or
	// Dana, nor takes Dana's address back.
	omar = doorsAt(omars, beta)
	Refused(w, omar.CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: beta.ID, Email: "hugo@example.com", Role: identity.RoleAdmin, ClientRequestId: randomHex(16),
	}, denied, refusal.GrantAboveCaller)
	Equal(t, "letters to somebody who was not invited", len(w.Post.To("hugo@example.com")), 0)
	setting := func(who *Person, role string, duties ...string) *pb.SetTenantMemberRoleRequest {
		return &pb.SetTenantMemberRoleRequest{TenantId: beta.ID, UserId: who.ID, Role: role, Duties: duties}
	}
	Refused(w, omar.SetTenantMemberRole, setting(carols.Person, identity.RoleAdmin), denied, refusal.GrantAboveCaller)
	for _, above := range []*Person{fays.Person, dana} {
		Refused(w, omar.SetTenantMemberRole, setting(above, identity.RoleMember), denied, refusal.NamedAboveCaller)
		Refused(w, omar.ResetManagedAccount, &pb.ResetManagedAccountRequest{
			TenantId: beta.ID, UserId: above.ID, DeliveryAddress: "omar@example.com",
		}, denied, refusal.NamedAboveCaller)
		Refused(w, omar.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: beta.ID, UserId: above.ID},
			denied, refusal.NamedAboveCaller)
	}
	Refused(w, omar.TakeBackAddress, &pb.TakeBackAddressRequest{
		TenantId: beta.ID, Address: "dana@beta.example", ClientRequestId: randomHex(16),
	}, denied, refusal.NamedAboveCaller)
	Equal(t, "Beta's people after what Omar tried", doorsRoles(omar), people)

	// Fay has every duty, as none was named: she makes an admin and unmakes one, and does what each duty is for.
	fay := doorsAt(fays, beta)
	Equal(t, "how many duties her token names", len(fay.Claims().TenantDuties), 0)
	doorsGivesRole(fay, carols.Person, identity.RoleAdmin)
	doorsGivesRole(fay, carols.Person, identity.RoleMember)
	fay.SetRule(Guests(AskedAgainAfter(Day)))
	Equal(t, "changes of the rule that she reads", len(doorsAudit(fay, "rule_changed")), 1)
	Do(w, fay.CreateDomain, &pb.CreateDomainRequest{TenantId: beta.ID, Domain: "beta.example.org", VerificationMethod: byRecord})
	people[fay.AddNonHuman("Builder").ID] = identity.RoleMember

	// Only the owner says which duties somebody has: not an admin with all of them, and not one with some.
	Refused(w, fay.SetTenantMemberRole, setting(carols.Person, identity.RoleAdmin, identity.DutyPeople), denied, refusal.FieldNotCallers)
	Refused(w, omar.SetTenantMemberRole, setting(carols.Person, identity.RoleMember, identity.DutyPeople), denied, refusal.FieldNotCallers)

	// The owner gives no duty that nobody knows, none twice, and none to somebody who is no admin. Nor do they step down
	// before somebody else owns Beta.
	admin := beta.Admin()
	for _, wrong := range []*pb.SetTenantMemberRoleRequest{
		setting(carols.Person, identity.RoleAdmin, "catering"),
		setting(carols.Person, identity.RoleAdmin, identity.DutyPeople, identity.DutyPeople),
		setting(carols.Person, identity.RoleMember, identity.DutyPeople),
	} {
		Refused(w, admin.SetTenantMemberRole, wrong, connect.CodeInvalidArgument, refusal.TenantRequestInvalid)
	}
	for _, lower := range []string{identity.RoleAdmin, identity.RoleMember} {
		Refused(w, admin.SetTenantMemberRole, setting(dana, lower), connect.CodeFailedPrecondition, refusal.RoleTargetOwner)
	}
	Equal(t, "Beta's people after all that was refused", doorsRoles(admin), people)

	// While Omar is in, Dana takes the care of people from him and gives him that of the domains. His token still names
	// the old one, and what he sends with it is refused already: his place is read again for each call.
	omar = doorsAt(omars, beta)
	inviting := &pb.CreateTenantInvitationRequest{
		TenantId: beta.ID, Email: "gina@example.com", Role: identity.RoleMember, ClientRequestId: randomHex(16),
	}
	w.Pass(time.Second) // The newest line about Omar must be the one of this change, and not one of what he did himself.
	doorsGivesRole(admin, omars.Person, identity.RoleAdmin, identity.DutyDomains)
	admin.Audited("member_changed", omars.Person, func(line *pb.TenantAuditEvent) {
		Equal(t, "who changed what Omar may do", line.GetActorUserId(), dana.ID)
	})
	Equal(t, "the duties his token of before names", omar.Claims().TenantDuties, []string{identity.DutyPeople})
	Refused(w, omar.CreateTenantInvitation, inviting, denied, refusal.CallerTenantDuty)
	omar = omars.Enter(beta)
	Equal(t, "the duties his next token names", omar.Claims().TenantDuties, []string{identity.DutyDomains})
	Refused(w, omar.CreateTenantInvitation, inviting, denied, refusal.CallerTenantDuty)
	Equal(t, "letters to whom he could not invite any more", len(w.Post.To("gina@example.com")), 0)
	Do(w, omar.CreateDomain, &pb.CreateDomainRequest{TenantId: beta.ID, Domain: "beta.example.net", VerificationMethod: byRecord})

	// Made a member he runs nothing any more, also not with the token he has.
	doorsGivesRole(admin, omars.Person, identity.RoleMember)
	Refused(w, omar.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: beta.ID}, denied, refusal.CallerTenantRole)
	Equal(t, "the role in his next token", omars.Enter(beta).Claims().TenantRole, identity.RoleMember)
}

// doorsColleague signs somebody up by an address of their own and gives them a place in a company by the one it gave
// them, which is on its domain and signs nobody up.
func doorsColleague(c *Company, own, work string) *Device {
	c.w.T.Helper()
	d := c.w.Person(own, work).SignUp()
	doorsJoins(c.Admin(), d, work)
	return d
}

// doorsCounts is what an answer to a change of the rule counts, without the rule and whether it was saved.
func doorsCounts(r *pb.SetTenantRuleResponse) *pb.SetTenantRuleResponse {
	counts := proto.CloneOf(r)
	counts.Rule, counts.Saved = nil, false
	return counts
}

// doorsLetters are the letters of one kind that came to an address, the oldest first.
func doorsLetters(w *World, to, kind string) []Letter {
	w.T.Helper()
	var letters []Letter
	for _, letter := range w.Post.To(to) {
		if letter.Kind == kind {
			letters = append(letters, letter)
		}
	}
	return letters
}

// doorsClaiming sends calls the way a device's go, with a header that claims another network than the one they come
// from.
type doorsClaiming struct {
	d               *Device
	header, network string
}

// RoundTrip sends one request.
func (c doorsClaiming) RoundTrip(r *http.Request) (*http.Response, error) {
	claiming := r.Clone(r.Context())
	claiming.Header.Set(c.header, c.network)
	return c.d.w.transport(c.d).RoundTrip(claiming)
}

// doorsAdmin signs somebody up with a passkey and makes them an admin of a company with these duties, or with all of
// them where none are named.
func doorsAdmin(c *Company, address string, duties ...string) *Device {
	c.w.T.Helper()
	d := c.w.Person(address).SignUp()
	d.MakePasskey("Laptop")
	doorsJoins(c.Admin(), d, address)
	doorsGivesRole(c.Admin(), d.Person, identity.RoleAdmin, duties...)
	return d
}

// doorsListed is every line of a company's audit list that is asked for, page by page, the newest first.
func doorsListed(admin *Visit, asked *pb.ListTenantAuditEventsRequest) []*pb.TenantAuditEvent {
	admin.w.T.Helper()
	next := proto.CloneOf(asked)
	var lines []*pb.TenantAuditEvent
	for {
		page := Do(admin.w, admin.ListTenantAuditEvents, next)
		lines = append(lines, page.GetEvents()...)
		if next.Cursor = page.GetNextCursor(); next.Cursor == "" {
			return lines
		}
	}
}

// doorsWithoutIDs are lines of an audit list without their own ids, so whole lines can be compared.
func doorsWithoutIDs(lines []*pb.TenantAuditEvent) []*pb.TenantAuditEvent {
	without := make([]*pb.TenantAuditEvent, len(lines))
	for i, line := range lines {
		without[i] = proto.CloneOf(line)
		without[i].Id = ""
	}
	return without
}

// doorsAtTheDoor is the line of somebody who came to a company's door on a device, by the address they are there by.
// refused is why they were not let in, and empty where they were.
func doorsAtTheDoor(d *Device, address string, at time.Time, refused string) *pb.TenantAuditEvent {
	line := &pb.TenantAuditEvent{
		Type: "entered", ActorUserId: d.Person.ID, ActorAddress: address, TargetUserId: d.Person.ID, Success: true,
		IpAddress: d.Network, At: timestamppb.New(at),
	}
	if refused != "" {
		line.Type, line.Success, line.Reason = "refused", false, refused
	}
	return line
}
