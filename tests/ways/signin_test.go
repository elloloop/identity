//go:build e2e

package ways

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestSomebodySignsInWithAnythingOfTheirs opens one account with every way its holder has, on devices that have
// nothing in common but that person.
func TestSomebodySignsInWithAnythingOfTheirs(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("carol@beta.example"), "beta.example")
	beta.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSKEY)))

	const address, number, secret = "alice@example.com", "+447700900123", "Seven lanterns on a bridge! 7"
	alice := w.Person(address, number)
	laptop := alice.SignUp()
	for _, company := range []*Company{acme, beta} {
		invited := company.Admin().Invite(address)
		w.Pass(time.Minute)
		laptop.Accept(invited, alice.Code(address))
	}
	laptop.Add(alice.Code(number))
	google := w.Provider("google").Account("alice@mail.example")
	laptop.Add(google)
	password := laptop.SetPassword(secret)
	passkey := laptop.MakePasskey("Laptop")
	for _, what := range []string{"a phone number", "an account you have with another service", "a password", "a passkey"} {
		Equal(t, "how often she is told of "+what, signInTold(w, address, "way_added", "What is new: "+what), 1)
	}

	before := len(w.Post.To(address))
	usedAt := map[string]time.Time{}
	devices := map[string]*Device{}
	const spelled = "  ALICE@Example.com "
	for _, in := range []struct {
		on, typed string
		with      Key
	}{
		{"Phone", address, alice.Code(address)},
		{"Old phone", number, alice.Code(number)},
		{"Tablet", "", google},
		{"Watch", "", passkey},
		{"Work laptop", address, password},
		{"Library", number, Password{Name: number, Secret: secret}},
		{"Television", spelled, signInTyped{alice.Code(address), spelled}},
	} {
		w.Pass(time.Minute)
		device := alice.Device(in.on)
		if offered := signInWays(device, in.typed); !slices.Contains(offered, in.with.Way()) {
			t.Errorf("somebody who typed %q is offered %v, and not %v", in.typed, offered, in.with.Way())
		}
		session := device.SignIn(in.with)
		Asks(t, session.GetOwnSteps())
		Equal(t, "how many companies "+in.on+" shows", len(session.GetTenants()), 2)
		for _, tenant := range session.GetTenants() {
			if tenant.GetTenantId() == beta.ID && in.with != Key(passkey) {
				Asks(t, tenant.GetSteps(), pb.Way_WAY_PASSKEY)
				continue
			}
			Asks(t, tenant.GetSteps())
		}
		devices[in.on], usedAt[in.on] = device, w.Clock.Now()
	}

	for name, on := range map[string]string{address: "Television", number: "Old phone", google.Address: "Tablet"} {
		Equal(t, "when she last used "+name, laptop.Has(name).GetLastUsedAt().AsTime(), usedAt[on])
	}
	signInListed(laptop, devices)
	for _, letter := range w.Post.To(address)[before:] {
		if letter.Kind != "sign_in_code" {
			t.Errorf("signing in sent her a letter of the kind %s", letter.Kind)
		}
	}

	signInHidesWhoIsThere(laptop, address)
	laptop.Renew()
	signInByLink(alice, laptop)
	signInByTwoProofs(alice)
	signInGuessed(alice)

	laptop.Recently()
	app := laptop.MakeAuthenticator()
	w.Pass(time.Minute)
	phone := alice.Device("New phone")
	first := phone.Begin(alice.Code(address), pb.ProofUse_PROOF_USE_SIGN_IN).Finish()
	Asks(t, []*pb.ProofStep{first.GetNext()}, pb.Way_WAY_AUTHENTICATOR)
	Asks(t, []*pb.ProofStep{first.GetNext()}, pb.Way_WAY_RECOVERY_CODE)
	second := phone.Begin(app, pb.ProofUse_PROOF_USE_SIGN_IN, func(r *pb.StartProofRequest) { r.AfterProofId = first.GetProofId() })
	Equal(t, "the account two steps open", second.Finish().GetSignedIn().GetUser().GetId(), alice.ID)
	alice.Device("Watch").SignIn(passkey)
}

// signInTyped is a key whose name is typed in another way than its holder writes it.
type signInTyped struct {
	Key
	typed string
}

// Start begins with what was typed.
func (k signInTyped) Start(r *pb.StartProofRequest) {
	k.Key.Start(r)
	r.Address = k.typed
}

// signInWays are the ways a device is offered for what somebody typed, which may be nothing.
func signInWays(d *Device, typed string) []pb.Way {
	d.w.T.Helper()
	options := Do(d.w, d.FindWays, &pb.FindWaysRequest{Address: typed, Product: d.Person.product.ID}).GetOptions()
	ways := make([]pb.Way, len(options))
	for i, option := range options {
		ways[i] = option.GetWay()
	}
	return ways
}

// signInTold is how many letters of one kind came to an address and say something.
func signInTold(w *World, address, kind, says string) int {
	w.T.Helper()
	told := 0
	for _, letter := range w.Post.To(address) {
		if letter.Kind == kind && strings.Contains(mailUnseen.Replace(letter.Text), says) {
			told++
		}
	}
	return told
}

// signInListed checks that the list of sessions has every device, with the network it is on, and only the asking one as
// the current one.
func signInListed(asking *Device, devices map[string]*Device) {
	w := asking.w
	w.T.Helper()
	sessions := Do(w, asking.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions()
	Equal(w.T, "how many sessions are listed", len(sessions), len(devices)+1)
	for _, session := range sessions {
		device, isAnother := devices[session.GetUserAgent()]
		if !isAnother {
			device = asking
		}
		Equal(w.T, "whose session is listed", session.GetUserAgent(), device.Name)
		Equal(w.T, "the network of "+device.Name, session.GetIpAddress(), device.Network)
		Equal(w.T, "whether "+device.Name+" is this device", session.GetCurrent(), !isAnother)
	}
}

// signInHidesWhoIsThere checks that whoever types a name learns nothing of whether it has an account: not from the
// answer, and not from how long it takes.
func signInHidesWhoIsThere(d *Device, held string) {
	w := d.w
	w.T.Helper()
	const nobodys, times = "nobody@example.com", 50
	ask := func(name string) *pb.FindWaysResponse {
		return Do(w, d.FindWays, &pb.FindWaysRequest{Address: name, Product: d.Person.product.ID})
	}
	Same(w.T, "the ways in for a name", ask(held), ask(nobodys))

	took := map[string][]time.Duration{}
	for i := range times {
		if i%10 == 0 {
			w.Pass(time.Minute) // One network may ask only so often in a minute.
		}
		for _, name := range []string{held, nobodys} {
			began := time.Now()
			ask(name)
			took[name] = append(took[name], time.Since(began))
		}
	}
	slices.Sort(took[held])
	slices.Sort(took[nobodys])
	one, other := percentile(took[held], 50), percentile(took[nobodys], 50)
	// A busy machine makes any one call slow, so it is the middle of many that must be close.
	if max(one, other) > 2*min(one, other)+5*time.Millisecond {
		w.T.Errorf("the ways of a name with an account take %v to find, and those of one without %v", one, other)
	}
}

// signInPage is where the product's app takes somebody back who opened a mail's link.
const signInPage = "https://app.harbour.example/signed-in"

// signInByLink opens the account by the link in the mail, which counts only on the device that asked for it.
func signInByLink(who *Person, laptop *Device) {
	w := who.w
	w.T.Helper()
	phone, elsewhere := who.Device("Phone with links"), who.Device("Somebody's phone")
	begin := func(d *Device) (proof *Proof, code, link string) {
		w.Pass(time.Minute)
		proof = d.Begin(&Typed{Name: who.Names[0]}, pb.ProofUse_PROOF_USE_SIGN_IN,
			func(r *pb.StartProofRequest) { r.RedirectUri = signInPage })
		code = signInLetter(w, who.Names[0]).Code(w)
		return proof, code, signInToken(w, signInLetter(w, who.Names[0]).Link(w))
	}

	asked, code, link := begin(phone)
	Refused(w, elsewhere.FinishProof, signInOpened(nil, link), connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
	another, _, _ := begin(elsewhere)
	Refused(w, elsewhere.FinishProof, signInOpened(another, link), connect.CodeUnauthenticated, refusal.CodeWrong)
	typed := Do(w, phone.FinishProof, &pb.FinishProofRequest{
		ProofId: asked.Asked.GetProofId(), Answer: &pb.FinishProofRequest_Code{Code: code},
	})
	Equal(w.T, "the account the code opens after its link went elsewhere", typed.GetSignedIn().GetUser().GetId(), who.ID)

	asked, _, link = begin(phone)
	before := len(Do(w, laptop.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions())
	for _, opened := range AtOnce(w, 2, func(int) *pb.FinishProofResponse {
		answer, _ := Try(w, phone.FinishProof, signInOpened(asked, link))
		return answer
	}) {
		Equal(w.T, "the account a link opens twice at once", opened.GetSignedIn().GetUser().GetId(), who.ID)
	}
	after := len(Do(w, laptop.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions())
	Equal(w.T, "how many sessions a link opened twice makes", after-before, 1)
	w.Pass(time.Minute + time.Second)
	Refused(w, phone.FinishProof, signInOpened(asked, link), connect.CodeUnauthenticated, refusal.ProofUsed)
}

// signInOpened is what a page sends that a mail's link opened, with the proof its device has, if any.
func signInOpened(asked *Proof, link string) *pb.FinishProofRequest {
	r := &pb.FinishProofRequest{Answer: &pb.FinishProofRequest_LinkSecret{LinkSecret: link}}
	if asked != nil {
		r.ProofId = asked.Asked.GetProofId()
	}
	return r
}

// signInLetter is the newest letter, or text, to a name.
func signInLetter(w *World, name string) Letter {
	w.T.Helper()
	letters := w.Post.To(name)
	if isNumber(name) {
		letters = w.Texts.To(name)
	}
	if len(letters) == 0 {
		w.T.Fatalf("nothing came to %s", name)
	}
	return letters[len(letters)-1]
}

// signInToken is what a link carries.
func signInToken(w *World, link string) string {
	w.T.Helper()
	read, err := url.Parse(link)
	if err != nil || read.Query().Get("token") == "" {
		w.T.Fatal("a mail's link carries nothing to answer with") // The error would print the link.
	}
	return read.Query().Get("token")
}

// signInNothingLeft checks a device whose account was deleted, and its sessions with it. No token of it passes, and
// nothing that is left says why.
func signInNothingLeft(d *Device) {
	d.w.T.Helper()
	_, refused := Try(d.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{})
	if refused == nil || refused.Code != connect.CodeUnauthenticated {
		d.w.T.Errorf("the token of an account that was deleted must be refused as nobody's, and was answered with %v", refused)
	}
	Refused(d.w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
}

// signInByTwoProofs starts two proofs for one name. The later one takes nothing from the earlier.
func signInByTwoProofs(who *Person) {
	w := who.w
	w.T.Helper()
	const use = pb.ProofUse_PROOF_USE_SIGN_IN
	first, second := &Typed{Name: who.Names[0]}, &Typed{Name: who.Names[0]}
	w.Pass(time.Minute)
	one := who.Device("First").Begin(first, use)
	first.Code = signInLetter(w, who.Names[0]).Code(w)
	w.Pass(time.Minute)
	other := who.Device("Second").Begin(second, use)
	second.Code = signInLetter(w, who.Names[0]).Code(w)

	first.Code, second.Code = second.Code, first.Code
	for _, proof := range []*Proof{one, other} {
		Refused(w, proof.d.FinishProof, proof.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	}
	first.Code, second.Code = second.Code, first.Code
	for _, proof := range []*Proof{one, other} {
		Equal(w.T, "the account each code opens", proof.Finish().GetSignedIn().GetUser().GetId(), who.ID)
	}
}

// signInTries is how many answers a code takes.
const signInTries = 5

// signInGuessed answers one proof until it takes no more, and another too late. Whoever does is told what a wrong code
// is answered with, so they cannot tell that a later guess was right.
func signInGuessed(who *Person) {
	w := who.w
	w.T.Helper()
	phone, typed := who.Device("Guessing"), &Typed{Name: who.Names[0]}
	begin := func() (*Proof, string) {
		w.Pass(time.Minute)
		proof := phone.Begin(typed, pb.ProofUse_PROOF_USE_SIGN_IN)
		return proof, signInLetter(w, typed.Name).Code(w)
	}

	guessed, right := begin()
	typed.Code = signInWrong(right)
	var wrong *Refusal
	for range signInTries {
		wrong = Refused(w, phone.FinishProof, guessed.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	}
	typed.Code = right
	ended := Refused(w, phone.FinishProof, guessed.answering(nil), connect.CodeUnauthenticated, refusal.ProofOutOfTries)

	late, right := begin()
	typed.Code = right
	w.Pass(late.Asked.GetExpiresAt().AsTime().Sub(w.Clock.Now()))
	expired := Refused(w, phone.FinishProof, late.answering(nil), connect.CodeUnauthenticated, refusal.ProofExpired)
	if !ended.Alike(wrong) || !expired.Alike(wrong) {
		w.T.Errorf("a wrong code, one after too many and one too late are told apart: %q, %q, %q", wrong.Says, ended.Says, expired.Says)
	}
}

// signInWrong is a code of the same length that is not the right one.
func signInWrong(code string) string {
	digit := '1'
	if strings.HasPrefix(code, "1") {
		digit = '2'
	}
	return string(digit) + code[1:]
}

// TestAnotherAddressIsAddedAndSignsIn gives an account more names. Each is proved before it is added, and each opens
// the same account afterwards.
func TestAnotherAddressIsAddedAndSignsIn(t *testing.T) {
	t.Parallel()
	w := New(t, Set("ways.max_emails", 4), Set("access.blocked_domains", []string{"throwaway.example"}))
	const own, employers = "alice@example.com", "alice@acme.example"
	alice := w.Person(own)
	laptop := alice.SignUp()
	joined := w.Clock.Now()
	w.Pass(time.Minute)

	alice.NowReads(employers)
	asked := signInAdding(laptop.Shown(alice.Code(employers)))
	added := Do(w, laptop.AddIdentifier, asked).GetIdentifier()
	Equal(t, "what the same proof adds a second time", Do(w, laptop.AddIdentifier, asked).GetIdentifier().GetId(), added.GetId())
	Equal(t, "which address is the main one", []bool{laptop.Has(own).GetMain(), laptop.Has(employers).GetMain()}, []bool{true, false})
	Equal(t, "when the first address was added", laptop.Has(own).GetAddedAt().AsTime(), joined)
	Equal(t, "when the second address was added", laptop.Has(employers).GetAddedAt().AsTime(), w.Clock.Now())
	w.Pass(time.Minute)
	alice.Device("Phone").SignIn(alice.Code(employers))

	alice.NowReads("+447700900123")
	laptop.Add(alice.Code("+447700900123"))
	laptop.Add(w.Provider("google").Account("alice@mail.example"))
	Equal(t, "the address of her account at Google", providerLinked(laptop, "google").GetValue(), "alice@mail.example")
	Equal(t, "what the address Google vouches for is by itself", laptop.Has("alice@mail.example").GetKind(),
		pb.IdentifierKind_IDENTIFIER_KIND_EMAIL)

	alice.NowReads("alice@throwaway.example")
	Refused(w, laptop.AddIdentifier, signInAdding(laptop.Shown(alice.Code("alice@throwaway.example"))),
		connect.CodePermissionDenied, refusal.ProjectAccessDenied)
	alice.NowReads("alice@fay.example")
	laptop.Add(alice.Code("alice@fay.example"))
	alice.NowReads("alice@late.example")
	Refused(w, laptop.AddIdentifier, signInAdding(laptop.Shown(alice.Code("alice@late.example"))),
		connect.CodeResourceExhausted, refusal.IdentifierTooMany)

	signInHeldBySomebody(w, employers)
	signInProvedElsewhere(alice, laptop)

	// The account at Google and the address it vouches for are two ways in, and she is told of each.
	for name, ways := range map[string]int{employers: 1, "+447700900123": 1, "alice@mail.example": 2, "alice@fay.example": 1} {
		Equal(t, "how often her first address is told of "+name, signInTold(w, own, "way_added", "Which one: "+name), ways)
		Equal(t, "how often a new address is told of itself", signInTold(w, name, "way_added", "Which one: "+name), 0)
	}
	staff := w.Product.Staff("admin")
	adds := Do(w, staff.ListAuditEvents, &pb.ListAuditEventsRequest{TargetUserId: alice.ID, EventType: "identity_linked"}).GetEvents()
	linked := slices.DeleteFunc(adds, func(e *pb.AuditEvent) bool { return e.GetCreatedAt().AsTime().Equal(joined) })
	Equal(t, "how many adds the audit list has", len(linked), 6)

	pat := productParent(w, "pat@example.com")
	robin := pat.child("robin")
	Refused(w, robin.AddIdentifier, signInAdding("a proof of nothing"), connect.CodePermissionDenied, refusal.CallerIsChild)
}

// signInAdding asks for what a proof proves to be added as a way in.
func signInAdding(proofID string) *pb.AddIdentifierRequest {
	return &pb.AddIdentifierRequest{ProofId: proofID, Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN}
}

// signInHeldBySomebody shows an address that somebody has from another account: once by a guess, which tells nothing,
// and once by whoever gets its mail now, who is told that it is taken and not by whom.
func signInHeldBySomebody(w *World, held string) {
	w.T.Helper()
	const use = pb.ProofUse_PROOF_USE_ONE_CALL
	mallory := w.Person("mallory@example.com")
	laptop := mallory.SignUp()
	w.Pass(time.Minute)
	guess := func(name string) *Refusal {
		typed := &Typed{Name: name}
		proof := laptop.Begin(typed, use)
		typed.Code = signInWrong(signInLetter(w, name).Code(w))
		return Refused(w, laptop.FinishProof, proof.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	}
	if !guess(held).Alike(guess("nobody@example.com")) {
		w.T.Error("a guess at an address tells whether somebody has it")
	}

	w.Pass(time.Minute)
	mallory.NowReads(held)
	proof := laptop.Shown(mallory.Code(held))
	refused := Refused(w, laptop.AddIdentifier, signInAdding(proof), connect.CodeAlreadyExists, refusal.IdentifierHeld)
	detail, says := refused.Detail.(*pb.IdentifierHeldDetails)
	if !says || detail.GetProofId() != proof {
		w.T.Errorf("whoever proved an address that is held gets %v, and must get that proof to go on with", refused.Detail)
	}
	if laptop.Has(held) != nil {
		w.T.Errorf("%s was added to a second account", held)
	}
}

// signInProvedElsewhere tries to add by a proof that somebody else has, by one that is too old, and after a sign-in from
// an hour ago.
func signInProvedElsewhere(who *Person, laptop *Device) {
	w := who.w
	w.T.Helper()
	dave := w.Person("dave@example.com", "dave@fay.example")
	theirs := dave.SignUp().Shown(dave.Code("dave@fay.example"))
	Refused(w, laptop.AddIdentifier, signInAdding(theirs), connect.CodeNotFound, refusal.ProofNotFound)

	w.Pass(time.Hour)
	laptop.Renew()
	who.NowReads("+447700900124")
	asked := signInAdding(laptop.Shown(who.Code("+447700900124")))
	refused := Refused(w, laptop.AddIdentifier, asked, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(w.T, refused.Steps(), pb.Way_WAY_EMAIL_CODE)
	laptop.Prove(who.Code(who.Names[0]))
	second := Do(w, laptop.AddIdentifier, asked).GetIdentifier()
	Do(w, laptop.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: second.GetId()})

	w.Pass(time.Minute)
	old := signInAdding(laptop.Shown(who.Code("+447700900124")))
	w.Pass(15 * time.Minute)
	laptop.Recently()
	Refused(w, laptop.AddIdentifier, old, connect.CodeNotFound, refusal.ProofNotFound)
}

// TestTheMainAddressChangesAndAnOldNumberGoes makes another address the main one and takes names away. What a name
// opened ends with it, and one way in always stays.
func TestTheMainAddressChangesAndAnOldNumberGoes(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	const first, second, number = "alice@example.com", "alice@fay.example", "+447700900123"
	alice := w.Person(first, second, number)
	laptop := alice.SignUp()
	invited := acme.Admin().Invite(first)
	w.Pass(time.Minute)
	laptop.Accept(invited, alice.Code(first))
	laptop.Add(alice.Code(second))
	laptop.Add(alice.Code(number))
	laptop.Add(w.Provider("google").Account("alice@mail.example"))
	w.Pass(time.Minute)
	laptop.Prove(alice.Code(second)) // The laptop's session outlives the address it began with.

	Do(w, laptop.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: laptop.Has(second).GetId(), Main: proto.Bool(true)})
	laptop.Renew()
	Equal(t, "the address her token carries", w.Product.Reads(laptop.Access).Email, second)
	Equal(t, "the address of her account", Do(w, laptop.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser().GetEmail(), second)
	for _, address := range []string{first, second} {
		Equal(t, "how often "+address+" is told which one is the main address now",
			signInTold(w, address, "main_address_changed", "is now "+second), 1)
		Equal(t, "how often "+address+" is told what to do if it was not her",
			signInTold(w, address, "main_address_changed", "If it was not you"), 1)
	}

	phone := alice.Device("Phone")
	phone.SignIn(alice.Code(number))
	Do(w, laptop.RemoveIdentifier, signInRemoving(laptop, number))
	phone.Over("ways_changed")
	laptop.Works()
	Equal(t, "how often she is told that the number went", signInTold(w, first, "way_removed", "Which one: "+number), 1)
	alice.NoLongerReads(number)
	erin := w.Person(number)
	w.Pass(time.Minute)
	theirs := erin.SignUp()
	if erin.ID == alice.ID {
		t.Error("a code to a number that was removed still opens the account it was removed from")
	}
	Refused(w, laptop.RemoveIdentifier, signInRemoving(theirs, number), connect.CodeNotFound, refusal.IdentifierUnknown)

	before, moved := signInNames(laptop), signInRemoving(laptop, first)
	Refused(w, laptop.RemoveIdentifier, moved, connect.CodeFailedPrecondition, refusal.IdentifierHoldsPlace)
	Equal(t, "her names after a removal that was refused", signInNames(laptop), before)
	Do(w, laptop.SetMembershipAddress, &pb.SetMembershipAddressRequest{TenantId: acme.ID, IdentifierId: laptop.Has(second).GetId()})
	for range 2 {
		Do(w, laptop.RemoveIdentifier, moved)
	}
	laptop.Enter(acme)

	w.Pass(time.Hour)
	laptop.Renew()
	fromGoogle := signInRemoving(laptop, "alice@mail.example")
	late := Refused(w, laptop.RemoveIdentifier, fromGoogle, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(t, late.Steps(), pb.Way_WAY_EMAIL_CODE)
	laptop.Prove(alice.Code(second))
	Do(w, laptop.RemoveIdentifier, fromGoogle)
	atGoogle := providerLinked(laptop, "google").GetId() // It opens the account without the address Google vouched for.
	Do(w, laptop.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: atGoogle})
	Do(w, laptop.Enter(acme).RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
	Refused(w, laptop.RemoveIdentifier, signInRemoving(laptop, second), connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
	Equal(t, "her names after the last way in was not removed", signInNames(laptop), []string{second})

	signInRemovedAtOnce(w)
}

// signInRemoving asks for one of the names of a device's account to be taken off it.
func signInRemoving(d *Device, name string) *pb.RemoveIdentifierRequest {
	d.w.T.Helper()
	return &pb.RemoveIdentifierRequest{IdentifierId: d.Has(name).GetId()}
}

// signInNames are the names a device's account has, in the order of the alphabet. A username that is an address of the
// account too comes once.
func signInNames(d *Device) []string {
	d.w.T.Helper()
	var names, usernames []string
	for _, i := range d.identifiers() {
		if i.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_USERNAME {
			usernames = append(usernames, i.GetValue())
			continue
		}
		names = append(names, i.GetValue())
	}
	names = append(names, slices.DeleteFunc(usernames, func(name string) bool { return slices.Contains(names, name) })...)
	slices.Sort(names)
	return names
}

// signInRemovedAtOnce removes the main name of an account, whose place another takes, and then its last two at the same
// moment. One of the two stays.
func signInRemovedAtOnce(w *World) {
	w.T.Helper()
	names := []string{"dana@example.com", "dana@fay.example", "+447700900125"}
	dana := w.Person(names...)
	laptop := dana.SignUp()
	w.Pass(time.Minute)
	for _, name := range names[1:] {
		laptop.Add(dana.Code(name))
	}
	w.Pass(time.Minute)
	for _, name := range names[1:] {
		laptop.Prove(dana.Code(name))
	}
	Do(w, laptop.RemoveIdentifier, signInRemoving(laptop, names[0]))
	Equal(w.T, "whether another address is the main one once that one went", laptop.Has(names[1]).GetMain(), true)

	removals := []*pb.RemoveIdentifierRequest{signInRemoving(laptop, names[1]), signInRemoving(laptop, names[2])}
	refused := slices.DeleteFunc(AtOnce(w, len(removals), func(i int) *Refusal {
		_, refused := Try(w, laptop.RemoveIdentifier, removals[i])
		return refused
	}), func(r *Refusal) bool { return r == nil })
	if len(refused) != 1 || refused[0].Reason != refusal.IdentifierLastWay {
		w.T.Fatalf("of two removals that would leave nothing, one must be refused as the last way in: %v", refused)
	}
	Equal(w.T, "how many names two removals at once leave", len(laptop.identifiers()), 1)
	laptop.Works()
}

// TestSomebodySignsUpWithOnlyANumber makes an account that has no address, by a text or by WhatsApp, and adds an
// address later.
func TestSomebodySignsUpWithOnlyANumber(t *testing.T) {
	t.Parallel()
	const number, address, codes = "+447700900456", "sam@example.com", "app.harbour.example"
	w := New(t, Set("phone.allowed_calling_codes", []string{"44", "1"}), Set("look.text_domain", codes),
		Set("ways.times.phone_quiet_days", 30))
	sam := w.Person(number)
	laptop := sam.Device("Laptop")
	if offered := signInWays(laptop, number); !slices.Contains(offered, pb.Way_WAY_PHONE_CODE) {
		t.Errorf("somebody who typed a number is offered %v, and no code by phone", offered)
	}
	Equal(t, "whether an account with a number needs an address", laptop.SignUp(sam.Code(number)).GetNeedsAddress(), false)
	text := signInLetter(w, number)
	if !strings.Contains(text.Text, w.Product.Name) || !strings.HasSuffix(text.Text, "\n@"+codes+" #"+text.Code(w)) {
		t.Errorf("a text names no product, or a phone cannot fill its code in: %q", text.Text)
	}
	claims := w.Product.Reads(laptop.Access)
	Equal(t, "the address in the token of an account that has none", claims.Email, "")
	Equal(t, "whether that address is verified", claims.EmailVerified, false)
	Equal(t, "the number of the account", Do(w, laptop.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser().GetPhoneNumber(), number)

	for _, typed := range []string{" +44 7700 900456 ", "+44 (7700) 900-456", "0044 7700 900456"} {
		w.Pass(time.Minute)
		sam.Device("Phone").SignIn(signInTyped{sam.Code(number), typed})
	}
	signInByTemplate(w, sam)

	laptop.Recently()
	sam.NowReads(address)
	laptop.Add(sam.Code(address))
	w.Pass(time.Minute)
	for _, name := range []string{number, address} {
		sam.Device("Tablet").SignIn(sam.Code(name))
	}

	const abroad = "+33199001234"
	laptop.CannotBegin(&Typed{Name: abroad}, pb.ProofUse_PROOF_USE_SIGN_IN, connect.CodeFailedPrecondition, refusal.PhoneCountryNotAllowed)
	Equal(t, "how many texts went to a country the product sends none to", len(w.Texts.To(abroad)), 0)
	signInAskedTooSoon(sam)
	signInGoneQuiet(sam)

	quayside := w.Another("Quayside", Setting{"ways.company_sign_in", false},
		Setting{"ways.allowed", []string{identity.WayEmailCode, identity.WayPassword}})
	kim := quayside.Person("+447700900458").Device("Phone")
	if offered := signInWays(kim, "+447700900458"); slices.Contains(offered, pb.Way_WAY_PHONE_CODE) {
		t.Errorf("a product without codes by phone offers %v", offered)
	}
	kim.CannotBegin(&Typed{Name: "+447700900458"}, pb.ProofUse_PROOF_USE_SIGN_IN, connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed)
}

// signInByTemplate signs in with a product that sends its codes by WhatsApp first: one message, in the language its
// template was approved in whatever the app speaks, and no text beside it.
func signInByTemplate(w *World, who *Person) {
	w.T.Helper()
	const number, template, approved = "+447700900456", "sign_in_code", "en_GB"
	w.Product.SetSetting("phone.message_template", template)
	w.Product.SetSetting("phone.message_language", approved)
	w.Product.SetSetting("phone.channels", []string{"message", "sms"})
	w.Pass(time.Minute)
	before := len(w.Texts.To(number))
	phone := who.Device("Phone in German")
	phone.Language = "de"
	phone.SignIn(who.Code(number))
	Equal(w.T, "how many messages one code takes", len(w.Texts.To(number))-before, 1)
	message := signInLetter(w, number)
	Equal(w.T, "the template and the language of a code by WhatsApp", []string{message.Subject, message.Language}, []string{template, approved})
}

// signInAskedTooSoon asks for two codes within a minute. The second is refused with how long to wait, and sends nothing.
func signInAskedTooSoon(who *Person) {
	w := who.w
	w.T.Helper()
	const number, use = "+447700900456", pb.ProofUse_PROOF_USE_SIGN_IN
	phone := who.Device("Impatient")
	w.Pass(time.Minute)
	phone.Begin(who.Code(number), use)
	before := len(w.Texts.To(number))
	w.Pass(20 * time.Second)
	refused := phone.CannotBegin(who.Code(number), use, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
	wait, says := refused.Detail.(*errdetails.RetryInfo)
	if !says {
		w.T.Fatalf("a second code within a minute is refused with %v, and must be with when to ask again", refused.Detail)
	}
	Equal(w.T, "how long to wait for another code", wait.GetRetryDelay().AsDuration(), 40*time.Second)
	Equal(w.T, "how many texts were sent for a code that was refused", len(w.Texts.To(number))-before, 0)
	w.Pass(wait.GetRetryDelay().AsDuration())
	phone.SignIn(who.Code(number))
}

// signInGoneQuiet comes back by numbers nobody used for longer than the product lets one go quiet, as somebody else may
// have them by now. Whoever has another way is asked for it, and whoever has none still gets in.
func signInGoneQuiet(who *Person) {
	w := who.w
	w.T.Helper()
	kim := w.Person("+447700900457")
	kim.SignUp()
	w.Pass(31 * Day)
	who.Device("After a month").SignIn(who.Code("+447700900456"), who.Code("sam@example.com"))
	kim.Device("After a month").SignIn(kim.Code("+447700900457"))
}
