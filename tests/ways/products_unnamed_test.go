//go:build e2e

package ways

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
)

const (
	// productsWork is where the mailboxes are that Acme gives its people, and reads itself.
	productsWork = "acme.example"
	// productsGailAt is where somebody outside of Acme reads her mail. The product knows this domain as one where
	// anybody can have an address, so it keeps hers as it is.
	productsGailAt = "gail@example.com"
	// productsMonth is a little longer than a proof of a work address counts.
	productsMonth = 35 * Day
)

// productsTalker is somebody who talks under a name they made up. Their company knows them by the address it gave them.
type productsTalker struct {
	*Device
	alias, work string
}

// productsRoom is where the people of Acme talk to each other. Bob owns it, and reads all of Acme's mail. The product
// keeps of a work address only its domain and a digest.
type productsRoom struct {
	w                     *World
	acme                  *Company
	bob, alice, omar, eve *productsTalker
	people                []*productsTalker
	// staff is somebody of the product's own, who reads its audit list.
	staff *Device
}

// newProductsRoom has the product's staff make Acme and appoint Bob, and has the others join by their work address. All
// are inside when it returns.
func newProductsRoom(t *testing.T) *productsRoom {
	t.Helper()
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
		Host(func(c *identityserver.Config) { c.PublicEmailDomains = "example.com" }),
	)
	staff := w.Product.Service("tenant_operator")
	r := &productsRoom{w: w, acme: doorsMadeByStaff(w, staff, "Acme", productsWork), staff: w.Product.StaffAt(identity.RoleAdmin, "reader@example.com")}
	w.Pass(time.Minute)

	r.bob, r.alice = r.comes("steady-oak", "bob"), r.comes("quiet-heron", "alice")
	r.omar, r.eve = r.comes("amber-finch", "omar"), r.comes("clever-moss", "eve")
	r.people = []*productsTalker{r.bob, r.alice, r.omar, r.eve}
	Do(w, staff.AdminRecoverTenantOwnership, &pb.AdminRecoverTenantOwnershipRequest{
		ProjectId: w.Product.ID, TenantId: r.acme.ID, UserId: r.bob.Person.ID, Reason: "They signed the order",
	})
	r.acme.Founder = r.bob.Device
	for _, who := range r.people[1:] {
		who.Join(r.acme)
	}
	w.Pass(codeEvery)
	r.proves(r.people...)
	w.Pass(codeEvery)
	return r
}

// comes has somebody make an account under a name of their own, with a passkey, and prove their work address.
func (r *productsRoom) comes(alias, mailbox string) *productsTalker {
	r.w.T.Helper()
	work := mailbox + "@" + productsWork
	d := doorsUnnamed(r.w.Person(work), alias)
	Do(r.w, d.AddIdentifier, doorsWorkAddress(d))
	return &productsTalker{Device: d, alias: alias, work: work}
}

// proves has some of them prove their work address again, all at one moment, and come in.
func (r *productsRoom) proves(who ...*productsTalker) {
	r.w.T.Helper()
	for _, one := range who {
		one.Recently()
		one.Prove(one.Person.Code(one.work))
	}
	for _, one := range who {
		one.Enter(r.acme)
	}
}

// month lets one go by in which everybody uses the product. Those who still read their work mail are asked for a code
// from it, and for nothing else, and are in again.
func (r *productsRoom) month(who ...*productsTalker) {
	r.w.T.Helper()
	doorsUsedFor(productsMonth, append(r.devices(), r.acme.Founder)...)
	for _, one := range who {
		r.isAsked(one)
	}
	r.proves(who...)
}

// isAsked checks that somebody who proved a way of their own is asked for their work address, by its domain alone.
func (r *productsRoom) isAsked(who *productsTalker) {
	r.w.T.Helper()
	who.Recently()
	Equal(r.w.T, "what Acme asks of "+who.alias+" after a month", who.CannotEnter(r.acme, refusal.EntryMoreProof).Steps(),
		[]*pb.ProofStep{{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_EMAIL_CODE, Shown: productsWork}}}})
}

// devices are what the people of Acme hold.
func (r *productsRoom) devices() []*Device {
	devices := make([]*Device, len(r.people))
	for i, who := range r.people {
		devices[i] = who.Device
	}
	return devices
}

// works are the addresses that Acme gave its people.
func (r *productsRoom) works() []string {
	works := make([]string, len(r.people))
	for i, who := range r.people {
		works[i] = who.work
	}
	return works
}

// pages is everything the product shows somebody of themself, inside Acme and out of it.
func (who *productsTalker) pages() string {
	w := who.w
	w.T.Helper()
	who.Renew()
	return inWords(Do(w, who.GetCurrentUser, &pb.GetCurrentUserRequest{})) +
		inWords(Do(w, who.ListIdentifiers, &pb.ListIdentifiersRequest{})) +
		inWords(Do(w, who.ListMyTenants, &pb.ListMyTenantsRequest{})) +
		inWords(Do(w, who.ListMySessions, &pb.ListMySessionsRequest{})) +
		inWords(Do(w, who.ExportMyData, &pb.ExportMyDataRequest{})) +
		doorsSaid(w.T, who.Access)
}

// console is what the product's staff read of everybody: the accounts, and the audit list of the whole product.
func (r *productsRoom) console() string {
	w := r.w
	w.T.Helper()
	r.staff.SignIn(r.staff.Person.signsInWith()...) // Months may have passed.
	return inWords(Do(w, w.Product.signedInOwner().ListProjectUsers, &pb.ListProjectUsersRequest{ProjectId: w.Product.ID, Limit: 100})) +
		inWords(Do(w, r.staff.ListAuditEvents, &pb.ListAuditEventsRequest{Limit: 500}))
}

// unnamed reads everything that anybody can read, and checks that none of it says who is called what.
func (r *productsRoom) unnamed() {
	w := r.w
	w.T.Helper()
	works := r.works()
	for what, said := range attackedReads(r.acme) {
		for _, who := range r.people {
			if who != r.bob { // He knows his own address, and what he calls himself.
				attackedLearns(w, "what Acme's owner reads of its "+what, said, who.work, who.alias)
			}
		}
	}
	for _, letter := range w.Post.To("") {
		said := letter.From + letter.ReplyTo + letter.Subject + letter.Text + letter.HTML
		if !strings.HasSuffix(letter.To, "@"+productsWork) {
			attackedLearns(w, "a letter to "+letter.To, said, works...)
			continue
		}
		for _, who := range r.people {
			attackedLearns(w, "a letter that Acme can read", said, who.alias, who.Person.ID)
		}
	}
	for _, event := range w.Events.Heard("") {
		attackedLearns(w, "the event "+event.Type, fmt.Sprintf("%+v", event), works...)
	}
	attackedLearns(w, "the console of the product's staff", r.console(), works...)
	for _, who := range r.people {
		said := who.pages()
		attackedLearns(w, "what "+who.alias+" reads of their own account", said, works...)
		for _, other := range r.people {
			if other != who {
				attackedLearns(w, "what "+who.alias+" reads of their own account", said, other.alias)
			}
		}
	}
}

// leavesNoAddress checks that all that was done left no work address in a table or in a line of the log.
func (r *productsRoom) leavesNoAddress() {
	w := r.w
	w.T.Helper()
	w.Settle()
	for _, work := range r.works() {
		if in := w.Database.Holds(work); len(in) > 0 {
			w.T.Errorf("the work address %s is kept in %v", work, in)
		}
		if line := w.Log.Holds(work); line != "" {
			w.T.Errorf("the work address %s is in the log: %s", work, line)
		}
	}
}

// guest has Bob ask in somebody from outside, whom he knows by an address of her own, and she comes.
func (r *productsRoom) guest() {
	r.w.T.Helper()
	gail := r.w.Person(productsGailAt).SignUp()
	invited := r.acme.Admin().Invite(productsGailAt, doorsAsGuest)
	r.w.Pass(codeEvery)
	gail.Accept(invited, gail.Person.Code(productsGailAt))
	Equal(r.w.T, "what she is at Acme", gail.Enter(r.acme).Claims().TenantRole, identity.RoleGuest)
}

// report has somebody say that they never wanted the invitation Acme sent them.
func (r *productsRoom) report() {
	r.w.T.Helper()
	const frankAt = "frank@example.com"
	invited := r.acme.Admin().Invite(frankAt, doorsAsGuest)
	kitchen := r.w.Person(frankAt).Device("Kitchen")
	Do(r.w, kitchen.ReportInvitation, &pb.ReportInvitationRequest{Token: signInToken(r.w, invited.Letter.Report(r.w))})
	Equal(r.w.T, "how many reports Acme's list has", len(doorsAudit(r.acme.Admin(), "invitation_reported")), 1)
}

// omarLeaves shuts Omar's mailbox, as his work at Acme is over. He is in until the month is, and then no more. What he
// wrote stays under the name he made up, which the product shows to him alone beside his account.
func (r *productsRoom) omarLeaves() {
	w, omar := r.w, r.omar
	w.T.Helper()
	omar.Person.NoLongerReads(omar.work)
	omar.Enter(r.acme)
	r.month(r.bob, r.alice, r.eve)
	r.isAsked(omar)
	r.isStill(omar)

	// Whoever reads the mailbox now can prove it. Without a way of Omar's own that opens nothing, and says nothing.
	mailRoom := w.Person(omar.work).Device("Mail room")
	opened := mailRoom.SignIn(mailRoom.Person.Code(omar.work))
	Equal(w.T, "what his mailbox opens by itself", opened.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	asked := mailRoom.CannotEnter(r.acme, refusal.EntryMoreProof)
	Asks(w.T, asked.Steps(), pb.Way_WAY_PASSKEY)
	attackedLearns(w, "what whoever reads his mailbox is told",
		inWords(opened)+asked.Says+inWords(asked.Detail)+inWords(doorsCompanies(mailRoom)), omar.alias)
	r.isAsked(omar)
}

// isStill checks that somebody's account is theirs, under the name they made up.
func (r *productsRoom) isStill(who *productsTalker) {
	r.w.T.Helper()
	who.Works()
	Equal(r.w.T, "what the product calls "+who.alias,
		Do(r.w, who.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser().GetUsername(), who.alias)
}

// finds is what the product's staff find in the console for some words.
func (r *productsRoom) finds(words string) []*pb.ProjectUser {
	r.w.T.Helper()
	return Do(r.w, r.w.Product.signedInOwner().ListProjectUsers, &pb.ListProjectUsersRequest{
		ProjectId: r.w.Product.ID, Search: words, Limit: 100,
	}).GetUsers()
}

// staysUnnamed checks that the staff find somebody by the name they made up, without an address, and that they find
// nobody by the address.
func (r *productsRoom) staysUnnamed(who *productsTalker) {
	w := r.w
	w.T.Helper()
	found := r.finds(who.alias)
	if len(found) != 1 {
		w.T.Fatalf("the console finds %d accounts for %q, and must find one", len(found), who.alias)
	}
	Equal(w.T, "whom the console finds for "+who.alias, found[0].GetUserId(), who.Person.ID)
	Equal(w.T, "the address it shows for "+who.alias, found[0].GetEmail(), "")
	mailbox, _, _ := strings.Cut(who.work, "@")
	for _, words := range []string{who.work, mailbox + "@", "@" + productsWork, productsWork} {
		Equal(w.T, "how many accounts the console finds for "+words, len(r.finds(words)), 0)
	}
}

// productsTalkGoes is three months of colleagues who talk without names, read by everybody after each thing that
// happens.
func productsTalkGoes(t *testing.T) {
	r := newProductsRoom(t)
	everybody := func() { r.month(r.people...) }
	productsGoes(r.w, r.unnamed, everybody, r.guest, r.report, r.omarLeaves,
		func() { r.month(r.bob, r.alice, r.eve) })
	r.isAsked(r.omar)
	r.isStill(r.omar)
	r.staysUnnamed(r.omar)
	r.leavesNoAddress()
}

// productsRoles reads what each role is given, one after the other.
func productsRoles(t *testing.T) {
	r := newProductsRoom(t)
	w, id := r.w, r.acme.ID

	// A member learns nothing of the others from the service, not even how many there are.
	inside := r.alice.Enter(r.acme)
	Refused(w, inside.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: id}, connect.CodePermissionDenied, refusal.CallerTenantRole)
	Refused(w, inside.ListTenantAddresses, &pb.ListTenantAddressesRequest{TenantId: id}, connect.CodePermissionDenied, refusal.CallerTenantRole)
	Refused(w, inside.ListTenantAuditEvents, &pb.ListTenantAuditEventsRequest{TenantId: id}, connect.CodePermissionDenied, refusal.CallerTenantRole)
	Equal(t, "the address in her token", inside.Claims().Email, "")

	// The owner reads that there are four, and an account's id for each.
	admin := r.acme.Admin()
	members := Do(w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: id}).GetMembers()
	Equal(t, "how many people Acme's owner reads of", len(members), len(r.people))
	for _, member := range members {
		Equal(t, "the address beside a place", member.GetThrough(), "")
	}
	for _, line := range doorsAudit(admin, "") {
		if by := line.GetActorAddress(); by != "" && by != staffActor {
			t.Errorf("a line of the kind %q in Acme's audit list names %q", line.GetType(), by)
		}
	}

	// Whoever reads Acme's mail finds codes in it, and no other letter.
	for _, who := range r.people {
		for _, letter := range w.Post.To(who.work) {
			if letter.Kind != "sign_in_code" && letter.Kind != "add_address_code" {
				t.Errorf("a letter of the kind %q came to a work address", letter.Kind)
			}
		}
	}

	// The staff find an account by the made-up name, and a listener hears of accounts and places by their ids.
	for _, who := range r.people {
		r.staysUnnamed(who)
	}
	for _, event := range w.Events.Heard("") {
		if !strings.HasPrefix(event.Type, "domain.") { // What a domain's event has there is the domain.
			Equal(t, "the address in the event "+event.Type, event.Address, "")
		}
	}
	r.unnamed()
	r.leavesNoAddress()
}

// productsTimes has three people prove their work address at one moment. The mail says to whom the codes went, and
// Acme's lists say which accounts came in. Neither tells which of the three is which.
func productsTimes(t *testing.T) {
	r := newProductsRoom(t)
	w, three := r.w, []*productsTalker{r.alice, r.omar, r.eve}
	doorsUsedFor(productsMonth, append(r.devices(), r.acme.Founder)...)
	r.proves(r.bob)
	for _, who := range three {
		who.Recently()
	}
	w.Settle()

	admin := r.acme.Admin()
	shown := func() string {
		t.Helper()
		return inWords(Do(w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: r.acme.ID})) +
			inWords(Do(w, admin.ListTenantAddresses, &pb.ListTenantAddressesRequest{TenantId: r.acme.ID})) +
			inWords(doorsAudit(admin, "")) + fmt.Sprintf("%+v", w.Events.Heard(""))
	}
	before, came := shown(), map[*productsTalker]int{}
	proofs := make([]*Proof, len(three))
	for i, who := range three {
		came[who] = len(w.Post.To(who.work))
		proofs[i] = who.Begin(who.Person.Code(who.work), pb.ProofUse_PROOF_USE_SESSION)
	}
	Equal(t, "what Acme reads while three codes are on their way", shown(), before)

	// The letters are the same but for the address and the code.
	var letters []string
	for _, who := range three {
		sent := w.Post.To(who.work)[came[who]:]
		if len(sent) != 1 {
			t.Fatalf("%d letters came for one code", len(sent))
		}
		letter := sent[0]
		same := strings.NewReplacer(letter.Code(w), "the code", who.work, "the address")
		letters = append(letters, same.Replace(letter.Kind+letter.From+letter.ReplyTo+letter.Subject+letter.Text))
		Equal(t, "when the letter to one of them was sent", letter.Sent, w.Post.To(three[0].work)[came[three[0]]].Sent)
	}
	Equal(t, "how many different letters the three got", len(slices.Compact(letters)), 1)

	for i, who := range three {
		if proofs[i].Finish().GetProved() == nil {
			t.Fatalf("the code of %s did not prove their address", who.alias)
		}
	}
	Equal(t, "what Acme reads once the three proved their address", shown(), before)

	// They come in at one moment too, and Acme's list has the same line for each.
	for _, who := range three {
		who.Enter(r.acme)
	}
	var first *pb.TenantAuditEvent
	for _, who := range three {
		lines := doorsOf(who.Person, doorsWithoutIDs(doorsAudit(admin, "entered")))
		if len(lines) == 0 {
			t.Fatalf("Acme's list does not say that %s came in", who.alias)
		}
		line := lines[0]
		Equal(t, "whose the line is", line.GetActorUserId(), who.Person.ID)
		line.ActorUserId, line.TargetUserId, line.IpAddress = "", "", ""
		if first == nil {
			first = line
		}
		Same(t, "the line of one who came in, and that of another", line, first)
	}
	r.unnamed()
}

// productsAddressKey is the key that a product's digests are made with, and what the database has of it. It takes what
// only the host has to open it.
func productsAddressKey(w *World) (sealed, key string) {
	w.T.Helper()
	var version int
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		return conn.QueryRow(ctx, `
			SELECT config_json->'address_keys'->>'key_enc', (config_json->'address_keys'->>'version')::int
			FROM projects WHERE id = $1`, w.Product.ID).Scan(&sealed, &version)
	})
	Equal(w.T, "which key of the product's this is", version, 1)
	hosts, err := base64.StdEncoding.DecodeString(hostKey("secrets of projects"))
	if err != nil {
		w.T.Fatalf("reading the host's own key: %v", err)
	}
	key, err = service.NewProjectSecretVault(hosts).OpenRecordSecret(w.Product.ID, "address_keys:1", sealed)
	if err != nil {
		w.T.Fatalf("opening the key of the digests: %v", err)
	}
	return sealed, key
}

// productsGuesses are the digests of an address that somebody with a copy of the database can make: those that need no
// key, and those with something for a key that the copy has.
func productsGuesses(address string, known ...string) []string {
	var guesses []string
	for _, key := range append([]string{""}, known...) {
		keyed := hmac.New(sha256.New, []byte(key))
		keyed.Write([]byte(address))
		joined := sha256.Sum256([]byte(key + address))
		for _, sum := range [][]byte{keyed.Sum(nil), joined[:]} {
			guesses = append(guesses, hex.EncodeToString(sum), base64.StdEncoding.EncodeToString(sum), base64.RawURLEncoding.EncodeToString(sum))
		}
	}
	return guesses
}

// productsCopy has somebody go through a copy of the whole database with a list of everybody at Acme. No row fits
// anybody. With the key of the digests one would, and the key is not in the copy.
func productsCopy(t *testing.T) {
	r := newProductsRoom(t)
	w := r.w
	r.leavesNoAddress()
	Equal(t, "how many domains of Acme's the copy has", w.Database.Kept("domains", "domain = '"+productsWork+"'"), 1)

	sealed, key := productsAddressKey(w)
	var sought []traces
	for _, who := range r.people {
		for _, guess := range productsGuesses(who.work, w.Product.ID, r.acme.ID, who.Person.ID, sealed) {
			sought = append(sought, tracesOf(t, guess))
		}
	}
	for _, in := range w.Database.find(append(sought, tracesOf(t, key))...) {
		if len(in) > 0 {
			t.Errorf("the copy has a digest that anybody can make of a work address, or the key of the digests, in %v", in)
		}
	}
	if w.Log.Holds(key) != "" {
		t.Error("the key of the digests is in the log")
	}

	// Whoever has the key as well can ask of one address whether it is there, and whose it is.
	opened, err := base64.RawURLEncoding.DecodeString(key)
	if err != nil {
		t.Fatal("the key of the digests is not written as the service writes it")
	}
	for _, who := range r.people {
		keyed := hmac.New(sha256.New, opened)
		keyed.Write([]byte(who.work))
		value := base64.RawURLEncoding.EncodeToString(keyed.Sum(nil))
		Equal(t, "how many rows fit an address once the key is known",
			w.Database.Kept("identifiers", "value = '"+value+"' AND user_id = '"+who.Person.ID+"'"), 1)
	}
}

// productsSecondAccount has Alice make another account and prove the same address for it. It is refused while the first
// has it. Once she left Acme with the first, she is somebody new there, and nothing says that the two are one person.
func productsSecondAccount(t *testing.T) {
	r := newProductsRoom(t)
	w, alice := r.w, r.alice
	second := doorsUnnamed(w.Person(alice.work), "loud-gull")
	held := Refused(w, second.AddIdentifier, doorsWorkAddress(second), connect.CodeAlreadyExists, refusal.IdentifierHeld)
	attackedLearns(w, "the refusal of an address that another account has", held.Says+inWords(held.Detail), alice.alias, alice.Person.ID)
	Refused(w, second.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: r.acme.ID},
		connect.CodeFailedPrecondition, refusal.DomainJoinNoAddress)
	alice.Enter(r.acme)
	w.Pass(codeEvery)

	// It cannot come off the first account while her place hangs on it. She leaves, and the address goes with the place.
	alice.Recently()
	at := slices.IndexFunc(alice.identifiers(), func(i *pb.Identifier) bool {
		return i.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_EMAIL
	})
	if at < 0 {
		t.Fatal("the address she proved is not on her own list")
	}
	Refused(w, alice.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: alice.identifiers()[at].GetId()},
		connect.CodeFailedPrecondition, refusal.IdentifierHoldsPlace)
	left := Do(w, doorsAt(alice.Device, r.acme).RemoveTenantMember, &pb.RemoveTenantMemberRequest{
		TenantId: r.acme.ID, UserId: alice.Person.ID,
	})
	Equal(t, "how many addresses go with somebody who leaves", left.GetAddressesTakenBack(), int32(1))
	alice.CannotEnter(r.acme, refusal.TenantNotMember)
	r.isStill(alice)

	Do(w, second.AddIdentifier, doorsWorkAddress(second))
	second.Join(r.acme)
	w.Pass(codeEvery)
	second.Recently()
	second.Prove(second.Person.Code(alice.work))
	second.Enter(r.acme)

	admin := r.acme.Admin()
	Equal(t, "whether her first account is on Acme's list", admin.Place(alice.Person) == nil, true)
	Equal(t, "what her second account is at Acme", admin.Place(second.Person).GetRole(), identity.RoleMember)
	for _, line := range doorsAudit(admin, "") {
		productsApartIn(t, "a line of Acme's list", inWords(line), alice.Person, second.Person)
	}
	for _, event := range w.Events.Heard("") {
		productsApartIn(t, "the event "+event.Type, fmt.Sprintf("%+v", event), alice.Person, second.Person)
	}
	r.leavesNoAddress()
}

// productsApartIn checks that one text does not name two accounts of one person together.
func productsApartIn(t *testing.T, what, said string, one, other *Person) {
	t.Helper()
	if strings.Contains(said, one.ID) && strings.Contains(said, other.ID) {
		t.Errorf("%s has both accounts of one person in it: %s", what, said)
	}
}

// productsNewKey has the staff make a new key for the digests. An address goes on being one person's under both. Who
// proves theirs again in the next ninety days is kept under the new key. Omar does not, and his place ends with the old
// one until he proves it again.
func productsNewKey(t *testing.T) {
	r := newProductsRoom(t)
	w := r.w
	another := &pb.AdminSetProjectSecretRequest{ProjectId: w.Product.ID, Name: settings.SecretAddressKey}
	Do(w, w.Staffed().AdminSetProjectSecret, another)
	Refused(w, w.Staffed().AdminSetProjectSecret, another, connect.CodeFailedPrecondition, refusal.AddressKeyTooSoon)
	for _, who := range r.people {
		who.Enter(r.acme)
	}

	second := doorsUnnamed(w.Person(r.alice.work), "loud-gull")
	isHeld := func(when string) {
		t.Helper()
		held := Refused(w, second.AddIdentifier, doorsWorkAddress(second), connect.CodeAlreadyExists, refusal.IdentifierHeld)
		attackedLearns(w, "the refusal of her address "+when, held.Says+inWords(held.Detail), r.alice.alias, r.alice.Person.ID)
		w.Pass(codeEvery)
	}
	isHeld("while it is kept under the key from before")
	r.proves(r.bob, r.alice, r.eve)
	w.Pass(codeEvery)
	isHeld("once it is kept under the new key")

	// The key from before ends after ninety days, and with it what was kept under it alone. There may be a new one then.
	omar := r.omar
	for range 3 {
		r.month(r.bob, r.alice, r.eve)
	}
	omar.CannotEnter(r.acme, refusal.EntryAddressGone)
	Equal(t, "why his place is closed", omar.Opens()[r.acme.ID].GetPausedReason(), identity.PausedTakenBack)
	r.isStill(omar)
	Do(w, w.Staffed().AdminSetProjectSecret, another)

	Do(w, omar.AddIdentifier, doorsWorkAddress(omar.Device))
	Do(w, omar.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: r.acme.ID})
	w.Pass(codeEvery)
	r.proves(omar)

	r.unnamed()
	r.leavesNoAddress()
}

// productsAsksTheStaff has Acme ask the product who one of its people is. The staff can find the account by the name it
// goes by, and stop it. They cannot find whose it is, and cannot have the product begin to show it.
func productsAsksTheStaff(t *testing.T) {
	r := newProductsRoom(t)
	w, omar, owner := r.w, r.omar, r.w.Product.signedInOwner()
	r.staysUnnamed(omar)
	page := Do(w, owner.GetProjectUser, &pb.GetProjectUserRequest{ProjectId: w.Product.ID, UserId: omar.Person.ID})
	Equal(t, "the address on the page of his account", page.GetUser().GetEmail(), "")
	r.staff.Recently()
	of := &pb.ListAuditEventsRequest{TargetUserId: omar.Person.ID, Limit: 500}
	by := &pb.ListAuditEventsRequest{ActorUserId: omar.Person.ID, Limit: 500}
	attackedLearns(w, "what the staff read of what he did and what was done to him",
		inWords(Do(w, r.staff.ListAuditEvents, of))+inWords(Do(w, r.staff.ListAuditEvents, by)), omar.work)
	sealed, key := productsAddressKey(w)
	attackedLearns(w, "what the host's staff read of the key", inWords(Do(w, w.Staffed().AdminListProjectSecrets,
		&pb.AdminListProjectSecretsRequest{ProjectId: w.Product.ID})), sealed, key)

	for path, value := range map[string]any{
		"ways.addresses_kept": "all", "ways.address_in_tokens": true, "ways.addresses_listed": true,
	} {
		w.Product.RefusedSetting(path, value)
	}
	r.unnamed()

	r.staff.Recently()
	Do(w, r.staff.DeactivateUser, &pb.DeactivateUserRequest{
		UserId: omar.Person.ID, Reason: "What they wrote of a colleague was reported",
	})
	omar.Over("account_suspended")
	for what, said := range attackedReads(r.acme) {
		attackedLearns(w, "what Acme's owner reads of its "+what+" once he was stopped", said, omar.alias, omar.work)
	}
	r.staysUnnamed(omar)
	r.leavesNoAddress()
}
