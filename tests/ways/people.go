//go:build e2e || load

package ways

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

// Person is somebody a journey is about. They read the mail and texts that come to their names. They have an account
// only once a Device of theirs signed up, and what the service calls that account is ID.
type Person struct {
	w       *World
	product *Product
	// Names are the addresses and numbers they can read, the one they use first in front.
	Names []string
	ID    string
	// keys are what they made so far: the strongest is used where a change asks for a recent proof.
	keys []Key
}

// keeps remembers a key the person has, for Recently. A code is none, as another is sent each time, and an account at a
// company's own sign-in is none either, as it proves somebody to that company alone.
func (p *Person) keeps(key Key) {
	switch key.(type) {
	case Password, *Passkey, *Authenticator, *Account:
		if key.Way() != pb.Way_WAY_COMPANY && !slices.Contains(p.keys, key) {
			p.keys = append(p.keys, key)
		}
	}
}

// loses forgets the newest key of one kind, as somebody does who takes it away from their account.
func loses[K Key](p *Person) {
	if key, has := newestKey[K](p); has {
		p.keys = slices.DeleteFunc(p.keys, func(one Key) bool { return one == Key(key) })
	}
}

// newestKey is the key of one kind that a person got last, and whether they have one.
func newestKey[K Key](p *Person) (K, bool) {
	for _, key := range slices.Backward(p.keys) {
		if k, is := key.(K); is {
			return k, true
		}
	}
	var none K
	return none, false
}

// Person is somebody who reads these addresses and numbers. Nothing is known of them at the service yet.
func (w *World) Person(names ...string) *Person { return w.Product.Person(names...) }

// Person is somebody who uses this product. The same person may use two products, which do not know it.
func (p *Product) Person(names ...string) *Person {
	return &Person{w: p.w, product: p, Names: names}
}

// NowReads gives a person another address or number they can read, such as one an employer made.
func (p *Person) NowReads(name string) { p.Names = append(p.Names, name) }

// NoLongerReads takes one away, as an employer does with a mailbox. Whoever gets the mailbox next is another Person
// with the same name. A code that goes there from now on cannot be read by this one, so no journey signs in by a
// mailbox its person lost.
func (p *Person) NoLongerReads(name string) {
	p.w.T.Helper()
	left := slices.DeleteFunc(slices.Clone(p.Names), func(one string) bool { return strings.EqualFold(one, name) })
	if len(left) == len(p.Names) {
		p.w.T.Fatalf("%s cannot be taken from somebody who reads %v", name, p.Names)
	}
	p.Names = left
}

// Device is the product's app in one person's hand: signed out, signed in, or opening only companies. It is the
// contract's client with this session's token, for the person's own space.
type Device struct {
	w      *World
	Person *Person
	Client
	// Session is what signing in answered. It is nil while signed out.
	Session *pb.SignedIn
	Access  string
	Refresh string
	// Network is the address the device calls from, and Language what its app is set to.
	Network  string
	Language string
	Name     string
	// proved is when each way was last proved in this session.
	proved map[pb.Way]time.Time
	// answered are the headers of the last answer it got. The World's lock guards them.
	answered http.Header
}

// Device is a new device of a person's, signed out. It calls from a network of its own and under its name, so its
// session can be told from another.
func (p *Person) Device(name string) *Device {
	d := &Device{w: p.w, Person: p, Network: p.w.newNetwork(), Language: "en", Name: name}
	d.Client = identityv1connect.NewIdentityServiceClient(
		&http.Client{Transport: p.w.transport(d)}, "https://"+p.product.Host, connect.WithInterceptors(d.bearer()),
	)
	return d
}

// bearer sends the device's token with every call, as it is when the call is made. A device without one sends none.
func (d *Device) bearer() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, r connect.AnyRequest) (connect.AnyResponse, error) {
			if d.Access != "" {
				r.Header().Set("Authorization", "Bearer "+d.Access)
			}
			return next(ctx, r)
		}
	}
}

// deviceCounts is how many devices each World has so far, an *atomic.Uint32 by *World.
var deviceCounts sync.Map

// newNetwork is an address no other device of the World calls from.
func (w *World) newNetwork() string {
	count, known := deviceCounts.LoadOrStore(w, new(atomic.Uint32))
	if !known {
		w.T.Cleanup(func() { deviceCounts.Delete(w) })
	}
	return networkOf(count.(*atomic.Uint32).Add(1))
}

// Where the networks of devices are: in a range that is kept for examples, and those of a crowd in one that is kept
// for measuring, which has room for them.
const (
	exampleNetworks uint32 = 198<<24 | 51<<16 | 100<<8
	exampleRoom     uint32 = 254
	crowdNetworks   uint32 = 198<<24 | 18<<16
	crowdRoom       uint32 = 1 << 17
)

// networkOf is the address of the nth device of a World, the first being 1.
func networkOf(n uint32) string {
	at := exampleNetworks + n
	if n > exampleRoom {
		at = crowdNetworks + n%crowdRoom
	}
	var address [4]byte
	binary.BigEndian.PutUint32(address[:], at)
	return netip.AddrFrom4(address).String()
}

// SignUp makes an account by a code to the person's first name, on a new device.
func (p *Person) SignUp() *Device {
	d := p.Device("Laptop")
	d.SignUp(p.Code(p.Names[0]))
	return d
}

// Asking changes what a proof is started with, such as its company or the page it returns to.
type Asking func(*pb.StartProofRequest)

// At asks for a way into one company, so its own sign-in is offered.
func At(c *Company) Asking {
	return func(r *pb.StartProofRequest) { r.TenantId = c.ID }
}

// Invited says the app was opened by an invitation's link.
func Invited(token string) Asking {
	return func(r *pb.StartProofRequest) { r.InvitationToken = token }
}

// Proof is one that was started on a device and not yet answered.
type Proof struct {
	d     *Device
	key   Key
	Asked *pb.StartProofResponse
	// chooses is set once the proof holds and the service asks only whose account it opens, or whether to make one.
	chooses atomic.Bool
}

// Begin starts a proof with a key, for one use. The service sends a name one code a minute, so a journey that asks for
// another lets that pass.
func (d *Device) Begin(key Key, use pb.ProofUse, asking ...Asking) *Proof {
	d.w.T.Helper()
	return d.begun(key, Do(d.w, d.StartProof, d.beginning(key, use, asking...)))
}

// beginning is what the app sends to begin a proof with a key.
func (d *Device) beginning(key Key, use pb.ProofUse, asking ...Asking) *pb.StartProofRequest {
	r := &pb.StartProofRequest{Use: use, Product: d.Person.product.ID, Language: d.Language}
	key.Start(r)
	for _, change := range asking {
		change(r)
	}
	return r
}

// begun is the proof the service started, which must have an id and say how long it can be answered.
func (d *Device) begun(key Key, asked *pb.StartProofResponse) *Proof {
	d.w.T.Helper()
	if asked.GetProofId() == "" {
		d.w.T.Fatalf("a proof with %T was started and has no id", key)
	}
	if until, now := asked.GetExpiresAt().AsTime(), d.w.Clock.Now(); !until.After(now) {
		d.w.T.Fatalf("a proof with %T was started at %v and can be answered until %v", key, now, until)
	}
	return &Proof{d: d, key: key, Asked: asked}
}

// CannotBegin tries to start a proof that must be refused.
func (d *Device) CannotBegin(key Key, use pb.ProofUse, code connect.Code, reason refusal.Reason, asking ...Asking) *Refusal {
	d.w.T.Helper()
	return Refused(d.w, d.StartProof, d.beginning(key, use, asking...), code, reason)
}

// Finishing changes what a proof is answered with, such as making an account.
type Finishing func(*pb.FinishProofRequest)

// MakingAnAccount says that a name nobody has gets an account.
func MakingAnAccount(r *pb.FinishProofRequest) { r.MakeAccount = true }

// As picks one of the accounts a proof opens.
func As(who *Person) Finishing {
	return func(r *pb.FinishProofRequest) { r.PickUserId = who.ID }
}

// Finish answers a proof and returns what it led to: signed in, more to prove, proved, a name nobody has, or accounts
// to pick from. It does not take a session: SignIn does.
//
// After a name nobody has, or accounts to pick from, the proof holds already. Finish it again with MakingAnAccount or
// As, and only that is sent.
func (p *Proof) Finish(finishing ...Finishing) *pb.FinishProofResponse {
	p.d.w.T.Helper()
	answer := Do(p.d.w, p.d.FinishProof, p.answering(finishing))
	p.led(answer)
	return answer
}

// Try answers a proof that may be refused. It may be used on any goroutine.
func (p *Proof) Try(finishing ...Finishing) (*pb.FinishProofResponse, *Refusal) {
	p.d.w.T.Helper()
	answer, refused := Try(p.d.w, p.d.FinishProof, p.answering(finishing))
	if refused != nil {
		return nil, refused
	}
	p.led(answer)
	return answer, nil
}

// answering is what the app sends to finish the proof: what the key answers, and the changes asked for.
func (p *Proof) answering(finishing []Finishing) *pb.FinishProofRequest {
	p.d.w.T.Helper()
	changed := func(r *pb.FinishProofRequest) *pb.FinishProofRequest {
		for _, change := range finishing {
			change(r)
		}
		return r
	}
	if p.chooses.Load() {
		choice := changed(&pb.FinishProofRequest{ProofId: p.Asked.GetProofId()})
		if choice.GetPickUserId() != "" || choice.GetMakeAccount() {
			return choice
		}
	}
	r := &pb.FinishProofRequest{ProofId: p.Asked.GetProofId()}
	p.key.Answer(p.d.w, p.Asked, r)
	return changed(r)
}

// tokenStart is how every token the service signs begins: its header, which names how it is signed.
const tokenStart = "eyJhbGciOi"

// led takes note of what the proof led to. Only a session and a use come with a token.
func (p *Proof) led(answer *pb.FinishProofResponse) {
	p.d.w.T.Helper()
	switch answer.GetResult().(type) {
	case *pb.FinishProofResponse_SignedIn, *pb.FinishProofResponse_Proved:
		return
	case *pb.FinishProofResponse_Unheld, *pb.FinishProofResponse_Pick:
		p.chooses.Store(true)
	case nil:
		p.d.w.T.Errorf("a proof with %T was answered, and led to nothing", p.key)
	}
	if strings.Contains(inWords(answer), tokenStart) {
		p.d.w.T.Errorf("a proof with %T led to %s, and came with a token", p.key, ledTo(answer))
	}
}

// ledTo says what a proof led to, without the tokens that came with it.
func ledTo(answer *pb.FinishProofResponse) string {
	switch result := answer.GetResult().(type) {
	case *pb.FinishProofResponse_SignedIn:
		return "a session"
	case *pb.FinishProofResponse_Next:
		return "more to prove: " + inWords(result.Next)
	case *pb.FinishProofResponse_Proved:
		return "a proof"
	case *pb.FinishProofResponse_Unheld:
		return "a name that is no account's yet"
	case *pb.FinishProofResponse_Pick:
		return "a choice of " + strconv.Itoa(len(result.Pick.GetAccounts())) + " accounts"
	default:
		return "nothing"
	}
}

// lead is how far the keys of a sign-in led.
type lead struct {
	// answer is the last one, unless the service refused.
	answer *pb.FinishProofResponse
	// refused is why it went no further, and sent what began the proof that was refused.
	refused *Refusal
	sent    *pb.StartProofRequest
	// left are the keys that no step asked for.
	left []Key
	// proved is when each way was proved.
	proved map[pb.Way]time.Time
}

// goes signs in as far as the keys lead. The first begins, and each of the others is proved when a step asks for one
// of its kind. Where a proof opens several accounts, it picks this person's. It keeps nothing on the device.
func (d *Device) goes(keys []Key, finishing ...Finishing) lead {
	d.w.T.Helper()
	if len(keys) == 0 {
		d.w.T.Fatal("nobody signs in without a key")
	}
	key, after := keys[0], ""
	on := lead{left: slices.Clone(keys[1:]), proved: map[pb.Way]time.Time{}}
	for {
		on.sent = d.beginning(key, pb.ProofUse_PROOF_USE_SIGN_IN, func(r *pb.StartProofRequest) { r.AfterProofId = after })
		asked, refused := Try(d.w, d.StartProof, on.sent)
		if refused != nil {
			on.answer, on.refused = nil, refused
			return on
		}
		p := d.begun(key, asked)
		on.answer, on.refused = p.Try(finishing...)
		if on.answer.GetPick() != nil {
			on.answer, on.refused = p.Try(As(d.Person))
		}
		if on.refused != nil {
			return on
		}
		on.proved[key.Way()] = d.w.Clock.Now()
		fits := slices.IndexFunc(on.left, func(k Key) bool { return stepTakes(on.answer.GetNext(), k) })
		if fits < 0 {
			return on
		}
		key, after = on.left[fits], on.answer.GetProofId()
		on.left = slices.Delete(on.left, fits, fits+1)
	}
}

// stepTakes says whether a key is of a kind the step asks for.
func stepTakes(step *pb.ProofStep, key Key) bool {
	return slices.ContainsFunc(step.GetAnyOf(), func(o *pb.WayOption) bool { return o.GetWay() == key.Way() })
}

// opened is the session the keys open. Anything else fails the test, and so does a key that nobody asked for.
func (d *Device) opened(keys []Key, finishing ...Finishing) (*pb.SignedIn, lead) {
	d.w.T.Helper()
	on := d.goes(keys, finishing...)
	session := on.answer.GetSignedIn()
	switch {
	case on.refused != nil:
		d.w.T.Fatalf("signing in with %s was refused: %v, %s (%s)", keyNames(keys), on.refused.Code, on.refused.Says, on.refused.Reason)
	case session == nil:
		d.w.T.Fatalf("signing in with %s led to %s", keyNames(keys), ledTo(on.answer))
	case len(on.left) > 0:
		d.w.T.Fatalf("signing in with %s took no %s", keyNames(keys), keyNames(on.left))
	}
	return session, on
}

// keyNames names the ways of some keys, and nothing that is in them.
func keyNames(keys []Key) string {
	names := make([]string, len(keys))
	for i, key := range keys {
		names[i] = key.Way().String()
	}
	return strings.Join(names, ", ")
}

// keep puts a session that was opened on this device.
func (d *Device) keep(session *pb.SignedIn, on lead, keys []Key) {
	d.w.T.Helper()
	d.Person.ID = session.GetUser().GetId()
	d.Session, d.proved = session, on.proved
	d.holds(session.GetAccessToken(), session.GetRefreshToken())
	for _, key := range keys {
		d.Person.keeps(key)
	}
}

// holds puts new tokens on this device.
func (d *Device) holds(access, refresh string) {
	d.w.T.Helper()
	if access == "" || refresh == "" {
		d.w.T.Fatalf("a session on %q came without its two tokens", d.Name)
	}
	d.w.secret("an access token", access)
	d.w.secret("a refresh token", refresh)
	d.Access, d.Refresh = access, refresh
}

// SignUp makes an account with a key and keeps its session on this device. Keys after the first are proved as they are
// asked for. An account that was there already fails the test.
func (d *Device) SignUp(keys ...Key) *pb.SignedIn {
	d.w.T.Helper()
	session, on := d.opened(keys, MakingAnAccount)
	if !session.GetNewAccount() {
		d.w.T.Fatalf("signing up with %s made no account: there was one already", keyNames(keys))
	}
	d.keep(session, on, keys)
	return session
}

// SignIn opens the person's account on this device. Keys after the first are proved as they are asked for. Where the
// first opens several accounts, this person's is picked.
//
// A name nobody has gets an account at once, so an account that was just made fails the test, as another person's does.
// Somebody whose account was made for them learns its id here. It is new to them when they first open it, which is no
// second account.
func (d *Device) SignIn(keys ...Key) *pb.SignedIn {
	d.w.T.Helper()
	session, on := d.opened(keys)
	who := session.GetUser().GetId()
	switch {
	case session.GetNewAccount() && d.Person.ID != who:
		d.w.T.Fatalf("signing in with %s made an account, and must find one", keyNames(keys))
	case d.Person.ID != "" && d.Person.ID != who:
		d.w.T.Fatalf("signing in with %s opened the account %s, and this person's is %s", keyNames(keys), who, d.Person.ID)
	}
	d.keep(session, on, keys)
	return session
}

// CannotSignIn tries to sign in and must be refused at the last of its keys. Nothing is opened: a device that was
// signed in stays as it was.
func (d *Device) CannotSignIn(code connect.Code, reason refusal.Reason, keys ...Key) *Refusal {
	d.w.T.Helper()
	on := d.goes(keys)
	refused := on.refused
	if refused == nil {
		d.w.T.Fatalf("signing in with %s must be refused with %v (%s), and led to %s", keyNames(keys), code, reason, ledTo(on.answer))
	}
	if len(on.left) > 0 {
		d.w.T.Errorf("signing in with %s was refused before it came to %s", keyNames(keys), keyNames(on.left))
	}
	if refused.Code != code || refused.Reason != reason {
		d.w.T.Errorf("signing in with %s was refused with %v (%s), and must be with %v (%s). It says %q",
			keyNames(keys), refused.Code, refused.Reason, code, reason, refused.Says)
	}
	if refused.Says == "" {
		d.w.T.Errorf("signing in with %s was refused with %v (%s) and no sentence", keyNames(keys), refused.Code, refused.Reason)
	}
	if told := toldTooMuch(refused, inWords(on.sent)); told != "" {
		d.w.T.Errorf("the refusal to sign in with %s tells %q, which was not typed. It says %q", keyNames(keys), told, refused.Says)
	}
	return refused
}

// Prove shows this session another key, so it may enter what asks for it, or change what asks for a recent one. The
// session stays the same one, and so does its refresh token.
func (d *Device) Prove(key Key) *pb.Proved {
	d.w.T.Helper()
	answer := d.Begin(key, pb.ProofUse_PROOF_USE_SESSION).Finish()
	proved := answer.GetProved()
	if proved == nil {
		d.w.T.Fatalf("proving %s to a session led to %s", keyNames([]Key{key}), ledTo(answer))
	}
	if access := proved.GetAccessToken(); access != "" {
		d.holds(access, d.Refresh)
	}
	if d.proved == nil {
		d.proved = map[pb.Way]time.Time{}
	}
	d.proved[key.Way()] = d.w.Clock.Now()
	d.Person.keeps(key)
	return proved
}

// Shown proves a key for one call and returns the proof's id, for calls that take one: adding a name, merging,
// accepting an invitation.
func (d *Device) Shown(key Key) string {
	d.w.T.Helper()
	p := d.Begin(key, pb.ProofUse_PROOF_USE_ONE_CALL)
	answer := p.Finish()
	if answer.GetProved() == nil {
		d.w.T.Fatalf("proving %s for one call led to %s", keyNames([]Key{key}), ledTo(answer))
	}
	if answer.GetProofId() != p.Asked.GetProofId() {
		d.w.T.Fatalf("proving %s for one call answered for another proof", keyNames([]Key{key}))
	}
	return answer.GetProofId()
}

// Add gives the account one more name it signs in by, and not as the main one. The account's list must have it once.
func (d *Device) Add(key Key) *pb.Identifier {
	d.w.T.Helper()
	added := Do(d.w, d.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: d.Shown(key), Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN,
	}).GetIdentifier()
	times := 0
	for _, i := range d.identifiers() {
		if i.GetKind() == added.GetKind() && i.GetProvider() == added.GetProvider() && strings.EqualFold(i.GetValue(), added.GetValue()) {
			times++
		}
	}
	if times != 1 {
		d.w.T.Fatalf("the account has %s %d times, and must have it once", added.GetValue(), times)
	}
	return added
}

// identifiers are the caller's own, as the page of the account lists them.
func (d *Device) identifiers() []*pb.Identifier {
	d.w.T.Helper()
	return Do(d.w, d.ListIdentifiers, &pb.ListIdentifiersRequest{}).GetIdentifiers()
}

// Has returns the caller's identifier with this value, or nil. An address comes before a username that says the same, as
// an account has both where a company made it. An account at a provider goes by the address it named, and comes only
// where that address is not a name of its own.
func (d *Device) Has(name string) *pb.Identifier {
	d.w.T.Helper()
	var names, usernames, accounts []*pb.Identifier
	for _, i := range d.identifiers() {
		if !strings.EqualFold(i.GetValue(), name) {
			continue
		}
		switch i.GetKind() {
		case pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, pb.IdentifierKind_IDENTIFIER_KIND_COMPANY:
			accounts = append(accounts, i)
		case pb.IdentifierKind_IDENTIFIER_KIND_USERNAME:
			usernames = append(usernames, i)
		default:
			names = append(names, i)
		}
	}
	found := names
	if len(found) == 0 {
		found = usernames
	}
	if len(found) == 0 {
		found = accounts
	}
	switch len(found) {
	case 0:
		return nil
	case 1:
		return found[0]
	}
	d.w.T.Fatalf("the account has %s %d times", name, len(found))
	return nil
}

// Works checks that the session is open as a person notices it: the app gets new tokens, and the account's own page
// loads with them. The app asks for the tokens first, as the ones it has may have run out while nobody used it.
func (d *Device) Works() {
	d.w.T.Helper()
	d.Renew()
	who := Do(d.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser().GetId()
	if who != d.Person.ID {
		d.w.T.Errorf("the session on %q shows the account %s, and it is %s that signed in", d.Name, who, d.Person.ID)
	}
}

// Over checks that the session has ended: its token passes no call and its refresh token brings no other. why is one of
// identity.EndReasons, which the log has. Whoever holds the tokens is told that the session is over and not why.
func (d *Device) Over(why string) {
	d.w.T.Helper()
	_, refused := Try(d.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{})
	switch {
	case refused == nil:
		d.w.T.Fatalf("the session on %q must be over, and its token still passes", d.Name)
	case refused.Code != connect.CodeUnauthenticated:
		d.w.T.Errorf("the token of a session that is over was refused with %v (%s), and must be with %v",
			refused.Code, refused.Reason, connect.CodeUnauthenticated)
	}

	before := d.endedFor(why)
	renewal := &pb.RefreshTokenRequest{RefreshToken: d.Refresh}
	Refused(d.w, d.RefreshToken, renewal, connect.CodeUnauthenticated, refusal.SessionOver)
	if d.endedFor(why) != before+1 {
		d.w.T.Errorf("the session on %q must have ended for %q, and the log does not say so", d.Name, why)
	}
}

// endedFor is how many refusals the log has of sessions that had ended for this reason.
func (d *Device) endedFor(why string) int { return d.w.Log.Count(refusal.MsgRPC, "why", why) }

// Opens returns what this session opens, by company.
func (d *Device) Opens() map[string]*pb.UserTenant {
	d.w.T.Helper()
	opens := map[string]*pb.UserTenant{}
	for _, tenant := range Do(d.w, d.ListMyTenants, &pb.ListMyTenantsRequest{}).GetTenants() {
		if _, twice := opens[tenant.GetTenantId()]; twice {
			d.w.T.Errorf("a session's list has the company %s twice", tenant.GetTenantId())
		}
		opens[tenant.GetTenantId()] = tenant
	}
	return opens
}

// MakePasskey registers a passkey on this device and returns it as a key, which the person has from then on. The
// service asks for a recent proof, and Recently gives one.
func (d *Device) MakePasskey(name string) *Passkey {
	d.w.T.Helper()
	begun := Do(d.w, d.BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: name})
	passkey, credential := newPasskey(d.w, begun.GetOptionsJson())
	Do(d.w, d.CompletePasskeyRegistration, &pb.CompletePasskeyRegistrationRequest{
		ChallengeId: begun.GetChallengeId(), CredentialJson: credential, DeviceName: name,
	})
	d.Person.keeps(passkey)
	return passkey
}

// MakeAuthenticator sets up an authenticator app and returns it as a key, with its recovery codes. Signing in takes two
// steps from then on.
func (d *Device) MakeAuthenticator() *Authenticator {
	d.w.T.Helper()
	begun := Do(d.w, d.BeginTotpSetup, &pb.BeginTotpSetupRequest{})
	app := d.scans(begun.GetQrCodeUri())
	if app.Secret != begun.GetSecret() {
		d.w.T.Error("the secret of an authenticator is one in the picture and another in words")
	}
	app.Recovery = begun.GetRecoveryCodes()
	for _, code := range app.Recovery {
		d.w.secret("a recovery code", code)
	}
	if different := len(slices.Compact(slices.Sorted(slices.Values(app.Recovery)))); different != recoveryCodeCount || len(app.Recovery) != recoveryCodeCount {
		d.w.T.Errorf("an authenticator came with %d recovery codes, %d of them different, and must have %d", len(app.Recovery), different, recoveryCodeCount)
	}
	if !Do(d.w, d.VerifyTotpSetup, &pb.VerifyTotpSetupRequest{Code: app.Now()}).GetVerified() {
		d.w.T.Fatal("the first code of an authenticator was taken, and the authenticator was not")
	}
	d.Person.keeps(app)
	return app
}

// recoveryCodeCount is how many recovery codes come with an authenticator.
const recoveryCodeCount = 10

// scans reads the picture of an authenticator's setup as the app does. The app lists it under the product's name, or
// under the name the host gives its own projects there.
func (d *Device) scans(picture string) *Authenticator {
	d.w.T.Helper()
	address, err := url.Parse(picture)
	if err != nil {
		d.w.T.Fatal("the picture of an authenticator holds no address") // Its error would print the secret.
	}
	if address.Scheme != "otpauth" || address.Host != "totp" {
		d.w.T.Fatalf("the picture of an authenticator is for %s://%s, and no app reads that", address.Scheme, address.Host)
	}
	query, label, product := address.Query(), strings.TrimPrefix(address.Path, "/"), d.Person.product.listedAs()
	d.w.secret("the secret of an authenticator", query.Get("secret"))
	if issuer, account, _ := strings.Cut(label, ":"); issuer != product || query.Get("issuer") != product || strings.TrimSpace(account) == "" {
		d.w.T.Errorf("an app lists the authenticator as %q of %q, and it is an account of %s", label, query.Get("issuer"), product)
	}
	return &Authenticator{w: d.w, Secret: query.Get("secret"), Label: label}
}

// SetPassword gives the account a password and returns it as a key with the person's first address. Somebody who has
// one types the old one. Somebody who has none asks for a mail to set one, and that needs an address.
//
// Every session of the account ends with that, so the person signs in here again: with the new password, and with their
// authenticator where they have one.
func (d *Device) SetPassword(secret string) Key {
	d.w.T.Helper()
	address := slices.IndexFunc(d.Person.Names, func(name string) bool { return !isNumber(name) })
	if address < 0 {
		d.w.T.Fatalf("a password goes with an address, and this person has only %v", d.Person.Names)
	}
	key := Password{Name: d.Person.Names[address], Secret: secret}
	if old, had := newestKey[Password](d.Person); had {
		Do(d.w, d.ChangePassword, &pb.ChangePasswordRequest{CurrentPassword: old.Secret, NewPassword: secret})
	} else {
		d.setsByMail(key)
	}
	d.w.secret("the password of "+key.Name, secret)
	keys := []Key{key}
	if app, has := newestKey[*Authenticator](d.Person); has {
		keys = append(keys, app)
	}
	d.SignIn(keys...)
	return key
}

// setsByMail sets a password by the link in a mail, as somebody does who has none or forgot it.
func (d *Device) setsByMail(key Password) {
	d.w.T.Helper()
	before := len(d.w.Post.To(key.Name))
	Do(d.w, d.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: key.Name})
	letters := d.w.Post.To(key.Name)
	if came := len(letters) - before; came != 1 {
		d.w.T.Fatalf("%d letters came to %s for a new password, and one must", came, key.Name)
	}
	link, err := url.Parse(letters[before].Link(d.w))
	if err != nil {
		d.w.T.Fatal("the link for a new password is no address") // Its error would print the link.
	}
	token := link.Query().Get("token")
	d.w.secret("the link for a new password", token)
	Do(d.w, d.ConfirmPasswordReset, &pb.ConfirmPasswordResetRequest{Token: token, NewPassword: key.Secret})
}

// Recently proves the strongest key the person has, unless this session proved it within the product's recent time: a
// passkey, else a password or a code to a name of their own, with the authenticator where they have one. So a change to
// the ways in passes afterwards, and one that asks for two steps.
func (d *Device) Recently() {
	d.w.T.Helper()
	first, second := d.stale(recentLeast)
	if first || second {
		// The next call may come a minute later, and the proof must still be new then.
		first, second = d.stale(d.recentTime() - recentLeast)
	}
	if !first && !second {
		return
	}
	d.Renew() // The token may have run out with the proof.
	if first {
		d.Prove(d.firstStep())
	}
	if second {
		app, _ := newestKey[*Authenticator](d.Person)
		d.Prove(app)
	}
}

// Again proves what Recently does, however new the last proof is. A company asks it of somebody it lets back in: what
// a session proved before its visit there was ended never counts at that door again.
func (d *Device) Again() {
	d.w.T.Helper()
	d.w.Pass(codeEvery)
	d.Renew()
	d.Prove(d.firstStep())
	if app, has := newestKey[*Authenticator](d.Person); has {
		d.Prove(app)
	}
}

// provedWithin says whether this session proved one of the ways within a time.
func (d *Device) provedWithin(within Span, ways ...pb.Way) bool {
	since := d.w.Clock.Now().Add(-within)
	return slices.ContainsFunc(ways, func(one pb.Way) bool {
		at, was := d.proved[one]
		return was && !at.Before(since)
	})
}

// stale says what this session did not prove within a time: the person's first step, and the authenticator that goes
// with any but a passkey.
func (d *Device) stale(within Span) (first, second bool) {
	proved := func(ways ...pb.Way) bool { return d.provedWithin(within, ways...) }
	if _, has := newestKey[*Passkey](d.Person); has {
		return !proved(pb.Way_WAY_PASSKEY), false
	}
	_, has := newestKey[*Authenticator](d.Person)
	return !proved(pb.Way_WAY_PASSWORD, pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PHONE_CODE, pb.Way_WAY_PROVIDER),
		has && !proved(pb.Way_WAY_AUTHENTICATOR)
}

// recentLeast is the shortest a product may make its recent time.
const recentLeast = time.Minute

// recentTime is how new a proof must be for a change to the ways in. It is the owner who reads the product's settings,
// for which they need such a proof themselves, so theirs is held to the shortest there may be.
func (d *Device) recentTime() Span {
	d.w.T.Helper()
	product := d.Person.product
	if product.Owner == nil || product.Owner == d {
		return recentLeast
	}
	seconds := settings.DefaultWays().Times.RecentSeconds
	if err := json.Unmarshal(product.Setting("ways.times.recent_seconds"), &seconds); err != nil {
		d.w.T.Fatalf("reading the recent time of %s: %v", product.Name, err)
	}
	return time.Duration(seconds) * time.Second
}

// firstStep is the strongest key that says who the person is: a passkey, else a password, else a code to a name of the
// account that they read, their own before one that is a company's, else their account at a provider.
func (d *Device) firstStep() Key {
	d.w.T.Helper()
	if passkey, has := newestKey[*Passkey](d.Person); has {
		return passkey
	}
	if password, has := newestKey[Password](d.Person); has {
		return password
	}
	var companys Key
	held := d.identifiers()
	for _, name := range d.Person.Names {
		at := slices.IndexFunc(held, func(i *pb.Identifier) bool { return getsCodes(i) && strings.EqualFold(i.GetValue(), name) })
		if at < 0 {
			continue
		}
		if held[at].GetTenantId() == "" && held[at].GetUnderTenantId() == "" {
			return d.Person.Code(name)
		}
		if companys == nil {
			companys = d.Person.Code(name)
		}
	}
	if companys != nil {
		return companys
	}
	account, has := newestKey[*Account](d.Person)
	if !has {
		d.w.T.Fatalf("somebody who reads %v has no key to prove", d.Person.Names)
	}
	return account
}

// getsCodes says whether an identifier is an address or a number that signs in now.
func getsCodes(i *pb.Identifier) bool {
	name := i.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_EMAIL || i.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_PHONE
	return name && i.GetUse() == pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN &&
		i.GetTakenBackAt() == nil && !i.GetOffered() && !i.GetSuspended()
}

// Renew asks for new tokens for the person's own space, as an app does when its token runs out. The refresh token it
// sent is used up. For as long as the project answers a lost reply again, whoever sends it once more gets a token of
// their own. After that they are taken for a thief and the session ends, unless nobody ever used what was given for it.
func (d *Device) Renew() {
	d.w.T.Helper()
	renewed := Do(d.w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh})
	if renewed.GetRefreshToken() == d.Refresh {
		d.w.T.Fatalf("the session on %q was renewed and kept its refresh token", d.Name)
	}
	d.holds(renewed.GetAccessToken(), renewed.GetRefreshToken())
}

// SignOut ends this session, as the app's button does.
func (d *Device) SignOut() {
	d.w.T.Helper()
	Do(d.w, d.Logout, &pb.LogoutRequest{RefreshToken: d.Refresh})
}
