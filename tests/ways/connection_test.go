//go:build e2e

package ways

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestACompanyConnectsItsOwnSignIn connects a company's own provider, tries it, and makes it the only way in.
func TestACompanyConnectsItsOwnSignIn(t *testing.T) {
	t.Parallel()
	w := New(t)
	const (
		bobAt, labsAt = "bob@acme.example", "bob@acmelabs.example"
		aliceAt       = "alice@acme.example"
	)
	bob := w.Person(bobAt)
	acme := w.Company("Acme", bob, "acme.example")
	bob.NowReads(labsAt)
	acme.Founder.Add(bob.Code(labsAt))
	admin := acme.Admin()

	alice := w.Person("alice@example.com", aliceAt)
	laptop := alice.SignUp()
	doorsJoins(admin, laptop, aliceAt)
	omar := w.Person("omar@example.com", "omar@acme.example")
	office := omar.SignUp()
	office.MakePasskey("Office")
	doorsJoins(admin, office, "omar@acme.example", connectionAsAdmin)
	dana := w.Person("dana@example.com", "dana@acme.example")
	doorsJoins(admin, dana.SignUp(), "dana@acme.example")
	connectionOwner(acme, dana)

	// While no sign-in of its own is on, no rule can take that alone.
	alone := Members(Ways(pb.Way_WAY_COMPANY))
	admin.CannotSetRule(refusal.RuleNeedsConnection, alone)

	// Only an owner sets one up, and with a proof made just now.
	idp := acme.signIn(false)
	domain := connectionDomain(admin, "acme.example")
	saving := connectionSaving(idp, domain)
	Refused(w, doorsAt(office, acme).SetSignInConnection, saving, connect.CodePermissionDenied, refusal.CallerTenantRole)
	w.Pass(time.Hour)
	for _, d := range []*Device{acme.Founder, laptop, office} {
		d.Renew()
	}
	old := Refused(w, acme.Founder.Enter(acme).SetSignInConnection, saving, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(t, old.Steps(), pb.Way_WAY_PASSKEY)
	admin = acme.Admin()

	// An address that many organisations share needs the claim that names Acme's, and one inside a private network is
	// never asked.
	shared := proto.CloneOf(saving)
	shared.GetConnection().GetOidc().Issuer = "https://accounts.google.com"
	unnamed := Refused(w, admin.SetSignInConnection, shared, connect.CodeInvalidArgument, refusal.ConnectionIssuerShared)
	if !strings.Contains(unnamed.Says, "hd") {
		t.Errorf("a shared provider was refused, and the refusal does not name the claim hd: %q", unnamed.Says)
	}
	inside := proto.CloneOf(saving)
	inside.GetConnection().GetOidc().Issuer = "https://10.0.0.5"
	Refused(w, admin.SetSignInConnection, inside, connect.CodeFailedPrecondition, refusal.ConnectionUnreachable)
	Equal(t, "how many sign-ins there are after the refusals", len(connectionListed(admin)), 0)

	// What he saves is a draft. No button shows it, and it signs nobody in, whoever they are.
	draft := Do(w, admin.SetSignInConnection, saving).GetConnection()
	Equal(t, "the state of a sign-in that was just set up", draft.GetState(), pb.ConnectionState_CONNECTION_STATE_DRAFT)
	Equal(t, "the answer to the same again", Do(w, admin.SetSignInConnection, saving).GetConnection(), draft)
	idp.Connection = draft
	phone := alice.Device("Phone")
	Equal(t, "the buttons for an address while there is only a draft",
		len(connectionButtons(phone, &pb.FindWaysRequest{Address: aliceAt})), 0)
	Equal(t, "the buttons of Acme while there is only a draft",
		len(connectionButtons(phone, &pb.FindWaysRequest{TenantId: acme.ID})), 0)
	phone.CannotBegin(idp.Account(aliceAt), pb.ProofUse_PROOF_USE_SIGN_IN, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	laptop.CannotBegin(idp.Account(aliceAt), pb.ProofUse_PROOF_USE_SESSION, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	office.CannotBegin(idp.Account("omar@acme.example"), pb.ProofUse_PROOF_USE_SESSION, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	byHand := proto.CloneOf(saving)
	byHand.Connection.Id, byHand.ExpectedVersion = draft.GetId(), draft.GetVersion()
	byHand.Connection.State = pb.ConnectionState_CONNECTION_STATE_ON
	Refused(w, admin.SetSignInConnection, byHand, connect.CodeFailedPrecondition, refusal.ConnectionNotTried)

	// Tried as somebody else it stays a draft. Tried as himself it is on.
	connectionRefused(acme.Founder.Begin(idp.Account(aliceAt), pb.ProofUse_PROOF_USE_SESSION),
		connect.CodeFailedPrecondition, refusal.ConnectionNotTheirAddress)
	Equal(t, "the sign-ins after one was tried as somebody else", connectionListed(admin), []*pb.SignInConnection{draft})
	idp.tries(admin)
	Equal(t, "when the sign-in was tried", idp.Connection.GetTriedAt().AsTime().UnixMilli(), w.Clock.Now().UnixMilli())
	for what, shown := range map[string]any{"the answer to saving": draft, "the list": connectionListed(admin)} {
		if strings.Contains(inWords(shown), idp.Secret) {
			t.Errorf("%s has the secret of the sign-in in it", what)
		}
	}

	// The rule may take nothing else once it names an owner who can come in past it with two steps of their own.
	admin.CannotSetRule(refusal.RuleBreakGlassNotOwner, alone, connectionPast())
	admin.CannotSetRule(refusal.RuleBreakGlassNotOwner, alone, connectionPast(alice))
	admin.CannotSetRule(refusal.RuleNeedsBreakGlass, alone, connectionPast(dana))
	admin.SetRule(alone, connectionPast(bob))

	// Whoever types a work address is shown Acme's button and nothing else.
	offered := connectionWays(phone, &pb.FindWaysRequest{Address: aliceAt})
	if len(offered) != 1 || offered[0].GetWay() != pb.Way_WAY_COMPANY {
		t.Fatalf("an address at Acme must be offered Acme's own sign-in alone, and is offered %s", inWords(offered))
	}
	Equal(t, "what the button says", offered[0].GetName(), "Acme")
	Equal(t, "the sign-in the button leads to", offered[0].GetConnectionId(), idp.Connection.GetId())

	// A code by mail opens Acme no more. Her own space opens as it did, which CannotEnter looks at.
	laptop.Prove(alice.Code(aliceAt))
	Asks(t, laptop.CannotEnter(acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_COMPANY)
	phone.SignIn(idp.Account(aliceAt))
	visit := phone.Enter(acme)

	// Another client is a draft beside the first, which goes on signing people in until the new one was tried.
	admin = connectionAdmin(idp)
	first := idp.Connection
	next := randomHex(16)
	w.secret("the second secret of Acme's client", next)
	changing := connectionSaving(idp, domain)
	changing.Connection.Id, changing.ExpectedVersion = first.GetId(), first.GetVersion()
	changing.Connection.GetOidc().ClientId, changing.ClientSecret = "second-client-of-acme", ""
	Refused(w, admin.SetSignInConnection, changing, connect.CodeInvalidArgument, refusal.ConnectionSecretNeeded)
	changing.ClientSecret = next
	stale := proto.CloneOf(changing)
	stale.ExpectedVersion--
	Refused(w, admin.SetSignInConnection, stale, connect.CodeAborted, refusal.ConnectionVersionStale)
	second := Do(w, admin.SetSignInConnection, changing).GetConnection()
	Equal(t, "the state of a changed sign-in", second.GetState(), pb.ConnectionState_CONNECTION_STATE_DRAFT)
	Equal(t, "the sign-in the draft takes the place of", second.GetReplacesConnectionId(), first.GetId())
	Equal(t, "how many sign-ins there are while one is changed", len(connectionListed(admin)), 2)
	alice.Device("Tablet").SignIn(idp.Account(aliceAt)) // Acme's server still knows only the first client.

	idp.ClientID, idp.Secret, idp.Connection = changing.Connection.GetOidc().GetClientId(), next, second
	idp.tries(admin)
	left := connectionListed(admin)
	if len(left) != 1 {
		t.Fatalf("a changed sign-in that was tried takes the place of the first, and there are %d", len(left))
	}
	Equal(t, "the id of a sign-in after its change", left[0].GetId(), first.GetId())
	Equal(t, "the client of a sign-in after its change", left[0].GetOidc().GetClientId(), idp.ClientID)
	alice.Device("Watch").SignIn(idp.Account(aliceAt))

	// It cannot go while nobody at Acme has another way in.
	admin = connectionAdmin(idp)
	removing := &pb.RemoveSignInConnectionRequest{TenantId: acme.ID, ConnectionId: first.GetId()}
	last := Refused(w, admin.RemoveSignInConnection, removing, connect.CodeFailedPrecondition, refusal.ConnectionLastWayIn)
	if !strings.HasPrefix(last.Says, "4 people") {
		t.Errorf("four people are at Acme and could enter no other way, and the refusal says %q", last.Says)
	}
	admin.SetRule(Members(Ways(pb.Way_WAY_COMPANY, pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PASSKEY)))

	// A second domain gets a sign-in of its own beside the first. Each address leads to its own, and Acme's name to both.
	labs := acme.signIn(false)
	labs.Connection = Do(w, admin.SetSignInConnection, connectionSaving(labs, admin.Verify("acmelabs.example").GetId())).GetConnection()
	acme.Founder.Renew()
	acme.Founder.Prove(labs.Account(labsAt))
	leadsTo := func(asked *pb.FindWaysRequest, want ...*CompanySignIn) {
		t.Helper()
		var ids, wanted []string
		for _, button := range connectionButtons(phone, asked) {
			ids = append(ids, button.GetConnectionId())
		}
		for _, one := range want {
			wanted = append(wanted, one.Connection.GetId())
		}
		slices.Sort(ids)
		slices.Sort(wanted)
		Equal(t, "where the buttons lead for "+inWords(asked), ids, wanted)
	}
	leadsTo(&pb.FindWaysRequest{Address: aliceAt}, idp)
	leadsTo(&pb.FindWaysRequest{Address: labsAt}, labs)
	leadsTo(&pb.FindWaysRequest{TenantId: acme.ID}, idp, labs)

	// Now the first may go. Whoever came in by it stays in until their own session ends, as what it proved was true.
	admin = acme.Admin()
	Do(w, admin.RemoveSignInConnection, removing)
	leadsTo(&pb.FindWaysRequest{Address: aliceAt})
	leadsTo(&pb.FindWaysRequest{TenantId: acme.ID}, labs)
	phone.Renew()
	laptop.Enter(acme)
	w.Pass(6 * time.Minute)
	if w.Product.WouldServe(visit.Access, acme.ID) {
		t.Error("the token of a visit is good after the sign-in that opened it is gone and its time is over")
	}

	// Set up, on, changed, on again, the second set up, on, and the first removed: seven changes, each told and written
	// once. What was refused is none.
	const changes = 7
	for _, who := range []*Person{bob, dana, omar} {
		Equal(t, "how many letters "+who.Names[0]+" has about the sign-in", connectionTold(who, "sign_in_changed"), changes)
	}
	Equal(t, "how many letters a member has about the sign-in", connectionTold(alice, "sign_in_changed"), 0)
	lines := doorsAudit(acme.Admin(), "connection_changed")
	Equal(t, "how many lines the list has about the sign-in", len(lines), changes)
	Equal(t, "how many of them are Bob's", len(doorsOf(bob, lines)), changes)
}

// TestAMemberSignsInAtTheCompanysOwnPage types a work address, is sent to the company's page, and comes back inside
// the company.
func TestAMemberSignsInAtTheCompanysOwnPage(t *testing.T) {
	t.Parallel()
	w := New(t)
	const work = "alice@acme.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("carol@beta.example"), "beta.example")
	alice := w.Person("alice@example.com", work)
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, work)
	doorsJoins(beta.Admin(), laptop, work, doorsAsGuest)
	idp := acme.Admin().OwnSignIn(false)

	// An address at Acme leads to Acme's one button, whether anybody has it or not, and so does Acme's name.
	phone := alice.Device("Phone")
	typed := connectionWays(phone, &pb.FindWaysRequest{Address: work})
	if len(typed) != 1 || typed[0].GetWay() != pb.Way_WAY_COMPANY || typed[0].GetName() != "Acme" {
		t.Fatalf("an address at Acme must be offered Acme's button alone, and is offered %s", inWords(typed))
	}
	Equal(t, "what an address nobody has is offered", connectionWays(phone, &pb.FindWaysRequest{Address: "nobody@acme.example"}), typed)
	Equal(t, "the button of Acme for whoever picks it", connectionButtons(phone, &pb.FindWaysRequest{TenantId: acme.ID}), typed)

	// The company's page is asked with all that ties its answer to this one question.
	page, err := url.Parse(phone.Begin(idp.Account(work), pb.ProofUse_PROOF_USE_SIGN_IN).Asked.GetRedirectUrl())
	if err != nil {
		t.Fatalf("the address of the company's page is none: %v", err)
	}
	asked := page.Query()
	for name, want := range map[string]string{
		"response_type": "code", "code_challenge_method": "S256", "client_id": idp.ClientID, "redirect_uri": idp.Connection.GetRedirectUri(),
	} {
		Equal(t, "what the company's page is asked as "+name, asked.Get(name), want)
	}
	for _, name := range []string{"code_challenge", "state", "nonce"} {
		if asked.Get(name) == "" {
			t.Errorf("the company's page is asked without a %s", name)
		}
	}

	// She comes back inside Acme. What else the address opens is open, and her own space asks for something of hers.
	session := phone.SignIn(idp.Account(work))
	Equal(t, "the company she is in", session.GetTenantId(), acme.ID)
	claims := w.Product.Reads(session.GetAccessToken())
	Equal(t, "the company her token is for", claims.Tenant, acme.ID)
	Equal(t, "what she is there", claims.TenantRole, identity.RoleMember)
	Equal(t, "the address she is there by", claims.Email, work)
	at := slices.IndexFunc(session.GetTenants(), func(one *pb.UserTenant) bool { return one.GetTenantId() == beta.ID })
	if at < 0 || len(session.GetTenants()[at].GetSteps()) > 0 {
		t.Errorf("Beta knows her by the same address and must be open: %s", inWords(session.GetTenants()))
	}
	Asks(t, session.GetOwnSteps(), pb.Way_WAY_EMAIL_CODE)
	phone.Enter(acme)
	Equal(t, "what she is at Beta", phone.Enter(beta).Claims().TenantRole, identity.RoleGuest)

	// Somebody new gets no account while the sign-in makes none, and a place with the account once it does.
	frank := w.Person("frank@acme.example")
	none := frank.Device("Phone").CannotSignIn(connect.CodePermissionDenied, refusal.ProofNoAccountsMade, idp.Account(frank.Names[0]))
	if !strings.Contains(none.Says, "Ask an admin") {
		t.Errorf("somebody without an account must read whom to ask, and reads %q", none.Says)
	}
	admin := acme.Admin()
	idp.MakesAccounts(admin)
	frank.Device("Phone").SignUp(idp.Account(frank.Names[0]))
	place := admin.Place(frank)
	Equal(t, "what somebody is who joined by signing in", place.GetRole(), identity.RoleMember)
	Equal(t, "how they came to be there", place.GetSource(), identity.BySignIn)

	// Once Acme has people by addresses elsewhere, somebody new is asked first whether they have an account.
	dana := w.Person("dana@example.com")
	doorsJoins(admin, dana.SignUp(), dana.Names[0], doorsAsGuest)
	gina := w.Person("gina@acme.example")
	first := gina.Device("Phone").Begin(idp.Account(gina.Names[0]), pb.ProofUse_PROOF_USE_SIGN_IN)
	if answer := first.Finish(); answer.GetUnheld() == nil {
		t.Fatalf("somebody new must be asked whether they have an account, and was led to %s", ledTo(answer))
	}
	made := first.Finish(MakingAnAccount).GetSignedIn()
	if !made.GetNewAccount() || made.GetTenantId() != acme.ID {
		t.Fatal("somebody new who has no account must get one at Acme")
	}
	gina.ID = made.GetUser().GetId()
	Equal(t, "what the second who joined by signing in is", admin.Place(gina).GetRole(), identity.RoleMember)

	// Acme's server speaks for Acme's domains and nobody else's, whatever it says.
	stranger := w.Person("mallory@example.com").Device("Phone")
	for _, address := range []string{"carol@beta.example", "alice@example.com"} {
		stranger.CannotSignIn(connect.CodePermissionDenied, refusal.ConnectionOtherDomain, idp.Account(address))
	}
	unchecked := idp.Account(work)
	unchecked.Verified = false
	stranger.CannotSignIn(connect.CodePermissionDenied, refusal.ConnectionAddressUnusable, unchecked)

	connectionAnswersOnce(alice, idp)
	connectionAnswersFalse(alice, idp)

	// A new key of the company's server is found, and she stays who she is when her address there changes.
	w.Pass(time.Minute)
	idp.Rotates()
	alice.Device("Watch").SignIn(idp.Account(work))
	moved := idp.Account("alice.baker@acme.example")
	moved.Subject = idp.Account(work).Subject
	alice.Device("Tablet").SignIn(moved)

	// Where the rule wants two steps, one at the company's page is not enough, and two that it says there were are.
	acme.Admin().SetRule(Members(TwoSteps))
	laptop.Renew()
	laptop.Prove(idp.Account(work))
	laptop.CannotEnter(acme, refusal.EntryMoreProof)
	strong := idp.Account(work)
	strong.Strong = true
	laptop.Prove(strong)
	laptop.Enter(acme)
}

// connectionAnswersOnce brings an answer of the company's page a second time, to another browser, and too late.
func connectionAnswersOnce(who *Person, idp *CompanySignIn) {
	w := idp.w
	w.T.Helper()
	phone, account := who.Device("Phone"), idp.Account(who.Names[1])

	first := phone.Begin(account, pb.ProofUse_PROOF_USE_SIGN_IN).answering(nil)
	Do(w, phone.FinishProof, first)
	w.Pass(time.Minute + time.Second) // Within a minute the same again is an app that lost the answer.
	used := Refused(w, phone.FinishProof, first, connect.CodeUnauthenticated, refusal.ProofUsed)

	elsewhere := phone.Begin(account, pb.ProofUse_PROOF_USE_SIGN_IN).answering(nil)
	other := w.Person("mallory@example.com").Device("Laptop")
	elsewhere.ProofId = other.Begin(account, pb.ProofUse_PROOF_USE_SIGN_IN).Asked.GetProofId()
	Refused(w, other.FinishProof, elsewhere, connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked)

	late := phone.Begin(account, pb.ProofUse_PROOF_USE_SIGN_IN).answering(nil)
	w.Pass(10*time.Minute + time.Second)
	expired := Refused(w, phone.FinishProof, late, connect.CodeUnauthenticated, refusal.ProofExpired)
	if !expired.Alike(used) {
		w.T.Errorf("an answer that came late says %q, and one that came twice %q", expired.Says, used.Says)
	}
}

// connectionAnswersFalse brings answers that the company's server did not make for this question, or did not make.
// Whoever tries cannot tell which part of theirs was found out.
func connectionAnswersFalse(who *Person, idp *CompanySignIn) {
	w := idp.w
	w.T.Helper()
	phone := who.Device("Phone")
	refused := func(claims map[string]any) *Refusal {
		w.T.Helper()
		account := idp.Account(who.Names[1])
		account.Claims = claims
		return phone.CannotSignIn(connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid, account)
	}

	// The key is another one under the id of the honest one, as whoever has not got that key would do it.
	idp.openid.mu.Lock()
	honest := idp.openid.signs
	idp.openid.signs = signingKey{id: honest.id, key: newSigningKey(w.T).key}
	idp.openid.mu.Unlock()
	forged := refused(nil)
	idp.openid.mu.Lock()
	idp.openid.signs = honest
	idp.openid.mu.Unlock()

	for name, value := range map[string]string{
		"nonce": "of-another-question", "aud": "client-of-another", "iss": "https://idp.beta.example",
	} {
		if one := refused(map[string]any{name: value}); !one.Alike(forged) {
			w.T.Errorf("a token with another %s is refused with %q, and one with another key with %q", name, one.Says, forged.Says)
		}
	}
	phone.SignIn(idp.Account(who.Names[1]))
}

// TestACompanysSignInIsDown lets one named owner in past a rule that cannot be met, for the repair and nothing else.
func TestACompanysSignInIsDown(t *testing.T) {
	t.Parallel()
	w := New(t)
	const bobAt, aliceAt = "bob@acme.example", "alice@acme.example"
	bob := w.Person(bobAt)
	acme := w.Company("Acme", bob, "acme.example")
	admin := acme.Admin()
	omar := w.Person("omar@example.com", "omar@acme.example")
	office := omar.SignUp()
	office.MakePasskey("Office")
	doorsJoins(admin, office, "omar@acme.example")
	connectionOwner(acme, omar)
	carol := w.Person("carol@example.com", "carol@acme.example")
	desk := carol.SignUp()
	desk.MakePasskey("Desk")
	doorsJoins(admin, desk, "carol@acme.example", connectionAsAdmin)
	alice := w.Person("alice@example.com", aliceAt)
	laptop := alice.SignUp()
	doorsJoins(admin, laptop, aliceAt)
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	doorsJoins(beta.Admin(), laptop, "alice@example.com", doorsAsGuest)

	// Acme takes nothing but its own sign-in, and names Bob for the day it is down. Bob's tablet came in by it, with two
	// steps there and none of his own.
	idp := acme.Admin().OwnSignIn(false)
	acme.Admin().SetRule(Members(Ways(pb.Way_WAY_COMPANY)), connectionPast(bob))
	tablet, atAcme := bob.Device("Tablet"), idp.Account(bobAt)
	atAcme.Strong = true
	tablet.SignIn(atAcme)

	// The company's server fails, is gone or never answers, just when she comes back from it. She reads the same.
	for _, mood := range []Mood{Failing, Gone, Hanging} {
		account := idp.Account(aliceAt)
		account.Fake = func(url.Values) { idp.Server.Is(mood) }
		connectionRefused(laptop.Begin(account, pb.ProofUse_PROOF_USE_SESSION), connect.CodeUnavailable, refusal.ConnectionBroken)
		idp.Server.Is(Well)
	}

	// It is gone for good, and nothing the service remembers of it helps. She is told that it does not answer, and is
	// offered no way around it. What Acme has no say in is open.
	idp.Server.Is(Gone)
	w.Restart()
	down := laptop.CannotBegin(idp.Account(aliceAt), pb.ProofUse_PROOF_USE_SESSION, connect.CodeUnavailable, refusal.ConnectionBroken)
	if !strings.Contains(down.Says, "sign-in does not work") || len(down.Steps()) > 0 {
		t.Errorf("she must read that the company's sign-in does not work, and no way around it. She reads %q and is asked for %v", down.Says, down.Steps())
	}
	closed := laptop.CannotEnter(acme, refusal.EntryMoreProof).Steps()
	Asks(t, closed, pb.Way_WAY_COMPANY)
	for _, step := range closed {
		if len(step.GetAnyOf()) != 1 {
			t.Errorf("only Acme's own sign-in opens Acme, and she is offered %s", inWords(step.GetAnyOf()))
		}
	}
	laptop.Enter(beta)

	// Whoever can do something about it is told once, when it has lasted an hour.
	governors := []*Person{bob, omar, carol}
	told := func(kind string, times int) {
		t.Helper()
		w.Settle()
		for _, who := range governors {
			Equal(t, "how many letters "+kind+" "+who.Names[0]+" has", connectionTold(who, kind), times)
		}
		Equal(t, "how many letters "+kind+" a member has", connectionTold(alice, kind), 0)
	}
	told("sign_in_failing", 0)
	for range 3 {
		w.Pass(time.Hour)
	}
	told("sign_in_failing", 1)
	for range 3 {
		w.Pass(time.Hour)
	}
	told("sign_in_failing", 1)

	// Nobody but Bob comes in past the rule, and he not with one step, nor with two that are Acme's.
	office.Recently()
	Refused(w, office.RefreshToken, connectionPassing(office, acme), connect.CodePermissionDenied, refusal.EntryPastRule)
	desk.Recently()
	Refused(w, desk.RefreshToken, connectionPassing(desk, acme), connect.CodePermissionDenied, refusal.EntryPastRule)
	phone := bob.Device("Phone")
	phone.SignIn(bob.Code(bobAt))
	for _, d := range []*Device{phone, tablet} {
		oneStep := Refused(w, d.RefreshToken, connectionPassing(d, acme), connect.CodeFailedPrecondition, refusal.EntryMoreProof)
		Asks(t, saidAtTheDoor(oneStep).GetSteps(), pb.Way_WAY_PASSKEY)
	}
	told("break_glass_used", 0)

	// Bob is let in with his passkey. His token says how he came in and lasts fifteen minutes, and everybody who governs
	// Acme hears of it before he does anything, however slow the mail is.
	const lasts = 15 * time.Minute
	w.Post.Slow(100 * time.Millisecond)
	acme.Founder.Recently()
	visit := connectionPastRule(acme.Founder, acme)
	if claims := visit.Claims(); !claims.BreakGlass || claims.Tenant != acme.ID {
		t.Error("a token that came past the rule of Acme must say so")
	}
	said, err := readClaims(visit.Access)
	if err != nil {
		t.Fatalf("reading the token that came past the rule: %v", err)
	}
	Equal(t, "how many seconds the token lasts", said.Until-said.From, int64(lasts/time.Second))
	told("break_glass_used", 1)
	w.Post.Slow(0)

	// It serves nothing but the repair, and does not decide who else may come in this way.
	Refused(w, visit.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID},
		connect.CodePermissionDenied, refusal.CallerByGlass)
	Refused(w, visit.CreateTenantInvitation, &pb.CreateTenantInvitationRequest{TenantId: acme.ID, Email: "erin@acme.example", ClientRequestId: randomHex(16)},
		connect.CodePermissionDenied, refusal.CallerByGlass)
	Refused(w, visit.ListTenantAddresses, &pb.ListTenantAddressesRequest{TenantId: acme.ID},
		connect.CodePermissionDenied, refusal.CallerByGlass)
	Refused(w, visit.SetTenantApp, &pb.SetTenantAppRequest{TenantId: acme.ID, ClientRequestId: randomHex(16)},
		connect.CodePermissionDenied, refusal.CallerByGlass)
	Refused(w, visit.SetTenantRule, visit.changing(visit.rule(), []Change{connectionPast(bob, omar)}),
		connect.CodePermissionDenied, refusal.CallerByGlass)

	// He sees what is broken, takes a code by mail as well for a while, and Alice is in.
	Equal(t, "how many sign-ins the repair sees", len(connectionListed(visit)), 1)
	visit.SetRule(Members(Ways(pb.Way_WAY_COMPANY, pb.Way_WAY_EMAIL_CODE)))
	laptop.Renew()
	laptop.Prove(alice.Code(aliceAt))
	laptop.Enter(acme)

	// The token runs out and no renewal brings another like it. When he asks again, everybody is told again.
	w.Pass(lasts + time.Minute)
	Refused(w, visit.GetTenantRule, &pb.GetTenantRuleRequest{TenantId: acme.ID}, connect.CodeUnauthenticated, refusal.TokenExpired)
	acme.Founder.Enter(acme) // Enter checks that this one did not come past the rule.
	acme.Founder.Recently()
	connectionPastRule(acme.Founder, acme)
	told("break_glass_used", 2)

	// Acme's list has both times he came in, and what he changed.
	admin = acme.Admin()
	passed := doorsAudit(admin, "break_glass")
	Equal(t, "how often somebody came in past the rule", len(passed), 2)
	Equal(t, "how often it was Bob", len(doorsOf(bob, passed)), 2)
	admin.Audited("rule_changed", bob, nil)

	// The company's sign-in works again, and the next who comes uses it.
	idp.Server.Is(Well)
	next := alice.Device("Phone")
	next.SignIn(idp.Account(aliceAt))
	next.Enter(acme)
}

// TestTheProductsStaffRepairACompany has a company that nobody can govern any more given an owner by the product's
// staff, with everybody told.
func TestTheProductsStaffRepairACompany(t *testing.T) {
	t.Parallel()
	w := New(t)
	const omarAt = "omar@acme.example"
	bob := w.Person("bob@acme.example")
	acme := w.Company("Acme", bob, "acme.example")
	admin := acme.Admin()
	omar := w.Person("omar@example.com", omarAt)
	phone := omar.SignUp()
	phone.MakePasskey("Phone")
	doorsJoins(admin, phone, omarAt)
	alice := w.Person("alice@example.com", "alice@acme.example")
	hers := alice.SignUp()
	doorsJoins(admin, hers, "alice@acme.example", connectionAsAdmin)
	gone := acme.Admin().OwnSignIn(false)
	acme.Admin().SetRule(Members(Ways(pb.Way_WAY_COMPANY)), connectionPast(bob))
	gone.Server.Is(Gone)

	// The only owner cannot close the account and leave Acme without one, and while there is one who can sign in, the
	// staff appoint nobody.
	acme.Founder.Renew()
	acme.Founder.Recently()
	Refused(w, acme.Founder.DeleteMyAccount, &pb.DeleteMyAccountRequest{}, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
	const why = "Nobody can govern it"
	staff := w.Product.Staff(identity.RoleAdmin)
	naming := func(c *Company, who *Person) *pb.AdminRecoverTenantOwnershipRequest {
		return &pb.AdminRecoverTenantOwnershipRequest{ProjectId: w.Product.ID, TenantId: c.ID, UserId: who.ID, Reason: why}
	}
	Refused(w, staff.AdminRecoverTenantOwnership, naming(acme, omar), connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
	Do(w, staff.DeactivateUser, &pb.DeactivateUserRequest{UserId: bob.ID, Reason: "Somebody else has the mailbox"})

	// An admin who can sign in is there to find a new owner, so they wait for Alice too. She cannot come into Acme, whose
	// sign-in is gone, and leaves it all the same.
	Refused(w, staff.AdminRecoverTenantOwnership, naming(acme, omar), connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
	hers.Renew()
	Do(w, hers.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})

	// They say why, have proved who they are just now, and never name themselves. Somebody of the product who is none of
	// its admins may do nothing of this.
	silent := naming(acme, omar)
	silent.Reason = ""
	Refused(w, staff.AdminRecoverTenantOwnership, silent, connect.CodeInvalidArgument, refusal.CallReasonInvalid)
	Refused(w, staff.AdminRecoverTenantOwnership, naming(acme, staff.Person), connect.CodePermissionDenied, refusal.CallerNamesThemself)
	w.Pass(time.Hour)
	staff.Renew()
	old := Refused(w, staff.AdminRecoverTenantOwnership, naming(acme, omar), connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(t, old.Steps(), pb.Way_WAY_PASSKEY)
	staff.Recently()
	reader := w.Product.Staff(identity.RoleMember)
	Refused(w, reader.AdminRecoverTenantOwnership, naming(acme, omar), connect.CodePermissionDenied, refusal.CallerProjectRole)

	// Omar is owner, and everybody who governs Acme reads that the staff did it, and why.
	place := Do(w, staff.AdminRecoverTenantOwnership, naming(acme, omar)).GetMembership()
	Equal(t, "who was given the company", place.GetUserId(), omar.ID)
	Equal(t, "as what", place.GetRole(), identity.RoleOwner)
	w.Settle()
	Equal(t, "how many letters tell Omar of his place", connectionTold(omar, "place_given"), 1)
	Equal(t, "how many letters tell Omar why", connectionToldThat(omar, "staff_acted", why), 1)
	Equal(t, "how many letters tell Alice, who has left", connectionToldThat(alice, "staff_acted", why), 0)

	// The staff have the rule take a code as well, and set up another sign-in that Omar is to try. They hold no address
	// at Acme, so they can neither try it nor turn it on.
	const ruleWhy, signInWhy = "Their sign-in is gone", "They have a new provider"
	shown := Do(w, staff.GetTenantRule, &pb.GetTenantRuleRequest{TenantId: acme.ID}).GetRule()
	wider := &pb.SetTenantRuleRequest{
		TenantId: acme.ID, Rule: proto.CloneOf(shown), ExpectedVersion: shown.GetVersion(), Reason: ruleWhy,
	}
	wider.Rule.GetMembers().Ways = []pb.Way{pb.Way_WAY_COMPANY, pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PASSKEY}
	Refused(w, reader.SetTenantRule, wider, connect.CodePermissionDenied, refusal.CallerOtherTenant)
	silentRule := proto.CloneOf(wider)
	silentRule.Reason = ""
	Refused(w, staff.SetTenantRule, silentRule, connect.CodeInvalidArgument, refusal.CallReasonInvalid)
	if !Do(w, staff.SetTenantRule, wider).GetSaved() {
		t.Fatal("the staff changed a rule that nobody of the company can, and it was not saved")
	}

	idp := acme.signIn(false)
	saving := connectionSaving(idp, gone.Connection.GetDomainId())
	saving.Connection.TrierUserId, saving.Reason = omar.ID, signInWhy
	Refused(w, reader.SetSignInConnection, saving, connect.CodePermissionDenied, refusal.CallerOtherTenant)
	idp.Connection = Do(w, staff.SetSignInConnection, saving).GetConnection()
	Equal(t, "the state of what the staff set up", idp.Connection.GetState(), pb.ConnectionState_CONNECTION_STATE_DRAFT)
	Equal(t, "the sign-in it takes the place of", idp.Connection.GetReplacesConnectionId(), gone.Connection.GetId())
	staff.CannotBegin(idp.Account(staff.Person.Names[0]), pb.ProofUse_PROOF_USE_SESSION, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	byHand := proto.CloneOf(saving)
	byHand.Connection.Id, byHand.ExpectedVersion = idp.Connection.GetId(), idp.Connection.GetVersion()
	byHand.Connection.State = pb.ConnectionState_CONNECTION_STATE_ON
	Refused(w, staff.SetSignInConnection, byHand, connect.CodeFailedPrecondition, refusal.ConnectionNotTried)
	w.Settle()
	for _, reason := range []string{ruleWhy, signInWhy} {
		Equal(t, "how many letters tell Omar "+reason, connectionToldThat(omar, "staff_acted", reason), 1)
	}

	// Omar comes in with a code, tries the sign-in, which is on from then, and has Acme in hand.
	phone.Renew()
	phone.Prove(omar.Code(omarAt))
	omars := doorsAt(phone, acme)
	idp.tries(omars)
	omars.SetRule(Members(Ways(pb.Way_WAY_COMPANY, pb.Way_WAY_PASSKEY)))

	// From now on it is his. Removing a sign-in was never the staff's, and what is the people's own they do not see.
	staff.Recently()
	Refused(w, staff.RemoveSignInConnection, &pb.RemoveSignInConnectionRequest{TenantId: acme.ID, ConnectionId: idp.Connection.GetId()},
		connect.CodePermissionDenied, refusal.CallerOtherTenant)
	Refused(w, staff.AdminRecoverTenantOwnership, naming(acme, alice), connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
	Refused(w, staff.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: acme.ID}, connect.CodePermissionDenied, refusal.CallerOtherTenant)
	Refused(w, staff.ListTenantAddresses, &pb.ListTenantAddressesRequest{TenantId: acme.ID}, connect.CodePermissionDenied, refusal.CallerOtherTenant)

	// Both lists have what the staff did. Acme's says that it was the staff and why, and the product's who of them.
	omars.Audited("owner_appointed", omar, func(line *pb.TenantAuditEvent) {
		Equal(t, "why Omar was appointed", line.GetGivenReason(), why)
		Equal(t, "who appointed him, as Acme reads it", line.GetActorAddress(), staffActor)
	})
	var reasons []string
	for _, line := range doorsAudit(omars, "staff_change") {
		reasons = append(reasons, line.GetGivenReason())
	}
	slices.Sort(reasons)
	Equal(t, "why the staff changed Acme", reasons, []string{ruleWhy, signInWhy})
	appointed := Do(w, staff.ListAuditEvents, &pb.ListAuditEventsRequest{EventType: "owner_appointed"}).GetEvents()
	if len(appointed) != 1 { // The product's staff are alerted once for each such line.
		t.Fatalf("one owner was appointed, and the product's list has %d", len(appointed))
	}
	Equal(t, "who appointed an owner", appointed[0].GetActorUserId(), staff.Person.ID)
	Equal(t, "who was appointed", appointed[0].GetTargetUserId(), omar.ID)
	Equal(t, "how many changes to a company the product's list has",
		len(Do(w, staff.ListAuditEvents, &pb.ListAuditEventsRequest{EventType: "staff_change"}).GetEvents()), 2)

	// A service of the product's does the same with its credential: it names an owner where there is none.
	dana := w.Person("dana@beta.example")
	beta := w.Company("Beta", dana, "beta.example")
	erin := w.Person("erin@example.com", "erin@beta.example")
	doorsJoins(beta.Admin(), erin.SignUp(), "erin@beta.example")
	service := w.Product.Service("tenant_operator")
	Refused(w, service.AdminRecoverTenantOwnership, naming(beta, erin), connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
	staff.Recently()
	Do(w, staff.DeactivateUser, &pb.DeactivateUserRequest{UserId: dana.ID, Reason: "Somebody else has the mailbox"})
	Equal(t, "what Erin is at Beta",
		Do(w, service.AdminRecoverTenantOwnership, naming(beta, erin)).GetMembership().GetRole(), identity.RoleOwner)
}

// connectionAdmin is a company's founder at its door with two steps proved at its own sign-in, which is what a change
// there needs once the rule takes nothing else.
func connectionAdmin(idp *CompanySignIn) *Visit {
	idp.w.T.Helper()
	founder := idp.Company.Founder
	account := idp.Account(founder.Person.Names[0])
	account.Strong = true
	founder.Renew()
	founder.Prove(account)
	return founder.Enter(idp.Company)
}

// connectionOwner makes a member another owner. While a company has one, only the host's own staff can.
func connectionOwner(c *Company, who *Person) {
	c.w.T.Helper()
	place := Do(c.w, c.w.Staffed().AdminAddTenantAdmin, &pb.AdminAddTenantAdminRequest{
		ProjectId: c.product.ID, TenantId: c.ID, UserId: who.ID, Role: identity.RoleOwner, Reason: "The founder asked for a second owner",
	}).GetMembership()
	Equal(c.w.T, "what somebody is who was made an owner", place.GetRole(), identity.RoleOwner)
}

// connectionAsAdmin invites somebody as an admin.
func connectionAsAdmin(r *pb.CreateTenantInvitationRequest) { r.Role = identity.RoleAdmin }

// connectionDomain is the id of one of a company's domains.
func connectionDomain(admin *Visit, name string) string {
	admin.w.T.Helper()
	for _, domain := range Do(admin.w, admin.ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: admin.Company.ID}).GetDomains() {
		if domain.GetDomain() == name {
			return domain.GetId()
		}
	}
	admin.w.T.Fatalf("%s verified %s, and does not have it on its list", admin.Company.Name, name)
	return ""
}

// connectionSaving is what the app sends to set up a sign-in as its server is now, for one domain.
func connectionSaving(idp *CompanySignIn, domainID string) *pb.SetSignInConnectionRequest {
	return &pb.SetSignInConnectionRequest{
		TenantId: idp.Company.ID, ClientSecret: idp.Secret,
		Connection: &pb.SignInConnection{
			TenantId: idp.Company.ID, Name: idp.Company.Name + " sign-in", DomainId: domainID,
			State:    pb.ConnectionState_CONNECTION_STATE_DRAFT,
			Provider: &pb.SignInConnection_Oidc{Oidc: &pb.OidcConnection{Issuer: idp.Server.URL, ClientId: idp.ClientID}},
		},
	}
}

// connectionListed are the sign-ins of a company, as those who govern it see them.
func connectionListed(admin *Visit) []*pb.SignInConnection {
	admin.w.T.Helper()
	return Do(admin.w, admin.ListSignInConnections, &pb.ListSignInConnectionsRequest{TenantId: admin.Company.ID}).GetConnections()
}

// connectionWays is what the sign-in page offers on this device.
func connectionWays(d *Device, asked *pb.FindWaysRequest) []*pb.WayOption {
	d.w.T.Helper()
	asked.Product = d.Person.product.ID
	return Do(d.w, d.FindWays, asked).GetOptions()
}

// connectionButtons are those of them that lead to a company's own sign-in.
func connectionButtons(d *Device, asked *pb.FindWaysRequest) []*pb.WayOption {
	d.w.T.Helper()
	return slices.DeleteFunc(connectionWays(d, asked), func(one *pb.WayOption) bool { return one.GetWay() != pb.Way_WAY_COMPANY })
}

// connectionTold is how many letters of a kind somebody has, at whichever of their addresses.
func connectionTold(who *Person, kind string) int {
	who.w.T.Helper()
	return connectionToldThat(who, kind, "")
}

// connectionToldThat is how many of them say something.
func connectionToldThat(who *Person, kind, says string) int {
	who.w.T.Helper()
	told := 0
	for _, name := range who.Names {
		told += signInTold(who.w, name, kind, says)
	}
	return told
}

// connectionPast names the owners who may come in past the rule.
func connectionPast(who ...*Person) Change {
	return func(r *pb.TenantRule) {
		r.BreakGlassUserIds = nil
		for _, one := range who {
			r.BreakGlassUserIds = append(r.BreakGlassUserIds, one.ID)
		}
	}
}

// connectionPassing is what the app sends to come in past a company's rule.
func connectionPassing(d *Device, c *Company) *pb.RefreshTokenRequest {
	r := d.entering(c)
	r.BreakGlass = true
	return r
}

// connectionPastRule comes in past a company's rule.
func connectionPastRule(d *Device, c *Company) *Visit {
	d.w.T.Helper()
	opened := Do(d.w, d.RefreshToken, connectionPassing(d, c))
	d.w.gaveOut(opened.GetAccessToken())
	d.holds(d.Access, opened.GetRefreshToken())
	return d.visit(c, opened.GetAccessToken())
}

// connectionRefused answers a proof that must be refused.
func connectionRefused(p *Proof, code connect.Code, reason refusal.Reason) *Refusal {
	p.d.w.T.Helper()
	return Refused(p.d.w, p.d.FinishProof, p.answering(nil), code, reason)
}
