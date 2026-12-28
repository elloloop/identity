//go:build e2e

package ways

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/jwt"
)

// TestACompanysSignInDoesNotOpenWhatIsPrivate comes in by a way the company controls and finds only that company.
// What is the person's own asks for something of hers.
func TestACompanysSignInDoesNotOpenWhatIsPrivate(t *testing.T) {
	t.Parallel()
	w := New(t)

	// Alice is at Acme by the address it gave her, and at Beta by her own. She has a passkey.
	const own, work = "alice@example.com", "alice@acme.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"))
	alice := w.Person(own, work)
	laptop := alice.SignUp()
	passkey := laptop.MakePasskey("Laptop")
	doorsJoins(acme.Admin(), laptop, work)
	doorsJoins(beta.Admin(), laptop, own)
	w.Pass(time.Minute)

	// A code to her work address opens Acme alone. It says that her passkey or an address of hers would open the rest,
	// and not which address that is. Beta is not named.
	phone := alice.Device("Phone")
	opened := phone.SignIn(alice.Code(work))
	hers := doorsWaysOfHers(pb.Way_WAY_PASSKEY, pb.Way_WAY_EMAIL_CODE)
	Equal(t, "what a code to her work address opens", opened.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	Equal(t, "the companies it opens", doorsIDs(opened.GetTenants()), []string{acme.ID})
	Equal(t, "what her own space asks for", opened.GetOwnSteps(), hers)
	Equal(t, "the address she is shown by", opened.GetUser().GetEmail(), work)
	Equal(t, "the company that holds her account", opened.GetHeldByTenantId(), "")
	inside := phone.Enter(acme)
	Equal(t, "what her token at Acme opens", inside.Claims().Opens, identity.OpensTenants)
	phone.CannotEnter(beta, refusal.TenantNotMember)

	// Everything that is her own says what would open it. The one call that every session may make shows no more of her
	// than the address she came in by.
	doorsKeptShut(w, inside.ListIdentifiers, &pb.ListIdentifiersRequest{}, hers)
	doorsKeptShut(w, inside.ListMySessions, &pb.ListMySessionsRequest{}, hers)
	doorsKeptShut(w, inside.ExportMyData, &pb.ExportMyDataRequest{}, hers)
	shown := Do(w, inside.GetCurrentUser, &pb.GetCurrentUserRequest{})
	Equal(t, "whose account it is", shown.GetUser().GetId(), alice.ID)
	Equal(t, "the address of hers that Acme's session sees", shown.GetUser().GetEmail(), work)
	if made := shown.GetUser().GetCreatedAt(); made != nil {
		t.Errorf("a session that opens only companies is told when her account was made: %v", made.AsTime())
	}

	// A token for no company is for picking one, and no service serves it. The token for Acme is good at Acme alone.
	renewed := Do(w, phone.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: phone.Refresh})
	phone.holds(renewed.GetAccessToken(), renewed.GetRefreshToken())
	Equal(t, "what the session opens after it was renewed", renewed.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	Equal(t, "what a token for no company is for", w.Product.Reads(phone.Access).Purpose, jwt.PurposePickTenant)
	listed := Do(w, phone.ListMyTenants, &pb.ListMyTenantsRequest{})
	Equal(t, "the companies on her list", doorsIDs(listed.GetTenants()), []string{acme.ID})
	Equal(t, "what her own space asks for, on the list", listed.GetOwnSteps(), hers)
	Refused(w, phone.ListIdentifiers, &pb.ListIdentifiersRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)
	Refused(w, phone.ListMySessions, &pb.ListMySessionsRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)
	Refused(w, phone.ExportMyData, &pb.ExportMyDataRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)
	serves := func(token string) []bool {
		var served []bool
		for _, tenantID := range []string{"", acme.ID, beta.ID} {
			served = append(served, w.Product.WouldServe(token, tenantID))
		}
		return served
	}
	Equal(t, "whether a service takes the token for no company for her own, Acme and Beta", serves(phone.Access), []bool{false, false, false})
	Equal(t, "whether a service takes the token for Acme for her own, Acme and Beta", serves(inside.Access), []bool{false, true, false})

	// Nothing of all this names her own address or Beta.
	for what, said := range map[string]string{
		"the sign-in": inWords(opened), "her account": inWords(shown), "the renewal": inWords(renewed), "the list": inWords(listed),
		"the token for no company": doorsSaid(t, phone.Access), "the token for Acme": doorsSaid(t, inside.Access),
	} {
		for _, private := range []string{own, "example.com", beta.ID, strconv.Quote(beta.Name)} {
			if strings.Contains(said, private) {
				t.Errorf("%s tells whoever has her work address of %s", what, private)
			}
		}
	}

	// Her passkey opens everything, in the same session.
	sessions := Do(w, laptop.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions()
	of := slices.IndexFunc(sessions, func(one *pb.Session) bool { return one.GetIpAddress() == phone.Network })
	if of < 0 {
		t.Fatal("her own list does not have the session that Acme's address opened")
	}
	phone.Prove(passkey)
	renewed = Do(w, phone.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: phone.Refresh})
	phone.holds(renewed.GetAccessToken(), renewed.GetRefreshToken())
	Equal(t, "what the session opens with her passkey", renewed.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "what her token opens with her passkey", w.Product.Reads(phone.Access).Opens, identity.OpensAccount)
	Equal(t, "the session that has her passkey", doorsSession(phone), sessions[of].GetSessionId())
	Equal(t, "how many sessions she has after it",
		len(Do(w, laptop.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions()), len(sessions))
	Equal(t, "the companies on her list with her passkey", doorsIDs(doorsCompanies(phone)), []string{acme.ID, beta.ID})
	Equal(t, "what her token at Beta opens", phone.Enter(beta).Claims().Opens, identity.OpensAccount)
	if phone.Has(own) == nil {
		t.Error("her own space is open, and does not show her own address")
	}

	// Gamma knows her by the same address as Acme. A code to it opens both, and still not Beta.
	gamma := w.Company("Gamma", w.Person("gil@gamma.example"))
	doorsJoins(gamma.Admin(), laptop, work)
	w.Pass(time.Minute)
	tablet := alice.Device("Tablet")
	opened = tablet.SignIn(alice.Code(work))
	Equal(t, "the companies that know her by one address", doorsIDs(opened.GetTenants()), []string{acme.ID, gamma.ID})
	tablet.Enter(acme)
	tablet.Enter(gamma)
	tablet.CannotEnter(beta, refusal.TenantNotMember)

	// Somebody at Acme who reads her mail comes as far. A code to her own address goes to her, and they are told no more
	// than of an address that is nobody's: a guess of it is answered as a guess of one that was never sent.
	w.Pass(time.Minute)
	reader := w.Person(work)
	mailbox := reader.Device("Mailbox")
	mailbox.SignIn(reader.Code(work))
	Equal(t, "the account that her work address opens", reader.ID, alice.ID)
	const nobodys = "amira@example.com"
	before := len(w.Post.To(own))
	toHer := mailbox.Begin(Typed{Name: own}, pb.ProofUse_PROOF_USE_SESSION)
	toNobody := mailbox.Begin(Typed{Name: nobodys}, pb.ProofUse_PROOF_USE_SESSION)
	Same(t, "what is said of a code to her own address, and to one that is nobody's", toHer.Asked, toNobody.Asked)
	letters := w.Post.To(own)[before:]
	if len(letters) != 1 {
		t.Fatalf("%d letters came to her own address, and one must", len(letters))
	}
	Equal(t, "the letters to an address that is nobody's", len(w.Post.To(nobodys)), 0)
	guess := doorsOtherCode(letters[0].Code(w))
	guessed := func(begun *Proof) *Refusal {
		return Refused(w, mailbox.FinishProof, &pb.FinishProofRequest{
			ProofId: begun.Asked.GetProofId(), Answer: &pb.FinishProofRequest_Code{Code: guess},
		}, connect.CodeUnauthenticated, refusal.CodeWrong)
	}
	if ofHers, ofNobodys := guessed(toHer), guessed(toNobody); !ofHers.Alike(ofNobodys) {
		t.Errorf("a guess of the code to her own address is answered %q, and to one that is nobody's %q", ofHers.Says, ofNobodys.Says)
	}
	Equal(t, "the companies on the list of whoever reads her mail", doorsIDs(doorsCompanies(mailbox)), []string{acme.ID, gamma.ID})
	mailbox.CannotEnter(beta, refusal.TenantNotMember)

	// Carol has nothing but the address Acme gave her. No way of her own could be asked for, so her space opens by it.
	carols := w.Person("carol@acme.example").SignUp()
	Equal(t, "what the only way of an account opens", carols.Session.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "the company that holds such an account", carols.Session.GetHeldByTenantId(), acme.ID)
	Equal(t, "how much its own space still asks for", len(carols.Session.GetOwnSteps()), 0)
	if carols.Has("carol@acme.example") == nil {
		t.Error("the only address of an account is not on its own list")
	}
}

// TestAPasskeyCannotBePlantedInAnAccount signs in as somebody by the mail of their employer, and tries to stay.
func TestAPasskeyCannotBePlantedInAnAccount(t *testing.T) {
	t.Parallel()
	w := New(t, Set("ways.merge_accounts", true))

	// Alice has an address and a passkey of her own, and is at Acme by the address it gave her.
	const own, work = "alice@example.com", "alice@acme.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := w.Person(own, work)
	laptop := alice.SignUp()
	laptop.MakePasskey("Laptop")
	doorsJoins(acme.Admin(), laptop, work)

	// Bob runs Acme's mail. He has an account of his own, and an address that is no account's. A code to her work
	// address opens her place at Acme for him. Acme has had its domain for longer than a proof is recent, so his counts
	// there on another device as well.
	const his, account = "bob@example.net", "bob@example.org"
	w.Person(account).SignUp()
	w.Pass(time.Hour)
	bob := w.Person(work, his, account)
	phone := bob.Device("Phone")
	phone.SignIn(bob.Code(work))
	Equal(t, "the account that her work address opens", bob.ID, alice.ID)
	inside := phone.Enter(acme)

	// She has begun to register another passkey herself, and he has seen its challenge.
	laptop.Renew()
	laptop.Recently()
	begun := Do(w, laptop.BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: "Phone"})
	_, credential := newPasskey(w, begun.GetOptionsJson())
	before := doorsHerWays(laptop)
	toWork, toHer := len(w.Post.To(work)), len(w.Post.To(own))

	// Whatever would let him come back without Acme's mail asks for a way of hers. Whichever he tries, nothing is made.
	hers := doorsWaysOfHers(pb.Way_WAY_PASSKEY, pb.Way_WAY_EMAIL_CODE)
	planted := randomHex(16)
	w.secret("A password somebody else chose! 7", planted)
	unheld, held := phone.Shown(bob.Code(his)), phone.Shown(bob.Code(account))
	doorsKeptShut(w, inside.BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: "Phone"}, hers)
	doorsKeptShut(w, inside.CompletePasskeyRegistration, &pb.CompletePasskeyRegistrationRequest{
		ChallengeId: begun.GetChallengeId(), CredentialJson: credential, DeviceName: "Phone",
	}, hers)
	doorsKeptShut(w, inside.BeginTotpSetup, &pb.BeginTotpSetupRequest{}, hers)
	doorsKeptShut(w, inside.VerifyTotpSetup, &pb.VerifyTotpSetupRequest{Code: "123456"}, hers)
	doorsKeptShut(w, inside.ChangePassword, &pb.ChangePasswordRequest{NewPassword: planted}, hers)
	for _, use := range []pb.IdentifierUse{pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN, pb.IdentifierUse_IDENTIFIER_USE_RECOVERY} {
		doorsKeptShut(w, inside.AddIdentifier, &pb.AddIdentifierRequest{ProofId: unheld, Use: use}, hers)
	}
	// An older app hears no steps, which it has no page for.
	doorsKeptShut(w, inside.RequestRecoveryEmail, &pb.RequestRecoveryEmailRequest{Email: his}, nil)
	doorsKeptShut(w, inside.MergeAccounts, &pb.MergeAccountsRequest{ProofId: held}, hers)
	Refused(w, phone.BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: "Phone"},
		connect.CodeUnauthenticated, refusal.TokenPurpose)

	// The mails with his codes say which account they are about, and may not tell him an address she never gave Acme.
	for _, address := range []string{his, account} {
		for _, letter := range w.Post.To(address) {
			if strings.Contains(letter.Subject+letter.Text+letter.HTML, "@example.com") {
				t.Errorf("the letter %q to %s says where her own address is", letter.Kind, address)
			}
		}
	}

	// A link for a new password goes to an address of hers, and never to the one Acme reads. Whoever asks for one cannot
	// tell her work address from one that nobody has.
	const nobodys = "amira@acme.example"
	resets := func(address string) *pb.RequestPasswordResetResponse {
		return Do(w, phone.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: address})
	}
	ofWork, ofNobody, ofHers := resets(work), resets(nobodys), resets(own)
	Same(t, "the answer to who asks for a link to her work address, and to nobody's", ofWork, ofNobody)
	Same(t, "the answer to who asks for a link to her own address, and to nobody's", ofHers, ofNobody)
	bob.Device("Elsewhere").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: work, Secret: planted})

	// He lets another device in by the number it shows. It comes no further than he did.
	tablet := bob.Device("Tablet")
	waits := Do(w, tablet.InitiateQrLogin, &pb.InitiateQrLoginRequest{DeviceInfo: "Tablet", UserAgent: "Tablet"})
	w.secret("what a device asks with that waits to be let in", waits.GetPollSecret())
	Do(w, phone.ApproveQrLogin, &pb.ApproveQrLoginRequest{SessionId: waits.GetSessionId(), Approve: true, Number: waits.GetNumber()})
	let := Do(w, tablet.PollQrLogin, &pb.PollQrLoginRequest{SessionId: waits.GetSessionId(), PollSecret: waits.GetPollSecret()})
	Equal(t, "what a device is told that was let in", let.GetStatus(), pb.QrLoginStatus_QR_LOGIN_STATUS_APPROVED)
	tablet.holds(let.GetAccessToken(), let.GetRefreshToken())
	Equal(t, "what the token of that device is for", w.Product.Reads(tablet.Access).Purpose, jwt.PurposePickTenant)
	Equal(t, "the companies that device opens", doorsIDs(doorsCompanies(tablet)), []string{acme.ID})
	doorsKeptShut(w, tablet.Enter(acme).BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: "Tablet"}, hers)

	// Nothing was left behind. She sees both of his devices on her own list, and her own address heard of the one thing
	// that reached a way of hers. Acme's address heard of nothing.
	Equal(t, "her ways in after all he tried", doorsHerWays(laptop), before)
	var networks []string
	for _, session := range Do(w, laptop.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions() {
		networks = append(networks, session.GetIpAddress())
	}
	for _, d := range []*Device{phone, tablet} {
		if !slices.Contains(networks, d.Network) {
			t.Errorf("her own list of sessions does not have the one on %q", d.Name)
		}
	}
	Equal(t, "what her own address heard", doorsKinds(w.Post.To(own)[toHer:]), []string{"reset_password"})
	Equal(t, "what her work address heard", doorsKinds(w.Post.To(work)[toWork:]), []string(nil))
	Equal(t, "what an address heard that is nobody's", doorsKinds(w.Post.To(nobodys)), []string(nil))
}

// TestACompanyLetsAnAccountGo follows an account that only a company's ways could open, until its admin lets it go
// to the one address its holder named.
func TestACompanyLetsAnAccountGo(t *testing.T) {
	t.Parallel()
	w := New(t)

	// Carol signs up by the address Acme gave her. She is told that the account is Acme's to open, and that no way in is
	// her own.
	const work, own, other = "carol@acme.example", "carol@example.com", "mallory@example.net"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	carol := w.Person(work, own)
	laptop := carol.SignUp()
	Equal(t, "the company that holds her account", laptop.Session.GetHeldByTenantId(), acme.ID)
	Equal(t, "how many ways are her own, and how many are a company's",
		[]int32{laptop.Session.GetOwnWays(), laptop.Session.GetMarkedWays()}, []int32{0, 1})
	doorsJoins(acme.Admin(), laptop, work)

	// An address she adds signs her in, and counts as Acme's all the same. So does a passkey.
	hers := laptop.Add(carol.Code(own))
	Equal(t, "the company an address counts for that was added meanwhile", hers.GetUnderTenantId(), acme.ID)
	passkey := laptop.MakePasskey("Laptop")
	Equal(t, "the company a passkey counts for that was added meanwhile", doorsPasskeyOf(laptop), acme.ID)
	w.Pass(time.Minute)
	phone := carol.Device("Phone")
	opened := phone.SignIn(carol.Code(own))
	Equal(t, "what the address she added opens", opened.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "the company that still holds her account", opened.GetHeldByTenantId(), acme.ID)
	Equal(t, "how many ways are her own, and how many are a company's, after she added two",
		[]int32{opened.GetOwnWays(), opened.GetMarkedWays()}, []int32{0, 3})

	// Somebody who runs Acme's mail comes in as her, and adds an address of theirs the same way. Hers hears of it.
	mallory := w.Person(work, other)
	desk := mallory.Device("Desk")
	desk.SignIn(mallory.Code(work))
	heard := len(w.Post.To(own))
	theirs := desk.Add(mallory.Code(other))
	Equal(t, "the company their address counts for", theirs.GetUnderTenantId(), acme.ID)
	Equal(t, "what her address hears of theirs", doorsKinds(w.Post.To(own)[heard:]), []string{"way_added"})

	// Both ask Acme to let the account go, each by the address they read. Every address of the account is told of each.
	doorsAsks(laptop, own, true)
	news := func() []int {
		var counts []int
		for _, address := range []string{work, own, other} {
			told := slices.DeleteFunc(doorsKinds(w.Post.To(address)), func(kind string) bool { return kind == "sign_in_code" })
			counts = append(counts, len(told))
		}
		return counts
	}
	before := news()
	doorsAsks(desk, other, true)
	Equal(t, "how many news each address of the account has after an ask", news(), []int{before[0] + 1, before[1] + 1, before[2] + 1})
	Equal(t, "how many asks Bob is told of", len(doorsLetters(w, "bob@acme.example", "release_asked")), 2)

	// Neither can take back what the other asked, nor take away the address it was asked by: that takes a proof of it.
	// The address that is Acme's asks for nothing.
	for _, one := range []struct {
		d  *Device
		id string
	}{{desk, hers.GetId()}, {laptop, theirs.GetId()}} {
		Refused(w, one.d.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: one.id, AskRelease: proto.Bool(false)},
			connect.CodePermissionDenied, refusal.IdentifierReleaseUnproved)
		Refused(w, one.d.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: one.id},
			connect.CodePermissionDenied, refusal.IdentifierReleaseUnproved)
	}
	Refused(w, laptop.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: laptop.Has(work).GetId(), AskRelease: proto.Bool(true)},
		connect.CodeFailedPrecondition, refusal.IdentifierReleaseNotAskable)

	// Bob reads both asks beside her work address. An admin who may not decide over people cannot say yes, and neither
	// can he before he proves his passkey again.
	erin := doorsAdmin(acme, "erin@acme.example", identity.DutyDomains)
	seen := acme.Admin().Sees(work)
	Equal(t, "the account that has her work address", seen.GetUserId(), carol.ID)
	asks := map[string]string{}
	for _, ask := range seen.GetReleaseAsks() {
		asks[ask.GetIdentifierId()] = ask.GetAddress()
	}
	Equal(t, "the addresses that ask", asks, map[string]string{hers.GetId(): own, theirs.GetId(): other})
	yes := &pb.ReleaseAccountRequest{TenantId: acme.ID, UserId: carol.ID, IdentifierId: hers.GetId()}
	Refused(w, doorsAt(erin, acme).ReleaseAccount, yes, connect.CodePermissionDenied, refusal.CallerTenantDuty)
	w.Pass(16 * time.Minute)
	Refused(w, acme.Founder.Enter(acme).ReleaseAccount, yes, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)

	// She takes her ask back, and his yes comes a moment too late. The other ask does not stand in for hers.
	doorsAsks(laptop, own, false)
	Refused(w, acme.Admin().ReleaseAccount, yes, connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)

	// She asks again, and tells him which address is hers. His yes, sent twice, is one. Nobody else gets one after it.
	doorsAsks(laptop, own, true)
	bob := acme.Admin()
	released := Do(w, bob.ReleaseAccount, yes)
	Equal(t, "how many sessions of the account ended", released.GetSessionsEnded(), int32(3))
	Equal(t, "whose place it is", released.GetMembership().GetUserId(), carol.ID)
	Equal(t, "the answer to a yes that is sent again", Do(w, bob.ReleaseAccount, yes), released)
	Refused(w, bob.ReleaseAccount, &pb.ReleaseAccountRequest{TenantId: acme.ID, UserId: carol.ID, IdentifierId: theirs.GetId()},
		connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
	for _, d := range []*Device{laptop, phone, desk} {
		d.Over("account_released")
	}
	bob.Audited("account_released", carol, func(line *pb.TenantAuditEvent) {
		Equal(t, "who let the account go", line.GetActorUserId(), acme.Founder.Person.ID)
		Equal(t, "whose account was let go", line.GetTargetUserId(), carol.ID)
		Equal(t, "whether it was let go", line.GetSuccess(), true)
	})
	for _, address := range []string{work, own} {
		Equal(t, "how often "+address+" is told", len(doorsLetters(w, address, "account_released")), 1)
	}
	told := w.Events.Heard("account.released")
	if len(told) != 1 {
		t.Fatalf("listeners heard %d times that an account was let go, and must once", len(told))
	}
	Equal(t, "what listeners hear of it", []string{told[0].TenantID, told[0].UserID, told[0].Address}, []string{acme.ID, carol.ID, own})

	// Her address is her own way now, and her own space opens by it. The other address is off the account, and free. The
	// passkey stays a way of Acme's until she adds it again: it opens her place there and nothing of hers.
	w.Pass(time.Minute)
	tablet := carol.Device("Tablet")
	opened = tablet.SignIn(carol.Code(own))
	Equal(t, "what her address opens now", opened.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "the company that holds her account now", opened.GetHeldByTenantId(), "")
	Equal(t, "how many ways are her own, and how many are a company's, now",
		[]int32{opened.GetOwnWays(), opened.GetMarkedWays()}, []int32{1, 2})
	now := tablet.Has(own)
	Equal(t, "the company her address counts for now", now.GetUnderTenantId(), "")
	Equal(t, "whether her address still asks", now.GetReleaseAsked(), false)
	Equal(t, "whether her list says that the other address was taken off", tablet.Has(other).GetTakenBackAt() != nil, true)
	w.Person(other).SignUp()
	Equal(t, "the company her passkey counts for now", doorsPasskeyOf(tablet), acme.ID)
	Equal(t, "what her passkey opens now", carol.Device("Laptop").SignIn(passkey).GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)

	// Whoever reads Acme's mail comes to her place at Acme, and no further.
	mailbox := mallory.Device("Mailbox")
	opened = mailbox.SignIn(mallory.Code(work))
	Equal(t, "what her work address opens now", opened.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	Equal(t, "the companies her work address opens now", doorsIDs(opened.GetTenants()), []string{acme.ID})
	doorsKeptShut(w, mailbox.Enter(acme).ListIdentifiers, &pb.ListIdentifiersRequest{}, doorsWaysOfHers(pb.Way_WAY_EMAIL_CODE))

	// Dave takes his ask back at the very moment Bob says yes. One of the two is refused, and the account is as the
	// other left it.
	const daves = "dave@example.com"
	dave, asking := doorsAsking(acme, "dave@acme.example", daves)
	bob = acme.Admin()
	refused := AtOnce(w, 2, func(i int) *Refusal {
		if i == 0 {
			_, no := Try(w, dave.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: asking.GetId(), AskRelease: proto.Bool(false)})
			return no
		}
		_, no := Try(w, bob.ReleaseAccount, &pb.ReleaseAccountRequest{TenantId: acme.ID, UserId: dave.Person.ID, IdentifierId: asking.GetId()})
		return no
	})
	takenBack, letGo := refused[0] == nil, refused[1] == nil
	if takenBack == letGo {
		t.Fatalf("an ask was taken back (%t) at the moment it was granted (%t), and one of the two must hold", takenBack, letGo)
	}
	holder := ""
	if takenBack {
		holder = acme.ID
		Equal(t, "why his yes is refused", refused[1].Reason, refusal.ReleaseNotAsked)
	}
	w.Pass(time.Minute)
	Equal(t, "the company that holds the account of an ask and a yes at once",
		dave.Person.Device("Phone").SignIn(dave.Person.Code(daves)).GetHeldByTenantId(), holder)

	// Frank asked too, and Acme takes its address back before anybody answers. The account closes with everything that
	// was added to it, and the address he added is free.
	const franks = "frank@example.com"
	frank, waiting := doorsAsking(acme, "frank@acme.example", franks)
	added := frank.MakePasskey("Laptop")
	taken := Do(w, acme.Admin().TakeBackAddress, &pb.TakeBackAddressRequest{
		TenantId: acme.ID, Address: "frank@acme.example", ClientRequestId: randomHex(16),
	})
	Equal(t, "how many sessions end with the address of an account that is held", taken.GetSessionsEnded(), int32(1))
	signInNothingLeft(frank)
	frank.Person.Device("Phone").CannotSignIn(connect.CodeUnauthenticated, refusal.PasskeyWrong, added)
	Refused(w, acme.Admin().ReleaseAccount, &pb.ReleaseAccountRequest{TenantId: acme.ID, UserId: frank.Person.ID, IdentifierId: waiting.GetId()},
		connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
	w.Pass(time.Minute)
	w.Person(franks).SignUp()

	// Alice had her own address before she came to Acme. Her account is not Acme's to let go, and she has nothing to ask.
	alices := doorsColleague(acme, "alice@example.com", "alice@acme.example")
	ofAlice := alices.Has("alice@example.com").GetId()
	Refused(w, alices.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: ofAlice, AskRelease: proto.Bool(true)},
		connect.CodeFailedPrecondition, refusal.IdentifierReleaseNotAskable)
	Refused(w, acme.Admin().ReleaseAccount, &pb.ReleaseAccountRequest{TenantId: acme.ID, UserId: alices.Person.ID, IdentifierId: ofAlice},
		connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
}

// doorsWaysOfHers is what somebody's own space asks for who has these ways of their own: any one of them. It says which
// kinds of way there are and not which address, as whoever asks came by a way that is not theirs.
func doorsWaysOfHers(ways ...pb.Way) []*pb.ProofStep {
	options := make([]*pb.WayOption, len(ways))
	for i, way := range ways {
		options[i] = &pb.WayOption{Way: way}
	}
	return []*pb.ProofStep{{AnyOf: options}}
}

// doorsKeptShut makes a call for what is somebody's own in a session that does not open it. It must be refused with
// the steps that would.
func doorsKeptShut[Req, Res any](w *World, call Call[Req, Res], req *Req, steps []*pb.ProofStep) {
	w.T.Helper()
	refused := Refused(w, call, req, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Equal(w.T, fmt.Sprintf("what %T asks for", req), refused.Steps(), steps)
}

// doorsIDs are the ids of companies, in the order they are listed.
func doorsIDs(companies []*pb.UserTenant) []string {
	ids := make([]string, len(companies))
	for i, company := range companies {
		ids[i] = company.GetTenantId()
	}
	return ids
}

// doorsKinds are what letters are about, in the order they came.
func doorsKinds(letters []Letter) []string {
	var kinds []string
	for _, letter := range letters {
		kinds = append(kinds, letter.Kind)
	}
	return kinds
}

// doorsHerWays is every way into an account as its holder reads it in their own data, without what goes on in it.
func doorsHerWays(d *Device) *pb.ExportMyDataResponse {
	d.w.T.Helper()
	all := Do(d.w, d.ExportMyData, &pb.ExportMyDataRequest{})
	return &pb.ExportMyDataResponse{Identifiers: all.GetIdentifiers(), Passkeys: all.GetPasskeys(), TotpEnabled: all.GetTotpEnabled()}
}

// doorsPasskeyOf is the company that the account's one passkey counts for, or empty where it is the holder's own.
func doorsPasskeyOf(d *Device) string {
	d.w.T.Helper()
	passkeys := Do(d.w, d.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials()
	if len(passkeys) != 1 {
		d.w.T.Fatalf("the account has %d passkeys, and must have one", len(passkeys))
	}
	return passkeys[0].GetUnderTenantId()
}

// doorsAsks asks the company that holds an account to let it go by an address, or takes that back. Both take a proof of
// that address, so a code goes there first.
func doorsAsks(d *Device, address string, ask bool) *pb.Identifier {
	d.w.T.Helper()
	d.w.Pass(time.Minute)
	d.Renew()
	d.Prove(d.Person.Code(address))
	now := Do(d.w, d.UpdateIdentifier, &pb.UpdateIdentifierRequest{
		IdentifierId: d.Has(address).GetId(), AskRelease: proto.Bool(ask),
	}).GetIdentifier()
	Equal(d.w.T, "whether "+address+" asks to be let go", now.GetReleaseAsked(), ask)
	return now
}

// doorsAsking signs somebody up by the address a company gave them, with a place there, and has them ask to be let go by
// an address of their own.
func doorsAsking(c *Company, work, own string) (*Device, *pb.Identifier) {
	c.w.T.Helper()
	d := c.w.Person(work, own).SignUp()
	doorsJoins(c.Admin(), d, work)
	d.Add(d.Person.Code(own))
	return d, doorsAsks(d, own, true)
}
