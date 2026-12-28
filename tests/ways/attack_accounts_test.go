//go:build e2e

package ways

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/jwt"
)

// TestACompanyOpensAMembersPrivateSpace has whoever runs a company and its mail try to get into what is a member's
// own.
func TestACompanyOpensAMembersPrivateSpace(t *testing.T) {
	t.Parallel()
	for _, in := range []struct {
		by    string
		opens func(*attackedMember) *Device
	}{
		{"a mailed code", (*attackedMember).byMail},
		{"a code asked for by an older app", (*attackedMember).byOlderCode},
		{"the company's sign-in", func(s *attackedMember) *Device { return s.bySignIn(false) }},
		{"the company's SAML answer", func(s *attackedMember) *Device { return s.bySignIn(true) }},
		{"a phone that such a session let in", (*attackedMember).byQR},
	} {
		t.Run(in.by, func(t *testing.T) {
			t.Parallel()
			s := newAttackedMember(t)
			had := attackedHolds(s.laptop)
			thief := in.opens(s)
			attackedOpensOneCompany(s, thief)
			attackedOwnSpace(s, thief)
			s.asBefore(had)
		})
	}
	t.Run("as an admin", func(t *testing.T) {
		t.Parallel()
		attackedByItsAdmin(t)
	})
	t.Run("by taking her address back", func(t *testing.T) {
		t.Parallel()
		attackedByTakingBack(t)
	})
}

// byOlderCode signs in as Alice with a code from Acme's mail, by the calls of an app that knows no proofs.
func (s *attackedMember) byOlderCode() *Device {
	s.w.T.Helper()
	d := s.mailbox.Device("Mail reader's older phone")
	Do(s.w, d.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: s.work})
	letters := s.w.Post.To(s.work)
	in := Do(s.w, d.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: s.work, Code: letters[len(letters)-1].Code(s.w)})
	attackedLearns(s.w, "a sign-in by an older app", inWords(in.GetUser()), s.unknown()...)
	d.Person.ID = in.GetUser().GetId()
	d.holds(in.GetAccessToken(), in.GetRefreshToken())
	return d
}

// bySignIn signs in as Alice by an account at Acme's own sign-in that names her address.
func (s *attackedMember) bySignIn(saml bool) *Device {
	s.w.T.Helper()
	d := s.mailbox.Device("Identity admin's")
	d.SignIn(s.acme.Admin().OwnSignIn(saml).Account(s.work))
	return d
}

// byQR lets a phone in from a session that Acme's mail opened.
func (s *attackedMember) byQR() *Device {
	s.w.T.Helper()
	phone := s.mailbox.Device("Mail reader's phone")
	// The new session's proofs are dated before recent_seconds, and a company counts none from before it verified the
	// domain. So the domain is by now verified longer ago than that.
	s.w.Pass(time.Hour)
	attackedLearns(s.w, "a sign-in that was approved", inWords(attackedLetsIn(s.byMail(), phone)), s.unknown()...)
	return phone
}

// attackedLetsIn lets a phone in from a session on another device, which types the number that the phone shows.
func attackedLetsIn(from, phone *Device) *pb.User {
	w := from.w
	w.T.Helper()
	asked := Do(w, phone.InitiateQrLogin, &pb.InitiateQrLoginRequest{DeviceInfo: "Phone"})
	Do(w, from.ApproveQrLogin, &pb.ApproveQrLoginRequest{SessionId: asked.GetSessionId(), Approve: true, Number: asked.GetNumber()})
	in := Do(w, phone.PollQrLogin, &pb.PollQrLoginRequest{SessionId: asked.GetSessionId(), PollSecret: asked.GetPollSecret()})
	Equal(w.T, "what became of the approval", in.GetStatus(), pb.QrLoginStatus_QR_LOGIN_STATUS_APPROVED)
	phone.Person.ID = in.GetUser().GetId()
	phone.holds(in.GetAccessToken(), in.GetRefreshToken())
	return in.GetUser()
}

// attackedOpensOneCompany checks that a session as Alice opens Acme and nothing more, and says nothing of the rest.
func attackedOpensOneCompany(s *attackedMember, thief *Device) {
	w := s.w
	w.T.Helper()
	renewed := Do(w, thief.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: thief.Refresh})
	thief.holds(renewed.GetAccessToken(), renewed.GetRefreshToken())
	Equal(w.T, "what the session opens", renewed.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)

	alone := w.Product.Reads(thief.Access)
	Equal(w.T, "what a token for no company is good for", alone.Purpose, jwt.PurposePickTenant)
	if w.Product.WouldServe(thief.Access, "") {
		w.T.Error("a service of the product takes a token for no company for Alice's own space")
	}
	Equal(w.T, "the companies it lists", slices.Collect(maps.Keys(thief.Opens())), []string{s.acme.ID})
	at := thief.Enter(s.acme).Claims()
	Equal(w.T, "what a token for Acme opens", at.Opens, identity.OpensTenants)
	thief.CannotEnter(s.beta, refusal.TenantNotMember)

	account := Do(w, thief.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser()
	attackedLearns(w, "the page of the account", inWords(account), s.unknown()...)
	attackedLearns(w, "a token for no company", fmt.Sprintf("%+v", alone), s.unknown()...)
	attackedLearns(w, "a token for Acme", fmt.Sprintf("%+v", at), s.unknown()...)
	attackedLearns(w, "the answer to a renewal", inWords(renewed.GetUser()), s.unknown()...)
}

// attackedOwnSpace makes every call of Alice's own space with a session as her that only Acme opened: with its token for
// no company, and with that for Acme. Each is refused, and none says what Acme did not know.
func attackedOwnSpace(s *attackedMember, thief *Device) {
	w := s.w
	w.T.Helper()
	s.laptop.Renew()
	own := s.laptop.Has(s.own).GetId()
	Refused(w, thief.ListIdentifiers, &pb.ListIdentifiersRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)
	attackedCannotChange(thief, own, connect.CodeUnauthenticated, refusal.TokenPurpose)
	attackedOwnSpaceFrom(thief.Enter(s.acme), own, s.unknown()...)
}

// attackedOwnSpaceFrom makes every call of an account's own space with a token for a company, those of older apps too.
// name is an identifier of the account. Each is refused for want of a proof, and none says a word of unknown.
func attackedOwnSpaceFrom(inside *Visit, name string, unknown ...string) {
	const his = "mallory@example.net"
	w := inside.w
	w.T.Helper()
	before := len(w.Post.To(his))
	attackedNeedsMore(w, inside.ListIdentifiers, &pb.ListIdentifiersRequest{}, unknown...)
	attackedNeedsMore(w, inside.ListMySessions, &pb.ListMySessionsRequest{}, unknown...)
	attackedNeedsMore(w, inside.ListPasskeys, &pb.ListPasskeysRequest{}, unknown...)
	attackedNeedsMore(w, inside.ExportMyData, &pb.ExportMyDataRequest{}, unknown...)
	attackedNeedsMore(w, inside.UpdateProfile, &pb.UpdateProfileRequest{Name: "Mallory"}, unknown...)
	for _, refused := range attackedCannotChangeBy(w, inside, name, connect.CodeFailedPrecondition, refusal.MoreProofNeeded) {
		attackedLearns(w, "a refused change", refused.Says+inWords(refused.Detail), unknown...)
	}

	attackedNeedsMore(w, inside.ListRecoveryEmails, &pb.ListRecoveryEmailsRequest{}, unknown...)
	attackedNeedsMore(w, inside.RequestRecoveryEmail, &pb.RequestRecoveryEmailRequest{Email: his}, unknown...)
	attackedOlderNeedsMore(w, inside.ListLinkedIdentities, &pb.ListLinkedIdentitiesRequest{}, unknown...)
	attackedOlderNeedsMore(w, inside.RequestEmailChange, &pb.RequestEmailChangeRequest{NewEmail: his}, unknown...)
	attackedOlderNeedsMore(w, inside.RequestPhoneVerification, &pb.RequestPhoneVerificationRequest{PhoneNumber: "+15550123456"}, unknown...)
	attackedOlderNeedsMore(w, inside.RemovePhone, &pb.RemovePhoneRequest{}, unknown...)
	attackedNeedsMore(w, inside.BeginReauthentication, &pb.BeginReauthenticationRequest{Action: "delete"}, unknown...)
	Equal(w.T, "how many letters came to an address of his", len(w.Post.To(his))-before, 0)
}

// attackedByItsAdmin has Acme's owner use what an admin may do to a member, to get into her account.
func attackedByItsAdmin(t *testing.T) {
	s := newAttackedMember(t, attackedMayMakeAccounts()...)
	w, had := s.w, attackedHolds(s.laptop)
	bob := s.acme.Admin()

	letters := len(w.Post.To(s.work))
	Do(w, w.Person().Device("Library").RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: s.work})
	Equal(t, "the letters a forgotten password brings to Acme's mail", len(w.Post.To(s.work))-letters, 0)
	Refused(w, bob.ResetManagedAccount, &pb.ResetManagedAccountRequest{
		TenantId: s.acme.ID, UserId: s.alice.ID, DeliveryAddress: "bob@acme.example",
	}, connect.CodeNotFound, refusal.MadeAccountUnknown)

	const given = "alice.two@acme.example"
	Do(w, bob.GiveAddress, &pb.GiveAddressRequest{TenantId: s.acme.ID, UserId: s.alice.ID, Address: given})
	taker := w.Person(given)
	taker.Device("Mail reader's").CannotSignIn(connect.CodeFailedPrecondition, refusal.ProofAddressOffered, taker.Code(given))
	s.laptop.Renew()
	thief := s.byMail()
	attackedNeedsMore(w, thief.Enter(s.acme).UpdateIdentifier, &pb.UpdateIdentifierRequest{
		IdentifierId: s.laptop.Has(given).GetId(), Accept: proto.Bool(true),
	}, s.unknown()...)

	bob.ConnectDirectory(Entra).Sends(Listed{ExternalID: "7", Address: s.work, Name: "Mallory Jones", Active: true})
	name := Do(w, s.laptop.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser().GetName()
	attackedLearns(w, "Alice's own page", name, "Mallory")

	Refused(w, bob.CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: s.acme.ID, Email: "bob@acme.example", Role: "member",
		AccountUsername: "alice", AccountDomain: "acme.example", DisplayName: "Alice",
	}, connect.CodeAlreadyExists, refusal.MadeAccountRefused)
	for _, letter := range w.Post.To("bob@acme.example") {
		if letter.Kind == "set_up_account" || letter.Kind == "reset_password" {
			t.Errorf("a letter of the kind %s came to Bob for the account of somebody else", letter.Kind)
		}
	}
	s.asBefore(had)
}

// attackedByTakingBack has Acme's owner take Alice's address back and sign in with it: they are somebody new.
func attackedByTakingBack(t *testing.T) {
	s := newAttackedMember(t)
	w := s.w
	Do(w, s.acme.Admin().TakeBackAddress, &pb.TakeBackAddressRequest{TenantId: s.acme.ID, Address: s.work, ClientRequestId: "take-back-1"})

	taker := s.mailbox.Device("Mail reader's")
	taker.SignUp(s.mailbox.Code(s.work))
	if s.mailbox.ID == s.alice.ID {
		t.Error("an address that was taken back opens the account of whoever had it")
	}
	Equal(t, "the companies of a new account", len(taker.Opens()), 0)
	names := Do(w, taker.ListIdentifiers, &pb.ListIdentifiersRequest{})
	Equal(t, "the names of a new account", len(names.GetIdentifiers()), 1)
	attackedLearns(w, "the list of a new account", inWords(names), s.unknown()...)
	attackedLearns(w, "the export of a new account", inWords(Do(w, taker.ExportMyData, &pb.ExportMyDataRequest{})), append(s.unknown(), s.alice.ID)...)

	phone := s.alice.Device("Phone")
	Equal(t, "what her passkey opens", phone.SignIn(s.passkey).GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "whether her own address is still hers", phone.Has(s.own) != nil, true)
	phone.Enter(s.beta)
	s.laptop.Works()
}

// TestSomebodyMakesAHeldAccountTheirOwn plants ways into an account that only a company opens, to keep it afterwards,
// and reaches for one that a company made and that nobody has opened yet.
func TestSomebodyMakesAHeldAccountTheirOwn(t *testing.T) {
	t.Parallel()
	for _, in := range []struct {
		what   string
		plants func(*attackedHeld) Key
	}{
		{"an address", func(s *attackedHeld) Key { return s.adds("mallory@example.net") }},
		{"a number", func(s *attackedHeld) Key { return s.adds("+15550123456") }},
		{"a passkey", func(s *attackedHeld) Key { return s.his.MakePasskey("His") }},
		{"a password", func(s *attackedHeld) Key { return s.his.SetPassword("A password of the thief's own! 7") }},
	} {
		t.Run(in.what+" that goes with the address", func(t *testing.T) {
			t.Parallel()
			s := newAttackedHeld(t)
			planted := in.plants(s)
			phone := s.seesPlanted(planted)
			s.takesBack(phone, s.his)
			s.opensNothing(planted)
		})
	}
	for _, in := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"an authenticator that goes with the address", attackedByAnAuthenticator},
		{"merged with an account of his", attackedByMerging},
		{"released, and he asks first", func(t *testing.T) { attackedByAskingForIt(t, false) }},
		{"released, and she asks first", func(t *testing.T) { attackedByAskingForIt(t, true) }},
		{"planted before the company came", attackedBeforeTheCompany},
		{"removed by whose account it is", attackedAndRemoved},
		{"waiting, by who proves another name", attackedWithAnotherName},
		{"waiting, while it is stopped", attackedWhileStopped},
		{"waiting, once another company has its domain", attackedAfterItsDomainMoved},
		{"taken away, and then its domain given up", attackedAfterItsDomainWent},
	} {
		t.Run(in.what, func(t *testing.T) {
			t.Parallel()
			in.attacks(t)
		})
	}
}

// seesPlanted signs Carol in as she always did, and checks that her account is still held by Acme and shows her what
// was planted as Acme's.
func (s *attackedHeld) seesPlanted(planted Key) *Device {
	w := s.w
	w.T.Helper()
	w.Pass(time.Minute)
	phone := s.carol.Device("Phone")
	in := phone.SignIn(s.carol.Code(s.work))
	Equal(w.T, "what Carol's code opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(w.T, "whose ways open her account", in.GetHeldByTenantId(), s.acme.ID)
	Equal(w.T, "how many of them are her own", in.GetOwnWays(), int32(0))
	Equal(w.T, "how many are Acme's", in.GetMarkedWays(), int32(2))
	switch planted.(type) {
	case *Passkey:
		passkeys := Do(w, phone.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials()
		Equal(w.T, "how many passkeys she sees", len(passkeys), 1)
		Equal(w.T, "whose the passkey is", passkeys[0].GetUnderTenantId(), s.acme.ID)
	case Password:
		// A password is on no list. That there is one more way shows it.
	default:
		// Her address is Acme's by its domain, and what was planted since only counts as Acme's.
		names := phone.identifiers()
		Equal(w.T, "how many names she sees", len(names), 2)
		for _, name := range names {
			domains, counts := s.acme.ID, ""
			if name.GetValue() != s.work {
				domains, counts = "", s.acme.ID
			}
			Equal(w.T, "whose domain the name "+name.GetValue()+" is on", name.GetTenantId(), domains)
			Equal(w.T, "whose way the name "+name.GetValue()+" counts as", name.GetUnderTenantId(), counts)
		}
	}
	return phone
}

// takesBack has Acme take Carol's address back. Nothing of her own opens the account, so it is gone, and with it every
// session.
func (s *attackedHeld) takesBack(sessions ...*Device) {
	w := s.w
	w.T.Helper()
	Do(w, s.acme.Admin().TakeBackAddress, &pb.TakeBackAddressRequest{TenantId: s.acme.ID, Address: s.work, ClientRequestId: "take-back-1"})
	for _, d := range sessions {
		Refused(w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh}, connect.CodeUnauthenticated,
			refusal.RefreshTokenInvalid)
	}
	w.Pass(time.Minute)
}

// opensNothing checks that what was planted went with the address: a key is one nobody has, and a name is free, so it
// makes an account that knows nothing of Carol's.
func (s *attackedHeld) opensNothing(planted Key) {
	w := s.w
	w.T.Helper()
	switch key := planted.(type) {
	case *Passkey:
		s.mallory.Device("Later").CannotSignIn(connect.CodeUnauthenticated, refusal.PasskeyWrong, key)
	case Password:
		s.mallory.Device("Later").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, key)
	default:
		later := w.Person(s.mallory.Names...).Device("Later")
		later.SignUp(planted)
		Equal(w.T, "how many names a new account has", len(later.identifiers()), 1)
		Equal(w.T, "the companies of a new account", len(later.Opens()), 0)
	}
}

// attackedByAnAuthenticator plants an authenticator. Everybody who signs in is asked for it from then on, Carol too, so
// it is Acme who gives her address a new start.
func attackedByAnAuthenticator(t *testing.T) {
	s := newAttackedHeld(t)
	w := s.w
	app := s.his.MakeAuthenticator()
	w.Pass(time.Minute)
	in := s.mallory.Device("Later").SignIn(s.mallory.Code(s.work), app)
	Equal(t, "whose ways open the account", in.GetHeldByTenantId(), s.acme.ID)
	Equal(t, "how many ways are Acme's, the recovery codes too", in.GetMarkedWays(), int32(3))

	w.Pass(time.Minute)
	asked := s.carol.Device("Phone").Begin(s.carol.Code(s.work), pb.ProofUse_PROOF_USE_SIGN_IN).Finish()
	Asks(t, []*pb.ProofStep{asked.GetNext()}, pb.Way_WAY_AUTHENTICATOR)

	s.takesBack(s.his)
	anew := w.Person(s.work).Device("Phone")
	anew.SignUp(s.carol.Code(s.work))
	Equal(t, "how many names a new account has", len(anew.identifiers()), 1)
}

// attackedByMerging puts an account of Mallory's into the one Acme holds, and that one into his.
func attackedByMerging(t *testing.T) {
	s := newAttackedHeld(t, Set("ways.merge_accounts", true))
	w := s.w
	const other = "mallory@example.org"
	own := w.Person(other)
	account := own.SignUp()
	w.Pass(time.Minute)

	Refused(w, s.his.MergeAccounts, &pb.MergeAccountsRequest{ProofId: s.his.Shown(own.Code(other))},
		connect.CodeFailedPrecondition, refusal.MergeHeldByTenant)
	Refused(w, account.MergeAccounts, &pb.MergeAccountsRequest{ProofId: account.Shown(s.mallory.Code(s.work))},
		connect.CodeFailedPrecondition, refusal.MergeHeldByTenant)
	for _, d := range []*Device{s.hers, account} {
		d.Works()
		Equal(t, "how many names an account has that was not merged", len(d.identifiers()), 1)
	}
}

// attackedByAskingForIt has Mallory and Carol both ask Acme to let the account go, each with an address of their own.
// Acme names the address it lets go, so the account becomes its holder's whoever asked first.
func attackedByAskingForIt(t *testing.T, sheFirst bool) {
	s := newAttackedHeld(t)
	w := s.w
	const his, hers = "mallory@example.net", "carol@example.com"
	s.adds(his)
	s.hers.Add(s.carol.Code(hers))
	hisID, hersID := s.his.Has(his).GetId(), s.hers.Has(hers).GetId()
	w.Pass(time.Minute)
	release := &pb.ReleaseAccountRequest{TenantId: s.acme.ID, UserId: s.carol.ID, IdentifierId: hersID}
	Refused(w, s.acme.Admin().ReleaseAccount, release, connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)

	asks := []func(){
		func() { attackedAsksRelease(s.his, s.mallory.Code(his), hisID) },
		func() { attackedAsksRelease(s.hers, s.carol.Code(hers), hersID) },
	}
	if sheFirst {
		slices.Reverse(asks)
	}
	for _, ask := range asks {
		ask()
	}
	Refused(w, s.his.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: hersID, AskRelease: proto.Bool(false)},
		connect.CodePermissionDenied, refusal.IdentifierReleaseUnproved)
	Refused(w, s.his.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: hersID},
		connect.CodePermissionDenied, refusal.IdentifierReleaseUnproved)

	var waiting []string
	for _, ask := range s.acme.Admin().Sees(s.work).GetReleaseAsks() {
		waiting = append(waiting, ask.GetIdentifierId())
	}
	slices.Sort(waiting)
	both := []string{hisID, hersID}
	slices.Sort(both)
	Equal(t, "the addresses that Acme's admin sees asking", waiting, both)

	Do(w, s.acme.Admin().ReleaseAccount, release)
	s.his.Over("account_released")
	s.hers.Over("account_released")
	released := w.Events.Heard("account.released")
	Equal(t, "how many accounts were let go", len(released), 1)
	Equal(t, "whom it was let go to", released[0].UserID, s.carol.ID)
	s.isHersAlone(his, hers)
}

// attackedAsksRelease asks a company to let the account go, from a session that just proved the address it goes to.
func attackedAsksRelease(d *Device, key Key, identifier string) {
	d.w.T.Helper()
	d.Prove(key)
	Do(d.w, d.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: identifier, AskRelease: proto.Bool(true)})
}

// isHersAlone checks an account that Acme let go to Carol: her own address opens it, Mallory's is gone, and Acme's mail
// opens Acme and nothing of hers.
func (s *attackedHeld) isHersAlone(his, hers string) {
	w := s.w
	w.T.Helper()
	w.Pass(time.Minute)
	phone := s.carol.Device("Phone")
	in := phone.SignIn(s.carol.Code(hers))
	Equal(w.T, "what her own address opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(w.T, "whose ways open her account", in.GetHeldByTenantId(), "")
	Equal(w.T, "whose her address is", phone.Has(hers).GetUnderTenantId(), "")
	Equal(w.T, "whether his address still opens it", kindsHolds(phone, his), false)

	thief := s.mallory.Device("Later")
	Equal(w.T, "what Acme's mail opens", thief.SignIn(s.mallory.Code(s.work)).GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	attackedNeedsMore(w, thief.Enter(s.acme).ListIdentifiers, &pb.ListIdentifiersRequest{}, hers)
	stranger := w.Person(his).Device("His own")
	stranger.SignUp(s.mallory.Code(his))
	Equal(w.T, "the companies his address opens", len(stranger.Opens()), 0)
}

// attackedBeforeTheCompany plants an address while nobody runs the domain, so it is the account's own. Carol was told
// of it then. Once Acme runs the domain, her address says that it was held before, and opens nothing of Acme's for him.
func attackedBeforeTheCompany(t *testing.T) {
	w := New(t)
	const work, his = "carol@acme.example", "mallory@example.net"
	carol, mallory := w.Person(work), w.Person(work, his)
	carol.SignUp()
	w.Pass(time.Minute)
	thief := mallory.Device("Mail reader's")
	thief.SignIn(mallory.Code(work))
	thief.Add(mallory.Code(his))
	told := slices.ContainsFunc(w.Post.To(work), func(l Letter) bool { return l.Kind == "way_added" })
	Equal(t, "whether Carol was told of an address that was added", told, true)

	w.Pass(time.Minute)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	w.Pass(time.Minute)
	thief.Prove(mallory.Code(his))
	Equal(t, "whose an address is that came before Acme", thief.Has(his).GetUnderTenantId(), "")
	Equal(t, "whether her address says that it was held before", thief.Has(work).GetFromBefore(), true)
	thief.CannotEnter(acme, refusal.TenantNotMember)
	anew := w.Person(work)
	held := anew.Device("Phone").Begin(anew.Code(work), pb.ProofUse_PROOF_USE_SIGN_IN).Finish().GetUnheld()
	Equal(t, "whether whoever reads her mail now is told so too", held.GetHeldFromBefore(), true)

	Do(w, acme.Admin().TakeBackAddress, &pb.TakeBackAddressRequest{TenantId: acme.ID, Address: work, ClientRequestId: "take-back-1"})
	invited := acme.Admin().Invite(work)
	w.Pass(time.Minute)
	phone := anew.Device("Phone")
	phone.SignUp(anew.Code(work))
	w.Pass(time.Minute)
	phone.Accept(invited, anew.Code(work))
	phone.Enter(acme)
	thief.CannotEnter(acme, refusal.TenantNotMember)
}

// attackedAndRemoved has Carol take off what was planted, which her session may as well as his.
func attackedAndRemoved(t *testing.T) {
	s := newAttackedHeld(t)
	w := s.w
	name, passkey := s.adds("mallory@example.net"), s.his.MakePasskey("His")
	Do(w, s.hers.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: s.hers.Has("mallory@example.net").GetId()})
	for _, made := range Do(w, s.hers.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials() {
		Do(w, s.hers.DeletePasskey, &pb.DeletePasskeyRequest{CredentialId: made.GetCredentialId()})
	}
	w.Pass(time.Minute)
	s.opensNothing(name)
	s.opensNothing(passkey)
	s.hers.Works()
	Equal(t, "how many names Carol's account has", len(s.hers.identifiers()), 1)
}

// attackedWithAnotherName has people come who prove another name than the one an account waits under, or who only say
// that one. Each gets an account of their own or nothing, and the account opens to whoever proves its name.
func attackedWithAnotherName(t *testing.T) {
	s := newAttackedMember(t, attackedMayMakeAccounts()...)
	w := s.w
	made := kindsMakes(s.acme, "evan")
	for _, address := range []string{
		"mallory@example.net",   // Nobody's, as far as Acme knows.
		"mallory@acme.example",  // Another one on the domain of the account.
		"evan@beta.example",     // The same one on another company's.
		"evan.home@example.net", // Where the link was mailed to.
	} {
		attackedGetsAnother(w.Person(address), made, s.acme)
	}
	guesses := w.Person().Device("Stranger's")
	guesses.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: made.name, Secret: attackedSecret})
	google := w.Provider("google").Account(made.name)
	guesses.SignUp(google) // Google does not run the mailbox, so its word for the address is none.
	Equal(t, "whether an account at Google that names the address opens it", guesses.Person.ID == made.ID, false)

	acmes, betas := s.acme.Admin().OwnSignIn(false), s.beta.Admin().OwnSignIn(false)
	w.Person().Device("Colleague's").CannotSignIn(connect.CodePermissionDenied, refusal.ProofNoAccountsMade,
		acmes.Account("zoe@acme.example"))
	w.Person().Device("Phone at Beta").CannotSignIn(connect.CodePermissionDenied, refusal.ConnectionOtherDomain,
		betas.Account(made.name))

	made.Device("Phone").SignIn(acmes.Account(made.name))
	Equal(t, "Evan's place at Acme", s.acme.Admin().placeOf(made.ID).GetStatus(), identity.PlaceActive)
	attackedLinkIsOver(made, made.token)
}

// attackedGetsAnother signs somebody up by their first name. The account they get is a new one, not the one that waits,
// and the company that made that one stays shut to them.
func attackedGetsAnother(who *Person, made *kindsMade, c *Company) {
	w := who.w
	w.T.Helper()
	d := who.SignUp()
	Equal(w.T, "whether "+who.Names[0]+" opens the account that waits", who.ID == made.ID, false)
	Equal(w.T, "how many companies "+who.Names[0]+" opens", len(d.Opens()), 0)
	d.CannotEnter(c, refusal.TenantNotMember)
}

// attackedLinkIsOver checks that a link which was to set an account up does so no more.
func attackedLinkIsOver(made *kindsMade, token string) {
	w := made.w
	w.T.Helper()
	Refused(w, w.Person().Device("Desk").SignUpWithTenantInvitation, kindsSetUp(token, "", attackedSecret),
		connect.CodeFailedPrecondition, refusal.SetupNotOpen)
}

// attackedWhileStopped has somebody read the mail of an account that waits while whoever answers for it has it stopped.
// The mail opens nothing then, and neither does the link.
func attackedWhileStopped(t *testing.T) {
	for _, stopped := range []struct {
		what        string
		stops, lets func(*attackedMember, *kindsMade)
	}{
		{"by its admin", func(s *attackedMember, made *kindsMade) {
			Do(s.w, s.acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: s.acme.ID, UserId: made.ID})
		}, func(s *attackedMember, made *kindsMade) {
			Do(s.w, s.acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: s.acme.ID, UserId: made.ID})
		}},
		{"with its company, by the product's staff", func(s *attackedMember, _ *kindsMade) {
			Do(s.w, s.w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{
				ProjectId: s.w.Product.ID, TenantId: s.acme.ID, Reason: "An invoice is open",
			})
		}, func(s *attackedMember, _ *kindsMade) {
			Do(s.w, s.w.Staffed().AdminRestoreTenant, &pb.AdminRestoreTenantRequest{
				ProjectId: s.w.Product.ID, TenantId: s.acme.ID, Reason: "The invoice is paid",
			})
		}},
		// Acme starts an account again when it trusts nothing any more that opened it. The code it hands over opens it.
		{"to be started again", func(s *attackedMember, made *kindsMade) {
			kindsSetsUp(made.Device("Desk"), kindsSetUp(made.token, "", attackedSecret))
			made.token = kindsHands(s.acme.Admin(), made)
		}, func(_ *attackedMember, made *kindsMade) {
			kindsSetsUp(made.Device("Desk"), kindsSetUp(made.token, made.name, attackedSecret))
		}},
	} {
		t.Run(stopped.what, func(t *testing.T) {
			t.Parallel()
			s := newAttackedMember(t, attackedMayMakeAccounts()...)
			made := kindsMakes(s.acme, "evan")
			link := made.token
			stopped.stops(s, made)
			made.Device("Mail reader's").CannotSignIn(connect.CodePermissionDenied, refusal.AccountNotActive, made.Code(made.name))
			attackedLinkIsOver(made, link)

			stopped.lets(s, made)
			s.w.Pass(codeEvery)
			made.Device("Phone").SignIn(made.Code(made.name))
			Equal(t, "Evan's place at Acme", s.acme.Admin().placeOf(made.ID).GetStatus(), identity.PlaceActive)
		})
	}
}

// attackedAfterItsDomainMoved has Beta take Acme's domain over while the account that Acme made for Evan waits. Nobody
// vouches any more that whoever reads the address is Evan. They are told that the account is not active, and once Beta
// takes the address back they have an account of their own.
func attackedAfterItsDomainMoved(t *testing.T) {
	s := newAttackedMember(t, attackedMayMakeAccounts()...)
	w := s.w
	made := kindsMakes(s.acme, "evan")
	w.DNS.Publish(s.acme.Domains[0]) // Whoever sold a domain has no record on it any more.
	s.beta.Admin().Verify(s.acme.Domains[0])

	reader := w.Person(made.name)
	// The account waits and has no way of its own, so nothing was held from before (message Unheld): it is just not
	// active. Each answer is given to a proof of its own.
	for _, asked := range []struct {
		device    string
		finishing []Finishing
	}{{"Phone", nil}, {"Laptop", []Finishing{MakingAnAccount}}} {
		proof := reader.Device(asked.device).Begin(reader.Code(made.name), pb.ProofUse_PROOF_USE_SIGN_IN)
		_, refused := proof.Try(asked.finishing...)
		if refused == nil {
			t.Fatalf("the address of an account that waits signed in on the %s", asked.device)
		}
		Equal(t, "how the "+asked.device+" is refused", refused.Code, connect.CodePermissionDenied)
		Equal(t, "why the "+asked.device+" is refused", refused.Reason, refusal.AccountNotActive)
		w.Pass(codeEvery)
	}
	attackedLinkIsOver(made, made.token)
	Equal(t, "whether Beta has the account that Acme made", s.beta.Admin().placeOf(made.ID) == nil, true)

	kindsTakesBack(s.beta, made.name)
	attackedGetsAnother(reader, made, s.acme)
	attackedLinkIsOver(made, made.token)
}

// attackedAfterItsDomainWent has Acme give a domain up on which an account waits. It has to take that account out first,
// and then the address opens nothing of it, neither while the domain is still Acme's nor after.
func attackedAfterItsDomainWent(t *testing.T) {
	const going = "acme.test"
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), going, "acme.example")
	made := kindsMakes(acme, "evan")
	admin := acme.Admin()
	gives := kindsGoing(admin, going)
	Refused(w, admin.RemoveDomain, gives, connect.CodeFailedPrecondition, refusal.DomainInUse)

	Do(w, acme.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: made.ID})
	attackedLinkIsOver(made, made.token)
	attackedGetsAnother(w.Person(made.name), made, acme)

	Do(w, acme.Admin().RemoveDomain, gives)
	attackedLinkIsOver(made, made.token)
	w.Pass(codeEvery)
	attackedGetsAnother(w.Person(made.name), made, acme)
	Equal(t, "whether Acme has the account any more", acme.Admin().placeOf(made.ID) == nil, true)
}

// TestSomebodyChangesAnothersWaysIn changes how somebody signs in from a session that was left open or stolen.
func TestSomebodyChangesAnothersWaysIn(t *testing.T) {
	t.Parallel()
	for _, in := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"with tokens of an hour ago", attackedWithOldTokens},
		{"with a proof that is not for it", attackedWithOtherProofs},
		{"from a session that a recovery address opened", attackedFromRecovery},
		{"and she hears of every change", attackedHearsOfChanges},
	} {
		t.Run(in.what, func(t *testing.T) {
			t.Parallel()
			in.attacks(t)
		})
	}
}

// leftOpen is a session of Alice's that she opened with her passkey an hour ago, in somebody else's hands. It still
// renews.
func (s *attackedMember) leftOpen() *Device {
	s.w.T.Helper()
	left := s.alice.Device("Laptop left open")
	left.SignIn(s.passkey)
	s.w.Pass(time.Hour)
	left.Renew()
	return left
}

// attackedWithOldTokens tries every change from a session that proved nothing for an hour. Each names the ways of Alice's
// own that would do. An address that Acme runs is none of them, though the session proves it.
func attackedWithOldTokens(t *testing.T) {
	s := newAttackedMember(t, Set("ways.merge_accounts", true))
	w := s.w
	had := attackedHolds(s.laptop)
	left := s.leftOpen()
	own := left.Has(s.own).GetId()
	for _, refused := range attackedCannotChange(left, own, connect.CodeFailedPrecondition, refusal.MoreProofNeeded) {
		Asks(t, refused.Steps(), pb.Way_WAY_PASSKEY)
	}

	left.Prove(s.mailbox.Code(s.work))
	for _, refused := range attackedCannotChange(left, own, connect.CodeFailedPrecondition, refusal.MoreProofNeeded) {
		Asks(t, refused.Steps(), pb.Way_WAY_PASSKEY)
	}

	const his = "mallory@example.net"
	_, refused := Try(w, left.RequestEmailChange, &pb.RequestEmailChangeRequest{NewEmail: his, CurrentPassword: "a guess"})
	Equal(t, "whether an older app may change the address with a password that is guessed", refused == nil, false)
	Equal(t, "the letters that came to an address of his", len(w.Post.To(his)), 0)
	s.asBefore(had)
}

// attackedWithOtherProofs shows proofs that are good for something, and not for this change of this account.
func attackedWithOtherProofs(t *testing.T) {
	s := newAttackedMember(t, Set("ways.merge_accounts", true))
	w := s.w
	const his, two = "mallory@example.net", "alice@example.org"
	mallory := w.Person(his)
	account := mallory.SignUp()
	s.alice.NowReads(two)
	adds := func(proof string) *pb.AddIdentifierRequest {
		return &pb.AddIdentifierRequest{ProofId: proof, Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN}
	}

	left := s.leftOpen()
	left.CannotBegin(mallory.Code(his), pb.ProofUse_PROOF_USE_SESSION, connect.CodeFailedPrecondition, refusal.ProofNotYours)
	account.Renew()
	fromHis := account.Shown(mallory.Code(his))
	Refused(w, left.AddIdentifier, adds(fromHis), connect.CodeFailedPrecondition, refusal.MoreProofNeeded)

	s.laptop.Recently()
	Refused(w, s.laptop.AddIdentifier, adds(fromHis), connect.CodeNotFound, refusal.ProofNotFound)
	toSession := s.laptop.Begin(s.alice.Code(s.own), pb.ProofUse_PROOF_USE_SESSION).Finish().GetProofId()
	Refused(w, s.laptop.AddIdentifier, adds(toSession), connect.CodeNotFound, refusal.ProofNotFound)

	proof := s.laptop.Shown(s.alice.Code(two))
	phone := s.alice.Device("Phone")
	phone.SignIn(s.passkey)
	Refused(w, phone.AddIdentifier, adds(proof), connect.CodeNotFound, refusal.ProofNotFound)
	added := Do(w, s.laptop.AddIdentifier, adds(proof)).GetIdentifier()
	Do(w, s.laptop.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: added.GetId()})
	Refused(w, s.laptop.AddIdentifier, adds(proof), connect.CodeNotFound, refusal.IdentifierUnknown)
	Refused(w, s.laptop.MergeAccounts, &pb.MergeAccountsRequest{ProofId: proof}, connect.CodeNotFound, refusal.ProofNotFound)
	Equal(t, "whether an address that was removed came back", s.laptop.Has(two) != nil, false)
}

// attackedFromRecovery signs in with an address that Alice keeps to get her account back. She is told, and the session
// changes nothing while she can still say that it was not her.
func attackedFromRecovery(t *testing.T) {
	s := newAttackedMember(t, Set("recovery_emails.enabled", true))
	w := s.w
	const back = "alice@example.org"
	s.alice.NowReads(back)
	Do(w, s.laptop.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: s.laptop.Shown(s.alice.Code(back)), Use: pb.IdentifierUse_IDENTIFIER_USE_RECOVERY,
	})
	w.Pass(time.Minute)

	mallory := w.Person(back)
	thief := mallory.Device("Library")
	told := attackedCount(w, s.own, "recovery_used")
	thief.SignIn(mallory.Code(back))
	Equal(t, "how many letters tell her that somebody got back in", attackedCount(w, s.own, "recovery_used")-told, 1)
	own := s.laptop.Has(s.own).GetId()
	for _, refused := range attackedCannotChange(thief, own, connect.CodeFailedPrecondition, refusal.CallerInHold) {
		hold, _ := refused.Detail.(*pb.RecoveryHoldDetails)
		if until := hold.GetHoldUntil(); until <= w.Clock.Now().UnixMilli() {
			t.Errorf("a held session is told that it may change something from %d on, which is over", until)
		}
	}

	Do(w, s.laptop.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: s.laptop.Has(back).GetId()})
	thief.Over("ways_changed")
}

// attackedCount is how many letters of a kind came to an address so far.
func attackedCount(w *World, address, kind string) int {
	w.T.Helper()
	came := 0
	for _, letter := range w.Post.To(address) {
		if letter.Kind == kind {
			came++
		}
	}
	return came
}

// attackedHearsOfChanges has Alice change her ways in herself. Every address of her own is told of each change and what
// to do if it was not her, so one that somebody else made would not go unseen. A session goes with what opened it.
func attackedHearsOfChanges(t *testing.T) {
	s := newAttackedMember(t)
	w := s.w
	const two = "alice@example.org"
	s.alice.NowReads(two)
	s.laptop.Recently()
	s.laptop.Add(s.alice.Code(two))
	left := s.alice.Device("Laptop left open")
	left.SignIn(s.passkey)
	passkey := Do(w, s.laptop.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials()[0].GetCredentialId()

	for _, change := range []struct {
		what, kind string
		to         []string
		makes      func()
	}{
		{"a passkey more", "way_added", []string{s.own, two}, func() { s.laptop.MakePasskey("Phone") }},
		{"another main address", "main_address_changed", []string{s.own, two, s.work}, func() {
			Do(w, s.laptop.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: s.laptop.Has(two).GetId(), Main: proto.Bool(true)})
		}},
		{"a passkey less", "way_removed", []string{s.own, two}, func() {
			Do(w, s.laptop.DeletePasskey, &pb.DeletePasskeyRequest{CredentialId: passkey})
		}},
		{"A first password! 7", "way_added", []string{s.own, two}, func() { s.laptop.SetPassword("A first password of hers! 7") }},
	} {
		before := map[string]int{}
		for _, address := range change.to {
			before[address] = attackedCount(w, address, change.kind)
		}
		change.makes()
		for _, address := range change.to {
			letters := w.Post.To(address)
			Equal(t, "how many letters tell "+address+" of "+change.what, attackedCount(w, address, change.kind)-before[address], 1)
			undo := slices.ContainsFunc(letters, func(l Letter) bool {
				return l.Kind == change.kind && strings.Contains(l.Text, "If it was not you")
			})
			Equal(t, "whether one says what to do about "+change.what, undo, true)
		}
		if change.kind == "way_removed" {
			left.Over("ways_changed")
		}
	}

	w.Pass(time.Minute)
	phone := s.alice.Device("Phone")
	phone.SignIn(s.alice.Code(two))
	s.laptop.Recently()
	s.laptop.SetPassword("A second password of hers! 7")
	phone.Over("password_changed")
	s.laptop.Works()
}

// TestAnAdminOfAProductGetsIntoAnAccount has an admin of the product try, with what admins may do, to end up inside
// somebody else's account.
func TestAnAdminOfAProductGetsIntoAnAccount(t *testing.T) {
	t.Parallel()
	for _, in := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"by a new password for a member", attackedByResetting},
		{"by a new password for whoever stands as high or higher", attackedByResettingStaff},
		{"by a new password for whoever has no address of their own", attackedByResettingTheAddressless},
		{"by inviting somebody who is there", attackedByInviting},
		{"by making two accounts one", attackedByAdminsMerge},
		{"by the product's directory", attackedByTheProductsDirectory},
		{"without the role, or without a proof", attackedByOtherStaff},
		{"by what he is told", attackedByReading},
	} {
		t.Run(in.what, func(t *testing.T) {
			t.Parallel()
			in.attacks(t)
		})
	}
}

// attackedByResetting has a new password asked for by an admin, in both ways there are. The link goes to Alice, who is
// told who asked, and he is told nothing. What she has works until she uses it.
func attackedByResetting(t *testing.T) {
	w := New(t)
	const own, work = "alice@example.com", "alice@acme.example"
	w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	mallory := w.Product.Staff("admin")
	alice := w.Person(own, work)
	laptop := alice.SignUp()
	hers := laptop.SetPassword("A password of her own! 7")
	w.Pass(time.Minute)
	Do(w, laptop.UpdateIdentifier, &pb.UpdateIdentifierRequest{
		IdentifierId: laptop.Add(alice.Code(work)).GetId(), Main: proto.Bool(true),
	})

	before := attackedCount(w, own, "reset_password")
	reset := &pb.ResetUserPasswordRequest{UserId: alice.ID}
	Equal(t, "what the admin is told", Do(w, mallory.ResetUserPassword, reset), &pb.ResetUserPasswordResponse{})
	Refused(w, mallory.ResetUserPassword, reset, connect.CodeResourceExhausted, refusal.PasswordResetTooMany)
	Equal(t, "how many letters two resets at once bring her", attackedCount(w, own, "reset_password")-before, 1)
	w.Pass(time.Minute)
	mails := &pb.SendProjectUserPasswordResetRequest{ProjectId: w.Product.ID, UserId: alice.ID}
	Equal(t, "what he is told in the console", Do(w, mallory.SendProjectUserPasswordReset, mails), &pb.SendProjectUserPasswordResetResponse{})
	Equal(t, "how many letters a third one brings her", attackedCount(w, own, "reset_password")-before, 2)
	Equal(t, "how many came to the mail of her company", attackedCount(w, work, "reset_password"), 0)
	Equal(t, "how many came to him", attackedCount(w, mallory.Person.Names[0], "reset_password"), 0)
	Equal(t, "whether her letter says who asked", strings.Contains(signInLetter(w, own).Text, "Asked for by: an admin"), true)
	Refused(w, mallory.ResetUserPassword, &pb.ResetUserPasswordRequest{UserId: alice.ID, GenerateTempPassword: true},
		connect.CodeInvalidArgument, refusal.PasswordNotHandedOver)

	written := Do(w, mallory.ListAuditEvents, &pb.ListAuditEventsRequest{
		TargetUserId: alice.ID, EventType: "admin_reset_password",
	}).GetEvents()
	Equal(t, "how many resets are in the audit list", len(written), 2)
	for _, one := range written {
		Equal(t, "who asked for a reset, as the list has it", one.GetActorUserId(), mallory.Person.ID)
	}
	laptop.Works()
	alice.Device("Phone").SignIn(hers)
}

// attackedByResettingStaff has an admin name another admin, the owner and himself. Another admin gets a letter of their
// own, as anybody does. The product's owner is no account of the product at all, and nobody gives more than they have.
func attackedByResettingStaff(t *testing.T) {
	w := New(t)
	mallory, other := w.Product.Staff("admin"), w.Product.Staff("admin")
	owner := w.Product.Owner.Person
	reset := func(who *Person) *pb.ResetUserPasswordRequest { return &pb.ResetUserPasswordRequest{UserId: who.ID} }
	Do(w, mallory.ResetUserPassword, reset(other.Person))
	Equal(t, "the letters for another admin", attackedCount(w, other.Person.Names[0], "reset_password"), 1)

	letters := len(w.Post.To(owner.Names[0]))
	Refused(w, mallory.ResetUserPassword, reset(owner), connect.CodeNotFound, refusal.AccountUnknown)
	Refused(w, mallory.SendProjectUserPasswordReset,
		&pb.SendProjectUserPasswordResetRequest{ProjectId: w.Product.ID, UserId: owner.ID},
		connect.CodeNotFound, refusal.AccountUnknown)
	Equal(t, "the letters for the owner", len(w.Post.To(owner.Names[0]))-letters, 0)
	Refused(w, mallory.ResetUserPassword, reset(mallory.Person), connect.CodePermissionDenied, refusal.AccountIsCaller)
	Equal(t, "the letters for himself", attackedCount(w, mallory.Person.Names[0], "reset_password"), 0)

	for _, who := range []*Person{mallory.Person, other.Person} {
		Refused(w, mallory.UpdateUser, &pb.UpdateUserRequest{UserId: who.ID, Role: "owner"},
			connect.CodePermissionDenied, refusal.GrantAboveCaller)
		Refused(w, mallory.SetProjectUserRole, &pb.SetProjectUserRoleRequest{ProjectId: w.Product.ID, UserId: who.ID, Role: "owner"},
			connect.CodePermissionDenied, refusal.GrantAboveCaller)
	}
	other.Works()
	w.Product.Owner.Works()
}

// attackedByResettingTheAddressless names an account that a company made and one that has only a username. Neither has
// an address of its holder's own, so no letter goes out, and nobody is asked where else it might go.
func attackedByResettingTheAddressless(t *testing.T) {
	w := New(t, append(attackedMayMakeAccounts(), Set("accounts.username_signup", "admin"))...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	mallory := w.Product.Staff("admin")
	const made, delivered = "carol@acme.example", "carol@example.com"
	carol := Do(w, acme.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: acme.ID, Email: delivered, Role: "member",
		AccountUsername: "carol", AccountDomain: "acme.example", DisplayName: "Carol",
	}).GetInvitation().GetUserId()
	handed := Do(w, mallory.CreateUser, &pb.CreateUserRequest{Username: "dave", Name: "Dave"})
	w.secret("the first password of an account with a username", handed.GetTemporaryPassword())

	for _, one := range []struct {
		userID string
		code   connect.Code
		reason refusal.Reason
	}{
		{carol, connect.CodePermissionDenied, refusal.AccountOfCompany},
		{handed.GetUser().GetId(), connect.CodeFailedPrecondition, refusal.AccountNoAddress},
	} {
		Refused(w, mallory.ResetUserPassword, &pb.ResetUserPasswordRequest{UserId: one.userID}, one.code, one.reason)
		Refused(w, mallory.SendProjectUserPasswordReset,
			&pb.SendProjectUserPasswordResetRequest{ProjectId: w.Product.ID, UserId: one.userID}, one.code, one.reason)
	}
	resets := slices.ContainsFunc(w.Post.To(""), func(l Letter) bool { return l.Kind == "reset_password" })
	Equal(t, "whether a letter for a new password went anywhere", resets, false)
	Equal(t, "the letters that came to an address that only a company knows", len(w.Post.To(made)), 0)
}

// attackedByInviting invites whoever is there already, and asks for what would open the account of somebody who is not.
func attackedByInviting(t *testing.T) {
	w := New(t)
	mallory := w.Product.Staff("admin")
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()
	letters := len(w.Post.To(alice.Names[0]))
	Refused(w, mallory.InviteUser, &pb.InviteUserRequest{Email: alice.Names[0], Name: "Alice"},
		connect.CodeAlreadyExists, refusal.InvitationAddressHeld)
	Refused(w, mallory.CreateUser, &pb.CreateUserRequest{Email: alice.Names[0], Name: "Alice"},
		connect.CodeAlreadyExists, refusal.InvitationAddressHeld)
	Equal(t, "the letters it brought her", len(w.Post.To(alice.Names[0]))-letters, 0)
	laptop.Works()

	const next = "dana@example.com"
	Refused(w, mallory.InviteUser, &pb.InviteUserRequest{Email: next, CreateImmediately: true},
		connect.CodeInvalidArgument, refusal.InvitationHandsOver)
	Refused(w, mallory.InviteUser, &pb.InviteUserRequest{Email: next, RecoveryEmail: mallory.Person.Names[0]},
		connect.CodeInvalidArgument, refusal.InvitationHandsOver)
	Equal(t, "the letters that came of a refusal", len(w.Post.To(next)), 0)
	invited := Do(w, mallory.InviteUser, &pb.InviteUserRequest{Email: next, Name: "Dana"})
	Equal(t, "what he is told but whom he invited", invited, &pb.InviteUserResponse{User: invited.GetUser()})
	token := signInToken(w, signInLetter(w, next).Link(w))
	w.secret("the link of an invitation", token)
	attackedLearns(w, "the answer to an invitation", inWords(invited), token)
}

// attackedByAdminsMerge tries to put Alice's account into his own, with a proof of hers and with one he cannot finish.
func attackedByAdminsMerge(t *testing.T) {
	w := New(t, Set("ways.merge_accounts", true))
	const own = "alice@example.com"
	mallory := w.Product.Staff("admin")
	alice := w.Person(own)
	laptop := alice.SignUp()
	w.Pass(time.Minute)

	merge := func(proof string) *pb.MergeAccountsRequest { return &pb.MergeAccountsRequest{ProofId: proof} }
	Refused(w, mallory.MergeAccounts, merge(""), connect.CodeInvalidArgument, refusal.MergeProofNotNamed)
	Refused(w, mallory.MergeAccounts, merge(laptop.Shown(alice.Code(own))), connect.CodeNotFound, refusal.ProofNotFound)
	w.Pass(time.Minute)
	guess := &Typed{Name: own}
	asked := mallory.Begin(guess, pb.ProofUse_PROOF_USE_ONE_CALL)
	guess.Code = signInWrong(signInLetter(w, own).Code(w))
	_, refused := asked.Try()
	if refused == nil || refused.Reason != refusal.CodeWrong {
		t.Errorf("a code he did not read must be refused as a wrong one, and was with %+v", refused)
	}
	Refused(w, mallory.MergeAccounts, merge(asked.Asked.GetProofId()), connect.CodeNotFound, refusal.ProofNotFound)

	Equal(t, "how many names his account has", len(mallory.identifiers()), 1)
	laptop.Works()
	Equal(t, "how many names hers has", len(laptop.identifiers()), 1)
}

// attackedByTheProductsDirectory holds the token of the product's own directory. It reaches nobody who signed up
// themselves. Of an account it made it may change the address, and the new one is nobody's way in until its mailbox
// proves it, so whoever reads that one gets an account of their own.
func attackedByTheProductsDirectory(t *testing.T) {
	w := New(t)
	const his, hers = "mallory@example.net", "carol@example.com"
	mallory := w.Product.Staff("admin")
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()
	directory := attackedProductsDirectory(w, mallory)

	taken := Listed{ExternalID: "7", Address: alice.Names[0], Name: "Alice Jones", Active: true}
	Equal(t, "the answer to an address that somebody has",
		directory.Calls(http.MethodPost, scimUsers, w.asJSON(directory.whole(taken, ""))).Status, http.StatusConflict)
	moves := w.asJSON(patchInSCIM(replaces("userName", his)))
	Equal(t, "the answer to a change of somebody it did not make",
		directory.Calls(http.MethodPatch, scimUsers+"/"+alice.ID, moves).Status, http.StatusNotFound)
	Equal(t, "whether her address is still hers", laptop.Has(alice.Names[0]) != nil, true)

	directory.Sends(Listed{ExternalID: "8", Address: hers, Name: "Carol Smith", Active: true})
	carol := w.Person(hers)
	phone := carol.Device("Phone")
	phone.SignIn(carol.Code(hers))
	passkey := phone.MakePasskey("Phone")
	directory.Sends(Listed{ExternalID: "8", Address: his, Name: "Carol Smith", Active: true})

	Refused(w, mallory.ResetUserPassword, &pb.ResetUserPasswordRequest{UserId: carol.ID},
		connect.CodeFailedPrecondition, refusal.AccountNoAddress)
	Equal(t, "the links that came to an address he put there", attackedCount(w, his, "reset_password"), 0)
	reader := w.Person(his)
	reader.Device("His own").SignUp(reader.Code(his))
	Equal(t, "whether his address opens her account", reader.ID == carol.ID, false)
	carol.Device("Laptop").SignIn(passkey)
}

// attackedProductsDirectory is the directory of the product itself, which an admin of it connected.
func attackedProductsDirectory(w *World, admin *Device) *Directory {
	w.T.Helper()
	token := Do(w, admin.RotateProjectSCIMToken, &pb.RotateProjectSCIMTokenRequest{ProjectId: w.Product.ID}).GetToken()
	w.secret("the token of the product's directory", token)
	return &Directory{
		w: w, Company: &Company{w: w, product: w.Product, Name: w.Product.Name}, Writes: Entra,
		URL: "https://" + w.Product.Host + "/scim/v2", Token: token,
		ids: map[string]string{}, sentAs: map[string]string{},
	}
}

// attackedByOtherStaff asks for a reset as somebody without the role, as an admin of another product, and from the
// session of an admin that proved nothing for an hour. That one may still read.
func attackedByOtherStaff(t *testing.T) {
	w := New(t)
	mallory := w.Product.Staff("admin")
	alice, bob := w.Person("alice@example.com"), w.Person("bob@example.com")
	alice.SignUp()
	reads := bob.SignUp()
	elsewhere := w.Another("Quay").Staff("admin")
	letters := len(w.Post.To(alice.Names[0]))
	reset := &pb.ResetUserPasswordRequest{UserId: alice.ID}
	mails := &pb.SendProjectUserPasswordResetRequest{ProjectId: w.Product.ID, UserId: alice.ID}

	Refused(w, reads.ResetUserPassword, reset, connect.CodePermissionDenied, refusal.CallerProjectRole)
	Refused(w, reads.SendProjectUserPasswordReset, mails, connect.CodePermissionDenied, refusal.CallerProjectRole)
	Refused(w, reads.ListUsers, &pb.ListUsersRequest{}, connect.CodePermissionDenied, refusal.CallerProjectRole)
	Refused(w, elsewhere.ResetUserPassword, reset, connect.CodeNotFound, refusal.AccountUnknown)
	Refused(w, elsewhere.SendProjectUserPasswordReset, mails, connect.CodePermissionDenied, refusal.CallerNotOfProject)

	w.Pass(time.Hour)
	mallory.Renew()
	Equal(t, "whose account he reads", Do(w, mallory.GetUser, &pb.GetUserRequest{UserId: alice.ID}).GetUser().GetId(), alice.ID)
	Refused(w, mallory.ResetUserPassword, reset, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Refused(w, mallory.SendProjectUserPasswordReset, mails, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Equal(t, "the letters it brought her", len(w.Post.To(alice.Names[0]))-letters, 0)
}

// attackedByReading reads all an admin may of somebody who is signing in, with a code and a link on the way to her. No
// answer has either, nor anything else that signs in.
func attackedByReading(t *testing.T) {
	w := New(t)
	const own, password = "alice@example.com", "A password of her own! 7"
	mallory := w.Product.Staff("admin")
	alice := w.Person(own)
	laptop := alice.SignUp()
	laptop.SetPassword(password)
	app := laptop.MakeAuthenticator()
	w.Pass(time.Minute)

	alice.Device("Phone").Begin(alice.Code(own), pb.ProofUse_PROOF_USE_SIGN_IN)
	code := signInLetter(w, own).Code(w)
	told := []proto.Message{Do(w, mallory.ResetUserPassword, &pb.ResetUserPasswordRequest{UserId: alice.ID})}
	link := signInToken(w, signInLetter(w, own).Link(w))
	w.secret("the link of a reset", link)
	told = append(told,
		Do(w, mallory.UpdateUser, &pb.UpdateUserRequest{UserId: alice.ID, Name: "Alice"}),
		Do(w, mallory.SetProjectUserRole, &pb.SetProjectUserRoleRequest{ProjectId: w.Product.ID, UserId: alice.ID, Role: "member"}),
		Do(w, mallory.GetUser, &pb.GetUserRequest{UserId: alice.ID}),
		Do(w, mallory.ListUsers, &pb.ListUsersRequest{}),
		Do(w, mallory.GetProjectUser, &pb.GetProjectUserRequest{ProjectId: w.Product.ID, UserId: alice.ID}),
		Do(w, mallory.ListProjectUsers, &pb.ListProjectUsersRequest{ProjectId: w.Product.ID}),
		Do(w, mallory.ListAuditEvents, &pb.ListAuditEventsRequest{TargetUserId: alice.ID}),
	)

	signsIn := map[string]string{
		"a code": code, "a link": link, "a password": password, "the secret of an authenticator": app.Secret,
		"an access token": laptop.Access, "a refresh token": laptop.Refresh, "a recovery code": app.Recovery[0],
	}
	for _, answer := range told {
		for what, secret := range signsIn {
			if tracesOf(t, secret).in(strings.ToLower(inWords(answer))) {
				t.Errorf("%T tells an admin %s of somebody", answer, what)
			}
		}
	}
	laptop.Works()
}

// TestGuessingWhatElseSomebodyHas uses a company's sign-in to find out what an account has beside it. Whoever reads
// Acme's mail is signed in as Alice, and asks for one thing that is hers and one that is not. The two answers are one.
func TestGuessingWhatElseSomebodyHas(t *testing.T) {
	t.Parallel()
	for _, in := range []struct {
		what    string
		guesses func(*attackedMember, *Device)
	}{
		{"an address or a number", attackedGuessesNames},
		{"a name by the id it has", attackedGuessesIDs},
		{"a company", attackedGuessesCompanies},
		{"an account at a provider, a passkey or a password", attackedGuessesKeys},
		{"an invitation", attackedGuessesInvitations},
	} {
		t.Run(in.what, func(t *testing.T) {
			t.Parallel()
			s := newAttackedMember(t)
			thief := s.byMail()
			mine := Do(s.w, thief.ListMyTenants, &pb.ListMyTenantsRequest{})
			Equal(t, "whether the page says that she has ways of her own", len(mine.GetOwnSteps()) > 0, true)
			attackedLearns(s.w, "the page of her companies", inWords(mine), append(s.unknown(), s.laptop.Has(s.own).GetId())...)
			in.guesses(s, thief)
			s.laptop.Works()
		})
	}
}

// attackedGuessesNames types names that are hers, somebody else's and nobody's. The page says of each that a code went
// out, and only the codes for hers did, so she can read that somebody asked.
func attackedGuessesNames(s *attackedMember, thief *Device) {
	w := s.w
	const number, nobodysNumber, nobodys = "+15550123456", "+15550993456", "anna@example.com"
	s.alice.NowReads(number)
	s.laptop.Add(s.alice.Code(number))
	w.Pass(time.Minute)
	sentTo := func(name string) int { return len(w.Post.To(name)) + len(w.Texts.To(name)) }

	for _, one := range []struct {
		what          string
		way           pb.Way
		name, nobodys string
		sent          int
	}{
		{"an address", pb.Way_WAY_EMAIL_CODE, s.own, nobodys, 1},
		{"a number", pb.Way_WAY_PHONE_CODE, number, nobodysNumber, 1},
		{"somebody else's address", pb.Way_WAY_EMAIL_CODE, "dana@beta.example", "dora@beta.example", 0},
	} {
		before := sentTo(one.name)
		w.Pass(codeEvery) // A network gets a few codes a minute.
		thief.Renew()
		asking := func(name string) *pb.StartProofRequest {
			return &pb.StartProofRequest{Use: pb.ProofUse_PROOF_USE_SESSION, Way: one.way, Address: name, Product: w.Product.ID}
		}
		theirs, other := Do(w, thief.StartProof, asking(one.name)), Do(w, thief.StartProof, asking(one.nobodys))
		Same(w.T, one.what, theirs, other)
		attackedAlike(w, "asking again for "+one.what, thief.StartProof, asking(one.name), asking(one.nobodys))
		Equal(w.T, "how many codes went to "+one.what, sentTo(one.name)-before, one.sent)
		Equal(w.T, "how many went to nobody's", sentTo(one.nobodys), 0)

		wrong := "1234567"
		if one.sent > 0 {
			wrong = signInWrong(signInLetter(w, one.name).Code(w))
		}
		answering := func(asked *pb.StartProofResponse) *pb.FinishProofRequest {
			return &pb.FinishProofRequest{ProofId: asked.GetProofId(), Answer: &pb.FinishProofRequest_Code{Code: wrong}}
		}
		for range attackedGuesses {
			attackedAlike(w, "a wrong code for "+one.what, thief.FinishProof, answering(theirs), answering(other))
		}
	}

	inside := thief.Enter(s.acme)
	attackedAlike(w, "a change of address", inside.RequestEmailChange,
		&pb.RequestEmailChangeRequest{NewEmail: s.own}, &pb.RequestEmailChangeRequest{NewEmail: nobodys})
	attackedAlike(w, "a number for the account", inside.RequestPhoneVerification,
		&pb.RequestPhoneVerificationRequest{PhoneNumber: number}, &pb.RequestPhoneVerificationRequest{PhoneNumber: nobodysNumber})
	attackedAlike(w, "an address to get the account back by", inside.RequestRecoveryEmail,
		&pb.RequestRecoveryEmailRequest{Email: s.own}, &pb.RequestRecoveryEmailRequest{Email: nobodys})
	attackedAlike(w, "one that no longer does", inside.RemoveRecoveryEmail,
		&pb.RemoveRecoveryEmailRequest{Email: s.own}, &pb.RemoveRecoveryEmailRequest{Email: nobodys})
}

// attackedGuesses is more wrong answers than one proof takes.
const attackedGuesses = 12

// attackedGuessesIDs names what is hers by its id, as whoever saw a page of hers once might, and by one of nobody's.
func attackedGuessesIDs(s *attackedMember, thief *Device) {
	w, hers, nobodys := s.w, s.laptop.Has(s.own).GetId(), identity.NewID()
	inside := thief.Enter(s.acme)
	attackedAlike(w, "changing a name", inside.UpdateIdentifier,
		&pb.UpdateIdentifierRequest{IdentifierId: hers, Main: proto.Bool(true)},
		&pb.UpdateIdentifierRequest{IdentifierId: nobodys, Main: proto.Bool(true)})
	attackedAlike(w, "removing a name", inside.RemoveIdentifier,
		&pb.RemoveIdentifierRequest{IdentifierId: hers}, &pb.RemoveIdentifierRequest{IdentifierId: nobodys})
	attackedAlike(w, "belonging by another address", inside.SetMembershipAddress,
		&pb.SetMembershipAddressRequest{TenantId: s.acme.ID, IdentifierId: hers},
		&pb.SetMembershipAddressRequest{TenantId: s.acme.ID, IdentifierId: nobodys})
	attackedAlike(w, "a password for a mail app", inside.CreateAppPassword,
		&pb.CreateAppPasswordRequest{Name: "Mail", IdentifierId: hers}, &pb.CreateAppPasswordRequest{Name: "Mail", IdentifierId: nobodys})
}

// attackedGuessesCompanies asks for Beta, where she is, for a company where she is not, and for one that is not there.
func attackedGuessesCompanies(s *attackedMember, thief *Device) {
	w := s.w
	gamma := w.Company("Gamma", w.Person("erin@gamma.example"), "gamma.example")
	none := &Company{w: w, product: w.Product, ID: identity.NewID(), Name: "a company that is not there"}
	hers := thief.CannotEnter(s.beta, refusal.TenantNotMember)
	for _, other := range []*Company{gamma, none} {
		if refused := thief.CannotEnter(other, refusal.TenantNotMember); !hers.Alike(refused) {
			w.T.Errorf("the door of Beta says %q, and that of %s says %q", hers.Says, other.Name, refused.Says)
		}
		inside := thief.Enter(s.acme)
		attackedAlike(w, "a list of its people", inside.ListTenantMembers,
			&pb.ListTenantMembersRequest{TenantId: s.beta.ID}, &pb.ListTenantMembersRequest{TenantId: other.ID})
		attackedAlike(w, "joining by the domain of an address", inside.JoinTenantByDomain,
			&pb.JoinTenantByDomainRequest{TenantId: s.beta.ID}, &pb.JoinTenantByDomainRequest{TenantId: other.ID})
		attackedAlike(w, "belonging by another address", inside.SetMembershipAddress,
			&pb.SetMembershipAddressRequest{TenantId: s.beta.ID}, &pb.SetMembershipAddressRequest{TenantId: other.ID})
	}
	attackedNeedsMore(w, thief.Enter(s.acme).ListJoinableTenants, &pb.ListJoinableTenantsRequest{}, s.unknown()...)
}

// attackedGuessesKeys asks for what she signs in with beside her names.
func attackedGuessesKeys(s *attackedMember, thief *Device) {
	w := s.w
	const nobodys = "anna@example.com"
	google := w.Provider("google").Account(s.own)
	atGoogle := &pb.StartProofRequest{Use: pb.ProofUse_PROOF_USE_SESSION, Way: pb.Way_WAY_PROVIDER, Product: w.Product.ID}
	google.Start(atGoogle)
	before := Do(w, thief.StartProof, atGoogle)
	s.laptop.Add(google)
	s.laptop.SetPassword("A password of her own! 7")
	w.Pass(time.Minute)
	thief = s.byMail() // Her new password ended every session.
	Same(w.T, "the way to a provider, before she had an account there and after", before, Do(w, thief.StartProof, atGoogle))

	inside := thief.Enter(s.acme)
	attackedAlike(w, "removing an account at a provider", inside.UnlinkIdentity,
		&pb.UnlinkIdentityRequest{Provider: "google", ProviderUserId: google.Subject},
		&pb.UnlinkIdentityRequest{Provider: "google", ProviderUserId: "somebody-else"})
	attackedAlike(w, "deleting a passkey", inside.DeletePasskey,
		&pb.DeletePasskeyRequest{CredentialId: attackedPasskeyID(s.laptop)}, &pb.DeletePasskeyRequest{CredentialId: "bm9ib2R5cw"})
	typed := func(name string) *pb.FinishProofRequest {
		return &pb.FinishProofRequest{
			Answer: &pb.FinishProofRequest_Password{Password: "a guess at her password"},
			Start:  &pb.StartProofRequest{Use: pb.ProofUse_PROOF_USE_SESSION, Way: pb.Way_WAY_PASSWORD, Address: name, Product: w.Product.ID},
		}
	}
	attackedAlike(w, "a wrong password", thief.FinishProof, typed(s.own), typed(nobodys))
	attackedAlike(w, "turning an authenticator off", inside.DisableTotp,
		&pb.DisableTotpRequest{Password: "A password of her own! 7"}, &pb.DisableTotpRequest{Password: "a guess at her password"})
}

// attackedPasskeyID is the id of the only passkey of an account.
func attackedPasskeyID(d *Device) string {
	d.w.T.Helper()
	all := Do(d.w, d.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials()
	if len(all) != 1 {
		d.w.T.Fatalf("the account has %d passkeys, and must have one", len(all))
	}
	return all[0].GetCredentialId()
}

// attackedGuessesInvitations has the link of an invitation that came to her own address, and tries it with Acme's.
func attackedGuessesInvitations(s *attackedMember, thief *Device) {
	w := s.w
	gamma := w.Company("Gamma", w.Person("erin@gamma.example"), "gamma.example")
	hers, nobodys := gamma.Admin().Invite(s.own).Token, "a-link-of-no-invitation"
	w.Pass(time.Minute)
	starting := func(token string) *pb.StartProofRequest {
		return &pb.StartProofRequest{
			Use: pb.ProofUse_PROOF_USE_SESSION, Way: pb.Way_WAY_EMAIL_CODE, Address: s.work, InvitationToken: token, Product: w.Product.ID,
		}
	}
	attackedAlike(w, "proving Acme's address for an invitation", thief.StartProof, starting(hers), starting(nobodys))
	attackedAlike(w, "accepting an invitation", thief.Enter(s.acme).AcceptTenantInvitation,
		&pb.AcceptTenantInvitationRequest{Token: hers}, &pb.AcceptTenantInvitationRequest{Token: nobodys})
	mine := Do(w, thief.ListMyTenants, &pb.ListMyTenantsRequest{})
	attackedLearns(w, "the page of her companies", inWords(mine), gamma.ID, gamma.Name)
}

// TestGuessingWhoHasAnAccount asks everything one can ask without signing in, for an address that has an account and
// one that has none. The answers are one, and so is the time they take.
func TestGuessingWhoHasAnAccount(t *testing.T) {
	// The tests that run beside others wait until this one is done, so a time measured here is the service's own.
	t.Run("by how long it takes", attackedTimes)
	t.Parallel()

	for _, in := range []struct {
		what    string
		guesses func(*testing.T)
	}{
		{"by an address", attackedAsksOfSomebody()},
		{"by an address, where nobody's address is listed", attackedAsksOfSomebody(Set("ways.addresses_listed", false))},
		{"by a number", attackedAsksOfANumber},
		{"by the address of an account at a provider", attackedAsksOfAProviders},
		{"by an address on a company's domain", attackedAsksOfAColleague},
		{"by inviting somebody", attackedInvitesToFindOut},
		{"where nobody new comes in", attackedAsksWhereNobodySignsUp},
		{"while the mail is slow", attackedAsksWhileMailIsSlow},
		{"where an address is proved later", attackedAsksOfSomebody(Set("login.require_verified_email", "off"))},
		{"where everybody's identity is checked first", attackedAsksBeforeACheck},
		{"at a game they are too young for", attackedAsksTooYoung},
	} {
		t.Run(in.what, func(t *testing.T) {
			t.Parallel()
			in.guesses(t)
		})
	}

	for _, account := range []struct {
		what string
		made func(*testing.T) attackedAccount
	}{
		{"locked", attackedLocked},
		{"held by a company", attackedByACompany},
		{"switched off by a company", attackedSwitchedOff},
		{"closed", attackedClosed},
		{"waiting to be set up", attackedWaiting},
	} {
		t.Run("an account that is "+account.what, func(t *testing.T) {
			t.Parallel()
			a := account.made(t)
			attackedTellsNobody(a.w, a.theirs, a.nobodys, append(attackedOfAnAddress(a.w), attackedSigningUp(a.w))...)
			a.w.Pass(time.Minute)
			a.proved()
		})
	}
}

// An address that has an account, and one like it that has none.
const attackedAlices, attackedNobodys = "alice@example.com", "anna@example.com"

// attackedHerPassword is the password of the account that is guessed at.
const attackedHerPassword = "A password of her own! 7"

// attackedTold is what a call told whoever made it: an answer, or why there is none.
type attackedTold struct {
	answer  proto.Message
	refused *Refusal
}

// attackedTells makes a call and returns what came back.
func attackedTells[Req, Res any](w *World, call Call[Req, Res], req *Req) attackedTold {
	w.T.Helper()
	answer, refused := Try(w, call, req)
	if refused != nil {
		return attackedTold{refused: refused}
	}
	told, isMessage := any(answer).(proto.Message)
	if !isMessage {
		w.T.Fatalf("%T is no message of the contract", answer)
	}
	return attackedTold{answer: told}
}

// attackedAsk is something anybody may ask about a name they type, without signing in. refused says that whoever asks is
// refused, whether somebody has the name or not.
type attackedAsk struct {
	what    string
	refused bool
	asks    func(d *Device, name string) attackedTold
}

// of asks it of one name.
func (a attackedAsk) of(d *Device, name string) attackedTold {
	d.w.T.Helper()
	told := a.asks(d, name)
	switch {
	case told.refused != nil && !a.refused:
		d.w.T.Fatalf("%s of %s: refused with %v, %q (%s)", a.what, name, told.refused.Code, told.refused.Says, told.refused.Reason)
	case told.refused == nil && a.refused:
		d.w.T.Fatalf("%s of %s: answered, and must be refused", a.what, name)
	}
	return told
}

// attackedStarting begins to sign in with a code to a name.
func attackedStarting(w *World, name string) *pb.StartProofRequest {
	way := pb.Way_WAY_EMAIL_CODE
	if isNumber(name) {
		way = pb.Way_WAY_PHONE_CODE
	}
	return &pb.StartProofRequest{Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: way, Address: name, Product: w.Product.ID}
}

// attackedWrongCode is a code that a name was not sent.
func attackedWrongCode(w *World, name string) string {
	w.T.Helper()
	letters := w.Post.To(name)
	if isNumber(name) {
		letters = w.Texts.To(name)
	}
	if len(letters) == 0 {
		return "123456" // No code opens what was sent to nobody.
	}
	return signInWrong(letters[len(letters)-1].Code(w))
}

// attackedFindsWays asks how a name signs in, as the first page does.
func attackedFindsWays(w *World) attackedAsk {
	return attackedAsk{"the ways in", false, func(d *Device, name string) attackedTold {
		return attackedTells(w, d.FindWays, &pb.FindWaysRequest{Address: name, Product: w.Product.ID})
	}}
}

// attackedAsksForACode has a code sent to a name.
func attackedAsksForACode(w *World) attackedAsk {
	return attackedAsk{"a code to sign in with", false, func(d *Device, name string) attackedTold {
		return attackedTells(w, d.StartProof, attackedStarting(w, name))
	}}
}

// attackedTypesAPassword signs in with a password that is not the right one.
func attackedTypesAPassword(w *World) attackedAsk {
	return attackedAsk{"a wrong password", true, func(d *Device, name string) attackedTold {
		return attackedTells(w, d.FinishProof, &pb.FinishProofRequest{
			Answer: &pb.FinishProofRequest_Password{Password: "a guess at a password"},
			Start: &pb.StartProofRequest{
				Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: pb.Way_WAY_PASSWORD, Address: name, Product: w.Product.ID,
			},
		})
	}}
}

// attackedAsksForAReset has a link mailed that sets a password.
func attackedAsksForAReset(w *World) attackedAsk {
	return attackedAsk{"a link to set a password", false, func(d *Device, name string) attackedTold {
		return attackedTells(w, d.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: name})
	}}
}

// attackedSigningUp signs a name up. The name was typed, so the answer has it, and is compared without it.
func attackedSigningUp(w *World) attackedAsk {
	return attackedAsk{"signing up with a password", false, func(d *Device, name string) attackedTold {
		answer, refused := Try(w, d.PasswordSignup, &pb.PasswordSignupRequest{
			Email: name, Password: "A password of the stranger's own! 7", Product: w.Product.ID,
		})
		if refused != nil {
			return attackedTold{refused: refused}
		}
		Equal(w.T, "the address that is signed up", answer.GetUser().GetEmail(), name)
		answer.User.Email = ""
		return attackedTold{answer: answer}
	}}
}

// attackedOfAnyName is what can be asked of an address and of a number.
func attackedOfAnyName(w *World) []attackedAsk {
	return []attackedAsk{
		attackedFindsWays(w),
		attackedAsksForACode(w),
		{"a wrong code", true, func(d *Device, name string) attackedTold {
			started := Do(w, d.StartProof, attackedStarting(w, name))
			return attackedTells(w, d.FinishProof, &pb.FinishProofRequest{
				ProofId: started.GetProofId(), Answer: &pb.FinishProofRequest_Code{Code: attackedWrongCode(w, name)},
			})
		}},
		attackedTypesAPassword(w),
	}
}

// attackedOfAnAddress is what can be asked of an address by whoever is not signed in, and by a mail service.
func attackedOfAnAddress(w *World) []attackedAsk {
	mail := w.Product.Service("resource_server")
	return append(attackedOfAnyName(w),
		attackedAsk{"a password, by the older call", true, func(d *Device, name string) attackedTold {
			return attackedTells(w, d.PasswordLogin, &pb.PasswordLoginRequest{Email: name, Password: "a guess at a password"})
		}},
		attackedAsk{"a code, by the older call", false, func(d *Device, name string) attackedTold {
			return attackedTells(w, d.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: name})
		}},
		attackedAsk{"a wrong code, by the older call", true, func(d *Device, name string) attackedTold {
			Do(w, d.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: name})
			return attackedTells(w, d.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: name, Code: attackedWrongCode(w, name)})
		}},
		attackedAsk{"a passkey", false, func(d *Device, name string) attackedTold {
			return attackedTells(w, d.BeginPasskeyLogin, &pb.BeginPasskeyLoginRequest{Email: name})
		}},
		attackedAsksForAReset(w),
		attackedAsk{"help", false, func(d *Device, name string) attackedTold {
			return attackedTells(w, d.RequestAdminHelp, &pb.RequestAdminHelpRequest{Email: name, Reason: "I lost my phone"})
		}},
		attackedAsk{"the password of a mail app", false, func(_ *Device, name string) attackedTold {
			return attackedTells(w, mail.CheckAppPassword, &pb.CheckAppPasswordRequest{Address: name, Password: "a guess at a password"})
		}},
	)
}

// attackedTellsNobody asks the same of a name somebody has and of one nobody has, and wants one answer to both.
func attackedTellsNobody(w *World, theirs, nobodys string, asks ...attackedAsk) {
	w.T.Helper()
	mallory := w.Person("mallory@example.net")
	for _, ask := range asks {
		w.Pass(time.Minute) // A name gets one code a minute.
		d := mallory.Device("Stranger's")
		one, other := ask.of(d, theirs), ask.of(d, nobodys)
		if !ask.refused { // An answer repeats the name that was typed, which tells whoever typed it nothing.
			said := func(answer proto.Message, typed string) string {
				return strings.ReplaceAll(inWords(inForm(answer)), typed, "the name that was typed")
			}
			Equal(w.T, ask.what+", for a name that somebody has", said(one.answer, theirs), said(other.answer, nobodys))
			continue
		}
		if !one.refused.Alike(other.refused) {
			w.T.Errorf("%s: a name somebody has is refused with %v, %q, %s, and one nobody has with %v, %q, %s", ask.what,
				one.refused.Code, one.refused.Says, inWords(one.refused.Detail),
				other.refused.Code, other.refused.Says, inWords(other.refused.Detail))
		}
	}
}

// attackedSomebody signs Alice up with an address and a password.
func attackedSomebody(t *testing.T, options ...Option) (alice *Person, laptop *Device, password Key) {
	t.Helper()
	alice = New(t, append(options, Set("ways.app_passwords", true))...).Person(attackedAlices)
	laptop = alice.SignUp()
	password = laptop.SetPassword(attackedHerPassword)
	return alice, laptop, password
}

// attackedAsksOfSomebody asks everything of Alice's address. What went to it says that somebody asked, and is for her.
func attackedAsksOfSomebody(options ...Option) func(*testing.T) {
	return func(t *testing.T) {
		alice, _, _ := attackedSomebody(t, options...)
		w := alice.w
		links := attackedCount(w, attackedAlices, "reset_password")
		attackedTellsNobody(w, attackedAlices, attackedNobodys, append(attackedOfAnAddress(w), attackedSigningUp(w))...)

		Equal(t, "how many links to set a password came to her", attackedCount(w, attackedAlices, "reset_password")-links, 1)
		Equal(t, "how many came to nobody", attackedCount(w, attackedNobodys, "reset_password"), 0)
		Equal(t, "how often she was told of a sign-up with her address", attackedCount(w, attackedAlices, "existing_account"), 1)
		Equal(t, "how often nobody was", attackedCount(w, attackedNobodys, "existing_account"), 0)
		w.Pass(time.Minute)
		alice.Device("Phone").SignIn(alice.Code(attackedAlices))
	}
}

// attackedAsksOfANumber asks for a number that is on an account.
func attackedAsksOfANumber(t *testing.T) {
	const number, nobodys = "+15550123456", "+15550993456"
	w := New(t)
	alice := w.Person("alice@example.com", number)
	laptop := alice.SignUp()
	laptop.Add(alice.Code(number))
	attackedTellsNobody(w, number, nobodys, attackedOfAnyName(w)...)
	laptop.Works()
}

// attackedAsksOfAProviders asks for an address that an account has from a provider. That the provider is the way in is
// not said.
func attackedAsksOfAProviders(t *testing.T) {
	const theirs, nobodys = "gita@example.com", "gina@example.com"
	w := New(t, Set("ways.app_passwords", true))
	laptop := w.Person(theirs).Device("Laptop")
	laptop.SignUp(w.Provider("google").Account(theirs))
	attackedTellsNobody(w, theirs, nobodys, append(attackedOfAnAddress(w), attackedSigningUp(w))...)
	laptop.Works()
}

// attackedAsksOfAColleague asks for the address of somebody at Acme, and for one on the same domain that nobody has.
func attackedAsksOfAColleague(t *testing.T) {
	s := newAttackedMember(t, Set("ways.app_passwords", true))
	const nobodys = "anna@acme.example"
	d := s.w.Person("mallory@example.net").Device("Stranger's")
	atAcme := func(name string) *pb.FindWaysResponse {
		return Do(s.w, d.FindWays, &pb.FindWaysRequest{Address: name, TenantId: s.acme.ID, Product: s.w.Product.ID})
	}
	Same(t, "the ways in to Acme", atAcme(s.work), atAcme(nobodys))
	attackedTellsNobody(s.w, s.work, nobodys, append(attackedOfAnAddress(s.w), attackedSigningUp(s.w))...)
	s.laptop.Works()
}

// attackedInvitesToFindOut has a company invite somebody who has an account and somebody who has none. The company sees
// no difference. Only the link knows one, and it goes to the mailbox alone.
func attackedInvitesToFindOut(t *testing.T) {
	s := newAttackedMember(t)
	w, bob, stranger := s.w, s.acme.Admin(), s.w.Person("mallory@example.net").Device("Stranger's")
	const nobodys = "anna@example.com"
	inviting := func(name string) *pb.CreateTenantInvitationResponse {
		answer := Do(w, bob.CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
			TenantId: s.acme.ID, Email: name, Role: identity.RoleMember,
		})
		Equal(t, "the link that whoever invites is given", answer.GetRawToken(), "")
		answer.GetInvitation().Email = ""
		return answer
	}
	Same(t, "an invitation", inviting(s.own), inviting(nobodys))

	listed := map[string]*pb.TenantInvitation{}
	for _, open := range Do(w, bob.ListTenantInvitations, &pb.ListTenantInvitationsRequest{TenantId: s.acme.ID}).GetInvitations() {
		listed[open.GetEmail()] = open
		open.Email = ""
	}
	if listed[s.own] == nil || listed[nobodys] == nil {
		t.Fatalf("%d invitations are listed, and one of the two is missing", len(listed))
	}
	Same(t, "an invitation on the list", listed[s.own], listed[nobodys])

	opening := func(name string) *pb.GetTenantInvitationResponse {
		token := signInToken(w, signInLetter(w, name).Link(w))
		w.secret("the link of an invitation", token)
		seen := Do(w, stranger.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: token})
		Equal(t, "whether the link of "+name+" says that there is an account", seen.GetAccountExists(), name == s.own)
		seen.Email, seen.AccountExists = "", false
		return seen
	}
	Same(t, "the page of an invitation, but for the way on from it", opening(s.own), opening(nobodys))

	const madeUp = "a-link-that-somebody-made-up"
	Refused(w, stranger.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: madeUp}, connect.CodeNotFound, refusal.InvitationNotFound)
	Refused(w, stranger.SignUpWithTenantInvitation, &pb.SignUpWithTenantInvitationRequest{
		Token: madeUp, Name: "Mallory", Password: "A password of the stranger's own! 7",
	}, connect.CodeNotFound, refusal.InvitationNotFound)
}

// attackedAsksWhereNobodySignsUp asks a product that takes nobody who was not invited. A code goes to Alice and none to
// nobody, and the page says of both that one did.
func attackedAsksWhereNobodySignsUp(t *testing.T) {
	alice, _, _ := attackedSomebody(t)
	w := alice.w
	w.Product.SetSetting("access.mode", "invite")
	before := len(w.Post.To(attackedAlices))
	attackedTellsNobody(w, attackedAlices, attackedNobodys, attackedOfAnAddress(w)...)
	if len(w.Post.To(attackedAlices)) == before {
		t.Error("no code came to somebody who has an account")
	}
	Equal(t, "how many letters came to nobody", len(w.Post.To(attackedNobodys)), 0)

	signUp := attackedSigningUp(w)
	signUp.refused = true
	attackedTellsNobody(w, attackedAlices, attackedNobodys, signUp)
	alice.Device("Phone").SignIn(alice.Code(attackedAlices))
}

// attackedAsksWhileMailIsSlow asks for a link that only somebody with an account is sent. The answer is there long
// before the relay has taken the mail, or the wait would say that there is one.
func attackedAsksWhileMailIsSlow(t *testing.T) {
	const relay = 3 * time.Second
	alice, _, _ := attackedSomebody(t)
	w := alice.w
	before := attackedCount(w, attackedAlices, "reset_password")
	d := w.Person("mallory@example.net").Device("Stranger's")
	w.Pass(codeEvery) // She was sent a link just now, and gets the next one only a minute later.
	w.Post.Slow(relay)
	for _, name := range []string{attackedAlices, attackedNobodys} {
		began := time.Now()
		Do(w, d.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: name})
		if took := time.Since(began); took >= relay {
			t.Errorf("the answer for %s took %v, as long as a mail does", name, took)
		}
	}
	w.Settle()
	came := func() int { return attackedCount(w, attackedAlices, "reset_password") - before }
	// The relay may still have the letter in its hands.
	for deadline := time.Now().Add(20 * time.Second); came() == 0 && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}
	Equal(t, "how many links came in the end", came(), 1)
	Equal(t, "how many links came for the address that nobody has", attackedCount(w, attackedNobodys, "reset_password"), 0)
}

// attackedAccount is an account that does not open as others do. theirs is its name, nobodys is one like it that nobody
// has, and proved signs in with theirs and checks what is said then.
type attackedAccount struct {
	w               *World
	theirs, nobodys string
	proved          func()
}

// attackedLocked is an account that somebody guessed at until it was locked. Its right password is refused in the same
// words as a wrong one, wherever a password is asked for. Anybody who knows an address can lock it, so nothing but the
// password is: a mailed code, a passkey, a password for a mail app and the sessions that are open go on as ever.
func attackedLocked(t *testing.T) attackedAccount {
	t.Helper()
	const wrongPasswords = 5
	alice, laptop, password := attackedSomebody(t,
		Set("login.lockout_max_failed_attempts", wrongPasswords), Set("login.lockout_seconds", int64(time.Hour/time.Second)))
	w := alice.w
	passkey := laptop.MakePasskey("Laptop")
	mail := attackSignMailService(w.Product, "https://mail.example.com")
	mailApp := mail.makes(laptop, attackedAlices).GetPassword()
	stranger := w.Person("mallory@example.net").Device("Stranger's")
	for range wrongPasswords {
		stranger.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: attackedAlices, Secret: "a guess at a password"})
	}
	return attackedAccount{w, attackedAlices, attackedNobodys, func() {
		stranger.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, password)
		phone := alice.Device("Phone")
		phone.SignIn(alice.Code(attackedAlices))
		Refused(w, phone.ChangePassword, &pb.ChangePasswordRequest{
			CurrentPassword: attackedHerPassword, NewPassword: "Another password of her own! 7",
		}, connect.CodePermissionDenied, refusal.PasswordWrong)
		alice.Device("Tablet").SignIn(passkey)
		mail.opens(alice.ID, attackedAlices, mailApp)
		laptop.Works()

		// Getting in another way does not open the password again. Only time does.
		phone.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, password)
		w.Pass(time.Hour)
		alice.Device("Desk").SignIn(password)
	}}
}

// attackedByACompany is an account whose only way in is a company's mail. Whoever proves the address is told whose the
// account is.
func attackedByACompany(t *testing.T) attackedAccount {
	t.Helper()
	s := newAttackedHeld(t, Set("ways.app_passwords", true))
	return attackedAccount{s.w, s.work, "cora@acme.example", func() {
		in := s.carol.Device("Phone").SignIn(s.carol.Code(s.work))
		Equal(t, "the company that holds the account", in.GetHeldByTenantId(), s.acme.ID)
	}}
}

// attackedSwitchedOff is an account whose address Acme's directory switched off.
func attackedSwitchedOff(t *testing.T) attackedAccount {
	t.Helper()
	s := newAttackedMember(t, Set("ways.app_passwords", true))
	directory := s.acme.Admin().ConnectDirectory(Okta)
	alice := Listed{ExternalID: "alice-7", Address: s.work, Name: "Alice", Active: true}
	directory.Sends(alice)
	alice.Active = false
	directory.Sends(alice)
	return attackedAccount{s.w, s.work, "anna@acme.example", func() {
		s.alice.Device("Phone").CannotSignIn(connect.CodePermissionDenied, refusal.AccountNotActive, s.alice.Code(s.work))
		s.alice.Device("Phone").SignIn(s.passkey)
	}}
}

// attackedClosed is an account that the product's staff closed.
func attackedClosed(t *testing.T) attackedAccount {
	t.Helper()
	alice, _, password := attackedSomebody(t)
	w := alice.w
	Do(w, w.Product.Staff("admin").DeactivateProjectUser, &pb.DeactivateProjectUserRequest{
		ProjectId: w.Product.ID, UserId: alice.ID, Reason: "She asked for it.",
	})
	return attackedAccount{w, attackedAlices, attackedNobodys, func() {
		alice.Device("Phone").CannotSignIn(connect.CodePermissionDenied, refusal.AccountNotActive, alice.Code(attackedAlices))
		alice.Device("Phone").CannotSignIn(connect.CodePermissionDenied, refusal.AccountNotActive, password)
	}}
}

// attackedWaiting is an account that a company made for somebody who never came. The first proof of its address opens it.
func attackedWaiting(t *testing.T) attackedAccount {
	t.Helper()
	w := New(t, append(attackedMayMakeAccounts(), Set("ways.app_passwords", true))...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	made := kindsMakes(acme, "evan")
	return attackedAccount{w, made.name, "anna@acme.example", func() {
		in := made.Device("Phone").SignIn(made.Code(made.name))
		Equal(t, "the account that opens", in.GetUser().GetId(), made.ID)
		Equal(t, "the company that holds it", in.GetHeldByTenantId(), acme.ID)
	}}
}

// attackedTimes asks two hundred times of a name somebody has and of as many that nobody has, now the one first and now
// the other, and compares the middle of what the answers took.
func attackedTimes(t *testing.T) {
	const (
		rounds = 200
		// unseen is less than what one network differs from itself between two calls.
		unseen = 500 * time.Microsecond
	)
	alice, _, _ := attackedSomebody(t)
	w := alice.w
	w.Clock.Runs()
	d := w.Person("mallory@example.net").Device("Stranger's")
	mailed := attackedSigningUp(w)
	mailed.what += ", an hour after the last mail"
	asks := []attackedAsk{
		attackedFindsWays(w), attackedAsksForACode(w), attackedTypesAPassword(w), attackedAsksForAReset(w), attackedSigningUp(w),
		mailed,
	}
	held, free := make([][]time.Duration, len(asks)), make([][]time.Duration, len(asks))
	for round := range rounds {
		w.Pass(Day) // So nobody asked too often.
		nobodys := fmt.Sprintf("anna-%d@example.com", round)
		for i, ask := range asks {
			if ask.what == mailed.what {
				w.Pass(time.Hour)
				nobodys = fmt.Sprintf("nora-%d@example.com", round)
			}
			timed := func(name string, took *[]time.Duration) {
				began := time.Now()
				ask.of(d, name)
				*took = append(*took, time.Since(began))
				w.Settle() // What a call left to be done must not slow the next.
			}
			if (round+i)%2 == 0 {
				timed(attackedAlices, &held[i])
				timed(nobodys, &free[i])
			} else {
				timed(nobodys, &free[i])
				timed(attackedAlices, &held[i])
			}
		}
	}
	for i, ask := range asks {
		slices.Sort(held[i])
		slices.Sort(free[i])
		one, other := percentile(held[i], 50), percentile(free[i], 50)
		t.Logf("%s takes %v for a name somebody has, and %v for one nobody has", ask.what, one, other)
		if apart := (one - other).Abs(); apart > max(one, other)/10+unseen {
			t.Errorf("%s: the answers for a name somebody has and for one nobody has are %v apart", ask.what, apart)
		}
	}
}

// TestAnOldHolderWalksIntoACompany uses an address proved before its company came. Whoever proved it may have lost the
// mailbox since, and whoever reads it now may be somebody else.
func TestAnOldHolderWalksIntoACompany(t *testing.T) {
	t.Parallel()
	byCode := func(s *attackedOld) Key { return s.sam.Code(attackedSams) }
	bySignIn := func(s *attackedOld) Key { return s.acme.Admin().OwnSignIn(true).Account(attackedSams) }
	for _, in := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"by its domain", attackedOldJoins},
		{"by an old invitation", attackedOldIsInvited},
		{"as the joiner its directory has", func(t *testing.T) { attackedOldIsListed(t, Entra, byCode) }},
		{"as the joiner who comes by its sign-in", func(t *testing.T) { attackedOldIsListed(t, Okta, bySignIn) }},
		{"and whoever reads the mailbox now into the account", func(t *testing.T) { attackedNewIsAsked(t, byCode) }},
		{"and whoever its sign-in names into the account", func(t *testing.T) { attackedNewIsAsked(t, bySignIn) }},
		{"and a new password into the account", attackedNewResets},
		{"and the two accounts into one", attackedNewMerges},
		{"once the address is proved again by a code", func(t *testing.T) { attackedOldProvesAgain(t, attackedOldByCode) }},
		{"once it is proved again by Google", func(t *testing.T) { attackedOldProvesAgain(t, attackedOldByGoogle) }},
		{"after its admin took the address back", attackedOldIsTakenBack},
	} {
		t.Run(in.what, func(t *testing.T) {
			t.Parallel()
			in.attacks(t)
		})
	}
}

// attackedSams is an address whose mailbox changed hands before a company came to its domain.
const attackedSams = "sam@acme.example"

// attackedOld is an account that proved an address before its company came, and that company.
type attackedOld struct {
	w    *World
	acme *Company
	// mallory signed up with the address and lost the mailbox. She has a passkey, and an account at Google that names
	// the address still. hers is a session her passkey opened.
	mallory *Person
	passkey *Passkey
	google  *Account
	hers    *Device
	// invited is an invitation Acme sent to the address while nobody ran the domain, when Mallory still had the mail.
	invited *Invitation
	// sam is who reads the mailbox now.
	sam *Person
	// had is what her account has once Acme runs the domain.
	had []string
}

// newAttackedOld signs Mallory up with an address nobody runs the domain of. Then she loses the mailbox, and Acme
// verifies the domain and lets whoever has an address there join.
func newAttackedOld(t testing.TB, options ...Option) *attackedOld {
	t.Helper()
	w := New(t, options...)
	s := &attackedOld{w: w, mallory: w.Person(attackedSams), sam: w.Person(attackedSams)}
	first := s.mallory.SignUp()
	s.passkey = first.MakePasskey("Laptop")
	s.google = w.Provider("google").Account(attackedSams)
	first.Add(s.google)

	s.acme = w.Company("Acme", w.Person("bob@example.net", "bob@acme.example"))
	s.invited = s.acme.Admin().Invite(attackedSams)
	s.mallory.NoLongerReads(attackedSams)
	w.Pass(Day)
	bob := s.acme.Admin()
	domain := bob.Verify("acme.example")
	Do(w, bob.SetDomainJoin, &pb.SetDomainJoinRequest{TenantId: s.acme.ID, DomainId: domain.GetId(), AllowJoin: true})
	s.acme.Founder.Add(s.acme.Founder.Person.Code("bob@acme.example"))
	w.Pass(time.Minute)

	s.hers = s.mallory.Device("Laptop")
	s.hers.SignIn(s.passkey)
	Equal(t, "whether her list says that the address is from before Acme", s.hers.Has(attackedSams).GetFromBefore(), true)
	s.had = attackedHolds(s.hers)
	return s
}

// staysOut checks that a session of Mallory's does not open Acme, and that Acme gave her no place.
func (s *attackedOld) staysOut(d *Device) {
	s.w.T.Helper()
	d.CannotEnter(s.acme, refusal.TenantNotMember)
	Equal(s.w.T, "whether she has a place at Acme", s.acme.Admin().Place(s.mallory) != nil, false)
}

// cannotProve asks for a code in her session. It goes to whoever reads the mailbox now, and her guess is wrong.
func (s *attackedOld) cannotProve() {
	s.w.T.Helper()
	asked := s.hers.Begin(Typed{Name: attackedSams}, pb.ProofUse_PROOF_USE_SESSION).Asked
	Refused(s.w, s.hers.FinishProof, &pb.FinishProofRequest{
		ProofId: asked.GetProofId(),
		Answer:  &pb.FinishProofRequest_Code{Code: attackedWrongCode(s.w, attackedSams)},
	}, connect.CodeUnauthenticated, refusal.CodeWrong)
}

// keepsTheRest checks an account that lost the address to somebody else: her passkey opens it as before, no mailbox
// does, and it opens nothing of Acme's.
func (s *attackedOld) keepsTheRest() {
	s.w.T.Helper()
	phone := s.mallory.Device("Phone")
	Equal(s.w.T, "what her passkey opens", phone.SignIn(s.passkey).GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(s.w.T, "whether a code opens her account", slices.ContainsFunc(phone.identifiers(), getsCodes), false)
	s.staysOut(phone)
}

// attackedOldJoins has her join by the domain, from her own session and from one that Google opened. In her own session
// she is told what somebody is told who names no company. A Google account whose address is on Acme's domain is one of
// Acme's ways now, so what Google opens is for companies only, and asks nothing about joining one.
func attackedOldJoins(t *testing.T) {
	s := newAttackedOld(t)
	w := s.w
	google := s.mallory.Device("With Google")
	Equal(t, "what Google opens", google.SignIn(s.google).GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	joins := &pb.JoinTenantByDomainRequest{TenantId: s.acme.ID}
	nowhere := &pb.JoinTenantByDomainRequest{TenantId: identity.NewID()}

	offered := Do(w, s.hers.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}).GetTenants()
	Equal(t, "how many companies she may join", len(offered), 0)
	refused := attackedAlike(w, "joining by a domain", s.hers.JoinTenantByDomain, joins, nowhere)
	Equal(t, "why she may not join", refused.Reason, refusal.DomainJoinNotOffered)
	s.staysOut(s.hers)

	Refused(w, google.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)
	refused = attackedAlike(w, "joining by a domain from the session of Google", google.JoinTenantByDomain, joins, nowhere)
	Equal(t, "the code for joining from the session of Google", refused.Code, connect.CodeUnauthenticated)
	Equal(t, "why the session of Google may not join", refused.Reason, refusal.TokenPurpose)
	s.staysOut(google)
	s.cannotProve()
	s.staysOut(s.hers)
	Equal(t, "what her account has", attackedHolds(s.hers), s.had)
}

// attackedOldIsInvited has her accept the invitation of long ago, whose link she kept. It gives her a place, and the
// door asks for the address: neither her passkey nor Google stands in for the mailbox.
func attackedOldIsInvited(t *testing.T) {
	s := newAttackedOld(t)
	w := s.w
	accepted := Do(w, s.hers.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: s.invited.Token})
	Equal(t, "the token of Acme's that comes with the place", accepted.GetAccessToken(), "")
	for _, key := range []Key{s.passkey, s.google} {
		s.hers.Prove(key)
		Asks(t, s.hers.CannotEnter(s.acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_EMAIL_CODE)
	}
	s.cannotProve()
	s.hers.CannotEnter(s.acme, refusal.EntryMoreProof)

	bob := s.acme.Admin()
	bob.Audited("refused", s.mallory, nil)
	// It is not said to him: since she accepted, her place hangs on the address (TenantAddress.from_before).
	Equal(t, "whether Acme's admin sees since when she has the address", bob.Sees(attackedSams).GetFromBefore(), false)
}

// attackedOldIsListed has Acme's directory send a joiner with the address. Whoever holds it is told, and gets no place.
// The joiner proves the address and says that they are new: they get the account that Acme makes for them, and she
// loses the address alone.
func attackedOldIsListed(t *testing.T, writes Dialect, joiners func(*attackedOld) Key) {
	s := newAttackedOld(t, attackedMayMakeAccounts()...)
	w := s.w
	key := joiners(s)
	joiner := Listed{ExternalID: "e-1", Address: attackedSams, Name: "Sam Reed", Active: true}
	s.acme.Admin().ConnectDirectory(writes).Sends(joiner)

	waits := w.Events.Heard("directory.waits")
	Equal(t, "how many joiners wait", len(waits), 1)
	Equal(t, "whose address the joiner waits for", waits[0].UserID, s.mallory.ID)
	Equal(t, "how many letters say so", attackedCount(w, attackedSams, "directory_waits"), 1)
	s.staysOut(s.hers)
	Equal(t, "what her account has while the joiner waits", attackedHolds(s.hers), s.had)

	asked := s.sam.Device("Phone").Begin(key, pb.ProofUse_PROOF_USE_SIGN_IN)
	held := asked.Finish().GetUnheld()
	Equal(t, "whether the joiner is told that somebody has the address from before", held.GetHeldFromBefore(), true)
	Equal(t, "whether the joiner is told that Acme waits for them", held.GetJoinerWaits(), true)
	s.sam.ID = asked.Finish(MakingAnAccount).GetSignedIn().GetUser().GetId()
	Equal(t, "whether the joiner is in her account", s.sam.ID == s.mallory.ID, false)

	w.Pass(time.Minute)
	tablet := s.sam.Device("Tablet")
	tablet.SignIn(key)
	tablet.Enter(s.acme)
	s.keepsTheRest()
}

// attackedNewIsAsked has the new holder of the address sign in. They are asked whose it is, with what its holder would
// prove, and it makes no difference that they say they are new: nobody told Acme of a joiner.
func attackedNewIsAsked(t *testing.T, theirs func(*attackedOld) Key) {
	s := newAttackedOld(t)
	asked := s.sam.Device("Phone").Begin(theirs(s), pb.ProofUse_PROOF_USE_SIGN_IN)
	for _, finishing := range [][]Finishing{nil, {MakingAnAccount}} {
		held := asked.Finish(finishing...).GetUnheld()
		Equal(t, "whether the page says that somebody has the address from before", held.GetHeldFromBefore(), true)
		Equal(t, "whether it says that Acme waits for them", held.GetJoinerWaits(), false)
		Asks(t, held.GetOwnSteps(), pb.Way_WAY_PASSKEY)
		attackedLearns(s.w, "the page that asks whose an address is", inWords(held), s.mallory.ID)
	}
	Equal(t, "what the account of long ago has", attackedHolds(s.hers), s.had)
}

// attackedNewResets has the new holder ask for a new password. No link is sent, as the account has ways of its own, and
// the answer is the one everybody gets.
func attackedNewResets(t *testing.T) {
	s := newAttackedOld(t)
	w := s.w
	phone := s.sam.Device("Phone")
	Equal(t, "what whoever asks for a new password is told",
		Do(w, phone.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: attackedSams}), &pb.RequestPasswordResetResponse{})
	Equal(t, "how many links to set a password came", attackedCount(w, attackedSams, "reset_password"), 0)
	Equal(t, "what the account of long ago has", attackedHolds(s.hers), s.had)
}

// attackedNewMerges has the new holder, who has an account under another address, prove this one to take it or the
// account along.
func attackedNewMerges(t *testing.T) {
	s := newAttackedOld(t, Set("ways.merge_accounts", true))
	w := s.w
	sam := w.Person("sam@example.org", attackedSams)
	laptop := sam.SignUp()
	refused := Refused(w, laptop.MergeAccounts, &pb.MergeAccountsRequest{ProofId: laptop.Shown(sam.Code(attackedSams))},
		connect.CodeFailedPrecondition, refusal.MergeNeedsMoreProof)
	Asks(t, refused.Steps(), pb.Way_WAY_PASSKEY)
	w.Pass(time.Minute)
	Refused(w, laptop.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: laptop.Shown(sam.Code(attackedSams)), Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN,
	}, connect.CodeAlreadyExists, refusal.IdentifierHeld)
	Equal(t, "how many names the new holder's account has", len(laptop.identifiers()), 1)
	Equal(t, "what the account of long ago has", attackedHolds(s.hers), s.had)
}

// attackedOldByCode has Mallory read the mailbox again, as somebody does who never lost it.
func attackedOldByCode(s *attackedOld) Key {
	s.mallory.NowReads(attackedSams)
	return s.mallory.Code(attackedSams)
}

// attackedOldByGoogle has Acme take Google's word for its addresses, and Google say that Acme runs the account.
func attackedOldByGoogle(s *attackedOld) Key {
	s.w.T.Helper()
	s.acme.Admin().SetRule(attackedTakesGoogle)
	s.google.Claims = map[string]any{"hd": "acme.example"}
	return s.google
}

// attackedOldProvesAgain is the way in for somebody who has the address still: proved once more, it is theirs since
// Acme came, and lets them join as it does anybody.
func attackedOldProvesAgain(t *testing.T, again func(*attackedOld) Key) {
	s := newAttackedOld(t)
	s.staysOut(s.hers)
	s.hers.Prove(again(s))
	Equal(t, "whether the address is still from before Acme", s.hers.Has(attackedSams).GetFromBefore(), false)
	s.hers.Join(s.acme)
	s.hers.Enter(s.acme)
}

// attackedOldIsTakenBack has Acme's admin take the address back before anybody proves it. From then on it is free for
// who reads the mailbox now, and the invitation of long ago is worth nothing.
func attackedOldIsTakenBack(t *testing.T) {
	s := newAttackedOld(t)
	w := s.w
	Do(w, s.acme.Admin().TakeBackAddress, &pb.TakeBackAddressRequest{
		TenantId: s.acme.ID, Address: attackedSams, ClientRequestId: "take-back-1",
	})
	phone := s.sam.Device("Phone")
	phone.SignUp(s.sam.Code(attackedSams))
	phone.Join(s.acme)
	phone.Enter(s.acme)
	Refused(w, s.hers.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: s.invited.Token},
		connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
	s.keepsTheRest()
}

// TestAProviderVouchesForWhatItDoesNotRun signs in with a provider that names an address of somebody else's.
func TestAProviderVouchesForWhatItDoesNotRun(t *testing.T) {
	t.Parallel()
	for _, named := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"on a new account", attackedByItsWord},
		{"on an account that was linked long ago", attackedByAChangedWord},
		{"beside the link of an invitation", attackedByItsWordAndALink},
		{"where its company takes the provider that runs it", attackedByAcmesGoogle},
	} {
		t.Run(named.what, func(t *testing.T) {
			t.Parallel()
			named.attacks(t)
		})
	}
}

// Why a provider's word for an address was not taken, in the words of the log.
const (
	attackedUnvouched  = "the provider does not vouch for it"
	attackedTagged     = "it proves only itself, with its tag"
	attackedNotRun     = "the account is not one its company runs"
	attackedOtherWay   = "its company takes another way"
	attackedNoneOfHers = ""
)

// attackedByItsWord signs up with one account after another whose provider names an address of Alice's, or one that
// reads like it. Each makes an account of its own, which has none of her addresses and opens no company. The log says why
// the address was left out.
func attackedByItsWord(t *testing.T) {
	s := newAttackedMember(t)
	w, had := s.w, attackedHolds(s.laptop)
	google, microsoft := w.Provider("google"), w.Provider("microsoft")
	acmes := map[string]any{"hd": "acme.example"}
	for _, named := range []struct {
		what     string
		at       *Provider
		address  string
		verified bool
		claims   map[string]any
		why      string
	}{
		{"her address at Acme", google, s.work, true, nil, attackedNotRun},
		{"it in capitals", google, "Alice@ACME.Example", true, nil, attackedNotRun},
		{"it with a tag", google, "alice+mallory@acme.example", true, acmes, attackedTagged},
		{"her own address with a tag", google, "alice+mallory@example.com", true, nil, attackedTagged},
		{"her own address, not verified", google, s.own, false, nil, attackedUnvouched},
		{"her address at Acme, not verified by Acme's organisation", google, s.work, false, acmes, attackedUnvouched},
		{"her address, of Acme's organisation, whose rule takes no provider", google, s.work, true, acmes, attackedOtherWay},
		{"her address, of Beta's organisation", google, s.work, true, map[string]any{"hd": "beta.example"}, attackedNotRun},
		{"her address, of an organisation nobody here knows", google, s.work, true, map[string]any{"hd": "example.org"}, attackedNotRun},
		// The first letter of each of these domains is a Cyrillic one.
		{"her address, of an organisation that reads like Acme", google, s.work, true, map[string]any{"hd": "\u0430cme.example"}, attackedNotRun},
		{"an address at a domain that reads like Acme's", google, "alice@\u0430cme.example", true, nil, attackedNoneOfHers},
		{"a mailbox at Acme that reads like hers", google, "\u0430lice@acme.example", true, nil, attackedNotRun},
		{"her address, of a directory that proved no domain", microsoft, s.work, false, map[string]any{"tid": identity.NewID()}, attackedUnvouched},
		{"her address, on a private account", microsoft, s.work, true, nil, attackedNotRun},
		{"her address, with a claim that only another provider makes", microsoft, s.work, true, acmes, attackedNotRun},
	} {
		account := named.at.Account(named.address)
		account.Subject, account.Verified, account.Claims = named.what, named.verified, named.claims
		left := w.Log.Count("provider_address_not_proved", "why", named.why)
		thief := w.Person().Device(named.what)
		thief.SignUp(account)

		Equal(t, "whether "+named.what+" opens her account", thief.Person.ID == s.alice.ID, false)
		if named.why != attackedNoneOfHers {
			Equal(t, "how often the log says why "+named.what+" was left out",
				w.Log.Count("provider_address_not_proved", "why", named.why)-left, 1)
			Equal(t, "how many addresses an account has by "+named.what, len(attackedAddresses(thief)), 0)
		}
		s.staysOut(thief)
	}
	s.asBefore(had)
}

// attackedAddresses are the email addresses an account signs in by. One that only an account at a provider names is none
// of them.
func attackedAddresses(d *Device) []string {
	d.w.T.Helper()
	var addresses []string
	for _, name := range d.identifiers() {
		if name.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_EMAIL {
			addresses = append(addresses, name.GetValue())
		}
	}
	slices.Sort(addresses)
	return addresses
}

// staysOut checks that a session of somebody else's has no address of Alice's, and that neither company opens to it.
func (s *attackedMember) staysOut(thief *Device) {
	w := s.w
	w.T.Helper()
	for _, address := range attackedAddresses(thief) {
		if address == s.own || address == s.work {
			w.T.Errorf("the account of %q has %s, which is Alice's", thief.Name, address)
		}
	}
	thief.CannotEnter(s.acme, refusal.TenantNotMember)
	thief.CannotEnter(s.beta, refusal.TenantNotMember)
	Equal(w.T, "how many companies the account may join",
		len(Do(w, thief.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}).GetTenants()), 0)
	if _, refused := Try(w, thief.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: s.acme.ID}); refused == nil {
		w.T.Errorf("the account of %q joined Acme by its domain", thief.Name)
	}
}

// attackedTakesGoogle has a company take Google's word for its addresses, beside a code.
func attackedTakesGoogle(r *pb.TenantRule) {
	r.AddressWays = []pb.Way{pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PROVIDER}
	r.AddressProviders = []string{"google"}
}

// attackedByAChangedWord has Mallory's account at Google come to name an address of Alice's, long after Mallory linked
// it. It opens Mallory's account as before, and that account gets no address by it, nor does it by linking a second one.
func attackedByAChangedWord(t *testing.T) {
	s := newAttackedMember(t)
	w := s.w
	w.Provider("google") // The product offers it, so a company may take its word.
	s.acme.Admin().SetRule(attackedTakesGoogle)
	had := attackedHolds(s.laptop)

	const own = "mallory@example.net"
	mallory := w.Person(own)
	laptop := mallory.SignUp()
	linked := w.Provider("google").Account(own)
	laptop.Add(linked)
	w.Pass(Day)

	for _, now := range []struct {
		what, address string
		verified      bool
		claims        map[string]any
	}{
		{"her address at Acme", s.work, true, nil},
		{"her address at Acme, of Acme's organisation", s.work, true, map[string]any{"hd": "acme.example"}},
		{"her own address", s.own, true, nil},
		{"her own address, not verified", s.own, false, nil},
	} {
		linked.Address, linked.Verified, linked.Claims = now.address, now.verified, now.claims
		phone := mallory.Device("Phone with " + now.what)
		phone.SignIn(linked)
		Equal(t, "the addresses Mallory's account has when Google names "+now.what, attackedAddresses(phone), []string{own})
		s.staysOut(phone)

		second := w.Provider("google").Account(now.address)
		second.Subject, second.Verified, second.Claims = "second with "+now.what, now.verified, now.claims
		added := phone.Add(second)
		Equal(t, "the addresses it has with a second account that names "+now.what, attackedAddresses(phone), []string{own})
		s.staysOut(phone)
		Do(w, phone.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: added.GetId()})
	}
	s.asBefore(had)
}

// attackedByItsWordAndALink has somebody who got hold of an invitation's link name the invited address by an account at
// Google. Neither proves that they read the mailbox, so the place stays free for whoever does.
func attackedByItsWordAndALink(t *testing.T) {
	const invited = "carol@acme.example"
	s := newAttackedMember(t)
	w := s.w
	link := s.acme.Admin().Invite(invited)
	google := w.Provider("google").Account(invited)
	thief := w.Person().Device("Thief's")
	thief.SignUp(google)
	if _, refused := Try(w, thief.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: link.Token}); refused == nil {
		t.Error("whoever has the link and an account at Google that names the address has the place")
	}
	s.staysOut(thief)

	w.Pass(time.Minute)
	carol := w.Person(invited)
	laptop := carol.SignUp()
	w.Pass(time.Minute)
	laptop.Accept(link, carol.Code(invited))
	laptop.Enter(s.acme)
}

// attackedByAcmesGoogle has Acme run the account at Google, and its rule take Google. Whoever holds that account comes
// into Acme as Alice, as anybody does who holds what Acme gives out. Her own space stays shut, her own address is told of
// the account that was added, and she can take it off.
func attackedByAcmesGoogle(t *testing.T) {
	s := newAttackedMember(t)
	w := s.w
	google := w.Provider("google").Account(s.work)
	s.acme.Admin().SetRule(attackedTakesGoogle)
	had, told := attackedHolds(s.laptop), attackedCount(w, s.own, "way_added")
	google.Claims = map[string]any{"hd": "acme.example"}

	thief := w.Person().Device("Google admin's")
	Equal(t, "whose account Acme's Google opens", thief.SignIn(google).GetUser().GetId(), s.alice.ID)
	attackedOpensOneCompany(s, thief)
	attackedOwnSpace(s, thief)
	Equal(t, "how many letters tell her of a new way in", attackedCount(w, s.own, "way_added")-told, 1)

	s.laptop.Recently()
	names := s.laptop.identifiers()
	at := slices.IndexFunc(names, func(i *pb.Identifier) bool {
		return i.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER
	})
	if at < 0 {
		t.Fatal("the account at Google is not on Alice's list, so she cannot take it off")
	}
	Equal(t, "whose the account at Google is on her list", names[at].GetTenantId(), s.acme.ID)
	Do(w, s.laptop.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: names[at].GetId()})
	s.asBefore(had)
}

// TestACompanyLearnsWhereItsPeopleAreGuests uses the try of a rule to find out which other companies one's people
// are at.
func TestACompanyLearnsWhereItsPeopleAreGuests(t *testing.T) {
	t.Parallel()
	for _, asked := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"by trying one company after another", attackedTriesCompanies},
		{"by saving one company after another", attackedSavesCompanies},
		{"by inviting somebody who is a guest elsewhere", attackedInvitesAGuest},
	} {
		t.Run(asked.what, func(t *testing.T) {
			t.Parallel()
			asked.attacks(t)
		})
	}
}

// attackedGuest is Alice, who is Beta's guest by the address she belongs to Acme by, and Carol, who belongs to Acme as
// Alice does and is nowhere else.
type attackedGuest struct {
	w                 *World
	acme, beta, gamma *Company
	alice, carol      *Person
	laptop            *Device
}

const attackedGuests, attackedColleagues = "alice@acme.example", "carol@acme.example"

func newAttackedGuest(t testing.TB, options ...Option) *attackedGuest {
	t.Helper()
	w := New(t, options...)
	s := &attackedGuest{
		w: w, alice: w.Person("alice@example.com", attackedGuests), carol: w.Person("carol@example.com", attackedColleagues),
	}
	s.acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	s.beta = w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	s.gamma = w.Company("Gamma", w.Person("erin@gamma.example"), "gamma.example")
	w.Pass(time.Minute)

	s.laptop = s.alice.SignUp()
	s.laptop.Accept(s.acme.Admin().Invite(attackedGuests), s.alice.Code(attackedGuests))
	s.carol.SignUp().Accept(s.acme.Admin().Invite(attackedColleagues), s.carol.Code(attackedColleagues))
	w.Pass(time.Minute)
	s.laptop.Accept(s.beta.Admin().Invite(attackedGuests, attackedAsGuest), s.alice.Code(attackedGuests))
	w.Pass(time.Minute)
	return s
}

// attackedAsGuest invites somebody as a guest.
func attackedAsGuest(r *pb.CreateTenantInvitationRequest) { r.Role = identity.RoleGuest }

// attackedLetElsewhere has a company let its addresses be used in these companies and in no other. Without any, they
// are used nowhere else.
func attackedLetElsewhere(tenantIDs ...string) Change {
	return func(r *pb.TenantRule) {
		r.GuestsElsewhere, r.GuestsElsewhereTenantIds = pb.GuestsElsewhere_GUESTS_ELSEWHERE_NOWHERE, tenantIDs
		if len(tenantIDs) > 0 {
			r.GuestsElsewhere = pb.GuestsElsewhere_GUESTS_ELSEWHERE_NAMED
		}
	}
}

// attackedTriesCompanies has Bob try rules that let Acme's addresses be used here and not there, as tries and as saves
// that stop where somebody would be shut out. Every answer is the same: one address is used elsewhere. Each is on
// Acme's list, and after as many as the product allows in a day none is answered.
func attackedTriesCompanies(t *testing.T) {
	const tries = 16
	s := newAttackedGuest(t, Set("ways.rule_tries_a_day", tries))
	w, had, letters := s.w, attackedReads(s.acme)["members"], len(s.w.Post.To(attackedGuests))
	asks := func(change Change, how func(*pb.SetTenantRuleRequest)) *pb.SetTenantRuleRequest {
		admin := s.acme.Admin()
		r := admin.changing(admin.rule(), []Change{change})
		how(r)
		return r
	}
	onlyTried := func(r *pb.SetTenantRuleRequest) { r.TryOnly = true }
	savedUnlessShutOut := func(r *pb.SetTenantRuleRequest) { r.UnlessShutOut = true }

	named := map[string]Change{
		"Beta, where Alice is":        attackedLetElsewhere(s.beta.ID),
		"Gamma, where nobody is":      attackedLetElsewhere(s.gamma.ID),
		"a company that is not there": attackedLetElsewhere(identity.NewID()),
		"no company at all":           attackedLetElsewhere(),
	}
	for _, before := range []Change{func(*pb.TenantRule) {}, attackedLetElsewhere(s.beta.ID, s.gamma.ID)} {
		s.acme.Admin().SetRule(before)
		for what, change := range named {
			for _, how := range []func(*pb.SetTenantRuleRequest){onlyTried, savedUnlessShutOut} {
				told := Do(w, s.acme.Admin().SetTenantRule, asks(change, how))
				told.Rule = nil // It is the one that was sent.
				Equal(t, "what is told of a rule that names "+what, told, &pb.SetTenantRuleResponse{AddressesUsedElsewhere: 1})
			}
		}
	}

	for what, change := range named {
		for _, how := range []func(*pb.SetTenantRuleRequest){onlyTried, savedUnlessShutOut} {
			refused := Refused(w, s.acme.Admin().SetTenantRule, asks(change, how), connect.CodeResourceExhausted, refusal.RuleTriedTooOften)
			attackedLearns(w, "the refusal of one try too many that names "+what, refused.Says+inWords(refused.Detail), s.beta.Name, s.beta.ID)
		}
	}
	tried := slices.DeleteFunc(attackedAudit(s.acme.Admin()), func(line *pb.TenantAuditEvent) bool { return line.GetType() != "rule_tried" })
	Equal(t, "how many tries are on Acme's list", len(tried), tries)
	for _, line := range tried {
		Equal(t, "who tried it, on Acme's list", line.GetActorUserId(), s.acme.Founder.Person.ID)
	}

	Equal(t, "Acme's members, after every try", attackedReads(s.acme)["members"], had)
	Equal(t, "how many letters the tries brought to Alice", len(w.Post.To(attackedGuests))-letters, 0)
	s.laptop.Enter(s.beta)
	w.Pass(Day + time.Minute)
	told := Do(w, s.acme.Admin().SetTenantRule, asks(attackedLetElsewhere(), onlyTried))
	Equal(t, "how many addresses a try counts the next day", told.GetAddressesUsedElsewhere(), int32(1))
}

// attackedSavesCompanies has Bob save the rules, as a save changes more than a try. One that ends Alice's place at Beta
// is answered as one that does not, and nothing he reads afterwards names Beta. Alice belongs to Acme as before, and to
// Beta again once Acme lets its addresses be used there.
func attackedSavesCompanies(t *testing.T) {
	s := newAttackedGuest(t)
	w := s.w
	saves := func(tenantIDs ...string) {
		told := s.acme.Admin().SetRule(attackedLetElsewhere(tenantIDs...))
		told.Rule = nil // It is the one that was sent.
		Equal(t, "what is told of a saved rule", told, &pb.SetTenantRuleResponse{AddressesUsedElsewhere: 1, Saved: true})
	}
	places := func() string {
		bob := s.acme.Admin()
		return inWords(bob.Place(s.alice)) + inWords(bob.Place(s.carol))
	}
	had := places()

	for _, elsewhere := range [][]string{{s.gamma.ID}, {}, {s.gamma.ID}} {
		saves(elsewhere...)
		Equal(t, "why Alice's place at Beta is paused", s.beta.Admin().Place(s.alice).GetPausedReason(), identity.PausedNotTaken)
		attackedNeverReads(s.acme, s.beta.Name, s.beta.ID)
		Equal(t, "the places at Acme", places(), had)
	}
	told := w.Events.Heard("rule.shuts_out")
	if len(told) == 0 {
		t.Error("a rule of Acme's paused a place at Beta, and Beta is told nothing")
	}
	for _, one := range told {
		Equal(t, "who is told that a rule of Acme's pauses places", one.TenantID, s.beta.ID)
	}

	saves(s.beta.ID)
	// The pause ended her visit at Beta, and what she proved before never counts there again. She proves once more.
	s.laptop.Renew()
	s.laptop.CannotEnter(s.beta, refusal.EntryMoreProof)
	w.Pass(codeEvery)
	s.laptop.Renew()
	s.laptop.Prove(s.alice.Code(attackedGuests))
	s.laptop.Enter(s.beta)
	s.laptop.Enter(s.acme)
}

// attackedInvitesAGuest has Bob invite both of them once more, and once more a moment later. What he reads of Alice is
// what he reads of Carol, and no letter names Beta.
func attackedInvitesAGuest(t *testing.T) {
	s := newAttackedGuest(t)
	w := s.w
	w.Pass(10 * time.Minute)
	asks := func(address, role string) *pb.CreateTenantInvitationRequest {
		return &pb.CreateTenantInvitationRequest{TenantId: s.acme.ID, Email: address, Role: role}
	}
	answers := func(address string) *pb.CreateTenantInvitationResponse {
		answer := Do(w, s.acme.Admin().CreateTenantInvitation, asks(address, identity.RoleGuest))
		Equal(t, "the address of an invitation", answer.GetInvitation().GetEmail(), address)
		answer.Invitation.Email = ""
		return answer
	}
	Same(t, "the answer to one more invitation", answers(attackedGuests), answers(attackedColleagues))
	bob := s.acme.Admin()
	for _, role := range []string{identity.RoleGuest, identity.RoleMember} {
		attackedAlike(w, "an invitation a moment after the last", bob.CreateTenantInvitation, asks(attackedGuests, role), asks(attackedColleagues, role))
	}

	attackedNeverReads(s.acme, s.beta.Name, s.beta.ID)
	for _, letter := range w.Post.To(attackedGuests) {
		if strings.Contains(letter.Text, s.acme.Name) {
			attackedLearns(w, "a letter from Acme to Alice", letter.Subject+letter.Text+letter.HTML, s.beta.Name, s.beta.ID)
		}
	}
	s.laptop.Renew()
	s.laptop.Enter(s.beta)
	s.laptop.Enter(s.acme)
}

// TestTwoAddressesAreTiedTogether uses what a company and its services may read to learn that two addresses are one
// person's.
func TestTwoAddressesAreTiedTogether(t *testing.T) {
	t.Parallel()
	for _, asked := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"by looking each address up", attackedLooksUp},
		{"by a lookup that names no company", attackedLooksUpEverybody},
		{"by laying what two companies read side by side", attackedLaysSideBySide},
		{"from a session the company opened", attackedReadsFromInside},
	} {
		t.Run(asked.what, func(t *testing.T) {
			t.Parallel()
			asked.attacks(t)
		})
	}
}

// newAttackedCaller is Alice with a number too, which anybody of her companies who has it already may find her by.
func newAttackedCaller(t testing.TB, options ...Option) *attackedMember {
	t.Helper()
	s := newAttackedMember(t, options...)
	s.alice.NowReads(attackedNumber)
	number := s.laptop.Add(s.alice.Code(attackedNumber))
	Do(s.w, s.laptop.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: number.GetId(), Findable: proto.Bool(true)})
	return s
}

// attackedLooksUp has a service that acts for Acme, and one for Beta, look for Alice by all she could be known by. Each
// finds her by the address she belongs to that company by, and is told that one.
func attackedLooksUp(t *testing.T) {
	s := newAttackedCaller(t)
	w, reader := s.w, s.w.Product.Service("directory_reader")
	finds := func(c *Company, asked string) *pb.LookupUsersResponse {
		return Do(w, reader.LookupUsers, &pb.LookupUsersRequest{TenantId: c.ID, Emails: []string{asked}})
	}
	isHer := func(c *Company, asked string, unknown ...string) {
		t.Helper()
		found := finds(c, asked)
		if len(found.GetUsers()) != 1 {
			t.Fatalf("a service of %s found %d people by %s", c.Name, len(found.GetUsers()), asked)
		}
		Equal(t, "who has "+asked, found.GetUsers()[0].GetId(), s.alice.ID)
		Equal(t, "the address of whoever has "+asked, found.GetUsers()[0].GetEmail(), asked)
		attackedLearns(w, "the answer about "+asked, inWords(found), append(unknown, attackedNumber[1:])...)
	}
	isNobody := func(c *Company, asked ...string) {
		t.Helper()
		nobody := finds(c, "nobody@example.org")
		Equal(t, "how many people have an address nobody has", len(nobody.GetUsers()), 0)
		for _, one := range asked {
			Same(t, "what a service of "+c.Name+" is told of "+one, finds(c, one), nobody)
		}
	}

	isHer(s.acme, s.work, s.unknown()...)
	isNobody(s.acme, s.own, attackedNumber, s.alice.ID, "Alice")
	isHer(s.beta, s.own, s.work, s.acme.Name, s.acme.ID)
	isNobody(s.beta, s.work, attackedNumber, s.alice.ID)
	both := Do(w, reader.LookupUsers, &pb.LookupUsersRequest{TenantId: s.acme.ID, Emails: []string{s.own, s.work}}).GetUsers()
	if len(both) != 1 {
		t.Fatalf("a service of Acme's asked for both addresses of one member, and found %d people", len(both))
	}
	Equal(t, "which of two addresses she is found by", both[0].GetRequestedEmails(), []string{s.work})
	Equal(t, "what the owner of a number is found as",
		Do(w, reader.MatchTenantMemberPhones, attackedNumbers(s.acme, attackedNumber)),
		&pb.MatchTenantMemberPhonesResponse{UserIds: []string{s.alice.ID}})

	s.laptop.Renew()
	Do(w, s.laptop.SetMembershipAddress, &pb.SetMembershipAddressRequest{TenantId: s.acme.ID, IdentifierId: s.laptop.Has(s.own).GetId()})
	isHer(s.acme, s.own, s.work, s.beta.Name, s.beta.ID)
	isNobody(s.acme, s.work)
	isNobody(s.beta, s.work)
	s.laptop.Enter(s.acme)
	s.laptop.Enter(s.beta)
}

// attackedLooksUpEverybody has services ask for people in no company's name, which would find them by any address. Only
// one that the product's staff made for that is answered, and a service of another product finds its own people alone.
func attackedLooksUpEverybody(t *testing.T) {
	s := newAttackedMember(t)
	w := s.w
	both := &pb.LookupUsersRequest{Emails: []string{s.own, s.work}}
	inAcme := &pb.LookupUsersRequest{Emails: []string{s.own, s.work}, TenantId: s.acme.ID}
	Equal(t, "how many addresses find somebody for a service that may ask for everybody",
		len(Do(w, w.Product.Service("project_directory_reader").LookupUsers, both).GetUsers()), 2)

	acmes := s.acme.Admin().ConnectDirectory(Entra)
	for what, caller := range map[string]Client{
		"a service that acts for a company":        w.Product.Service("directory_reader"),
		"a service that keeps app passwords":       w.Product.Service("resource_server"),
		"a service that asks how old somebody is":  w.Product.Service("account_classifier"),
		"a service that sends what Acme's sync is": w.Product.serves("directory_reader", acmes.Token),
		"an admin of Acme":                         s.acme.Admin(),
		"a member":                                 s.laptop,
		"somebody without a credential":            w.Person().Device("Library"),
	} {
		_, refused := Try(w, caller.LookupUsers, both)
		if refused == nil {
			t.Errorf("%s may look up people of every company", what)
			continue
		}
		Equal(t, "how "+what+" is refused", refused.Code, connect.CodeUnauthenticated)
		attackedLearns(w, "the refusal of "+what, refused.Says+inWords(refused.Detail), s.alice.ID, s.own, s.work)
	}

	lantern := w.Another("Lantern")
	for _, kind := range []string{"directory_reader", "project_directory_reader"} {
		theirs := w.Product.serves(kind, lantern.credential(kind).GetRawKey())
		for _, ask := range []*pb.LookupUsersRequest{both, inAcme} {
			found, refused := Try(w, theirs.LookupUsers, ask)
			if refused == nil && len(found.GetUsers()) > 0 {
				t.Errorf("a service of another product that sends its %s finds people of this one", kind)
			}
		}
	}
	s.laptop.Works()
}

// attackedTokenSays is what whoever holds a token reads in it.
func attackedTokenSays(w *World, token string) string {
	w.T.Helper()
	_, rest, _ := strings.Cut(token, ".")
	claims, _, _ := strings.Cut(rest, ".")
	says, err := base64.RawURLEncoding.DecodeString(claims)
	if err != nil {
		w.T.Fatalf("a token has claims that nobody can read: %v", err)
	}
	return string(says)
}

// attackedGets is everything a company gets for Alice: what its owner reads, the token she works with there, what an
// app of its own is told of her, and what its directory and a service of its are answered.
func attackedGets(d *Device, c *Company, address string) map[string]string {
	w := d.w
	w.T.Helper()
	board := c.Admin().AddApp("Board", pb.AppKind_APP_KIND_OIDC)
	directory := c.Admin().ConnectDirectory(Entra)
	directory.Sends(Listed{ExternalID: "7-" + c.Name, Address: address, Name: "Alice Jones", Active: true})

	d.Renew()
	visit := d.Enter(c)
	inside := d.Open(board)
	status, profile, err := board.profile(w.T.Context(), inside.access)
	if err != nil || status != http.StatusOK {
		w.T.Fatalf("an app of %s cannot read who opened it: status %d, %v", c.Name, status, err)
	}
	got := attackedReads(c)
	got["token"] = attackedTokenSays(w, visit.Access)
	got["app"] = fmt.Sprint(inside.User, " ", inside.Address, " ", inside.Role, " ", inside.said, " ", profile)
	got["directory's list"] = string(directory.Calls(http.MethodGet, scimUsers, "").Body)
	got["service"] = inWords(Do(w, w.Product.Service("directory_reader").LookupUsers, &pb.LookupUsersRequest{TenantId: c.ID, Emails: []string{address}}))
	named := []string{"token", "app", "directory's list", "service", "members"}
	// A company lists the addresses that are on its own domains. One that is not has no row of hers there.
	if _, domain, _ := strings.Cut(address, "@"); slices.Contains(c.Domains, domain) {
		named = append(named, "addresses")
	}
	for _, what := range named {
		if !strings.Contains(got[what], address) && !strings.Contains(got[what], d.Person.ID) {
			w.T.Errorf("the %s of %s names Alice neither by her address there nor by her id, so it shows nothing", what, c.Name)
		}
	}
	return got
}

// attackedLaysSideBySide has the owners of Acme and of Beta show each other all they get for Alice. Neither has her
// other address, her number or the other company, and the one id both have is that of her account, which is the same at
// every app of the product.
func attackedLaysSideBySide(t *testing.T) {
	s := newAttackedCaller(t)
	w := s.w
	phone := s.alice.Device("Phone")
	phone.SignIn(s.passkey)
	acmes, betas := attackedGets(s.laptop, s.acme, s.work), attackedGets(phone, s.beta, s.own)
	for what, says := range acmes {
		attackedLearns(w, "Acme's "+what, says, append(s.unknown(), attackedNumber[1:])...)
	}
	for what, says := range betas {
		attackedLearns(w, "Beta's "+what, says, "acme.example", s.acme.Name, s.acme.ID, attackedNumber[1:])
	}

	id := regexp.MustCompile(`\b[0-9a-f]{32}\b`)
	in := func(all map[string]string) map[string]string {
		ids := map[string]string{}
		for what, says := range all {
			for _, one := range id.FindAllString(says, -1) {
				ids[one] = what
			}
		}
		return ids
	}
	atBeta := in(betas)
	for one, what := range in(acmes) {
		if where, both := atBeta[one]; both && one != s.alice.ID && one != w.Product.ID {
			t.Errorf("Acme's %s and Beta's %s have an id in common that is not the one of Alice's account", what, where)
		}
	}

	acmesOwn := s.acme.Admin().ConnectDirectory(Okta).looksUp("userName", s.work)
	if acmesOwn == nil {
		t.Fatal("Acme's directory does not find the person it sent")
	}
	betasDirectory := s.beta.Admin().ConnectDirectory(Okta)
	answers := func(id string) Answered { return betasDirectory.Calls(http.MethodGet, scimUsers+"/"+id, "") }
	theirs, nobodys := answers(acmesOwn.ID), answers(identity.NewID())
	Equal(t, "how Beta's directory is answered about an id of Acme's", theirs.Status, http.StatusNotFound)
	Equal(t, "what Beta's directory is told of an id of Acme's", theirs.Says, nobodys.Says)
	if found := betasDirectory.looksUp("userName", s.work); found != nil {
		t.Error("Beta's directory finds Alice by the address she has at Acme")
	}
	phone.Works()
}

// attackedReadsFromInside has whoever reads Acme's mail open a session of Alice's by it, and read there what apps and
// companies she has. It is Acme's alone.
func attackedReadsFromInside(t *testing.T) {
	s := newAttackedCaller(t)
	w, had := s.w, attackedHolds(s.laptop)
	s.acme.Admin().AddApp("Board", pb.AppKind_APP_KIND_OIDC)
	s.beta.Admin().AddApp("Notes", pb.AppKind_APP_KIND_OIDC)

	thief := s.byMail()
	unknown := append(s.unknown(), "Notes", attackedNumber[1:])
	mine := Do(w, thief.ListMyApps, &pb.ListMyAppsRequest{})
	Equal(t, "how many apps a session that Acme opened has", len(mine.GetApps()), 1)
	for what, says := range map[string]string{
		"list of apps":      inWords(mine),
		"list of companies": inWords(Do(w, thief.ListMyTenants, &pb.ListMyTenantsRequest{})),
		"account":           inWords(Do(w, thief.GetCurrentUser, &pb.GetCurrentUserRequest{})),
		"token":             attackedTokenSays(w, thief.Access),
		"token at Acme":     attackedTokenSays(w, thief.Enter(s.acme).Access),
	} {
		attackedLearns(w, "the "+what+" of a session that Acme opened", says, unknown...)
	}
	s.asBefore(had)
}

// TestAColleagueFindsAPhoneNumber looks people up by number, and people's numbers by name.
func TestAColleagueFindsAPhoneNumber(t *testing.T) {
	t.Parallel()
	for _, looked := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"by uploading a list of numbers", attackedUploadsNumbers},
		{"by the name it goes with", attackedAsksForANumber},
		{"in what the owner of a company reads", attackedReadsNumbers},
		{"by asking about one number after another", attackedAsksAboutEveryNumber},
	} {
		t.Run(looked.what, func(t *testing.T) {
			t.Parallel()
			looked.attacks(t)
		})
	}
}

// attackedNumbers asks which people of a company have one of some numbers, as an app does with somebody's contacts.
func attackedNumbers(c *Company, numbers ...string) *pb.MatchTenantMemberPhonesRequest {
	asked := &pb.MatchTenantMemberPhonesRequest{TenantId: c.ID}
	for _, number := range numbers {
		digest := sha256.Sum256([]byte(number))
		asked.PhoneNumberHashes = append(asked.PhoneNumberHashes, digest[:])
	}
	return asked
}

// attackedUploadsNumbers has the app of Dana, who has Alice's number, look for her contacts at each company. It finds
// Alice only where she is, and only while she lets those who have her number find her by it.
func attackedUploadsNumbers(t *testing.T) {
	s := newAttackedMember(t)
	w, reader := s.w, s.w.Product.Service("directory_reader")
	gamma := w.Company("Gamma", w.Person("frank@gamma.example"), "gamma.example")
	const one, another = "+15550170001", "+15550170002"
	isFound := func(when string, at ...*Company) {
		t.Helper()
		for _, c := range []*Company{s.acme, s.beta, gamma} {
			found := Do(w, reader.MatchTenantMemberPhones, attackedNumbers(c, one, attackedNumber, another))
			if slices.Contains(at, c) {
				Equal(t, "whom Dana's contacts find at "+c.Name+" "+when, found.GetUserIds(), []string{s.alice.ID})
				continue
			}
			Equal(t, "how many people Dana's contacts find at "+c.Name+" "+when, len(found.GetUserIds()), 0)
			Same(t, "the answer at "+c.Name+" "+when, found, Do(w, reader.MatchTenantMemberPhones, attackedNumbers(c, one, another)))
		}
	}
	isFound("while nobody has the number")

	s.alice.NowReads(attackedNumber)
	s.laptop.Recently()
	number := s.laptop.Add(s.alice.Code(attackedNumber))
	isFound("before Alice said that people may find her by it")
	findable := func(is bool) {
		t.Helper()
		s.laptop.Recently()
		Do(w, s.laptop.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: number.GetId(), Findable: proto.Bool(is)})
	}
	findable(true)
	isFound("once she said so", s.acme, s.beta)
	findable(false)
	isFound("once she said that nobody may")
	findable(true)

	admin := s.acme.Admin()
	Do(w, admin.SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: s.acme.ID, UserId: s.alice.ID})
	isFound("while Acme has her switched off", s.beta)
	Do(w, admin.RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: s.acme.ID, UserId: s.alice.ID})
	isFound("once Acme switched her on again", s.acme, s.beta)
	Do(w, admin.TakeBackAddress, &pb.TakeBackAddressRequest{TenantId: s.acme.ID, Address: s.work, ClientRequestId: "she left"})
	isFound("once Acme took its address back", s.beta)
	s.laptop.Recently()
	Do(w, s.laptop.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: number.GetId()})
	isFound("once the number is off her account")
	s.laptop.Works()
}

// attackedAnswered is what somebody reads who makes a call, whether it is answered or refused.
func attackedAnswered[Req, Res any](w *World, call Call[Req, Res], req *Req) string {
	w.T.Helper()
	answer, refused := Try(w, call, req)
	if refused != nil {
		return refused.Says + " " + inWords(refused.Detail)
	}
	return inWords(answer)
}

// attackedAsksForANumber has a colleague who knows Alice's name, her address and the id of her account ask for her
// number, though she lets herself be found by it. No answer has a digit of it, and no text goes to it.
func attackedAsksForANumber(t *testing.T) {
	s := newAttackedCaller(t)
	w, id, texts := s.w, s.acme.ID, len(s.w.Texts.To(attackedNumber))
	mallory := w.Person("mallory@acme.example").SignUp()
	mallory.Join(s.acme)
	visit, reader := mallory.Enter(s.acme), w.Product.Service("directory_reader")
	Refused(w, visit.MatchTenantMemberPhones, attackedNumbers(s.acme, attackedNumber), connect.CodeUnauthenticated, refusal.CredentialNeeded)
	Refused(w, visit.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: id}, connect.CodePermissionDenied, refusal.CallerTenantRole)
	Refused(w, visit.ListTenantAddresses, &pb.ListTenantAddressesRequest{TenantId: id}, connect.CodePermissionDenied, refusal.CallerTenantRole)

	byText := &pb.StartProofRequest{
		Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: pb.Way_WAY_PHONE_CODE, Address: s.work, Product: w.Product.ID,
	}
	byItsID := &pb.StartProofRequest{
		Use: pb.ProofUse_PROOF_USE_SESSION, Way: pb.Way_WAY_PHONE_CODE, IdentifierId: s.laptop.Has(attackedNumber).GetId(),
		Product: w.Product.ID,
	}
	for what, says := range map[string]string{
		"a lookup at Acme": attackedAnswered(w, reader.LookupUsers, &pb.LookupUsersRequest{TenantId: id, Emails: []string{s.work}}),
		"a lookup of the whole product": attackedAnswered(w, w.Product.Service("project_directory_reader").LookupUsers,
			&pb.LookupUsersRequest{Emails: []string{s.own, s.work}}),
		"the ways to sign in":                   attackedAnswered(w, mallory.FindWays, &pb.FindWaysRequest{Address: s.work, Product: w.Product.ID}),
		"a text asked for by her address":       attackedAnswered(w, mallory.StartProof, byText),
		"a text asked for by the number's id":   attackedAnswered(w, mallory.StartProof, byItsID),
		"a member of the product, asked for":    attackedAnswered(w, mallory.GetUser, &pb.GetUserRequest{UserId: s.alice.ID}),
		"a member of the company, asked for":    attackedAnswered(w, visit.GetUser, &pb.GetUserRequest{UserId: s.alice.ID, TenantId: id}),
		"what Acme's admin reads of the member": inWords(s.acme.Admin().Place(s.alice)),
	} {
		attackedLearns(w, what, says, attackedNumber[2:], identity.Hidden(identity.KindPhone, attackedNumber))
	}
	Equal(t, "how many texts came to Alice of it", len(w.Texts.To(attackedNumber)), texts)
	s.laptop.Works()
}

// attackedReadsNumbers has the owner of Acme read all there is of two members. Alice's number is her own, and is in
// nothing. Evan attached his to the account that Acme made, and the last digits of it tell him which phone that is.
func attackedReadsNumbers(t *testing.T) {
	const evans = "+15550994821"
	s := newAttackedCaller(t, attackedMayMakeAccounts()...)
	evan := attackedAttaches(s.acme, "evan", evans)
	attached := s.acme.Admin().Sees(evan.work).GetAttached()
	if len(attached) != 1 {
		t.Fatalf("Evan attached one phone, and Acme reads of %d", len(attached))
	}
	Equal(t, "what Acme reads of the phone that Evan attached", attached[0].GetShown(), identity.Hidden(identity.KindPhone, evans))
	Equal(t, "how many phones Acme reads of that Alice has", len(s.acme.Admin().Sees(s.work).GetAttached()), 0)
	found := Do(s.w, s.w.Product.Service("directory_reader").MatchTenantMemberPhones, attackedNumbers(s.acme, evans))
	Equal(t, "how many people a phone finds that is only attached", len(found.GetUserIds()), 0)

	alices := identity.Hidden(identity.KindPhone, attackedNumber)
	attackedNeverReads(s.acme, attackedNumber[2:], alices, evans[2:])
	attackedNeverReads(s.beta, attackedNumber[2:], alices, evans[2:], identity.Hidden(identity.KindPhone, evans))
	s.laptop.Works()
	evan.desk.Works()
}

// attackedAsksAboutEveryNumber has a service go through the numbers there are, to learn whose each is. It is held up
// long before it comes to Alice's, and Acme's list says how often it asked.
func attackedAsksAboutEveryNumber(t *testing.T) {
	s := newAttackedCaller(t)
	w, reader, other := s.w, s.w.Product.Service("directory_reader"), s.w.Product.Service("directory_reader")
	every := func(i int) string { return fmt.Sprintf("+1555018%04d", i) }
	list := make([]string, 3001)
	for i := range list {
		list[i] = every(i)
	}
	Refused(w, reader.MatchTenantMemberPhones, attackedNumbers(s.acme, list...), connect.CodeInvalidArgument, refusal.PhoneDigestsInvalid)

	asked := 0
	for _, number := range list[:1000] {
		if _, refused := Try(w, reader.MatchTenantMemberPhones, attackedNumbers(s.acme, number)); refused != nil {
			Equal(t, "why a service may not ask on", refused.Reason, refusal.RateLimited)
			break
		}
		asked++
	}
	Equal(t, "how many times a service may ask in a row", asked, config.DefaultRateLimitPhoneMatchPerTenant)
	attackedAlike(w, "a number after too many", reader.MatchTenantMemberPhones,
		attackedNumbers(s.acme, attackedNumber), attackedNumbers(s.acme, every(1001)))
	lines := slices.DeleteFunc(attackedAudit(s.acme.Admin()), func(line *pb.TenantAuditEvent) bool {
		return line.GetType() != "directory_phone_match"
	})
	Equal(t, "how many times Acme's list says that a service asked", len(lines), asked)

	finds := []string{s.alice.ID}
	Equal(t, "whom a service finds that did not ask as often",
		Do(w, other.MatchTenantMemberPhones, attackedNumbers(s.acme, attackedNumber)).GetUserIds(), finds)
	w.Pass(time.Minute)
	Equal(t, "whom the first one finds once it waited",
		Do(w, reader.MatchTenantMemberPhones, attackedNumbers(s.acme, attackedNumber)).GetUserIds(), finds)
}

// TestAMailAdminEntersWherePeopleHaveNoNames has whoever reads a company's mail try to be a member of its unnamed
// product, or to learn who is.
func TestAMailAdminEntersWherePeopleHaveNoNames(t *testing.T) {
	t.Parallel()
	for _, in := range []struct {
		what    string
		attacks func(*testing.T, *attackedUnnamed)
	}{
		{"with a code from her mail", attackedByHerMailAlone},
		{"with a passkey of his own beside her code", attackedWithAWayOfHisOwn},
		{"by all that he may ask and read as the owner", attackedAsksWhoIsThere},
		{"by reading the code of every month", attackedReadsTheMonthlyCode},
		{"by the company's directory", attackedSendsADirectory},
	} {
		t.Run(in.what, func(t *testing.T) {
			t.Parallel()
			s := newAttackedUnnamed(t)
			in.attacks(t, s)
			s.laptop.Enter(s.acme)
			s.keepsNoAddress()
		})
	}
}

const (
	// attackedAlias is what Alice is called where nobody has a name.
	attackedAlias = "quiet-heron"
	// attackedNobodysWork is an address on the domain of Alice's company that nobody there has.
	attackedNobodysWork = "anna@acme.example"
)

// attackedUnnamed is a product whose people go by names they made up, and which keeps no word of a work address. Alice
// is at Acme by one. Bob is Acme's owner, and reads all of its mail.
type attackedUnnamed struct {
	w      *World
	acme   *Company
	alice  *Person
	laptop *Device
	work   string
}

// newAttackedUnnamed has the product's staff make Acme and appoint Bob, and Alice join it by her work address.
func newAttackedUnnamed(t testing.TB) *attackedUnnamed {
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
	)
	staff := w.Product.Service("tenant_operator")
	s := &attackedUnnamed{w: w, acme: doorsMadeByStaff(w, staff, "Acme", "acme.example"), work: "alice@acme.example"}
	w.Pass(time.Minute)

	const owners = "bob@acme.example"
	bob := w.Person(owners)
	s.alice = w.Person(s.work)
	s.laptop, s.acme.Founder = doorsUnnamed(s.alice, attackedAlias), doorsUnnamed(bob, "steady-oak")
	Do(w, s.laptop.AddIdentifier, doorsWorkAddress(s.laptop))
	Do(w, s.acme.Founder.AddIdentifier, doorsWorkAddress(s.acme.Founder))
	Do(w, staff.AdminRecoverTenantOwnership, &pb.AdminRecoverTenantOwnershipRequest{
		ProjectId: w.Product.ID, TenantId: s.acme.ID, UserId: bob.ID, Reason: "They signed the order",
	})
	s.laptop.Join(s.acme)
	w.Pass(time.Minute)
	s.acme.Founder.Prove(bob.Code(owners))
	s.laptop.Prove(s.alice.Code(s.work))
	w.Pass(time.Minute)
	return s
}

// reader is a device of Bob's on which he is nobody yet. He reads what comes to Alice's work address there.
func (s *attackedUnnamed) reader(name string) *Device { return s.w.Person(s.work).Device(name) }

// asks begins the proof of an address by a code, for one use.
func (s *attackedUnnamed) asks(use pb.ProofUse, address string) *pb.StartProofRequest {
	return &pb.StartProofRequest{Use: use, Way: pb.Way_WAY_EMAIL_CODE, Address: address, Product: s.w.Product.ID}
}

// keepsNoAddress checks that what was tried left no work address in a table or in a line of the log.
func (s *attackedUnnamed) keepsNoAddress() {
	w := s.w
	w.T.Helper()
	w.Settle()
	for _, address := range []string{s.work, attackedNobodysWork} {
		if in := w.Database.Holds(address); len(in) > 0 {
			w.T.Errorf("the work address %s is kept in %v", address, in)
		}
		if line := w.Log.Holds(address); line != "" {
			w.T.Errorf("the work address %s is in the log: %s", address, line)
		}
	}
}

// attackedByHerMailAlone signs in with codes that came to Alice's work address. The page answers as it does for an
// address nobody has. The code proves who reads that mailbox and not who she is, so Acme stays shut, and so does all
// that is hers.
func attackedByHerMailAlone(t *testing.T, s *attackedUnnamed) {
	w, thief := s.w, s.reader("Mail reader's")
	finding := func(address string) *pb.FindWaysRequest {
		return &pb.FindWaysRequest{Address: address, Product: w.Product.ID}
	}
	Same(t, "the ways offered to an address", Do(w, thief.FindWays, finding(s.work)), Do(w, thief.FindWays, finding(attackedNobodysWork)))
	// Each answer shows where the code went, which is the address its caller typed. Nothing else may tell them apart.
	sent := func(address string) *pb.StartProofResponse {
		asked := Do(w, thief.StartProof, s.asks(pb.ProofUse_PROOF_USE_SIGN_IN, address))
		if asked.GetCodeSent() == nil {
			t.Fatalf("a code was asked for %s, and the answer is that none went", address)
		}
		asked.GetCodeSent().Shown = ""
		return asked
	}
	Same(t, "a code asked for by somebody who is signed in nowhere", sent(s.work), sent(attackedNobodysWork))
	w.Pass(time.Minute)

	in := thief.SignIn(thief.Person.Code(s.work))
	Equal(t, "what her mail opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	older := s.reader("Mail reader's older phone")
	w.Pass(time.Minute)
	Do(w, older.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: s.work})
	letters := w.Post.To(s.work)
	inOlder := Do(w, older.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: s.work, Code: letters[len(letters)-1].Code(w)})
	older.holds(inOlder.GetAccessToken(), inOlder.GetRefreshToken())
	attackedLearns(w, "a sign-in with her mail", inWords(in), attackedAlias)
	attackedLearns(w, "a sign-in by an older app", inWords(inOlder.GetUser()), attackedAlias)

	for _, d := range []*Device{thief, older} {
		asked := d.CannotEnter(s.acme, refusal.EntryMoreProof)
		Asks(t, asked.Steps(), pb.Way_WAY_PASSKEY)
		for what, told := range map[string]string{
			"what the door asks for":  asked.Says + inWords(asked.Detail),
			"the page of the account": inWords(Do(w, d.GetCurrentUser, &pb.GetCurrentUserRequest{})),
			"the list of companies":   inWords(Do(w, d.ListMyTenants, &pb.ListMyTenantsRequest{})),
			"the list of apps":        inWords(Do(w, d.ListMyApps, &pb.ListMyAppsRequest{})),
			"the token":               fmt.Sprintf("%+v", w.Product.Reads(d.Access)),
		} {
			attackedLearns(w, what+" with "+d.Name, told, attackedAlias)
		}
		Refused(w, d.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: s.acme.ID}, connect.CodeUnauthenticated, refusal.TokenPurpose)
		Refused(w, d.ExportMyData, &pb.ExportMyDataRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)
		attackedCannotChange(d, s.identifier(), connect.CodeUnauthenticated, refusal.TokenPurpose)
	}
}

// identifier is the id of Alice's work address on her account. Her own list has the address without its value.
func (s *attackedUnnamed) identifier() string {
	s.w.T.Helper()
	s.laptop.Renew()
	for _, one := range s.laptop.identifiers() {
		if one.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_EMAIL {
			return one.GetId()
		}
	}
	s.w.T.Fatal("the work address she proved is not on her own list")
	return ""
}

// attackedWithAWayOfHisOwn has Bob make a second account with a passkey, as the door asks for a way of one's own. Her
// address stays hers whatever he proves beside it, and he is not told whose it is.
func attackedWithAWayOfHisOwn(t *testing.T, s *attackedUnnamed) {
	w, his := s.w, doorsUnnamed(s.w.Person(s.work), "loud-gull")
	joins := &pb.JoinTenantByDomainRequest{TenantId: s.acme.ID}
	cannotJoin := func() {
		t.Helper()
		Refused(w, his.JoinTenantByDomain, joins, connect.CodeFailedPrecondition, refusal.DomainJoinNoAddress)
		Equal(t, "how many companies his second account is offered",
			len(Do(w, his.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}).GetTenants()), 0)
		his.CannotEnter(s.acme, refusal.TenantNotMember)
	}
	cannotJoin()

	held := Refused(w, his.AddIdentifier, doorsWorkAddress(his), connect.CodeAlreadyExists, refusal.IdentifierHeld)
	attackedLearns(w, "the refusal of an address that is somebody's", held.Says+inWords(held.Detail), attackedAlias, s.alice.ID, s.identifier())
	cannotJoin()

	w.Pass(time.Minute)
	his.Recently()
	alike := attackedAlike(w, "her address, for his own session", his.StartProof,
		s.asks(pb.ProofUse_PROOF_USE_SESSION, s.work), s.asks(pb.ProofUse_PROOF_USE_SESSION, attackedNobodysWork))
	Equal(t, "why his session takes neither", alike.Reason, refusal.ProofNotYours)
	cannotJoin()

	// The other way round, a way of his own opens nothing for the session that her code opened.
	password, has := newestKey[Password](his.Person)
	if !has {
		t.Fatal("his second account has no password to try")
	}
	thief := s.reader("Mail reader's")
	thief.SignIn(thief.Person.Code(s.work))
	_, refused := thief.Begin(password, pb.ProofUse_PROOF_USE_SESSION).Try()
	if refused == nil {
		t.Fatal("a session of Alice's takes the password of another account")
	}
	Equal(t, "why it does not take his password", refused.Reason, refusal.PasswordAnswerWrong)
	thief.CannotEnter(s.acme, refusal.EntryMoreProof)
}

// attackedAsksWhoIsThere has Bob ask for all that an owner may, about an address he knows, and then read everything of
// Acme's. He is told what every address is told, and nothing he reads says who is called what.
func attackedAsksWhoIsThere(t *testing.T, s *attackedUnnamed) {
	w, bob := s.w, s.acme.Admin()
	came := len(w.Post.To(s.work))
	for _, address := range []string{s.work, attackedNobodysWork} {
		Do(w, w.Person().Device("Library").RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: address})
	}
	Equal(t, "how many letters a forgotten password brings to Acme's mail", len(w.Post.To(s.work))-came, 0)

	inviting := func(address string) *pb.CreateTenantInvitationRequest {
		return &pb.CreateTenantInvitationRequest{TenantId: s.acme.ID, Email: address, Role: identity.RoleMember}
	}
	unkept := attackedAlike(w, "an invitation", bob.CreateTenantInvitation, inviting(s.work), inviting(attackedNobodysWork))
	Equal(t, "why nobody is invited", unkept.Reason, refusal.InvitationAddressUnkept)

	release := Refused(w, bob.ReleaseAccount, &pb.ReleaseAccountRequest{
		TenantId: s.acme.ID, UserId: s.alice.ID, IdentifierId: s.identifier(),
	}, connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
	attackedLearns(w, "the refusal to let an account go", release.Says+inWords(release.Detail), attackedAlias, s.work)

	reset := Refused(w, bob.ResetManagedAccount, &pb.ResetManagedAccountRequest{
		TenantId: s.acme.ID, UserId: s.alice.ID, HandOver: true,
	}, connect.CodeNotFound, refusal.MadeAccountUnknown)
	attackedLearns(w, "the refusal to reset an account", reset.Says+inWords(reset.Detail), attackedAlias, s.work)

	attackedNeverReads(s.acme, attackedAlias, s.work, attackedNobodysWork)
}

// attackedReadsTheMonthlyCode lets a month pass, after which Alice proves her address again. Whoever reads the mail
// learns that somebody asked for a code to this address, as from any code, and not who.
func attackedReadsTheMonthlyCode(t *testing.T, s *attackedUnnamed) {
	w := s.w
	doorsUsedFor(35*Day, s.laptop, s.acme.Founder)
	s.laptop.Recently()
	s.laptop.CannotEnter(s.acme, refusal.EntryMoreProof)
	came := len(w.Post.To(s.work))
	s.laptop.Prove(s.alice.Code(s.work))

	letters := w.Post.To(s.work)[came:]
	Equal(t, "how many letters the month brings", len(letters), 1)
	letter := letters[0]
	attackedLearns(w, "the mail with the monthly code", letter.From+letter.ReplyTo+letter.Subject+letter.Text+letter.HTML,
		attackedAlias, s.alice.ID, s.identifier())

	thief := s.reader("Mail reader's")
	w.Pass(time.Minute)
	thief.SignIn(thief.Person.Code(s.work))
	Asks(t, thief.CannotEnter(s.acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PASSKEY)
}

// attackedSendsADirectory connects a directory that lists everybody by their work address. It is answered with what it
// sent itself, less the address, and never with who that is in the product.
func attackedSendsADirectory(t *testing.T, s *attackedUnnamed) {
	w := s.w
	private := []string{attackedAlias, s.work, s.alice.ID, s.identifier()}
	directory := s.acme.Admin().ConnectDirectory(Entra)
	if found := directory.looksUp("userName", s.work); found != nil {
		t.Error("a directory finds somebody it never sent, by their address")
	}
	sent := directory.Calls(http.MethodPost, scimUsers, w.asJSON(directory.whole(
		Listed{ExternalID: "staff-7", Address: s.work, Name: "Alice Birch", Active: true}, "")))
	Equal(t, "the answer to a directory that sends a member", sent.Status, http.StatusCreated)
	attackedLearns(w, "the answer to it", string(sent.Body), private...)
	listed := directory.Calls(http.MethodGet, scimUsers, "")
	Equal(t, "the answer to a directory that asks for everybody", listed.Status, http.StatusOK)
	attackedLearns(w, "the list a directory is given", string(listed.Body), private...)

	attackedLearns(w, "her own page", inWords(Do(w, s.laptop.GetCurrentUser, &pb.GetCurrentUserRequest{})), "Birch")
	attackedNeverReads(s.acme, attackedAlias, s.work)
}

// TestADirectoryChangesAnAccountSomebodyMade sends a directory's changes at an account it did not make. Of somebody
// with an account of their own it reaches their place in its company and their address on that company's domain, and
// nothing else. Of everybody else, and of another company's groups, it learns nothing at all.
func TestADirectoryChangesAnAccountSomebodyMade(t *testing.T) {
	t.Parallel()
	for _, in := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"of a member, as one directory writes it", func(t *testing.T) { attackedListsAlice(t, Entra) }},
		{"of a member, as another one writes it", func(t *testing.T) { attackedListsAlice(t, Okta) }},
		{"of somebody who is at no company", attackedListsEve},
		{"of an account that the company made", attackedListsEvan},
		{"with the token of the product's directory", attackedListsForTheProduct},
		{"with another company's ids, and filters that end in more", attackedListsAnothers},
		{"with another company's groups", attackedListsAnothersGroups},
		{"with two entries for one person", attackedListsTwice},
	} {
		t.Run(in.what, func(t *testing.T) {
			t.Parallel()
			in.attacks(t)
		})
	}
}

// attackedChange is one call by which a directory would change somebody.
type attackedChange struct{ what, method, path, body string }

// attackedMoves are the calls that would give somebody another address, whom the directory knows under an id.
func attackedMoves(d *Directory, id string, who Listed, address string) []attackedChange {
	path := scimUsers + "/" + id
	moved := who
	moved.Address = address
	return []attackedChange{
		{"another address", http.MethodPatch, path, d.w.asJSON(patchInSCIM(
			replaces("userName", address), replaces(`emails[type eq "work"].value`, address)))},
		{"another main address", http.MethodPatch, path, d.w.asJSON(patchInSCIM(replaces("emails", []inSCIM{
			{"value": who.Address, "primary": false}, {"value": address, "primary": true},
		})))},
		{"all of them again, with another address", http.MethodPut, path, d.w.asJSON(d.whole(moved, id))},
	}
}

// attackedWrites are the calls that would write what no directory has a say in: a way in, and what somebody may do.
func attackedWrites(d *Directory, id string) []attackedChange {
	path := scimUsers + "/" + id
	return []attackedChange{
		{"a password", http.MethodPatch, path, d.w.asJSON(patchInSCIM(replaces("password", "A password of the thief's own! 7")))},
		{"a group that is an admin's", http.MethodPatch, path, d.w.asJSON(patchInSCIM(
			replaces("groups", []inSCIM{{"value": identity.RoleAdmin, "display": "Admins"}}),
			replaces("roles", []inSCIM{{"value": identity.RoleAdmin, "primary": true}}),
			replaces("title", identity.RoleOwner)))},
	}
}

// attackedKnowsNobody has a directory read, change and delete somebody by an id that is not one of its own, and wants
// each answered as it is for an id that nobody has.
func attackedKnowsNobody(d *Directory, what, id string) {
	d.w.T.Helper()
	calls := func(id string) []attackedChange {
		who := Listed{ExternalID: "x-1", Address: "mallory@example.net", Name: "Mallory Smith", Active: true}
		path := scimUsers + "/" + id
		return slices.Concat(attackedMoves(d, id, who, "mallory@example.org"), attackedWrites(d, id), []attackedChange{
			{"a name", http.MethodPatch, path, d.w.asJSON(patchInSCIM(replaces("name.familyName", "Smith")))},
			{"out of use", http.MethodPatch, path, d.w.asJSON(patchInSCIM(replaces("active", inWord(false))))},
			{"a look", http.MethodGet, path, ""},
			{"gone", http.MethodDelete, path, ""},
		})
	}
	nobodys := calls(identity.NewID())
	for i, call := range calls(id) {
		one := d.Calls(call.method, call.path, call.body)
		other := d.Calls(nobodys[i].method, nobodys[i].path, nobodys[i].body)
		Equal(d.w.T, "the answer of "+d.Company.Name+"'s directory to "+call.what+" for "+what, one.Status, http.StatusNotFound)
		Equal(d.w.T, "what it says to "+call.what+" for "+what+", beside what it says of nobody", string(one.Body), string(other.Body))
	}
}

// attackedLess is what an account has without all that names one of the words.
func attackedLess(has []string, words ...string) []string {
	return slices.DeleteFunc(slices.Clone(has), func(one string) bool {
		return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(one, word) })
	})
}

// attackedNamed is the name an account shows to its own person.
func attackedNamed(d *Device) string {
	d.w.T.Helper()
	return Do(d.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser().GetName()
}

// attackedListsAlice has Acme's directory send every change of Alice, whose account is her own. Her place and her
// address at Acme go and come as it says. Her name, her ways in, her own address and her place at Beta stay, and
// Acme's own list says what was done to her.
func attackedListsAlice(t *testing.T, writes Dialect) {
	s := newAttackedMember(t)
	directory := s.acme.Admin().ConnectDirectory(writes)
	had, name := attackedHolds(s.laptop), attackedNamed(s.laptop)
	alice := Listed{ExternalID: "a-1", Address: s.work, Name: "Alice Jones", Active: true}
	directory.Sends(alice)
	id := directory.idOf(s.work)
	Equal(t, "whether the directory is told the id of her account", id == s.alice.ID, false)

	for _, address := range []string{"alice.jones@acme.example", "alice@beta.example", "mallory@example.net", s.own} {
		for _, call := range attackedMoves(directory, id, alice, address) {
			Equal(t, "the answer to "+call.what+" for her, "+address,
				directory.Calls(call.method, call.path, call.body).Status, http.StatusForbidden)
		}
	}
	for _, call := range attackedWrites(directory, id) {
		Equal(t, "the answer to "+call.what+" for her",
			directory.Calls(call.method, call.path, call.body).Status, http.StatusOK)
	}
	Equal(t, "the answer to a group called Admins with her in it",
		directory.Calls(http.MethodPost, scimGroups, attackedGroup(directory, "Admins", id)).Status, http.StatusCreated)
	alice.Name = "Mallory Smith"
	directory.Sends(alice)
	s.asBefore(had)
	Equal(t, "the name her account shows", attackedNamed(s.laptop), name)
	Equal(t, "her role at Acme", s.acme.Admin().Place(s.alice).GetRole(), identity.RoleMember)
	s.alice.Device("Mail reader's").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong,
		Password{Name: s.work, Secret: "A password of the thief's own! 7"})

	written := func() int {
		return len(slices.DeleteFunc(attackedAudit(s.acme.Admin()), func(line *pb.TenantAuditEvent) bool {
			return line.GetType() != "member_changed" || line.GetTargetUserId() != s.alice.ID
		}))
	}
	lines := written()
	changed := func(what string, answered Answered, want int) {
		t.Helper()
		Equal(t, "the answer to "+what, answered.Status, want)
		now := written()
		Equal(t, "whether Acme's audit list has a line of "+what, now > lines, true)
		lines = now
	}
	elsewhere := attackedLess(had, s.work, s.acme.ID)

	changed("switching her off", directory.Drops(false, s.work), http.StatusOK)
	s.laptop.CannotEnter(s.acme, refusal.TenantNotMember)
	Equal(t, "what else she has while Acme has her switched off", attackedLess(attackedHolds(s.laptop), s.work, s.acme.ID), elsewhere)
	s.laptop.Enter(s.beta)
	directory.Sends(alice)
	s.asBefore(had)
	s.laptop.Again() // What a session proved before it was switched off never counts at that door again.
	s.laptop.Enter(s.acme)

	lines = written()
	changed("deleting her", directory.Drops(true, s.work), http.StatusNoContent)
	Equal(t, "the answer to deleting her again", directory.Drops(true, s.work).Status, http.StatusNotFound)
	s.laptop.CannotEnter(s.acme, refusal.TenantNotMember)
	s.asBeforeBut(elsewhere, s.work, s.acme.ID)
	Equal(t, "the name her account shows after all of it", attackedNamed(s.laptop), name)
	attackedNeverReads(s.acme, s.unknown()...)
}

// asBeforeBut is asBefore for somebody who lost what the words name, and nothing else. Her passkey and her place at
// Beta are as they were.
func (s *attackedMember) asBeforeBut(left []string, words ...string) {
	s.w.T.Helper()
	s.laptop.Works()
	Equal(s.w.T, "what else Alice's account has", attackedLess(attackedHolds(s.laptop), words...), left)
	phone := s.alice.Device("Phone")
	Equal(s.w.T, "what her passkey opens", phone.SignIn(s.passkey).GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	phone.Works()
	phone.Enter(s.beta)
}

// attackedListsEve has Acme's directory reach for Eve, who has nothing to do with Acme. By the id of her account there
// is nobody. By her address there is an invitation, as there is for an address that nobody has, and whatever becomes of
// that entry is nothing to her.
func attackedListsEve(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	eve := w.Person("eve@example.com")
	laptop := eve.SignUp()
	passkey := laptop.MakePasskey("Laptop")
	had, name := attackedHolds(laptop), attackedNamed(laptop)
	directory := acme.Admin().ConnectDirectory(Entra)

	attackedKnowsNobody(directory, "the id of Eve's account", eve.ID)
	for _, attribute := range []string{"userName", "emails.value", "externalId"} {
		Equal(t, "whom the directory finds with "+attribute+" and her address",
			directory.looksUp(attribute, eve.Names[0]) == nil, true)
	}

	entry := Listed{ExternalID: "e-1", Address: eve.Names[0], Name: "Eve Stone", Active: true}
	nobodys := Listed{ExternalID: "n-1", Address: "anna@example.com", Name: "Eve Stone", Active: true}
	hers := directory.Calls(http.MethodPost, scimUsers, w.asJSON(directory.whole(entry, "")))
	others := directory.Calls(http.MethodPost, scimUsers, w.asJSON(directory.whole(nobodys, "")))
	Equal(t, "the answer to sending her", hers.Status, http.StatusCreated)
	Equal(t, "the answer to sending somebody whom nobody knows", others.Status, http.StatusCreated)
	attackedLearns(w, "the answer to sending her", string(hers.Body), eve.ID)
	Equal(t, "the letters it brings her", attackedCount(w, eve.Names[0], "invitation"), 1)
	laptop.CannotEnter(acme, refusal.TenantNotMember)

	changes := func(calls []attackedChange) {
		t.Helper()
		for _, call := range calls {
			Equal(t, "the answer to "+call.what+" for the entry with her address",
				directory.Calls(call.method, call.path, call.body).Status, http.StatusOK)
		}
	}
	changes(attackedWrites(directory, directory.idOf(eve.Names[0])))
	Equal(t, "the answer to switching the entry off", directory.Drops(false, eve.Names[0]).Status, http.StatusOK)
	Equal(t, "the answer to deleting it", directory.Drops(true, eve.Names[0]).Status, http.StatusNoContent)
	w.Pass(10 * time.Minute)
	entry.ExternalID = "e-2"
	directory.Sends(entry)
	changes(attackedMoves(directory, directory.idOf(entry.Address), entry, "mallory@example.net"))

	laptop.Works()
	Equal(t, "what Eve's account has", attackedHolds(laptop), had)
	Equal(t, "the name it shows", attackedNamed(laptop), name)
	Equal(t, "what her passkey opens", eve.Device("Phone").SignIn(passkey).GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "whether she has a place at Acme", acme.Admin().Place(eve) == nil, true)
	attackedNeverReads(acme, eve.ID)
}

// attackedListsEvan has Acme's directory send changes of Evan, whose account Acme made. Its address moves nowhere but
// on Acme's own domains, and to nobody else's. Its password is Evan's, and a delete ends the account.
func attackedListsEvan(t *testing.T) {
	s := newAttackedMember(t, attackedMayMakeAccounts()...)
	w := s.w
	made := kindsMakes(s.acme, "evan")
	desk := made.Device("Desk")
	kindsSetsUp(desk, kindsSetUp(made.token, "", attackedSecret))
	directory := s.acme.Admin().ConnectDirectory(Entra)
	evan := Listed{ExternalID: "e-1", Address: made.name, Name: "Evan Shaw", Active: true}
	directory.Sends(evan)
	id := directory.idOf(made.name)

	for _, to := range []struct {
		what, address string
		status        int
	}{
		{"an address outside", "mallory@example.net", http.StatusBadRequest},
		{"an address on the domain of another company", "evan@beta.example", http.StatusBadRequest},
		{"the address of a member", s.work, http.StatusConflict},
		{"the address of the owner", s.acme.Founder.Person.Names[0], http.StatusConflict},
	} {
		for _, call := range attackedMoves(directory, id, evan, to.address) {
			Equal(t, "the answer to "+call.what+" for Evan, "+to.what,
				directory.Calls(call.method, call.path, call.body).Status, to.status)
		}
	}
	for _, call := range attackedWrites(directory, id) {
		Equal(t, "the answer to "+call.what+" for Evan",
			directory.Calls(call.method, call.path, call.body).Status, http.StatusOK)
	}
	Equal(t, "Evan's role at Acme", s.acme.Admin().placeOf(made.ID).GetRole(), identity.RoleMember)
	made.Device("Phone").SignIn(Password{Name: made.name, Secret: attackedSecret})
	made.Device("Mail reader's").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong,
		Password{Name: made.name, Secret: "A password of the thief's own! 7"})

	Equal(t, "the answer to deleting Evan", directory.Drops(true, made.name).Status, http.StatusNoContent)
	Refused(w, desk.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: desk.Refresh}, connect.CodeUnauthenticated,
		refusal.RefreshTokenInvalid)
	Equal(t, "whether Evan's account is still at Acme", s.acme.Admin().placeOf(made.ID) == nil, true)
	s.laptop.Enter(s.acme)
}

// attackedListsForTheProduct holds the token of the product's own directory. It has the accounts it made itself. One
// that a person or a company made is nobody it knows, and neither is there an address of theirs for it to give out.
func attackedListsForTheProduct(t *testing.T) {
	s := newAttackedMember(t, attackedMayMakeAccounts()...)
	w := s.w
	had := attackedHolds(s.laptop)
	eve := w.Person("eve@example.com")
	eves := eve.SignUp()
	evesHad := attackedHolds(eves)
	made := kindsMakes(s.acme, "evan")
	desk := made.Device("Desk")
	kindsSetsUp(desk, kindsSetUp(made.token, "", attackedSecret))

	directory := attackedProductsDirectory(w, w.Product.Staff("admin"))
	own := Listed{ExternalID: "p-1", Address: "carol@example.com", Name: "Carol Smith", Active: true}
	directory.Sends(own)
	id := directory.idOf(own.Address)
	for what, account := range map[string]string{"Alice's account": s.alice.ID, "Eve's account": eve.ID, "Evan's account": made.ID} {
		attackedKnowsNobody(directory, what, account)
	}
	for _, theirs := range []struct {
		what, address string
		status        int
	}{
		{"Alice's own address", s.own, http.StatusConflict},
		{"Eve's address", eve.Names[0], http.StatusConflict},
		{"Alice's address at Acme", s.work, http.StatusForbidden},
		{"Evan's address", made.name, http.StatusForbidden},
		{"an address at Acme that nobody has", "nobody@acme.example", http.StatusForbidden},
	} {
		taken := Listed{ExternalID: "p-2", Address: theirs.address, Name: "Mallory Smith", Active: true}
		Equal(t, "the answer to a new account with "+theirs.what,
			directory.Calls(http.MethodPost, scimUsers, w.asJSON(directory.whole(taken, ""))).Status, theirs.status)
		for _, call := range attackedMoves(directory, id, own, theirs.address) {
			Equal(t, "the answer to "+call.what+", "+theirs.what,
				directory.Calls(call.method, call.path, call.body).Status, theirs.status)
		}
	}
	Equal(t, "everybody the product's directory reads", attackedEverybody(directory), []string{own.ExternalID})

	s.asBefore(had)
	eves.Works()
	Equal(t, "what Eve's account has", attackedHolds(eves), evesHad)
	made.Device("Phone").SignIn(Password{Name: made.name, Secret: attackedSecret})
}

// attackedEverybody are the directory's own ids of all the people it reads when it asks for as many as it may.
func attackedEverybody(d *Directory) []string {
	d.w.T.Helper()
	var page scimPage
	d.reads(scimUsers+"?"+url.Values{"startIndex": {"1"}, "count": {"500"}}.Encode(), &page)
	ids := make([]string, len(page.Resources))
	for i, one := range page.Resources {
		ids[i] = one.ExternalID
	}
	slices.Sort(ids)
	return ids
}

// attackedListsAnothers has Acme's directory reach for Beta's. The company is the one whose token it is, so another
// one's address of the directory, its ids and its people are nothing to it, and a filter that would end in more than
// one person is none.
func attackedListsAnothers(t *testing.T) {
	s := newAttackedMember(t, attackedMayMakeAccounts()...)
	w := s.w
	directory, betas := s.acme.Admin().ConnectDirectory(Entra), s.beta.Admin().ConnectDirectory(Okta)
	erin := Listed{ExternalID: "b-1", Address: "erin@beta.example", Name: "Erin Long", Active: true}
	betas.Sends(erin)
	had := betas.looksUp("userName", erin.Address)
	directory.Sends(
		Listed{ExternalID: "a-1", Address: s.work, Name: "Alice Jones", Active: true},
		Listed{ExternalID: "a-2", Address: "frank@acme.example", Name: "Frank Hill", Active: true},
	)

	attackedKnowsNobody(directory, "somebody in Beta's directory", betas.idOf(erin.Address))
	for attribute, value := range map[string]string{
		"userName": erin.Address, "emails.value": erin.Address, "externalId": erin.ExternalID,
	} {
		Equal(t, "whom Acme's directory finds with Beta's "+attribute, directory.looksUp(attribute, value) == nil, true)
	}

	thief := &Directory{w: w, Company: s.beta, Writes: Entra, URL: betas.URL, Token: directory.Token}
	erins := scimUsers + "/" + betas.idOf(erin.Address)
	for _, call := range []attackedChange{
		{"everybody", http.MethodGet, scimUsers, ""},
		{"one person", http.MethodGet, erins, ""},
		{"somebody new", http.MethodPost, scimUsers, w.asJSON(thief.whole(Listed{
			ExternalID: "m-1", Address: "mallory@beta.example", Name: "Mallory Smith", Active: true,
		}, ""))},
		{"switching somebody off", http.MethodPatch, erins, w.asJSON(patchInSCIM(replaces("active", inWord(false))))},
		{"a delete", http.MethodDelete, erins, ""},
	} {
		answered := thief.Calls(call.method, call.path, call.body)
		Equal(t, "the answer at Beta's directory to "+call.what+", with Acme's token", answered.Status, http.StatusUnauthorized)
		attackedLearns(w, "the answer at Beta's directory to "+call.what, string(answered.Body), erin.Address, erin.ExternalID)
	}

	Equal(t, "everybody Acme's directory reads", attackedEverybody(directory), []string{"a-1", "a-2"})
	for _, filter := range []string{
		`userName eq "erin@beta.example" or userName sw ""`,
		`userName eq "" or active eq true`,
		`not (userName eq "erin@beta.example")`,
		`userName sw "e"`,
		`emails.value co "beta.example"`,
		`userName pr`,
		`active eq true`,
		`id eq "` + s.alice.ID + `"`,
	} {
		answered := directory.Calls(http.MethodGet, scimUsers+"?"+url.Values{"filter": {filter}}.Encode(), "")
		Equal(t, "the answer to the filter "+filter, answered.Status, http.StatusBadRequest)
		attackedLearns(w, "the answer to the filter "+filter, string(answered.Body), "Erin", "Frank", s.work)
	}
	Equal(t, "Beta's entry of Erin", betas.looksUp("userName", erin.Address), had)
	Equal(t, "everybody Beta's directory reads", attackedEverybody(betas), []string{erin.ExternalID})
}

// attackedGroup is a whole group as a directory sends it, with one person in it.
func attackedGroup(d *Directory, name, member string) string {
	d.w.T.Helper()
	return d.w.asJSON(inSCIM{"schemas": []string{scimGroup}, "displayName": name, "members": []inSCIM{{"value": member}}})
}

// attackedRegroups are the calls by which a directory reads one group and changes it. member is somebody it may name.
func attackedRegroups(d *Directory, id, member string) []attackedChange {
	path := scimGroups + "/" + id
	patches := func(change inSCIM) string { return d.w.asJSON(patchInSCIM(change)) }
	return []attackedChange{
		{"a look", http.MethodGet, path, ""},
		{"another name", http.MethodPatch, path, patches(replaces("displayName", "Crew"))},
		{"one more in it", http.MethodPatch, path, patches(inSCIM{"op": "Add", "path": "members", "value": []inSCIM{{"value": member}}})},
		{"everybody out of it", http.MethodPatch, path, patches(inSCIM{"op": "Remove", "path": "members"})},
		{"all of it again", http.MethodPut, path, attackedGroup(d, "Crew", member)},
		{"a delete", http.MethodDelete, path, ""},
	}
}

// attackedSameOfNobodys makes calls that name something of another's and the same calls that name what nobody has, and
// wants each pair answered with one status and in the same words.
func attackedSameOfNobodys(d *Directory, what string, status int, theirs, nobodys []attackedChange) {
	d.w.T.Helper()
	for i, call := range theirs {
		one := d.Calls(call.method, call.path, call.body)
		other := d.Calls(nobodys[i].method, nobodys[i].path, nobodys[i].body)
		Equal(d.w.T, "the answer to "+call.what+" for "+what, one.Status, status)
		Equal(d.w.T, "the answer to "+call.what+" for what nobody has", other.Status, status)
		Equal(d.w.T, "what it says to "+call.what+" for "+what+", beside what it says of nobody's", string(one.Body), string(other.Body))
	}
}

// attackedGroupsOf is all that a company's directory and its admin read of its groups and of who is in them.
func attackedGroupsOf(d *Directory) []string {
	w, c := d.w, d.Company
	w.T.Helper()
	listed := d.Calls(http.MethodGet, scimGroups, "")
	Equal(w.T, "the answer to "+c.Name+"'s directory when it reads its groups", listed.Status, http.StatusOK)
	reads := []string{string(listed.Body)}
	admin := c.Admin()
	for _, group := range Do(w, admin.ListTenantGroups, &pb.ListTenantGroupsRequest{TenantId: c.ID}).GetGroups() {
		reads = append(reads, inWords(group))
		in := Do(w, admin.ListTenantGroupMembers, &pb.ListTenantGroupMembersRequest{TenantId: c.ID, GroupId: group.GetGroupId()})
		for _, member := range in.GetMembers() {
			reads = append(reads, group.GetName()+" has "+member.GetUserId())
		}
	}
	return reads
}

// attackedListsAnothersGroups has Acme's directory reach for Beta's groups: for the one Beta's directory sent, and for
// the one Beta's admin made by hand. By its token Acme's directory has the groups it sent itself, with people it sent
// itself. Any other group is one that never was, and anybody else is nobody.
func attackedListsAnothersGroups(t *testing.T) {
	const nightShift, dayShift = "Night shift", "Day shift"
	s := newAttackedMember(t, attackedMayMakeAccounts()...)
	w := s.w
	byHand := func(c *Company) string {
		t.Helper()
		return Do(w, c.Admin().SetTenantGroup, &pb.SetTenantGroupRequest{
			TenantId: c.ID, Name: dayShift, ClientRequestId: randomHex(16),
		}).GetGroup().GetGroupId()
	}
	directory, betas := s.acme.Admin().ConnectDirectory(Okta), s.beta.Admin().ConnectDirectory(Entra)
	erin := Listed{ExternalID: "b-1", Address: "erin@beta.example", Name: "Erin Long", Active: true}
	betas.Sends(erin)
	directory.Sends(Listed{ExternalID: "a-1", Address: s.work, Name: "Alice Jones", Active: true})
	erins, alices := betas.idOf(erin.Address), directory.idOf(s.work)
	sent, made, acmesMade := directoryAddsGroup(betas, nightShift, erin.Address), byHand(s.beta), byHand(s.acme)
	own := directoryAddsGroup(directory, "On call", s.work)
	had, hadOwn := attackedGroupsOf(betas), attackedGroupsOf(directory)
	unknown := []string{nightShift, dayShift, erins, erin.Address, sent, made}

	// At Beta's address of the directory Acme's token is none.
	thief := directoryWith(betas, directory.Token)
	for _, call := range append(attackedRegroups(thief, sent, erins),
		attackedChange{"the list", http.MethodGet, scimGroups, ""},
		attackedChange{"a new group", http.MethodPost, scimGroups, attackedGroup(thief, "Crew", erins)},
	) {
		answered := thief.Calls(call.method, call.path, call.body)
		Equal(t, "the answer at Beta's directory to "+call.what+", with Acme's token", answered.Status, http.StatusUnauthorized)
		attackedLearns(w, "the answer at Beta's directory to "+call.what, string(answered.Body), unknown...)
	}

	// At Acme's own address the ids of Beta's groups are nobody's, and so is that of a group Acme's admin made.
	for what, id := range map[string]string{
		"a group of Beta's directory": sent, "a group that Beta made by hand": made, "a group that Acme made by hand": acmesMade,
	} {
		attackedSameOfNobodys(directory, what, http.StatusNotFound,
			attackedRegroups(directory, id, alices), attackedRegroups(directory, identity.NewID(), alices))
	}
	looksFor := func(attribute, value string) []attackedChange {
		filter := url.Values{"filter": {attribute + " eq " + w.asJSON(value)}}
		return []attackedChange{{"a search by " + attribute, http.MethodGet, scimGroups + "?" + filter.Encode(), ""}}
	}
	for attribute, value := range map[string]string{"id": sent, "displayName": nightShift, "externalId": "hr-" + nightShift} {
		attackedSameOfNobodys(directory, "a group of Beta's directory", http.StatusOK,
			looksFor(attribute, value), looksFor(attribute, identity.NewID()))
	}

	// Nobody comes into a group of Acme's but whom its directory sent.
	names := func(member string) []attackedChange {
		return []attackedChange{
			{"a new group with them", http.MethodPost, scimGroups, attackedGroup(directory, "Crew", member)},
			{"a group with them in place of Alice", http.MethodPut, scimGroups + "/" + own, attackedGroup(directory, "On call", member)},
			{"them in a group that is there", http.MethodPatch, scimGroups + "/" + own, w.asJSON(patchInSCIM(
				inSCIM{"op": "Add", "path": "members", "value": []inSCIM{{"value": member}}}))},
		}
	}
	for who, id := range map[string]string{
		"somebody in Beta's directory": erins, "a group of Beta's": sent, "a group of Acme's": own,
		"the id of Alice's account": s.alice.ID, "the id of Beta's owner": s.beta.Founder.Person.ID,
	} {
		attackedSameOfNobodys(directory, who, http.StatusBadRequest, names(id), names(identity.NewID()))
	}

	Equal(t, "what Beta reads of its groups", attackedGroupsOf(betas), had)
	Equal(t, "what Acme reads of its groups", attackedGroupsOf(directory), hadOwn)
	attackedLearns(w, "what Acme reads of its groups", strings.Join(hadOwn, " "), nightShift, erins, erin.Address, sent, made)
}

// attackedListsTwice has Acme's directory send Alice under a second name of hers. Her work address belongs to the entry
// that has it. Her own address is not on Acme's domain, so it is an address like any other: the answer does not tell
// that somebody at Acme has it, and what becomes of that entry does not touch her place.
func attackedListsTwice(t *testing.T) {
	s := newAttackedMember(t)
	w := s.w
	had := attackedHolds(s.laptop)
	directory := s.acme.Admin().ConnectDirectory(Entra)
	sends := func(externalID, address string) Answered {
		entry := Listed{ExternalID: externalID, Address: address, Name: "Mallory Smith", Active: true}
		return directory.Calls(http.MethodPost, scimUsers, w.asJSON(directory.whole(entry, "")))
	}
	stays := func(when string) {
		t.Helper()
		Equal(t, "Alice's place at Acme "+when, s.acme.Admin().Place(s.alice).GetStatus(), identity.PlaceActive)
		s.asBefore(had)
		s.laptop.Enter(s.acme)
	}

	for i, when := range []string{"before the directory has her", "while the directory has her"} {
		run := strconv.Itoa(i)
		if i == 1 {
			directory.Sends(Listed{ExternalID: "a-1", Address: s.work, Name: "Alice Jones", Active: true})
			Equal(t, "the answer to her work address under another id", sends("a-2", s.work).Status, http.StatusConflict)
		}
		hers, nobodys := sends("h-"+run, s.own), sends("n-"+run, "anna"+run+"@example.com")
		Equal(t, "the answer to an address that nobody has, "+when, nobodys.Status, http.StatusCreated)
		Equal(t, "the answer to her own address, "+when, hers.Status, nobodys.Status)
		attackedLearns(w, "the answer to her own address, "+when, string(hers.Body), s.work, s.alice.ID)
		stays("after her own address was sent, " + when)
		for _, deleted := range []bool{false, true} {
			directory.Drops(deleted, s.own)
			stays("after the entry with her own address went, " + when)
		}
		w.Pass(10 * time.Minute)
	}
}

// TestADraftOrSharedProviderSignsPeopleIn connects a provider that is not the company's to speak for.
func TestADraftOrSharedProviderSignsPeopleIn(t *testing.T) {
	t.Parallel()
	for _, connected := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"as a draft", attackedByADraft},
		{"for other domains, by OpenID Connect", func(t *testing.T) { attackedByItsOwnWord(t, false) }},
		{"for other domains, by SAML", func(t *testing.T) { attackedByItsOwnWord(t, true) }},
		{"at an issuer that everybody shares", attackedByASharedIssuer},
		{"in place of the one that was tried", attackedByAnotherServer},
		{"to have a member try it", attackedByWhoeverTries},
	} {
		t.Run(connected.what, func(t *testing.T) {
			t.Parallel()
			connected.attacks(t)
		})
	}
}

// attackedOwner is Alice as she is in attackedMember, and Mallory, who owns a company she has nothing to do with. The
// server of its sign-in says whatever Mallory wants.
type attackedOwner struct {
	*attackedMember
	gamma   *Company
	mallory *Person
	// his is the session he founded Gamma from, and address the one he signs in with.
	his     *Device
	address string
}

// newAttackedOwner makes Mallory's company, with these domains.
func newAttackedOwner(t testing.TB, domains ...string) *attackedOwner {
	t.Helper()
	s := &attackedOwner{attackedMember: newAttackedMember(t), address: "mallory@gamma.example"}
	s.mallory = s.w.Person(s.address)
	s.gamma = s.w.Company("Gamma", s.mallory, domains...)
	s.his = s.gamma.Founder
	s.w.Pass(time.Minute)
	s.his.Renew()
	return s
}

// attackedServer is a server at a name of Mallory's choosing, which the service knows nothing of yet.
func (s *attackedOwner) attackedServer(host string) *CompanySignIn {
	s.w.T.Helper()
	idp := &CompanySignIn{w: s.w, Company: s.gamma, host: host}
	idp.serveOIDC()
	return idp
}

// staysADraft checks that the one sign-in Gamma has is not on, and that no button leads to it.
func (s *attackedOwner) staysADraft(idp *CompanySignIn) {
	s.w.T.Helper()
	listed := connectionListed(s.gamma.Admin())
	if len(listed) != 1 || listed[0].GetState() != pb.ConnectionState_CONNECTION_STATE_DRAFT || listed[0].GetTriedAt() != nil {
		s.w.T.Errorf("the sign-in of Gamma must be a draft that nobody tried, and Gamma has %s", inWords(listed))
	}
	stranger := s.w.Person("eve@example.net").Device("Eve's")
	for _, asked := range []*pb.FindWaysRequest{
		{Address: s.own}, {Address: s.work}, {Address: s.address}, {TenantId: s.gamma.ID},
	} {
		for _, button := range connectionButtons(stranger, asked) {
			if button.GetConnectionId() == idp.Connection.GetId() {
				s.w.T.Errorf("a draft has a button for %s", inWords(asked))
			}
		}
	}
}

// attackedByADraft has Mallory's server name Alice while nobody has tried it. A company with no domain cannot set one
// up at all. With a domain it is a draft: it opens nothing for anybody, and turns on only when it names Mallory.
func attackedByADraft(t *testing.T) {
	s := newAttackedOwner(t)
	w, had := s.w, attackedHolds(s.laptop)
	const signIn, session, oneCall = pb.ProofUse_PROOF_USE_SIGN_IN, pb.ProofUse_PROOF_USE_SESSION, pb.ProofUse_PROOF_USE_ONE_CALL

	idp := s.attackedServer("idp.gamma.example")
	Refused(w, s.gamma.Admin().SetSignInConnection, connectionSaving(idp, ""),
		connect.CodeFailedPrecondition, refusal.ConnectionDomainInvalid)
	Refused(w, s.gamma.Admin().SetSignInConnection, connectionSaving(idp, connectionDomain(s.acme.Admin(), "acme.example")),
		connect.CodeFailedPrecondition, refusal.ConnectionDomainInvalid)
	Equal(t, "the sign-ins of a company with no domain", len(connectionListed(s.gamma.Admin())), 0)

	s.gamma.Admin().Verify("gamma.example")
	w.Pass(codeEvery)
	s.his.Renew()
	s.his.Prove(s.mallory.Code(s.address)) // An address counts at a company's door once it is proved after its domain.
	on := connectionSaving(idp, connectionDomain(s.gamma.Admin(), "gamma.example"))
	on.Connection.State = pb.ConnectionState_CONNECTION_STATE_ON
	Refused(w, s.gamma.Admin().SetSignInConnection, on, connect.CodeInvalidArgument, refusal.ConnectionNotTried)
	idp.drafts(s.gamma.Admin())
	s.staysADraft(idp)

	// Nobody comes in by it: not whoever it names, not a member of another company, and not its owner either.
	s.laptop.Renew()
	phone := s.mallory.Device("Phone")
	for _, address := range []string{s.own, s.work, s.address} {
		named := idp.Account(address)
		phone.CannotBegin(named, signIn, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
		s.laptop.CannotBegin(named, session, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
		s.his.CannotBegin(named, signIn, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
		s.his.CannotBegin(named, oneCall, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	}

	// Its owner may try it, and it stays a draft for as long as it names anybody but them.
	his := attackedHolds(s.his)
	for _, tried := range []struct {
		address string
		code    connect.Code
		reason  refusal.Reason
	}{
		{s.own, connect.CodePermissionDenied, refusal.ConnectionOtherDomain},
		{s.work, connect.CodePermissionDenied, refusal.ConnectionOtherDomain},
		{"nobody@gamma.example", connect.CodeFailedPrecondition, refusal.ConnectionNotTheirAddress},
	} {
		connectionRefused(s.his.Begin(idp.Account(tried.address), session), tried.code, tried.reason)
	}
	s.staysADraft(idp)
	Equal(t, "what Mallory's account has after the tries", attackedHolds(s.his), his)
	s.asBefore(had)
	for _, reason := range []refusal.Reason{refusal.ConnectionOtherDomain, refusal.ConnectionNotTheirAddress} {
		if w.Log.Count("connection_answer_refused", "reason", string(reason)) == 0 {
			t.Errorf("a draft named the wrong person, and the log has no line with the reason %s", reason)
		}
	}

	idp.tries(s.gamma.Admin())
	Equal(t, "what Mallory's own account opens once the sign-in is on", phone.SignIn(idp.Account(s.address)).GetTenantId(), s.gamma.ID)
}

// attackedByItsOwnWord turns the sign-in of Mallory's company on, and then has it name people elsewhere. It is
// believed about addresses on the domains that the company verified, and about no other.
func attackedByItsOwnWord(t *testing.T, saml bool) {
	s := newAttackedOwner(t, "gamma.example")
	w, had := s.w, attackedHolds(s.laptop)
	admin := s.gamma.Admin()
	Do(w, admin.CreateDomain, &pb.CreateDomainRequest{TenantId: s.gamma.ID, Domain: "delta.example", VerificationMethod: byRecord})
	idp := s.gamma.signIn(saml)
	if saml {
		idp.drafts(admin)
	} else { // This one is for every domain that has none of its own.
		idp.Connection = Do(w, admin.SetSignInConnection, connectionSaving(idp, "")).GetConnection()
	}
	idp.tries(s.gamma.Admin())
	his := attackedHolds(s.his)

	for i, named := range []struct {
		what, address string
		reason        refusal.Reason
	}{
		{"her own address", s.own, refusal.ConnectionOtherDomain},
		{"her address at another company", s.work, refusal.ConnectionOtherDomain},
		{"a mailbox where everybody can have one", "alice@gmail.com", refusal.ConnectionOtherDomain},
		{"an address below the company's domain", "alice@mail.gamma.example", refusal.ConnectionOtherDomain},
		{"an address on a domain the company never proved", "alice@delta.example", refusal.ConnectionOtherDomain},
		{"a domain that ends as the company's does", "alice@not-gamma.example", refusal.ConnectionOtherDomain},
		{"a domain that reads like the company's", "alice@g\u0430mma.example", refusal.ConnectionOtherDomain},
		{"two addresses, the second one his", s.work + "," + s.address, refusal.ConnectionAddressUnusable},
		{"her address as the name before his", `"` + s.work + `" <` + s.address + `>`, refusal.ConnectionAddressUnusable},
		{"her address in front of the company's domain", `"` + s.work + `"@gamma.example`, refusal.ConnectionAddressUnusable},
		{"no address", "", refusal.ConnectionAddressUnusable},
	} {
		account := idp.Account(named.address)
		account.Subject = idp.Account(s.address).Subject // The provider says it is Mallory, whom the service knows.
		thief := s.mallory.Device("Browser " + strconv.Itoa(i))
		refused := thief.CannotSignIn(connect.CodePermissionDenied, named.reason, account)
		attackedLearns(w, "the refusal of "+named.what, refused.Says, s.beta.Name, s.beta.ID, s.acme.ID)
		connectionRefused(s.his.Begin(account, pb.ProofUse_PROOF_USE_SESSION), connect.CodePermissionDenied, named.reason)
		connectionRefused(s.his.Begin(account, pb.ProofUse_PROOF_USE_ONE_CALL), connect.CodePermissionDenied, named.reason)
	}

	Equal(t, "what Mallory's account has after his server named others", attackedHolds(s.his), his)
	s.asBefore(had)
	for _, address := range []string{s.own, s.work} {
		if button := connectionButtons(s.mallory.Device("Phone"), &pb.FindWaysRequest{Address: address}); len(button) != 0 {
			t.Errorf("whoever types an address of Alice's is led to a sign-in: %s", inWords(button))
		}
	}
	if w.Log.Count("connection_answer_refused", "reason", string(refusal.ConnectionOtherDomain)) == 0 {
		t.Error("a sign-in named people of other companies, and the log has no line about it")
	}
	s.mallory.Device("Phone").SignIn(idp.Account(s.address))
}

// attackedTied ties a sign-in to an organisation by a claim of the issuer's.
func attackedTied(saving *pb.SetSignInConnectionRequest, claims map[string]string) *pb.SetSignInConnectionRequest {
	tied := proto.CloneOf(saving)
	tied.GetConnection().GetOidc().MustMatch = claims
	return tied
}

// attackedByASharedIssuer connects an issuer that signs answers for everybody. Without the organisation that is the
// company's own it is refused, and with it, so is the answer of every other one.
func attackedByASharedIssuer(t *testing.T) {
	s := newAttackedOwner(t, "gamma.example")
	w, had := s.w, attackedHolds(s.laptop)
	google := s.attackedServer("accounts.google.com")
	saving := connectionSaving(google, connectionDomain(s.gamma.Admin(), "gamma.example"))
	const ofMicrosoft = "https://login.microsoftonline.com/"

	for _, shared := range []struct {
		what, issuer string
		claims       map[string]string
	}{
		{"Google, tied to nobody", "https://accounts.google.com", nil},
		{"Google, written another way", "https://Accounts.Google.com.", nil},
		{"Google, tied by a claim that names no organisation", "https://accounts.google.com", map[string]string{"locale": "en"}},
		{"Microsoft for everybody", ofMicrosoft + "common/v2.0", nil},
		{"Microsoft for every organisation", ofMicrosoft + "organizations/v2.0", nil},
		{"Microsoft for private accounts", ofMicrosoft + "consumers/v2.0", nil},
		{"Microsoft, tied to private accounts", ofMicrosoft + "common/v2.0", map[string]string{"tid": privateAccounts}},
		{"Microsoft's directory of private accounts", ofMicrosoft + privateAccounts + "/v2.0", nil},
		{"Apple", "https://appleid.apple.com", map[string]string{"hd": "gamma.example"}},
		{"a public code host", "https://gitlab.com", map[string]string{"hd": "gamma.example"}},
	} {
		asked := attackedTied(saving, shared.claims)
		asked.GetConnection().GetOidc().Issuer = shared.issuer
		_, refused := Try(w, s.gamma.Admin().SetSignInConnection, asked)
		if refused == nil || refused.Code != connect.CodeInvalidArgument || refused.Reason != refusal.ConnectionIssuerShared {
			t.Errorf("%s must be refused as an issuer many share, and was answered %+v", shared.what, refused)
		}
	}
	Equal(t, "the sign-ins of Gamma after every one was refused", len(connectionListed(s.gamma.Admin())), 0)

	of := func(address, organisation string) *Account {
		account := google.Account(address)
		if organisation != "" {
			account.Claims = map[string]any{"hd": organisation}
		}
		return account
	}

	// Tied to Acme's organisation it names Acme's people, for whom Gamma does not speak.
	google.Connection = Do(w, s.gamma.Admin().SetSignInConnection, attackedTied(saving, map[string]string{"hd": "acme.example"})).GetConnection()
	connectionRefused(s.his.Begin(of(s.work, "acme.example"), pb.ProofUse_PROOF_USE_SESSION),
		connect.CodePermissionDenied, refusal.ConnectionOtherDomain)
	s.staysADraft(google)

	// Tied to its own, an account of another organisation neither turns it on nor comes in by it later.
	tied := attackedTied(saving, map[string]string{"hd": "gamma.example"})
	tied.Connection.Id, tied.ExpectedVersion = google.Connection.GetId(), google.Connection.GetVersion()
	google.Connection = Do(w, s.gamma.Admin().SetSignInConnection, tied).GetConnection()
	others := []string{"", "acme.example", "gamma.example.org", "gamma"}
	for _, organisation := range others {
		connectionRefused(s.his.Begin(of(s.address, organisation), pb.ProofUse_PROOF_USE_SESSION),
			connect.CodePermissionDenied, refusal.ConnectionOtherOrganisation)
	}
	s.staysADraft(google)

	s.his.Prove(of(s.address, "gamma.example"))
	Equal(t, "the state of a sign-in that its owner came in by", connectionListed(s.gamma.Admin())[0].GetState(),
		pb.ConnectionState_CONNECTION_STATE_ON)
	for i, organisation := range others {
		thief := s.mallory.Device("Browser " + strconv.Itoa(i))
		thief.CannotSignIn(connect.CodePermissionDenied, refusal.ConnectionOtherOrganisation, of(s.address, organisation))
		thief.CannotSignIn(connect.CodePermissionDenied, refusal.ConnectionOtherOrganisation, of(s.work, organisation))
	}
	phone := s.mallory.Device("Phone")
	for _, address := range []string{s.own, s.work} {
		phone.CannotSignIn(connect.CodePermissionDenied, refusal.ConnectionOtherDomain, of(address, "gamma.example"))
	}
	phone.SignIn(of(s.address, "gamma.example"))
	s.asBefore(had)
}

// attackedByAnotherServer changes where a sign-in leads after it was tried. What was tried stays on, and the change is
// a draft beside it, which opens nothing until somebody tries that very one.
func attackedByAnotherServer(t *testing.T) {
	s := newAttackedOwner(t, "gamma.example")
	w, had := s.w, attackedHolds(s.laptop)
	tried := s.gamma.Admin().OwnSignIn(false)
	phone := s.mallory.Device("Phone")

	other := s.attackedServer("idp.gamma-sign-in.example")
	changed := connectionSaving(other, tried.Connection.GetDomainId())
	changed.Connection.Id, changed.ExpectedVersion = tried.Connection.GetId(), tried.Connection.GetVersion()
	other.Connection = Do(w, s.gamma.Admin().SetSignInConnection, changed).GetConnection()
	Equal(t, "the state of a sign-in that leads elsewhere now", other.Connection.GetState(), pb.ConnectionState_CONNECTION_STATE_DRAFT)
	Equal(t, "the sign-in whose place it is to take", other.Connection.GetReplacesConnectionId(), tried.Connection.GetId())
	if other.Connection.GetTriedAt() != nil {
		t.Error("nobody tried the server a sign-in leads to now, and it says somebody did")
	}
	turned := proto.CloneOf(changed)
	turned.Connection.Id, turned.ExpectedVersion = other.Connection.GetId(), other.Connection.GetVersion()
	turned.Connection.State = pb.ConnectionState_CONNECTION_STATE_ON
	Refused(w, s.gamma.Admin().SetSignInConnection, turned, connect.CodeFailedPrecondition, refusal.ConnectionNotTried)

	for _, address := range []string{s.own, s.work, s.address} {
		phone.CannotBegin(other.Account(address), pb.ProofUse_PROOF_USE_SIGN_IN, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	}
	buttons := connectionButtons(phone, &pb.FindWaysRequest{TenantId: s.gamma.ID})
	if len(buttons) != 1 || buttons[0].GetConnectionId() != tried.Connection.GetId() {
		t.Errorf("Gamma has one sign-in that was tried, and its buttons are %s", inWords(buttons))
	}
	phone.SignIn(tried.Account(s.address))

	// A try that began before the draft was changed again proves nothing about what the draft is now.
	begun := s.his.Begin(other.Account(s.address), pb.ProofUse_PROOF_USE_SESSION)
	again := proto.CloneOf(changed)
	again.Connection.Id, again.ExpectedVersion = other.Connection.GetId(), other.Connection.GetVersion()
	again.Connection.MakesAccounts = true
	other.Connection = Do(w, s.gamma.Admin().SetSignInConnection, again).GetConnection()
	connectionRefused(begun, connect.CodeAborted, refusal.ConnectionChanged)
	Equal(t, "the state of a draft that changed under its try", other.Connection.GetState(), pb.ConnectionState_CONNECTION_STATE_DRAFT)

	// Tried as itself it takes the place, and speaks for no more people than the one before did. The provider is another
	// from that moment on, and whom the one before named in the same moment would count as somebody the new one named.
	w.Pass(time.Second)
	other.tries(s.gamma.Admin())
	Equal(t, "the id of the sign-in that is on", other.Connection.GetId(), tried.Connection.GetId())
	for _, address := range []string{s.own, s.work} {
		s.mallory.Device("Tablet").CannotSignIn(connect.CodePermissionDenied, refusal.ConnectionOtherDomain, other.Account(address))
	}
	s.asBefore(had)
}

// attackedByWhoeverTries names other people for the try: strangers to the company, whom it cannot name, and Alice as
// its guest, whose try must name her and none of the addresses its server would like to have.
func attackedByWhoeverTries(t *testing.T) {
	s := newAttackedOwner(t, "gamma.example")
	w := s.w
	const session = pb.ProofUse_PROOF_USE_SESSION
	evan := w.Person("evan@example.net", "evan@gamma.example")
	desk := evan.SignUp()
	desk.Accept(s.gamma.Admin().Invite("evan@gamma.example"), evan.Code("evan@gamma.example"))
	s.laptop.Renew()
	s.laptop.Accept(s.gamma.Admin().Invite(s.own, attackedAsGuest), s.alice.Code(s.own))
	w.Pass(time.Minute)
	had := attackedHolds(s.laptop)

	idp := s.gamma.signIn(false)
	saving := connectionSaving(idp, connectionDomain(s.gamma.Admin(), "gamma.example"))
	naming := func(userID string) *pb.SetSignInConnectionRequest {
		named := proto.CloneOf(saving)
		named.Connection.TrierUserId = userID
		if idp.Connection != nil {
			named.Connection.Id, named.ExpectedVersion = idp.Connection.GetId(), idp.Connection.GetVersion()
		}
		return named
	}
	refused := attackedAlike(w, "naming somebody for a try", s.gamma.Admin().SetSignInConnection,
		naming(s.acme.Founder.Person.ID), naming(identity.NewID()))
	Equal(t, "why a stranger cannot be named for a try", refused.Reason, refusal.ConnectionTrierInvalid)

	idp.Connection = Do(w, s.gamma.Admin().SetSignInConnection, naming(s.alice.ID)).GetConnection()
	desk.Renew()
	desk.CannotBegin(idp.Account("evan@gamma.example"), session, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	s.laptop.CannotBegin(idp.Account(s.own), pb.ProofUse_PROOF_USE_SIGN_IN, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	for _, address := range []string{s.own, s.work} {
		connectionRefused(s.laptop.Begin(idp.Account(address), session), connect.CodePermissionDenied, refusal.ConnectionOtherDomain)
	}
	for _, address := range []string{s.address, "evan@gamma.example"} {
		connectionRefused(s.laptop.Begin(idp.Account(address), session), connect.CodeFailedPrecondition, refusal.ConnectionNotTheirAddress)
	}
	s.staysADraft(idp)
	s.asBefore(had)

	// Whoever is named must still be at the company when they try, and then their own address turns it on.
	idp.Connection = Do(w, s.gamma.Admin().SetSignInConnection, naming(evan.ID)).GetConnection()
	s.laptop.CannotBegin(idp.Account(s.own), session, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	admin := s.gamma.Admin()
	Do(w, admin.SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: s.gamma.ID, UserId: evan.ID})
	desk.Renew()
	desk.CannotBegin(idp.Account("evan@gamma.example"), session, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	Do(w, admin.RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: s.gamma.ID, UserId: evan.ID})
	desk.Prove(idp.Account("evan@gamma.example"))
	Equal(t, "the state of a sign-in that whoever was named came in by", connectionListed(s.gamma.Admin())[0].GetState(),
		pb.ConnectionState_CONNECTION_STATE_ON)
	s.asBefore(had)
}

// TestAGivenOrBorrowedPhoneIsUsedForMore starts from an attached phone and tries to get further than the account it is
// attached to.
func TestAGivenOrBorrowedPhoneIsUsedForMore(t *testing.T) {
	t.Parallel()
	for _, from := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"a phone", func(t *testing.T) { attackedFromAFind(t, attackedNumber) }},
		{"a mailbox", func(t *testing.T) { attackedFromAFind(t, "evan@example.org") }},
		{"an admin's phone", attackedFromAnAdminsPhone},
		{"a phone that opens several accounts", attackedPicksAnother},
		{"what his company reads of a phone", attackedReadsOfAPhone},
		{"a number that is somebody else's by now", attackedAfterNinetyDays},
	} {
		t.Run(from.what, func(t *testing.T) {
			t.Parallel()
			from.attacks(t)
		})
	}
}

// attackedLent is somebody with an account that Acme made and with one of their own, and whoever has the phone or the
// mailbox that is attached to the first.
type attackedLent struct {
	w          *World
	acme, beta *Company
	// evan is the account that Acme made, and name what is attached to it.
	evan     *attachedAccount
	name     string
	attached *pb.Identifier
	// own is the account he made himself, which is at Beta. Nothing at Acme says that there is one.
	own  *Person
	home *Device
	// mallory reads what comes to name. thief is signed in with that and nothing else.
	mallory *Person
	thief   *Device
}

// newAttackedLent has Evan attach a number or an address to the account Acme made him, and Mallory sign in with it.
func newAttackedLent(t testing.TB, name string) *attackedLent {
	t.Helper()
	const own = "evan@example.com"
	w := New(t, append(attackedMayMakeAccounts(), Set("ways.merge_accounts", true))...)
	s := &attackedLent{w: w, name: name}
	s.acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	s.beta = w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	s.acme.Admin().SetRule(attachedKinds(true, true))

	s.own = w.Person(own)
	s.home = s.own.SignUp()
	w.Pass(time.Minute)
	s.home.Accept(s.beta.Admin().Invite(own), s.own.Code(own))
	s.evan = attachedMade(s.acme, "evan")
	s.evan.NowReads(name)
	s.attached = s.evan.attaches(name)
	w.Pass(time.Minute)

	s.mallory = w.Person(name)
	s.thief = s.mallory.Device("Found phone")
	s.thief.SignIn(s.mallory.Code(name))
	w.Pass(time.Minute)
	return s
}

// unknown are the words that whoever has the phone must not learn: anything of the account that is Evan's own.
func (s *attackedLent) unknown() []string {
	return []string{s.own.ID, s.own.Names[0], s.beta.Name, s.beta.ID}
}

// noWay is unknown, and what is attached: a refusal that asks for a way of the account must not offer that, as it is
// none.
func (s *attackedLent) noWay() []string { return append(s.unknown(), s.attached.GetId()) }

// attackedFromAFind has Mallory go as far as an attached phone or mailbox gets her: into the account at Acme. Every call
// that would take her further is refused, and Evan sees a session that is not his.
func attackedFromAFind(t *testing.T, name string) {
	s := newAttackedLent(t, name)
	w, thief := s.w, s.thief
	s.evan.provesWork()
	had, hadOwn, told := attackedHolds(s.evan.desk), attackedHolds(s.home), len(w.Post.To(s.evan.work))

	Equal(t, "the account that it opens", s.mallory.ID, s.evan.ID)
	Equal(t, "what the session opens", thief.Session.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	Equal(t, "the companies it lists", doorsIDs(thief.Session.GetTenants()), []string{s.acme.ID})
	attackedLearns(w, "a sign-in with what is attached", inWords(thief.Session.GetUser()), s.unknown()...)
	thief.CannotEnter(s.beta, refusal.TenantNotMember)
	if w.Product.WouldServe(thief.Access, "") {
		t.Error("a service of the product takes a token for no company for the account's own space")
	}

	attackedCannotChange(thief, s.attached.GetId(), connect.CodeUnauthenticated, refusal.TokenPurpose)
	attackedOwnSpaceFrom(thief.Enter(s.acme), s.attached.GetId(), s.noWay()...)
	attackedTakesItAlong(s)
	attackedAddsAnother(s)
	attackedForgetsAPassword(s)

	tablet := s.mallory.Device("Tablet")
	thief.Renew()
	attackedLetsIn(thief, tablet)
	Equal(t, "the companies of a device that such a session let in", doorsIDs(doorsCompanies(tablet)), []string{s.acme.ID})
	attackedOwnSpaceFrom(tablet.Enter(s.acme), s.attached.GetId(), s.noWay()...)

	Equal(t, "what the account at Acme has", attackedHolds(s.evan.desk), had)
	Equal(t, "what the account of his own has", attackedHolds(s.home), hadOwn)
	Equal(t, "how many letters Evan had of changes", len(w.Post.To(s.evan.work))-told, 0)
	s.evan.Device("Laptop").SignIn(s.evan.password)
	attackedIsSeen(s)
}

// attackedTakesItAlong makes the calls by which an account goes to another company, or leaves its own.
func attackedTakesItAlong(s *attackedLent) {
	w, inside := s.w, s.thief.Enter(s.acme)
	w.T.Helper()
	invited := s.beta.Admin().Invite("mallory@example.net")
	attackedNeedsMore(w, inside.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}, s.noWay()...)
	attackedNeedsMore(w, inside.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: s.beta.ID}, s.noWay()...)
	attackedNeedsMore(w, inside.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: invited.Token}, s.noWay()...)
	attackedNeedsMore(w, inside.CreateTenant, &pb.CreateTenantRequest{Name: "Mallory's"}, s.noWay()...)
	attackedNeedsMore(w, inside.SetMembershipAddress, &pb.SetMembershipAddressRequest{
		TenantId: s.acme.ID, IdentifierId: s.attached.GetId(),
	}, s.noWay()...)
	attackedNeedsMore(w, inside.UpdateIdentifier, &pb.UpdateIdentifierRequest{
		IdentifierId: s.attached.GetId(), AskRelease: proto.Bool(true),
	}, s.noWay()...)

	// Nor does it come along with an account of hers. It is nobody's way in, so there is no account to merge.
	hers := w.Person("mallory@example.net").SignUp()
	w.Pass(time.Minute)
	Refused(w, hers.MergeAccounts, &pb.MergeAccountsRequest{ProofId: hers.Shown(s.mallory.Code(s.name))},
		connect.CodeFailedPrecondition, refusal.MergeNobodyHasIt)
	w.Pass(time.Minute)
}

// attackedAddsAnother has Mallory attach a number of hers, so that she keeps the account when the phone goes back. What
// is attached does not count for that, also when it was proved this very moment.
func attackedAddsAnother(s *attackedLent) {
	const hers = "+15550109876"
	w := s.w
	w.T.Helper()
	s.mallory.NowReads(hers)
	s.thief.Renew() // The token of the session on the found phone has run out by now.
	adding := attachedAdds(s.thief, s.mallory.Code(hers))
	Asks(w.T, attackedNeedsMore(w, s.thief.Enter(s.acme).AddIdentifier, adding, s.noWay()...).Steps(), pb.Way_WAY_PASSWORD)
	s.thief.Prove(s.mallory.Code(s.name))
	Asks(w.T, attackedNeedsMore(w, s.thief.Enter(s.acme).AddIdentifier, adding, s.noWay()...).Steps(), pb.Way_WAY_PASSWORD)
	w.Pass(time.Minute)
}

// attackedForgetsAPassword asks for a new password by what is attached. The answer is the one that everybody gets, and
// no link comes, neither as a letter nor as a text.
func attackedForgetsAPassword(s *attackedLent) {
	w := s.w
	w.T.Helper()
	came := func() int { return len(w.Texts.To(s.name)) + len(w.Post.To(s.name)) }
	before := came()
	stranger := s.mallory.Device("Library")
	Do(w, stranger.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: s.name})
	Equal(w.T, "how many links came by asking for a new password", came()-before, 0)
}

// attackedIsSeen has Evan find the session that he did not open, and end it.
func attackedIsSeen(s *attackedLent) {
	w := s.w
	w.T.Helper()
	var found []string
	for _, session := range Do(w, s.evan.desk.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions() {
		if session.GetIpAddress() == s.thief.Network {
			found = append(found, session.GetSessionId())
		}
	}
	if len(found) != 1 {
		w.T.Fatalf("Evan's list must have the session that somebody else opened once, and has it %d times", len(found))
	}
	Do(w, s.evan.desk.RevokeSession, &pb.RevokeSessionRequest{SessionId: found[0]})
	s.thief.Over("signed_out_elsewhere")
}

// attackedFromAnAdminsPhone is about an account that is an admin at Acme. What an admin does to people asks for more
// than a phone that somebody may have found.
func attackedFromAnAdminsPhone(t *testing.T) {
	s := newAttackedLent(t, attackedNumber)
	w, acme := s.w, s.acme
	doorsGivesRole(acme.Admin(), s.evan.Person, identity.RoleAdmin, identity.DutyPeople)
	carol := doorsColleague(acme, "carol@example.com", "carol@acme.example")
	roles := doorsRoles(acme.Admin())

	s.thief.Renew()
	inside := s.thief.Enter(acme)
	Equal(t, "the role that the phone opens", inside.Claims().TenantRole, identity.RoleAdmin)
	attackedNeedsMore(w, inside.SetTenantMemberRole, &pb.SetTenantMemberRoleRequest{
		TenantId: acme.ID, UserId: carol.Person.ID, Role: identity.RoleGuest,
	}, s.unknown()...)
	attackedNeedsMore(w, inside.ResetManagedAccount, &pb.ResetManagedAccountRequest{
		TenantId: acme.ID, UserId: carol.Person.ID, DeliveryAddress: "mallory@example.net",
	}, s.unknown()...)
	attackedNeedsMore(w, inside.TakeBackAddress, &pb.TakeBackAddressRequest{
		TenantId: acme.ID, Address: "carol@acme.example", ClientRequestId: "take-back-1",
	}, s.unknown()...)
	attackedNeedsMore(w, inside.ReleaseAccount, &pb.ReleaseAccountRequest{
		TenantId: acme.ID, UserId: carol.Person.ID, IdentifierId: identity.NewID(),
	}, s.unknown()...)
	attackedNeedsMore(w, inside.RemoveAttachedLogin, &pb.RemoveAttachedLoginRequest{
		TenantId: acme.ID, UserId: carol.Person.ID, AttachedLoginId: identity.NewID(),
	}, s.unknown()...)

	Equal(t, "the roles at Acme", doorsRoles(acme.Admin()), roles)
	carol.Works()
	carol.Enter(acme)
}

// attackedPicksAnother is about a number that opens three accounts. Nobody hears of them before they have the code, and
// whoever has it hears their names, and picks one of those and no other.
func attackedPicksAnother(t *testing.T) {
	const nobodys = "+15550194821"
	const signIn = pb.ProofUse_PROOF_USE_SIGN_IN
	s := newAttackedLent(t, attackedNumber)
	w := s.w
	attachedOwnNumber(s.home, attackedNumber)
	s.beta.Admin().SetRule(attachedKinds(true, false))
	there := attachedMade(s.beta, "evan")
	there.NowReads(attackedNumber)
	there.attaches(attackedNumber)
	alice := w.Person("alice@example.com")
	alice.SignUp()
	w.Pass(time.Minute)

	phone := s.mallory.Device("Browser")
	asked, nobody := phone.Begin(s.mallory.Code(attackedNumber), signIn), phone.Begin(w.Person(nobodys).Code(nobodys), signIn)
	Same(t, "a code to a number that opens three accounts, and to one that opens none",
		attachedAsked(asked, attackedNumber), attachedAsked(nobody, nobodys))
	picks := func(p *Proof, id string) *pb.FinishProofRequest {
		return &pb.FinishProofRequest{ProofId: p.Asked.GetProofId(), PickUserId: id}
	}
	for whose, id := range map[string]string{
		"Evan's own": s.own.ID, "the one Acme made": s.evan.ID, "the one Beta made": there.ID, "Alice's": alice.ID,
	} {
		early := attackedAlike(w, "picking "+whose+" before the code", phone.FinishProof, picks(asked, id), picks(nobody, identity.NewID()))
		Equal(t, "why an account is not picked before the code", early.Reason, refusal.ProofRequestInvalid)
	}
	wrong := attackedAlike(w, "a wrong code to a number that opens three accounts", phone.FinishProof,
		attachedWrong(asked, attackedNumber), attachedWrong(nobody, nobodys))
	Equal(t, "why a wrong code is refused", wrong.Reason, refusal.CodeWrong)

	answer := asked.Finish()
	var ids []string
	for _, account := range answer.GetPick().GetAccounts() {
		ids = append(ids, account.GetUserId())
	}
	Equal(t, "the accounts to pick from", ids, []string{s.own.ID, s.evan.ID, there.ID})
	attackedLearns(w, "the choice between them", inWords(answer), "@", attackedNumber[1:])

	Do(w, w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{
		ProjectId: w.Product.ID, TenantId: s.beta.ID, Reason: "Nobody answers there",
	})
	for whose, id := range map[string]string{"Alice's": alice.ID, "one of a company that is suspended by now": there.ID} {
		other := attackedAlike(w, "picking "+whose, phone.FinishProof, picks(asked, id), picks(asked, identity.NewID()))
		Equal(t, "why it is not opened", other.Reason, refusal.ProofAccountNotListed)
	}
	w.Pass(answer.GetPick().GetUseBefore().AsTime().Sub(w.Clock.Now()))
	Refused(w, phone.FinishProof, picks(asked, s.evan.ID), connect.CodeUnauthenticated, refusal.ProofExpired)
}

// attackedReadsOfAPhone has Acme's owner read whatever there is of Evan, and use what an admin may do with what is
// attached, to learn of an account that is his own. There the same number and the same address sign in.
func attackedReadsOfAPhone(t *testing.T) {
	const outside = "evan@example.org"
	s := newAttackedLent(t, attackedNumber)
	w, acme := s.w, s.acme
	s.evan.NowReads(outside)
	s.evan.attaches(outside)
	number := attachedOwnNumber(s.home, attackedNumber)
	s.own.NowReads(outside)
	w.Pass(time.Minute)
	s.home.Recently()
	s.home.Add(s.own.Code(outside))
	hadOwn := attackedHolds(s.home)

	var shown []string
	for _, attached := range acme.Admin().Sees(s.evan.work).GetAttached() {
		shown = append(shown, attached.GetShown())
	}
	Equal(t, "what Acme reads of the phone and of the address", shown, []string{
		identity.Hidden(identity.KindPhone, attackedNumber), identity.Hidden(identity.KindEmail, outside),
	})
	unknown := []string{s.own.ID, s.own.Names[0], attackedNumber[2:], outside, s.beta.Name, s.beta.ID, number.GetId()}
	attackedNeverReads(acme, unknown...)

	// An id of his own account's is one of nobody's to Acme, and so is the account.
	bob := acme.Admin()
	for what, id := range map[string]string{"the number of his own account": number.GetId(), "one that nobody has": identity.NewID()} {
		_, refused := Try(w, bob.RemoveAttachedLogin, &pb.RemoveAttachedLoginRequest{
			TenantId: acme.ID, UserId: s.evan.ID, AttachedLoginId: id,
		})
		if refused != nil {
			t.Errorf("taking off %s is refused with %v (%s), and what is not there is off already", what, refused.Code, refused.Reason)
		}
	}
	none := attackedAlike(w, "taking the number off an account of his own", bob.RemoveAttachedLogin,
		&pb.RemoveAttachedLoginRequest{TenantId: acme.ID, UserId: s.own.ID, AttachedLoginId: number.GetId()},
		&pb.RemoveAttachedLoginRequest{TenantId: acme.ID, UserId: identity.NewID(), AttachedLoginId: number.GetId()})
	Equal(t, "why it is refused", none.Reason, refusal.AttachedAccountUnknown)

	Do(w, bob.ResetManagedAccount, &pb.ResetManagedAccountRequest{
		TenantId: acme.ID, UserId: s.evan.ID, DeliveryAddress: "bob@acme.example",
	})
	s.thief.Over("account_reset")
	Equal(t, "what the account of his own has", attackedHolds(s.home), hadOwn)
	w.Pass(time.Minute)
	Equal(t, "what the number opens once Acme reset its account", s.own.Device("Phone").SignIn(s.own.Code(attackedNumber)).GetOpens(),
		pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	attackedNeverReads(acme, unknown...)
}

// attackedAfterNinetyDays has a number go to Nora, as numbers do when nobody pays for them. For ninety days it stands for
// Evan. After that it opens nothing of his, a session that it opened is over, and it is hers.
func attackedAfterNinetyDays(t *testing.T) {
	s := newAttackedLent(t, attackedNumber)
	w, acme := s.w, s.acme
	nora := attachedMade(acme, "nora")
	nora.NowReads(attackedNumber)

	doorsUsedFor(85*Day, acme.Founder, s.evan.desk, s.thief, nora.desk)
	s.thief.Enter(acme)
	nora.provesWork()
	Refused(w, nora.desk.AddIdentifier, attachedAdds(nora.desk, nora.Code(attackedNumber)),
		connect.CodeAlreadyExists, refusal.AttachedElsewhere)

	doorsUsedFor(5*Day, acme.Founder, s.evan.desk, nora.desk)
	s.thief.Over("attached_removed")
	s.evan.provesWork()
	if left := s.evan.desk.Has(attackedNumber); left != nil {
		t.Errorf("a number that nobody used for ninety days is still attached: %s", inWords(left))
	}
	Equal(t, "how much Acme sees attached to Evan's address", len(acme.Admin().Sees(s.evan.work).GetAttached()), 0)
	Equal(t, "whose number Acme's list says is gone",
		acme.Admin().Audited("attached_removed", s.evan.Person, nil).GetTargetUserId(), s.evan.ID)

	private := w.Person(attackedNumber)
	private.SignUp()
	if private.ID == s.evan.ID {
		t.Error("a number that somebody else has by now opened Evan's account")
	}
	nora.attaches(attackedNumber)
	w.Pass(time.Minute)
	_, ids := attachedChoice(nora.Device("Phone"), attackedNumber)
	Equal(t, "the accounts that the number opens by now", ids, []string{private.ID, nora.ID})
	s.evan.Device("Laptop").SignIn(s.evan.password)
}

// TestSomebodyLoosensACompanysRule makes a company's door wider, or closes it on its owners.
func TestSomebodyLoosensACompanysRule(t *testing.T) {
	t.Parallel()
	for _, loosened := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"by whoever may not", attackedByWhoeverMayNot},
		{"to come in past it himself", attackedNamesHimself},
		{"by an owner of before", attackedByAnOwnerOfBefore},
		{"with a rule of before", attackedWithARuleOfBefore},
		{"to keep everybody else out", attackedShutsTheRestOut},
		{"while it is made narrower", attackedAtTheSameMoment},
		{"further than the product goes", attackedPastTheProduct},
		{"where only the staff may", attackedWhereItIsFixed},
	} {
		t.Run(loosened.what, func(t *testing.T) {
			t.Parallel()
			loosened.attacks(t)
		})
	}
}

// attackedDoor is Acme, whose members come in with a passkey and by nothing less. Bob founded it, and is the one who may
// come in past its rule. Mallory belongs to it by an address of his own.
type attackedDoor struct {
	w            *World
	acme         *Company
	bob, mallory *Person
	alice, his   *Device
}

// attackedHisAddress is the one Mallory belongs to Acme by.
const attackedHisAddress = "mallory@example.net"

// newAttackedDoor makes Acme and its rule, and Mallory a member.
func newAttackedDoor(t testing.TB, options ...Option) *attackedDoor {
	t.Helper()
	w := New(t, options...)
	s := &attackedDoor{w: w, bob: w.Person("bob@acme.example"), mallory: w.Person(attackedHisAddress)}
	s.acme = w.Company("Acme", s.bob, "acme.example")
	s.alice = doorsColleague(s.acme, "alice@example.com", "alice@acme.example")
	s.alice.MakePasskey("Laptop")
	s.his = s.mallory.SignUp()
	s.his.MakePasskey("Laptop")
	doorsJoins(s.acme.Admin(), s.his, attackedHisAddress)
	s.acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSKEY)), connectionPast(s.bob))
	return s
}

// attackedWider lets a code by mail open the door too, which is all that whoever reads somebody's mail needs.
func attackedWider(r *pb.TenantRule) { Members(Ways(pb.Way_WAY_PASSKEY, pb.Way_WAY_EMAIL_CODE))(r) }

// governs makes Mallory an admin with these duties and brings him in, with a proof new enough for any change.
func (s *attackedDoor) governs(duties ...string) *Visit {
	s.w.T.Helper()
	doorsGivesRole(s.acme.Admin(), s.mallory, identity.RoleAdmin, duties...)
	return doorsAt(s.his, s.acme)
}

// says is Acme's rule, and how often anybody was told or could read that one was saved or tried.
func (s *attackedDoor) says() []string {
	s.w.T.Helper()
	admin := s.acme.Admin()
	return []string{
		inWords(admin.rule()),
		strconv.Itoa(len(doorsLetters(s.w, "", "rule_changed"))) + " letters about a rule that changed",
		strconv.Itoa(len(s.w.Events.Heard("rule.changed"))) + " changes that the product heard of",
		strconv.Itoa(len(doorsAudit(admin, "rule_changed"))) + " lines about a change",
		strconv.Itoa(len(doorsAudit(admin, "rule_tried"))) + " lines about a try",
	}
}

// attackedByWhoeverMayNot has Mallory widen the door as everything he could be at Acme that may not.
func attackedByWhoeverMayNot(t *testing.T) {
	s := newAttackedDoor(t)
	w, acme := s.w, s.acme
	const denied = connect.CodePermissionDenied
	had := s.says()
	sent := acme.Admin().changing(acme.Admin().rule(), []Change{attackedWider})

	// The duty people lets an admin invite and remove everybody, and says nothing about the door.
	for _, as := range []struct {
		role   string
		duties []string
		reason refusal.Reason
	}{
		{identity.RoleGuest, nil, refusal.CallerTenantRole},
		{identity.RoleMember, nil, refusal.CallerTenantRole},
		{identity.RoleAdmin, []string{identity.DutyPeople, identity.DutyDomains, identity.DutyNonHuman}, refusal.CallerTenantDuty},
	} {
		doorsGivesRole(acme.Admin(), s.mallory, as.role, as.duties...)
		Refused(w, doorsAt(s.his, acme).SetTenantRule, sent, denied, as.reason)
	}

	// With the duty he needs a new proof all the same: whoever finds his browser open an hour later has none.
	doorsGivesRole(acme.Admin(), s.mallory, identity.RoleAdmin, identity.DutySecurity)
	w.Pass(time.Hour)
	s.his.Renew()
	Asks(t, s.his.Enter(acme).CannotSetRule(refusal.MoreProofNeeded, attackedWider).Steps(), pb.Way_WAY_PASSKEY)

	// The product's staff who only read change no company, and neither does the owner of another one.
	reading := proto.CloneOf(sent)
	reading.Reason = "Acme asked for it on the phone"
	Refused(w, w.Product.Staff(identity.RoleMember).SetTenantRule, reading, denied, refusal.CallerOtherTenant)
	gamma := w.Company("Gamma", w.Person("eve@gamma.example"))
	Refused(w, gamma.Admin().SetTenantRule, sent, denied, refusal.CallerOtherTenant)

	// An owner may change it, and not to one that keeps them out themself: no proof of Mallory's would do.
	connectionOwner(acme, s.mallory)
	owns := doorsAt(s.his, acme)
	for _, shut := range []Change{Members(doorsOwnAddresses), Members(From("203.0.113.0/24"))} {
		refused := owns.CannotSetRule(refusal.RuleCallerShutOut, attackedWider, shut)
		Equal(t, "the steps that would let him save a rule he can never pass", len(refused.Steps()), 0)
	}

	Equal(t, "what Acme's rule says, and who heard of a change, after all he tried", s.says(), had)
	phone := s.mallory.Device("Phone")
	phone.SignIn(s.mallory.Code(attackedHisAddress))
	Asks(t, phone.CannotEnter(acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PASSKEY)
}

// attackedNamesHimself has an admin who may change the rule put himself among those who come in past it. Only an owner
// says who they are, and only the product's staff say what admins may change.
func attackedNamesHimself(t *testing.T) {
	s := newAttackedDoor(t)
	w, acme := s.w, s.acme
	const denied = connect.CodePermissionDenied
	inside := s.governs(identity.DutySecurity)
	had, before := s.says(), inside.rule()
	for _, named := range [][]*Person{{s.bob, s.mallory}, {s.mallory}, {}} {
		sent := inside.changing(before, []Change{connectionPast(named...)})
		Refused(w, inside.SetTenantRule, sent, denied, refusal.FieldNotCallers)
	}
	opening := inside.changing(before, nil)
	opening.SetAdminsMayChange = true
	Refused(w, inside.SetTenantRule, opening, denied, refusal.FieldNotCallers)
	Equal(t, "what Acme's rule says after he named himself", s.says(), had)

	// He hides his name in a change that is his to make. The change is saved, and the list stays as it was.
	hidden := inside.changing(before, []Change{Members(AskedAgainAfter(12 * time.Hour))})
	hidden.BreakGlassUserIds = []string{s.bob.ID, s.mallory.ID}
	hidden.Rule.BreakGlassUserIds = hidden.BreakGlassUserIds
	saved := Do(w, inside.SetTenantRule, hidden)
	Equal(t, "that a change of his own is saved", saved.GetSaved(), true)
	for whose, rule := range map[string]*pb.TenantRule{"in his answer": saved.GetRule(), "as Bob reads it": acme.Admin().rule()} {
		Equal(t, "who may come in past the rule, "+whose, rule.GetBreakGlassUserIds(), []string{s.bob.ID})
		Equal(t, "how old a sign-in may be, "+whose, rule.GetMembers().GetAgainAfterSeconds(), int64(12*time.Hour/time.Second))
	}

	// So there is no way past the rule for him, and Acme reads that he tried.
	Refused(w, s.his.RefreshToken, connectionPassing(s.his, acme), denied, refusal.EntryPastRule)
	acme.Admin().Audited("refused", s.mallory, nil)
	Equal(t, "letters that somebody came in past the rule", connectionTold(s.bob, "break_glass_used"), 0)
}

// attackedByAnOwnerOfBefore has Mallory be an owner whom the rule names. He comes in past it, and is lowered while he is
// inside.
func attackedByAnOwnerOfBefore(t *testing.T) {
	s := newAttackedDoor(t)
	w, acme := s.w, s.acme
	const denied = connect.CodePermissionDenied
	connectionOwner(acme, s.mallory)
	acme.Admin().SetRule(connectionPast(s.bob, s.mallory))
	saving := connectionSaving(acme.signIn(false), connectionDomain(acme.Admin(), "acme.example"))
	owns := doorsAt(s.his, acme)
	past := connectionPastRule(s.his, acme)

	// Such a token repairs the rule and the sign-in, and serves an owner for nothing else, his own account included.
	id := acme.ID
	Refused(w, past.SetTenantMemberRole, &pb.SetTenantMemberRoleRequest{TenantId: id, UserId: s.bob.ID, Role: identity.RoleMember},
		denied, refusal.CallerByGlass)
	Refused(w, past.TransferTenantOwnership, &pb.TransferTenantOwnershipRequest{TenantId: id, UserId: s.alice.Person.ID},
		denied, refusal.CallerByGlass)
	Refused(w, past.CreateDomain, &pb.CreateDomainRequest{TenantId: id, Domain: "mallory.example", VerificationMethod: byRecord},
		denied, refusal.CallerByGlass)
	Refused(w, past.RotateDirectoryToken, &pb.RotateDirectoryTokenRequest{TenantId: id}, denied, refusal.CallerByGlass)
	Refused(w, past.EndTenantVisits, &pb.EndTenantVisitsRequest{TenantId: id}, denied, refusal.CallerByGlass)
	Refused(w, past.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: id}, denied, refusal.CallerByGlass)
	Refused(w, past.ListTenantAuditEvents, &pb.ListTenantAuditEventsRequest{TenantId: id}, denied, refusal.CallerByGlass)
	Refused(w, past.ListIdentifiers, &pb.ListIdentifiersRequest{}, denied, refusal.CallerByGlass)

	// The host's staff make him an admin again, as Bob asked. The list of those who may come in past the rule loses him.
	lowered := Do(w, w.Staffed().AdminAddTenantAdmin, &pb.AdminAddTenantAdminRequest{
		ProjectId: w.Product.ID, TenantId: id, UserId: s.mallory.ID, Role: identity.RoleAdmin, Reason: "The founder asked for it",
	}).GetMembership()
	Equal(t, "what Mallory is once he is lowered", lowered.GetRole(), identity.RoleAdmin)
	before := acme.Admin().rule()
	Equal(t, "who may come in past the rule then", before.GetBreakGlassUserIds(), []string{s.bob.ID})

	// Neither token he has makes him an owner any longer: the one past the rule opens nothing, and by the other he is an
	// admin from that moment.
	attackedOpensNoMore(w, past.GetTenantRule, &pb.GetTenantRuleRequest{TenantId: id})
	attackedOpensNoMore(w, past.SetTenantRule, past.changing(before, []Change{attackedWider}))
	attackedOpensNoMore(w, past.ListSignInConnections, &pb.ListSignInConnectionsRequest{TenantId: id})
	attackedOpensNoMore(w, past.SetSignInConnection, saving)
	named := owns.changing(before, []Change{connectionPast(s.bob, s.mallory)})
	Refused(w, owns.SetTenantRule, named, denied, refusal.FieldNotCallers)
	Refused(w, owns.SetSignInConnection, saving, denied, refusal.CallerTenantRole)
	Refused(w, s.his.RefreshToken, connectionPassing(s.his, acme), denied, refusal.EntryPastRule)
	Refused(w, doorsAt(s.his, acme).SetTenantRule, named, denied, refusal.FieldNotCallers)

	Equal(t, "Acme's rule after all he tried", acme.Admin().rule(), before)
	Equal(t, "the sign-ins of Acme's own", len(connectionListed(acme.Admin())), 0)
}

// attackedOpensNoMore makes a call that somebody could make before and must be refused now, for whichever reason.
func attackedOpensNoMore[Req, Res any](w *World, call Call[Req, Res], req *Req) {
	w.T.Helper()
	if _, refused := Try(w, call, req); refused == nil {
		w.T.Errorf("%T is answered to somebody who may do it no more", req)
	}
}

// attackedWithARuleOfBefore has Mallory record what he sent when the door was wide, and send it again once Bob made it
// narrow.
func attackedWithARuleOfBefore(t *testing.T) {
	s := newAttackedDoor(t)
	w, acme := s.w, s.acme
	inside := s.governs(identity.DutySecurity)
	sent := inside.changing(inside.rule(), []Change{attackedWider})
	Equal(t, "that his rule is saved the first time", Do(w, inside.SetTenantRule, sent).GetSaved(), true)
	acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSKEY)))

	had := s.says()
	for _, version := range []int64{sent.GetExpectedVersion(), 0, acme.Admin().rule().GetVersion() + 1} {
		for _, onlyTried := range []bool{false, true} {
			again := proto.CloneOf(sent)
			again.ExpectedVersion, again.TryOnly = version, onlyTried
			Refused(w, inside.SetTenantRule, again, connect.CodeAborted, refusal.RuleStale)
		}
	}
	Equal(t, "what Acme's rule says after he sent the older one again", s.says(), had)
}

// attackedShutsTheRestOut has Mallory save a rule that he alone passes. It is his to save, as he passes it himself. So
// he is told whom it keeps out, everybody it concerns hears who did it, and an owner whom the rule names undoes it.
func attackedShutsTheRestOut(t *testing.T) {
	s := newAttackedDoor(t)
	w, acme := s.w, s.acme
	s.governs(identity.DutySecurity)
	app := s.his.MakeAuthenticator()
	w.Pass(codeEvery)
	s.his.Renew()
	s.his.Prove(s.mallory.Code(attackedHisAddress))
	s.his.Prove(app)
	inside, before := doorsAt(s.his, acme), acme.Admin().rule()
	his := Members(Ways(pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_AUTHENTICATOR), TwoSteps)

	asking := inside.changing(before, []Change{his})
	asking.UnlessShutOut = true
	answered := Do(w, inside.SetTenantRule, asking)
	Equal(t, "that a rule which keeps somebody out is not saved", answered.GetSaved(), false)
	Equal(t, "how many it would keep out", answered.GetMembersWithoutAWay(), int32(2))
	Equal(t, "Acme's rule after it", acme.Admin().rule(), before)
	acme.Admin().Audited("rule_tried", s.mallory, nil)
	Equal(t, "letters about a rule that was not saved", connectionToldThat(s.bob, "rule_changed", attackedHisAddress), 0)

	inside.SetRule(his)
	for _, told := range []struct {
		who          *Person
		changed, out int
	}{{s.bob, 1, 1}, {s.mallory, 1, 0}, {s.alice.Person, 0, 1}} {
		whose := " letters to " + told.who.Names[0]
		Equal(t, "rule_changed"+whose, connectionToldThat(told.who, "rule_changed", attackedHisAddress), told.changed)
		Equal(t, "door_closed"+whose, connectionTold(told.who, "door_closed"), told.out)
	}

	acme.Founder.Renew()
	acme.Founder.CannotEnter(acme, refusal.EntryMoreProof)
	s.alice.Renew()
	s.alice.CannotEnter(acme, refusal.EntryMoreProof)
	acme.Founder.Recently()
	connectionPastRule(acme.Founder, acme).SetRule(func(r *pb.TenantRule) { r.Members = before.GetMembers() })
	doorsAt(s.alice, acme)
	Equal(t, "lines about what Mallory saved", len(doorsOf(s.mallory, doorsAudit(acme.Admin(), "rule_changed"))), 1)
}

// attackedAtTheSameMoment has Mallory widen the door at the moment Bob makes it narrower, from the same version. One of
// them is saved as it was sent, and never a mix of the two.
func attackedAtTheSameMoment(t *testing.T) {
	s := newAttackedDoor(t)
	w, acme := s.w, s.acme
	saving := []*Visit{s.governs(identity.DutySecurity), acme.Admin()}
	before := saving[1].rule()
	sent := []*pb.SetTenantRuleRequest{
		saving[0].changing(before, []Change{attackedWider}),
		saving[1].changing(before, []Change{Members(AskedAgainAfter(time.Hour)), Guests(Ways(pb.Way_WAY_PASSKEY))}),
	}
	told, heard := len(doorsLetters(w, "bob@acme.example", "rule_changed")), len(w.Events.Heard("rule.changed"))
	refusals := AtOnce(w, len(sent), func(i int) *Refusal {
		_, refused := Try(w, saving[i].SetTenantRule, sent[i])
		return refused
	})
	late := slices.IndexFunc(refusals, func(refused *Refusal) bool { return refused != nil })
	if late < 0 || refusals[1-late] != nil {
		t.Fatalf("of two rules for one version exactly one must be saved: %v", refusals)
	}
	Equal(t, "why the later one is not", refusals[late].Reason, refusal.RuleStale)
	now := acme.Admin().rule()
	Equal(t, "the rule after both", asSaved(now), asSaved(sent[1-late].GetRule()))
	Equal(t, "its version", now.GetVersion(), before.GetVersion()+1)
	Equal(t, "letters to Bob about both", len(doorsLetters(w, "bob@acme.example", "rule_changed"))-told, 1)
	Equal(t, "changes the product heard of", len(w.Events.Heard("rule.changed"))-heard, 1)
}

// attackedPastTheProduct has an owner allow at the door of their company what the product allows nobody.
func attackedPastTheProduct(t *testing.T) {
	s := newAttackedDoor(t, Set("ways.allowed", []string{
		identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayAuthenticator, identity.WayCompany,
	}))
	connectionOwner(s.acme, s.mallory)
	owns, had := doorsAt(s.his, s.acme), s.says()
	for _, wider := range []Change{
		Members(Ways(pb.Way_WAY_PASSKEY, pb.Way_WAY_PHONE_CODE)),
		Guests(Ways(pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PROVIDER)),
		Members(From("0.0.0.0/0")),
		Members(AskedAgainAfter(1000 * Day)),
		func(r *pb.TenantRule) { r.PasswordMinLength = 1 },
		func(r *pb.TenantRule) { r.AppPasswordsAllowed = true },
		func(r *pb.TenantRule) { r.AttachedPhonesAllowed = true },
		func(r *pb.TenantRule) {
			r.AddressWays, r.AddressProviders = []pb.Way{pb.Way_WAY_PROVIDER}, []string{"google"}
		},
		func(r *pb.TenantRule) {
			r.NonHuman = &pb.NonHumanRule{MaxKeyAgeSeconds: int64(1000 * Day / time.Second)}
		},
	} {
		owns.CannotSetRule(refusal.RuleInvalid, wider)
	}
	Equal(t, "what Acme's rule says after all he tried", s.says(), had)
}

// attackedWhereItIsFixed has an admin and then an owner change what the product's staff keep to themselves at Acme.
func attackedWhereItIsFixed(t *testing.T) {
	s := newAttackedDoor(t)
	shown := s.acme.Admin().rule()
	Do(s.w, s.w.Product.Staff("admin").SetTenantRule, &pb.SetTenantRuleRequest{
		TenantId: s.acme.ID, Rule: shown, ExpectedVersion: shown.GetVersion(), Reason: "Their contract says so",
		SetAdminsMayChange: true, AdminsMayChange: []string{"members.again_after_seconds"},
	})
	fixed := []Change{
		attackedWider, Guests(TwoSteps),
		func(r *pb.TenantRule) { r.GuestsAllowed = !r.GetGuestsAllowed() },
		func(r *pb.TenantRule) { r.AttachedPhonesAllowed = true },
	}
	inside, had := s.governs(identity.DutySecurity), s.says()
	for _, change := range fixed {
		inside.CannotSetRule(refusal.RuleFieldFixed, change)
		inside.CannotSetRule(refusal.RuleFieldFixed, Members(AskedAgainAfter(time.Hour)), change)
	}
	connectionOwner(s.acme, s.mallory)
	owns := doorsAt(s.his, s.acme)
	for _, change := range fixed {
		owns.CannotSetRule(refusal.RuleFieldFixed, change)
	}
	freed := owns.changing(owns.rule(), []Change{attackedWider})
	freed.SetAdminsMayChange, freed.AdminsMayChange = true, []string{"members.ways"}
	Refused(s.w, owns.SetTenantRule, freed, connect.CodePermissionDenied, refusal.FieldNotCallers)
	Equal(t, "what Acme's rule says after all they tried", s.says(), had)
}

// TestALeaverKeepsAKey leaves a company with a key that still works in its non-human identity.
func TestALeaverKeepsAKey(t *testing.T) {
	t.Parallel()
	for _, kept := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"however often it was rotated, and by whom", attackedLeavesWithKeys},
		{"for the time she is out", attackedIsOutForAWhile},
		{"to one of her own", attackedLeavesWithHerOwn},
		{"that she adds as she is removed", attackedAddsAsSheGoes},
		{"by running it as a member", attackedRunsItAsAMember},
	} {
		t.Run(kept.what, func(t *testing.T) {
			t.Parallel()
			kept.attacks(t)
		})
	}
}

// attackedLeaver is Mallory, who runs Acme's own non-human identities as an admin with that duty. So does Omar, and
// neither made what the other did.
type attackedLeaver struct {
	w             *World
	acme          *Company
	mallory, omar *Device
}

// newAttackedLeaver makes Acme and the two of them.
func newAttackedLeaver(t testing.TB) *attackedLeaver {
	t.Helper()
	w := New(t)
	s := &attackedLeaver{w: w, acme: w.Company("Acme", w.Person("bob@acme.example"), "acme.example")}
	admin := func(name string) *Device {
		d := doorsColleague(s.acme, name+"@example.com", name+"@acme.example")
		appPasskey(d)
		doorsGivesRole(s.acme.Admin(), d.Person, identity.RoleAdmin, identity.DutyNonHuman)
		return d
	}
	s.mallory, s.omar = admin("mallory"), admin("omar")
	return s
}

// leaves takes Mallory out of Acme, as she does it herself.
func (s *attackedLeaver) leaves() {
	s.w.T.Helper()
	Do(s.w, doorsAt(s.mallory, s.acme).RemoveTenantMember, leavingOf(s.acme, s.mallory.Person))
}

// whose are those who first added the keys of an identity that work now, as Omar reads them.
func (s *attackedLeaver) whose(n *NonHuman) []string {
	s.w.T.Helper()
	first := []string{}
	for _, key := range nonHumanKeys(doorsAt(s.omar, s.acme), n) {
		if key.GetRevokedAt() == nil && key.GetExpiresAt().AsTime().After(s.w.Clock.Now()) {
			first = append(first, key.GetFirstAddedBy())
		}
	}
	return first
}

// attackedRotation signs with the newest key of an identity that another one takes its place. What it returns sends
// that, and may be used on any goroutine.
func attackedRotation(n *NonHuman) (next *ecdsa.PrivateKey, sends func() (*pb.RotateNonHumanIdentityKeyResponse, *Refusal)) {
	n.w.T.Helper()
	next, asks := n.newKey()
	signed := raceAsserts(n, func(a *jwt.NonHumanIdentityAssertion) {
		a.Type = jwt.NonHumanIdentityRotationType
		a.NewKey = &jwt.NonHumanIdentityNewKey{
			Name: asks.GetName(), Algorithm: jwt.NonHumanIdentityAlgES256, PublicKey: asks.GetPublicKey(),
		}
	})
	return next, func() (*pb.RotateNonHumanIdentityKeyResponse, *Refusal) {
		return Try(n.w, nonHumanDoor(n).RotateNonHumanIdentityKey, &pb.RotateNonHumanIdentityKeyRequest{Assertion: signed})
	}
}

// attackedCannotRotate checks that whoever holds the newest key of an identity gets no other one for it.
func attackedCannotRotate(n *NonHuman, reason refusal.Reason) {
	n.w.T.Helper()
	_, sends := attackedRotation(n)
	_, refused := sends()
	nonHumanTold(n, refused, reason)
}

// attackedLeavesWithKeys has Mallory take along every key that came from hers: one that was rotated twice, one that was
// rotated from Omar's machine, and one beside Omar's own.
func attackedLeavesWithKeys(t *testing.T) {
	s := newAttackedLeaver(t)
	w, acme, mallory := s.w, s.acme, s.mallory.Person
	hers := nonHumanAt(s.mallory, acme)
	billing, exports, imports := hers.AddNonHuman("Billing"), hers.AddNonHuman("Exports"), hers.AddNonHuman("Imports")
	Equal(t, "who added the key beside hers", imports.AddKey(nonHumanAt(s.omar, acme)).GetFirstAddedBy(), s.omar.Person.ID)

	nonHumanRotates(billing)
	w.Pass(Day + time.Minute)
	exports.Network = s.omar.Network
	for _, rotated := range []*pb.NonHumanIdentityKey{nonHumanRotates(billing), nonHumanRotates(exports)} {
		Equal(t, "who first added a key that was rotated", rotated.GetFirstAddedBy(), mallory.ID)
	}

	var her []*nonHumanVisit
	first := nonHumanWith(imports, imports.keys[0])
	for _, n := range []*NonHuman{billing, exports, nonHumanWith(exports, exports.keys[0]), first} {
		her = append(her, nonHumanEnters(n, acme))
	}
	his := nonHumanEnters(imports, acme)

	s.leaves()
	for _, visit := range her {
		visit.stopped(refusal.KeyStopped)
	}
	for _, n := range []*NonHuman{billing, exports, first} {
		for _, key := range n.keys {
			nonHumanRefused(nonHumanWith(n, key), acme, refusal.KeyStopped)
		}
		attackedCannotRotate(n, refusal.KeyStopped)
	}
	his.goesOn()
	imports.SignInTo(acme)
	w.Pass(leavingToken)
	for _, visit := range her {
		Equal(t, "whether a token got by a key of hers still opens Acme", w.Product.WouldServe(visit.access, acme.ID), false)
	}

	// Nothing of Acme's went with her, and Omar sees whose keys stopped, and that somebody still tries them.
	omars := nonHumanAt(s.omar, acme)
	Equal(t, "what Acme still has", nonHumanListed(w, omars, acme), nonHumanIDs(billing, exports, imports))
	Equal(t, "whose keys work in Billing", s.whose(billing), []string{})
	Equal(t, "whose keys work in Exports", s.whose(exports), []string{})
	Equal(t, "whose keys work in Imports", s.whose(imports), []string{s.omar.Person.ID})
	stopped := map[string]int64{}
	for _, event := range guestHeard(w, "non_human.key_revoked", mallory) {
		stopped[event.NonHumanID] += int64(event.Count)
	}
	Equal(t, "how many keys that worked the product hears were revoked", stopped,
		map[string]int64{billing.ID: 2, exports.ID: 2, imports.ID: 1})
	for _, n := range []*NonHuman{billing, exports, imports} {
		line := acme.Admin().Audited("non_human_identity_sign_in_refused", &Person{ID: n.ID}, nil)
		Equal(t, "why "+n.Name+" was refused, in Acme's list", line.GetReason(), string(refusal.KeyStopped))
	}
	billing.AddKey(omars)
	billing.SignInTo(acme)
}

// attackedIsOutForAWhile takes the duty from Mallory, and then her place, and gives each back. Whoever holds her key
// can do nothing with it in between, and has no other one afterwards.
func attackedIsOutForAWhile(t *testing.T) {
	s := newAttackedLeaver(t)
	w, acme, mallory := s.w, s.acme, s.mallory.Person
	billing := nonHumanAt(s.mallory, acme).AddNonHuman("Billing")
	nonHumanRotates(billing)
	w.Pass(12 * time.Hour)
	for _, out := range []struct {
		what         string
		why          refusal.Reason
		stops, backs func()
	}{
		{
			"without the duty", refusal.CallerTenantDuty,
			func() { doorsGivesRole(acme.Admin(), mallory, identity.RoleAdmin, identity.DutyPeople) },
			func() { doorsGivesRole(acme.Admin(), mallory, identity.RoleAdmin, identity.DutyNonHuman) },
		},
		{
			"switched off", refusal.TenantNotMember,
			func() {
				Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: mallory.ID})
			},
			func() {
				Do(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: mallory.ID})
			},
		},
	} {
		before, at := nonHumanAt(s.mallory, acme), nonHumanEnters(billing, acme)
		_, adds := billing.newKey()
		out.stops()
		at.stopped(refusal.SessionEnded)
		for _, key := range billing.keys {
			nonHumanRefused(nonHumanWith(billing, key), acme, refusal.NonHumanAdderOut)
		}
		Refused(w, before.AddNonHumanIdentityKey, adds, connect.CodePermissionDenied, out.why)
		Refused(w, before.ReactivateNonHumanIdentity, &pb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: billing.ID},
			connect.CodePermissionDenied, out.why)
		Equal(t, "whose keys Billing has while she is "+out.what, s.whose(billing), []string{mallory.ID, mallory.ID})

		out.backs()
		for _, key := range billing.keys {
			nonHumanWith(billing, key).SignInTo(acme)
		}
	}

	// A day after the last rotation there could be another, and while she is out there is none.
	w.Pass(12*time.Hour + time.Minute)
	Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: mallory.ID})
	attackedCannotRotate(billing, refusal.NonHumanAdderOut)
	Do(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: mallory.ID})
	billing.SignInTo(acme)
}

// attackedLeavesWithHerOwn has three identities of Mallory's own work at Acme. The day before she leaves she gives one
// to Omar, who takes it, and offers him another. What is hers when she leaves is out with her.
func attackedLeavesWithHerOwn(t *testing.T) {
	s := newAttackedLeaver(t)
	w, acme := s.w, s.acme
	own := map[string]*NonHuman{}
	for _, name := range []string{"Given", "Offered", "Kept"} {
		own[name] = nonHumanFresh(s.mallory).AddNonHuman(name)
		Do(w, doorsAt(s.mallory, acme).AddNonHumanIdentityTenantMember, nonHumanInto(acme, own[name]))
		own[name].SignInTo(acme)
	}
	given, offered, kept := own["Given"], own["Offered"], own["Kept"]
	nonHumanFresh(s.mallory)
	for _, n := range []*NonHuman{given, offered} {
		Do(w, s.mallory.TransferNonHumanIdentity, &pb.TransferNonHumanIdentityRequest{
			NonHumanIdentityId: n.ID, NewOwnerUserId: s.omar.Person.ID,
		})
	}
	takes := func(n *NonHuman) {
		t.Helper()
		Do(w, nonHumanFresh(s.omar).AcceptNonHumanIdentityTransfer, &pb.AcceptNonHumanIdentityTransferRequest{NonHumanIdentityId: n.ID})
		n.AddKey(s.omar)
	}
	takes(given)
	w.Pass(Day)
	s.mallory.Renew()
	s.leaves()

	given.SignInTo(acme)
	for _, place := range []*Company{acme, nil} {
		nonHumanRefused(nonHumanWith(given, given.keys[0]), place, refusal.KeyStopped)
	}
	for _, n := range []*NonHuman{offered, kept} {
		nonHumanRefused(n, acme, refusal.TenantNotMember)
		Equal(t, "the place of "+n.Name+" once she is out", acme.Admin().placeOf(n.ID).GetStatus(), identity.PlaceSuspended)
		n.SignInTo(nil)
	}

	// Taken after she left, it is Omar's, and out of Acme until one of its admins lets it in.
	takes(offered)
	nonHumanRefused(offered, acme, refusal.TenantNotMember)
	nonHumanRefused(nonHumanWith(offered, offered.keys[0]), nil, refusal.KeyStopped)
	Do(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: offered.ID})
	offered.SignInTo(acme)

	Equal(t, "what is still hers", nonHumanListed(w, s.mallory, nil), nonHumanIDs(kept))
	Equal(t, "what is Omar's", nonHumanListed(w, s.omar, nil), nonHumanIDs(given, offered))
	Equal(t, "what is Acme's own", len(nonHumanListed(w, doorsAt(s.omar, acme), acme)), 0)
}

// attackedAddsAsSheGoes has Mallory add a key, and a program rotate one of hers, at the moment Bob removes her. Whichever
// comes first, none of her keys works once all three are done.
func attackedAddsAsSheGoes(t *testing.T) {
	s := newAttackedLeaver(t)
	w, acme := s.w, s.acme
	for round := range 3 {
		if round > 0 {
			w.Pass(time.Hour)
			doorsJoins(acme.Admin(), s.mallory, "mallory@example.com")
			doorsGivesRole(acme.Admin(), s.mallory.Person, identity.RoleAdmin, identity.DutyNonHuman)
		}
		hers := nonHumanAt(s.mallory, acme)
		added, rotated := hers.AddNonHuman("Billing"), hers.AddNonHuman("Exports")
		key, adds := added.newKey()
		next, rotates := attackedRotation(rotated)
		removes := acme.Admin()
		given := AtOnce(w, 3, func(i int) *pb.NonHumanIdentityKey {
			switch i {
			case 0:
				answered, _ := Try(w, hers.AddNonHumanIdentityKey, adds)
				return answered.GetKey()
			case 1:
				answered, _ := rotates()
				return answered.GetKey()
			default:
				if _, refused := Try(w, removes.RemoveTenantMember, leavingOf(acme, s.mallory.Person)); refused != nil {
					t.Errorf("Bob could not remove Mallory while she added a key: %v (%s)", refused.Code, refused.Reason)
				}
				return nil
			}
		})
		if given[0] != nil {
			added.keeps(key, given[0])
		}
		if given[1] != nil {
			rotated.keeps(next, given[1])
		}
		for _, n := range []*NonHuman{added, rotated} {
			for _, one := range n.keys {
				nonHumanRefused(nonHumanWith(n, one), acme, refusal.KeyStopped)
			}
			Equal(t, "whose keys work in "+n.Name+" once she is removed", s.whose(n), []string{})
		}
	}
}

// attackedRunsItAsAMember has Mallory be an admin no more. She knows the id of Acme's own identity, and makes every call
// there is to run one: from inside Acme, and from her own space, where the answer is the one for an id nobody has.
func attackedRunsItAsAMember(t *testing.T) {
	s := newAttackedLeaver(t)
	w, acme, mallory := s.w, s.acme, s.mallory.Person
	billing := nonHumanAt(s.omar, acme).AddNonHuman("Billing")
	hers := nonHumanAt(s.mallory, acme)
	Equal(t, "what she sees as an admin", nonHumanListed(w, hers, acme), nonHumanIDs(billing))
	doorsGivesRole(acme.Admin(), mallory, identity.RoleMember)
	reads := func() []string {
		admin := doorsAt(s.omar, acme)
		return []string{
			inWords(Do(w, admin.ListNonHumanIdentities, &pb.ListNonHumanIdentitiesRequest{TenantId: acme.ID})),
			inWords(Do(w, admin.ListNonHumanIdentityKeys, &pb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: billing.ID})),
		}
	}
	had := reads()

	const denied = connect.CodePermissionDenied
	for when, inside := range map[string]*Visit{"by her token of before": hers, "by a new one": nonHumanAt(s.mallory, acme)} {
		for what, refused := range attackedRuns(inside, billing, mallory) {
			if refused.Code != denied || refused.Reason != refusal.CallerTenantRole {
				t.Errorf("as a member she %s %s, and is refused with %v (%s)", what, when, refused.Code, refused.Reason)
			}
		}
		Refused(w, inside.ListNonHumanIdentities, &pb.ListNonHumanIdentitiesRequest{TenantId: acme.ID}, denied, refusal.CallerTenantRole)
		Refused(w, inside.CreateNonHumanIdentity, nonHumanMade(acme, "Ledger"), denied, refusal.CallerTenantRole)
		Refused(w, inside.SuspendNonHumanIdentities, &pb.SuspendNonHumanIdentitiesRequest{
			Scope: &pb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: acme.ID}, Reason: "A key was found in the open.",
		}, denied, refusal.CallerTenantRole)
	}

	nobodys := &NonHuman{w: w, ID: identity.NewID(), Name: "Nobody's"}
	unknown := attackedRuns(s.mallory, nobodys, mallory)
	for what, refused := range attackedRuns(s.mallory, billing, mallory) {
		Equal(t, "why, from her own space, she "+what+" no more", refused.Reason, refusal.NamedIdentityUnknown)
		if !refused.Alike(unknown[what]) {
			t.Errorf("she %s Acme's own and one nobody has, and can tell them apart: %q, %q", what, refused.Says, unknown[what].Says)
		}
	}
	Equal(t, "what is on her own list", nonHumanListed(w, s.mallory, nil), []string{})
	Equal(t, "Acme's own and its keys after all she tried", reads(), had)
	billing.SignInTo(acme)
}

// attackedRuns makes every call there is to run one non-human identity, and returns the refusal of each by what was
// tried.
func attackedRuns(by Client, n *NonHuman, who *Person) map[string]*Refusal {
	w, id := n.w, n.ID
	w.T.Helper()
	_, adds := n.newKey()
	return map[string]*Refusal{
		"reads its keys":      doorsRefusal(w, by.ListNonHumanIdentityKeys, &pb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: id}),
		"reads its sessions":  doorsRefusal(w, by.ListNonHumanIdentitySessions, &pb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: id}),
		"adds a key to":       doorsRefusal(w, by.AddNonHumanIdentityKey, adds),
		"names":               doorsRefusal(w, by.UpdateNonHumanIdentity, &pb.UpdateNonHumanIdentityRequest{NonHumanIdentityId: id, Name: "Hers"}),
		"switches off":        doorsRefusal(w, by.DeactivateNonHumanIdentity, &pb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: id}),
		"switches on":         doorsRefusal(w, by.ReactivateNonHumanIdentity, &pb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: id}),
		"deletes":             doorsRefusal(w, by.DeleteNonHumanIdentity, &pb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: id}),
		"takes back an offer": doorsRefusal(w, by.CancelNonHumanIdentityTransfer, &pb.CancelNonHumanIdentityTransferRequest{NonHumanIdentityId: id}),
		"gives herself": doorsRefusal(w, by.TransferNonHumanIdentity, &pb.TransferNonHumanIdentityRequest{
			NonHumanIdentityId: id, NewOwnerUserId: who.ID,
		}),
		"revokes a key of": doorsRefusal(w, by.RevokeNonHumanIdentityKey, &pb.RevokeNonHumanIdentityKeyRequest{
			NonHumanIdentityId: id, KeyId: identity.NewID(),
			Reason: pb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED,
		}),
		"ends the sessions of": doorsRefusal(w, by.RevokeNonHumanIdentitySessions, &pb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: id}),
		"raises": doorsRefusal(w, by.SetNonHumanIdentityRole, &pb.SetNonHumanIdentityRoleRequest{
			NonHumanIdentityId: id, Role: identity.RoleAdmin,
		}),
		"moves to her network": doorsRefusal(w, by.SetNonHumanIdentityAllowedNetworks, &pb.SetNonHumanIdentityAllowedNetworksRequest{
			NonHumanIdentityId: id, AllowedNetworks: []string{"192.0.2.0/24"},
		}),
	}
}

// TestAMailHostTakesItsCustomersAddresses verifies a domain whose addresses belong to strangers. Mallory runs the mail
// there and can publish any record he likes, so a record alone does not make many people's addresses his company's.
func TestAMailHostTakesItsCustomersAddresses(t *testing.T) {
	t.Parallel()
	for _, in := range []struct {
		what    string
		attacks func(*testing.T)
	}{
		{"with many of them in the product", attackedTakesAWideDomain},
		{"before they come", attackedTakesADomainFirst},
		{"by a name near the one they use", attackedTakesNamesNearby},
		{"in the words of the staff", attackedSpeaksAsStaff},
		{"where nobody but the staff may say whose a domain is", attackedSpeaksWhereStaffDo},
		{"with the record of another company", attackedCopiesARecord},
	} {
		t.Run(in.what, func(t *testing.T) {
			t.Parallel()
			in.attacks(t)
		})
	}
}

// attackedPosts is the domain of the mail host, whose customers all have their addresses on it.
const attackedPosts = "post.shared.example"

// attackedCustomers is how many people of the product have an address there where many do: more than attackedFew, up to
// which a company verifies a domain alone.
const attackedCustomers, attackedFew = 12, 10

// attackedHost is a mail host with customers in the product. Gamma is a company of whoever runs it, with a domain that
// nobody disputes.
type attackedHost struct {
	w       *World
	mallory *Person
	gamma   *Company
	readers []*Device
}

func newAttackedHost(t testing.TB, readers int, options ...Option) *attackedHost {
	t.Helper()
	w := New(t, append(options, Set("ways.domain_addresses_before_staff", attackedFew))...)
	h := &attackedHost{w: w, readers: arrivalReaders(w, readers, attackedPosts), mallory: w.Person("mallory@example.net")}
	h.gamma = w.Company("Gamma", h.mallory, "gamma.example")
	return h
}

// asks adds a domain to a company of his, and publishes the record that it is asked for.
func (h *attackedHost) asks(c *Company, domain string) *pb.Domain {
	h.w.T.Helper()
	asked := arrivalAsks(c.Admin(), domain)
	h.w.DNS.Publish(asked.GetDnsTxtName(), asked.GetDnsTxtValue())
	return asked.GetDomain()
}

// waits has the service look for the record, which is there. The domain is not given all the same, and he learns how
// many addresses are in use and not whose.
func (h *attackedHost) waits(c *Company, looks *pb.VerifyDomainRequest) {
	h.w.T.Helper()
	office := c.Admin()
	refused := Refused(h.w, office.VerifyDomain, looks, connect.CodeFailedPrecondition, refusal.DomainWaitsForStaff)
	Equal(h.w.T, "what he is told of the addresses in use", refused.Detail, &pb.DomainNeedsStaffDetails{AddressesInUse: attackedCustomers})
	attackedLearns(h.w, "the refusal of a domain many people use", refused.Says+inWords(refused.Detail), "reader")
	Equal(h.w.T, "how the domain stands", kindsDomain(office, attackedPosts).GetStatus(), arrivalWaiting)
}

// getsNothing tries all that a company can do with a domain of its own on one that waits.
func (h *attackedHost) getsNothing() {
	w, office, reader := h.w, h.gamma.Admin(), h.readers[0]
	w.T.Helper()
	name, waiting := reader.Person.Names[0], kindsDomain(office, attackedPosts)
	Equal(w.T, "how many addresses he sees", len(office.addresses()), 0)

	Do(w, office.SetDomainJoin, &pb.SetDomainJoinRequest{TenantId: h.gamma.ID, DomainId: waiting.GetId(), AllowJoin: true})
	arrivalNotOffered(reader, h.gamma)

	idp := &CompanySignIn{w: w, Company: h.gamma, host: "id.gamma.example"}
	idp.serveOIDC()
	Refused(w, office.SetSignInConnection, connectionSaving(idp, waiting.GetId()),
		connect.CodeFailedPrecondition, refusal.ConnectionDomainInvalid)
	Equal(w.T, "how many sign-ins his company has", len(connectionListed(office)), 0)

	Refused(w, office.TakeBackAddress, &pb.TakeBackAddressRequest{
		TenantId: h.gamma.ID, Address: name, ClientRequestId: randomHex(16),
	}, connect.CodeFailedPrecondition, refusal.TakeBackNotOurs)
	for _, address := range []string{name, "nobodys@" + attackedPosts} {
		Refused(w, office.GiveAddress, &pb.GiveAddressRequest{TenantId: h.gamma.ID, UserId: h.mallory.ID, Address: address},
			connect.CodeFailedPrecondition, refusal.AddressNotOurs)
	}
	for _, alias := range []*pb.SetDomainAliasRequest{
		kindsAlias(office, attackedPosts, "gamma.example"), kindsAlias(office, "gamma.example", attackedPosts),
	} {
		Refused(w, office.SetDomainAlias, alias, connect.CodeFailedPrecondition, refusal.DomainNotVerified)
	}
}

// attackedTakesAWideDomain asks for a domain that twelve people sign in with. While it waits for the product's staff it
// is no more his than anybody's, and asking in other ways changes nothing.
func attackedTakesAWideDomain(t *testing.T) {
	h := newAttackedHost(t, attackedCustomers)
	w, reader := h.w, h.readers[0]
	name := reader.Person.Names[0]
	had, letters := attackedHolds(reader), len(w.Post.To(name))
	h.waits(h.gamma, arrivalLooks(h.gamma, h.asks(h.gamma, attackedPosts)))
	h.getsNothing()

	w.Pass(Day)
	waiting := kindsDomain(h.gamma.Admin(), attackedPosts)
	h.waits(h.gamma, arrivalLooks(h.gamma, waiting))
	Do(w, h.gamma.Admin().RemoveDomain, &pb.RemoveDomainRequest{TenantId: h.gamma.ID, DomainId: waiting.GetId()})
	h.waits(h.gamma, arrivalLooks(h.gamma, h.asks(h.gamma, attackedPosts)))
	delta := w.Company("Delta", w.Person("evan@example.net"))
	h.waits(delta, arrivalLooks(delta, h.asks(delta, attackedPosts)))

	Equal(t, "what the account of a customer has", attackedHolds(reader), had)
	Equal(t, "how many letters came to a customer", len(w.Post.To(name)), letters)
	Equal(t, "how often the product heard that the domain is a company's", kindsHeard(w, "domain.verified", attackedPosts), 0)
	in := reader.Person.Device("Phone").SignIn(reader.Person.Code(name))
	Equal(t, "what the address of a customer opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "the company that holds the account", in.GetHeldByTenantId(), "")

	h.gamma.Admin().Audited("domain_changed", h.mallory, nil)
	seen := Do(w, w.Product.Staff(identity.RoleAdmin).ListAuditEvents, &pb.ListAuditEventsRequest{
		EventType: "domain_changed", ActorUserId: h.mallory.ID,
	}).GetEvents()
	Equal(t, "whether the staff see that he asked for a domain in wide use", slices.ContainsFunc(seen, func(line *pb.AuditEvent) bool {
		return strings.Contains(line.GetDetails(), attackedPosts) && strings.Contains(line.GetDetails(), arrivalWaiting)
	}), true)
}

// attackedTakesADomainFirst verifies the domain while two people use it, as he may. Both are told, and so is whoever
// comes after. He can take an address back, and not the account of somebody who has another way into it.
func attackedTakesADomainFirst(t *testing.T) {
	h := newAttackedHost(t, 2)
	w, early := h.w, h.readers[0]
	name := early.Person.Names[0]
	passkey := early.MakePasskey("Laptop")
	verified := h.gamma.Admin().Verify(attackedPosts)
	Do(w, h.gamma.Admin().SetDomainJoin, &pb.SetDomainJoinRequest{TenantId: h.gamma.ID, DomainId: verified.GetId(), AllowJoin: true})
	for _, reader := range h.readers {
		letter := arrivalLetter(w, reader.Person.Names[0], "domain_claimed")
		Equal(t, "the subject of what they are told", letter.Subject, "Your email address in "+w.Product.Name+" belongs to “Gamma”")
	}

	late := w.Person("late@" + attackedPosts)
	phone := late.Device("Phone")
	in := phone.SignUp(late.Code(late.Names[0]))
	Equal(t, "the company that holds a new account, as its owner is told", in.GetHeldByTenantId(), h.gamma.ID)
	Equal(t, "whose the address is, as its owner reads it", phone.Has(late.Names[0]).GetTenantName(), h.gamma.Name)
	Equal(t, "how many companies the new account has a place in", len(phone.Opens()), 0)
	Equal(t, "how many addresses he sees", len(h.gamma.Admin().addresses()), len(h.readers)+1)
	Equal(t, "whether the new one is a member's", h.gamma.Admin().Sees(late.Names[0]).GetIsMember(), false)

	w.Pass(codeEvery)
	kindsTakesBack(h.gamma, name)
	h.gamma.Admin().Audited("address_taken_back", early.Person, nil)
	tablet := early.Person.Device("Tablet")
	in = tablet.SignIn(passkey)
	Equal(t, "what the passkey opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "the company that holds the account from before", in.GetHeldByTenantId(), "")

	// He reads the mail of the address, so its next holder is whoever he likes, with an account that has nothing in it.
	next := w.Person(name)
	next.Device("Mallory's").SignUp(next.Code(name))
	tablet.Works()
}

// attackedTakesNamesNearby asks for domains round the one that waits. One that he can publish a record for is his, and
// says nothing of an address on another. A public mail host is nobody's, however its name is typed.
func attackedTakesNamesNearby(t *testing.T) {
	h := newAttackedHost(t, attackedCustomers, Host(func(c *identityserver.Config) { c.PublicEmailDomains = "example.com" }))
	w, reader := h.w, h.readers[0]
	h.waits(h.gamma, arrivalLooks(h.gamma, h.asks(h.gamma, attackedPosts)))
	Refused(w, h.gamma.Admin().CreateDomain, arrivalAsking(h.gamma, "POST.Shared.Example."),
		connect.CodeAlreadyExists, refusal.DomainAlreadyAdded)

	const over, below = "shared.example", "mail." + attackedPosts
	parent := arrivalAsks(h.gamma.Admin(), over)
	for _, elsewhere := range []string{below, attackedPosts} {
		w.DNS.Publish(elsewhere, parent.GetDnsTxtValue())
		Refused(w, h.gamma.Admin().VerifyDomain, arrivalLooks(h.gamma, parent.GetDomain()),
			connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
	}
	w.DNS.Publish(over, parent.GetDnsTxtValue())
	Do(w, h.gamma.Admin().VerifyDomain, arrivalLooks(h.gamma, parent.GetDomain()))

	// The first two letters of the last one are Cyrillic and look like the "po" of the others.
	for typed, kept := range map[string]string{
		below:                           below,
		"\u0440\u043est.shared.example": "xn--st-emch.shared.example",
	} {
		near := h.asks(h.gamma, typed)
		Equal(t, "a domain as it is kept and shown", near.GetDomain(), kept)
		near = Do(w, h.gamma.Admin().VerifyDomain, arrivalLooks(h.gamma, near)).GetDomain()
		Equal(t, "how "+kept+" stands with its record", near.GetStatus(), domainVerified)
	}
	for _, domain := range Do(w, h.gamma.Admin().ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: h.gamma.ID}).GetDomains() {
		Do(w, h.gamma.Admin().SetDomainJoin, &pb.SetDomainJoinRequest{TenantId: h.gamma.ID, DomainId: domain.GetId(), AllowJoin: true})
	}
	Equal(t, "how many addresses he sees by the names nearby", len(h.gamma.Admin().addresses()), 0)
	arrivalNotOffered(reader, h.gamma)
	Equal(t, "how many letters say that a customer's address is his", attackedCount(w, reader.Person.Names[0], "domain_claimed"), 0)
	Refused(w, h.gamma.Admin().SetDomainAlias, kindsAlias(h.gamma.Admin(), attackedPosts, below),
		connect.CodeFailedPrecondition, refusal.DomainNotVerified)

	for _, public := range []string{
		"example.com", "EXAMPLE.COM", " Example.Com. ", "\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com",
	} {
		Refused(w, h.gamma.Admin().CreateDomain, arrivalAsking(h.gamma, public), connect.CodeInvalidArgument, refusal.DomainPublicMail)
	}
}

// attackedSpeaksAsStaff sends all that the staff send when they vouch for a domain. What counts is who calls, and
// whoever is inside a company calls for that company, also where they are of the staff.
func attackedSpeaksAsStaff(t *testing.T) {
	const why = "We run this mail host"
	h := newAttackedHost(t, attackedCustomers)
	w := h.w
	speaks := func(c *Company) *pb.VerifyDomainRequest {
		asking := arrivalAsking(c, attackedPosts)
		asking.Reason = why
		asked := Do(w, c.Admin().CreateDomain, asking)
		Equal(t, "how a domain stands that is asked for with a reason", asked.GetDomain().GetStatus(), arrivalPending)
		w.DNS.Publish(asked.GetDnsTxtName(), asked.GetDnsTxtValue())
		looks := arrivalLooks(c, asked.GetDomain())
		looks.Reason = why
		h.waits(c, looks)
		return looks
	}
	looks := speaks(h.gamma)
	speaks(kindsFounded(w.Product.Staff(identity.RoleAdmin), "Epsilon"))

	for method, code := range map[string]connect.Code{
		"staff": connect.CodeInvalidArgument, "product": connect.CodeInvalidArgument, "email": connect.CodeUnimplemented,
	} {
		asking := arrivalAsking(h.gamma, "mail."+attackedPosts)
		asking.VerificationMethod = method
		Refused(w, h.gamma.Admin().CreateDomain, asking, code, refusal.DomainMethodNotOffered)
	}

	// From outside the company he is nobody's staff either.
	outside := h.gamma.Founder
	outside.Recently()
	Refused(w, outside.VerifyDomain, looks, connect.CodePermissionDenied, refusal.CallerOtherTenant)
	Refused(w, w.Product.Staff(identity.RoleMember).VerifyDomain, looks, connect.CodePermissionDenied, refusal.CallerOtherTenant)
	Refused(w, outside.AdminCreateTenant, &pb.AdminCreateTenantRequest{
		ProjectId: w.Product.ID, Name: "Zeta", PrimaryDomain: attackedPosts, ClientRequestId: randomHex(16),
	}, connect.CodePermissionDenied, refusal.CallerProjectRole)
	h.getsNothing()
}

// attackedSpeaksWhereStaffDo asks for a domain nobody uses yet, in a product where only the staff say whose one is.
func attackedSpeaksWhereStaffDo(t *testing.T) {
	w := New(t, Set("ways.domains_verified_by", "staff"))
	gamma := w.Company("Gamma", w.Person("mallory@example.net"))
	staffs := kindsFounded(w.Product.Staff(identity.RoleAdmin), "Epsilon")
	for _, c := range []*Company{gamma, staffs} {
		asking := arrivalAsking(c, attackedPosts)
		Refused(w, c.Admin().CreateDomain, asking, connect.CodePermissionDenied, refusal.DomainWaitsForStaff)
		asking.Reason = "We run this mail host"
		Refused(w, c.Admin().CreateDomain, asking, connect.CodePermissionDenied, refusal.DomainWaitsForStaff)
		Equal(t, "whether a domain is on the list of "+c.Name, kindsDomain(c.Admin(), attackedPosts) != nil, false)
	}
}

// attackedCopiesARecord uses what Acme published for its own domain, which anybody can read. A record names the company
// it was made for, so it proves nothing for another, and a domain does not move while its company still shows its own.
func attackedCopiesARecord(t *testing.T) {
	h := newAttackedHost(t, 0)
	w := h.w
	const domain, alices = "acme.example", "alice@acme.example"
	laptop := w.Person(alices).SignUp()
	acme := w.Company("Acme", w.Person("bob@example.net"))
	acmes := arrivalAsks(acme.Admin(), domain)
	w.DNS.Publish(acmes.GetDnsTxtName(), acmes.GetDnsTxtValue())

	his := arrivalAsks(h.gamma.Admin(), domain)
	Equal(t, "whether two companies are asked for one record", his.GetDnsTxtValue() == acmes.GetDnsTxtValue(), false)
	Refused(w, h.gamma.Admin().VerifyDomain, arrivalLooks(h.gamma, his.GetDomain()),
		connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
	posts := arrivalAsks(h.gamma.Admin(), attackedPosts)
	w.DNS.Publish(posts.GetDnsTxtName(), acmes.GetDnsTxtValue())
	Refused(w, h.gamma.Admin().VerifyDomain, arrivalLooks(h.gamma, posts.GetDomain()),
		connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
	Equal(t, "how his domain stands with a copied record", kindsDomain(h.gamma.Admin(), attackedPosts).GetStatus(), arrivalFailed)

	// Somebody lets him write to Acme's own zone. Acme's record is still there beside his.
	Do(w, acme.Admin().VerifyDomain, arrivalLooks(acme, acmes.GetDomain()))
	acme.Domains = append(acme.Domains, domain)
	w.DNS.Publish(domain, acmes.GetDnsTxtValue(), his.GetDnsTxtValue())
	refused := Refused(w, h.gamma.Admin().VerifyDomain, arrivalLooks(h.gamma, his.GetDomain()),
		connect.CodeAlreadyExists, refusal.DomainElsewhere)
	attackedLearns(w, "the refusal of a domain that another company has", refused.Says+inWords(refused.Detail), acme.Name, acme.ID, "bob@", "alice@")
	Equal(t, "how the domain stands at Acme", kindsDomain(acme.Admin(), domain).GetStatus(), domainVerified)
	Equal(t, "whether Acme sees Alice's address", acme.Admin().Sees(alices) != nil, true)
	Equal(t, "how many addresses he sees", len(h.gamma.Admin().addresses()), 0)
	Equal(t, "whose Alice's address is, as she reads it", laptop.Has(alices).GetTenantName(), acme.Name)
	Equal(t, "how many letters say whose it is", attackedCount(w, alices, "domain_claimed"), 1)
}

// attackedAsksBeforeACheck signs up where nobody comes in before their identity was checked. A new account stands and
// waits for that, so its answer is a refusal, and so is the one for Alice's address. She is told, as anywhere.
func attackedAsksBeforeACheck(t *testing.T) {
	alice, _, _ := attackedSomebody(t, Set("login.require_verified_email", "off"),
		Host(func(c *identityserver.Config) { c.IDVProvider = "stub" }), Set("idv.source", "host_default"))
	w := alice.w
	w.Product.SetSetting("idv.required", true)
	signUp := attackedSigningUp(w)
	signUp.refused = true
	attackedTellsNobody(w, attackedAlices, attackedNobodys, signUp)
	Equal(t, "how often she was told of a sign-up with her address", attackedCount(w, attackedAlices, "existing_account"), 1)
	Equal(t, "how many letters came to the new address", len(w.Post.To(attackedNobodys)), 1)
}

// attackedAsksTooYoung signs up at a game for grown-ups with the date of birth of somebody who is fourteen. The date
// alone decides, before anybody is looked up, so nobody is told and no account stays.
func attackedAsksTooYoung(t *testing.T) {
	alice, _, _ := attackedSomebody(t, Set("login.require_verified_email", "off"),
		Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }), Set("products."+productsArcade+".minimum_age_band", "adult"))
	w := alice.w
	born := time.Date(2016, time.June, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	signUp := attackedAsk{"signing up at a game for grown-ups", true, func(d *Device, name string) attackedTold {
		return attackedTells(w, productsFrom(productsArcade, d.PasswordSignup), &pb.PasswordSignupRequest{
			Email: name, Password: "A password of the stranger's own! 7", Product: w.Product.ID, DateOfBirthUnixMs: &born,
		})
	}}
	attackedTellsNobody(w, attackedAlices, attackedNobodys, signUp)
	Equal(t, "how often she was told", attackedCount(w, attackedAlices, "existing_account"), 0)
	Equal(t, "how many letters came to the new address", len(w.Post.To(attackedNobodys)), 0)
}
