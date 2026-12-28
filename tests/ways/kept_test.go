//go:build e2e

package ways

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestAnOlderAppStillSignsSomebodyUp makes and opens an account by the older calls alone, and has it meet every rule
// the newer ones do. Each request has only the fields that an older app knows.
func TestAnOlderAppStillSignsSomebodyUp(t *testing.T) {
	t.Parallel()
	kindsShow(
		t,
		kindsPart{"signed up and in by the older calls alone", keptSignsUp},
		kindsPart{"where the address is proved first", keptProvesFirst},
		kindsPart{"a second step", keptSecondStep},
		kindsPart{"an account at a provider", keptByProvider},
		kindsPart{"a company's rule", keptAtACompany},
		kindsPart{"one count of wrong passwords", keptOneCount},
		kindsPart{"a code for each of the two", keptCodesApart},
		kindsPart{"a new password, and none by a company's mail", keptResets},
		kindsPart{"a company that proves its addresses itself", keptCompanysOwnPage},
		kindsPart{"an account that is held", keptHeld},
		kindsPart{"the same lines and events", keptSameTraces},
		kindsPart{"each names its follower", keptFollowers},
	)
}

const (
	// keptOwn is Alice's own address, and keptWork the one that Acme gave her and runs.
	keptOwn  = "alice@example.com"
	keptWork = "alice@acme.example"
	// keptSecret is her password.
	keptSecret = "Four umbrellas in the hallway! 7"
)

// keptSession is what each older call answers that opens a session.
type keptSession interface {
	GetUser() *pb.User
	GetAccessToken() string
	GetRefreshToken() string
}

// keptChallenge is what an older call answers that may ask for a second step.
type keptChallenge interface {
	keptSession
	GetTotpRequired() bool
	GetLoginChallengeId() string
}

// keptHolds puts the session that an older call opened on a device. It must be of the person's one account.
func keptHolds(d *Device, opened keptSession) {
	d.w.T.Helper()
	d.holds(opened.GetAccessToken(), opened.GetRefreshToken())
	id := opened.GetUser().GetId()
	if id == "" {
		d.w.T.Fatalf("an older call opened a session on %q and names no account", d.Name)
	}
	if d.Person.ID == "" {
		d.Person.ID = id
	}
	Equal(d.w.T, "the account that an older call opens on "+d.Name, id, d.Person.ID)
}

// keptAsked is the challenge of a second step. The answer before it has no session, and does not say whose account it
// is.
func keptAsked(d *Device, asked keptChallenge) string {
	d.w.T.Helper()
	if !asked.GetTotpRequired() || asked.GetLoginChallengeId() == "" {
		d.w.T.Fatalf("an older call on %q must ask for a second step, and did not", d.Name)
	}
	if asked.GetUser() != nil || asked.GetAccessToken() != "" || asked.GetRefreshToken() != "" {
		d.w.T.Errorf("an older call on %q asks for a second step, and gave an account or a token away before it", d.Name)
	}
	return asked.GetLoginChallengeId()
}

// keptAnswers answers a second step, and keeps the session that opens.
func keptAnswers(d *Device, challenge, code string) {
	d.w.T.Helper()
	keptHolds(d, Do(d.w, d.VerifyTotp, &pb.VerifyTotpRequest{LoginChallengeId: challenge, Code: code}))
}

// keptByPassword types Alice's address and password.
func keptByPassword(d *Device) *pb.PasswordLoginResponse {
	d.w.T.Helper()
	return Do(d.w, d.PasswordLogin, &pb.PasswordLoginRequest{Email: keptOwn, Password: keptSecret})
}

// keptCode has a code mailed to an address by the older call, and reads it.
func keptCode(d *Device, address string) string {
	d.w.T.Helper()
	Do(d.w, d.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: address})
	return signInLetter(d.w, address).Code(d.w)
}

// keptByCode has a code mailed to an address, and types it.
func keptByCode(d *Device, address string) *pb.VerifyEmailLoginCodeResponse {
	d.w.T.Helper()
	code := keptCode(d, address)
	return Do(d.w, d.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: address, Code: code})
}

// keptBack goes to a provider's page and comes back, and is what the older app then sends.
func keptBack(d *Device, p *Provider, account *Account) *pb.OAuthLoginRequest {
	w := d.w
	w.T.Helper()
	redirect := w.appOf(w.Product.ID) + signedInPath
	begun := Do(w, d.BeginOAuthLogin, &pb.BeginOAuthLoginRequest{Provider: p.Name, RedirectUri: redirect})
	back := p.answer(account, begun.GetAuthorizationUrl())
	Equal(w.T, "the state that an older app compares", back.GetState(), begun.GetState())
	return &pb.OAuthLoginRequest{
		Provider: p.Name, RedirectUri: redirect, Code: back.GetCode(), State: back.GetState(), StateToken: begun.GetStateToken(),
	}
}

// keptEnters opens a company the way an older app does, which does not say that it knows the newer reasons.
func keptEnters(d *Device, c *Company) {
	w := d.w
	w.T.Helper()
	opened := Do(w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh, TenantId: c.ID})
	w.gaveOut(opened.GetAccessToken())
	d.holds(d.Access, opened.GetRefreshToken())
	Equal(w.T, "the company in the token of an older app", d.visit(c, opened.GetAccessToken()).Claims().Tenant, c.ID)
}

// keptShut finds a company's door closed, and returns what the older app is told of it. The session goes on.
func keptShut(d *Device, c *Company) *pb.TenantSelectionRefusedDetails {
	d.w.T.Helper()
	asked := &pb.RefreshTokenRequest{RefreshToken: d.Refresh, TenantId: c.ID}
	told := saidAtTheDoor(Refused(d.w, d.RefreshToken, asked, connect.CodeFailedPrecondition, refusal.EntryMoreProof))
	d.Works()
	return told
}

// keptSays checks that a refusal has the words that an older app looks for, or shows as they are.
func keptSays(w *World, what string, refused *Refusal, words string) {
	w.T.Helper()
	if !strings.Contains(refused.Says, words) {
		w.T.Errorf("%s: an older app must be told %q, and is told %q", what, words, refused.Says)
	}
}

// keptSignsUp is a product that opens an account before its address is proved, as every product did.
func keptSignsUp(t *testing.T) {
	w := New(t, Set("login.require_verified_email", "off"))
	w.secret("the password of "+keptOwn, keptSecret)
	alice := w.Person(keptOwn)
	old := alice.Device("Old app")

	made := Do(w, old.PasswordSignup, &pb.PasswordSignupRequest{Email: keptOwn, Password: keptSecret})
	keptHolds(old, made)
	Equal(t, "the address of the new account", made.GetUser().GetEmail(), keptOwn)
	Equal(t, "whether nobody has proved it yet", made.GetUser().GetEmailVerified(), false)
	Equal(t, "the token that no app reads any more", made.GetIdToken(), "")
	letters := w.Post.To(keptOwn)
	if len(letters) != 1 {
		t.Fatalf("%d letters came to somebody who signed up, and one must", len(letters))
	}

	// The mail has a code for the newer page, and a link for this app. The app sends what the link carries.
	code, link := letters[0].Code(w), signInToken(w, letters[0].Link(w))
	w.secret("the link that proves an address", link)
	wrong := Refused(w, old.VerifyEmail, &pb.VerifyEmailRequest{Token: code}, connect.CodeUnauthenticated, refusal.CodeWrong)
	keptSays(w, "a link that is none", wrong, "invalid token")
	for range 2 { // A link is opened twice by whoever is not sure that it worked.
		proved := Do(w, old.VerifyEmail, &pb.VerifyEmailRequest{Token: link}).GetUser()
		Equal(t, "the account whose address the link proves", proved.GetId(), alice.ID)
		Equal(t, "whether the address is proved by the link", proved.GetEmailVerified(), true)
	}
	old.Works()

	tablet := alice.Device("Old tablet")
	keptHolds(tablet, keptByPassword(tablet))
	alice.Device("Laptop").SignIn(Password{Name: keptOwn, Secret: keptSecret})
	w.Pass(codeEvery)
	keptHolds(old, keptByCode(old, keptOwn))
	for _, d := range []*Device{old, tablet} {
		d.Works()
	}
}

// keptProvesFirst is a product that opens no account before its address is proved. The older app is asked for the code
// of the sign-up's mail where it was always asked for a second step.
func keptProvesFirst(t *testing.T) {
	w := New(t, Set("login.require_verified_email", "on"))
	w.secret("the password of "+keptOwn, keptSecret)
	alice := w.Person(keptOwn)
	old := alice.Device("Old app")

	made := Do(w, old.PasswordSignup, &pb.PasswordSignupRequest{Email: keptOwn, Password: keptSecret})
	Equal(t, "the address of the new account", made.GetUser().GetEmail(), keptOwn)
	if made.GetAccessToken() != "" || made.GetRefreshToken() != "" {
		t.Error("a sign-up opened a session before the address was proved")
	}

	challenge := keptAsked(old, keptByPassword(old))
	Equal(t, "how many letters came until the first sign-in", len(w.Post.To(keptOwn)), 1)
	keptAnswers(old, challenge, signInLetter(w, keptOwn).Code(w))
	Equal(t, "the account she signed up", old.Person.ID, made.GetUser().GetId())
	shown := Do(w, old.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser()
	Equal(t, "whether the address is proved by the code", shown.GetEmailVerified(), true)

	keptHolds(old, keptByPassword(old))
	alice.Device("Laptop").SignIn(Password{Name: keptOwn, Secret: keptSecret})
	old.Works()
}

// keptSecondStep is an account that asks for a code of an authenticator, whichever way it is opened. The older app has
// a page for that after a password and after a mailed code, and none after a provider.
func keptSecondStep(t *testing.T) {
	w := New(t)
	laptop, _, app := attackSignTwoSteps(w)
	old := laptop.Person.Device("Old app")
	challenge := func() string {
		t.Helper()
		return keptAsked(old, Do(w, old.PasswordLogin, &pb.PasswordLoginRequest{Email: keptOwn, Password: attackSignSecret}))
	}
	keptAnswers(old, challenge(), app.Now())
	old.Works()

	guessed := &pb.VerifyTotpRequest{LoginChallengeId: challenge(), Code: signInWrong(app.Now())}
	keptSays(w, "a wrong code of an authenticator",
		Refused(w, old.VerifyTotp, guessed, connect.CodeUnauthenticated, refusal.CodeWrong), "invalid totp code")

	// A recovery code is typed into the same field, and works once.
	keptAnswers(old, challenge(), app.Recovery[0])
	again := &pb.VerifyTotpRequest{LoginChallengeId: challenge(), Code: app.Recovery[0]}
	keptSays(w, "a recovery code that was used",
		Refused(w, old.VerifyTotp, again, connect.CodeUnauthenticated, refusal.CodeWrong), "invalid totp code")

	w.Pass(codeEvery)
	keptAnswers(old, keptAsked(old, keptByCode(old, keptOwn)), app.Now())

	google := w.Provider("google")
	account := google.Account(keptOwn)
	refused := Refused(w, old.OAuthLogin, keptBack(old, google, account), connect.CodeFailedPrecondition, refusal.TenantLoginPolicy)
	keptSays(w, "a step that the older app has no page for", refused, "sign-in page")
	laptop.Person.Device("Phone").SignIn(account, app)
}

// keptByProvider signs up with an account at a provider. The newer calls open the same account with it.
func keptByProvider(t *testing.T) {
	w := New(t)
	google := w.Provider("google")
	account := google.Account(keptOwn)
	alice := w.Person(keptOwn)
	old := alice.Device("Old app")

	back := keptBack(old, google, account)
	keptHolds(old, Do(w, old.OAuthLogin, back))
	old.Works()
	alice.Device("Laptop").SignIn(account)

	// What came back serves once, and only with what the app kept since it left for the page.
	twice := Refused(w, old.OAuthLogin, back, connect.CodeUnauthenticated, refusal.OAuthStateInvalid)
	keptSays(w, "an answer of a provider that was used", twice, "invalid credentials")
	unkept := keptBack(old, google, account)
	unkept.StateToken = ""
	attackAlike(w, "an answer of a provider that no sign-in waits for",
		Refused(w, old.OAuthLogin, unkept, connect.CodeUnauthenticated, refusal.OAuthStateInvalid), twice)
	old.Works()
}

// keptAtACompany has an older app meet the rule of a company as a newer one does. What it is told are the reasons it
// has always known, and no steps.
func keptAtACompany(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	laptop := doorsColleague(acme, keptOwn, keptWork)
	laptop.SetPassword(keptSecret)
	attachedOwnNumber(acme.Founder, "+447700900111") // So Bob meets what he is about to ask for.

	old := laptop.Person.Device("Old app")
	keptHolds(old, keptByPassword(old))
	keptEnters(old, acme)

	acme.Admin().SetRule(Members(TwoSteps))
	Equal(t, "what an older app is told where a second step is missing", keptShut(old, acme), &pb.TenantSelectionRefusedDetails{
		Reason: pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_LOGIN_POLICY,
	})
	if len(laptop.CannotEnter(acme, refusal.EntryMoreProof).Steps()) == 0 {
		t.Error("a newer app is told of no step at the door that an older one finds closed")
	}
	laptop.Recently()
	app := laptop.MakeAuthenticator()
	keptAnswers(old, keptAsked(old, keptByPassword(old)), app.Now())
	keptEnters(old, acme)

	// A number is the one thing beside a second step that an older app has a page for.
	const number = "+447700900123"
	acme.Admin().SetRule(Members(doorsNumbersOf("44")))
	Equal(t, "what an older app is told where a number is missing", keptShut(old, acme), &pb.TenantSelectionRefusedDetails{
		Reason:            pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_PHONE_VERIFICATION_REQUIRED,
		PhoneCallingCodes: []string{"44"},
	})
	old.Person.NowReads(number)
	Do(w, old.RequestPhoneVerification, &pb.RequestPhoneVerificationRequest{PhoneNumber: number})
	proved := Do(w, old.VerifyPhoneCode, &pb.VerifyPhoneCodeRequest{
		PhoneNumber: number, Code: signInLetter(w, number).Code(w),
	}).GetUser()
	Equal(t, "the number that an older app shows", proved.GetPhoneNumber(), number)
	Equal(t, "whether an older app shows it as proved", proved.GetPhoneVerified(), true)
	keptEnters(old, acme)
}

// keptOneCount guesses a password by the older call and by the newer in turn. The address waits after as many wrong
// ones as it would by one of them, and then for both.
func keptOneCount(t *testing.T) {
	w := New(t)
	alice := w.Person(keptOwn)
	laptop := alice.SignUp()
	password := laptop.SetPassword(keptSecret)
	old, phone := alice.Device("Old app"), alice.Device("Phone")
	const guess = "three umbrellas in the hallway"
	guesses := func(times int) (older, newer *Refusal) {
		t.Helper()
		for i := range times {
			if i%2 == 0 {
				older = Refused(w, old.PasswordLogin, &pb.PasswordLoginRequest{Email: keptOwn, Password: guess},
					connect.CodeUnauthenticated, refusal.PasswordAnswerWrong)
				continue
			}
			newer = phone.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: keptOwn, Secret: guess})
		}
		return older, newer
	}

	// One fewer than the limit locks nothing, and the right one begins the count again.
	guesses(config.DefaultLoginMaxFailedAttempts - 1)
	keptHolds(old, keptByPassword(old))

	older, newer := guesses(config.DefaultLoginMaxFailedAttempts)
	keptSays(w, "a wrong password", older, "invalid credentials")
	right := &pb.PasswordLoginRequest{Email: keptOwn, Password: keptSecret}
	attackAlike(w, "the right password by the older call, after too many wrong ones",
		Refused(w, old.PasswordLogin, right, connect.CodeUnauthenticated, refusal.PasswordAnswerWrong), older)
	attackAlike(w, "the right password by the newer calls, after too many wrong ones",
		phone.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, password), newer)
	laptop.Works()

	w.Pass(config.DefaultLoginLockoutSeconds*time.Second + time.Second)
	keptHolds(old, keptByPassword(old))
	phone.SignIn(password)
}

// keptCodesApart has a code of the newer calls typed into an older app, and the other way round. Neither opens
// anything, and each still works where it belongs.
func keptCodesApart(t *testing.T) {
	w := New(t)
	alice := w.Person(keptOwn)
	alice.SignUp()
	w.Pass(codeEvery)
	old, phone := alice.Device("Old app"), alice.Device("Phone")
	refused := func(code string, reason refusal.Reason) {
		t.Helper()
		typed := &pb.VerifyEmailLoginCodeRequest{Email: keptOwn, Code: code}
		keptSays(w, "a code of the newer calls", Refused(w, old.VerifyEmailLoginCode, typed, connect.CodeUnauthenticated, reason),
			"email login code is invalid or expired")
	}

	typed := &Typed{Name: keptOwn}
	begun := phone.Begin(typed, pb.ProofUse_PROOF_USE_SIGN_IN)
	newer := signInLetter(w, keptOwn).Code(w)
	refused(newer, refusal.ProofNotFound)

	w.Pass(codeEvery)
	older := keptCode(old, keptOwn)
	for older == newer { // Two codes may be the same by chance, and then nothing tells them apart.
		w.Pass(codeEvery)
		older = keptCode(old, keptOwn)
	}
	refused(newer, refusal.CodeWrong)
	typed.Code = older
	Refused(w, phone.FinishProof, begun.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)

	typed.Code = newer
	attachedOpened(phone, begun.Finish())
	keptHolds(old, Do(w, old.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: keptOwn, Code: older}))
}

// keptResets forgets a password. A link goes to her own address, and none to the one that Acme runs: whoever reads
// Acme's mail would get her account with it. The answer is the same, so nobody learns by it whose an address is.
func keptResets(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	laptop := doorsColleague(acme, keptOwn, keptWork)
	laptop.SetPassword(keptSecret)
	old := laptop.Person.Device("Old app")
	keptHolds(old, keptByPassword(old))
	w.Pass(codeEvery)

	before := len(w.Post.To(keptWork))
	for _, address := range []string{keptWork, keptOwn} {
		answer := Do(w, old.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: address})
		Equal(t, "what is said of a new password for "+address, answer, &pb.RequestPasswordResetResponse{})
	}
	Equal(t, "how many letters for a new password came by Acme's mail", len(w.Post.To(keptWork))-before, 0)

	const another = "Five umbrellas and a raincoat! 7"
	link := signInToken(w, signInLetter(w, keptOwn).Link(w))
	w.secret("the link for a new password", link)
	w.secret("the next password of "+keptOwn, another)
	confirmed := &pb.ConfirmPasswordResetRequest{Token: link, NewPassword: another}
	Do(w, old.ConfirmPasswordReset, confirmed)
	for _, d := range []*Device{laptop, old} {
		d.Over("password_changed")
	}
	Refused(w, old.ConfirmPasswordReset, confirmed, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
	Refused(w, old.PasswordLogin, &pb.PasswordLoginRequest{Email: keptOwn, Password: keptSecret},
		connect.CodeUnauthenticated, refusal.PasswordAnswerWrong)
	keptHolds(old, Do(w, old.PasswordLogin, &pb.PasswordLoginRequest{Email: keptOwn, Password: another}))
	keptEnters(old, acme)
}

// keptCompanysOwnPage is a company that has its addresses proved by its own sign-in alone. An older app has no word for
// that. It is told to open the product's page, for every address on the company's domain alike, and not that a code is
// on its way.
func keptCompanysOwnPage(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	laptop := doorsColleague(acme, keptOwn, keptWork)
	alice := laptop.Person
	idp := acme.Admin().OwnSignIn(false)
	acme.Admin().SetRule(func(r *pb.TenantRule) { r.AddressWays = []pb.Way{pb.Way_WAY_COMPANY} })
	w.Pass(codeEvery)

	old, phone := alice.Device("Old app"), alice.Device("Phone")
	before := len(w.Post.To(keptWork))
	refused := map[string]*Refusal{}
	for _, address := range []string{keptWork, "nobody@acme.example"} {
		refused[address] = Refused(w, old.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: address},
			connect.CodeFailedPrecondition, refusal.ProofWayNotTaken)
	}
	keptSays(w, "a code to an address of Acme's", refused[keptWork],
		"Your organization does not allow this way of signing in. Open the product's sign-in page to go on.")
	attackAlike(w, "a code to an address of Acme's", refused[keptWork], refused["nobody@acme.example"])
	Equal(t, "how many letters came to her address at Acme", len(w.Post.To(keptWork))-before, 0)

	// The page is told where to go instead, and that opens her account.
	asked := phone.CannotBegin(alice.Code(keptWork), pb.ProofUse_PROOF_USE_SIGN_IN,
		connect.CodeFailedPrecondition, refusal.ProofWayNotTaken)
	Asks(t, asked.Steps(), pb.Way_WAY_COMPANY)
	phone.SignIn(idp.Account(keptWork))
	w.Pass(codeEvery)
	keptHolds(old, keptByCode(old, keptOwn))
}

// keptHeld gets back into an account by the address that is kept for that, with an older app. For a while the session
// may read the account and change nothing of it, and the older calls say so in a word that the app looks for.
func keptHeld(t *testing.T) {
	w := New(t, Set("recovery_emails.enabled", true))
	w.secret("the password that nobody has", keptSecret)
	const back = "alice@example.org"
	alice := w.Person(keptOwn, back)
	laptop := alice.SignUp()
	Do(w, laptop.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: laptop.Shown(alice.Code(back)), Use: pb.IdentifierUse_IDENTIFIER_USE_RECOVERY,
	})
	w.Pass(codeEvery)
	old := alice.Device("Old app")
	keptHolds(old, keptByCode(old, back))

	const code, reason = connect.CodeFailedPrecondition, refusal.CallerInHold
	for what, refused := range map[string]*Refusal{
		"another address": Refused(w, old.RequestEmailChange, &pb.RequestEmailChangeRequest{
			NewEmail: "alice@example.net", CurrentPassword: keptSecret,
		}, code, reason),
		"a number": Refused(w, old.RequestPhoneVerification, &pb.RequestPhoneVerificationRequest{
			PhoneNumber: "+447700900123",
		}, code, reason),
		"a number taken off": Refused(w, old.RemovePhone, &pb.RemovePhoneRequest{}, code, reason),
	} {
		if !strings.HasPrefix(refused.Says, "recovery_hold:") {
			t.Errorf("%s: an older app looks for the word recovery_hold, and is told %q", what, refused.Says)
		}
		hold, _ := refused.Detail.(*pb.RecoveryHoldDetails)
		if until := hold.GetHoldUntil(); until <= w.Clock.Now().UnixMilli() {
			t.Errorf("%s: an older app is told that it may go on from %d, which is over", what, until)
		}
	}

	Do(w, old.ListLinkedIdentities, &pb.ListLinkedIdentitiesRequest{})
	listed := Do(w, old.ListRecoveryEmails, &pb.ListRecoveryEmailsRequest{})
	Equal(t, "how many addresses the list has that get the account back", len(listed.GetRecoveryEmails()), 1)
	if until := listed.GetHoldUntil(); until <= w.Clock.Now().UnixMilli() {
		t.Errorf("the list says that the account is held until %d, which is over", until)
	}
	laptop.Works()
}

// keptSameTraces has Alice sign up and in by the older calls, and Bob do the same by the newer ones. The product's
// staff read the same of both, and its listeners hear the same. What the older app called is written by name.
func keptSameTraces(t *testing.T) {
	w := New(t)
	const bobs = "bob@example.com"
	alice, bob := w.Person(keptOwn), w.Person(bobs)

	old := alice.Device("Old app")
	keptHolds(old, keptByCode(old, keptOwn))
	w.Pass(codeEvery)
	right := keptCode(old, keptOwn)
	Refused(w, old.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: keptOwn, Code: signInWrong(right)},
		connect.CodeUnauthenticated, refusal.CodeWrong)
	keptHolds(old, Do(w, old.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: keptOwn, Code: right}))
	alice.Device("Laptop").SetPassword(keptSecret)
	keptHolds(old, keptByPassword(old))

	phone := bob.Device("Phone")
	phone.SignUp(bob.Code(bobs))
	w.Pass(codeEvery)
	typed := &Typed{Name: bobs}
	begun := phone.Begin(typed, pb.ProofUse_PROOF_USE_SIGN_IN)
	right = signInLetter(w, bobs).Code(w)
	typed.Code = signInWrong(right)
	Refused(w, phone.FinishProof, begun.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	typed.Code = right
	attachedOpened(phone, begun.Finish())
	phone.SignIn(bob.Device("Laptop").SetPassword(keptSecret))

	staff := w.Product.Staff("admin")
	lines := keptLines(staff, alice)
	Equal(t, "what the product's staff read of both", lines, keptLines(staff, bob))
	if !slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, "login_success ") }) {
		t.Errorf("the product's staff read nothing of a sign-in by an older app: %q", lines)
	}
	heard := keptEvents(w, alice)
	Equal(t, "what the product's listeners hear of both", heard, keptEvents(w, bob))
	Equal(t, "whether they hear of an account that an older app made", slices.Contains(heard, "user.created"), true)

	// Only a call that goes one day is counted, and also when it was refused.
	for call, times := range map[string]int{
		"RequestEmailLoginCode": 2, "VerifyEmailLoginCode": 3, "PasswordLogin": 1, "StartProof": 0, "FinishProof": 0,
	} {
		Equal(t, "how often the log has "+call+" as an older call", w.Log.Count("older_call", "call", call), times)
	}
	Equal(t, "how many of them it has as refused", w.Log.Count("older_call", "code", connect.CodeUnauthenticated.String()), 1)
}

// keptLines are the lines of the audit list about somebody, without the ids of a session and a proof, which differ each
// time.
func keptLines(staff *Device, about *Person) []string {
	w := staff.w
	w.T.Helper()
	listed := Do(w, staff.ListAuditEvents, &pb.ListAuditEventsRequest{TargetUserId: about.ID, Limit: 500}).GetEvents()
	lines := make([]string, len(listed))
	for i, line := range listed {
		details := map[string]any{}
		if err := json.Unmarshal([]byte(line.GetDetails()), &details); err != nil {
			w.T.Fatalf("reading the details of the line %q on the audit list: %v", line.GetEventType(), err)
		}
		delete(details, "sid")
		delete(details, "proof_id")
		lines[i] = fmt.Sprintf("%s %t %v", line.GetEventType(), line.GetSuccess(), details)
	}
	slices.Sort(lines)
	return lines
}

// keptEvents are the types of what the product's listeners heard about somebody.
func keptEvents(w *World, about *Person) []string {
	w.T.Helper()
	heard := guestHeard(w, "", about)
	types := make([]string, len(heard))
	for i, event := range heard {
		types[i] = event.Type
	}
	slices.Sort(types)
	return types
}

// keptFollowers reads the table the service answers its calls by. An older call that goes names the one that does its
// work, which stays.
func keptFollowers(t *testing.T) {
	going := 0
	for call, asks := range identity.Asks {
		if asks.Goes == "" {
			continue
		}
		going++
		follower, there := identity.Asks[asks.As]
		if !there || follower.Goes != "" {
			t.Errorf("%s goes, and names %q to call instead, which is no call that stays", call, asks.As)
		}
	}
	if going == 0 {
		t.Error("no call goes, so nothing tells the makers of an older app what to call instead")
	}
}
