//go:build e2e

package ways

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/oauth"
)

// TestAMailedLinkIsOpenedBySomebodyElse opens a sign-in link anywhere but in the app that asked for it.
func TestAMailedLinkIsOpenedBySomebodyElse(t *testing.T) {
	t.Parallel()
	w := New(t)
	const own, his = "alice@example.com", "mallory@example.com"
	meadow := w.Another("Meadow")
	alice, mallory := w.Person(own), w.Person(his)
	laptop, desk := alice.SignUp(), mallory.SignUp()
	w.Pass(time.Minute)
	phone, tablet, stolen := alice.Device("Phone"), alice.Device("Tablet"), mallory.Device("Mallory's phone")
	before := attackSignSessions(laptop)
	hers := attackSignAsks(phone, own, signInPage)

	attackSignScanned(w, hers.link, own, hers.code, hers.token)
	stranger := w.client(w.Product.Host, nil)
	for who, opens := range map[string]Client{"a scanner": stranger, "Mallory": stolen, "she, on another device,": tablet} {
		opened := Refused(w, opens.FinishProof, signInOpened(nil, hers.token), connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
		nobodys := Refused(w, opens.FinishProof, signInOpened(nil, randomHex(32)), connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
		attackAlike(w, who+" opens the link", opened, nobodys)
	}

	mine := attackSignAsks(stolen, his, signInPage)
	w.Pass(time.Minute)
	forHers := attackSignAsks(stolen, own, signInPage)
	for name, asked := range map[string]*Proof{"his address": mine.asked, "her address": forHers.asked} {
		opened := Refused(w, stolen.FinishProof, signInOpened(asked, hers.token), connect.CodeUnauthenticated, refusal.CodeWrong)
		nobodys := Refused(w, stolen.FinishProof, signInOpened(asked, randomHex(32)), connect.CodeUnauthenticated, refusal.CodeWrong)
		attackAlike(w, "her link in a sign-in he began for "+name, opened, nobodys)
	}

	for _, d := range []*Device{phone, laptop} {
		Refused(w, d.FinishProof, signInOpened(nil, mine.token), connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
	}
	Refused(w, phone.FinishProof, signInOpened(hers.asked, mine.token), connect.CodeUnauthenticated, refusal.CodeWrong)
	laptop.Works()

	Refused(w, phone.FinishProof, signInOpened(hers.asked, signInWrong(hers.token)), connect.CodeUnauthenticated, refusal.CodeWrong)

	const elsewhere = "https://app.meadow.example/signed-in"
	abroad := attackSignAsks(meadow.Person(own).Device("Phone"), own, elsewhere)
	Refused(w, phone.FinishProof, signInOpened(hers.asked, abroad.token), connect.CodeUnauthenticated, refusal.CodeWrong)
	Refused(w, phone.FinishProof, signInOpened(abroad.asked, abroad.token), connect.CodeUnauthenticated, refusal.ProofNotFound)
	w.Pass(time.Minute)
	phone.CannotBegin(&Typed{Name: own}, attackSignUse, connect.CodeInvalidArgument, refusal.ReturnNotAllowed,
		func(r *pb.StartProofRequest) { r.RedirectUri = elsewhere })

	var session *pb.SignedIn
	for range 2 { // An app that lost the answer sends the link again.
		session = Do(w, phone.FinishProof, signInOpened(hers.asked, hers.token)).GetSignedIn()
		Equal(t, "the account her link opens for her", session.GetUser().GetId(), alice.ID)
	}
	phone.holds(session.GetAccessToken(), session.GetRefreshToken())
	phone.Works()
	Equal(t, "how many sessions were opened with her link", attackSignSessions(laptop)-before, 1)
	w.Pass(time.Minute + time.Second)
	Refused(w, phone.FinishProof, signInOpened(hers.asked, hers.token), connect.CodeUnauthenticated, refusal.ProofUsed)
	Refused(w, phone.FinishProof, &pb.FinishProofRequest{
		ProofId: hers.asked.Asked.GetProofId(), Answer: &pb.FinishProofRequest_Code{Code: hers.code},
	}, connect.CodeUnauthenticated, refusal.ProofUsed)

	attackSignConfirmsHis(desk, laptop)
}

// attackSignConfirmsHis has the link that adds an address, which needs no code beside it, opened by somebody it was sent
// to on purpose. Only the account that asked can use it.
func attackSignConfirmsHis(his, hers *Device) {
	w := his.w
	w.T.Helper()
	const added = "mallory@fay.example"
	his.SetPassword("A kettle and two spoons! 7")
	Do(w, his.RequestEmailChange, &pb.RequestEmailChangeRequest{NewEmail: added, CurrentPassword: "A kettle and two spoons! 7"})
	confirm := &pb.ConfirmEmailChangeRequest{Token: signInToken(w, signInLetter(w, added).Link(w))}

	Refused(w, hers.ConfirmEmailChange, confirm, connect.CodeUnauthenticated, refusal.ProofNotFound)
	Refused(w, w.client(w.Product.Host, nil).ConfirmEmailChange, confirm, connect.CodeUnauthenticated, refusal.MissingBearer)
	if hers.Has(added) != nil {
		w.T.Errorf("a link that somebody was sent on purpose gave their account the address %s", added)
	}
	Do(w, his.ConfirmEmailChange, confirm)
	if his.Has(added) == nil {
		w.T.Errorf("a link that was opened by others first no longer gives its own account %s", added)
	}
}

// TestACodeOrAnswerIsUsedTwice shows the same authenticator code, recovery code, mailed code and passkey answer a
// second time.
func TestACodeOrAnswerIsUsedTwice(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		uses func(*World)
	}{
		{"a code of an authenticator", attackSignAuthenticatorTwice},
		{"a code of an authenticator in the older calls and the newer", attackSignOlderAndNewer},
		{"a recovery code whose write fails", attackSignRecoveryCut},
		{"the answer of a passkey and a mailed code", attackSignAnswerTwice},
		{"the code of a provider and the answer of a company", attackSignPageTwice},
		{"a mailed code in another place", attackSignCodeElsewhere},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.uses(New(t, Servers(2)))
		})
	}
}

// attackSignTwoSteps is somebody whose account asks for a password and a code of an authenticator.
func attackSignTwoSteps(w *World) (laptop *Device, password Key, app *Authenticator) {
	w.T.Helper()
	laptop = w.Person("alice@example.com").SignUp()
	password = laptop.SetPassword(attackSignSecret)
	laptop.Recently()
	return laptop, password, laptop.MakeAuthenticator()
}

// attackSignAuthenticatorTwice has Mallory type what he saw on the screen of an authenticator: the code that was just
// used, the one of the half minute before it, and one at the moment she types it.
func attackSignAuthenticatorTwice(w *World) {
	w.T.Helper()
	laptop, password, app := attackSignTwoSteps(w)
	alice, stolen := laptop.Person, w.Person().Device("Mallory's phone")
	refused := func(code string) *Refusal {
		w.T.Helper()
		return stolen.CannotSignIn(connect.CodeUnauthenticated, refusal.CodeWrong, password, attackSignCaught(code))
	}

	alice.Device("Phone").SignIn(password, app)
	atOnce := refused(app.Same())
	w.Pass(authenticatorSeconds * time.Second)
	after := refused(app.Same())

	w.Pass(authenticatorSeconds * time.Second)
	skipped, err := authenticatorCode(app.Secret, w.Clock.Now())
	if err != nil {
		w.T.Fatalf("reading the code of an authenticator: %v", err)
	}
	w.secret("a code of an authenticator", skipped)
	w.Pass(authenticatorSeconds * time.Second)
	alice.Device("Tablet").SignIn(password, app)
	before := refused(skipped)
	for when, one := range map[string]*Refusal{"half a minute after it was used": after, "that was shown before the used one": before} {
		attackAlike(w, "an authenticator's code "+when, one, atOnce)
	}

	watch := alice.Device("Watch")
	hers, his := attackSignFirst(watch, password), attackSignFirst(stolen, password)
	seen := attackSignCaught(app.Now())
	attackSignOnce(alice, "one code of an authenticator",
		attackSignTry(attackSignSecond(watch, hers, seen)),
		attackSignTry(attackSignSecond(stolen, his, seen)))
}

// attackSignOlderAndNewer uses one code of an authenticator in the call apps used before and in the one they use now.
func attackSignOlderAndNewer(w *World) {
	w.T.Helper()
	laptop, password, app := attackSignTwoSteps(w)
	alice, old := laptop.Person, laptop.Person.Device("Old app")
	older := func(code string) *pb.VerifyTotpRequest {
		w.T.Helper()
		begun := Do(w, old.PasswordLogin, &pb.PasswordLoginRequest{Email: alice.Names[0], Password: attackSignSecret})
		if !begun.GetTotpRequired() || begun.GetAccessToken() != "" {
			w.T.Fatal("a password alone signs in by the older call, and the account has an authenticator")
		}
		return &pb.VerifyTotpRequest{LoginChallengeId: begun.GetLoginChallengeId(), Code: code}
	}

	alice.Device("Phone").SignIn(password, app)
	Refused(w, old.VerifyTotp, older(app.Same()), connect.CodeUnauthenticated, refusal.CodeWrong)
	opened := Do(w, old.VerifyTotp, older(app.Now())).GetUser().GetId()
	Equal(w.T, "the account the older call opens", opened, alice.ID)
	alice.Device("Tablet").CannotSignIn(connect.CodeUnauthenticated, refusal.CodeWrong, password, attackSignCaught(app.Same()))

	watch := alice.Device("Watch")
	first := attackSignFirst(watch, password)
	seen := app.Now()
	begun := older(seen)
	attackSignOnce(alice, "one code in an older call and a newer",
		attackSignTry(attackSignSecond(watch, first, attackSignCaught(seen))),
		func() (string, *Refusal) {
			answer, refused := Try(w, old.VerifyTotp, begun)
			return answer.GetUser().GetId(), refused
		})
}

// attackSignRecoveryCut signs in with a recovery code while the database cannot write that it is used. A code that
// opened the account and is not used up would open it again.
func attackSignRecoveryCut(w *World) {
	w.T.Helper()
	laptop, password, app := attackSignTwoSteps(w)
	phone, code := laptop.Person.Device("Phone"), RecoveryCode(app.Recovery[0])
	before := attackSignSessions(laptop)
	proof := attackSignSecond(phone, attackSignFirst(phone, password), code)

	mend := attackSignBreaks(w, "recovery_codes")
	answer, refused := proof.Try()
	mend()
	if refused == nil {
		w.T.Fatalf("a recovery code that could not be used up led to %s", ledTo(answer))
	}
	Equal(w.T, "how a write that failed is answered", refused.Code, connect.CodeInternal)
	Equal(w.T, "how many sessions a recovery code opened that was not used up", attackSignSessions(laptop)-before, 0)

	phone.SignIn(password, code)
	laptop.Person.Device("Tablet").CannotSignIn(connect.CodeUnauthenticated, refusal.CodeWrong, password, code)
	attackSignRecoveryAtOnce(laptop.Person, password, RecoveryCode(app.Recovery[1]))
}

// attackSignRecoveryAtOnce types one recovery code in two sign-ins at the same moment.
func attackSignRecoveryAtOnce(whose *Person, password Key, code RecoveryCode) {
	whose.w.T.Helper()
	var tries []func() (string, *Refusal)
	for _, name := range []string{"Watch", "Television"} {
		d := whose.Device(name)
		tries = append(tries, attackSignTry(attackSignSecond(d, attackSignFirst(d, password), code)))
	}
	attackSignOnce(whose, "one recovery code", tries...)
}

// attackSignAnswerTwice sends one answer again: at once, a little later as an app does that lost the answer, and after
// that. Then somebody who caught a passkey's answer sends it for a sign-in of their own.
func attackSignAnswerTwice(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	alice := w.Person(own)
	laptop := alice.SignUp()
	passkey := laptop.MakePasskey("Laptop")
	w.Pass(time.Minute)
	for _, tt := range []struct {
		what string
		key  Key
	}{
		{"a mailed code", alice.Code(own)},
		{"a passkey's answer", &Again{Key: passkey}},
	} {
		phone, before := alice.Device("Phone"), attackSignSessions(laptop)
		sent := phone.Begin(tt.key, attackSignUse).answering(nil)
		for _, refused := range AtOnce(w, 2, func(int) *Refusal {
			_, refused := Try(w, phone.FinishProof, sent)
			return refused
		}) {
			if refused != nil {
				w.T.Errorf("%s sent twice at once was refused: %v, %s (%s)", tt.what, refused.Code, refused.Says, refused.Reason)
			}
		}
		Equal(w.T, "whose session "+tt.what+" opens when it is sent again", Do(w, phone.FinishProof, sent).GetSignedIn().GetUser().GetId(), alice.ID)
		Equal(w.T, "how many sessions "+tt.what+" opens that was sent three times", attackSignSessions(laptop)-before, 1)
		w.Pass(time.Minute + time.Second)
		Refused(w, phone.FinishProof, sent, connect.CodeUnauthenticated, refusal.ProofUsed)
	}

	stolen := w.Person().Device("Mallory's phone")
	caught := &Again{Key: passkey}
	hers, his := alice.Device("Watch").Begin(caught, attackSignUse), stolen.Begin(caught, attackSignUse)
	hers.Finish()
	Refused(w, stolen.FinishProof, his.answering(nil), connect.CodeUnauthenticated, refusal.PasskeyWrong)

	caught = &Again{Key: passkey}
	attackSignOnce(alice, "one answer of a passkey",
		attackSignTry(alice.Device("Watch").Begin(caught, attackSignUse)), attackSignTry(stolen.Begin(caught, attackSignUse)))
}

// attackSignPageTwice sends what a provider's page and a company's came back with to a second sign-in, as somebody does
// who caught it on its way: as it was, and as if it had been asked for there.
func attackSignPageTwice(w *World) {
	w.T.Helper()
	alice, stolen := w.Person("alice@example.com"), w.Person().Device("Mallory's phone")
	google := w.Provider("google").Account("alice@mail.example")
	alice.SignUp().Add(google)
	bob := w.Person("bob@acme.example")
	acme := w.Company("Acme", bob, "acme.example")
	for _, tt := range []struct {
		what   string
		whose  *Person
		at     *Account
		state  string
		reason refusal.Reason
	}{
		{"a provider's code", alice, google, "state", refusal.ProviderAnswerInvalid},
		{"a company's answer", bob, acme.Admin().OwnSignIn(true).Account("bob@acme.example"), "RelayState", refusal.ConnectionAnswerUnasked},
	} {
		phone, caught := tt.whose.Device("Phone"), &Again{Key: tt.at}
		hers, his := phone.Begin(caught, attackSignUse), stolen.Begin(caught, attackSignUse)
		if answer := hers.Finish(); answer.GetSignedIn().GetUser().GetId() != tt.whose.ID {
			w.T.Fatalf("%s led whoever it is for to %s", tt.what, ledTo(answer))
		}
		sent := his.answering(nil)
		Refused(w, stolen.FinishProof, sent, connect.CodeUnauthenticated, tt.reason)
		sent.GetRedirect().State = attackSignState(his, tt.state)
		Refused(w, stolen.FinishProof, sent, connect.CodeUnauthenticated, tt.reason)
		w.Pass(time.Minute + time.Second)
		Refused(w, phone.FinishProof, hers.answering(nil), connect.CodeUnauthenticated, refusal.ProofUsed)
	}
}

// attackSignCodeElsewhere types the code of one sign-in everywhere else a code is asked for. It is good for that sign-in
// alone, and still is afterwards.
func attackSignCodeElsewhere(w *World) {
	w.T.Helper()
	const own, his = "alice@example.com", "mallory@example.com"
	alice, mallory := w.Person(own), w.Person(his)
	laptop := alice.SignUp()
	mallory.SignUp()
	abroad := w.Another("Meadow").Person(own).Device("Phone")
	w.Pass(time.Minute)
	phone, stolen := alice.Device("Phone"), mallory.Device("Mallory's phone")
	typed := &Typed{Name: own}
	asked := phone.Begin(typed, attackSignUse)
	typed.Code = signInLetter(w, own).Code(w)

	for _, other := range []struct {
		what string
		d    *Device
		name string
		use  pb.ProofUse
		wait Span
	}{
		{"a sign-in to another account", stolen, his, attackSignUse, 0},
		{"a sign-in to another product", abroad, own, attackSignUse, 0},
		{"an address she adds", laptop, "alice@mail.example", pb.ProofUse_PROOF_USE_ONE_CALL, 0},
		{"one change of hers", laptop, own, pb.ProofUse_PROOF_USE_ONE_CALL, time.Minute},
		{"a session she has", laptop, own, pb.ProofUse_PROOF_USE_SESSION, time.Minute},
		{"another sign-in of hers", phone, own, attackSignUse, time.Minute},
	} {
		w.Pass(other.wait)
		proof := other.d.Begin(&Typed{Name: other.name, Code: typed.Code}, other.use)
		if _, refused := proof.Try(); refused == nil || refused.Code != connect.CodeUnauthenticated || refused.Reason != refusal.CodeWrong {
			w.T.Errorf("the code of a sign-in was typed for %s, and was not refused as a wrong one", other.what)
		}
	}
	Refused(w, abroad.FinishProof, asked.answering(nil), connect.CodeUnauthenticated, refusal.ProofNotFound)
	Equal(w.T, "the account the code opens where it was asked for", asked.Finish().GetSignedIn().GetUser().GetId(), alice.ID)

	w.Pass(time.Minute)
	change := &Typed{Name: own}
	once := laptop.Begin(change, pb.ProofUse_PROOF_USE_ONE_CALL)
	change.Code = signInLetter(w, own).Code(w)
	for _, d := range []*Device{alice.Device("Tablet"), stolen} {
		Refused(w, d.FinishProof, once.answering(nil), connect.CodeUnauthenticated, refusal.ProofOfAnotherSession)
	}
	if once.Finish().GetProved() == nil {
		w.T.Error("a code for one change no longer counts for it, after others tried it")
	}
}

// TestCodesAreGuessed runs through codes and passwords by brute force.
func TestCodesAreGuessed(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		with []Option
		uses func(*World)
	}{
		{"one address from many networks", []Option{Servers(2)}, attackSignFromManyNetworks},
		{"many guesses at one moment", []Option{Servers(2)}, attackSignGuessesAtOnce},
		{"the older calls and the newer", []Option{Servers(2)}, attackSignGuessesOldAndNew},
		{"many addresses from one network", []Option{Host(attackSignFewCalls)}, attackSignOneNetwork},
		{"a password", nil, attackSignGuessesPassword},
		{"the second step of somebody whose password is known", nil, attackSignGuessesSecond},
		{"the code that sets an account up", attackedMayMakeAccounts(), attackSignGuessesSetUp},
		{"the link for a new password", nil, attackSignGuessesReset},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.uses(New(t, tt.with...))
		})
	}
}

// attackSignGuesser is somebody who guesses, and comes from another network with every call.
type attackSignGuesser struct {
	who      *Person
	networks int
	guessed  map[string]int // How many wrong codes each name took.
	wrong    *Refusal       // How the last of them was refused.
}

// attackSignMallory is a guesser who has made no guess yet.
func attackSignMallory(w *World) *attackSignGuesser {
	return &attackSignGuesser{who: w.Person(), guessed: map[string]int{}}
}

// comes is the guesser on the next network.
func (g *attackSignGuesser) comes() *Device {
	g.networks++
	return g.who.Device("Browser " + strconv.Itoa(g.networks))
}

// guesses asks for a code to a name, and types wrong ones until that sign-in takes no more. It returns why no code was
// sent, where none was.
func (g *attackSignGuesser) guesses(name string) *Refusal {
	w := g.who.w
	w.T.Helper()
	d, typed := g.comes(), &Typed{Name: name}
	asked, refused := Try(w, d.StartProof, d.beginning(typed, attackSignUse))
	if refused != nil {
		return refused
	}
	proof := d.begun(typed, asked)
	typed.Code = signInWrong(signInLetter(w, name).Code(w))
	for range signInTries {
		g.wrong = Refused(w, g.comes().FinishProof, proof.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
		g.guessed[name]++
	}
	return nil
}

// attackSignOwn begins a sign-in to somebody's own account, with the code of it read and not typed yet.
func attackSignOwn(d *Device, name string) *Proof {
	d.w.T.Helper()
	typed := &Typed{Name: name}
	proof := d.Begin(typed, attackSignUse)
	typed.Code = signInLetter(d.w, name).Code(d.w)
	return proof
}

// attackSignFromManyNetworks guesses the codes that go to her address, and those that go to one nobody has, until none
// goes there any more. What stops is that way in to that name, for whoever tries it. Her other ways stay open.
func attackSignFromManyNetworks(w *World) {
	w.T.Helper()
	const own, number, nobodys = "alice@example.com", "+447700900123", "nobody@example.com"
	alice := w.Person(own, number)
	laptop := alice.SignUp()
	laptop.Add(alice.Code(number))
	passkey := laptop.MakePasskey("Laptop")

	g, phone := attackSignMallory(w), alice.Device("Phone")
	var hers *Proof
	var stopped, nobodysStopped *Refusal
	for round := 0; stopped == nil; round++ {
		if round > config.DefaultCodeGuessBudget {
			w.T.Fatalf("a name took %d wrong codes, and gets another code still", g.guessed[own])
		}
		w.Pass(time.Minute)
		if g.guessed[own] == config.DefaultCodeGuessBudget-signInTries {
			hers = attackSignOwn(phone, own)
			w.Pass(time.Minute)
		}
		stopped, nobodysStopped = g.guesses(own), g.guesses(nobodys)
	}
	if stopped.Code != connect.CodeResourceExhausted || stopped.Reason != refusal.ProofTooManyGuesses {
		w.T.Errorf("a name that took too many wrong codes is refused another with %v (%s)", stopped.Code, stopped.Reason)
	}
	if nobodysStopped == nil {
		w.T.Fatal("a name nobody has takes more wrong codes than one that somebody has")
	}
	attackAlike(w, "one more code after too many wrong ones", stopped, nobodysStopped)
	Equal(w.T, "how many wrong codes a name takes at two servers together", g.guessed[own], config.DefaultCodeGuessBudget)
	if chances := int(math.Pow10(codeDigits)); g.guessed[own]*10_000 >= chances {
		w.T.Errorf("a name takes %d guesses at a code that is one of %d", g.guessed[own], chances)
	}

	if hers == nil {
		w.T.Fatalf("a name took no more than %d wrong codes, and no sign-in of its holder's was open meanwhile", g.guessed[own])
	}
	right := hers.answering(nil)
	for _, d := range []*Device{phone, phone, g.comes(), g.comes()} { // Each server is asked twice.
		refused := Refused(w, d.FinishProof, right, connect.CodeUnauthenticated, refusal.ProofTooManyGuesses)
		attackAlike(w, "a right code after too many wrong ones", refused, g.wrong)
	}

	alice.Device("Watch").SignIn(passkey)
	alice.Device("Tablet").SignIn(alice.Code(number))
	laptop.Works()
	w.Pass(config.CodeGuessWindow)
	alice.Device("New phone").SignIn(alice.Code(own))
}

// attackSignGuessesAtOnce sends all the wrong codes a name takes at the same moment, for several sign-ins and at two
// servers. Each of them counts, so the right one that follows is refused.
func attackSignGuessesAtOnce(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	alice, stolen := w.Person(own), w.Person().Device("Mallory's phone")
	alice.SignUp()
	var guesses []*pb.FinishProofRequest
	for len(guesses) < config.DefaultCodeGuessBudget {
		w.Pass(time.Minute)
		typed := &Typed{Name: own}
		proof := stolen.Begin(typed, attackSignUse)
		typed.Code = signInWrong(signInLetter(w, own).Code(w))
		for range signInTries {
			guesses = append(guesses, proof.answering(nil))
		}
	}
	w.Pass(time.Minute)
	hers := attackSignOwn(alice.Device("Phone"), own)

	for _, refused := range AtOnce(w, len(guesses), func(i int) *Refusal {
		_, refused := Try(w, stolen.FinishProof, guesses[i])
		return refused
	}) {
		if refused == nil || refused.Code != connect.CodeUnauthenticated {
			w.T.Errorf("a wrong code at the same moment as others is answered with %v", refused)
		}
	}
	Refused(w, hers.d.FinishProof, hers.answering(nil), connect.CodeUnauthenticated, refusal.ProofTooManyGuesses)
}

// attackSignGuessesOldAndNew guesses in the calls apps used before and in those they use now. A name takes no more
// wrong codes by both together than by one.
func attackSignGuessesOldAndNew(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	alice, g := w.Person(own), attackSignMallory(w)
	alice.SignUp()
	asks := func(d *Device) string {
		w.T.Helper()
		Do(w, d.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: own})
		return signInLetter(w, own).Code(w)
	}
	for round := range config.DefaultCodeGuessBudget/signInTries - 1 {
		w.Pass(time.Minute)
		if round%2 == 1 {
			g.guesses(own)
			continue
		}
		wrong := signInWrong(asks(g.comes()))
		for range signInTries {
			Refused(w, g.comes().VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: own, Code: wrong},
				connect.CodeUnauthenticated, refusal.CodeWrong)
		}
	}

	w.Pass(time.Minute)
	newer := attackSignOwn(alice.Device("Phone"), own)
	w.Pass(time.Minute)
	old := alice.Device("Old app")
	older := asks(old)
	w.Pass(time.Minute)
	if refused := g.guesses(own); refused != nil {
		w.T.Fatalf("a name took fewer wrong codes than it may, and gets no other code: %v (%s)", refused.Code, refused.Reason)
	}

	Refused(w, newer.d.FinishProof, newer.answering(nil), connect.CodeUnauthenticated, refusal.ProofTooManyGuesses)
	Refused(w, old.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: own, Code: older},
		connect.CodeUnauthenticated, refusal.ProofTooManyGuesses)
	w.Pass(time.Minute)
	letters := len(w.Post.To(own))
	Do(w, old.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: own})
	Equal(w.T, "how many letters the older call sends to a name that took too many wrong codes", len(w.Post.To(own))-letters, 0)
}

// attackSignFew is how many calls to sign in one network may make here, before it is told to wait.
const attackSignFew = 20

// attackSignFewCalls lets one network make few calls to sign in.
func attackSignFewCalls(c *identityserver.Config) {
	c.RateLimitLoginPerIP, c.RateLimitVerifyPerIP, c.RateLimitPasswordlessPerIP = attackSignFew, attackSignFew, attackSignFew
}

// attackSignOneNetwork tries one password on one address after another, by the older call and by the newer. It is that
// network which has to wait, and nobody else.
func attackSignOneNetwork(w *World) {
	w.T.Helper()
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()
	password := laptop.SetPassword(attackSignSecret)
	mallory := w.Person()
	const guess = "One password for everybody! 7"
	for name, tries := range map[string]func(d *Device, address string) *Refusal{
		"older": func(d *Device, address string) *Refusal {
			_, refused := Try(w, d.PasswordLogin, &pb.PasswordLoginRequest{Email: address, Password: guess})
			return refused
		},
		"newer": func(d *Device, address string) *Refusal {
			start := d.beginning(Password{Name: address, Secret: guess}, attackSignUse)
			_, refused := Try(w, d.FinishProof, &pb.FinishProofRequest{Start: start, Answer: &pb.FinishProofRequest_Password{Password: guess}})
			return refused
		},
	} {
		d := mallory.Device("Mallory's laptop with the " + name + " call")
		for i := range attackSignFew + 5 {
			refused := tries(d, "somebody"+strconv.Itoa(i)+"@example.com")
			code, reason := connect.CodeUnauthenticated, refusal.PasswordAnswerWrong
			if i >= attackSignFew { // It is not looked at any more.
				code, reason = connect.CodeResourceExhausted, ""
			}
			if refused == nil || refused.Code != code || refused.Reason != reason {
				w.T.Fatalf("try %d of one password by the %s call must be refused with %v (%s), and it was: %v", i+1, name, code, reason, refused)
			}
		}
		alice.Device("Phone").SignIn(password)
		Do(w, alice.Device("Old app").PasswordLogin, &pb.PasswordLoginRequest{Email: alice.Names[0], Password: attackSignSecret})
	}
}

// attackSignGuessesPassword guesses a password until no password is looked at for the account. It is told nothing of
// that, and only that way in is closed.
func attackSignGuessesPassword(w *World) {
	w.T.Helper()
	const own, guess = "alice@example.com", "six lanterns on a bridge"
	alice, g := w.Person(own), attackSignMallory(w)
	laptop := alice.SignUp()
	password := laptop.SetPassword(attackSignSecret)
	laptop.Recently()
	passkey := laptop.MakePasskey("Laptop")
	w.Pass(time.Minute)

	var wrong *Refusal
	for i := range config.DefaultLoginMaxFailedAttempts {
		if i%2 == 1 {
			Refused(w, g.comes().PasswordLogin, &pb.PasswordLoginRequest{Email: own, Password: guess},
				connect.CodeUnauthenticated, refusal.PasswordAnswerWrong)
			continue
		}
		wrong = g.comes().CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: own, Secret: guess})
	}
	right := alice.Device("Phone").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, password)
	attackAlike(w, "the right password after too many wrong ones", right, wrong)

	alice.Device("Watch").SignIn(passkey)
	alice.Device("Tablet").SignIn(alice.Code(own))
	laptop.Works()
	w.Pass(config.DefaultLoginLockoutSeconds*time.Second + time.Second)
	alice.Device("New phone").SignIn(password)
}

// attackSignGuessesSecond knows her password and guesses what is asked after it, in one sign-in after another. A new
// sign-in gives no new guesses.
func attackSignGuessesSecond(w *World) {
	w.T.Helper()
	laptop, password, app := attackSignTwoSteps(w)
	passkey := laptop.MakePasskey("Laptop")
	stolen := w.Person().Device("Mallory's phone")
	for _, tt := range []struct {
		what  string
		right func() Key
		wrong func() Key
	}{
		{
			"codes of an authenticator",
			func() Key { return attackSignCaught(app.Now()) },
			func() Key { return attackSignCaught(signInWrong(app.Now())) },
		},
		{
			"recovery codes",
			func() Key { return RecoveryCode(app.Recovery[0]) },
			func() Key { return RecoveryCode(signInWrong(app.Recovery[0])) },
		},
	} {
		for range config.DefaultCodeGuessBudget / signInTries {
			second := attackSignSecond(stolen, attackSignFirst(stolen, password), tt.wrong())
			for range signInTries {
				Refused(w, stolen.FinishProof, second.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
			}
		}
		if on := stolen.goes([]Key{password, tt.right()}); on.refused == nil {
			w.T.Errorf("after %d wrong %s, a right one led to %s", config.DefaultCodeGuessBudget, tt.what, ledTo(on.answer))
		}
	}
	laptop.Person.Device("Watch").SignIn(passkey)
}

// attackSignGuessesSetUp guesses the code a company's administrator handed to somebody. Few wrong ones end it, and a
// name that no account has is answered as hers is.
func attackSignGuessesSetUp(w *World) {
	w.T.Helper()
	const name = "carol@acme.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	made := attackSignMakes(acme, "carol", "carol@example.com")
	g, code := attackSignMallory(w), attackSignHanded(acme, made)
	for range signInTries {
		hers := Refused(w, g.comes().SignUpWithTenantInvitation, attackSignSetsUp(name, signInWrong(code)), connect.CodeUnauthenticated, refusal.SetupCodeWrong)
		nobodys := Refused(w, g.comes().SignUpWithTenantInvitation, attackSignSetsUp("nobody@acme.example", signInWrong(code)),
			connect.CodeUnauthenticated, refusal.SetupCodeWrong)
		attackAlike(w, "a wrong code that sets an account up", hers, nobodys)
	}
	carol := w.Person("carol@example.com").Device("Phone")
	Refused(w, carol.SignUpWithTenantInvitation, attackSignSetsUp(name, code), connect.CodeUnauthenticated, refusal.SetupCodeWrong)
	w.Pass(config.DefaultLoginLockoutSeconds*time.Second + time.Second)
	Refused(w, carol.SignUpWithTenantInvitation, attackSignSetsUp(name, code), connect.CodeUnauthenticated, refusal.SetupCodeWrong)

	entered := Do(w, carol.SignUpWithTenantInvitation, attackSignSetsUp(name, attackSignHanded(acme, made)))
	Equal(w.T, "the account a code sets up that nobody guessed at", entered.GetUser().GetId(), made)
	w.secret("an access token", entered.GetAccessToken())
	w.secret("a refresh token", entered.GetRefreshToken())
}

// attackSignGuessesReset guesses what the link for a new password carries. It is too long to be guessed, so wrong ones
// do not end it: whoever could end it by guessing would keep her from a new password.
func attackSignGuessesReset(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	alice, g := w.Person(own), attackSignMallory(w)
	alice.SignUp()
	phone := alice.Device("Phone")
	Do(w, phone.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: own})
	token := signInToken(w, signInLetter(w, own).Link(w))
	if len(token) < 32 {
		w.T.Errorf("the link for a new password carries %d characters, which is few enough to guess", len(token))
	}

	made := Refused(w, g.comes().ConfirmPasswordReset, &pb.ConfirmPasswordResetRequest{Token: randomHex(32), NewPassword: attackSignSecret},
		connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
	for range config.DefaultCodeGuessBudget {
		altered := Refused(w, g.comes().ConfirmPasswordReset, &pb.ConfirmPasswordResetRequest{Token: signInWrong(token), NewPassword: attackSignSecret},
			connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
		attackAlike(w, "a link for a new password that was altered", altered, made)
	}

	Do(w, phone.ConfirmPasswordReset, &pb.ConfirmPasswordResetRequest{Token: token, NewPassword: attackSignSecret})
	w.secret("the password of "+own, attackSignSecret)
	phone.SignIn(Password{Name: own, Secret: attackSignSecret})
}

// TestAQrCodeIsShownToTheWrongEyes lures somebody into approving a new device that is not theirs.
func TestAQrCodeIsShownToTheWrongEyes(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		uses func(testing.TB)
	}{
		{"by somebody who has no number to type", attackSignLured},
		{"by two accounts at once", attackSignApprovedTwice},
		{"by a session that only a company opened", attackSignApprovedInACompany},
		{"by a child", attackSignApprovedByAChild},
		{"late, or by somebody who signs out at once", attackSignApprovedLate},
		{"and asked about by somebody else", attackSignPolledByOthers},
		{"and has what the approver had, for as long", attackSignApprovedWithProofs},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.uses(t)
		})
	}
}

// attackSignLured has Mallory send Alice the code of a sign-in on his own phone, which he calls her laptop. She is shown
// whose words that name is and where the phone is, and has no number to type.
func attackSignLured(t testing.TB) {
	t.Helper()
	w := New(t)
	alice, mallory := w.Person("alice@example.com"), w.Person()
	laptop := alice.SignUp()
	before := attackSignSessions(laptop)
	const called = "Alice's laptop"
	for _, types := range []func(number string) string{
		func(string) string { return "" },
		func(number string) string { return number + "0" },
		signInWrong,
	} {
		his := attackSignShows(mallory.Device("Mallory's phone"), called)
		if !strings.HasSuffix(his.asked.GetQrUrl(), "/"+his.asked.GetSessionId()) {
			t.Error("the picture of a sign-in holds more than which one it is")
		}
		shown := Do(w, laptop.GetQrLoginSession, &pb.GetQrLoginSessionRequest{SessionId: his.asked.GetSessionId()})
		Equal(t, "what she is shown of the other device", shown, &pb.GetQrLoginSessionResponse{
			Status:        pb.QrLoginStatus_QR_LOGIN_STATUS_PENDING,
			NewDeviceInfo: called,
			NewDeviceIp:   his.d.Network,
			ExpiresAt:     timestamppb.New(w.Clock.Now().Add(time.Duration(his.asked.GetExpiresIn()) * time.Second)),
		})
		Refused(w, laptop.ApproveQrLogin, his.approval(types(his.asked.GetNumber())), connect.CodeInvalidArgument, refusal.QRLoginNumberWrong)
		Refused(w, laptop.ApproveQrLogin, his.approval(his.asked.GetNumber()), connect.CodeFailedPrecondition, refusal.QRLoginNotPending)
		his.gets(pb.QrLoginStatus_QR_LOGIN_STATUS_REJECTED)
	}

	turnedAway := attackSignShows(mallory.Device("Mallory's tablet"), called)
	stranger := w.client(w.Product.Host, nil)
	Refused(w, stranger.ApproveQrLogin, turnedAway.approval(turnedAway.asked.GetNumber()), connect.CodeUnauthenticated, refusal.MissingBearer)
	Do(w, laptop.ApproveQrLogin, &pb.ApproveQrLoginRequest{SessionId: turnedAway.asked.GetSessionId()})
	turnedAway.gets(pb.QrLoginStatus_QR_LOGIN_STATUS_REJECTED)

	Equal(t, "how many sessions he opened", attackSignSessions(laptop)-before, 0)
	lines := Do(w, w.Product.Staff("admin").ListAuditEvents, &pb.ListAuditEventsRequest{TargetUserId: alice.ID, EventType: "qr_login_rejected"}).GetEvents()
	guessed := slices.DeleteFunc(slices.Clone(lines), func(e *pb.AuditEvent) bool { return e.GetSuccess() })
	Equal(t, "how many lines tell of a device she did not let in, and of a wrong number", []int{len(lines), len(guessed)}, []int{4, 3})
}

// attackSignApprovedTwice has two people approve one device at the same moment, each at another server. It is let into
// the account of one of them, and the other is told that it no longer waits.
func attackSignApprovedTwice(t testing.TB) {
	t.Helper()
	w := New(t, Servers(2))
	by := []*Device{w.Person("alice@example.com").SignUp(), w.Person("bob@example.com").SignUp()}
	screen := attackSignShows(w.Person().Device("Television"), "Television")
	approval := screen.approval(screen.asked.GetNumber())
	refusals := AtOnce(w, len(by), func(i int) *Refusal {
		_, refused := Try(w, by[i].ApproveQrLogin, approval)
		return refused
	})
	first := slices.Index(refusals, nil)
	if first < 0 || refusals[1-first] == nil {
		t.Fatalf("of two people who approve one device at once one must be first, and they were answered: %v", refusals)
	}
	late := refusals[1-first]
	Equal(t, "why the later of them is refused", late.Reason, refusal.QRLoginNotPending)
	Equal(t, "with which code", late.Code, connect.CodeFailedPrecondition)

	for _, decision := range []*pb.ApproveQrLoginRequest{approval, {SessionId: approval.GetSessionId()}} {
		again := Refused(w, by[1-first].ApproveQrLogin, decision, connect.CodeFailedPrecondition, refusal.QRLoginNotPending)
		attackAlike(w, "a decision on a device that was approved already", again, late)
	}
	Equal(t, "whose account the device opens", screen.enters(), by[first].Person.ID)
	for i, d := range by {
		d.Works()
		sessions := 1
		if i == first {
			sessions++
		}
		Equal(t, "how many sessions the account of "+d.Person.Names[0]+" has", attackSignSessions(d), sessions)
	}
}

// attackSignApprovedInACompany lets a device in from a session that Acme's own mail opened, and another in from that
// one. Neither opens more than Acme.
func attackSignApprovedInACompany(t testing.TB) {
	t.Helper()
	s := newAttackedMember(t)
	first := s.byQR()
	second := attackSignShows(s.mailbox.Device("Mail reader's tablet"), "Tablet")
	Refused(s.w, first.ApproveQrLogin, second.approval(second.asked.GetNumber()), connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	s.w.Pass(codeEvery)
	first.Prove(s.mailbox.Code(s.work))
	Do(s.w, first.ApproveQrLogin, second.approval(second.asked.GetNumber()))
	Equal(t, "whose account the second device opens", second.enters(), s.alice.ID)
	attackedOpensOneCompany(s, first)
	attackedOpensOneCompany(s, second.d)
}

// attackSignApprovedByAChild has a child approve another device. What is let in is the child, who still decides nothing
// about the account there.
func attackSignApprovedByAChild(t testing.TB) {
	t.Helper()
	w := New(t)
	pat := productParent(w, "pat@example.com")
	robin := pat.child("robin")
	screen := attackSignShows(robin.Person.Device("Television"), "Television")
	Do(w, robin.ApproveQrLogin, screen.approval(screen.asked.GetNumber()))
	Equal(t, "whose account the device opens", screen.enters(), robin.Person.ID)
	Equal(t, "the kind of account at the family's door", screen.d.Enter(pat.Company).Claims().Kind, identity.ClaimChild)
	Refused(w, screen.d.AddIdentifier, signInAdding("a proof of nothing"), connect.CodePermissionDenied, refusal.CallerIsChild)
}

// attackSignApprovedLate approves a device after its time, approves one that comes for its session too late, and signs
// out before a third one comes. None of them gets in.
func attackSignApprovedLate(t testing.TB) {
	t.Helper()
	w := New(t)
	alice, mallory := w.Person("alice@example.com"), w.Person()
	laptop := alice.SignUp()
	passkey := laptop.MakePasskey("Laptop")
	office := alice.Device("Office")
	office.SignIn(passkey)

	unanswered := attackSignShows(mallory.Device("Mallory's phone"), "Phone")
	w.Pass(config.DefaultQRLoginExpirySeconds * time.Second)
	Refused(w, laptop.ApproveQrLogin, unanswered.approval(unanswered.asked.GetNumber()), connect.CodeFailedPrecondition, refusal.QRLoginExpired)
	unanswered.gets(pb.QrLoginStatus_QR_LOGIN_STATUS_EXPIRED)

	forgotten := attackSignShows(mallory.Device("Mallory's tablet"), "Tablet")
	Do(w, laptop.ApproveQrLogin, forgotten.approval(forgotten.asked.GetNumber()))
	w.Pass(config.DefaultQRLoginExpirySeconds*time.Second + time.Minute)
	forgotten.gets(pb.QrLoginStatus_QR_LOGIN_STATUS_EXPIRED)

	laptop.Renew()
	regretted := attackSignShows(mallory.Device("Mallory's watch"), "Watch")
	Do(w, laptop.ApproveQrLogin, regretted.approval(regretted.asked.GetNumber()))
	laptop.SignOut()
	regretted.gets(pb.QrLoginStatus_QR_LOGIN_STATUS_EXPIRED)

	office.Renew()
	Equal(t, "how many sessions the account has afterwards", attackSignSessions(office), 1)
}

// attackSignPolledByOthers has whoever saw the code ask for the session it opens. Only the device that shows it has the
// secret that goes with it, and it gets the session once.
func attackSignPolledByOthers(t testing.TB) {
	t.Helper()
	w := New(t, Servers(2))
	alice, mallory := w.Person("alice@example.com"), w.Person()
	laptop := alice.SignUp()
	screen := attackSignShows(alice.Device("Television"), "Television")
	his := attackSignShows(mallory.Device("Mallory's phone"), "Phone")
	Do(w, laptop.ApproveQrLogin, screen.approval(screen.asked.GetNumber()))

	expired := &pb.PollQrLoginResponse{Status: pb.QrLoginStatus_QR_LOGIN_STATUS_EXPIRED}
	for what, poll := range map[string]*pb.PollQrLoginRequest{
		"without a secret":                {SessionId: screen.asked.GetSessionId()},
		"with the secret of another":      {SessionId: screen.asked.GetSessionId(), PollSecret: his.asked.GetPollSecret()},
		"with the number for a secret":    {SessionId: screen.asked.GetSessionId(), PollSecret: screen.asked.GetNumber()},
		"about a sign-in that is nowhere": {SessionId: identity.NewID(), PollSecret: screen.asked.GetPollSecret()},
	} {
		Equal(t, "the answer to somebody who asks "+what, Do(w, his.d.PollQrLogin, poll), expired)
	}
	Refused(w, his.d.PollQrLogin, &pb.PollQrLoginRequest{PollSecret: his.asked.GetPollSecret()}, connect.CodeInvalidArgument, refusal.QRLoginNotNamed)
	his.gets(pb.QrLoginStatus_QR_LOGIN_STATUS_PENDING)

	in := 0
	for _, answer := range AtOnce(w, 4, func(int) *pb.PollQrLoginResponse {
		answer, refused := Try(w, screen.d.PollQrLogin, screen.poll())
		if refused != nil {
			w.T.Errorf("a device that asked four times at once was refused: %v (%s)", refused.Code, refused.Reason)
		}
		return answer
	}) {
		if answer.GetStatus() == pb.QrLoginStatus_QR_LOGIN_STATUS_APPROVED {
			in++
			screen.d.holds(answer.GetAccessToken(), answer.GetRefreshToken())
			continue
		}
		Equal(t, "the answer to a device whose session was handed over", answer,
			&pb.PollQrLoginResponse{Status: pb.QrLoginStatus_QR_LOGIN_STATUS_CONSUMED})
	}
	Equal(t, "how many of four questions at once got a session", in, 1)
	screen.d.Works()
	screen.gets(pb.QrLoginStatus_QR_LOGIN_STATUS_CONSUMED)
	Equal(t, "how many sessions the account has afterwards", attackSignSessions(laptop), 2)
}

// attackSignApprovedWithProofs looks at what a device that was let in can do. It opens a company for as long as the
// session that let it in would, or less, and changes nothing about the account, however lately that session signed in.
func attackSignApprovedWithProofs(t testing.TB) {
	t.Helper()
	w := New(t)
	const own = "alice@example.com"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := w.Person(own)
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, own)
	acme.Admin().SetRule(Members(AskedAgainAfter(2 * time.Hour)))
	letIn := func(name string) *Device {
		t.Helper()
		screen := attackSignShows(alice.Device(name), name)
		Do(w, laptop.ApproveQrLogin, screen.approval(screen.asked.GetNumber()))
		Equal(t, "whose account the device opens", screen.enters(), alice.ID)
		return screen.d
	}

	w.Pass(time.Hour)
	laptop.Renew()
	early := attackSignShows(alice.Device("Watch"), "Watch")
	Refused(w, laptop.ApproveQrLogin, early.approval(early.asked.GetNumber()), connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	laptop.Recently()
	tablet := letIn("Tablet")
	w.Pass(time.Hour)
	laptop.Renew()
	laptop.Recently()
	television := letIn("Television")
	for _, d := range []*Device{tablet, television} {
		d.Works()
		d.Enter(acme)
		attackedCannotChange(d, laptop.Has(own).GetId(), connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	}

	w.Pass(65 * time.Minute)
	tablet.CannotEnter(acme, refusal.EntryMoreProof) // It has the proof of two hours ago, as the laptop had then.
	television.Enter(acme)
	w.Pass(time.Hour)
	television.CannotEnter(acme, refusal.EntryMoreProof)
	laptop.Recently() // Its own proof is older than the two hours of the rule by now.
	laptop.Enter(acme)

	laptop.Renew()
	for _, session := range Do(w, laptop.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions() {
		if session.GetIpAddress() == television.Network {
			Do(w, laptop.RevokeSession, &pb.RevokeSessionRequest{SessionId: session.GetSessionId()})
		}
	}
	television.Over("signed_out_elsewhere")
	tablet.Renew()
	tablet.Works()
}

// TestSecretsAreReadFromWhereTheyLie has somebody with a copy of the database and all log lines look for something
// to sign in with.
func TestSecretsAreReadFromWhereTheyLie(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		uses func(*World)
	}{
		{"every secret of a product in use", attackSignLooksForAll},
		{"what is kept, sent as if it were the secret", attackSignSendsWhatIsKept},
		{"the secrets of calls that fail on the way", attackSignFailsOnTheWay},
		{"the secrets of a call whose handler panics", attackSignPanics},
		{"a dump of a second product", attackSignDumped},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.uses(New(t, append(attackedMayMakeAccounts(), raceRoom(), Set("ways.app_passwords", true))...))
		})
	}
}

// attackSignLooksForAll looks for every secret of a product that is in use, and again once each was sent where it opens
// nothing. The keys that others are encrypted with are secrets too.
func attackSignLooksForAll(w *World) {
	w.T.Helper()
	r := attackSignRuns(w)
	attackSignPeople(w)
	acme := attackSignCompany(w)
	for kind, calls := range productCalls(w, acme.Founder.Person.ID, acme.ID) {
		if kind == resourceServer {
			continue // attackSignPeople has a mail service.
		}
		if refused := calls(w.Product.serves(kind, w.Product.credential(kind).GetRawKey())); !productPasses(refused) {
			w.T.Errorf("a new credential of the kind %s was refused: %s", kind, refused.Says)
		}
	}
	for _, use := range []string{"secrets of projects", "authenticators", "recovery codes"} {
		key, err := base64.StdEncoding.DecodeString(hostKey(use))
		if err != nil {
			w.T.Fatalf("reading a key of the host: %v", err)
		}
		w.secret("the key of the "+use, hostKey(use))
		w.secret("the key of the "+use, hex.EncodeToString(key))
	}
	r.finds()

	for table, column := range map[string]string{
		"totp_secrets": "secret_encrypted", "sign_in_connections": "secret_encrypted", "project_webhook_subscriptions": "secret_enc",
	} {
		if w.Database.Kept(table, "octet_length("+column+") > 0") == 0 {
			w.T.Errorf("nothing is in %s of %s, so nothing was looked for there", column, table)
		}
	}
	attackSignElsewhere(w)
	r.finds()
}

// attackSignPeople has people sign in by every way there is, and make every secret somebody can make for themselves.
func attackSignPeople(w *World) {
	w.T.Helper()
	const own, number = "alice@example.com", "+447700900123"
	laptop, _, app := attackSignTwoSteps(w)
	alice := laptop.Person
	alice.NowReads(number)
	laptop.Recently()
	laptop.Add(alice.Code(number))
	laptop.Renew()

	w.Pass(time.Minute)
	phone := alice.Device("Phone")
	mailed := attackSignAsks(phone, own, signInPage)
	first := Do(w, phone.FinishProof, signInOpened(mailed.asked, mailed.token))
	in := attackSignSecond(phone, first.GetProofId(), RecoveryCode(app.Recovery[0])).Finish().GetSignedIn()
	phone.holds(in.GetAccessToken(), in.GetRefreshToken())
	phone.Works()

	kitchen := attackSignShows(alice.Device("Tablet"), "Kitchen")
	Do(w, laptop.ApproveQrLogin, kitchen.approval(kitchen.asked.GetNumber()))
	Equal(w.T, "whose account a tablet opens", kitchen.enters(), alice.ID)

	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	mail.opens(alice.ID, own, mail.makes(laptop, own).GetPassword())

	const theirs = "gita@example.com"
	w.Person(theirs).Device("Phone").SignUp(w.Provider("google").Account(theirs))
}

// attackSignCompany has a company invite, make an account, and connect its own sign-in, its directory, an app and a
// program.
func attackSignCompany(w *World) *Company {
	w.T.Helper()
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	dana := w.Person("dana@example.com")
	doorsJoins(acme.Admin(), dana.SignUp(), dana.Names[0])
	made := attackSignMakes(acme, "carol", "carol@example.com")
	carol := w.Person("carol@example.com").Device("Phone")
	entered := Do(w, carol.SignUpWithTenantInvitation, attackSignSetsUp("carol@acme.example", attackSignHanded(acme, made)))
	carol.holds(entered.GetAccessToken(), entered.GetRefreshToken())

	admin := acme.Admin()
	admin.OwnSignIn(false)
	admin.ConnectDirectory(Okta).Sends(Listed{ExternalID: "7", Address: "erin@acme.example", Name: "Erin Hall", Active: true})
	acme.Founder.Open(admin.AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader")))
	admin.AddNonHuman("Builder").SignIn()
	return acme
}

// attackSignElsewhere sends every secret there is to a new product, wherever one can be sent there. None opens
// anything, and no answer repeats one.
func attackSignElsewhere(w *World) {
	w.T.Helper()
	secrets, sought := w.known()
	at := w.Another("Meadow")
	nobody := w.client(at.Host, nil)
	for i, s := range secrets {
		for call, refused := range map[string]*Refusal{
			"as a token of access": doorsRefusal(w, w.client(at.Host, oneHeader("Authorization", "Bearer "+s.text)).GetCurrentUser,
				&pb.GetCurrentUserRequest{}),
			"as a credential": doorsRefusal(w, at.serves("tenant_operator", s.text).AdminListTenants, &pb.AdminListTenantsRequest{ProjectId: at.ID}),
			"as a renewal":    doorsRefusal(w, nobody.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: s.text}),
			"as an invitation": doorsRefusal(w, nobody.GetTenantInvitation,
				&pb.GetTenantInvitationRequest{Token: s.text}),
			"as a code to set up with": doorsRefusal(w, nobody.SignUpWithTenantInvitation, attackSignSetsUp("carol@acme.example", s.text)),
			"as a link for a new password": doorsRefusal(w, nobody.ConfirmPasswordReset,
				&pb.ConfirmPasswordResetRequest{Token: s.text, NewPassword: attackSignSecret}),
			"as a password": doorsRefusal(w, nobody.PasswordLogin, &pb.PasswordLoginRequest{Email: "nobody@example.com", Password: s.text}),
		} {
			if sought[i].in(strings.ToLower(refused.Says + " " + inWords(refused.Detail))) {
				w.T.Errorf("%s, sent %s, is repeated in the refusal", s.from, call)
			}
		}
	}
}

// attackSignKept is one kind of secret, as somebody with a copy of the database meets it.
type attackSignKept struct {
	what          string
	table, column string
	// where finds the row by of, which is $1 in it.
	where, of string
	// refuses sends a text as if it were the secret, and checks that it is refused as any wrong one is.
	refuses func(text string)
	// works sends the secret itself.
	works func()
}

// read returns what is kept for the secret, in the forms it could be typed or sent in.
func (k attackSignKept) read(w *World) []string {
	w.T.Helper()
	var kept []byte
	var kind string
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		return conn.QueryRow(ctx, "SELECT "+k.column+", pg_typeof("+k.column+")::text FROM "+k.table+" WHERE "+k.where, k.of).Scan(&kept, &kind)
	})
	if len(kept) == 0 {
		w.T.Fatalf("nothing is kept in %s of %s for %s", k.column, k.table, k.what)
	}
	if kind != "bytea" {
		return []string{string(kept)}
	}
	return []string{hex.EncodeToString(kept), base64.RawURLEncoding.EncodeToString(kept)}
}

// attackSignSendsWhatIsKept sends what the database keeps for each kind of secret in the place of the secret.
func attackSignSendsWhatIsKept(w *World) {
	w.T.Helper()
	attackSignTriesKept(w, attackSignKeptOfSessions(w))
	attackSignTriesKept(w, attackSignKeptOfWays(w))
	attackSignTriesKept(w, attackSignKeptOfMail(w))
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	attackSignTriesKept(w, attackSignKeptOfCompany(acme))
	attackSignTriesKept(w, attackSignKeptOfMachines(acme))
}

// attackSignTriesKept sends what is kept for some secrets, and then each secret itself.
func attackSignTriesKept(w *World, kinds []attackSignKept) {
	w.T.Helper()
	for _, k := range kinds {
		for _, text := range k.read(w) {
			k.refuses(text)
		}
		k.works()
	}
}

// attackSignKeptOfSessions are what carries a session on, and what fetches one.
func attackSignKeptOfSessions(w *World) []attackSignKept {
	w.T.Helper()
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()
	kitchen := attackSignShows(alice.Device("Tablet"), "Kitchen")
	return []attackSignKept{
		{
			what: "a renewal token", table: "refresh_tokens", column: "token_hash", where: "user_id = $1 AND consumed_at_ms = 0", of: alice.ID,
			refuses: func(text string) {
				Refused(w, laptop.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: text}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
			},
			works: laptop.Renew,
		},
		{
			what: "what a device fetches its session with", table: "qr_login_sessions", column: "poll_secret_hash",
			where: "session_id = $1", of: kitchen.asked.GetSessionId(),
			refuses: func(text string) {
				attackSignQR{d: kitchen.d, asked: &pb.InitiateQrLoginResponse{
					SessionId: kitchen.asked.GetSessionId(), PollSecret: text,
				}}.gets(pb.QrLoginStatus_QR_LOGIN_STATUS_EXPIRED)
			},
			works: func() {
				Do(w, laptop.ApproveQrLogin, kitchen.approval(kitchen.asked.GetNumber()))
				Equal(w.T, "whose account a tablet opens", kitchen.enters(), alice.ID)
			},
		},
	}
}

// attackSignKeptOfWays are what somebody proves who they are with.
func attackSignKeptOfWays(w *World) []attackSignKept {
	w.T.Helper()
	const coded, linked, reset = "carol@example.com", "dana@example.com", "erin@example.com"
	carol, dana, erin := w.Person(coded), w.Person(linked), w.Person(reset)
	for _, one := range []*Person{carol, dana, erin} {
		one.SignUp()
	}
	w.Pass(time.Minute)
	byCode, byLink := attackSignAsks(carol.Device("Phone"), coded, signInPage), attackSignAsks(dana.Device("Phone"), linked, signInPage)
	phone := erin.Device("Phone")
	Do(w, phone.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: reset})
	resets := signInToken(w, signInLetter(w, reset).Link(w))

	answers := func(asked *Proof, answer *pb.FinishProofRequest) {
		w.T.Helper()
		answer.ProofId = asked.Asked.GetProofId()
		Refused(w, asked.d.FinishProof, answer, connect.CodeUnauthenticated, refusal.CodeWrong)
	}
	opens := func(link attackSignLink) func() {
		return func() {
			w.T.Helper()
			d := link.asked.d
			in := Do(w, d.FinishProof, signInOpened(link.asked, link.token)).GetSignedIn()
			d.holds(in.GetAccessToken(), in.GetRefreshToken())
			d.Works()
		}
	}
	return []attackSignKept{
		{
			what: "a mailed code", table: "proof_attempts", column: "secret_sha256", where: "id = $1", of: byCode.asked.Asked.GetProofId(),
			refuses: func(text string) {
				answers(byCode.asked, &pb.FinishProofRequest{Answer: &pb.FinishProofRequest_Code{Code: text}})
			},
			works: opens(byCode),
		},
		{
			what: "a mailed link", table: "proof_attempts", column: "challenge->'asked'->>'link'", where: "id = $1", of: byLink.asked.Asked.GetProofId(),
			refuses: func(text string) {
				answers(byLink.asked, &pb.FinishProofRequest{Answer: &pb.FinishProofRequest_LinkSecret{LinkSecret: text}})
			},
			works: opens(byLink),
		},
		{
			what: "the link for a new password", table: "password_reset_tokens", column: "token_hash",
			where: "user_id = $1 AND consumed_at_ms = 0", of: erin.ID,
			refuses: func(text string) {
				Refused(w, phone.ConfirmPasswordReset, &pb.ConfirmPasswordResetRequest{Token: text, NewPassword: attackSignSecret},
					connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
			},
			works: func() {
				Do(w, phone.ConfirmPasswordReset, &pb.ConfirmPasswordResetRequest{Token: resets, NewPassword: attackSignSecret})
			},
		},
	}
}

// attackSignKeptOfMail are what stands beside a password: the password itself, a recovery code, and one for a mail app.
func attackSignKeptOfMail(w *World) []attackSignKept {
	w.T.Helper()
	const own = "frank@example.com"
	frank := w.Person(own)
	laptop := frank.SignUp()
	password := laptop.SetPassword(attackSignSecret)
	laptop.Recently()
	app := laptop.MakeAuthenticator()
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	made := mail.makes(laptop, own)
	return []attackSignKept{
		{
			what: "a password", table: "users", column: "password_hash", where: "id = $1", of: frank.ID,
			refuses: func(text string) {
				frank.Device("Mallory's").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: own, Secret: text})
			},
			works: func() { frank.Device("Phone").SignIn(password, app) },
		},
		{
			what: "a recovery code", table: "recovery_codes", column: "code_hash", where: "user_id = $1 LIMIT 1", of: frank.ID,
			refuses: func(text string) {
				frank.Device("Mallory's").CannotSignIn(connect.CodeUnauthenticated, refusal.CodeWrong, password, RecoveryCode(text))
			},
			works: func() { frank.Device("Tablet").SignIn(password, RecoveryCode(app.Recovery[0])) },
		},
		{
			what: "a password for a mail app", table: "app_passwords", column: "secret_sha256", where: "id = $1", of: made.GetAppPassword().GetId(),
			refuses: func(text string) { mail.opensNothing("the digest of a password", own, text) },
			works:   func() { mail.opens(frank.ID, own, made.GetPassword()) },
		},
	}
}

// attackSignKeptOfCompany are what lets somebody into a company, or a company's directory in.
func attackSignKeptOfCompany(acme *Company) []attackSignKept {
	w, stranger := acme.w, acme.w.client(acme.w.Product.Host, nil)
	w.T.Helper()
	made := attackSignMakes(acme, "gina", "gina@example.com")
	code := attackSignHanded(acme, made)
	invited := acme.Admin().Invite("hugo@example.com")
	directory := acme.Admin().ConnectDirectory(Okta)
	asks := func(token string) int {
		as := &Directory{w: w, Company: acme, URL: directory.URL, Token: token}
		return as.Calls(http.MethodGet, scimUsers+"?count=1", "").Status
	}
	return []attackSignKept{
		{
			what: "a code that sets an account up", table: "tenant_invitations", column: "token_hash",
			where: "user_id = $1 AND handed_over", of: made,
			refuses: func(text string) {
				Refused(w, stranger.SignUpWithTenantInvitation, attackSignSetsUp("gina@acme.example", text), connect.CodeUnauthenticated, refusal.SetupCodeWrong)
			},
			works: func() {
				set := Do(w, stranger.SignUpWithTenantInvitation, attackSignSetsUp("gina@acme.example", code))
				Equal(w.T, "the account a code sets up", set.GetUser().GetId(), made)
				w.secret("an access token", set.GetAccessToken())
				w.secret("a refresh token", set.GetRefreshToken())
			},
		},
		{
			what: "an invitation", table: "tenant_invitations", column: "token_hash", where: "id = $1", of: invited.ID,
			refuses: func(text string) {
				Refused(w, stranger.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: text}, connect.CodeNotFound, refusal.InvitationNotFound)
			},
			works: func() {
				shown := Do(w, stranger.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: invited.Token})
				Equal(w.T, "the company an invitation is from", shown.GetTenantId(), acme.ID)
			},
		},
		{
			what: "the token of a directory", table: "directory_tokens", column: "token_sha256", where: "tenant_id = $1", of: acme.ID,
			refuses: func(text string) {
				Equal(w.T, "how a directory with a digest for its token is answered", asks(text), http.StatusUnauthorized)
			},
			works: func() {
				Equal(w.T, "how a directory with its own token is answered", asks(directory.Token), http.StatusOK)
			},
		},
	}
}

// attackSignKeptOfMachines are what a program calls with: a credential, the secret of a mail service, the one of an app.
func attackSignKeptOfMachines(acme *Company) []attackSignKept {
	w := acme.w
	w.T.Helper()
	const kind = "tenant_operator"
	operator := w.Product.credential(kind)
	lists := func(key string) *Refusal { return productCalls(w, "", acme.ID)[kind](w.Product.serves(kind, key)) }
	mail := attackSignMailService(w.Product, "https://post.harbour.example")
	wiki := acme.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))
	const session, network = "nobodys-session", "198.51.100.7"

	refused := func(what string, r *Refusal) {
		w.T.Helper()
		if r == nil || r.Code != connect.CodeUnauthenticated || r.Reason != refusal.CredentialRefused {
			w.T.Errorf("the digest of %s, sent as the secret, must be refused as a wrong credential, and ended with %+v", what, r)
		}
	}
	taken := func(what string, r *Refusal) {
		w.T.Helper()
		if !productPasses(r) {
			w.T.Errorf("%s is no longer taken: %v, %s", what, r.Code, r.Says)
		}
	}
	return []attackSignKept{
		{
			what: "a credential", table: "project_credentials", column: "secret_hash", where: "public_id = $1", of: operator.GetPublicId(),
			refuses: func(text string) { refused("a credential", lists(operator.GetPublicId()+"."+text)) },
			works:   func() { taken("a credential", lists(operator.GetRawKey())) },
		},
		{
			what: "the secret of a mail service", table: "project_resource_servers", column: "secret_sha256", where: "id = $1", of: mail.id,
			refuses: func(text string) {
				_, r := Try(w, mail.calling(w.Product, text).CheckAppPassword, &pb.CheckAppPasswordRequest{Address: "nobody@example.com", Password: attackSignSecret})
				refused("a mail service's secret", r)
			},
			works: func() { mail.opensNothing("somebody nobody is", "nobody@example.com", attackSignSecret) },
		},
		{
			what: "the secret of an app", table: "oidc_clients", column: "secret_hash", where: "id = $1", of: wiki.Client.GetClientId(),
			refuses: func(text string) {
				_, r := wiki.asksAboutWith(text, session, network)
				refused("an app's secret", r)
			},
			works: func() {
				_, r := wiki.asksAbout(session, network)
				taken("an app's secret", r)
			},
		},
	}
}

// attackSignFailsOnTheWay cuts calls off that carry a secret: the database refuses what they write, no relay takes
// their mail, or a provider breaks down while it is asked. What was sent and not used up still works afterwards, and is
// written nowhere.
func attackSignFailsOnTheWay(w *World) {
	w.T.Helper()
	r := attackSignRuns(w)
	attackSignCannotWrite(w)
	attackSignCannotMail(w)
	attackSignCannotAsk(w)
	r.finds()
}

// attackSignCannotWrite has the database refuse one write of each call.
func attackSignCannotWrite(w *World) {
	w.T.Helper()
	const own, work = "alice@example.com", "carol@acme.example"
	alice := w.Person(own)
	laptop := alice.SignUp()
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	idp := acme.Admin().OwnSignIn(false)
	code := attackSignHanded(acme, attackSignMakes(acme, "carol", "carol@example.com"))
	w.Pass(time.Minute)
	phone := alice.Device("Phone")
	mailed := attackSignAsks(phone, own, signInPage)
	Do(w, phone.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: own})
	reset := &pb.ConfirmPasswordResetRequest{Token: signInToken(w, signInLetter(w, own).Link(w)), NewPassword: attackSignSecret}
	w.secret("a new password", attackSignSecret)
	admin := acme.Admin()
	changes := connectionSaving(idp, idp.Connection.GetDomainId())
	changes.Connection.Id, changes.ExpectedVersion = idp.Connection.GetId(), idp.Connection.GetVersion()
	changes.ClientSecret = "what-the-server-of-acme-gives-next"
	w.secret("a new secret of a company's own sign-in", changes.ClientSecret)

	for _, cut := range []struct {
		table string
		call  func() *Refusal
		again func()
	}{
		{
			"refresh_tokens",
			func() *Refusal {
				return doorsRefusal(w, laptop.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: laptop.Refresh})
			},
			laptop.Works,
		},
		{
			"sessions",
			func() *Refusal { return doorsRefusal(w, phone.FinishProof, signInOpened(mailed.asked, mailed.token)) },
			func() {
				in := Do(w, phone.FinishProof, signInOpened(mailed.asked, mailed.token)).GetSignedIn()
				phone.holds(in.GetAccessToken(), in.GetRefreshToken())
				phone.Works()
			},
		},
		{
			"users",
			func() *Refusal { return doorsRefusal(w, phone.ConfirmPasswordReset, reset) },
			func() { Do(w, phone.ConfirmPasswordReset, reset) },
		},
		{
			"tenant_invitations",
			func() *Refusal {
				return doorsRefusal(w, phone.SignUpWithTenantInvitation, attackSignSetsUp(work, code))
			},
			func() { Do(w, phone.SignUpWithTenantInvitation, attackSignSetsUp(work, code)) },
		},
		{
			"sign_in_connections",
			func() *Refusal { return doorsRefusal(w, admin.SetSignInConnection, changes) },
			func() { Do(w, admin.SetSignInConnection, changes) },
		},
	} {
		mend := attackSignBreaks(w, cut.table)
		refused := cut.call()
		mend()
		if refused.Code != connect.CodeInternal {
			w.T.Errorf("a call that could not write to %s was refused with %v (%s), and must be answered as a fault of the service",
				cut.table, refused.Code, refused.Reason)
		}
		attackSignTellsNothing(w, refused)
		cut.again()
	}
}

// attackSignCannotMail asks for a code and two links while no relay takes them. None may wait in a queue for the relay to
// come back, as it could be read there.
func attackSignCannotMail(w *World) {
	w.T.Helper()
	const own = "dana@example.com"
	dana := w.Person(own)
	dana.SignUp()
	beta := w.Company("Beta", w.Person("omar@beta.example"), "beta.example")
	for i, mood := range []Mood{Failing, Gone} {
		w.Pass(time.Minute)
		admin, tries := beta.Admin(), w.Post.Tries()
		w.Post.Is(mood)
		refused := doorsRefusal(w, dana.Device("Phone").StartProof, &pb.StartProofRequest{
			Use: attackSignUse, Way: pb.Way_WAY_EMAIL_CODE, Address: own, RedirectUri: signInPage,
		})
		attackSignTellsNothing(w, refused)
		Do(w, dana.Device("Phone").RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: own})
		Do(w, admin.CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
			TenantId: beta.ID, Email: "erin-" + strconv.Itoa(i) + "@example.com", Role: identity.RoleMember,
		})
		w.Settle() // The link for a new password is mailed after its call was answered.
		if handed := w.Post.Tries() - tries; handed < 3 {
			w.T.Errorf("the relay was handed %d mails with a secret in them, and must be handed all three", handed)
		}
		w.Post.Is(Well)
	}
}

// attackSignCannotAsk has a provider break down when it is asked who came back from it, and once give the service a
// secret it no longer takes.
func attackSignCannotAsk(w *World) {
	w.T.Helper()
	google := w.Provider("google")
	gita := w.Person("gita@example.com").Device("Phone")
	for _, mood := range []Mood{Failing, Gone, Hanging} {
		account := google.Account("gita@example.com")
		account.Fake = func(url.Values) { google.Server.Is(mood) }
		_, refused := gita.Begin(account, attackSignUse).Try()
		google.Server.Is(Well)
		if refused == nil || refused.Code != connect.CodeUnavailable {
			w.T.Fatalf("a sign-in whose provider broke down ended with %+v", refused)
		}
		attackSignTellsNothing(w, refused)
	}
	taken := google.Secret
	google.Secret = "a-secret-the-service-was-not-told"
	_, refused := gita.Begin(google.Account("gita@example.com"), attackSignUse).Try()
	google.Secret = taken
	if refused == nil {
		w.T.Fatal("somebody was signed in by a provider that does not take the service's secret")
	}
	attackSignTellsNothing(w, refused)
}

// attackSignTellsNothing checks that a refusal holds no secret of anybody's.
func attackSignTellsNothing(w *World, refused *Refusal) {
	w.T.Helper()
	told := strings.ToLower(refused.Says + " " + inWords(refused.Detail))
	secrets, sought := w.known()
	for _, i := range searchFor(sought...).in(told) {
		w.T.Errorf("%s is told to whoever is refused", secrets[i].from)
	}
}

// attackSignPanics breaks the key of the tokens, so that a handler panics with a password, a code or a renewal token in
// its hands. The caller reads only that it failed, and the lines about it name none.
func attackSignPanics(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	r := attackSignRuns(w)
	alice := w.Person(own)
	laptop := alice.SignUp()
	password := laptop.SetPassword(attackSignSecret)
	w.Pass(time.Minute)
	phone := alice.Device("Phone")
	byPassword, byCode := phone.Begin(password, attackSignUse), phone.Begin(alice.Code(own), attackSignUse)

	r.key.broken.Store(true)
	var ends []*Refusal
	for _, asked := range []*Proof{byPassword, byCode} {
		_, refused := asked.Try()
		ends = append(ends, refused)
	}
	ends = append(ends, doorsRefusal(w, laptop.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: laptop.Refresh}))
	r.key.broken.Store(false)

	for _, refused := range ends {
		if refused == nil {
			w.T.Fatal("somebody was signed in with a token that nothing signed")
		}
		attackSignTellsNothing(w, refused)
	}
	Equal(w.T, "how many handlers panicked", w.Log.Count("http_handler_panic", "method", http.MethodPost), len(ends))
	r.finds()
	alice.Device("Tablet").SignIn(password)
}

// attackSignDumped has somebody read all that is kept of a second product, whose people have the same addresses and
// passwords, and send it to the first.
func attackSignDumped(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	here := w.Person(own).SignUp()
	password := here.SetPassword(attackSignSecret)

	meadow := w.Another("Meadow", Setting{Path: "ways.app_passwords", Value: true})
	alice := meadow.Person(own)
	there := alice.SignUp()
	there.SetPassword(attackSignSecret)
	mail, theirs := attackSignMailService(w.Product, "https://mail.harbour.example"), attackSignMailService(meadow, "https://mail.meadow.example")
	made := theirs.makes(there, own)
	w.Pass(time.Minute)
	Do(w, there.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: own})
	resets := signInToken(w, signInLetter(w, own).Link(w))
	asked := attackSignAsks(alice.Device("Phone"), own, "https://app.meadow.example/signed-in")
	operator := meadow.credential("tenant_operator")

	ofUsers := attackSignKept{what: "a password", table: "users", column: "password_hash", where: "id = $1"}
	hashes := map[string]bool{}
	for _, id := range []string{here.Person.ID, alice.ID} {
		ofUsers.of = id
		hashes[ofUsers.read(w)[0]] = true
	}
	Equal(w.T, "how many digests one password has in two products", len(hashes), 2)

	stranger := w.client(w.Product.Host, nil)
	Refused(w, stranger.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: there.Refresh}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	Refused(w, stranger.FinishProof, signInOpened(asked.asked, asked.token), connect.CodeUnauthenticated, refusal.ProofNotFound)
	Refused(w, stranger.ConfirmPasswordReset, &pb.ConfirmPasswordResetRequest{Token: resets, NewPassword: "A password of Mallory's own! 7"},
		connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
	Refused(w, w.client(w.Product.Host, oneHeader("Authorization", "Bearer "+there.Access)).GetCurrentUser, &pb.GetCurrentUserRequest{},
		connect.CodePermissionDenied, refusal.TokenProjectMismatch)
	Refused(w, w.Product.serves("tenant_operator", operator.GetRawKey()).AdminListTenants, &pb.AdminListTenantsRequest{ProjectId: w.Product.ID},
		connect.CodeUnauthenticated, refusal.CredentialRefused)
	mail.opensNothing("a password for another product's mail", own, made.GetPassword())

	theirs.opens(alice.ID, own, made.GetPassword())
	there.Works()
	here.Person.Device("Phone").SignIn(password)
}

// TestAMailServiceIsGivenAPasswordOfSomebodysOwn has a mail service that was broken into try what it is sent.
func TestAMailServiceIsGivenAPasswordOfSomebodysOwn(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		with []Option
		uses func(*World)
	}{
		{"her own password", nil, attackSignMailsHerOwn},
		{"her own password, where a company's own serves", []Option{Set("ways.basic_auth", "tenant_password_too")}, attackSignMailsACompanys},
		{"a password for a mail app, sent elsewhere", nil, attackSignMailElsewhere},
		{"many guesses", nil, attackSignMailGuesses},
		{"a password for a mail app that ended", nil, attackSignMailEnds},
		{"the credential, at another call and another product", nil, attackSignMailCredential},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.uses(New(t, slices.Concat(attackedMayMakeAccounts(), []Option{Set("ways.app_passwords", true)}, tt.with)...))
		})
	}
}

// attackSignMailsHerOwn has her type the password of her account in a mail app. The mail service is told what it is told
// of any wrong one, and so is whoever reads the lines.
func attackSignMailsHerOwn(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	alice := w.Person(own).SignUp()
	password := alice.SetPassword(attackSignSecret)

	mail.opensNothing("her own password", own, attackSignSecret)
	mail.opensNothing("a password nobody has", own, "a guess at a password")
	mail.opensNothing("her password at an address nobody has", "nobody@example.com", attackSignSecret)
	for reason, times := range map[refusal.Reason]int{refusal.MailSignInWrong: 2, refusal.MailSignInNobody: 1} {
		Equal(w.T, "how many lines say "+string(reason), w.Log.Count(refusal.MsgRPC, "reason", string(reason)), times)
	}
	alice.Person.Device("Phone").SignIn(password)
}

// attackSignMailsACompanys has a product take the password of an account that a company made. One of a person's own is
// still not looked at, though it goes with an address of that company and reads the same.
func attackSignMailsACompanys(w *World) {
	w.T.Helper()
	const own, work, made = "alice@example.com", "alice@acme.example", "carol@acme.example"
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := w.Person(own, work)
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, work)
	acme.Admin().SetRule(mailAppAllows(true))
	laptop.SetPassword(attackSignSecret)
	carol := attackSignMakes(acme, "carol", "carol@example.com")
	set := Do(w, w.Person().Device("Phone").SignUpWithTenantInvitation, attackSignSetsUp(made, attackSignHanded(acme, carol)))
	w.secret("an access token", set.GetAccessToken())
	w.secret("a refresh token", set.GetRefreshToken())

	mail.opens(carol, made, attackSignSecret)
	mail.opensNothing("a password of her own, at an address of a company's", work, attackSignSecret)
	mail.opensNothing("a password of her own, at an address of her own", own, attackSignSecret)
	mail.opens(alice.ID, work, mail.makes(laptop, work).GetPassword())

	acme.Admin().SetRule(Members(TwoSteps))
	mail.opensNothing("one step, where the company asks for two", made, attackSignSecret)
}

// attackSignMailElsewhere tries a password for a mail app wherever else a secret is taken, also with her own session. It
// opens her mail, at the service and the address it was made for, and nothing else.
func attackSignMailElsewhere(w *World) {
	w.T.Helper()
	const own, second = "alice@example.com", "alice@post.example"
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	files := attackSignMailService(w.Product, "https://files.harbour.example")
	alice := w.Person(own, second)
	laptop := alice.SignUp()
	password := laptop.SetPassword(attackSignSecret)
	laptop.Recently()
	laptop.Add(alice.Code(second))
	text := mail.makes(laptop, own).GetPassword()

	stolen := w.Person().Device("Mallory's phone")
	stolen.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: own, Secret: text})
	w.Pass(time.Minute)
	coded := stolen.Begin(&Typed{Name: own}, attackSignUse)
	Refused(w, stolen.FinishProof, &pb.FinishProofRequest{
		ProofId: coded.Asked.GetProofId(), Answer: &pb.FinishProofRequest_Code{Code: text},
	}, connect.CodeUnauthenticated, refusal.CodeWrong)
	for what, refused := range map[string]*Refusal{
		"an older sign-in":       doorsRefusal(w, stolen.PasswordLogin, &pb.PasswordLoginRequest{Email: own, Password: text}),
		"a renewal":              doorsRefusal(w, stolen.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: text}),
		"an invitation":          doorsRefusal(w, stolen.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: text}),
		"a link that was mailed": doorsRefusal(w, stolen.ConfirmPasswordReset, &pb.ConfirmPasswordResetRequest{Token: text, NewPassword: attackSignSecret}),
		"a token of access": doorsRefusal(w, w.client(w.Product.Host, oneHeader("Authorization", "Bearer "+text)).GetCurrentUser,
			&pb.GetCurrentUserRequest{}),
	} {
		attackSignSaysNothingOf(w, what, refused, text)
	}

	alice.Device("Tablet").SignIn(password) // A right one clears the count of the wrong ones.
	for what, refused := range map[string]*Refusal{
		"a new password": doorsRefusal(w, laptop.ChangePassword, &pb.ChangePasswordRequest{CurrentPassword: text, NewPassword: "A password of Mallory's own! 7"}),
		"another address": doorsRefusal(w, laptop.RequestEmailChange,
			&pb.RequestEmailChangeRequest{NewEmail: "mallory@example.com", CurrentPassword: text}),
		"the end of every session": doorsRefusal(w, laptop.SignOutEverywhere, &pb.SignOutEverywhereRequest{Password: text}),
	} {
		attackSignSaysNothingOf(w, what, refused, text)
	}

	files.opensNothing("a password for another service", own, text)
	mail.opensNothing("a password for another address of hers", second, text)
	mail.opens(alice.ID, own, text)
	laptop.Works()
}

// attackSignSaysNothingOf checks that a refusal does not say what a secret is that was sent to the wrong place, as in
// "this is the password of a mail app".
func attackSignSaysNothingOf(w *World, what string, refused *Refusal, text string) {
	w.T.Helper()
	told := refused.Says + inWords(refused.Detail)
	for _, word := range []string{text, "app password", "mail app"} {
		if strings.Contains(strings.ToLower(told), strings.ToLower(word)) {
			w.T.Errorf("a password for a mail app, sent for %s, is told apart from a wrong secret", what)
		}
	}
}

// attackSignMailGuesses tries passwords for many addresses with the credential of the mail service. Each address waits
// after as many wrong ones as at sign-in, for as long, and one that nobody has is answered alike.
func attackSignMailGuesses(w *World) {
	w.T.Helper()
	const nobodys = "nobody@example.com"
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	right := map[string]string{}
	whose := map[string]*Person{}
	for _, name := range []string{"alice@example.com", "carol@example.com", "dana@example.com"} {
		laptop := w.Person(name).SignUp()
		laptop.SetPassword(attackSignSecret)
		right[name], whose[name] = mail.makes(laptop, name).GetPassword(), laptop.Person
	}
	const spared = "dana@example.com"

	for range config.DefaultLoginMaxFailedAttempts {
		for _, name := range []string{"alice@example.com", "carol@example.com", nobodys} {
			mail.opensNothing("a guess", name, "a guess at a password")
		}
	}
	// The account is locked for what may be guessed. Nobody guesses an app password, so the right one opens all the same.
	for _, name := range []string{"alice@example.com", "carol@example.com"} {
		mail.opens(whose[name].ID, name, right[name])
		whose[name].Device("Phone").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: name, Secret: attackSignSecret})
	}
	mail.opens(whose[spared].ID, spared, right[spared])

	w.Pass(config.DefaultLoginLockoutSeconds*time.Second + time.Second)
	for name, text := range right {
		mail.opens(whose[name].ID, name, text)
	}
	for _, refused := range AtOnce(w, attackSignFew, func(int) *Refusal {
		_, refused := Try(w, mail.CheckAppPassword, &pb.CheckAppPasswordRequest{Address: spared, Password: "a guess at a password"})
		return refused
	}) {
		if refused != nil {
			w.T.Errorf("a guess of several at once was refused, and not only wrong: %v, %s (%s)", refused.Code, refused.Says, refused.Reason)
		}
	}
	mail.opens(whose[spared].ID, spared, right[spared])
	whose[spared].Device("Tablet").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong,
		Password{Name: spared, Secret: attackSignSecret})
}

// attackSignMailEnds tries passwords that ended: one she ended herself, one whose address she gave up, one that a
// company no longer allowed, also once it allows them again, and one for a company she is no longer in.
func attackSignMailEnds(w *World) {
	w.T.Helper()
	const own, second, work = "alice@example.com", "alice@post.example", "alice@acme.example"
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := w.Person(own, second, work)
	laptop := alice.SignUp()
	laptop.Add(alice.Code(second))
	doorsJoins(acme.Admin(), laptop, work)
	acme.Admin().SetRule(mailAppAllows(true))
	stays := mail.makes(laptop, own).GetPassword()

	for _, tt := range []struct {
		what, address string
		ends          func(made *pb.CreateAppPasswordResponse)
	}{
		{"a password she ended", own, func(made *pb.CreateAppPasswordResponse) {
			Do(w, laptop.RevokeAppPassword, &pb.RevokeAppPasswordRequest{AppPasswordId: made.GetAppPassword().GetId()})
		}},
		{"a password for an address she gave up", second, func(*pb.CreateAppPasswordResponse) {
			Do(w, laptop.RemoveIdentifier, signInRemoving(laptop, second))
		}},
		{"a password the company stopped", work, func(made *pb.CreateAppPasswordResponse) {
			acme.Admin().SetRule(mailAppAllows(false))
			mail.opensNothing("a password while the company allows none", work, made.GetPassword())
			acme.Admin().SetRule(mailAppAllows(true))
		}},
		{"a password for a company she is no longer in", work, func(*pb.CreateAppPasswordResponse) {
			Do(w, acme.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
		}},
	} {
		made := mail.makes(laptop, tt.address)
		mail.opens(alice.ID, tt.address, made.GetPassword())
		tt.ends(made)
		mail.opensNothing(tt.what, tt.address, made.GetPassword())
	}
	mail.opens(alice.ID, own, stays)
}

// attackSignMailCredential sends the credential of the mail service with other calls and to another product, and has
// others ask what only a mail service may.
func attackSignMailCredential(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	alice := w.Person(own).SignUp()
	text := mail.makes(alice, own).GetPassword()
	project := w.Product.ID
	for what, refused := range map[string]*Refusal{
		"an account":                 doorsRefusal(w, mail.GetCurrentUser, &pb.GetCurrentUserRequest{}),
		"another mail password":      doorsRefusal(w, mail.CreateAppPassword, &pb.CreateAppPasswordRequest{Name: "Mail", Resource: mail.resource}),
		"people by their address":    doorsRefusal(w, mail.LookupUsers, &pb.LookupUsersRequest{Emails: []string{own}}),
		"what kind of account it is": doorsRefusal(w, mail.ClassifyAccounts, &pb.ClassifyAccountsRequest{UserIds: []string{alice.Person.ID}}),
		"the companies":              doorsRefusal(w, mail.AdminListTenants, &pb.AdminListTenantsRequest{ProjectId: project}),
		"the settings":               doorsRefusal(w, mail.GetProjectSettings, &pb.GetProjectSettingsRequest{ProjectId: project}),
		"another credential":         doorsRefusal(w, mail.AdminCreateProjectCredential, &pb.AdminCreateProjectCredentialRequest{ProjectId: project, Kind: "tenant_operator"}),
	} {
		Equal(w.T, "how a mail service that asks for "+what+" is refused", refused.Code, connect.CodeUnauthenticated)
	}

	meadow := w.Another("Meadow", Setting{Path: "ways.app_passwords", Value: true})
	asks := &pb.CheckAppPasswordRequest{Address: own, Password: text}
	Refused(w, mail.calling(meadow, mail.secret).CheckAppPassword, asks, connect.CodeUnauthenticated, refusal.CredentialRefused)
	Refused(w, mail.calling(w.Product, signInWrong(mail.secret)).CheckAppPassword, asks, connect.CodeUnauthenticated, refusal.CredentialRefused)
	Refused(w, alice.CheckAppPassword, asks, connect.CodeUnauthenticated, refusal.CredentialNeeded)
	Refused(w, w.Product.Service("directory_reader").CheckAppPassword, asks, connect.CodeUnauthenticated, refusal.MissingBearer)
	Refused(w, w.client(w.Product.Host, nil).CheckAppPassword, asks, connect.CodeUnauthenticated, refusal.MissingBearer)
	mail.opens(alice.Person.ID, own, text)
}

// attackSignReplay is how long a renewal token that was used is answered once more, as a product starts.
const attackSignReplay = time.Minute

// TestAStolenRenewalTokenIsUsed renews a session with a token that was copied.
func TestAStolenRenewalTokenIsUsed(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		with []Option
		uses func(hers, his *Device)
	}{
		{"she renews first", nil, func(hers, his *Device) { attackSignRenewsLater(hers, his, attackSignReplay+time.Second) }},
		{"he renews first", nil, func(hers, his *Device) { attackSignRenewsLater(his, hers, attackSignReplay+time.Second) }},
		{
			"where a product answers no used token again",
			[]Option{Set("ways.times.replay_seconds", 0)},
			func(hers, his *Device) { attackSignRenewsLater(hers, his, time.Second) },
		},
		{"two tabs at once", nil, attackSignRenewsAtOnce},
		{"an answer that was lost, and is asked for again", nil, attackSignRenewsAgain},
		{"an answer that was lost, and is asked for hours later", nil, attackSignRenewsHoursLater},
		{"an answer that was taken back, and is used all the same", nil, attackSignRenewsWithALostOne},
		{"after she signed out", nil, func(hers, his *Device) {
			hers.SignOut()
			his.Over("signed_out")
		}},
		{"at another product", nil, attackSignRenewsElsewhere},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			hers := New(t, tt.with...).Person("alice@example.com").SignUp()
			tt.uses(hers, attackSignCopy(hers, "Mallory's phone"))
		})
	}
	t.Run("at another company", func(t *testing.T) {
		t.Parallel()
		attackSignRenewsForACompany(t)
	})
}

// attackSignCopy is a device with a copy of the tokens another one holds.
func attackSignCopy(d *Device, name string) *Device {
	d.w.T.Helper()
	copied := d.Person.Device(name)
	copied.holds(d.Access, d.Refresh)
	return copied
}

// attackSignRenewsLater has two who hold one token renew with it, the second later than a lost answer is asked for
// again. Nobody can tell which of the two is Alice, so the session ends for both of them. The one on her other device
// goes on.
func attackSignRenewsLater(first, second *Device, later Span) {
	w := first.w
	w.T.Helper()
	alice := first.Person
	w.Pass(time.Minute)
	tablet := alice.Device("Tablet")
	tablet.SignIn(alice.Code(alice.Names[0]))

	first.Renew()
	w.Pass(later)
	first.Works()
	Refused(w, second.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: second.Refresh}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)
	first.Over("renewal_reused")
	second.Over("renewal_reused")
	tablet.Works()

	lines := Do(w, w.Product.Staff("admin").ListAuditEvents, &pb.ListAuditEventsRequest{
		TargetUserId: alice.ID, EventType: "session_ended",
	}).GetEvents()
	if len(lines) != 1 || !strings.Contains(lines[0].GetDetails(), "renewal_reused") {
		w.T.Errorf("the product's staff must read once that a session ended because its token was used twice, and read %s", inWords(lines))
	}
}

// attackSignRenewsAtOnce renews in two of her tabs at the same moment. Each gets a token of its own, and both go on.
func attackSignRenewsAtOnce(hers, other *Device) {
	w := hers.w
	w.T.Helper()
	type renewal struct {
		tokens  *pb.RefreshTokenResponse
		refused *Refusal
	}
	tabs := []*Device{hers, other}
	for i, one := range AtOnce(w, len(tabs), func(i int) renewal {
		tokens, refused := Try(w, tabs[i].RefreshToken, &pb.RefreshTokenRequest{RefreshToken: tabs[i].Refresh})
		return renewal{tokens, refused}
	}) {
		if one.refused != nil {
			w.T.Fatalf("one of two tabs that renewed at once was refused: %v, %s (%s)", one.refused.Code, one.refused.Says, one.refused.Reason)
		}
		tabs[i].holds(one.tokens.GetAccessToken(), one.tokens.GetRefreshToken())
	}
	if hers.Refresh == other.Refresh {
		w.T.Error("two tabs that renewed at once were given the same refresh token")
	}
	w.Pass(2 * attackSignReplay)
	for range 2 {
		hers.Works()
		other.Works()
	}
	Equal(w.T, "how many sessions two tabs have", attackSignSessions(hers), 1)
}

// attackSignRenewsAgain sends a token again whose answer was lost on the way. It is answered for as long as an app may
// need to try again, and a second later it is a stolen one.
func attackSignRenewsAgain(hers, lost *Device) {
	w := hers.w
	w.T.Helper()
	late := attackSignCopy(hers, "Mallory's tablet")
	lost.Renew()
	w.Pass(attackSignReplay)
	hers.Works()
	lost.Works()

	w.Pass(time.Second)
	Refused(w, late.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: late.Refresh}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)
	hers.Over("renewal_reused")
	lost.Over("renewal_reused")
}

// attackSignRenewsHoursLater has her laptop sleep before the answer to its renewal arrives. Nobody has that answer, so
// the laptop sends the same token when it wakes, again and again where the next one is lost too, and the session goes on.
func attackSignRenewsHoursLater(hers, _ *Device) {
	w := hers.w
	w.T.Helper()
	for _, asleep := range []Span{18 * time.Minute, 150 * time.Minute, Day} {
		Do(w, hers.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: hers.Refresh})
		w.Pass(asleep)
	}
	hers.Works()
	hers.Works()
	Equal(w.T, "how many sessions the laptop has", attackSignSessions(hers), 1)
	Equal(w.T, "how many lost answers the log tells of", w.Log.Count("lost_answer_accepted", "", ""), 3)
}

// attackSignRenewsWithALostOne has somebody keep an answer that was lost on its way to her. She is answered anew, and
// what they have is good for nothing: as they use it, the session ends for both.
func attackSignRenewsWithALostOne(hers, his *Device) {
	w := hers.w
	w.T.Helper()
	his.Renew()
	w.Pass(Day)
	hers.Works()
	Refused(w, his.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: his.Refresh}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)
	hers.Over("renewal_reused")
}

// attackSignRenewsElsewhere sends a session's tokens where they are none: her renewal token to another product, and the
// token of access as one for renewing. Neither is used up, and nothing ends.
func attackSignRenewsElsewhere(hers, his *Device) {
	w := hers.w
	w.T.Helper()
	renews := func(token string) *pb.RefreshTokenRequest { return &pb.RefreshTokenRequest{RefreshToken: token} }
	meadow := w.client(w.Another("Meadow").Host, nil)
	stolen := Refused(w, meadow.RefreshToken, renews(his.Refresh), connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	nobodys := Refused(w, meadow.RefreshToken, renews(randomHex(32)), connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	if !stolen.Alike(nobodys) {
		w.T.Errorf("a renewal token of another product and one of nobody's are told apart: %q and %q", stolen.Says, nobodys.Says)
	}
	Refused(w, his.RefreshToken, renews(his.Access), connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	Refused(w, his.RefreshToken, renews(""), connect.CodeUnauthenticated, refusal.RefreshTokenMissing)
	hers.Works()
}

// attackSignRenewsForACompany asks for more with a copied token than the session it is of opens: a company she is not
// in, the space of her own from a company's token or from a session that a company's mail opened, and a company from a
// token that names none.
func attackSignRenewsForACompany(t testing.TB) {
	t.Helper()
	s := newAttackedMember(t)
	w := s.w
	gamma := w.Company("Gamma", w.Person("erin@gamma.example"), "gamma.example")
	attackSignCopy(s.laptop, "Mallory's phone").CannotEnter(gamma, refusal.TenantNotMember)
	s.laptop.Works()

	atAcme := s.laptop.Enter(s.acme)
	Refused(w, s.laptop.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: atAcme.Access}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	for _, tt := range []struct {
		what   string
		client Client
		token  string
		at     *Company
	}{
		{"a token that names no company", s.laptop.Client, s.laptop.Access, s.acme},
		{"a token for Acme", atAcme.Client, atAcme.Access, s.beta},
	} {
		if w.Product.WouldServe(tt.token, tt.at.ID) {
			t.Errorf("a service of the product takes %s for %s", tt.what, tt.at.Name)
		}
		Refused(w, tt.client.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: tt.at.ID}, connect.CodePermissionDenied, refusal.CallerOtherTenant)
	}
	attackedOpensOneCompany(s, attackSignCopy(s.byMail(), "Mallory's phone"))
}

// TestAnotherSitesPageAnswersForAPasskey gets a passkey's answer on a look-alike page.
func TestAnotherSitesPageAnswersForAPasskey(t *testing.T) {
	t.Parallel()
	const own, lookAlike, page = "alice@example.com", "harbour-login.example", "https://app.harbour.example"
	w := New(t, Set("cors.allowed_origins", []string{page}))
	alice := w.Person(own)
	laptop := alice.SignUp()
	passkey := laptop.MakePasskey("Laptop")
	laptop.MakeAuthenticator()
	passkey.count.Store(9)
	alice.Device("Phone").SignIn(passkey)
	bobs := w.Person("bob@example.com").SignUp()
	bobs.MakePasskey("Laptop")
	meadows := w.Another("Meadow").Person(own).SignUp().MakePasskey("Laptop")
	before := attackSignSessions(laptop)
	stolen := w.Person().Device("Mallory's phone")

	refused := map[string]*Refusal{}
	for _, tt := range []struct {
		what string
		key  attackSignForged
	}{
		{"the page of a site that looks alike", attackSignForged{Passkey: passkey, before: func(p *passkeyClient, _ *attackSignSaid) {
			p.Origin = "https://" + lookAlike
		}}},
		{"a passkey used for a site that looks alike", attackSignForged{Passkey: passkey, before: func(_ *passkeyClient, s *attackSignSaid) {
			s.site = lookAlike
		}}},
		{"a passkey used at another product", attackSignForged{Passkey: passkey, before: func(p *passkeyClient, s *attackSignSaid) {
			p.Origin, s.site = "https://app.meadow.example", "meadow.example"
		}}},
		{"the passkey of another product", attackSignForged{Passkey: meadows, before: func(p *passkeyClient, s *attackSignSaid) {
			p.Origin, s.site = page, "harbour.example"
		}}},
		{"the product's page in a frame of another site", attackSignForged{Passkey: passkey, before: func(p *passkeyClient, _ *attackSignSaid) {
			p.CrossOrigin = true
		}}},
		{"what a passkey signs when it is made", attackSignForged{Passkey: passkey, before: func(p *passkeyClient, _ *attackSignSaid) {
			p.Type = "webauthn.create"
		}}},
		{"nobody touched the device", attackSignForged{Passkey: passkey, before: func(_ *passkeyClient, s *attackSignSaid) {
			s.flags = 0
		}}},
		{"a counter that went back", attackSignForged{Passkey: passkey, before: func(_ *passkeyClient, s *attackSignSaid) {
			s.count = 3
		}}},
		{"a counter that stood still", attackSignForged{Passkey: passkey, before: func(_ *passkeyClient, s *attackSignSaid) {
			s.count = 10
		}}},
		{"a counter altered on the way", attackSignForged{Passkey: passkey, after: func(r *passkeyResponse) {
			r.Data[len(r.Data)-1] ^= 1
		}}},
		{"a page altered on the way", attackSignForged{Passkey: passkey, before: func(p *passkeyClient, _ *attackSignSaid) {
			p.Origin = "https://" + lookAlike
		}, after: func(r *passkeyResponse) {
			r.Client = bytes.Replace(r.Client, []byte("https://"+lookAlike), []byte(page), 1)
		}}},
		{"an altered signature", attackSignForged{Passkey: passkey, after: func(r *passkeyResponse) {
			r.Signature[len(r.Signature)-1] ^= 1
		}}},
		{"somebody else named as its holder", attackSignForged{Passkey: passkey, after: func(r *passkeyResponse) {
			r.Handle = passkeyBytes(bobs.Person.ID)
		}}},
		{"a locked passkey, said to be unlocked on the way", attackSignForged{Passkey: passkey, before: func(_ *passkeyClient, s *attackSignSaid) {
			s.flags = passkeyTouched
		}, after: func(r *passkeyResponse) {
			r.Data[len(r.Data)-5] |= passkeyUnlocked
		}}},
	} {
		refused[tt.what] = stolen.CannotSignIn(connect.CodeUnauthenticated, refusal.PasskeyWrong, tt.key)
	}

	answers := func(d *Device, asked *Proof, reason refusal.Reason) *Refusal {
		return Refused(w, d.FinishProof, asked.answering(nil), connect.CodeUnauthenticated, reason)
	}
	forged := attackSignForged{Passkey: passkey}
	refused["a challenge that was given to Bob"] = answers(bobs, bobs.Begin(forged, pb.ProofUse_PROOF_USE_SESSION), refusal.PasskeyWrong)
	one, other := stolen.Begin(forged, attackSignUse), stolen.Begin(forged, attackSignUse)
	swapped := one.answering(nil)
	swapped.ProofId = other.Asked.GetProofId()
	refused["the challenge of another sign-in"] = Refused(w, stolen.FinishProof, swapped, connect.CodeUnauthenticated, refusal.PasskeyWrong)
	late := stolen.Begin(forged, attackSignUse)
	w.Pass(time.Hour)
	refused["a challenge of an hour ago"] = answers(stolen, late, refusal.ProofExpired)

	first := refused["an altered signature"]
	for what, answer := range refused {
		if !answer.Alike(first) {
			t.Errorf("%s is refused with %q, and an altered signature with %q", what, answer.Says, first.Says)
		}
	}

	// A passkey that did not check who holds it is one step, and this account takes two.
	passkey.Locked = true
	attackSignFirst(stolen, passkey)
	passkey.Locked = false

	laptop.Renew()
	Equal(t, "how many sessions the answers opened", attackSignSessions(laptop)-before, 0)
	alice.Device("Tablet").SignIn(passkey)
	attackSignReadsNothing(w, page, "https://"+lookAlike)
}

// attackSignReadsNothing has a page of another site call the product, and show its page in a frame. Its browser gives
// it nothing to read, and draws no frame. The product's own page may read the same answers.
func attackSignReadsNothing(w *World, own, site string) {
	w.T.Helper()
	const allowed = "Access-Control-Allow-Origin"
	for _, method := range []string{http.MethodPost, http.MethodOptions} {
		asks := func(origin string) http.Header {
			w.T.Helper()
			return attackSignFetch(w, nil, method, "https://"+w.Product.Host+"/identity.v1.IdentityService/StartProof",
				`{"use":"PROOF_USE_SIGN_IN","way":"WAY_PASSKEY"}`, http.Header{
					"Content-Type": {"application/json"}, "Origin": {origin},
					"Access-Control-Request-Method": {http.MethodPost}, "Access-Control-Request-Headers": {"content-type"},
				}).header
		}
		Equal(w.T, "who may read the answer to the product's own "+method, asks(own).Get(allowed), own)
		for _, origin := range []string{site, "null", own + "." + strings.TrimPrefix(site, "https://"), strings.Replace(own, "https:", "http:", 1)} {
			for name := range asks(origin) {
				if strings.HasPrefix(name, "Access-Control-Allow-") {
					w.T.Errorf("a page of %s finds %s in the answer to its %s", origin, name, method)
				}
			}
		}
	}
	page := attackSignFetch(w, nil, http.MethodGet, "https://"+w.Product.Host+"/auth/", "", nil)
	Equal(w.T, "how the page for signing in is answered", page.status, http.StatusOK)
	attackSignUnframed(w, "the page for signing in", page.header)
}

// TestAPageIsAskedForWithoutTls reads a sign-in page on a network somebody else controls.
func TestAPageIsAskedForWithoutTls(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("carol@acme.example"), "acme.example")
	host := "https://" + w.Product.Host

	// An app of the product's own brings the pages that stand on the way into one.
	board := w.Product.AddApp("Tide Board", pb.AppKind_APP_KIND_OIDC)
	for _, one := range []struct {
		what, path string
		status     int
	}{
		{"the page for signing in", "/auth/", http.StatusOK},
		{"the page on the way into an app", apps.SignInPath + "?request_id=nobodys", http.StatusOK},
		{"the list of somebody's apps", apppages.AppsPath, http.StatusOK},
		{"the page after signing out", apps.SignedOutPath, http.StatusOK},
		{"the page a company's people come back to", "/company/" + acme.ID + "/return?code=forged&state=forged", http.StatusBadRequest},
		{"a request to open an app that names none", apps.AuthorizePath + "?client_id=nobodys&state=forged", http.StatusBadRequest},
		{"the page that shows a code, where it is off", ui.CodePagePath + "?code=forged", http.StatusNotFound},
		{"a sign-in that goes to an address of somebody else", "/oauth/start/google?return_to=https://mallory.example/", http.StatusBadRequest},
		{"an answer of a provider that nobody waits for", "/oauth/callback/google?code=forged&state=forged", http.StatusBadRequest},
		{"what the product says of itself to apps", apps.DiscoveryPath, http.StatusOK},
		{"the keys of the product", "/.well-known/jwks.json", http.StatusOK},
		{"an address with nothing at it", "/nowhere", http.StatusNotFound},
	} {
		answer := attackSignFetch(w, nil, http.MethodGet, host+one.path, "", nil)
		Equal(t, "how "+one.what+" is answered", answer.status, one.status)
		attackSignGuards(w, one.what, host+one.path, answer.header)
	}

	// So is a call answered, whether it is refused or brings a session. The session is kept in no cache.
	for _, body := range []string{`{}`, `{"nonsense"`} {
		address := host + identityv1connect.IdentityServiceFinishProofProcedure
		refused := attackSignFetch(w, nil, http.MethodPost, address, body, http.Header{"Content-Type": {"application/json"}})
		Equal(t, "how a call that says nothing is answered", refused.status, http.StatusBadRequest)
		attackSignGuards(w, "a refusal", address, refused.header)
	}
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()
	phone := alice.Device("Phone")
	w.Pass(time.Minute)
	asked := phone.Begin(alice.Code("alice@example.com"), attackSignUse)
	attackSignGuards(w, "the answer to a question for a code", host, w.Headers(phone))
	asked.Finish()
	attackSignGuards(w, "the answer that brings a session", host, w.Headers(phone))
	Equal(t, "what may keep a session", w.Headers(phone).Get("Cache-Control"), "no-store")

	// She goes into the app and out of it, and signs in through the product's page with an account elsewhere. Whatever
	// the product answers on these ways is looked at: each page, each redirect, each cookie.
	seen := attackSignWatches(laptop)
	if _, err := laptop.Open(board).signsOut(); err != nil {
		t.Fatalf("signing out of an app: %v", err)
	}
	attackSignByPage(laptop, w.Provider("google"), "alice@example.com")
	if seen.redirects == 0 || seen.cookies == 0 {
		t.Errorf("of the product's answers %d were redirects and %d set a cookie, so not all was looked at", seen.redirects, seen.cookies)
	}

	attackSignNewHost(w)
	attackSignConsole(w)
	attackSignFromCompany(acme)
}

// attackSignByPage signs somebody in through the product's own addresses with an account at a provider, up to the page
// that shows them a code to type into their app.
func attackSignByPage(d *Device, at *Provider, address string) {
	w := d.w
	w.T.Helper()
	page := "https://" + w.Product.Host + ui.CodePagePath
	w.Product.SetSetting("return_urls.allowed", append(settingOf(w.Product, "return_urls.allowed", []string{}), page))

	b := d.browser()
	left, err := b.opens("https://" + w.Product.Host + "/oauth/start/" + at.Name + "?" + url.Values{
		"return_to": {page}, "code_challenge": {oauth.CodeChallengeS256(strings.Repeat("a-verifier-", 5))}, "code_challenge_method": {"S256"},
	}.Encode())
	if err != nil {
		w.T.Fatalf("going to a provider: %v", err)
	}
	to, sent := at.openid.visit(at.Account(address), left.at.String())
	back, err := b.opens(to + "?" + sent.Encode())
	if err != nil {
		w.T.Fatalf("coming back from a provider: %v", err)
	}
	Equal(w.T, "where the browser ends", back.at.Path, ui.CodePagePath)
	Equal(w.T, "how the page that shows a code is answered", back.status, http.StatusOK)
	code := back.at.Query().Get("code")
	w.secret("a code of the product's own page", code)
	if code == "" || !strings.Contains(back.text, code) {
		w.T.Error("the page shows no code")
	}
}

// attackSignNewHost gives the product one more address. The first page that is asked for there is guarded as the others
// are, and so is what an address says that is nobody's.
func attackSignNewHost(w *World) {
	w.T.Helper()
	const added = "login.harbour.example"
	page := "https://" + added + "/auth/"
	attackSignGuards(w, "an address that is nobody's", page, attackSignFetch(w, nil, http.MethodGet, page, "", nil).header)
	Do(w, w.Staffed().AdminAddProjectAuthDomain, &pb.AdminAddProjectAuthDomainRequest{ProjectId: w.Product.ID, Hostname: added})
	answer := attackSignFetch(w, nil, http.MethodGet, page, "", nil)
	Equal(w.T, "how a host that was just added answers", answer.status, http.StatusOK)
	attackSignGuards(w, "the page of a host that was just added", page, answer.header)
}

// attackSignConsole reads the page where owners look after their products.
func attackSignConsole(w *World) {
	w.T.Helper()
	page := "https://" + w.hosting().consoles().Host + middleware.ConsolePathPrefix
	answer := attackSignFetch(w, nil, http.MethodGet, page, "", nil)
	Equal(w.T, "how the console is answered", answer.status, http.StatusOK)
	attackSignGuards(w, "the console", page, answer.header)
}

// attackSignFromCompany comes back from a company's own sign-in, by a redirect and by a form. The product's page sends
// the browser on with what it brought.
func attackSignFromCompany(c *Company) {
	w := c.w
	w.T.Helper()
	phone := c.Founder.Person.Device("Phone")
	for _, saml := range []bool{false, true} {
		idp := c.Admin().OwnSignIn(saml)
		account := idp.Account("carol@acme.example")
		asked := phone.Begin(account, attackSignUse)
		to, sent := idp.page().visit(account, asked.Asked.GetRedirectUrl())
		method, body, status, header := http.MethodGet, "", http.StatusSeeOther, http.Header(nil)
		if saml {
			method, body, status = http.MethodPost, sent.Encode(), http.StatusOK
			header = oneHeader("Content-Type", "application/x-www-form-urlencoded")
		} else {
			to += "?" + sent.Encode()
		}
		answer := attackSignFetch(w, nil, method, to, body, header)
		Equal(w.T, "how the product's page answers somebody who comes back from their company", answer.status, status)
		attackSignGuards(w, "the way back from a company", to, answer.header)
		Equal(w.T, "what may keep the way back from a company", answer.header.Get("Cache-Control"), "no-store")
	}
}
