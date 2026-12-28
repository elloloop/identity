//go:build e2e

package ways

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/pkg/oauth"
)

const (
	// olderCallsLate is long after everything that waits for an answer is over.
	olderCallsLate = 61 * time.Minute
	// olderCallsAudience is what a provider's kit in the product's app on a phone is known by.
	olderCallsAudience = "app.harbour.example"
	// olderCallsVerifier is what an app keeps while its person is at the product's own page.
	olderCallsVerifier = "a-verifier-a-verifier-a-verifier-a-verifier-a-verifier-"
)

// olderCallsSaid is a refusal as an app from before reads it: a code and a sentence it knows. The zero one is a call
// that does what it was asked to.
type olderCallsSaid struct {
	Code connect.Code
	Says string
}

// olderCallsNothing stands for a call that a newer app has no reason to make, so nothing is done.
func olderCallsNothing() *Refusal { return &Refusal{Says: "a newer app has nothing to ask here"} }

// olderCallsLed is what an answer led to: a session of an account, one more step to prove, or nothing but a proof.
type olderCallsLed struct {
	user, access, refresh string
	// next is what the step that follows is asked for with.
	next string
}

// olderCallsSession is an answer that opens a session.
type olderCallsSession interface {
	GetUser() *pb.User
	GetAccessToken() string
	GetRefreshToken() string
}

// olderCallsOpens makes a call of an app from before and returns what it led to. It may be used on any goroutine.
func olderCallsOpens[Req, Res any](s *olderCallsSide, call Call[Req, Res], req *Req) (olderCallsLed, *Refusal) {
	answer, refused := Try(s.w, call, req)
	if refused != nil {
		return olderCallsLed{}, refused
	}
	session, opens := any(answer).(olderCallsSession)
	if !opens {
		return olderCallsLed{}, nil
	}
	led := olderCallsHeldBy(session)
	if more, asks := any(answer).(interface{ GetLoginChallengeId() string }); asks {
		led.next = more.GetLoginChallengeId()
	}
	return led, nil
}

func olderCallsHeldBy(session olderCallsSession) olderCallsLed {
	return olderCallsLed{
		user: session.GetUser().GetId(), access: session.GetAccessToken(), refresh: session.GetRefreshToken(),
	}
}

// olderCallsFlow is one way through a proof: who is there, how an app from before begins and ends it, and what a newer
// app does with it afterwards.
type olderCallsFlow struct {
	use pb.ProofUse
	// ready brings the people, the app and the key.
	ready func(s *olderCallsSide)
	// asks begins as an app from before does. What it was told is written as a newer app is told it, so one key answers
	// both.
	asks func(s *olderCallsSide, r *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal)
	// answers ends it as an app from before does, with what a newer app would send. It runs on any goroutine.
	answers func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal)
	// takes is the call a newer app makes with a proof that is for one call. It runs on any goroutine.
	takes func(s *olderCallsSide, proofID string) *Refusal
	// alone is set where one call begins and ends the proof.
	alone bool
	// wrong is what an answer that is no good is told, whatever is the matter with it.
	wrong olderCallsSaid
}

// olderCallsSide is one telling of a story: with an app from before, or with a newer one. Everything in it is named
// after its mark, so that the two never meet and can be compared afterwards.
type olderCallsSide struct {
	w     *World
	flow  olderCallsFlow
	older bool
	n     int
	mark  string
	// beta is another product of the same host, and family a parent's family. Both are made when a story first asks.
	beta   func() *Product
	family func() *productFamily

	// alice is whom the story is about, laptop where she is signed in, app the one the calls come from, and name what
	// she proves.
	alice  *Person
	laptop *Device
	app    *Device
	name   string
	secret string
	key    Key
	at     *Provider
	totp   *Authenticator
	// old is the identifier that goes when the new one comes.
	old string
	// after is the first step, where the proof is the second one.
	after   string
	started *pb.StartProofRequest
	asked   *pb.StartProofResponse

	// opened is what the person has in the end, and seen what a list showed them.
	opened string
	seen   []string
}

// address is an address of this telling alone.
func (s *olderCallsSide) address(of string) string { return of + "." + s.mark + "@example.com" }

// domain is the domain of a company of this telling alone.
func (s *olderCallsSide) domain() string { return "acme-" + s.mark + ".example" }

// The numbers of one telling: the one she has, the one she proves, and one more.
const (
	olderCallsOwn = iota
	olderCallsNew
	olderCallsMore
)

// number is a number of this telling alone.
func (s *olderCallsSide) number(which int) string {
	side := 1
	if s.older {
		side = 0
	}
	return fmt.Sprintf("+447700900%d%02d", 2*which+side+1, s.n)
}

// passes lets time go by. The app gets new tokens afterwards, as the ones it has may have run out.
func (s *olderCallsSide) passes(d Span) {
	s.w.T.Helper()
	s.w.Pass(d)
	if s.app != nil && s.app.Access != "" {
		s.app.Renew()
	}
}

// joins is somebody who signs up by a code to a name of theirs. The name can be sent another code afterwards.
func (s *olderCallsSide) joins(name string) *Device {
	s.w.T.Helper()
	d := s.w.Person(name).SignUp()
	s.passes(codeEvery)
	return d
}

// signsUp makes alice's account, on her laptop.
func (s *olderCallsSide) signsUp() {
	s.w.T.Helper()
	s.name = s.address("own")
	s.laptop = s.joins(s.name)
	s.alice, s.app = s.laptop.Person, s.laptop
}

// signsUpUnproved is somebody who made an account with a password. Nobody asked yet whether the address is theirs.
func (s *olderCallsSide) signsUpUnproved(name string) *Device {
	s.w.T.Helper()
	s.w.Product.SetSetting("login.require_verified_email", "off")
	d := s.w.Person(name).Device("Laptop")
	made := Do(s.w, d.PasswordSignup, &pb.PasswordSignupRequest{Email: name, Password: racePassword(s.w)})
	d.holds(made.GetAccessToken(), made.GetRefreshToken())
	d.Person.ID = made.GetUser().GetId()
	s.passes(codeEvery)
	return d
}

// comes makes somebody the one the story is about, who is at a new device and proves one name by a code.
func (s *olderCallsSide) comes(who *Person, name string) {
	s.alice, s.name = who, name
	s.app = who.Device("Phone")
	s.key = &Again{Key: who.Code(name)}
}

// proves has alice prove a name she reads from now on by a code.
func (s *olderCallsSide) proves(name string) {
	s.alice.NowReads(name)
	s.name, s.key = name, &Again{Key: s.alice.Code(name)}
}

// signsUpAt makes alice's account with the one she has at a provider. The app in the story is another device of hers.
func (s *olderCallsSide) signsUpAt(provider string) *Account {
	s.w.T.Helper()
	s.at = s.w.Provider(provider)
	s.name = s.address("own")
	account := s.at.Account(s.name)
	s.laptop = s.w.Person(s.name).Device("Laptop")
	s.laptop.SignUp(account)
	s.passes(codeEvery)
	s.alice = s.laptop.Person
	s.app = s.alice.Device("Phone")
	return account
}

// getsPassword gives alice a password, on her laptop.
func (s *olderCallsSide) getsPassword() {
	s.w.T.Helper()
	s.secret = racePassword(s.w)
	s.laptop.SetPassword(s.secret)
}

// getsNumber gives alice one more number to sign in by, and returns its id.
func (s *olderCallsSide) getsNumber(which int) string {
	s.w.T.Helper()
	number := s.number(which)
	s.alice.NowReads(number)
	return s.laptop.Add(s.alice.Code(number)).GetId()
}

// company is a company of this telling alone. Its founder has an address elsewhere.
func (s *olderCallsSide) company() *Company {
	s.w.T.Helper()
	return s.w.Company("Acme "+s.mark, s.w.Person(s.address("bob")), s.domain())
}

// child is a child of the family, on a tablet.
func (s *olderCallsSide) child() *Device {
	s.w.T.Helper()
	family := s.family()
	family.Founder.Renew() // The story before may have taken long.
	return family.child("robin" + s.mark)
}

// recovers gives somebody an address that only gets the account back.
func (s *olderCallsSide) recovers(d *Device, name string) string {
	s.w.T.Helper()
	d.Person.NowReads(name)
	return Do(s.w, d.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: d.Shown(d.Person.Code(name)), Use: pb.IdentifierUse_IDENTIFIER_USE_RECOVERY,
	}).GetIdentifier().GetId()
}

// begins begins the proof, which may be refused.
func (s *olderCallsSide) begins() *Refusal {
	s.w.T.Helper()
	s.started = s.app.beginning(s.key, s.flow.use, func(r *pb.StartProofRequest) { r.AfterProofId = s.after })
	var refused *Refusal
	if s.older {
		s.asked, refused = s.flow.asks(s, s.started)
	} else {
		s.asked, refused = Try(s.w, s.app.StartProof, s.started)
	}
	return refused
}

// begun begins the proof, which must work. Where one call does both there is nothing to begin.
func (s *olderCallsSide) begun() {
	s.w.T.Helper()
	if s.flow.alone {
		return
	}
	if refused := s.begins(); refused != nil {
		s.w.T.Fatalf("a proof could not be begun: %v, %s (%s)", refused.Code, refused.Says, refused.Reason)
	}
}

// answer is the right answer to what was begun. It is written once and may be sent often.
func (s *olderCallsSide) answer() *pb.FinishProofRequest {
	s.w.T.Helper()
	r := &pb.FinishProofRequest{ProofId: s.asked.GetProofId()}
	if s.flow.alone {
		r.Start = s.app.beginning(s.key, s.flow.use)
	}
	s.key.Answer(s.w, s.asked, r)
	return r
}

// sent sends an answer and does with it all that an app does by itself: it makes an account for a name nobody has, and
// uses a proof that is for one call. It keeps nothing, and may be used on any goroutine.
func (s *olderCallsSide) sent(r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
	if s.older {
		return s.flow.answers(s, r)
	}
	answer, refused := Try(s.w, s.app.FinishProof, proto.CloneOf(r))
	proofID := cmp.Or(answer.GetProofId(), r.GetProofId())
	if nobodys := answer.GetUnheld(); nobodys != nil && !nobodys.GetHeldFromBefore() {
		answer, refused = Try(s.w, s.app.FinishProof, &pb.FinishProofRequest{ProofId: proofID, MakeAccount: true})
	}
	if refused != nil {
		return olderCallsLed{}, refused
	}
	switch result := answer.GetResult().(type) {
	case *pb.FinishProofResponse_SignedIn:
		return olderCallsHeldBy(result.SignedIn), nil
	case *pb.FinishProofResponse_Next:
		return olderCallsLed{next: proofID}, nil
	case *pb.FinishProofResponse_Proved:
		if s.flow.takes == nil {
			return olderCallsLed{}, nil
		}
		return olderCallsLed{}, s.flow.takes(s, proofID)
	default:
		return olderCallsLed{}, &Refusal{Says: "the proof led to " + ledTo(answer)}
	}
}

// keeps puts what an answer led to on the app, and looks whether a session is one.
func (s *olderCallsSide) keeps(led olderCallsLed) {
	s.w.T.Helper()
	switch {
	case led.next != "":
		s.opened = "one more step"
		return
	case led.access == "":
		return
	case s.alice.ID == "":
		s.opened, s.alice.ID = "a new account", led.user
	default:
		s.opened = "her account"
	}
	s.app.holds(led.access, led.refresh)
	s.app.Works()
}

// sends sends an answer and keeps what it led to.
func (s *olderCallsSide) sends(r *pb.FinishProofRequest) *Refusal {
	s.w.T.Helper()
	led, refused := s.sent(r)
	if refused != nil {
		return refused
	}
	s.keeps(led)
	return nil
}

// adds is what a newer app does with a proof of one more name.
func (s *olderCallsSide) adds(proofID string, use pb.IdentifierUse, isMain bool) *Refusal {
	_, refused := Try(s.w, s.app.AddIdentifier, &pb.AddIdentifierRequest{ProofId: proofID, Use: use, Main: isMain})
	return refused
}

// drops is how a newer app takes a name off the account.
func (s *olderCallsSide) drops(identifierID string) *Refusal {
	_, refused := Try(s.w, s.app.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: identifierID})
	return refused
}

// replaces is what a newer app does to put one name in the place of another, in one call. Without another it adds one.
func (s *olderCallsSide) replaces(proofID string, isMain bool) *Refusal {
	_, refused := Try(s.w, s.app.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: proofID, Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN, Main: isMain, ReplacesIdentifierId: s.old,
	})
	return refused
}

// letters is how many mails or texts came to the name the story is about.
func (s *olderCallsSide) letters() int {
	s.w.T.Helper()
	switch {
	case s.name == "":
		return 0
	case isNumber(s.name):
		return len(s.w.Texts.To(s.name))
	default:
		return len(s.w.Post.To(s.name))
	}
}

// state is what the service keeps of everybody in this telling, with the same words in both.
func (s *olderCallsSide) state() []string {
	s.w.T.Helper()
	names := []string{"%" + s.mark + "%", s.number(olderCallsOwn), s.number(olderCallsNew), s.number(olderCallsMore)}
	return s.alike(olderCallsState(s.w, names...))
}

// alike writes the names of this telling as the other one's are written, and puts what it wrote in order.
func (s *olderCallsSide) alike(texts []string) []string {
	names := strings.NewReplacer(
		s.mark, "mark", s.number(olderCallsOwn), "her number",
		s.number(olderCallsNew), "the number she proves", s.number(olderCallsMore), "one more number",
	)
	written := make([]string, len(texts))
	for i, text := range texts {
		written[i] = names.Replace(text)
	}
	slices.Sort(written)
	return written
}

// olderCallsState reads the accounts that have a name like one of these, each with all its names and sessions.
func olderCallsState(w *World, names ...string) []string {
	w.T.Helper()
	type line struct{ User, Has string }
	var lines []line
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, `
			WITH whose AS (
				SELECT user_id FROM identifiers
				WHERE project_id = $1 AND (value LIKE ANY ($2::text[]) OR address LIKE ANY ($2::text[]))
			)
			SELECT user_id, concat_ws(' ', kind, source, CASE WHEN source = 'github' THEN 'a number' ELSE value END, use, state,
				CASE WHEN is_main THEN 'main' END)
			FROM identifiers WHERE project_id = $1 AND user_id IN (SELECT user_id FROM whose)
			UNION ALL
			SELECT user_id, CASE WHEN revoked_at_ms = 0 THEN 'an open session' ELSE 'a session that ended for ' || ended_why END
			FROM sessions WHERE project_id = $1 AND user_id IN (SELECT user_id FROM whose)`, w.Product.ID, names)
		if err != nil {
			return fmt.Errorf("asking for names and sessions: %w", err)
		}
		lines, err = pgx.CollectRows(rows, pgx.RowToStructByPos[line])
		if err != nil {
			return fmt.Errorf("reading names and sessions: %w", err)
		}
		return nil
	})

	accounts := map[string][]string{}
	for _, one := range lines {
		accounts[one.User] = append(accounts[one.User], one.Has)
	}
	state := make([]string, 0, len(accounts))
	for _, has := range accounts {
		slices.Sort(has)
		state = append(state, strings.Join(has, "; "))
	}
	slices.Sort(state)
	return state
}

// olderCallsSpoiled is the same answer with one thing wrong in it.
func olderCallsSpoiled(w *World, r *pb.FinishProofRequest) *pb.FinishProofRequest {
	w.T.Helper()
	wrong := proto.CloneOf(r)
	switch answer := wrong.GetAnswer().(type) {
	case *pb.FinishProofRequest_Code:
		answer.Code = signInWrong(answer.Code)
	case *pb.FinishProofRequest_Password:
		answer.Password = signInWrong(answer.Password)
	case *pb.FinishProofRequest_LinkSecret:
		answer.LinkSecret = signInWrong(answer.LinkSecret)
	case *pb.FinishProofRequest_Redirect:
		answer.Redirect.State = signInWrong(answer.Redirect.GetState())
	case *pb.FinishProofRequest_IdToken:
		signature := strings.LastIndex(answer.IdToken, ".") + 1
		answer.IdToken = answer.IdToken[:signature] + signInWrong(answer.IdToken[signature:])
	case *pb.FinishProofRequest_PasskeyJson:
		var signed passkeyCredential
		if err := json.Unmarshal([]byte(answer.PasskeyJson), &signed); err != nil {
			w.T.Fatalf("reading the answer of a passkey: %v", err)
		}
		signed.Response.Signature[len(signed.Response.Signature)-1] ^= 1
		answer.PasskeyJson = string(passkeyJSON(w, signed))
	default:
		w.T.Fatalf("nobody knows how to spoil %T", answer)
	}
	return wrong
}

// olderCallsLink is the link in a mail to a name: to one the account has, or to one it wants.
type olderCallsLink struct {
	w    *World
	name string
	// identifierID is set where the account has the name.
	identifierID string
	before       int
}

// Way is a mail, as for a code: the same one holds both.
func (k *olderCallsLink) Way() pb.Way { return pb.Way_WAY_EMAIL_CODE }

// Start asks for the mail, and remembers what came before it.
func (k *olderCallsLink) Start(r *pb.StartProofRequest) {
	r.Way, r.IdentifierId, r.RedirectUri = k.Way(), k.identifierID, signInPage
	if k.identifierID == "" {
		r.Address = k.name
	}
	k.before = len(k.w.Post.To(k.name))
}

// Answer opens the link in the one mail that came since.
func (k *olderCallsLink) Answer(w *World, _ *pb.StartProofResponse, r *pb.FinishProofRequest) {
	w.T.Helper()
	letters := w.Post.To(k.name)
	if came := len(letters) - k.before; came != 1 {
		w.T.Fatalf("%d mails came to %s since a link was asked for, and one must", came, k.name)
	}
	r.Answer = &pb.FinishProofRequest_LinkSecret{LinkSecret: signInToken(w, letters[k.before].Link(w))}
}

// olderCallsButton is the button of a provider, for a story that goes no further than pressing it. Without a page to
// come back to it is the button of the provider's own kit.
type olderCallsButton struct{ provider, back string }

// Way is a provider.
func (k olderCallsButton) Way() pb.Way { return pb.Way_WAY_PROVIDER }

// Start presses it.
func (k olderCallsButton) Start(r *pb.StartProofRequest) {
	r.Way, r.Provider, r.RedirectUri = k.Way(), k.provider, k.back
}

// Answer fails: nobody comes back.
func (k olderCallsButton) Answer(w *World, _ *pb.StartProofResponse, _ *pb.FinishProofRequest) {
	w.T.Helper()
	w.T.Fatalf("nobody comes back from %s in this story", k.provider)
}

// olderCallsKit is an account at a provider whose own kit is in the app: no browser opens, and the app gets a token.
type olderCallsKit struct {
	at       *Provider
	account  *Account
	audience string
}

// Way is a provider.
func (k *olderCallsKit) Way() pb.Way { return pb.Way_WAY_PROVIDER }

// Start asks for the number that goes into the token.
func (k *olderCallsKit) Start(r *pb.StartProofRequest) { r.Way, r.Provider = k.Way(), k.at.Name }

// Answer is the token the kit got for the number.
func (k *olderCallsKit) Answer(w *World, asked *pb.StartProofResponse, r *pb.FinishProofRequest) {
	w.T.Helper()
	openid := k.at.openid
	asks := grant{page: url.Values{"nonce": {olderCallsDigest(asked.GetNativeNonce())}}, account: *k.account}
	token, err := openid.signing().token(openid.says(asks, k.audience))
	if err != nil {
		w.T.Fatalf("making the token of a provider's kit: %v", err)
	}
	w.secret("a token of a provider's kit", token)
	r.Answer = &pb.FinishProofRequest_IdToken{IdToken: token}
}

// olderCallsKeyAt is how one way of signing in with an account at a provider uses it.
type olderCallsKeyAt func(s *olderCallsSide, account *Account) Key

// olderCallsAtPage goes to the provider's page and comes back to the app.
func olderCallsAtPage(_ *olderCallsSide, account *Account) Key { return &Again{Key: account} }

// olderCallsAtKit asks the provider's kit in the app.
func olderCallsAtKit(s *olderCallsSide, account *Account) Key {
	return &Again{Key: &olderCallsKit{at: s.at, account: account, audience: olderCallsAudience}}
}

// olderCallsAtOwnPage goes by the product's own page, which a newer app has no need of.
func olderCallsAtOwnPage(s *olderCallsSide, account *Account) Key {
	if !s.older {
		return olderCallsAtPage(s, account)
	}
	return &Again{Key: &olderCallsOwnPage{Account: account, at: s.at, app: s.app}}
}

// olderCallsDigest is how a kit is given a number.
func olderCallsDigest(number string) string {
	digest := sha256.Sum256([]byte(number))
	return hex.EncodeToString(digest[:])
}

// olderCallsOwnPage is an account at a provider that somebody comes back from through the product's own page, with a
// code that serves once. The app's verifier is in the place of the state, as an app from before has no state here.
type olderCallsOwnPage struct {
	*Account
	at  *Provider
	app *Device
}

// Answer goes to the product's page, from there to the provider, and back.
func (k *olderCallsOwnPage) Answer(w *World, _ *pb.StartProofResponse, r *pb.FinishProofRequest) {
	w.T.Helper()
	browser := k.app.browser()
	left, err := browser.opens("https://" + w.Product.Host + "/oauth/start/" + k.at.Name + "?" + url.Values{
		"return_to": {olderCallsCodePage(w)}, "code_challenge": {oauth.CodeChallengeS256(olderCallsVerifier)}, "code_challenge_method": {"S256"},
	}.Encode())
	if err != nil {
		w.T.Fatalf("going to a provider by the product's page: %v", err)
	}
	to, sent := k.at.openid.visit(k.Account, left.at.String())
	back, err := browser.opens(to + "?" + sent.Encode())
	if err != nil {
		w.T.Fatalf("coming back from a provider to the product's page: %v", err)
	}
	code := back.at.Query().Get("code")
	if code == "" {
		w.T.Fatalf("the product's page sent the browser to %s without a code", back.at.Path)
	}
	w.secret("a code of the product's own page", code)
	r.Answer = &pb.FinishProofRequest_Redirect{Redirect: &pb.RedirectAnswer{Code: code, State: olderCallsVerifier}}
}

// olderCallsCodePage is the page of the product where such a sign-in ends.
func olderCallsCodePage(w *World) string { return "https://" + w.Product.Host + ui.CodePagePath }
