//go:build e2e

package ways

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
)

// What the family types: the addresses of the grown-ups, and the password Kim types again for a child.
const (
	productsPatAt      = "pat@example.com"
	productsKimAt      = "kim@example.com"
	productsPatsSecret = "Eleven larches by the gate! 7"
	productsKimsSecret = "Four doors and a bell! 7"
)

// productsArcade is a game of the product that is for thirteen and older.
const productsArcade = "arcade"

// productsNotice names the words a parent is shown before they consent.
const productsNotice = "2031-03"

// Robin is nine when most of the stories begin, and Pat and Kim are grown up.
var (
	productsRobinBorn = time.Date(2022, time.February, 1, 0, 0, 0, 0, time.UTC)
	productsGrownUp   = time.Date(1994, time.May, 17, 0, 0, 0, 0, time.UTC)
)

// productsFamily is a family that uses a product. Pat made it, and an account for Robin.
type productsFamily struct {
	*productFamily
	w *World
	// tablet is Robin's, and kims the laptop of Kim, another grown-up.
	tablet, kims *Device
	consent      *pb.ConsentRecord
}

// productsAges is a product that tells ages apart. A child may come in with a password, and a grown-up needs a passkey.
func productsAges(t *testing.T, options ...Option) *World {
	t.Helper()
	return New(t, append([]Option{
		Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }),
		Set("ways.default_rule", map[string]any{
			"members":  map[string]any{"ways": []string{identity.WayPasskey}},
			"children": map[string]any{"ways": []string{identity.WayPassword, identity.WayPasskey}},
		}),
		Set("age_gate.minor_data_minimization", true),
		Set("products."+productsArcade+".minimum_age_band", "teen"),
		Set("oidc_provider.sign_in_max_age_seconds", 3600),
	}, options...)...)
}

// newProductsFamily is a family where Robin was born on a day, and is signed in on a tablet.
func newProductsFamily(t *testing.T, born time.Time) *productsFamily {
	t.Helper()
	w := productsAges(t)
	s := &productsFamily{w: w, productFamily: productParent(w, productsPatAt)}
	s.tablet, s.consent = s.makes("robin", born)
	return s
}

// makes has Pat make an account for a child called Robin, with a name to sign in by and a password. It is the child's
// tablet, signed in.
func (s *productsFamily) makes(username string, born time.Time) (*Device, *pb.ConsentRecord) {
	s.w.T.Helper()
	ask := s.asks(username)
	ask.DisplayName, ask.DateOfBirthMs, ask.Password = "Robin", born.UnixMilli(), childSecret
	s.w.secret("the password of a child", childSecret)
	made := Do(s.w, s.Admin().CreateManagedChildAccount, ask)
	Equal(s.w.T, "the address of a child who has none", made.GetChild().GetEmail(), "")

	child := s.w.Person(username)
	child.ID = made.GetChild().GetId()
	tablet := child.Device("Tablet")
	tablet.SignIn(Password{Name: username, Secret: childSecret})
	return tablet, made.GetConsent()
}

// robin is the id of the child.
func (s *productsFamily) robin() string { return s.tablet.Person.ID }

// robinsKey is the password the child signs in with by now.
func (s *productsFamily) robinsKey() Password {
	key, _ := newestKey[Password](s.tablet.Person)
	return key
}

// kimSigns has Kim make an account, with a passkey.
func (s *productsFamily) kimSigns() {
	s.kims = s.w.Person(productsKimAt).SignUp()
	s.kims.MakePasskey("Laptop")
}

// kimJoins makes Kim an admin of the family, who has a password to type again for a child.
func (s *productsFamily) kimJoins() {
	s.w.T.Helper()
	doorsJoins(s.Admin(), s.kims, productsKimAt, connectionAsAdmin)
	s.kims.SetPassword(productsKimsSecret)
}

// takesBack has Pat take the consent back, and checks what is left of Robin's sign-in.
func (s *productsFamily) takesBack() {
	s.w.T.Helper()
	s.tablet.Renew()
	s.Founder.Recently()
	left := Do(s.w, s.Founder.RevokeParentalConsent, &pb.RevokeParentalConsentRequest{
		ChildUserId: s.robin(), Reason: "Too much of the evening goes into it",
	})
	Equal(s.w.T, "the status of a child nobody consents for", left.GetChildStatus(), pb.UserStatus_USER_STATUS_PENDING_PARENTAL_CONSENT)
	Equal(s.w.T, "when the consent ended", left.GetRecord().GetRevokedAt().AsTime().UnixMilli(), s.w.Clock.Now().UnixMilli())
	Equal(s.w.T, "who ended it", left.GetRecord().GetRevokedByUserId(), s.Founder.Person.ID)
	s.tablet.Over("account_suspended")
	if on := s.tablet.goes([]Key{s.robinsKey()}); on.refused == nil {
		s.w.T.Fatalf("a child nobody consents for signed in, and was led to %s", ledTo(on.answer))
	}
	Equal(s.w.T, "how many children somebody has who took the consent back", len(childrenOf(s.Founder)), 0)
}

// kimConsents has Kim answer for Robin from now on, and Robin sign in again.
func (s *productsFamily) kimConsents() {
	s.w.T.Helper()
	s.kims.Recently()
	given := Do(s.w, s.kims.GrantParentalConsent, &pb.GrantParentalConsentRequest{
		ChildUserId: s.robin(), PolicyVersion: productsNotice, StepUpPassword: productsKimsSecret,
	})
	Equal(s.w.T, "the status of a child somebody consents for again", given.GetChildStatus(), pb.UserStatus_USER_STATUS_ACTIVE)
	Equal(s.w.T, "who consents by now", given.GetRecord().GetConsentingUserId(), s.kims.Person.ID)
	s.tablet.SignIn(s.robinsKey())
	profile := Do(s.w, s.kims.GetManagedChildProfile, &pb.GetManagedChildProfileRequest{
		ChildUserId: s.robin(), StepUpPassword: productsKimsSecret,
	}).GetChild()
	Equal(s.w.T, "whose profile Kim reads by now", profile.GetId(), s.robin())
}

// handsOver makes Kim the owner of the family.
func (s *productsFamily) handsOver() {
	s.w.T.Helper()
	moved := Do(s.w, s.Admin().TransferTenantOwnership, &pb.TransferTenantOwnershipRequest{TenantId: s.ID, UserId: s.kims.Person.ID})
	Equal(s.w.T, "who owns the family by now", moved.GetOwner().GetUserId(), s.kims.Person.ID)
}

// mayNotGo checks that Pat cannot close the account now. Being asked to prove more would not be the refusal that is
// meant.
func (s *productsFamily) mayNotGo(why string) {
	s.w.T.Helper()
	s.Founder.Recently()
	done, refused := Try(s.w, s.Founder.DeleteMyAccount, &pb.DeleteMyAccountRequest{Reason: "We play outside now"})
	if refused == nil {
		s.w.T.Fatalf("%s, and Pat's account goes all the same at %d", why, done.GetDeletionScheduledAtMs())
	}
	if refused.Code != connect.CodeFailedPrecondition || refused.Reason == refusal.MoreProofNeeded {
		s.w.T.Errorf("%s, and Pat was refused with %v (%s). It says %q", why, refused.Code, refused.Reason, refused.Says)
	}
	s.Founder.Works()
	s.tablet.Works()
}

// goes has Pat close the account, and checks that nothing is left of it once its time is over.
func (s *productsFamily) goes() {
	s.w.T.Helper()
	s.Founder.Recently()
	Do(s.w, s.Founder.DeleteMyAccount, &pb.DeleteMyAccountRequest{Reason: "We play outside now"})
	s.Founder.Over("account_closed")
	s.w.Pass(productsKeptFor - Day)
	s.tablet.SignIn(s.robinsKey()) // Nobody used it, nor Kim's laptop, for longer than a session lasts.
	passkey, _ := newestKey[*Passkey](s.kims.Person)
	s.kims.SignIn(passkey)
	s.w.Pass(2 * Day)
	Equal(s.w.T, "how many accounts Pat has", s.w.Database.Kept("users", "id = '"+s.Founder.Person.ID+"'"), 0)
}

// isAlone checks that Robin waits for a consent once the only guardian is gone: the tablet is signed out, and Robin's
// own password does not sign it in again.
func (s *productsFamily) isAlone() {
	s.w.T.Helper()
	s.tablet.Over("account_suspended")
	s.tablet.CannotSignIn(connect.CodePermissionDenied, refusal.AccountNotActive, s.robinsKey())
}

// isInKimsCare checks that Robin and the family go on without Pat.
func (s *productsFamily) isInKimsCare() {
	s.w.T.Helper()
	s.tablet.SignIn(s.robinsKey())
	s.kims.Renew()
	Equal(s.w.T, "how many children Kim has", len(childrenOf(s.kims)), 1)
	family := doorsAt(s.kims, s.Company)
	Equal(s.w.T, "the role of whoever answers for Robin", family.Place(s.kims.Person).GetRole(), identity.RoleOwner)
	if left := family.Place(s.Founder.Person); left != nil {
		s.w.T.Errorf("somebody whose account is closed is still in the family: %v", left)
	}
	s.tablet.Enter(s.Company)
	Equal(s.w.T, "how many consents for Robin are written down", s.consents(), 2)
}

// consents is how many consents for Robin are kept, those that ended among them: they outlive whoever gave them.
func (s *productsFamily) consents() int {
	s.w.T.Helper()
	return s.w.Database.Kept("parental_consents", "child_user_id = '"+s.robin()+"'")
}

// later lets time pass until a moment, and has the family sign in again, as no session lasts for years.
func (s *productsFamily) later(at time.Time) {
	s.w.T.Helper()
	s.w.Pass(at.Sub(s.w.Clock.Now()))
	passkey, _ := newestKey[*Passkey](s.Founder.Person)
	s.Founder.SignIn(passkey)
	s.tablet.SignIn(s.robinsKey())
	if s.kims != nil {
		passkey, _ := newestKey[*Passkey](s.kims.Person)
		s.kims.SignIn(passkey)
	}
}

// robinIs checks what follows from Robin's age: the band the account and the parent's list show, whether the game for
// older ones opens, and whether the product keeps a picture. Nobody tells the service that it changed.
func (s *productsFamily) robinIs(band pb.AgeBand, older bool) {
	s.w.T.Helper()
	s.Founder.Renew()
	s.tablet.Works()
	Equal(s.w.T, "the age Robin is shown as", Do(s.w, s.tablet.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser().GetAgeBand(), band)
	children := childrenOf(s.Founder)
	if len(children) != 1 {
		s.w.T.Fatalf("Pat has one child, and is shown %s", inWords(children))
	}
	Equal(s.w.T, "the age Pat's list shows Robin as", children[0].GetAgeBand(), band)

	refused := productsPlays(s.tablet, s.robinsKey())
	switch {
	case older && refused != nil:
		s.w.T.Errorf("the game for older ones did not open: %v, %s (%s)", refused.Code, refused.Says, refused.Reason)
	case !older && refused == nil:
		s.w.T.Error("the game for older ones opened to a child")
	case !older:
		Equal(s.w.T, "why the game does not open", refused.Reason, refusal.ProductAgeRestricted)
		Equal(s.w.T, "the code the game is refused with", refused.Code, connect.CodePermissionDenied)
	}

	shown := Do(s.w, s.tablet.UpdateProfile, &pb.UpdateProfileRequest{Name: "Robin", AvatarUrl: "https://pictures.example.com/robin.png"})
	Equal(s.w.T, "whether the product keeps a picture of Robin", shown.GetUser().GetAvatarUrl() != "", older)
}

// productsPlays signs somebody in from the game for older ones, and returns why it does not open, or nil.
func productsPlays(d *Device, key Key) *Refusal {
	d.w.T.Helper()
	p := d.Begin(key, pb.ProofUse_PROOF_USE_SIGN_IN)
	_, refused := Try(d.w, productsFrom(productsArcade, d.FinishProof), p.answering(nil))
	return refused
}

// productsFrom is a call as one of the apps of a product makes it, which says which one it is.
func productsFrom[Req, Res any](app string, call Call[Req, Res]) Call[Req, Res] {
	return func(ctx context.Context, r *connect.Request[Req]) (*connect.Response[Res], error) {
		r.Header().Set(middleware.ProductHeader, app)
		return call(ctx, r)
	}
}

// productsBorn signs in somebody the product does not know the age of. They are asked when they were born, and the
// answer goes on with the sign-in.
func productsBorn(d *Device, key Key, born time.Time, finishing ...Finishing) *pb.User {
	w := d.w
	w.T.Helper()
	_, refused := d.Begin(key, pb.ProofUse_PROOF_USE_SIGN_IN).Try(finishing...)
	if refused == nil || refused.Reason != refusal.DOBRequired {
		w.T.Fatalf("%q was to be asked for a date of birth, and was answered with %+v", d.Name, refused)
	}
	Equal(w.T, "the code of the question when one was born", refused.Code, connect.CodeFailedPrecondition)
	asked, ok := refused.Detail.(*pb.DOBRequiredDetails)
	if !ok || asked.GetCompletionToken() == "" {
		w.T.Fatalf("the question when one was born came without a ticket to answer with: %v", refused.Detail)
	}
	w.secret("the ticket for a date of birth", asked.GetCompletionToken())

	answer := &pb.SubmitDateOfBirthRequest{CompletionToken: asked.GetCompletionToken(), DateOfBirthMs: born.UnixMilli()}
	in := Do(w, d.SubmitDateOfBirth, answer)
	d.Person.ID = in.GetUser().GetId()
	d.holds(in.GetAccessToken(), in.GetRefreshToken())
	d.proved = map[pb.Way]time.Time{key.Way(): w.Clock.Now()}
	d.Person.keeps(key)
	return in.GetUser()
}

// productsFamilyGoes tells the whole story, of a product that asks everybody when they were born.
func productsFamilyGoes(t *testing.T) {
	s := &productsFamily{w: productsAges(t)}
	productsGoes(s.w, func() {},
		s.everybodyIsAsked, s.patSignsUp, s.robinGetsAnAccount, s.robinMayNot,
		s.theTabletIsLost, s.kimIsRefused, s.robinTurnsThirteen,
		func() { s.mayNotGo("Pat is the only owner of the family") }, s.takesBack, s.kimConsents, s.handsOver, s.goes, s.isInKimsCare)
}

// everybodyIsAsked has the product ask when one was born. Its own owner is not asked, as the console is another project.
func (s *productsFamily) everybodyIsAsked() {
	product := s.w.Product
	product.SetSetting("age_gate.require_dob", true)
	product.Owner.SignIn(product.ownerKey)
}

func (s *productsFamily) patSignsUp() {
	pat := s.w.Person(productsPatAt)
	laptop := pat.Device("Laptop")
	in := productsBorn(laptop, pat.Code(productsPatAt), productsGrownUp, MakingAnAccount)
	Equal(s.w.T, "the age Pat is shown as", in.GetAgeBand(), pb.AgeBand_AGE_BAND_ADULT)
	laptop.MakePasskey("Laptop")
	s.productFamily = &productFamily{Company: s.w.Company("The Larches", pat), secret: productsPatsSecret}
	s.Founder.SetPassword(s.secret)
}

// robinGetsAnAccount checks what is written down of the consent: whose, for whom, to what, when, from where, and how
// whoever gave it had shown who they are.
func (s *productsFamily) robinGetsAnAccount() {
	s.tablet, s.consent = s.makes("robin", productsRobinBorn)
	Equal(s.w.T, "whom the consent is for", s.consent.GetChildUserId(), s.robin())
	Equal(s.w.T, "who gave it", s.consent.GetConsentingUserId(), s.Founder.Person.ID)
	Equal(s.w.T, "what they were shown before", s.consent.GetPolicyVersion(), productsNotice)
	Equal(s.w.T, "when they gave it", s.consent.GetGrantedAt().AsTime().UnixMilli(), s.w.Clock.Now().UnixMilli())
	Equal(s.w.T, "where they gave it from", s.consent.GetConsentIp(), s.Founder.Network)
	Equal(s.w.T, "whether they typed their password for it", s.consent.GetSteppedUp(), true)
	Equal(s.w.T, "how they had shown who they are", s.consent.GetVerificationFactors(),
		[]pb.ParentalConsentVerificationFactor{pb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_PASSKEY})
	Equal(s.w.T, "how many consents for Robin are written down", s.consents(), 1)
	s.tablet.Enter(s.Company)
}

// robinMayNot tries what a parent decides. A child is told so in words, and goes on as before.
func (s *productsFamily) robinMayNot() {
	homework := s.Admin().AddApp("Homework", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))
	asked, err := s.tablet.asksFor(homework, "/")
	if err != nil {
		s.w.T.Fatalf("Robin's tablet did not come to the question about an app: %v", err)
	}
	if _, refused := asked.read(); refused == nil || refused.Reason != refusal.AppPersonOnly {
		s.w.T.Errorf("a child must be told that apps are not for them, and was answered with %+v", refused)
	}

	denied, child := connect.CodePermissionDenied, refusal.CallerIsChild
	for _, refused := range []*Refusal{
		Refused(s.w, s.tablet.DecideOIDCAuthorization, asked.decision(0, true), denied, child),
		Refused(s.w, s.tablet.AddIdentifier, signInAdding("a proof of nothing"), denied, child),
		Refused(s.w, s.tablet.CreateTenant, &pb.CreateTenantRequest{Name: "Robins", ClientRequestId: "make-robins"}, denied, child),
		Refused(s.w, s.tablet.RevokeParentalConsent, &pb.RevokeParentalConsentRequest{ChildUserId: s.robin()}, denied, child),
		Refused(s.w, s.tablet.GrantParentalConsent, &pb.GrantParentalConsentRequest{
			ChildUserId: s.robin(), PolicyVersion: productsNotice, StepUpPassword: childSecret,
		}, denied, child),
	} {
		if !strings.Contains(refused.Says, "guardian") {
			s.w.T.Errorf("a child is refused, and not told who decides: %q", refused.Says)
		}
	}
	s.tablet.Works()
}

// theTabletIsLost has Pat read the profile, sign the tablet out, and set a new password. Whoever found the tablet has
// nothing from it.
func (s *productsFamily) theTabletIsLost() {
	const next = "Eight slow snails uphill! 7"
	parent, id := s.Founder, s.robin()
	profile := Do(s.w, parent.GetManagedChildProfile, &pb.GetManagedChildProfileRequest{ChildUserId: id, StepUpPassword: s.secret}).GetChild()
	Equal(s.w.T, "whose profile Pat reads", []string{profile.GetId(), profile.GetUsername(), profile.GetName()}, []string{id, "robin", "Robin"})
	Equal(s.w.T, "when Robin was born", profile.GetDateOfBirthMs(), productsRobinBorn.UnixMilli())

	lost := s.tablet
	Do(s.w, parent.RevokeManagedChildSessions, &pb.RevokeManagedChildSessionsRequest{ChildUserId: id, StepUpPassword: s.secret})
	lost.Over("signed_out_everywhere")
	s.w.secret("the password a parent set", next)
	Do(s.w, parent.SetManagedChildPassword, &pb.SetManagedChildPasswordRequest{ChildUserId: id, NewPassword: next, StepUpPassword: s.secret})
	lost.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, s.robinsKey())

	s.tablet = lost.Person.Device("New tablet")
	s.tablet.SignIn(Password{Name: "robin", Secret: next})
	parent.Works()
}

// kimIsRefused has another grown-up of the family, and an admin of it, try what only Robin's guardian does.
func (s *productsFamily) kimIsRefused() {
	kim := s.w.Person(productsKimAt)
	s.kims = kim.Device("Laptop")
	productsBorn(s.kims, kim.Code(productsKimAt), productsGrownUp, MakingAnAccount)
	s.kims.MakePasskey("Laptop")
	s.kimJoins()
	childNotTheirs(s.kims, s.robin(), productsKimsSecret)
	Equal(s.w.T, "how many children Kim has", len(childrenOf(s.kims)), 0)
	s.tablet.Works()
}

// robinTurnsThirteen lets the years pass until the evening before, and then the night.
func (s *productsFamily) robinTurnsThirteen() {
	s.later(productsRobinBorn.AddDate(13, 0, 0).Add(-time.Minute))
	s.robinIs(pb.AgeBand_AGE_BAND_CHILD, false)
	s.w.Pass(time.Minute)
	s.robinIs(pb.AgeBand_AGE_BAND_TEEN, true)
}

// productsBirthday has Robin turn thirteen and eighteen. Until the second of these a guardian decides, and nothing is
// theirs to decide from then on.
func productsBirthday(t *testing.T) {
	born := time.Date(2018, time.March, 6, 0, 0, 0, 0, time.UTC)
	s := newProductsFamily(t, born)
	robin := s.tablet.Person
	s.robinIs(pb.AgeBand_AGE_BAND_CHILD, false)
	s.later(born.AddDate(13, 0, 0).Add(-time.Second))
	s.robinIs(pb.AgeBand_AGE_BAND_CHILD, false)
	s.w.Pass(time.Second)
	s.robinIs(pb.AgeBand_AGE_BAND_TEEN, true)

	s.later(born.AddDate(18, 0, 0).Add(-time.Second))
	s.robinIs(pb.AgeBand_AGE_BAND_TEEN, true)
	Equal(t, "the kind in the token of somebody who is seventeen", s.w.Product.Reads(s.tablet.Access).Kind, identity.ClaimChild)
	Refused(s.w, s.tablet.AddIdentifier, signInAdding("a proof of nothing"), connect.CodePermissionDenied, refusal.CallerIsChild)

	s.w.Pass(time.Second)
	s.tablet.Works()
	Equal(t, "the kind in the token of somebody who is eighteen", s.w.Product.Reads(s.tablet.Access).Kind, identity.ClaimPerson)
	robin.NowReads("robin@example.com")
	s.tablet.Add(robin.Code("robin@example.com"))
	s.Founder.Renew()
	Equal(t, "how many children Pat has when Robin is grown up", len(childrenOf(s.Founder)), 0)
	Refused(s.w, s.Founder.SetManagedChildPassword, &pb.SetManagedChildPasswordRequest{
		ChildUserId: robin.ID, NewPassword: "One that is never set! 7", StepUpPassword: s.secret,
	}, connect.CodeFailedPrecondition, refusal.GuardianRightsOver)
	Equal(t, "what is left to Pat of a grown-up who takes the consent back",
		Do(s.w, s.Founder.RevokeParentalConsent, &pb.RevokeParentalConsentRequest{ChildUserId: robin.ID}).GetChildStatus(),
		pb.UserStatus_USER_STATUS_ACTIVE)
	s.tablet.Works()
}

// productsConsentTakenBack ends the consent, and lets the time pass for which a product keeps an account that nobody may
// use. The consent stays written down when the account is gone.
func productsConsentTakenBack(t *testing.T) {
	s := newProductsFamily(t, productsRobinBorn)
	s.takesBack()
	s.tablet.CannotSignIn(connect.CodePermissionDenied, refusal.AccountNotActive, s.robinsKey())
	left := 0
	for _, told := range s.w.Events.Heard("user.deactivated") {
		if told.UserID == s.robin() {
			left++
		}
	}
	Equal(t, "how often the product hears that Robin's account is off", left, 1)
	Refused(s.w, s.Founder.RevokeParentalConsent, &pb.RevokeParentalConsentRequest{ChildUserId: s.robin()},
		connect.CodePermissionDenied, refusal.NamedChildUnknown)

	// The account waits for a consent for as long as it takes, and nobody is signed in to it.
	s.w.Pass(productsKeptFor + Day)
	Equal(t, "how many accounts Robin has a month later", s.w.Database.Kept("users", "id = '"+s.robin()+"'"), 1)
	Equal(t, "how many sessions Robin has a month later", s.w.Database.Kept("sessions", "user_id = '"+s.robin()+"'"), 0)
	Equal(t, "how many consents for Robin are written down", s.consents(), 1)
}

// productsParentGoes has Pat close the account while Robin has nobody else. Nobody is kept because of another, so Pat
// may. Robin waits for a consent from then on, as when one is taken back, until Kim gives it, who owns the family.
func productsParentGoes(t *testing.T) {
	s := newProductsFamily(t, productsRobinBorn)
	s.kimSigns()
	s.kimJoins()
	s.handsOver()
	s.goes()
	s.isAlone()
	s.kimConsents()
	s.isInKimsCare()
}

// productsSameName makes two children who are both called Robin. What they sign in by is theirs alone in the whole
// product, whoever asks for it and however it is written, and what happens to one happens to that one.
func productsSameName(t *testing.T) {
	s := newProductsFamily(t, productsRobinBorn)
	s.kimSigns()
	other := &productFamily{Company: s.w.Company("The Oaks", s.kims.Person), secret: productsKimsSecret}
	other.Founder.SetPassword(other.secret)
	for _, family := range []*productFamily{s.productFamily, other} {
		for _, typed := range []string{"robin", "Robin", " ROBIN "} {
			ask := family.asks(typed)
			ask.Password, ask.ClientRequestId = childSecret, randomHex(16)
			Refused(s.w, family.Admin().CreateManagedChildAccount, ask, connect.CodeAlreadyExists, refusal.UsernameTaken)
		}
	}

	younger, _ := s.makes("robin.two", productsRobinBorn.AddDate(2, 0, 0))
	names := map[string]string{}
	for _, child := range childrenOf(s.Founder) {
		Equal(t, "what both children are called", child.GetName(), "Robin")
		names[child.GetUsername()] = child.GetId()
	}
	Equal(t, "whose names Pat is shown", names, map[string]string{"robin": s.robin(), "robin.two": younger.Person.ID})

	const next = "Ten brown bears in a row! 7"
	s.w.secret("the password a parent set", next)
	Do(s.w, s.Founder.SetManagedChildPassword, &pb.SetManagedChildPasswordRequest{
		ChildUserId: younger.Person.ID, NewPassword: next, StepUpPassword: s.secret,
	})
	younger.Over("password_changed")
	s.tablet.Works()
	s.tablet.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: "robin", Secret: next})
	younger.SignIn(Password{Name: "robin.two", Secret: next})
	s.tablet.SignIn(s.robinsKey())
}

// productsSharedTablet has Pat sign in on the tablet Robin is signed in on. There are two sessions, and each ends
// alone. Robin's opens nothing of Pat's meanwhile, also with Pat's password.
func productsSharedTablet(t *testing.T) {
	s := newProductsFamily(t, productsRobinBorn)
	passkey, _ := newestKey[*Passkey](s.Founder.Person)
	pats := s.Founder.Person.Device("Tablet")
	pats.Network = s.tablet.Network
	pats.SignIn(passkey)
	for d, who := range map[*Device]string{s.tablet: s.robin(), pats: s.Founder.Person.ID} {
		d.Works()
		Equal(t, "whose account a session on the tablet opens", Do(s.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser().GetId(), who)
	}
	Equal(t, "how many sessions Robin has", len(Do(s.w, s.tablet.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions()), 1)
	Refused(s.w, s.tablet.SetManagedChildPassword, &pb.SetManagedChildPasswordRequest{
		ChildUserId: s.robin(), NewPassword: "One that is never set! 7", StepUpPassword: s.secret,
	}, connect.CodePermissionDenied, refusal.CallerIsChild)

	pats.SignOut()
	pats.Over("signed_out")
	s.tablet.Works()
	s.tablet.Enter(s.Company)
	pats.SignIn(passkey)
	s.tablet.SignOut()
	s.tablet.Over("signed_out")
	pats.Works()
	pats.Enter(s.Company)
	s.Founder.Works()
}
