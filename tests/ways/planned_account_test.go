//go:build e2e

package ways

import (
	"cmp"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

// TestALookupNamesNobodyElse has a service look for somebody by addresses that are no longer theirs, that are only
// offered to them and that are only for recovery. None of them finds anybody.
func TestALookupNamesNobodyElse(t *testing.T) {
	t.Parallel()
	w := New(t)
	const own, work = "alice@example.com", "alice@acme.example"
	const gone, rescue, offered = "alice@example.net", "alice@example.org", "alice.jones@acme.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := w.Person(own, work, gone, rescue)
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, work)
	laptop.Renew()
	laptop.Recently()
	laptop.Add(alice.Code(gone))
	Do(w, laptop.RemoveIdentifier, signInRemoving(laptop, gone))
	w.Pass(codeEvery)
	laptop.Recently()
	Do(w, laptop.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: laptop.Shown(alice.Code(rescue)), Use: pb.IdentifierUse_IDENTIFIER_USE_RECOVERY,
	})
	kindsGives(acme.Admin(), alice, offered)

	everybody := w.Product.Service("project_directory_reader")
	finds := func(address string) []string {
		var found []string
		for _, user := range Do(w, everybody.LookupUsers, &pb.LookupUsersRequest{Emails: []string{address}}).GetUsers() {
			Equal(t, "what the answer about "+address+" says was asked", user.GetRequestedEmails(), []string{address})
			found = append(found, user.GetId())
		}
		return found
	}
	Equal(t, "who has her own address", finds(own), []string{alice.ID})
	Equal(t, "who has it in capitals", finds(strings.ToUpper(own)), []string{alice.ID})
	for _, address := range []string{gone, rescue, offered} {
		Equal(t, "who has "+address, len(finds(address)), 0)
	}
}

// TestALinkAndARecoveryCodeWorkOnce has fifty callers open one link for a new password at the same moment, and then
// opens a link whose address was taken off the account since it was mailed.
func TestALinkAndARecoveryCodeWorkOnce(t *testing.T) {
	t.Parallel()
	w := New(t, Servers(2), raceRoom())
	const own, second = "alice@example.com", "alice@example.net"
	alice := w.Person(own, second)
	laptop := alice.SignUp()
	phone := alice.Device("Phone")
	Do(w, phone.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: own})
	token := signInToken(w, signInLetter(w, own).Link(w))

	const callers = 50
	devices, passwords := make([]*Device, callers), make([]string, callers)
	for i := range devices {
		devices[i] = alice.Device(fmt.Sprintf("Device %d", i))
		passwords[i] = fmt.Sprintf("A password of caller %d! 7", i)
		w.secret("a password of "+own, passwords[i])
	}
	said := AtOnce(w, callers, func(i int) *Refusal {
		_, refused := Try(w, devices[i].ConfirmPasswordReset,
			&pb.ConfirmPasswordResetRequest{Token: token, NewPassword: passwords[i]})
		return refused
	})
	won := -1
	for i, refused := range said {
		switch {
		case refused == nil && won < 0:
			won = i
		case refused == nil:
			t.Errorf("one link set two passwords, of callers %d and %d", won, i)
		default:
			Equal(t, "why a caller is refused", refused.Reason, refusal.PasswordResetInvalid)
		}
	}
	if won < 0 {
		t.Fatal("one link that fifty opened set no password")
	}
	alice.Device("Library").SignIn(Password{Name: own, Secret: passwords[won]})

	w.Pass(codeEvery)
	laptop.SignIn(Password{Name: own, Secret: passwords[won]}) // A new password ended the session she had here.
	laptop.Recently()
	laptop.Add(alice.Code(second))
	Do(w, phone.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: second})
	stale := signInToken(w, signInLetter(w, second).Link(w))
	Do(w, laptop.RemoveIdentifier, signInRemoving(laptop, second))
	late := &pb.ConfirmPasswordResetRequest{Token: stale, NewPassword: "A password that comes late! 7"}
	w.secret("a password that comes late", late.GetNewPassword())
	for range 2 {
		Refused(w, phone.ConfirmPasswordReset, late, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
	}
}

// TestNamesHaveOneHolderUnderRaces has two people add an address while whoever holds it removes it, its company takes
// it back and the staff delete the holder, all in the same moment.
func TestNamesHaveOneHolderUnderRaces(t *testing.T) {
	t.Parallel()
	w := New(t, Servers(2), raceRoom())
	const rounds = 50
	names := raceNames("sam", "acme.example", rounds)
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	anns := raceSignUps(w, raceNames("ann", "mail.example", rounds))
	bens := raceSignUps(w, raceNames("ben", "mail.example", rounds))
	holders := raceSignUps(w, raceNames("cal", "mail.example", rounds))
	ofAnns := raceShown(w, anns, names)
	w.Pass(codeEvery)
	ofBens := raceShown(w, bens, names)
	w.Pass(codeEvery)
	ofHolders := raceShown(w, holders, names)
	removing := make([]*pb.RemoveIdentifierRequest, rounds)
	for i, holder := range holders {
		Do(w, holder.AddIdentifier, &pb.AddIdentifierRequest{ProofId: ofHolders[i], Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN})
		removing[i] = signInRemoving(holder, names[i])
	}
	admin, staff := acme.Admin(), w.Product.Staff("admin")

	for i := range rounds {
		sides := []func() *Refusal{
			func() *Refusal { return raceAdding(w, anns, ofAnns)(i) },
			func() *Refusal { return raceAdding(w, bens, ofBens)(i) },
			func() *Refusal { return raceTry(w, holders[i].RemoveIdentifier, removing[i]).refused },
			func() *Refusal {
				return raceTry(w, admin.TakeBackAddress, &pb.TakeBackAddressRequest{
					TenantId: acme.ID, Address: names[i], ClientRequestId: randomHex(16),
				}).refused
			},
			func() *Refusal {
				return raceTry(w, staff.DeleteUser, &pb.DeleteUserRequest{UserId: holders[i].Person.ID}).refused
			},
		}
		said := AtOnce(w, len(sides), func(side int) *Refusal { return sides[side]() })
		for _, refused := range said {
			if refused != nil && refused.Reason == "" {
				t.Errorf("round %d: a call failed, and was not refused: %s", i, raceWords(refused))
			}
		}
		if refused := cmp.Or(said[3], said[4]); refused != nil {
			t.Errorf("round %d: the company or the staff were refused: %s", i, raceWords(refused))
		}
		if raceSignsInBy(anns[i], names[i]) && raceSignsInBy(bens[i], names[i]) {
			t.Errorf("round %d: two accounts sign in by %s", i, names[i])
		}
	}
	raceNobodyShares(w)
	raceNothingBroke(w)
}

// TestTwoProveOneAddressUnderANewDigestKey gives a product that keeps digests of work addresses a new key. An address
// written under the old one still has its holder, for whoever proves it at the same moment as somebody else.
func TestTwoProveOneAddressUnderANewDigestKey(t *testing.T) {
	t.Parallel()
	r := newProductsRoom(t)
	w := r.w
	Do(w, w.Staffed().AdminSetProjectSecret,
		&pb.AdminSetProjectSecretRequest{ProjectId: w.Product.ID, Name: settings.SecretAddressKey})
	for i, who := range r.people {
		var devices []*Device
		var proofs []string
		for _, name := range []string{"ann", "ben"} {
			other := w.Person(fmt.Sprintf("%s%d@example.com", name, i)).SignUp()
			w.Pass(codeEvery)
			devices = append(devices, other)
			proofs = append(proofs, other.Shown(w.Person(who.work).Code(who.work)))
		}
		for _, refused := range AtOnce(w, 2, func(side int) *Refusal { return raceAdding(w, devices, proofs)(side) }) {
			if refused == nil {
				t.Errorf("a second account got the work address of %s after the key changed", who.alias)
				continue
			}
			Equal(t, "why a second account does not get it", refused.Reason, refusal.IdentifierHeld)
		}
	}
	raceNothingBroke(w)
}

// TestAnOlderCallForAnotherSitesPageSendsNothing has an app of before name a page that is not the product's for the
// link that proves an address, at signing up and after it. Both are refused and nothing is mailed.
func TestAnOlderCallForAnotherSitesPageSendsNothing(t *testing.T) {
	t.Parallel()
	w := New(t, Set("login.require_verified_email", "off"))
	const known, fresh, elsewhere = "known@example.com", "fresh@example.com", "https://mallory.example/verify"
	w.secret("the password of "+known, keptSecret)
	old := w.Person(known).Device("Old app")
	keptHolds(old, Do(w, old.PasswordSignup, &pb.PasswordSignupRequest{Email: known, Password: keptSecret}))
	w.Pass(time.Minute)
	before := len(w.Post.To(known))

	_, refused := Try(w, old.SendEmailVerification, &pb.SendEmailVerificationRequest{ReturnTo: elsewhere})
	if refused == nil || refused.Code != connect.CodeInvalidArgument {
		t.Errorf("a link to another site was asked for and the answer is %v", refused)
	}
	_, refused = Try(w, w.Product.PasswordSignup,
		&pb.PasswordSignupRequest{Email: fresh, Password: keptSecret, ReturnTo: elsewhere})
	if refused == nil || refused.Code != connect.CodeInvalidArgument {
		t.Errorf("a sign-up with a link to another site was answered %v", refused)
	}
	Equal(t, "the letters that the refused calls sent", len(w.Post.To(known))-before+len(w.Post.To(fresh)), 0)
}
