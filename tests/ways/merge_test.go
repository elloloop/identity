//go:build e2e

package ways

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// The addresses of Alice's two accounts, and the number of the one that goes.
const (
	mergeKept   = "alice@example.com"
	mergeOld    = "alice@old.example"
	mergeNumber = "+447700900141"
)

// TestTwoAccountsBecomeOne joins two accounts of one holder, each proved, into the one that is kept.
func TestTwoAccountsBecomeOne(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"two accounts of one holder", mergeOfOneHolder},
		kindsPart{"both directions at once", mergeBothWays},
		kindsPart{"an account of a company", mergeOfACompanys},
		kindsPart{"a child", mergeOfAChild},
		kindsPart{"too many addresses", mergeTooMany},
		kindsPart{"the issued address and the main one", mergeTakesTheAddress},
		kindsPart{"two owners of one company", mergeOfOwners},
		kindsPart{"invitations from before", mergeKeepsInvitations},
	)
}

// mergeOn lets people merge accounts in a product.
func mergeOn() Option { return Set("ways.merge_accounts", true) }

// mergeScene are two accounts of one holder, with everything an account can have. Alice uses the first today. Of the
// other, made long ago, only she remembers what it opens.
type mergeScene struct {
	w          *World
	acme, beta *Company
	mail       attackSignMail

	alice   *Person
	laptop  *Device
	inUse   *pb.CreateAppPasswordResponse
	old     *Person
	tablet  *Device
	phone   *Device
	oldMail *pb.CreateAppPasswordResponse
	// The ways into the other account.
	password Key
	passkey  *Passkey
	app      *Authenticator
	bot      *NonHuman
}

func newMergeScene(t *testing.T) *mergeScene {
	t.Helper()
	w := New(t, mergeOn(), Set("ways.app_passwords", true))
	s := &mergeScene{w: w, alice: w.Person(mergeKept), old: w.Person(mergeOld, mergeNumber)}
	s.acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	s.beta = w.Company("Beta", w.Person("carol@beta.example"), "beta.example")
	s.mail = attackSignMailService(w.Product, "https://mail.harbour.example")
	s.makesTheOther()

	s.laptop = s.alice.SignUp()
	s.laptop.MakePasskey("Laptop")
	doorsJoins(s.acme.Admin(), s.laptop, mergeKept)
	s.inUse = s.mail.makes(s.laptop, mergeKept)
	return s
}

// makesTheOther makes the account of long ago. It is an admin at Beta, and Acme suspended it.
func (s *mergeScene) makesTheOther() {
	w := s.w
	w.T.Helper()
	s.tablet = s.old.SignUp()
	s.password = s.tablet.SetPassword("Four blue boats at anchor! 7")
	s.passkey = s.tablet.MakePasskey("Tablet")
	s.tablet.Recently()
	s.tablet.Add(s.old.Code(mergeNumber))
	s.oldMail = s.mail.makes(s.tablet, mergeOld)
	s.bot = s.tablet.AddNonHuman("Builder")
	s.bot.SignIn()

	doorsJoins(s.beta.Admin(), s.tablet, mergeOld, connectionAsAdmin)
	doorsJoins(s.acme.Admin(), s.tablet, mergeOld)
	Do(w, s.acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: s.acme.ID, UserId: s.old.ID})
	// Beta opens to nobody who did not prove the address they are there by.
	s.beta.Admin().SetRule(Members(Ways(pb.Way_WAY_EMAIL_CODE), func(d *pb.DoorRule) {
		d.Address = pb.AddressRule_ADDRESS_RULE_THE_ONE_THEY_BELONG_BY
	}))

	s.phone = s.old.Device("Old phone")
	s.phone.SignIn(s.passkey)
	s.tablet.Recently()
	s.app = s.tablet.MakeAuthenticator()
}

func mergeOfOneHolder(t *testing.T) {
	s := newMergeScene(t)
	code := s.codeIsNotEnough()
	s.becomeOne(s.provesAll(code))
	s.isOneAccount()
	s.isInBothCompanies()
	s.keepsWhatWorks()
	s.oldWaysAreGone()
	s.isTold()
}

// codeIsNotEnough proves the other account's address alone. Alice hears that the account is there, and what else opens
// it, and nothing moves. It returns the proof.
func (s *mergeScene) codeIsNotEnough() string {
	w := s.w
	w.T.Helper()
	w.Pass(codeEvery)
	s.laptop.Renew()
	s.laptop.Recently()
	proof := s.laptop.Shown(s.old.Code(mergeOld))

	adding := Refused(w, s.laptop.AddIdentifier, signInAdding(proof), connect.CodeAlreadyExists, refusal.IdentifierHeld)
	if held, says := adding.Detail.(*pb.IdentifierHeldDetails); !says || held.GetProofId() != proof {
		w.T.Errorf("whoever adds an address of another account of theirs must be told which proof merges it, and is told %v", adding.Detail)
	}
	merging := Refused(w, s.laptop.MergeAccounts, &pb.MergeAccountsRequest{ProofId: proof},
		connect.CodeFailedPrecondition, refusal.MergeNeedsMoreProof)
	for _, refused := range []*Refusal{adding, merging} {
		Asks(w.T, refused.Steps(), pb.Way_WAY_AUTHENTICATOR)
		Asks(w.T, refused.Steps(), pb.Way_WAY_RECOVERY_CODE)
	}
	Equal(w.T, "what is missing for a merge, asked by adding the address and by merging", adding.Steps(), merging.Steps())

	Equal(w.T, "the names of an account that was not merged", signInNames(s.laptop), []string{mergeKept})
	s.phone.Works()
	Equal(w.T, "how many merges listeners heard of before one was done", len(w.Events.Heard("user.merged")), 0)
	return proof
}

// provesAll adds the authenticator of the other account to a proof of its address.
func (s *mergeScene) provesAll(code string) string {
	s.w.T.Helper()
	return s.laptop.Begin(s.app, pb.ProofUse_PROOF_USE_ONE_CALL, func(r *pb.StartProofRequest) { r.AfterProofId = code }).
		Finish().GetProofId()
}

// becomeOne merges. The app sends the call twice at the same moment, and once more, as after an answer that was lost.
// All three are told the same.
func (s *mergeScene) becomeOne(proof string) {
	w := s.w
	w.T.Helper()
	answers := AtOnce(w, 2, func(int) raceAnswer[pb.MergeAccountsResponse] {
		return raceTry(w, s.laptop.MergeAccounts, &pb.MergeAccountsRequest{ProofId: proof})
	})
	for _, answer := range answers {
		if answer.refused != nil {
			w.T.Fatalf("a merge that was sent twice was refused once: %v, %s (%s)",
				answer.refused.Code, answer.refused.Says, answer.refused.Reason)
		}
	}
	again := Do(w, s.laptop.MergeAccounts, &pb.MergeAccountsRequest{ProofId: proof})
	Equal(w.T, "the answer to a merge that was sent twice at once", answers[0].res, answers[1].res)
	Equal(w.T, "the answer to a merge that was sent again", again, answers[0].res)
	Equal(w.T, "which account is kept", again.GetUser().GetId(), s.alice.ID)
	Equal(w.T, "the main address after a merge", again.GetUser().GetEmail(), mergeKept)

	s.alice.NowReads(mergeOld)
	s.alice.NowReads(mergeNumber)
}

// isOneAccount looks at the account's own page: every name is there, and what hung on the other account.
func (s *mergeScene) isOneAccount() {
	w := s.w
	w.T.Helper()
	s.laptop.Works()
	Equal(w.T, "the names of the one account", signInNames(s.laptop), []string{mergeNumber, mergeKept, mergeOld})
	for name, main := range map[string]bool{mergeKept: true, mergeOld: false} {
		if has := s.laptop.Has(name); has.GetMain() != main || has.GetUse() != pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN {
			w.T.Errorf("after a merge the account has %s like this: %s", name, inWords(has))
		}
	}

	Equal(w.T, "how many app passwords the one account has",
		len(Do(w, s.laptop.ListAppPasswords, &pb.ListAppPasswordsRequest{}).GetAppPasswords()), 2)
	owned := Do(w, s.laptop.ListNonHumanIdentities, &pb.ListNonHumanIdentitiesRequest{}).GetNonHumanIdentities()
	if len(owned) != 1 || owned[0].GetId() != s.bot.ID {
		w.T.Errorf("after a merge the account must own Builder alone, and owns %v", owned)
	}
	passkeys := Do(w, s.laptop.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials()
	if len(passkeys) != 1 || passkeys[0].GetDeviceName() != "Laptop" {
		w.T.Errorf("after a merge the account must have the laptop's passkey alone, and has %v", passkeys)
	}
}

// isInBothCompanies enters what the two accounts were in, from the session that merged them. Beta asks for a code to
// the old address, and that one was shown for the merge.
func (s *mergeScene) isInBothCompanies() {
	w := s.w
	w.T.Helper()
	opens := s.laptop.Opens()
	Equal(w.T, "how many companies the one account is in", len(opens), 2)
	atBeta := opens[s.beta.ID]
	Equal(w.T, "the role at Beta, where only the other account was", atBeta.GetRole(), identity.RoleAdmin)
	Equal(w.T, "by which address the one account is at Beta", atBeta.GetThrough(), mergeOld)
	Equal(w.T, "what Beta still asks of whoever merged", len(atBeta.GetSteps()), 0)
	Equal(w.T, "the role in Beta's token", s.laptop.Enter(s.beta).Claims().TenantRole, identity.RoleAdmin)

	Equal(w.T, "whether Acme's suspension of the other account is one of this account", opens[s.acme.ID].GetSuspended(), true)
	s.laptop.CannotEnter(s.acme, refusal.TenantNotMember)
	for _, c := range []*Company{s.acme, s.beta} {
		admin := c.Admin()
		if left := admin.Place(s.old); left != nil {
			w.T.Errorf("%s still has a place of the account that went: %s", c.Name, inWords(left))
		}
		if admin.Place(s.alice) == nil {
			w.T.Errorf("%s has no place of the account that was kept", c.Name)
		}
		admin.Audited("member_changed", s.alice, nil)
	}
	Equal(w.T, "in which company listeners heard of a suspension", leavingHeard(w, "member.suspended", s.alice).TenantID, s.acme.ID)

	admin := s.acme.Admin()
	Do(w, admin.RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: s.acme.ID, UserId: s.alice.ID})
	s.laptop.Again()
	Equal(w.T, "the role in Acme's token", s.laptop.Enter(s.acme).Claims().TenantRole, identity.RoleMember)
}

// keepsWhatWorks uses what runs without Alice. Her mail apps notice nothing. What Builder signed in with ended, as it
// was given by the account that went, and a new key makes it work again.
func (s *mergeScene) keepsWhatWorks() {
	w := s.w
	w.T.Helper()
	s.mail.opens(s.alice.ID, mergeKept, s.inUse.GetPassword())
	s.mail.opens(s.alice.ID, mergeOld, s.oldMail.GetPassword())

	if s.bot.Try() == nil {
		w.T.Error("a non-human identity whose owner was merged still signs in with the key it had")
	}
	s.laptop.Recently()
	s.bot.AddKey(s.laptop.Client)
	s.bot.SignIn()
}

// oldWaysAreGone tries every way into the account that went. What was open is over, and only its names still open
// something: the account that was kept.
func (s *mergeScene) oldWaysAreGone() {
	w := s.w
	w.T.Helper()
	s.tablet.Over("account_merged")
	s.phone.Over("account_merged")
	later := s.old.Device("Later")
	later.CannotSignIn(connect.CodeUnauthenticated, refusal.PasskeyWrong, s.passkey)
	later.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, s.password)

	w.Pass(codeEvery)
	tablet := s.alice.Device("Tablet")
	tablet.SignIn(s.alice.Code(mergeOld), s.app) // The authenticator came along, and guards the one account now.
	tablet.Recently()
	tablet.MakePasskey("Tablet")
	s.alice.Device("New phone").SignIn(s.alice.Code(mergeNumber), s.app)
}

// mergeWritten is what the audit list says of a merge.
type mergeWritten struct {
	Merged       string `json:"merged"`
	AppPasswords int    `json:"app_passwords"`
	NonHuman     int    `json:"non_human"`
	Passkeys     int    `json:"passkeys"`
}

// isTold reads what everybody was told of the one merge: the product's listeners, Alice, and the product's staff.
func (s *mergeScene) isTold() {
	w := s.w
	w.T.Helper()
	mergeHeard(w, s.old, s.alice)
	for _, address := range []string{mergeKept, mergeOld} {
		Equal(w.T, "how many letters told "+address+" of the merge", attackedCount(w, address, "accounts_merged"), 1)
	}

	lines := Do(w, w.Product.Staff("admin").ListAuditEvents,
		&pb.ListAuditEventsRequest{EventType: "account_merged", TargetUserId: s.alice.ID}).GetEvents()
	if len(lines) != 1 {
		w.T.Fatalf("staff must read one line about a merge, and read %d", len(lines))
	}
	var written mergeWritten
	if err := json.Unmarshal([]byte(lines[0].GetDetails()), &written); err != nil {
		w.T.Fatalf("reading what a line says about a merge: %v", err)
	}
	Equal(w.T, "what staff read about a merge", written, mergeWritten{Merged: s.old.ID, AppPasswords: 1, NonHuman: 1, Passkeys: 1})
	Equal(w.T, "who merged, as staff read it", lines[0].GetActorUserId(), s.alice.ID)
}

// mergeHeard checks that listeners heard of one merge in all: which account went, and into which.
func mergeHeard(w *World, gone, kept *Person) {
	w.T.Helper()
	heard := w.Events.Heard("user.merged")
	if len(heard) != 1 || heard[0].UserID != gone.ID || heard[0].MergedIntoUserID != kept.ID {
		w.T.Errorf("listeners must hear once that %s became %s, and heard %+v", gone.ID, kept.ID, heard)
	}
}

// mergeAccount is an account with a passkey, so that a merge from it needs no code but the other account's.
func mergeAccount(who *Person) *Device {
	who.w.T.Helper()
	d := who.SignUp()
	d.MakePasskey(d.Name)
	return d
}

// mergeShows has a device show the code of another account's address, for a call it can make at once.
func mergeShows(d *Device, other *Person, name string) string {
	d.w.T.Helper()
	d.w.Pass(codeEvery)
	d.Renew()
	d.Recently()
	return d.Shown(other.Code(name))
}

// mergeBothWays has Alice merge her accounts from the laptop into one, and from the tablet into the other, at the same
// moment. One of the two is kept, whichever, and has everything.
func mergeBothWays(t *testing.T) {
	w := New(t, mergeOn())
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("carol@beta.example"), "beta.example")
	alice, old := w.Person(mergeKept), w.Person(mergeOld)
	devices := []*Device{mergeAccount(alice), mergeAccount(old)}
	doorsJoins(acme.Admin(), devices[0], mergeKept)
	doorsJoins(beta.Admin(), devices[1], mergeOld)

	w.Pass(codeEvery)
	var proofs []string
	for i, other := range []Key{old.Code(mergeOld), alice.Code(mergeKept)} {
		devices[i].Renew()
		devices[i].Recently()
		proofs = append(proofs, devices[i].Shown(other))
	}
	answers := AtOnce(w, len(devices), func(i int) raceAnswer[pb.MergeAccountsResponse] {
		return raceTry(w, devices[i].MergeAccounts, &pb.MergeAccountsRequest{ProofId: proofs[i]})
	})

	won := slices.IndexFunc(answers, func(a raceAnswer[pb.MergeAccountsResponse]) bool { return a.refused == nil })
	if won < 0 || answers[1-won].refused == nil {
		t.Fatalf("of two merges in opposite directions one must be done, and they came back with %+v", answers)
	}
	kept, gone := devices[won], devices[1-won]
	Equal(t, "which account is kept", answers[won].res.GetUser().GetId(), kept.Person.ID)
	kept.Works()
	Equal(t, "the names of the account that is kept", signInNames(kept), []string{mergeKept, mergeOld})
	Equal(t, "how many companies the account that is kept is in", len(kept.Opens()), 2)
	gone.Over("account_merged")
	for _, c := range []*Company{acme, beta} {
		admin := c.Admin()
		if admin.Place(kept.Person) == nil || admin.Place(gone.Person) != nil {
			t.Errorf("%s must have the account that is kept, and not the one that went: %v", c.Name, doorsRoles(admin))
		}
	}
	mergeHeard(w, gone.Person, kept.Person)
}

// mergeOfACompanys tries accounts that are not their holder's alone: one that only Acme's address opens, and one Acme
// made. Whoever has them may well have another, and the two stay two.
func mergeOfACompanys(t *testing.T) {
	const carols, evans = "carol@example.org", "evan@example.com"
	s := newAttackedHeld(t, append(attackedMayMakeAccounts(), mergeOn())...)
	w := s.w
	carol := w.Person(carols, s.work)
	home := carol.SignUp()
	Refused(w, home.MergeAccounts, &pb.MergeAccountsRequest{ProofId: mergeShows(home, carol, s.work)},
		connect.CodeFailedPrecondition, refusal.MergeHeldByTenant)

	evan, private := attachedMade(s.acme, "evan"), w.Person(evans)
	own := private.SignUp()
	w.Pass(codeEvery)
	evan.provesWork()
	Refused(w, evan.desk.MergeAccounts, &pb.MergeAccountsRequest{ProofId: evan.desk.Shown(private.Code(evans))},
		connect.CodeFailedPrecondition, refusal.MergeTenantsOwn)

	for d, name := range map[*Device]string{home: carols, s.hers: s.work, own: evans, evan.desk: evan.work} {
		d.Works()
		Equal(t, "the names of an account that was not merged", signInNames(d), []string{name})
	}
	Equal(t, "how many merges listeners heard of", len(w.Events.Heard("user.merged")), 0)
}

// mergeOfAChild tries to join a child's account with the parent's: from the child's tablet, and from the parent's laptop
// with the password they chose for the child.
func mergeOfAChild(t *testing.T) {
	w := New(t, mergeOn(),
		Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }),
		Set("ways.default_rule", map[string]any{
			"members":  map[string]any{"ways": []string{identity.WayPasskey}},
			"children": map[string]any{"ways": []string{identity.WayPassword}},
		}))
	pat := productParent(w, "pat@example.com")
	robin := pat.child("robin")
	Refused(w, robin.MergeAccounts, &pb.MergeAccountsRequest{ProofId: "a proof of nothing"},
		connect.CodePermissionDenied, refusal.CallerIsChild)

	pat.Founder.Recently()
	_, refused := pat.Founder.Begin(Password{Name: "robin", Secret: childSecret}, pb.ProofUse_PROOF_USE_ONE_CALL).Try()
	if refused == nil || refused.Code != connect.CodeUnauthenticated || refused.Reason != refusal.PasswordAnswerWrong {
		t.Errorf("a parent's session must not prove a child's account for a merge, and was answered %+v", refused)
	}
	robin.Works()
	pat.Founder.Works()
	Equal(t, "how many merges listeners heard of", len(w.Events.Heard("user.merged")), 0)
}

// mergeTooMany merges into an account that has all the addresses the product allows. Alice is told what to remove
// before anything moves, and the proof she gave still serves once she did.
func mergeTooMany(t *testing.T) {
	const second = "alice@example.org"
	w := New(t, mergeOn(), Set("ways.max_emails", 2))
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice, old := w.Person(mergeKept, second), w.Person(mergeOld)
	laptop, tablet := mergeAccount(alice), mergeAccount(old)
	laptop.Add(alice.Code(second))
	doorsJoins(acme.Admin(), tablet, mergeOld)

	merging := &pb.MergeAccountsRequest{ProofId: mergeShows(laptop, old, mergeOld)}
	refused := Refused(w, laptop.MergeAccounts, merging, connect.CodeFailedPrecondition, refusal.MergeTooManyNames)
	if !strings.Contains(refused.Says, "email address") {
		t.Errorf("whoever has too many addresses for a merge must be told to remove one, and is told %q", refused.Says)
	}
	Equal(t, "the names of an account that was not merged", signInNames(laptop), []string{mergeKept, second})
	tablet.Works()
	if acme.Admin().Place(old) == nil {
		t.Error("a merge that was refused took the place of the other account")
	}

	Do(w, laptop.RemoveIdentifier, signInRemoving(laptop, second))
	Do(w, laptop.MergeAccounts, merging)
	Equal(t, "the names after a merge that there is room for", signInNames(laptop), []string{mergeKept, mergeOld})
	mergeHeard(w, old, alice)
}

// mergeIssued is the address the product issued to whoever is signed in.
func mergeIssued(d *Device) string {
	d.w.T.Helper()
	return Do(d.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser().GetAccountAddress()
}

// mergeTakesTheAddress keeps the address the product issued to the account that goes, and then uses the old address as
// the main one. The address Alice gave up is never issued again, not even to whoever gets her first mailbox.
func mergeTakesTheAddress(t *testing.T) {
	const (
		domain    = "people.harbour.example"
		issued    = "alice-at-example.com@" + domain
		oldIssued = "alice-at-old.example@" + domain
	)
	w := New(t, mergeOn(), Set("ways.app_passwords", true), Set("accounts.domain", domain))
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	alice, old := w.Person(mergeKept), w.Person(mergeOld)
	laptop, tablet := mergeAccount(alice), mergeAccount(old)
	Equal(t, "the address issued to the first account", mergeIssued(laptop), issued)
	Equal(t, "the address issued to the other account", mergeIssued(tablet), oldIssued)
	given, taken := mail.makes(laptop, issued), mail.makes(tablet, oldIssued)
	mail.opens(alice.ID, issued, given.GetPassword())

	merged := Do(w, laptop.MergeAccounts, &pb.MergeAccountsRequest{ProofId: mergeShows(laptop, old, mergeOld), TakeAddress: true})
	Equal(t, "the issued address of whoever took the other's", merged.GetUser().GetAccountAddress(), oldIssued)
	mail.opens(alice.ID, oldIssued, taken.GetPassword())
	mail.opensNothing("an issued address that was given up", issued, given.GetPassword())

	alice.NowReads(mergeOld)
	Do(w, laptop.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: laptop.Has(mergeOld).GetId(), Main: proto.Bool(true)})
	Equal(t, "whether the address she chose is the main one", laptop.Has(mergeOld).GetMain(), true)
	Equal(t, "whether the first address is the main one still", laptop.Has(mergeKept).GetMain(), false)
	Equal(t, "the issued address after another main one", mergeIssued(laptop), oldIssued)
	Do(w, laptop.RemoveIdentifier, signInRemoving(laptop, mergeKept))

	w.Pass(codeEvery)
	next := w.Person(mergeKept).SignUp()
	Equal(t, "the address issued to whoever has the first mailbox now", mergeIssued(next), "alice-at-example.com-2@"+domain)
}

// mergeOfOwners merges two owners of Acme into one. At Beta only the other account is an owner, and it suspended the
// first: together they would be suspended, and nobody would govern Beta.
func mergeOfOwners(t *testing.T) {
	w := New(t, mergeOn())
	alice, old := w.Person(mergeKept), w.Person(mergeOld)
	acme, beta := w.Company("Acme", old), w.Company("Beta", old)
	laptop := mergeAccount(alice)
	doorsJoins(acme.Admin(), laptop, mergeKept)
	connectionOwner(acme, alice)
	doorsJoins(beta.Admin(), laptop, mergeKept)
	Do(w, beta.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: beta.ID, UserId: alice.ID})

	merging := &pb.MergeAccountsRequest{ProofId: mergeShows(laptop, old, mergeOld)}
	Refused(w, laptop.MergeAccounts, merging, connect.CodeFailedPrecondition, refusal.MergeLastOwner)
	Equal(t, "the names of an account that was not merged", signInNames(laptop), []string{mergeKept})
	Equal(t, "who is at Acme after a merge that was refused", doorsRoles(acme.Admin()),
		map[string]string{alice.ID: identity.RoleOwner, old.ID: identity.RoleOwner})
	Equal(t, "who is at Beta after a merge that was refused", doorsRoles(beta.Admin()),
		map[string]string{alice.ID: identity.RoleMember, old.ID: identity.RoleOwner})

	Do(w, beta.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: beta.ID, UserId: alice.ID})
	Do(w, laptop.MergeAccounts, merging)
	alice.NowReads(mergeOld)
	laptop.Recently()
	for _, c := range []*Company{acme, beta} {
		Equal(t, "who is at "+c.Name+" once the two are one", doorsRoles(laptop.Enter(c)), map[string]string{alice.ID: identity.RoleOwner})
	}
	mergeHeard(w, old, alice)
}

// mergeKeepsInvitations takes up invitations that were sent to both addresses before the merge.
func mergeKeepsInvitations(t *testing.T) {
	w := New(t, mergeOn())
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("carol@beta.example"), "beta.example")
	alice, old := w.Person(mergeKept), w.Person(mergeOld)
	laptop := mergeAccount(alice)
	mergeAccount(old)
	toFirst, toOther := acme.Admin().Invite(mergeKept), beta.Admin().Invite(mergeOld)
	Do(w, laptop.MergeAccounts, &pb.MergeAccountsRequest{ProofId: mergeShows(laptop, old, mergeOld)})
	alice.NowReads(mergeOld)

	w.Pass(codeEvery)
	laptop.Renew()
	laptop.Accept(toFirst, alice.Code(mergeKept))
	laptop.Accept(toOther, alice.Code(mergeOld))
	opens := laptop.Opens()
	Equal(t, "how many companies she is in", len(opens), 2)
	Equal(t, "by which address she is at Acme", opens[acme.ID].GetThrough(), mergeKept)
	Equal(t, "by which address she is at Beta", opens[beta.ID].GetThrough(), mergeOld)
}
