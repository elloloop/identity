//go:build e2e

package ways

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

// TestSomebodySignsInWithAProviderThatOnlyLetsRead signs in with a provider that signs nothing and only lets its
// account be read.
func TestSomebodySignsInWithAProviderThatOnlyLetsRead(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		does func(*World)
	}{
		{"with no client of the product's, and with its own", providerTurnedOn},
		{"the same account, whatever changes there", providerOpensTheSame},
		{"an address nobody vouches for", providerNotVouched},
		{"an address that was confirmed there", providerVouched},
		{"added to an account, and somebody else's", providerAddedToOne},
		{"the provider fails, hangs and refuses", providerBreaksDown},
		{"turned off", providerTurnedOff},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.does(New(t))
		})
	}
}

// providerButton says whether the product offers a sign-in with a provider.
func providerButton(d *Device, name string) bool {
	d.w.T.Helper()
	return slices.ContainsFunc(connectionWays(d, &pb.FindWaysRequest{}), func(one *pb.WayOption) bool {
		return one.GetWay() == pb.Way_WAY_PROVIDER && one.GetProvider() == name
	})
}

// providerLinked is the account at a provider that somebody signs in by, or nil.
func providerLinked(d *Device, name string) *pb.Identifier {
	d.w.T.Helper()
	for _, i := range d.identifiers() {
		if i.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER && i.GetProvider() == name {
			return i
		}
	}
	return nil
}

// providerTurnedOn has the product offer the provider once it has a client of its own there. Nobody is shown the secret
// of that client afterwards, not even who set it.
func providerTurnedOn(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	account := w.provides(providerX).Account(own)
	phone := w.Person(own).Device("Phone")
	Equal(w.T, "whether there is a button without a client", providerButton(phone, providerX), false)
	phone.CannotBegin(account, attackSignUse, connect.CodeFailedPrecondition, refusal.ProviderNotOffered)

	x := w.Provider(providerX)
	Equal(w.T, "whether there is a button with a client", providerButton(phone, providerX), true)
	listed := Do(w, w.Staffed().AdminListProjectOAuthProviders, &pb.AdminListProjectOAuthProvidersRequest{ProjectId: w.Product.ID})
	if strings.Contains(inWords(listed), x.Secret) {
		w.T.Error("the list of the product's providers shows the secret of one")
	}
	at := slices.IndexFunc(listed.GetProviders(), func(one *pb.ProjectOAuthProviderConfig) bool { return one.GetProvider() == providerX })
	if at < 0 {
		w.T.Fatal("the list of the product's providers does not have the one that was set up")
	}
	shown := listed.GetProviders()[at]
	Equal(w.T, "the client the list shows", shown.GetClientId(), x.ClientID)
	Equal(w.T, "whether the list says that there is a secret", shown.GetHasClientSecret(), true)
	Equal(w.T, "the secret the list shows", shown.GetClientSecret(), "")

	phone.SignUp(account)
	phone.Works()
}

// providerOpensTheSame signs up by an account that names no address. What opens the account is the provider's own id
// for hers, so she comes back to it whatever she is called there, and whoever takes her old name does not.
func providerOpensTheSame(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	x := w.Provider(providerX)
	account := x.Account(own)
	account.Claims = map[string]any{"name": "Alice Example", "username": "alice"}
	alice := w.Person(own)
	laptop := alice.Device("Laptop")
	session := laptop.SignUp(account)

	swaps := x.Server.Asked(tokenPath)
	if len(swaps) != 1 {
		w.T.Fatalf("the code of one sign-in must be swapped once, and was %d times", len(swaps))
	}
	if err := swaps[0].ParseForm(); err != nil {
		w.T.Fatalf("reading how a code was swapped: %v", err)
	}
	if swaps[0].PostForm.Get("code_verifier") == "" {
		w.T.Error("a code was swapped without the other half of what its page was asked with")
	}
	Equal(w.T, "how often her account was read", len(x.Server.Asked(userPath)), 1)

	Equal(w.T, "whether she is asked for an address", session.GetNeedsAddress(), true)
	Equal(w.T, "how many addresses she has", len(attackedAddresses(laptop)), 0)
	linked := providerLinked(laptop, providerX)
	if linked == nil {
		w.T.Fatal("the account she signed up by is not on her list")
	}
	Equal(w.T, "the address her account there names", linked.GetValue(), "")

	account.Address, account.Claims = "alice@post.example", map[string]any{"name": "Alice Larch", "username": "alarch"}
	alice.Device("Phone").SignIn(account)
	other := x.Account("mallory@example.com")
	other.Claims = map[string]any{"name": "Alice Example", "username": "alice"}
	mallory := w.Person("mallory@example.com")
	mallory.Device("Mallory's phone").SignUp(other)
	if mallory.ID == alice.ID {
		w.T.Error("whoever took her old name at the provider got her account")
	}

	laptop.Add(alice.Code(own))
	Equal(w.T, "whether she is still asked for an address", alice.Device("Tablet").SignIn(account).GetNeedsAddress(), false)
	w.Pass(time.Minute)
	alice.Device("Watch").SignIn(alice.Code(own))
}

// providerNotVouched signs up by accounts that name Alice's address and do not vouch for it. Nothing of hers opens. A
// provider that signs what it says has the address shown as a suggestion, and one that signs nothing not even that.
func providerNotVouched(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	alice := w.Person(own)
	laptop := alice.SignUp()
	for name, suggested := range map[string]string{providerGitHub: "", "google": own} {
		account := w.Provider(name).Account(own)
		account.Verified = false
		mallory := w.Person("mallory@example.com")
		d := mallory.Device("Mallory's phone")
		Equal(w.T, "whether whoever signed up by "+name+" is asked for an address", d.SignUp(account).GetNeedsAddress(), true)
		if mallory.ID == alice.ID {
			w.T.Errorf("an address that %s does not vouch for opened the account that has it", name)
		}
		Equal(w.T, "the addresses of an account made by "+name, len(attackedAddresses(d)), 0)
		linked := providerLinked(d, name)
		if linked == nil {
			w.T.Fatalf("the account at %s is not on the list of who signed up by it", name)
		}
		Equal(w.T, "the address that "+name+" suggests", linked.GetValue(), suggested)
	}
	Equal(w.T, "how many lines say that a provider does not vouch",
		w.Log.Count("provider_address_not_proved", "why", "the provider does not vouch for it"), 1)
	Equal(w.T, "her addresses", attackedAddresses(laptop), []string{own})
	laptop.Works()
}

// providerVouched has the product ask the provider for the address that was confirmed there. That address opens the
// account by a code as well, and the account that has it already. One on a domain that a company has is not added, as
// the company alone says who has it.
func providerVouched(w *World) {
	w.T.Helper()
	const own, second, bobs, danas = "alice@example.com", "alice@post.example", "bob@example.com", "dana@acme.example"
	x := w.Provider(providerX)
	Do(w, w.Staffed().AdminSetProjectOAuthProvider, &pb.AdminSetProjectOAuthProviderRequest{
		ProjectId: w.Product.ID,
		// Without a secret the one that is there stays.
		Config: &pb.ProjectOAuthProviderConfig{Provider: providerX, Source: "project", ClientId: x.ClientID, AskAddress: true},
	})

	alice, account := w.Person(own), x.Account(own)
	laptop := alice.Device("Laptop")
	Equal(w.T, "whether she is asked for an address", laptop.SignUp(account).GetNeedsAddress(), false)
	Equal(w.T, "her addresses", attackedAddresses(laptop), []string{own})
	alice.Device("Phone").SignIn(alice.Code(own))

	account.Address = second
	alice.Device("Tablet").SignIn(account)
	Equal(w.T, "her addresses once she has another one there", attackedAddresses(laptop), []string{own, second})

	bob := w.Person(bobs)
	bob.SignUp()
	bob.Device("Phone").SignIn(x.Account(bobs))

	w.Company("Acme", w.Person("carol@acme.example"), "acme.example")
	dana := w.Person(danas).Device("Phone")
	Equal(w.T, "whether somebody is asked for an address whose own is a company's", dana.SignUp(x.Account(danas)).GetNeedsAddress(), true)
	Equal(w.T, "how many addresses she has whose own is a company's", len(attackedAddresses(dana)), 0)
	Equal(w.T, "how many lines say whose the address is",
		w.Log.Count("provider_address_not_proved", "why", "the account is not one its company runs"), 1)
}

// providerAddedToOne adds an account at the provider to one that is there. Somebody else who shows the same one is told
// that it is taken, and not by whom.
func providerAddedToOne(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	account := w.Provider(providerX).Account(own)
	alice := w.Person(own)
	laptop := alice.SignUp()
	laptop.Add(account)
	alice.Device("Phone").SignIn(account)

	bob := w.Person("bob@example.com").SignUp()
	shown := bob.Shown(account)
	held := Refused(w, bob.AddIdentifier, signInAdding(shown), connect.CodeAlreadyExists, refusal.IdentifierHeld)
	detail, is := held.Detail.(*pb.IdentifierHeldDetails)
	if !is {
		w.T.Fatalf("a refusal of what somebody else has must name the proof, and has %T", held.Detail)
	}
	Equal(w.T, "the proof that the refusal names", detail.GetProofId(), shown)
	told := held.Says + inWords(held.Detail)
	for what, text := range map[string]string{"address": own, "account": alice.ID} {
		if strings.Contains(told, text) {
			w.T.Errorf("whoever shows what somebody else has is told their %s: %s", what, told)
		}
	}
	if providerLinked(bob, providerX) != nil {
		w.T.Error("an account at the provider is on two accounts")
	}
	laptop.Works()
	bob.Works()
}

// providerBreaksDown signs in while something is wrong at the provider, or with the product's client there. She is told
// what, nothing opens, and the next try works.
func providerBreaksDown(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	x := w.Provider(providerX)
	account := x.Account(own)
	alice := w.Person(own)
	alice.Device("Laptop").SignUp(account)
	phone, secret := alice.Device("Phone"), x.Secret

	is := func(mood Mood) func(url.Values) { return func(url.Values) { x.Server.Is(mood) } }
	told := map[string]refusal.Reason{}
	for _, tt := range []struct {
		what   string
		fake   func(answer url.Values)
		code   connect.Code
		reason refusal.Reason
	}{
		{"the provider failed", is(Failing), connect.CodeUnavailable, refusal.ProviderUnreachable},
		{"the provider was gone", is(Gone), connect.CodeUnavailable, refusal.ProviderUnreachable},
		{"the provider did not answer", is(Hanging), connect.CodeUnavailable, refusal.ProviderUnreachable},
		{"she said no there", func(answer url.Values) {
			answer.Del("code")
			answer.Set("error", "access_denied")
		}, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid},
		{
			"the product's secret there was wrong", func(url.Values) { x.Secret = randomHex(16) },
			connect.CodeUnavailable, refusal.ProviderSetUpWrong,
		},
	} {
		open := w.Database.Kept("sessions", "")
		account.Fake = tt.fake
		refused := phone.CannotSignIn(tt.code, tt.reason, account)
		x.Server.Is(Well)
		x.Secret, account.Fake = secret, nil
		Equal(w.T, "how many sessions there are after "+tt.what, w.Database.Kept("sessions", ""), open)
		if before, known := told[refused.Says]; known && before != tt.reason {
			w.T.Errorf("she must be told that %s, and reads what she reads for %s: %q", tt.what, before, refused.Says)
		}
		told[refused.Says] = tt.reason
		phone.SignIn(account)
	}
	Equal(w.T, "how many lines tell the staff that the client is wrong", w.Log.Count("provider_set_up_wrong", "provider", providerX), 1)
}

// providerTurnedOff has the product no longer offer the provider, first by its ways and then by the client itself.
// Whoever has only this way keeps the session they have, and adds an address in it.
func providerTurnedOff(w *World) {
	w.T.Helper()
	const own = "alice@example.com"
	account := w.Provider(providerX).Account(own)
	alice := w.Person(own)
	laptop, phone := alice.Device("Laptop"), alice.Device("Phone")
	laptop.SignUp(account)

	every := settings.DefaultWays().Allowed
	w.Product.SetSetting("ways.allowed", slices.DeleteFunc(slices.Clone(every), func(way string) bool { return way == identity.WayProvider }))
	Equal(w.T, "whether there is a button for a way that is turned off", providerButton(phone, providerX), false)
	if ways := signInWays(phone, own); !slices.Contains(ways, pb.Way_WAY_EMAIL_CODE) {
		w.T.Errorf("whoever has only the way that was turned off must be offered a code, and is offered %v", ways)
	}
	phone.CannotBegin(account, attackSignUse, connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed)
	laptop.Works()
	laptop.Add(alice.Code(own))
	w.Pass(time.Minute)
	alice.Device("Tablet").SignIn(alice.Code(own))

	w.Product.SetSetting("ways.allowed", every)
	under := alice.Device("Watch").Begin(account, attackSignUse)
	Do(w, w.Staffed().AdminDeleteProjectOAuthProvider, &pb.AdminDeleteProjectOAuthProviderRequest{
		ProjectId: w.Product.ID, Provider: providerX,
	})
	connectionRefused(under, connect.CodeFailedPrecondition, refusal.ProviderNotOffered)
	Equal(w.T, "whether there is a button once the client is gone", providerButton(phone, providerX), false)
}

// The addresses of whoever makes passwords for mail apps: one of their own, and one at the company they work for.
const (
	mailAppOwn  = "alice@example.com"
	mailAppWork = "alice@acme.example"
	// mailAppMost is how many of them one account may have at a time.
	mailAppMost = 100
)

// TestAMailAppGetsAPasswordOfItsOwn makes a password for one mail app, which opens mail and nothing else.
func TestAMailAppGetsAPasswordOfItsOwn(t *testing.T) {
	t.Parallel()
	child := []Option{
		Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }),
		Set("ways.default_rule", map[string]any{
			"members":  map[string]any{"ways": []string{identity.WayPasskey}},
			"children": map[string]any{"ways": []string{identity.WayPassword}},
		}),
	}
	for _, tt := range []struct {
		name string
		with []Option
		does func(*World)
	}{
		{"made, used and ended", nil, mailAppMade},
		{"it opens nothing here", nil, mailAppOpensNothing},
		{"what makes none", []Option{Set("recovery_emails.enabled", true)}, mailAppNotMade},
		{"more than allowed", nil, mailAppTooMany},
		{"the company takes the address back", nil, mailAppEnds(func(admin *Visit, _ *Device) {
			kindsTakesBack(admin.Company, mailAppWork)
		})},
		{"she leaves the company", nil, mailAppEnds(func(admin *Visit, laptop *Device) {
			Do(admin.w, admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: admin.Company.ID, UserId: laptop.Person.ID})
		})},
		{"the company turns them off", nil, mailAppEnds(mailAppNoLonger)},
		{"the product turns them off", nil, mailAppTurnedOff},
		{"without a recent proof of her own", nil, mailAppRecent},
		{"a child", child, mailAppOfChild},
		{"an account that a company holds", attackedMayMakeAccounts(), mailAppHeld},
		{
			"the password of an account that a company made",
			append(attackedMayMakeAccounts(), Set("ways.basic_auth", "tenant_password_too")), mailAppCompanysPassword,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.does(New(t, append([]Option{Set("ways.app_passwords", true)}, tt.with...)...))
		})
	}
}

// mailAppAsks is what somebody sends for a password for a mail app, for an address of theirs.
func mailAppAsks(mail attackSignMail, d *Device, name, address string) *pb.CreateAppPasswordRequest {
	d.w.T.Helper()
	return &pb.CreateAppPasswordRequest{Name: name, IdentifierId: d.Has(address).GetId(), Resource: mail.resource}
}

// mailAppNamed makes a password for a mail app under a name of its owner's choice, for the address of their own.
func mailAppNamed(mail attackSignMail, d *Device, name string) *pb.CreateAppPasswordResponse {
	d.w.T.Helper()
	made := Do(d.w, d.CreateAppPassword, mailAppAsks(mail, d, name, mailAppOwn))
	d.w.secret("a password for a mail app", made.GetPassword())
	return made
}

// mailAppList is what somebody sees of their passwords for mail apps. The app asks for new tokens first, as the ones it
// has may have run out.
func mailAppList(d *Device) []*pb.AppPassword {
	d.w.T.Helper()
	d.Renew()
	return Do(d.w, d.ListAppPasswords, &pb.ListAppPasswordsRequest{}).GetAppPasswords()
}

// mailAppAllows lets a company's people have passwords for mail apps, or not.
func mailAppAllows(allowed bool) Change {
	return func(r *pb.TenantRule) { r.AppPasswordsAllowed = allowed }
}

// mailAppAtAcme is Alice with an address of her own and one at Acme, which allows passwords for mail apps.
func mailAppAtAcme(w *World) (mail attackSignMail, acme *Company, laptop *Device) {
	w.T.Helper()
	mail = attackSignMailService(w.Product, "https://mail.harbour.example")
	acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	laptop = w.Person(mailAppOwn, mailAppWork).SignUp()
	doorsJoins(acme.Admin(), laptop, mailAppWork)
	acme.Admin().SetRule(mailAppAllows(true))
	return mail, acme, laptop
}

// mailAppMade makes two under one name, uses one of them, and looks at both two months later. The one she ends no
// longer opens her mail, and the other still does.
func mailAppMade(w *World) {
	w.T.Helper()
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	alice := w.Person(mailAppOwn)
	laptop := alice.SignUp()
	told := signInTold(w, mailAppOwn, "way_added", "")

	first := mailAppNamed(mail, laptop, "  Mail on my phone ")
	one := first.GetAppPassword()
	Equal(w.T, "what a password for a mail app is said to be",
		[]string{one.GetName(), one.GetAddress(), one.GetResource()}, []string{"Mail on my phone", mailAppOwn, mail.resource})
	Equal(w.T, "when it was made", one.GetCreatedAt().AsTime(), w.Clock.Now())
	w.Pass(time.Minute)
	second := mailAppNamed(mail, laptop, "Mail on my phone")
	other := second.GetAppPassword()
	if one.GetId() == other.GetId() || first.GetPassword() == second.GetPassword() {
		w.T.Error("two that have the same name are one")
	}
	list := mailAppList(laptop)
	Equal(w.T, "her list before either was used", list, []*pb.AppPassword{other, one})
	for _, made := range []*pb.CreateAppPasswordResponse{first, second} {
		if strings.Contains(inWords(list), made.GetPassword()) {
			w.T.Error("the list shows a password for a mail app")
		}
	}

	Equal(w.T, "what the mail service is told of the first", mail.asks(mailAppOwn, first.GetPassword()),
		&pb.CheckAppPasswordResponse{UserId: alice.ID, AppPasswordId: one.GetId()})
	used := w.Clock.Now()
	w.Pass(60 * Day)
	desk := alice.Device("Desk")
	desk.SignIn(alice.Code(mailAppOwn))
	list = mailAppList(desk)
	if len(list) != 2 || list[0].GetLastUsedAt() != nil || list[1].GetLastUsedAt() == nil {
		w.T.Fatalf("the list must have two, of which the older was used, and is %s", inWords(list))
	}
	Equal(w.T, "when the one was last used", list[1].GetLastUsedAt().AsTime(), used)
	mail.opens(alice.ID, mailAppOwn, first.GetPassword())

	mailAppEndsOnlyHers(w, desk, one.GetId())
	for range 2 { // The second time is a request that is sent again.
		Do(w, desk.RevokeAppPassword, &pb.RevokeAppPasswordRequest{AppPasswordId: one.GetId()})
		mail.opensNothing("a password she ended", mailAppOwn, first.GetPassword())
	}
	mail.opens(alice.ID, mailAppOwn, second.GetPassword())
	left := mailAppList(desk)
	if len(left) != 1 || left[0].GetId() != other.GetId() {
		w.T.Errorf("the list must have the one she did not end, and is %s", inWords(left))
	}
	w.Settle()
	Equal(w.T, "how many letters told her of a new one", signInTold(w, mailAppOwn, "way_added", "")-told, 2)
}

// mailAppEndsOnlyHers tries to end a password for a mail app that is nobody's, and one that is somebody else's. Both are
// answered alike, so nobody learns which there are.
func mailAppEndsOnlyHers(w *World, hers *Device, id string) {
	w.T.Helper()
	bob := w.Person("bob@example.com").SignUp()
	Refused(w, hers.RevokeAppPassword, &pb.RevokeAppPasswordRequest{}, connect.CodeInvalidArgument, refusal.AppPasswordUnknown)
	nobodys := Refused(w, hers.RevokeAppPassword, &pb.RevokeAppPasswordRequest{AppPasswordId: identity.NewID()},
		connect.CodeNotFound, refusal.AppPasswordUnknown)
	somebodys := Refused(w, bob.RevokeAppPassword, &pb.RevokeAppPasswordRequest{AppPasswordId: id},
		connect.CodeNotFound, refusal.AppPasswordUnknown)
	if !somebodys.Alike(nobodys) {
		w.T.Errorf("whoever ends somebody else's is told %q, and of one that is nobody's %q", somebodys.Says, nobodys.Says)
	}
}

// mailAppOpensNothing tries passwords for mail apps wherever a password, a code or a token opens something here.
func mailAppOpensNothing(w *World) {
	w.T.Helper()
	mail, acme, laptop := mailAppAtAcme(w)
	password := laptop.SetPassword(attackSignSecret)
	own, work := mailAppNamed(mail, laptop, "Mail"), mail.makes(laptop, mailAppWork)
	Equal(w.T, "what the mail service is told of one for an address at a company", mail.asks(mailAppWork, work.GetPassword()),
		&pb.CheckAppPasswordResponse{UserId: laptop.Person.ID, AppPasswordId: work.GetAppPassword().GetId(), TenantId: acme.ID})

	thief := w.Person().Device("Mallory's phone")
	for address, text := range map[string]string{mailAppOwn: own.GetPassword(), mailAppWork: work.GetPassword()} {
		w.Pass(time.Minute) // The address got a code a moment ago.
		thief.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: address, Secret: text})
		thief.CannotSignIn(connect.CodeUnauthenticated, refusal.CodeWrong, Typed{Name: address, Code: text})
		bearer := w.client(w.Product.Host, oneHeader("Authorization", "Bearer "+text))
		refused := doorsRefusal(w, bearer.GetCurrentUser, &pb.GetCurrentUserRequest{})
		Equal(w.T, "how a password for a mail app is refused as a token", refused.Code, connect.CodeUnauthenticated)
		refused = doorsRefusal(w, bearer.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: acme.ID})
		Equal(w.T, "how a password for a mail app is refused as a token for a company", refused.Code, connect.CodeUnauthenticated)
	}
	mail.opens(laptop.Person.ID, mailAppOwn, own.GetPassword())
	laptop.Person.Device("Tablet").SignIn(password)
}

// mailAppNotMade asks for passwords for mail apps that nobody gets: for an address that is not hers or not one to sign
// in by, under a name that is none, and for a service the product does not have.
func mailAppNotMade(w *World) {
	w.T.Helper()
	const back = "alice@post.example"
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	alice := w.Person(mailAppOwn, back)
	laptop := alice.SignUp()
	bob := w.Person("bob@example.com").SignUp()
	recovery := Do(w, laptop.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: laptop.Shown(alice.Code(back)), Use: pb.IdentifierUse_IDENTIFIER_USE_RECOVERY,
	}).GetIdentifier()

	for _, tt := range []struct {
		change func(*pb.CreateAppPasswordRequest)
		code   connect.Code
		reason refusal.Reason
	}{
		{
			func(r *pb.CreateAppPasswordRequest) { r.IdentifierId = bob.Has("bob@example.com").GetId() },
			connect.CodeNotFound, refusal.AppPasswordAddressNotYours,
		},
		{
			func(r *pb.CreateAppPasswordRequest) { r.IdentifierId = identity.NewID() },
			connect.CodeNotFound, refusal.AppPasswordAddressNotYours,
		},
		{
			func(r *pb.CreateAppPasswordRequest) { r.IdentifierId = "" },
			connect.CodeFailedPrecondition, refusal.AppPasswordNoIssuedAddress,
		},
		{
			func(r *pb.CreateAppPasswordRequest) { r.IdentifierId = recovery.GetId() },
			connect.CodeFailedPrecondition, refusal.AppPasswordAddressNotReady,
		},
		{func(r *pb.CreateAppPasswordRequest) { r.Name = " " }, connect.CodeInvalidArgument, refusal.AppPasswordNameInvalid},
		{func(r *pb.CreateAppPasswordRequest) { r.Name = "Mail\non my phone" }, connect.CodeInvalidArgument, refusal.AppPasswordNameInvalid},
		{
			func(r *pb.CreateAppPasswordRequest) { r.Name = strings.Repeat("ä", 101) },
			connect.CodeInvalidArgument, refusal.AppPasswordNameInvalid,
		},
		{
			func(r *pb.CreateAppPasswordRequest) { r.Resource = "https://nowhere.harbour.example" },
			connect.CodeInvalidArgument, refusal.AppPasswordResourceUnknown,
		},
	} {
		asks := mailAppAsks(mail, laptop, "Mail", mailAppOwn)
		tt.change(asks)
		Refused(w, laptop.CreateAppPassword, asks, tt.code, tt.reason)
	}
	Equal(w.T, "how many she has after all that was refused", len(mailAppList(laptop)), 0)
}

// mailAppTooMany asks twice at once for the last one an account may have. Once she ended one, there is room again.
func mailAppTooMany(w *World) {
	w.T.Helper()
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	laptop := w.Person(mailAppOwn).SignUp()
	for i := range mailAppMost - 1 {
		mailAppNamed(mail, laptop, "Mail "+strconv.Itoa(i+1))
	}
	asks := mailAppAsks(mail, laptop, "The last one", mailAppOwn)
	var refusals []*Refusal
	for _, refused := range AtOnce(w, 2, func(int) *Refusal {
		made, refused := Try(w, laptop.CreateAppPassword, asks)
		if refused == nil {
			w.secret("a password for a mail app", made.GetPassword())
		}
		return refused
	}) {
		if refused != nil {
			refusals = append(refusals, refused)
		}
	}
	if len(refusals) != 1 {
		w.T.Fatalf("of two at once for the last one, one must be refused, and %d were", len(refusals))
	}
	Equal(w.T, "how the one too many is refused", refusals[0].Code, connect.CodeResourceExhausted)
	Equal(w.T, "why the one too many is refused", refusals[0].Reason, refusal.AppPasswordTooMany)

	list := mailAppList(laptop)
	Equal(w.T, "how many she has", len(list), mailAppMost)
	Do(w, laptop.RevokeAppPassword, &pb.RevokeAppPasswordRequest{AppPasswordId: list[0].GetId()})
	mailAppNamed(mail, laptop, "Mail once more")
	Refused(w, laptop.CreateAppPassword, asks, connect.CodeResourceExhausted, refusal.AppPasswordTooMany)
}

// mailAppNoLonger has a company turn passwords for mail apps off, and on again.
func mailAppNoLonger(admin *Visit, laptop *Device) {
	w := admin.w
	w.T.Helper()
	admin.SetRule(mailAppAllows(false))
	laptop.Recently()
	Refused(w, laptop.CreateAppPassword, &pb.CreateAppPasswordRequest{
		Name: "Mail", IdentifierId: laptop.Has(mailAppWork).GetId(), Resource: "https://mail.harbour.example",
	}, connect.CodeFailedPrecondition, refusal.AppPasswordNotAllowedThere)
	admin.SetRule(mailAppAllows(true))
}

// mailAppEnds is a journey in which the password for her address at Acme ends by what Acme does. The one for the address
// of her own is no matter of Acme's.
func mailAppEnds(ends func(admin *Visit, laptop *Device)) func(*World) {
	return func(w *World) {
		w.T.Helper()
		mail, acme, laptop := mailAppAtAcme(w)
		id := laptop.Person.ID
		own, work := mailAppNamed(mail, laptop, "Mail").GetPassword(), mail.makes(laptop, mailAppWork).GetPassword()
		mail.opens(id, mailAppWork, work)

		ends(acme.Admin(), laptop)
		mail.opensNothing("a password for an address that is no longer hers to use", mailAppWork, work)
		mail.opens(id, mailAppOwn, own)
		list := mailAppList(laptop)
		if len(list) != 1 || list[0].GetAddress() != mailAppOwn {
			w.T.Errorf("the list must have the one for the address of her own, and is %s", inWords(list))
		}
	}
}

// mailAppTurnedOff has the product turn passwords for mail apps off. Nobody makes or uses one, and she still sees and
// ends those she has. Turned on again, the ones she kept open her mail.
func mailAppTurnedOff(w *World) {
	w.T.Helper()
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	alice := w.Person(mailAppOwn)
	laptop := alice.SignUp()
	kept, ended := mailAppNamed(mail, laptop, "Mail on my phone"), mailAppNamed(mail, laptop, "Mail on my laptop")

	w.Product.SetSetting("ways.app_passwords", false)
	Refused(w, laptop.CreateAppPassword, mailAppAsks(mail, laptop, "Mail", mailAppOwn), connect.CodeFailedPrecondition, refusal.AppPasswordsOff)
	Refused(w, mail.CheckAppPassword, &pb.CheckAppPasswordRequest{Address: mailAppOwn, Password: kept.GetPassword()},
		connect.CodeFailedPrecondition, refusal.AppPasswordsOff)
	Equal(w.T, "how many she sees while they are turned off", len(mailAppList(laptop)), 2)
	Do(w, laptop.RevokeAppPassword, &pb.RevokeAppPasswordRequest{AppPasswordId: ended.GetAppPassword().GetId()})

	w.Product.SetSetting("ways.app_passwords", true)
	mail.opens(alice.ID, mailAppOwn, kept.GetPassword())
	mail.opensNothing("a password that ended while they were turned off", mailAppOwn, ended.GetPassword())
}

// mailAppRecent asks for a password for a mail app in a session that proved nothing for a while, and in one that only
// Acme's own page opened. Both are asked for something of her own.
func mailAppRecent(w *World) {
	w.T.Helper()
	mail, acme, laptop := mailAppAtAcme(w)
	idp := acme.Admin().OwnSignIn(false)
	asks := mailAppAsks(mail, laptop, "Mail", mailAppOwn)

	w.Pass(16 * time.Minute)
	laptop.Renew()
	late := Refused(w, laptop.CreateAppPassword, asks, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(w.T, late.Steps(), pb.Way_WAY_EMAIL_CODE)

	phone := laptop.Person.Device("Phone")
	phone.SignIn(idp.Account(mailAppWork))
	companys := Refused(w, phone.CreateAppPassword, asks, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(w.T, companys.Steps(), pb.Way_WAY_EMAIL_CODE)

	Equal(w.T, "how many she has after both", len(mailAppList(laptop)), 0)
	laptop.Recently()
	mail.opens(laptop.Person.ID, mailAppOwn, mailAppNamed(mail, laptop, "Mail").GetPassword())
}

// mailAppOfChild asks for a password for a mail app from a child's tablet.
func mailAppOfChild(w *World) {
	w.T.Helper()
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	robin := productParent(w, "pat@example.com").child("robin")
	Refused(w, robin.CreateAppPassword, &pb.CreateAppPasswordRequest{Name: "Mail", Resource: mail.resource},
		connect.CodePermissionDenied, refusal.CallerIsChild)
	robin.Works()
}

// mailAppCarols is the address of an account that Acme made.
const mailAppCarols = "carol@acme.example"

// mailAppMakesCarol has Acme make an account, and is the phone of who set it up with a password.
func mailAppMakesCarol(w *World, acme *Company) *Device {
	w.T.Helper()
	id := attackSignMakes(acme, "carol", "carol@example.com")
	w.secret("the password of "+mailAppCarols, attackSignSecret)
	set := Do(w, w.Person().Device("Phone").SignUpWithTenantInvitation, attackSignSetsUp(mailAppCarols, attackSignHanded(acme, id)))
	w.secret("an access token", set.GetAccessToken())
	w.secret("a refresh token", set.GetRefreshToken())
	carol := w.Person(mailAppCarols)
	carol.ID = id
	phone := carol.Device("Phone")
	phone.SignIn(Password{Name: mailAppCarols, Secret: attackSignSecret})
	return phone
}

// mailAppHeld asks for a password for a mail app on an account that Acme made: without Acme's leave, and with it.
func mailAppHeld(w *World) {
	w.T.Helper()
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	phone := mailAppMakesCarol(w, acme)
	asks := mailAppAsks(mail, phone, "Mail", mailAppCarols)
	Refused(w, phone.CreateAppPassword, asks, connect.CodeFailedPrecondition, refusal.AppPasswordNotAllowedThere)

	acme.Admin().SetRule(mailAppAllows(true))
	made := Do(w, phone.CreateAppPassword, asks)
	w.secret("a password for a mail app", made.GetPassword())
	Equal(w.T, "what the mail service is told of one on an account that Acme made", mail.asks(mailAppCarols, made.GetPassword()),
		&pb.CheckAppPasswordResponse{UserId: phone.Person.ID, AppPasswordId: made.GetAppPassword().GetId(), TenantId: acme.ID})
}

// mailAppCompanysPassword is at a product that takes the password of an account a company made for mail as well, as long
// as the company asks for one step. A password of somebody's own is still not taken.
func mailAppCompanysPassword(w *World) {
	w.T.Helper()
	mail, acme, laptop := mailAppAtAcme(w)
	laptop.SetPassword(attackSignSecret)
	carol := mailAppMakesCarol(w, acme).Person
	Equal(w.T, "what the mail service is told of the password of an account that Acme made", mail.asks(mailAppCarols, attackSignSecret),
		&pb.CheckAppPasswordResponse{UserId: carol.ID, TenantId: acme.ID})
	mail.opensNothing("her own password, at the address of her own", mailAppOwn, attackSignSecret)
	mail.opensNothing("her own password, at her address at Acme", mailAppWork, attackSignSecret)

	acme.Admin().SetRule(Members(TwoSteps))
	mail.opensNothing("one step, where Acme asks for two", mailAppCarols, attackSignSecret)
}

// TestTheMailServiceAsksWhoItIs has the product's mail service ask whose an address and a password are.
func TestTheMailServiceAsksWhoItIs(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		does func(*World)
	}{
		{"the right one, and each wrong one alike", mailCheckAlike},
		{"locked, and open again", mailCheckLocks},
		{"no credential, and another's", mailCheckCredentials},
		{"when it was last used", mailCheckUsed},
		{"a thousand from one network", mailCheckThousand},
		{"while the service restarts", mailCheckRestarts},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.does(New(t, Set("ways.app_passwords", true)))
		})
	}
}

// mailCheckTyped is a password as somebody copies it from a screen: in capitals and in groups of four.
func mailCheckTyped(w *World, text, between string) string {
	var groups []string
	for group := range slices.Chunk([]byte(text), 4) {
		groups = append(groups, string(group))
	}
	typed := strings.ToUpper(strings.Join(groups, between))
	w.secret("a password for a mail app, as it was typed", typed)
	return typed
}

// mailCheckGuess is a password that somebody made up. It is looked for in the log and the tables like a right one.
func mailCheckGuess(w *World) string {
	guess := randomHex(16)
	w.secret("a guess at a password", guess)
	return guess
}

// mailCheckAlike asks for the right password however it is typed, and for each wrong one. The mail service is told the
// same of every wrong one, and the staff read which it was.
func mailCheckAlike(w *World) {
	w.T.Helper()
	const second, nobodys = "alice@post.example", "nobody@example.com"
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	files := attackSignMailService(w.Product, "https://files.harbour.example")
	alice := w.Person(mailAppOwn, second)
	laptop := alice.SignUp()
	laptop.Add(alice.Code(second))
	laptop.SetPassword(attackSignSecret)
	made := mailAppNamed(mail, laptop, "Mail")
	right := made.GetPassword()
	is := &pb.CheckAppPasswordResponse{UserId: alice.ID, AppPasswordId: made.GetAppPassword().GetId()}
	for _, typed := range []string{right, mailCheckTyped(w, right, " "), mailCheckTyped(w, right, "-")} {
		Equal(w.T, "what the mail service is told of the right one", mail.asks(mailAppOwn, typed), is)
	}

	meadow := w.Another("Meadow", Setting{Path: "ways.app_passwords", Value: true})
	elsewhere := attackSignMailService(meadow, "https://mail.meadow.example").makes(meadow.Person(mailAppOwn).SignUp(), mailAppOwn)
	ended := mail.makes(laptop, mailAppOwn)
	mail.opens(alice.ID, mailAppOwn, ended.GetPassword())
	Do(w, laptop.RevokeAppPassword, &pb.RevokeAppPasswordRequest{AppPasswordId: ended.GetAppPassword().GetId()})

	lines := map[refusal.Reason]int{}
	for _, tt := range []struct {
		what, address, password string
		reason                  refusal.Reason
	}{
		{"a guess", mailAppOwn, mailCheckGuess(w), refusal.MailSignInWrong},
		{"her own password", mailAppOwn, attackSignSecret, refusal.MailSignInWrong},
		{"one of another product", mailAppOwn, elsewhere.GetPassword(), refusal.MailSignInWrong},
		{"an address nobody has", nobodys, right, refusal.MailSignInNobody},
		{"one for another address of hers", mailAppOwn, mail.makes(laptop, second).GetPassword(), refusal.MailSignInOtherAddress},
		{"one for another service", mailAppOwn, files.makes(laptop, mailAppOwn).GetPassword(), refusal.MailSignInOtherService},
		{"one that ended between two checks", mailAppOwn, ended.GetPassword(), refusal.MailSignInEnded},
	} {
		mail.opensNothing(tt.what, tt.address, tt.password)
		lines[tt.reason]++
	}
	for reason, times := range lines {
		Equal(w.T, "how many lines say "+string(reason), w.Log.Count(refusal.MsgRPC, "reason", string(reason)), times)
	}
	if w.Log.Holds(nobodys) != "" {
		w.T.Error("a line has the address that was tried")
	}
	Equal(w.T, "what the mail service is told of the right one after the wrong ones", mail.asks(mailAppOwn, right), is)
}

// mailCheckLocks guesses as often as a product lets anybody guess. Then the account waits for a right one too, here and
// at the page people sign in at, and nobody else does.
func mailCheckLocks(w *World) {
	w.T.Helper()
	const carols = "carol@example.com"
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	alice, carol := w.Person(mailAppOwn), w.Person(carols)
	laptop := alice.SignUp()
	password := laptop.SetPassword(attackSignSecret)
	right, hers := mailAppNamed(mail, laptop, "Mail").GetPassword(), mail.makes(carol.SignUp(), carols).GetPassword()

	guess := mailCheckGuess(w)
	for range config.DefaultLoginMaxFailedAttempts {
		mail.opensNothing("a guess", mailAppOwn, guess)
	}
	mail.opensNothing("one more guess", mailAppOwn, guess)
	Equal(w.T, "how many lines say that the account waits", w.Log.Count(refusal.MsgRPC, "reason", string(refusal.MailSignInLocked)), 1)
	alice.Device("Phone").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, password)
	mail.opens(carol.ID, carols, hers)
	// Nobody guesses one of these. So whoever guesses at the sign-in page does not stop the mail on her phone.
	mail.opens(alice.ID, mailAppOwn, right)

	w.Pass(config.DefaultLoginLockoutSeconds*time.Second + time.Second)
	mail.opens(alice.ID, mailAppOwn, right)
	alice.Device("Phone").SignIn(password)
}

// mailCheckCredentials asks whose a right password is without the credential of a mail service of this product.
func mailCheckCredentials(w *World) {
	w.T.Helper()
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	laptop := w.Person(mailAppOwn).SignUp()
	right := mailAppNamed(mail, laptop, "Mail").GetPassword()
	meadow := w.Another("Meadow", Setting{Path: "ways.app_passwords", Value: true})
	theirs := attackSignMailService(meadow, "https://mail.meadow.example")
	for _, tt := range []struct {
		what   string
		who    Client
		reason refusal.Reason
	}{
		{"nobody", w.client(w.Product.Host, nil), refusal.MissingBearer},
		{"her own app", laptop, refusal.CredentialNeeded},
		{"a service that reads directories", w.Product.Service("directory_reader"), refusal.MissingBearer},
		{"the mail service, with a wrong secret", mail.calling(w.Product, signInWrong(mail.secret)), refusal.CredentialRefused},
		{"the mail service of another product", theirs.calling(w.Product, theirs.secret), refusal.CredentialRefused},
	} {
		_, refused := Try(w, tt.who.CheckAppPassword, &pb.CheckAppPasswordRequest{Address: mailAppOwn, Password: right})
		if refused == nil || refused.Code != connect.CodeUnauthenticated || refused.Reason != tt.reason {
			w.T.Errorf("%s must be refused for %s, and was answered %+v", tt.what, tt.reason, refused)
		}
	}
	mail.opens(laptop.Person.ID, mailAppOwn, right)
}

// mailCheckUsed looks at when a password was last used as its app asks every few minutes. The list is at most five
// minutes behind. One that was refused was not used.
func mailCheckUsed(w *World) {
	w.T.Helper()
	const mostBehind = 5 * time.Minute
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	files := attackSignMailService(w.Product, "https://files.harbour.example")
	laptop := w.Person(mailAppOwn).SignUp()
	busy, unused := mailAppNamed(mail, laptop, "Mail"), mailAppNamed(mail, laptop, "Mail on another laptop")
	id := busy.GetAppPassword().GetId()
	for _, after := range []Span{0, 2 * time.Minute, 4 * time.Minute, time.Minute, 7 * time.Minute} {
		w.Pass(after)
		mail.opens(laptop.Person.ID, mailAppOwn, busy.GetPassword())
		files.opensNothing("a password for another service", mailAppOwn, unused.GetPassword())
		for _, one := range mailAppList(laptop) {
			if one.GetId() != id {
				Equal(w.T, "when one was last used that was refused", one.GetLastUsedAt() == nil, true)
				continue
			}
			used, now := one.GetLastUsedAt().AsTime(), w.Clock.Now()
			if used.After(now) || now.Sub(used) > mostBehind {
				w.T.Errorf("the list says that one was last used at %v, and it was at %v", used, now)
			}
		}
	}
}

// mailCheckThousand has the mail service check a thousand in one minute, half of them for addresses nobody has. It is
// itself nobody who guesses, so each gets its answer.
func mailCheckThousand(w *World) {
	w.T.Helper()
	const many, each = 10, 100
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	laptop := w.Person(mailAppOwn).SignUp()
	made := mailAppNamed(mail, laptop, "Mail")
	for _, wrong := range AtOnce(w, many, func(by int) string {
		for i := range each {
			if wrong := mailCheckAnswer(mail, laptop.Person.ID, made, by*each+i, false); wrong != "" {
				return wrong
			}
		}
		return ""
	}) {
		if wrong != "" {
			w.T.Error(wrong)
		}
	}
	mail.opens(laptop.Person.ID, mailAppOwn, made.GetPassword())
}

// mailCheckAnswer asks once, for the right one where number is even and for an address nobody has where it is odd. It
// says what is wrong with the answer, or nothing. mayBreak is whether the service may be on its way out, and then an
// error is no answer. It may be used on any goroutine.
func mailCheckAnswer(mail attackSignMail, userID string, made *pb.CreateAppPasswordResponse, number int, mayBreak bool) string {
	address, want := mailAppOwn, &pb.CheckAppPasswordResponse{UserId: userID, AppPasswordId: made.GetAppPassword().GetId()}
	if number%2 == 1 {
		address, want = "nobody"+strconv.Itoa(number)+"@example.com", &pb.CheckAppPasswordResponse{}
	}
	got, refused := Try(mail.of.w, mail.CheckAppPassword, &pb.CheckAppPasswordRequest{Address: address, Password: made.GetPassword()})
	switch {
	case refused != nil && mayBreak && refused.Code == connect.CodeUnavailable:
		return ""
	case refused != nil:
		return "a check for " + address + " was refused with " + refused.Code.String() + " (" + string(refused.Reason) + "): " + refused.Says
	case !equal(got, want):
		return "a check for " + address + " was answered " + inWords(got)
	default:
		return ""
	}
}

// mailCheckRestarts has the mail service ask while the service is replaced by another. What is cut off is an error, and
// never a yes or a no that is not true.
func mailCheckRestarts(w *World) {
	w.T.Helper()
	const many, each = 20, 10
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	laptop := w.Person(mailAppOwn).SignUp()
	made := mailAppNamed(mail, laptop, "Mail")
	for _, wrong := range AtOnce(w, many+1, func(by int) string {
		if by == many {
			w.Restart()
			return ""
		}
		for i := range each {
			if wrong := mailCheckAnswer(mail, laptop.Person.ID, made, by*each+i, true); wrong != "" {
				return wrong
			}
		}
		return ""
	}) {
		if wrong != "" {
			w.T.Error(wrong)
		}
	}
	mail.opens(laptop.Person.ID, mailAppOwn, made.GetPassword())
	mail.opensNothing("a guess after the restart", mailAppOwn, mailCheckGuess(w))
}
