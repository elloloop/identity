//go:build e2e

package ways

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestAProductsOwnerChoosesTheWaysIn sets one product up from its own console: which ways it has, who makes
// companies, and the rule they start with.
func TestAProductsOwnerChoosesTheWaysIn(t *testing.T) {
	t.Parallel()
	most := 3 // How many accounts at providers the host lets an account of a new product have.
	w := New(t, Host(func(c *identityserver.Config) {
		c.ProjectWaysJSON = `{"companies":"people","max_providers":` + strconv.Itoa(most) + `}`
	}))
	other := w.Another("Quay")
	untouched := other.saved("ways")

	productDescribed(w.Product)
	productWithoutPasswords(w)
	productCompaniesByStaff(w)
	productSavedByTwo(w.Product)
	productWrongValues(w.Product)

	most = 7
	w.Restart()
	third := w.Another("Pier")
	for _, one := range []struct {
		product *Product
		want    string
	}{{w.Product, "3"}, {other, "3"}, {third, "7"}} {
		Equal(t, "how many accounts at providers "+one.product.Name+" takes", string(one.product.Setting("ways.max_providers")), one.want)
	}
	Equal(t, "the settings of the product nobody changed", other.saved("ways"), untouched)
}

// productDescribed checks that an owner can read what every setting is for, and reads no secret back.
func productDescribed(p *Product) {
	w := p.w
	w.T.Helper()
	secret := randomHex(16)
	w.secret("the secret of an app at a provider", secret)
	Do(w, w.Staffed().AdminSetProjectOAuthProvider, &pb.AdminSetProjectOAuthProviderRequest{
		ProjectId: p.ID,
		Config:    &pb.ProjectOAuthProviderConfig{Provider: "google", ClientId: "harbour-at-google", ClientSecret: secret},
	})

	owner := p.signedInOwner()
	described := Do(w, owner.DescribeProjectSettings, &pb.DescribeProjectSettingsRequest{ProjectId: p.ID})
	read := Do(w, owner.GetProjectSettings, &pb.GetProjectSettingsRequest{ProjectId: p.ID})
	if len(described.GetSettings()) == 0 {
		w.T.Fatal("no setting is described")
	}
	for _, one := range described.GetSettings() {
		if one.GetPath() == "" || one.GetSection() != sectionOf(one.GetPath()) || one.GetDescription() == "" ||
			one.GetKind() == pb.SettingKind_SETTING_KIND_UNSPECIFIED {
			w.T.Errorf("a setting is not described in full: %v", one)
		}
		if !one.GetSecret() {
			if !json.Valid([]byte(one.GetDefaultJson())) {
				w.T.Errorf("%s does not say what it starts as: %q", one.GetPath(), one.GetDefaultJson())
			}
			continue
		}
		if one.GetSetByRpc() == "" {
			w.T.Errorf("%s is a secret, and nothing says which call sets it", one.GetPath())
		}
	}

	var sections map[string]json.RawMessage
	if err := json.Unmarshal([]byte(read.GetSettingsJson()), &sections); err != nil {
		w.T.Fatalf("reading the settings of %s: %v", p.Name, err)
	}
	for section := range sections {
		if !slices.Contains(read.GetEditableSections(), section) {
			w.T.Errorf("an owner reads the section %s, and may not change it", section)
		}
	}
	all := Do(w, w.Staffed().GetProjectConfig, &pb.GetProjectConfigRequest{ProjectId: p.ID})
	for what, text := range map[string]string{
		"the settings an owner reads":         read.GetSettingsJson(),
		"the settings the host's staff reads": all.GetConfigJson(),
		"what the settings are for":           inWords(described),
	} {
		if strings.Contains(text, secret) {
			w.T.Errorf("a secret is read back in %s", what)
		}
	}
}

// productSave is the call by which an owner writes the ways of a product: some of them changed, and the others as a
// read found them.
func productSave(p *Product, read savedSettings, values ...Setting) *pb.UpdateProjectSettingsRequest {
	p.w.T.Helper()
	tree, err := withValues(read.json, values...)
	if err != nil {
		p.w.T.Fatalf("changing the settings of %s: %v", p.Name, err)
	}
	return &pb.UpdateProjectSettingsRequest{
		ProjectId: p.ID, SettingsJson: p.w.asJSON(map[string]any{"ways": tree["ways"]}), ExpectedVersion: read.version,
	}
}

// productWithoutPasswords takes passwords away from a product. One of its companies asks for nothing else, and nobody
// could enter that one, so it has to take something more first.
func productWithoutPasswords(w *World) {
	w.T.Helper()
	p := w.Product
	const address, secret = "bob@acme.example", "A kettle on every boat! 7"
	bob := w.Person(address)
	acme := w.Company("Acme", bob, "acme.example")
	companyPassword(acme, secret)
	acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSWORD)))
	phone := bob.Device("Phone")
	if offered := signInWays(phone, address); !slices.Contains(offered, pb.Way_WAY_PASSWORD) {
		w.T.Errorf("a product with passwords offers %v", offered)
	}

	owner, read := p.signedInOwner(), p.saved("ways")
	save := func(try bool) *pb.UpdateProjectSettingsRequest {
		request := productSave(p, read, Setting{"ways.allowed", []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPasskey, identity.WayProvider, identity.WayCompany,
			identity.WayAuthenticator, identity.WayRecoveryCode,
		}})
		request.TryOnly = try
		return request
	}
	tried := Do(w, owner.UpdateProjectSettings, save(true))
	Equal(w.T, "how many companies a try says nobody could enter", tried.GetTenantsLeftWithoutAWay(), int32(1))
	refused := Refused(w, owner.UpdateProjectSettings, save(false), connect.CodeFailedPrecondition, refusal.SettingShutsOut)
	if !strings.Contains(refused.Says, "a company") || strings.Contains(refused.Says, acme.Name) || strings.Contains(refused.Says, acme.ID) {
		w.T.Errorf("a change that shuts one company out must say how many and not which. It says %q", refused.Says)
	}
	Equal(w.T, "the settings after a try and a refusal", p.saved("ways"), read)

	acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSWORD, pb.Way_WAY_PASSKEY)))
	tried = Do(w, owner.UpdateProjectSettings, save(true))
	Equal(w.T, "how many companies nobody could enter once this one takes a passkey", tried.GetTenantsLeftWithoutAWay(), int32(0))
	Equal(w.T, "the settings after another try", p.saved("ways"), read)
	Do(w, owner.UpdateProjectSettings, save(false))

	// The page was open before, and still asks for a password. What it may offer now is one call away.
	phone.CannotBegin(Password{Name: address, Secret: secret}, pb.ProofUse_PROOF_USE_SIGN_IN,
		connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed)
	if offered := signInWays(phone, address); len(offered) == 0 || slices.Contains(offered, pb.Way_WAY_PASSWORD) {
		w.T.Errorf("a product without passwords offers %v", offered)
	}

	w.Pass(time.Minute)
	phone.SignIn(bob.Code(address))
	steps := phone.Opens()[acme.ID].GetSteps()
	Asks(w.T, steps, pb.Way_WAY_PASSKEY)
	for _, step := range steps {
		if slices.ContainsFunc(step.GetAnyOf(), func(o *pb.WayOption) bool { return o.GetWay() == pb.Way_WAY_PASSWORD }) {
			w.T.Error("a company still asks for a password, and its product has none")
		}
	}
	admin := acme.Admin()
	if has := Do(w, admin.GetTenantRule, &pb.GetTenantRuleRequest{TenantId: acme.ID}).GetProjectWays(); slices.Contains(has, pb.Way_WAY_PASSWORD) {
		w.T.Errorf("a company's admin is told that the product has %v", has)
	}
	admin.CannotSetRule(refusal.RuleInvalid, Members(Ways(pb.Way_WAY_PASSWORD)))
}

// productCompaniesByStaff lets only the product's staff make companies, says what rule they start with, and which of
// its fields their admins may change.
func productCompaniesByStaff(w *World) {
	w.T.Helper()
	p := w.Product
	p.SetSetting("ways.companies", "staff")
	p.SetSetting("ways.default_rule", map[string]any{
		"guests_allowed": false, "members": map[string]any{"again_after_seconds": 3600},
	})
	p.SetSetting("ways.admins_may_change", []string{"members.again_after_seconds"})

	alice := w.Person("alice@example.com").SignUp()
	Refused(w, alice.CreateTenant, &pb.CreateTenantRequest{Name: "Alder", ClientRequestId: "make-alder"},
		connect.CodePermissionDenied, refusal.TenantNotMadeHere)

	carol := w.Person("carol@beta.example")
	desk := carol.SignUp()
	desk.MakePasskey("Desk")
	owner := p.signedInOwner()
	made := Do(w, owner.AdminCreateTenant, &pb.AdminCreateTenantRequest{ProjectId: p.ID, Name: "Beta", ClientRequestId: "make-beta"})
	Do(w, owner.AdminAddTenantAdmin, &pb.AdminAddTenantAdminRequest{
		ProjectId: p.ID, TenantId: made.GetTenantId(), UserId: carol.ID, Role: identity.RoleOwner, Reason: "The company signed up on paper.",
	})
	beta := &Company{w: w, product: p, ID: made.GetTenantId(), Name: "Beta", Founder: desk}

	admin := beta.Admin()
	rule := Do(w, admin.GetTenantRule, &pb.GetTenantRuleRequest{TenantId: beta.ID}).GetRule()
	Equal(w.T, "whether a company made now takes guests", rule.GetGuestsAllowed(), false)
	Equal(w.T, "how old a sign-in may be at a company made now", rule.GetMembers().GetAgainAfterSeconds(), int64(3600))
	admin.SetRule(Members(AskedAgainAfter(2 * time.Hour)))
	fixed := admin.CannotSetRule(refusal.RuleFieldFixed, Members(TwoSteps))
	if !strings.Contains(fixed.Says, "members.two_steps") {
		w.T.Errorf("a field an admin may not change must be named. It says %q", fixed.Says)
	}
}

// productSavedByTwo has two owners change one setting at once, both from what they read before.
func productSavedByTwo(p *Product) {
	w := p.w
	w.T.Helper()
	type answer struct{ refused *Refusal }
	owners := []*Device{p.signedInOwner(), p.Staff(identity.RoleOwner)}
	values := []int{2, 4}
	read := p.saved("ways")
	requests := make([]*pb.UpdateProjectSettingsRequest, len(owners))
	for i, value := range values {
		requests[i] = productSave(p, read, Setting{"ways.max_emails", value})
	}
	answers := AtOnce(w, len(owners), func(i int) answer {
		_, refused := Try(w, owners[i].UpdateProjectSettings, requests[i])
		return answer{refused}
	})
	kept := slices.Index(answers, answer{})
	late := slices.IndexFunc(answers, func(a answer) bool { return a.refused != nil })
	if kept < 0 || late < 0 {
		w.T.Fatalf("of two owners who save at once one is saved and one is refused, and this is what they got: %v", answers)
	}
	Equal(w.T, "why the later owner is refused", answers[late].refused.Reason, refusal.SettingsVersionOld)
	Equal(w.T, "with which code", answers[late].refused.Code, connect.CodeAborted)
	Equal(w.T, "what was saved", string(p.Setting("ways.max_emails")), strconv.Itoa(values[kept]))

	Do(w, owners[late].UpdateProjectSettings, productSave(p, p.saved("ways"), Setting{"ways.max_emails", values[late]}))
	Equal(w.T, "what the later owner saves from what they read again", string(p.Setting("ways.max_emails")), strconv.Itoa(values[late]))
}

// productWrongValues tries values no setting takes. The refusal names the setting, and nothing of the call is saved.
func productWrongValues(p *Product) {
	p.w.T.Helper()
	for _, wrong := range []struct {
		path   string
		value  any
		reason refusal.Reason
	}{
		{"ways.two_steps", "yes", refusal.SettingInvalid},
		{"ways.max_emails", 0, refusal.SettingInvalid},
		{"ways.max_emails", 21, refusal.SettingInvalid},
		{"ways.companies", "everybody", refusal.SettingInvalid},
		{"ways.no_such_setting", true, refusal.SettingUnknown},
	} {
		refused := p.RefusedSetting(wrong.path, wrong.value)
		Equal(p.w.T, "why "+wrong.path+" is refused", refused.Reason, wrong.reason)
		Equal(p.w.T, "with which code "+wrong.path+" is refused", refused.Code, connect.CodeInvalidArgument)
		if !strings.Contains(refused.Says, wrong.path) {
			p.w.T.Errorf("the refusal of %s does not name it. It says %q", wrong.path, refused.Says)
		}
	}

	before := p.saved("ways")
	mixed := productSave(p, before, Setting{"ways.max_emails", 3}, Setting{"ways.companies", "everybody"})
	refused := Refused(p.w, p.signedInOwner().UpdateProjectSettings, mixed, connect.CodeInvalidArgument, refusal.SettingInvalid)
	if !strings.Contains(refused.Says, "ways.companies") {
		p.w.T.Errorf("the refusal of one wrong value among good ones does not name it. It says %q", refused.Says)
	}
	Equal(p.w.T, "the settings after a call with one wrong value", p.saved("ways"), before)
}

// TestAChildSignsInByAName makes a family: a parent makes an account for a child who has no address, and the child
// signs in with a name.
func TestAChildSignsInByAName(t *testing.T) {
	t.Parallel()
	w := New(t,
		Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }),
		Set("ways.default_rule", map[string]any{
			"members":  map[string]any{"ways": []string{identity.WayPasskey}},
			"children": map[string]any{"ways": []string{identity.WayPassword, identity.WayPasskey}},
		}))
	const address = "pat@example.com"
	pat := productParent(w, address)

	robin := pat.child("robin")
	childComesIn(pat, robin)
	childNotMade(pat)
	childByTicket(pat)
	childKeepsTheWays(pat, robin)
	childOfSomebodyElse(pat, robin)
	childAtTheRule(pat, robin)
	childGuessedAt(pat, robin)
	childLookedAfter(pat, robin)

	for _, letter := range w.Post.To("") {
		if letter.To != address && strings.Contains(strings.ToLower(letter.Subject+letter.Text), "robin") {
			t.Errorf("a letter about a child went to %s, who is not the parent", letter.To)
		}
	}
	Equal(t, "how many texts were sent for a child without a number", len(w.Texts.To("")), 0)
}

// productFamily is a family, and what the parent who made it types again for each thing they do for a child.
type productFamily struct {
	*Company
	secret string
}

// productParent is somebody who made a family for themselves. They have a passkey, which makes their consent count.
func productParent(w *World, address string) *productFamily {
	w.T.Helper()
	family := &productFamily{Company: w.Company("The Larches", w.Person(address)), secret: "Eleven larches by the gate! 7"}
	family.Founder.SetPassword(family.secret)
	return family
}

// productFamilies lets a product keep accounts of children beside companies of any other kind.
func productFamilies() []Option {
	return []Option{
		Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }),
		Set("ways.default_rule", map[string]any{
			"children": map[string]any{"ways": []string{identity.WayPassword, identity.WayPasskey}},
		}),
	}
}

// childSecret is the password a parent chooses for a child.
const childSecret = "Nine grey geese fly over! 7"

// asks is the call by which the parent makes an account for a child of nine, without a way to sign in yet.
func (f *productFamily) asks(username string) *pb.CreateManagedChildAccountRequest {
	return &pb.CreateManagedChildAccountRequest{
		Username: username, DisplayName: "The youngest", DateOfBirthMs: f.w.Clock.Now().AddDate(-9, 0, 0).UnixMilli(),
		PolicyVersion: "2031-03", TenantId: f.ID, ClientRequestId: "make-" + username, StepUpPassword: f.secret,
	}
}

// child makes a child's account with a password, and is the child's tablet, signed in. The call is sent twice, as after
// an answer that was lost.
func (f *productFamily) child(username string) *Device {
	f.w.T.Helper()
	f.w.secret("the password of a child", childSecret)
	ask := f.asks(username)
	ask.Password = childSecret
	made := Do(f.w, f.Admin().CreateManagedChildAccount, ask)
	again := Do(f.w, f.Admin().CreateManagedChildAccount, ask)
	Equal(f.w.T, "the child the same request answers with", again.GetChild().GetId(), made.GetChild().GetId())
	if made.GetEnrolmentToken() != "" {
		f.w.T.Error("a child with a password came with a ticket for a passkey")
	}

	child := f.product.Person(username)
	child.ID = made.GetChild().GetId()
	tablet := child.Device("Tablet")
	tablet.SignIn(Password{Name: username, Secret: childSecret})
	return tablet
}

// childComesIn checks what a child is asked at the door and at the family's, and what the family's token says.
func childComesIn(pat *productFamily, robin *Device) {
	w := pat.w
	w.T.Helper()
	Equal(w.T, "what a name is asked for", signInWays(robin.Person.Device("Kitchen"), "robin"),
		[]pb.Way{pb.Way_WAY_PASSWORD, pb.Way_WAY_PASSKEY})
	Equal(w.T, "whether a child is asked for an address", robin.Session.GetNeedsAddress(), false)
	places := robin.Session.GetTenants()
	if len(places) != 1 || places[0].GetTenantId() != pat.ID || len(places[0].GetSteps()) > 0 {
		w.T.Fatalf("a child who signed in must come into the family with no step more, and is shown %v", places)
	}

	claims := robin.Enter(pat.Company).Claims()
	Equal(w.T, "the kind in a child's token", claims.Kind, identity.ClaimChild)
	Equal(w.T, "the address in a child's token", claims.Email, "")
	Equal(w.T, "the family in a child's token", claims.Tenant, pat.ID)
	Equal(w.T, "the role of a child in the family", pat.Admin().Place(robin.Person).GetRole(), identity.RoleMember)
}

// childNotMade tries requests that make no child.
func childNotMade(pat *productFamily) {
	w := pat.w
	w.T.Helper()
	for _, wrong := range []struct {
		change func(*pb.CreateManagedChildAccountRequest)
		code   connect.Code
		reason refusal.Reason
	}{
		{func(r *pb.CreateManagedChildAccountRequest) { r.Username = "robin" }, connect.CodeAlreadyExists, refusal.UsernameTaken},
		{func(r *pb.CreateManagedChildAccountRequest) { r.PasskeyEnrolment = true }, connect.CodeInvalidArgument, refusal.ChildRequestInvalid},
		{func(r *pb.CreateManagedChildAccountRequest) { r.Password = "" }, connect.CodeInvalidArgument, refusal.ChildRequestInvalid},
		{func(r *pb.CreateManagedChildAccountRequest) {
			r.DateOfBirthMs = w.Clock.Now().AddDate(-30, 0, 0).UnixMilli()
		}, connect.CodeFailedPrecondition, refusal.ChildNotMinor},
		{func(r *pb.CreateManagedChildAccountRequest) { r.StepUpPassword = "" }, connect.CodeUnauthenticated, refusal.GuardianStepUpFailed},
	} {
		ask := pat.asks("wren")
		ask.Password = childSecret
		wrong.change(ask)
		Refused(w, pat.Admin().CreateManagedChildAccount, ask, wrong.code, wrong.reason)
	}
	Equal(w.T, "how many children the parent has", len(childrenOf(pat.Founder)), 1)
}

// childrenOf are the children a grown-up looks after.
func childrenOf(d *Device) []*pb.User {
	d.w.T.Helper()
	return Do(d.w, d.ListManagedChildren, &pb.ListManagedChildrenRequest{}).GetChildren()
}

// childByTicket makes a younger child, who has a passkey on a tablet and no password. The parent's app gets a ticket
// for it, which serves for a quarter of an hour in place of a session.
func childByTicket(pat *productFamily) {
	w := pat.w
	w.T.Helper()
	ask := pat.asks("kit")
	ask.PasskeyEnrolment = true
	made := Do(w, pat.Admin().CreateManagedChildAccount, ask)
	again := Do(w, pat.Admin().CreateManagedChildAccount, ask)
	Equal(w.T, "the child the same request answers with", again.GetChild().GetId(), made.GetChild().GetId())
	for _, ticket := range []string{made.GetEnrolmentToken(), again.GetEnrolmentToken()} {
		w.secret("the ticket for a child's passkey", ticket)
	}

	kit := pat.product.Person("kit")
	kit.ID = made.GetChild().GetId()
	tablet := kit.Device("Tablet")
	asked := &pb.BeginPasskeyRegistrationRequest{DeviceName: tablet.Name, EnrolmentToken: again.GetEnrolmentToken()}
	begun := Do(w, tablet.BeginPasskeyRegistration, asked)
	passkey, credential := newPasskey(w, begun.GetOptionsJson())
	answer := &pb.CompletePasskeyRegistrationRequest{
		ChallengeId: begun.GetChallengeId(), CredentialJson: credential, DeviceName: tablet.Name, EnrolmentToken: asked.GetEnrolmentToken(),
	}
	opened := Do(w, tablet.CompletePasskeyRegistration, answer)
	tablet.holds(opened.GetAccessToken(), opened.GetRefreshToken())
	tablet.Works()
	tablet.Enter(pat.Company)
	Refused(w, tablet.BeginPasskeyRegistration, asked, connect.CodeInvalidArgument, refusal.PasskeyTicketInvalid)

	// What the tablet answered puts no second passkey anywhere, and the ticket itself ends with its time.
	thief := kit.Device("Another tablet")
	Refused(w, thief.CompletePasskeyRegistration, answer, connect.CodeUnauthenticated, refusal.PasskeyWrong)
	w.Pass(15 * time.Minute)
	Refused(w, thief.BeginPasskeyRegistration, asked, connect.CodeUnauthenticated, refusal.PasskeyTicketInvalid)
	kit.Device("Phone").SignIn(passkey)
	pat.Founder.Renew()
}

// childKeepsTheWays tries what a parent decides for a child. The child may change their own password, and nothing else
// of how they come in.
func childKeepsTheWays(pat *productFamily, robin *Device) {
	w := pat.w
	w.T.Helper()
	robin.SignIn(Password{Name: "robin", Secret: childSecret})
	denied, child := connect.CodePermissionDenied, refusal.CallerIsChild
	Refused(w, robin.AddIdentifier, signInAdding("a proof of nothing"), denied, child)
	Refused(w, robin.RemoveIdentifier, signInRemoving(robin, "robin"), denied, child)
	Refused(w, robin.BeginTotpSetup, &pb.BeginTotpSetupRequest{}, denied, child)
	Refused(w, robin.CreateTenant, &pb.CreateTenantRequest{Name: "Robins", ClientRequestId: "make-robins"}, denied, child)
	Refused(w, robin.DeleteMyAccount, &pb.DeleteMyAccountRequest{}, denied, child)
	Refused(w, robin.Enter(pat.Company).RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: pat.ID, UserId: robin.Person.ID}, denied, child)
	robin.Enter(pat.Company)

	const theirs = "Ten brown bears in a row! 7"
	w.secret("the password a child chose", theirs)
	Do(w, robin.ChangePassword, &pb.ChangePasswordRequest{CurrentPassword: childSecret, NewPassword: theirs})
	robin.SignIn(Password{Name: "robin", Secret: theirs})
}

// childOfSomebodyElse has another grown-up of the family try what only the child's guardian may do, and the child's
// guardian the same for a child of another family.
func childOfSomebodyElse(pat *productFamily, robin *Device) {
	w := pat.w
	w.T.Helper()
	const address, secret = "kim@example.com", "Four doors and a bell! 7"
	kim := pat.product.Person(address)
	laptop := kim.SignUp()
	invited := pat.Admin().Invite(address, func(r *pb.CreateTenantInvitationRequest) { r.Role = identity.RoleAdmin })
	w.Pass(time.Minute)
	laptop.Accept(invited, kim.Code(address))
	laptop.SetPassword(secret)
	childNotTheirs(laptop, robin.Person.ID, secret)
	Equal(w.T, "how many children somebody has who is no guardian", len(childrenOf(laptop)), 0)

	noor := productParent(w, "sam@example.com").child("noor")
	childNotTheirs(pat.Founder, noor.Person.ID, pat.secret)
	noor.Works()
	robin.Works()
}

// childNotTheirs wants every call about a child refused to somebody who does not look after it, and always in the same
// words as for an account that does not exist.
func childNotTheirs(d *Device, childID, secret string) {
	w := d.w
	w.T.Helper()
	no, why := connect.CodePermissionDenied, refusal.NamedChildUnknown
	read := Refused(w, d.GetManagedChildProfile, &pb.GetManagedChildProfileRequest{ChildUserId: childID, StepUpPassword: secret}, no, why)
	for _, refused := range []*Refusal{
		Refused(w, d.GetManagedChildProfile, &pb.GetManagedChildProfileRequest{ChildUserId: "nobody", StepUpPassword: secret}, no, why),
		Refused(w, d.SetManagedChildPassword, &pb.SetManagedChildPasswordRequest{
			ChildUserId: childID, NewPassword: "One that is never set! 7", StepUpPassword: secret,
		}, no, why),
		Refused(w, d.SetManagedChildUsername, &pb.SetManagedChildUsernameRequest{
			ChildUserId: childID, Username: "renamed", StepUpPassword: secret,
		}, no, why),
		Refused(w, d.RevokeManagedChildSessions, &pb.RevokeManagedChildSessionsRequest{ChildUserId: childID, StepUpPassword: secret}, no, why),
		Refused(w, d.DeactivateManagedChildAccount, &pb.DeactivateManagedChildAccountRequest{ChildUserId: childID, StepUpPassword: secret}, no, why),
		Refused(w, d.ReactivateManagedChildAccount, &pb.ReactivateManagedChildAccountRequest{ChildUserId: childID, StepUpPassword: secret}, no, why),
		Refused(w, d.DeleteManagedChildAccount, &pb.DeleteManagedChildAccountRequest{ChildUserId: childID, StepUpPassword: secret}, no, why),
	} {
		if !refused.Alike(read) {
			w.T.Errorf("two refusals about a child of somebody else are told apart: %q and %q", refused.Says, read.Says)
		}
	}
}

// childAtTheRule has the family ask more of children, and then what it asked before. What it asks of members never
// counted for them, or a child with a password would not have come in at all.
func childAtTheRule(pat *productFamily, robin *Device) {
	pat.w.T.Helper()
	ofChildren := func(door *pb.DoorRule) Change {
		return func(r *pb.TenantRule) { r.Children = door }
	}
	pat.Admin().SetRule(ofChildren(&pb.DoorRule{TwoSteps: true}))
	robin.CannotEnter(pat.Company, refusal.EntryMoreProof)
	robin.Works()
	pat.Admin().SetRule(ofChildren(&pb.DoorRule{Ways: []pb.Way{pb.Way_WAY_PASSWORD, pb.Way_WAY_PASSKEY}}))
	robin.Enter(pat.Company)
}

// childTries is how many wrong passwords lock an account for a while, as the host has it.
const childTries = 5

// childGuessedAt has a schoolmate guess a child's password until the account is locked. The right one is refused in the
// same words then, and a password the parent sets opens it again at once.
func childGuessedAt(pat *productFamily, robin *Device) {
	w := pat.w
	w.T.Helper()
	const right, next = "Ten brown bears in a row! 7", "Eight slow snails uphill! 7"
	school := pat.product.Person("robin").Device("At school")
	var wrong *Refusal
	for range childTries {
		wrong = school.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: "robin", Secret: "a guess"})
	}
	locked := school.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, Password{Name: "robin", Secret: right})
	if !locked.Alike(wrong) {
		w.T.Errorf("a locked account is told from a wrong password: %q and %q", locked.Says, wrong.Says)
	}
	Do(w, robin.GetCurrentUser, &pb.GetCurrentUserRequest{}) // The tablet at home stays signed in.

	w.secret("the password a parent set", next)
	Do(w, pat.Founder.SetManagedChildPassword, &pb.SetManagedChildPasswordRequest{
		ChildUserId: robin.Person.ID, NewPassword: next, StepUpPassword: pat.secret,
	})
	robin.Over("password_changed")
	robin.SignIn(Password{Name: "robin", Secret: next})
}

// childLookedAfter is the rest of what a parent does: reads the account, signs the child out, switches the account off
// and on, and closes it.
func childLookedAfter(pat *productFamily, robin *Device) {
	w := pat.w
	w.T.Helper()
	parent, id := pat.Founder, robin.Person.ID
	key, _ := newestKey[Password](robin.Person)
	profile := Do(w, parent.GetManagedChildProfile, &pb.GetManagedChildProfileRequest{ChildUserId: id, StepUpPassword: pat.secret}).GetChild()
	Equal(w.T, "whose profile the parent reads", []string{profile.GetId(), profile.GetUsername()}, []string{id, "robin"})
	Equal(w.T, "whether the profile says that it is a child's", profile.GetIsMinor(), true)
	Refused(w, parent.GetManagedChildProfile, &pb.GetManagedChildProfileRequest{ChildUserId: id, StepUpPassword: "not the parent's"},
		connect.CodeUnauthenticated, refusal.GuardianStepUpFailed)

	Do(w, parent.RevokeManagedChildSessions, &pb.RevokeManagedChildSessionsRequest{ChildUserId: id, StepUpPassword: pat.secret})
	robin.Over("signed_out_everywhere")
	robin.SignIn(key)

	Do(w, parent.DeactivateManagedChildAccount, &pb.DeactivateManagedChildAccountRequest{
		ChildUserId: id, Reason: "The tablet is lost.", StepUpPassword: pat.secret,
	})
	robin.Over("account_suspended")
	robin.CannotSignIn(connect.CodePermissionDenied, refusal.AccountNotActive, key)
	Do(w, parent.ReactivateManagedChildAccount, &pb.ReactivateManagedChildAccountRequest{ChildUserId: id, StepUpPassword: pat.secret})
	robin.SignIn(key)
	robin.Enter(pat.Company)

	Do(w, parent.DeleteManagedChildAccount, &pb.DeleteManagedChildAccountRequest{ChildUserId: id, StepUpPassword: pat.secret})
	signInNothingLeft(robin)
	robin.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, key)
	if left := pat.Admin().Place(robin.Person); left != nil {
		w.T.Errorf("a child whose account is closed is still in the family: %v", left)
	}
}
