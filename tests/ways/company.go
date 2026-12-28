//go:build e2e || load

package ways

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/pkg/jwt"
)

// Company is one company, school or family of a product.
type Company struct {
	w       *World
	product *Product
	ID      string
	Name    string
	// Domains are the ones it verified, the main one first.
	Domains []string
	// Founder is the device of whoever made it, who owns it.
	Founder *Device
	// AtWork is the founder's account at the company's own sign-in, which says that it asked for two steps. It is set once
	// the door asks the founder for that sign-in: from then on a change asks for it too, and a passkey does not count.
	AtWork *Account

	// mu guards what follows.
	mu sync.Mutex
	// knew are the addresses the company was shown of each account, by its id. Its audit list keeps the one of the time
	// when something happened, and a place may hang on another since.
	knew map[string][]string
}

// learns takes note of an address the company is shown of an account, if it is shown one.
func (c *Company) learns(userID, address string) {
	if address == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.knew == nil {
		c.knew = map[string][]string{}
	}
	c.knew[userID] = append(c.knew[userID], address)
}

// learnt are the addresses the company was shown of an account so far.
func (c *Company) learnt(userID string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.knew[userID])
}

// Visit is a device at one company's door: the contract's client with that company's token.
type Visit struct {
	w *World
	Client
	Device  *Device
	Company *Company
	Access  string
}

// Company is a company somebody made for themselves, with the domains it verified. The founder has a passkey, as every
// change to a company's rule asks for a strong and recent proof.
//
// Whoever has an address on one of the domains may join by it. An address counts at the company's door only where it
// was proved after the domain was verified, so a founder whose first name is on one of them proves it once more. The
// clock goes on by a second for each domain, and by a minute where the founder needs another code.
func (w *World) Company(name string, founder *Person, domains ...string) *Company {
	w.T.Helper()
	d := founder.founds()
	address := d.Has(founder.Names[0])
	if address == nil {
		w.T.Fatalf("a company is made with an address, and the account of its founder has no %s", founder.Names[0])
	}
	made, refused := Try(w, d.CreateTenant, &pb.CreateTenantRequest{
		Name: name, IdentifierId: address.GetId(), ClientRequestId: randomHex(16),
	})
	if refused != nil && refused.Reason == refusal.TenantNotMadeHere {
		w.T.Fatalf("the people of %s may not make a company: have %s made by the product's staff", founder.product.Name, name)
	}
	if refused != nil {
		w.T.Fatalf("%s could not make %s: %v, %s (%s)", founder.Names[0], name, refused.Code, refused.Says, refused.Reason)
	}
	w.gaveOut(made.GetAccessToken())
	if made.GetTenantId() == "" {
		w.T.Fatalf("%s was made and has no id", name)
	}
	Equal(w.T, "the name of a new company", made.GetName(), name)
	c := &Company{w: w, product: founder.product, ID: made.GetTenantId(), Name: name, Founder: d}
	if len(domains) == 0 {
		return c
	}
	visit := d.Enter(c)
	for _, domain := range domains {
		verified := visit.Verify(domain)
		Do(w, visit.SetDomainJoin, &pb.SetDomainJoinRequest{TenantId: c.ID, DomainId: verified.GetId(), AllowJoin: true})
	}
	if onDomain(founder.Names[0], c.Domains) {
		w.Pass(codeEvery)
		d.Renew()
		d.Prove(founder.Code(founder.Names[0]))
		// The address is the company's now and opens the founder's own space no longer. Their passkey does.
		d.Recently()
	}
	return c
}

// codeEvery is how often the service sends a name a new code.
const codeEvery = time.Minute

// founds is a device of the person's that signed in just now and may make a company: they have an account, and a
// passkey.
func (p *Person) founds() *Device {
	p.w.T.Helper()
	var d *Device
	if p.ID == "" {
		d = p.SignUp()
	} else {
		d = p.Device("Office")
		d.SignIn(p.signsInWith()...)
	}
	if _, has := newestKey[*Passkey](p); !has {
		d.MakePasskey(d.Name)
	}
	return d
}

// signsInWith are the keys somebody with an account signs in with on another device: their passkey, else their password
// or a code to the name they use first, and then their authenticator where they have one.
func (p *Person) signsInWith() []Key {
	p.w.T.Helper()
	if passkey, has := newestKey[*Passkey](p); has {
		return []Key{passkey}
	}
	var keys []Key
	if password, has := newestKey[Password](p); has {
		keys = append(keys, password)
	} else {
		p.w.Pass(codeEvery)
		keys = append(keys, p.Code(p.Names[0]))
	}
	if app, has := newestKey[*Authenticator](p); has {
		keys = append(keys, app)
	}
	return keys
}

// gaveOut registers a company's token that came with an answer. Many answers have none, as the company's rule asks for
// more first.
func (w *World) gaveOut(token string) {
	if token != "" {
		w.secret("a company's token", token)
	}
}

// onDomain says whether an address is on one of the domains.
func onDomain(address string, domains []string) bool {
	_, domain, isAddress := strings.Cut(address, "@")
	return isAddress && slices.ContainsFunc(domains, func(one string) bool { return strings.EqualFold(one, domain) })
}

// Admin is the founder at the company's door, with a proof new enough for any change.
func (c *Company) Admin() *Visit {
	c.w.T.Helper()
	c.Founder.Recently()
	if c.AtWork != nil && !c.Founder.provedWithin(recentLeast, pb.Way_WAY_COMPANY) {
		c.AtWork.Strong = true
		c.Founder.Prove(c.AtWork)
	}
	return c.Founder.Enter(c)
}

// The words of the contract for how a domain is verified, and for one that is.
const (
	byRecord       = "dns_txt"
	domainVerified = "verified"
)

// Verify gives the company one more domain, as its admin does with whoever runs its DNS. Nobody can join by it yet:
// SetDomainJoin allows that. A second passes, as an address that is proved at the very moment its domain is verified
// does not count at the company's door.
func (v *Visit) Verify(domain string) *pb.Domain {
	v.w.T.Helper()
	asked := Do(v.w, v.CreateDomain, &pb.CreateDomainRequest{
		TenantId: v.Company.ID, Domain: domain, VerificationMethod: byRecord,
	})
	if asked.GetDnsTxtName() == "" || asked.GetDnsTxtValue() == "" {
		v.w.T.Fatalf("%s was added to %s, and no record is asked for", domain, v.Company.Name)
	}
	v.w.DNS.Publish(asked.GetDnsTxtName(), asked.GetDnsTxtValue())
	verified := Do(v.w, v.VerifyDomain, &pb.VerifyDomainRequest{
		TenantId: v.Company.ID, DomainId: asked.GetDomain().GetId(),
	}).GetDomain()
	if verified.GetStatus() != domainVerified {
		v.w.T.Fatalf("%s has the record that %s was asked for, and is %q", domain, v.Company.Name, verified.GetStatus())
	}
	v.Company.Domains = append(v.Company.Domains, verified.GetDomain())
	v.w.Pass(time.Second)
	return verified
}

// Enter opens a company with this session, and returns the visit. The token of the visit is held against the list of
// companies the person sees, and against how long the product lets one last.
func (d *Device) Enter(c *Company) *Visit {
	d.w.T.Helper()
	opened, refused := Try(d.w, d.RefreshToken, d.entering(c))
	if refused != nil {
		d.w.T.Fatalf("%q cannot enter %s: %v, %s (%s). What it asks for: %s", d.Name, c.Name,
			refused.Code, refused.Says, refused.Reason, inWords(saidAtTheDoor(refused).GetSteps()))
	}
	switch {
	case opened.GetAccessToken() == "":
		d.w.T.Fatalf("%q entered %s and got no token", d.Name, c.Name)
	case opened.GetRefreshToken() == d.Refresh:
		d.w.T.Fatalf("%q entered %s and kept its refresh token", d.Name, c.Name)
	}
	d.w.gaveOut(opened.GetAccessToken())
	d.holds(d.Access, opened.GetRefreshToken())
	v := d.visit(c, opened.GetAccessToken())
	v.isWhatTheListSays()
	return v
}

// entering is what the app sends to open a company. It knows every reason a door may give.
func (d *Device) entering(c *Company) *pb.RefreshTokenRequest {
	return &pb.RefreshTokenRequest{RefreshToken: d.Refresh, TenantId: c.ID, NewerReasons: true}
}

// saidAtTheDoor is what the refusal at a company's door says for the app to read, or nil where it says nothing.
func saidAtTheDoor(refused *Refusal) *pb.TenantSelectionRefusedDetails {
	said, _ := refused.Detail.(*pb.TenantSelectionRefusedDetails)
	return said
}

// visit is the device at a company's door with a token for it.
func (d *Device) visit(c *Company, access string) *Visit {
	v := &Visit{w: d.w, Device: d, Company: c, Access: access}
	v.Client = identityv1connect.NewIdentityServiceClient(
		&http.Client{Transport: d.w.transport(d)}, "https://"+d.Person.product.Host, connect.WithInterceptors(v.bearer()),
	)
	return v
}

// bearer sends the visit's token with every call, as it is when the call is made. A visit without one sends none.
func (v *Visit) bearer() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, r connect.AnyRequest) (connect.AnyResponse, error) {
			if v.Access != "" {
				r.Header().Set("Authorization", "Bearer "+v.Access)
			}
			return next(ctx, r)
		}
	}
}

// isWhatTheListSays checks a new token: it is this person's and for this company, it has the role and the address that
// the person's own list has for it, and it lasts no longer than the product allows.
func (v *Visit) isWhatTheListSays() {
	v.w.T.Helper()
	claims := v.Claims()
	listed := v.listed()
	if wrong := unlikeTheList(claims, listed, v.Company.ID); wrong != "" {
		v.w.T.Fatalf("the token that %q got for %s is wrong: %s", v.Device.Name, v.Company.Name, wrong)
	}
	v.Company.learns(v.Device.Person.ID, claims.Email)

	product, usual := v.Company.product, settings.DefaultWays()
	if !strings.EqualFold(claims.Email, listed.GetThrough()) { // Rare, so the settings are read only then.
		inTokens := settingOf(product, "ways.address_in_tokens", usual.AddressInTokens)
		onList := settingOf(product, "ways.addresses_listed", usual.AddressesListed)
		if !mayDiffer(claims.Email, listed.GetThrough(), inTokens, onList) {
			v.w.T.Errorf("the token that %q got for %s has the address %q, and the list says %q",
				v.Device.Name, v.Company.Name, claims.Email, listed.GetThrough())
		}
	}

	said, err := readClaims(v.Access)
	if err != nil {
		v.w.T.Fatalf("reading the token that %q got for %s: %v", v.Device.Name, v.Company.Name, err)
	}
	if said.User != v.Device.Person.ID {
		v.w.T.Errorf("the token that %q got for %s is the account %s's, and %s signed in",
			v.Device.Name, v.Company.Name, said.User, v.Device.Person.ID)
	}
	path, seconds := "ways.times.tenant_token_seconds", usual.Times.TenantTokenSeconds
	if said.Managed {
		path, seconds = "ways.times.tenant_account_token_seconds", usual.Times.TenantAccountTokenSeconds
	}
	if lasts, most := said.Until-said.From, settingOf(product, path, seconds); lasts <= 0 || lasts > most {
		v.w.T.Errorf("the token that %q got for %s lasts %d seconds, and may last %d",
			v.Device.Name, v.Company.Name, lasts, most)
	}
}

// listed is what the person's own list says of the visit's company, or nil where it is not there.
func (v *Visit) listed() *pb.UserTenant {
	v.w.T.Helper()
	tenants := Do(v.w, v.ListMyTenants, &pb.ListMyTenantsRequest{}).GetTenants()
	at := slices.IndexFunc(tenants, func(one *pb.UserTenant) bool { return one.GetTenantId() == v.Company.ID })
	if at < 0 {
		return nil
	}
	return tenants[at]
}

// unlikeTheList says what is wrong with a company's token, beside the entry of that company on the person's own list. It
// is empty where the two say the same.
func unlikeTheList(claims identity.Claims, listed *pb.UserTenant, tenantID string) string {
	switch {
	case claims.Tenant != tenantID:
		return "it is for the company " + strconv.Quote(claims.Tenant)
	case claims.Purpose != "":
		return "it is good only for " + claims.Purpose
	case claims.BreakGlass:
		return "it came past the company's rule, which nobody asked for"
	case listed == nil:
		return "the person's list does not have the company"
	case listed.GetPaused(), listed.GetSuspended(), len(listed.GetSteps()) > 0:
		return "the person's list says the company is closed: " + inWords(listed)
	case claims.TenantRole != listed.GetRole():
		return "it says " + strconv.Quote(claims.TenantRole) + ", and the person's list says " + strconv.Quote(listed.GetRole())
	default:
		return ""
	}
}

// mayDiffer says whether a token may have one address and the person's list another. Only an empty one may differ: a
// product may keep addresses out of its tokens or off its lists, and a number or a username is no address.
func mayDiffer(inToken, onList string, tokensHaveIt, listsHaveIt bool) bool {
	switch {
	case strings.EqualFold(inToken, onList):
		return true
	case inToken == "":
		return !tokensHaveIt || !strings.Contains(onList, "@")
	default:
		return onList == "" && !listsHaveIt
	}
}

// settingOf reads one value of a product's settings, which is usual where nobody ever set it.
func settingOf[Value any](p *Product, path string, usual Value) Value {
	p.w.T.Helper()
	value := usual
	if err := json.Unmarshal(p.Setting(path), &value); err != nil {
		p.w.T.Fatalf("reading %s of %s: %v", path, p.Name, err)
	}
	return value
}

// tokenSaid is what a token says that no service of a product has a use for: whose it is, from when until when it is
// good, in seconds, and whether a company made the account.
type tokenSaid struct {
	User    string `json:"sub"`
	From    int64  `json:"iat"`
	Until   int64  `json:"exp"`
	Managed bool   `json:"managed"`
}

// readClaims reads the middle part of a token. Its signature was checked before. No error quotes the token.
func readClaims(token string) (tokenSaid, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return tokenSaid{}, errors.New("a token has three parts, and this has " + strconv.Itoa(len(parts)))
	}
	claims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return tokenSaid{}, errors.New("the claims of the token are not in base64")
	}
	var said tokenSaid
	if err := json.Unmarshal(claims, &said); err != nil {
		return tokenSaid{}, errors.New("the claims of the token are no JSON, or of another type")
	}
	return said, nil
}

// doorSays is what a company's door says for the app to read, by why it stays closed.
var doorSays = map[refusal.Reason]pb.TenantSelectionRefusal{
	refusal.TenantNotMember:  pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER,
	refusal.EntryMoreProof:   pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED,
	refusal.EntryAddressGone: pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ADDRESS_GONE,
	refusal.EntryEnded:       pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ENDED,
	refusal.EntryNetwork:     pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NETWORK,
}

// CannotEnter tries to open a company and must be refused, with what is missing in the refusal. The session stays
// open, and the person's own list says the same of the company as its door. reason is one of doorSays.
func (d *Device) CannotEnter(c *Company, reason refusal.Reason) *Refusal {
	d.w.T.Helper()
	word, known := doorSays[reason]
	if !known {
		d.w.T.Fatalf("no company's door is closed for %q", reason)
	}
	code := connect.CodePermissionDenied
	if reason == refusal.EntryMoreProof {
		code = connect.CodeFailedPrecondition
	}
	refused := Refused(d.w, d.RefreshToken, d.entering(c), code, reason)
	said := saidAtTheDoor(refused)
	if said.GetReason() != word {
		d.w.T.Errorf("the door of %s tells the app %v, and must tell it %v", c.Name, said.GetReason(), word)
	}

	d.Renew() // A refresh token that was used up would end the session here.
	onlyCompanies := d.Person.product.Reads(d.Access).Purpose == jwt.PurposePickTenant
	if wrong := closedOtherwise(reason, said.GetSteps(), d.Opens()[c.ID], onlyCompanies); wrong != "" {
		d.w.T.Errorf("%s is closed for %q, and not on the list of whoever holds %q: %s", c.Name, reason, d.Name, wrong)
	}
	if !onlyCompanies {
		d.Works()
	}
	if len(said.GetSteps()) > 0 {
		refused.Detail = &pb.MoreProofNeededDetails{Steps: said.GetSteps()} // Where every other call has its steps.
	}
	return refused
}

// closedOtherwise says how the entry of a company on a person's list differs from why its door stayed closed, with the
// steps the door asked for. It is empty where the two say the same. A company the person has no place in is not on the
// list, and a session that opens only companies may not learn of the others.
func closedOtherwise(reason refusal.Reason, asked []*pb.ProofStep, listed *pb.UserTenant, onlyCompanies bool) string {
	if listed == nil {
		if reason == refusal.TenantNotMember || onlyCompanies {
			return ""
		}
		return "it is not there"
	}
	same := false
	switch reason {
	case refusal.TenantNotMember:
		same = listed.GetSuspended()
	case refusal.EntryEnded:
		same = listed.GetPaused() && listed.GetPausedReason() == identity.PausedEnded
	case refusal.EntryAddressGone:
		same = listed.GetPaused() && listed.GetPausedReason() != "" && listed.GetPausedReason() != identity.PausedEnded
	case refusal.EntryNetwork:
		same = nothingWouldDo(listed.GetSteps())
	case refusal.EntryMoreProof:
		if len(asked) == 0 {
			same = nothingWouldDo(listed.GetSteps())
		} else {
			same = equal(listed.GetSteps(), asked)
		}
	}
	if same {
		return ""
	}
	return inWords(listed)
}

// nothingWouldDo says whether one of the steps can be proved in no way at all, which is how a list says that the
// company stays closed whatever the person proves.
func nothingWouldDo(steps []*pb.ProofStep) bool {
	return slices.ContainsFunc(steps, func(step *pb.ProofStep) bool { return len(step.GetAnyOf()) == 0 })
}

// Join becomes a member by an address on a domain the company lets people join by. The app asks twice, as one does
// whose first answer was lost, and both answers are the same place.
func (d *Device) Join(c *Company) *pb.TenantMembership {
	d.w.T.Helper()
	offered := Do(d.w, d.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}).GetTenants()
	if !slices.ContainsFunc(offered, func(one *pb.JoinableTenant) bool { return one.GetTenantId() == c.ID }) {
		d.w.T.Fatalf("%s is not offered to somebody who reads %v", c.Name, d.Person.Names)
	}
	joining := &pb.JoinTenantByDomainRequest{TenantId: c.ID}
	joined := Do(d.w, d.JoinTenantByDomain, joining).GetMembership()
	if joined.GetTenantId() != c.ID {
		d.w.T.Fatalf("somebody joined %s, and their place is in %q", c.Name, joined.GetTenantId())
	}
	d.sits(joined)
	Equal(d.w.T, "the place of somebody who joins twice", Do(d.w, d.JoinTenantByDomain, joining).GetMembership(), joined)
	return joined
}

// sits checks that a place is this person's, and open.
func (d *Device) sits(place *pb.TenantMembership) {
	d.w.T.Helper()
	if place.GetId() == "" || place.GetUserId() != d.Person.ID || place.GetStatus() != identity.PlaceActive {
		d.w.T.Fatalf("the account %s took a place, and it is this one: %s", d.Person.ID, inWords(place))
	}
}

// Claims reads the visit's token as a service of the product does.
func (v *Visit) Claims() identity.Claims {
	v.w.T.Helper()
	return v.Company.product.Reads(v.Access)
}

// Change changes one thing in a company's rule.
type Change func(*pb.TenantRule)

// Members changes what the company asks of its members, and Guests what it asks of its guests.
func Members(changes ...func(*pb.DoorRule)) Change {
	return func(r *pb.TenantRule) {
		for _, c := range changes {
			c(r.Members)
		}
	}
}

// Guests changes what the company asks of its guests.
func Guests(changes ...func(*pb.DoorRule)) Change {
	return func(r *pb.TenantRule) {
		for _, c := range changes {
			c(r.Guests)
		}
	}
}

// Ways are the ways a door takes, any one of them.
func Ways(ways ...pb.Way) func(*pb.DoorRule) {
	return func(d *pb.DoorRule) { d.Ways = ways }
}

// TwoSteps makes a door ask for a second step.
func TwoSteps(d *pb.DoorRule) { d.TwoSteps = true }

// From are the networks a door opens to.
func From(networks ...string) func(*pb.DoorRule) {
	return func(d *pb.DoorRule) { d.Networks = networks }
}

// AskedAgainAfter is how old a sign-in may be at a door.
func AskedAgainAfter(d Span) func(*pb.DoorRule) {
	return func(r *pb.DoorRule) { r.AgainAfterSeconds = int64(d.Seconds()) }
}

// rule reads the company's rule, with the version it has now.
func (v *Visit) rule() *pb.TenantRule {
	v.w.T.Helper()
	rule := Do(v.w, v.GetTenantRule, &pb.GetTenantRuleRequest{TenantId: v.Company.ID}).GetRule()
	if rule.GetMembers() == nil || rule.GetGuests() == nil {
		v.w.T.Fatalf("the rule of %s was read, and has no door for its members or none for its guests: %s", v.Company.Name, inWords(rule))
	}
	return rule
}

// changing is what the app sends to change a rule that was read. The owners who may come in past it have a field of
// their own, which is sent only where a change is about them: an admin who is no owner may not send it.
func (v *Visit) changing(before *pb.TenantRule, changes []Change) *pb.SetTenantRuleRequest {
	next := proto.CloneOf(before)
	for _, change := range changes {
		change(next)
	}
	r := &pb.SetTenantRuleRequest{TenantId: v.Company.ID, Rule: next, ExpectedVersion: before.GetVersion()}
	if !slices.Equal(next.GetBreakGlassUserIds(), before.GetBreakGlassUserIds()) {
		r.BreakGlassUserIds, r.SetBreakGlassUserIds = next.GetBreakGlassUserIds(), true
	}
	return r
}

// SetRule saves a change to the company's rule. What nobody mentions stays as it was. The answer counts whom the rule
// leaves without a way in.
func (v *Visit) SetRule(changes ...Change) *pb.SetTenantRuleResponse {
	v.w.T.Helper()
	sent := v.changing(v.rule(), changes)
	answer := Do(v.w, v.SetTenantRule, sent)
	if !answer.GetSaved() {
		v.w.T.Fatalf("a change to the rule of %s was answered, and not saved: %s", v.Company.Name, inWords(answer))
	}
	Equal(v.w.T, "the rule of "+v.Company.Name+" after a change", asSaved(v.rule()), asSaved(sent.GetRule()))
	return answer
}

// TryRule asks what a change would do, without doing it.
func (v *Visit) TryRule(changes ...Change) *pb.SetTenantRuleResponse {
	v.w.T.Helper()
	before := v.rule()
	trying := v.changing(before, changes)
	trying.TryOnly = true
	answer := Do(v.w, v.SetTenantRule, trying)
	if answer.GetSaved() {
		v.w.T.Fatalf("a change to the rule of %s was only tried, and was saved", v.Company.Name)
	}
	Equal(v.w.T, "the rule of "+v.Company.Name+" after a change that was only tried", v.rule(), before)
	return answer
}

// ruleRefusedWith is the code a change to a rule is refused with, by the reason.
var ruleRefusedWith = map[refusal.Reason]connect.Code{
	refusal.RuleInvalid:            connect.CodeInvalidArgument,
	refusal.RuleFieldFixed:         connect.CodePermissionDenied,
	refusal.CallerTenantRole:       connect.CodePermissionDenied,
	refusal.CallerTenantDuty:       connect.CodePermissionDenied,
	refusal.CallerOtherTenant:      connect.CodePermissionDenied,
	refusal.RuleStale:              connect.CodeAborted,
	refusal.TenantChangedMeanwhile: connect.CodeAborted,
	refusal.RuleTriedTooOften:      connect.CodeResourceExhausted,
	refusal.RuleNeedsConnection:    connect.CodeFailedPrecondition,
	refusal.RuleNeedsBreakGlass:    connect.CodeFailedPrecondition,
	refusal.RuleBreakGlassNotOwner: connect.CodeFailedPrecondition,
	refusal.RuleNoOwnerLeft:        connect.CodeFailedPrecondition,
	refusal.RuleCallerShutOut:      connect.CodeFailedPrecondition,
	refusal.MoreProofNeeded:        connect.CodeFailedPrecondition,
}

// CannotSetRule tries a change that must be refused. The rule must be as it was.
func (v *Visit) CannotSetRule(reason refusal.Reason, changes ...Change) *Refusal {
	v.w.T.Helper()
	code, known := ruleRefusedWith[reason]
	if !known {
		v.w.T.Fatalf("no change to a rule is refused for %q", reason)
	}
	before := v.rule()
	refused := Refused(v.w, v.SetTenantRule, v.changing(before, changes), code, reason)
	Equal(v.w.T, "the rule of "+v.Company.Name+" after a change that was refused", v.rule(), before)
	return refused
}

// asSaved is a rule as the service keeps it, so the one that was sent can be compared with the one that is read. Where
// a field was left out it has its usual value. How a network is written, and the order of a list, are no difference.
// The version, and who saved it when, are left out.
func asSaved(rule *pb.TenantRule) *pb.TenantRule {
	r := proto.CloneOf(rule)
	r.Version, r.UpdatedAt, r.UpdatedBy = 0, nil, ""
	r.Members, r.Guests = doorAsSaved(cmp.Or(r.GetMembers(), &pb.DoorRule{})), doorAsSaved(cmp.Or(r.GetGuests(), &pb.DoorRule{}))
	r.Ours, r.Children = doorAsSaved(r.GetOurs()), doorAsSaved(r.GetChildren())
	r.GuestsElsewhere = cmp.Or(r.GetGuestsElsewhere(), pb.GuestsElsewhere_GUESTS_ELSEWHERE_ANYWHERE)
	r.GuestsElsewhereTenantIds = listAsSaved(r.GetGuestsElsewhereTenantIds(), strings.TrimSpace)
	if r.GetGuestsElsewhere() != pb.GuestsElsewhere_GUESTS_ELSEWHERE_NAMED {
		r.GuestsElsewhereTenantIds = nil // Only a rule that names them has a use for them.
	}
	r.AddressWays = waysAsSaved(r.GetAddressWays())
	r.AddressProviders = listAsSaved(r.GetAddressProviders(), nameAsSaved)
	if !slices.Contains(r.GetAddressWays(), pb.Way_WAY_PROVIDER) {
		r.AddressProviders = nil
	}
	r.BreakGlassUserIds = listAsSaved(r.GetBreakGlassUserIds(), strings.TrimSpace)
	r.NonHuman = cmp.Or(r.GetNonHuman(), &pb.NonHumanRule{})
	r.NonHuman.MayAdd = cmp.Or(r.GetNonHuman().GetMayAdd(), pb.NonHumanAdd_NON_HUMAN_ADD_OWNERS_AND_ADMINS)
	r.NonHuman.Networks = listAsSaved(r.GetNonHuman().GetNetworks(), networkAsSaved)
	return r
}

// doorAsSaved is asSaved for one door, or nil for one the rule does not have. It changes the door it is given.
func doorAsSaved(d *pb.DoorRule) *pb.DoorRule {
	if d == nil {
		return nil
	}
	d.Ways = waysAsSaved(d.GetWays())
	d.Providers = listAsSaved(d.GetProviders(), nameAsSaved)
	d.Address = cmp.Or(d.GetAddress(), pb.AddressRule_ADDRESS_RULE_ANY)
	d.PhoneCallingCodes = listAsSaved(d.GetPhoneCallingCodes(), func(calling string) string {
		return strings.TrimPrefix(strings.ReplaceAll(calling, " ", ""), "+")
	})
	d.Networks = listAsSaved(d.GetNetworks(), networkAsSaved)
	d.TakesStepsOfTenantIds = listAsSaved(d.GetTakesStepsOfTenantIds(), strings.TrimSpace)
	return d
}

// listAsSaved is a list with each member as write has it, in order, with none blank and none twice. An empty one is nil.
func listAsSaved(list []string, write func(string) string) []string {
	var saved []string
	for _, member := range list {
		if text := write(member); text != "" {
			saved = append(saved, text)
		}
	}
	slices.Sort(saved)
	return slices.Compact(saved)
}

// waysAsSaved is listAsSaved for ways.
func waysAsSaved(ways []pb.Way) []pb.Way {
	if len(ways) == 0 {
		return nil
	}
	return slices.Compact(slices.Sorted(slices.Values(ways)))
}

// nameAsSaved is the name of a provider as the service writes it.
func nameAsSaved(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// networkAsSaved writes one address as the network that holds nothing else, and a network without the bits that do not
// count. What is no network stays as it is.
func networkAsSaved(network string) string {
	network = strings.TrimSpace(network)
	if address, err := netip.ParseAddr(network); err == nil {
		return netip.PrefixFrom(address, address.BitLen()).String()
	}
	prefix, err := netip.ParsePrefix(network)
	if err != nil {
		return network
	}
	return prefix.Masked().String()
}

// Invitation is one a company sent, as the person who got the mail has it.
type Invitation struct {
	ID string
	// Letter is the mail, and Token what its link carries.
	Letter Letter
	Token  string
	// by is the company it is from.
	by *Company
}

// Inviting changes an invitation, such as its role or when the place it offers ends.
type Inviting func(*pb.CreateTenantInvitationRequest)

// invitationLetter is the kind of the mail that invites somebody.
const invitationLetter = "invitation"

// Invite invites an address as a member, or as the changes say, and returns the mail that came. Whoever invites is not
// given what the link carries: only the mailbox is. That no table has it either is found at the end of the journey.
func (v *Visit) Invite(address string, inviting ...Inviting) *Invitation {
	v.w.T.Helper()
	r := &pb.CreateTenantInvitationRequest{TenantId: v.Company.ID, Email: address, ClientRequestId: randomHex(16)}
	for _, change := range inviting {
		change(r)
	}
	before := len(v.w.Post.To(r.GetEmail()))
	made := Do(v.w, v.CreateTenantInvitation, r)
	came := v.w.Post.To(r.GetEmail())[before:]
	if len(came) != 1 {
		v.w.T.Fatalf("%s invited %s, and %d letters came, where one must", v.Company.Name, r.GetEmail(), len(came))
	}
	letter := came[0]
	if letter.Kind != invitationLetter {
		v.w.T.Fatalf("%s invited %s, and a letter of the kind %q came", v.Company.Name, r.GetEmail(), letter.Kind)
	}
	link, err := url.Parse(letter.Link(v.w))
	if err != nil {
		v.w.T.Fatal("the link of an invitation is no address") // Its error would print the link.
	}
	token := link.Query().Get("token")
	if token == "" {
		v.w.T.Fatalf("the link of an invitation from %s carries no token", v.Company.Name)
	}
	v.w.secret("the link of an invitation", token)
	if made.GetRawToken() != "" || strings.Contains(inWords(made), token) {
		v.w.T.Errorf("whoever invited %s to %s was answered with the token of the link", r.GetEmail(), v.Company.Name)
	}
	return &Invitation{ID: made.GetInvitation().GetId(), Letter: letter, Token: token, by: v.Company}
}

// Accept takes an invitation up with the address it was sent to, and returns the place. Whoever accepts again gets the
// same one.
func (d *Device) Accept(i *Invitation, key Key) *pb.TenantMembership {
	d.w.T.Helper()
	accepted := Do(d.w, d.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: i.Token, ProofId: d.Shown(key)})
	d.w.gaveOut(accepted.GetAccessToken())
	d.sits(accepted.GetMembership())
	if i.by != nil {
		i.by.learns(d.Person.ID, accepted.GetMembership().GetThrough())
	}
	return accepted.GetMembership()
}

// addressesAPage is the most addresses the service gives at once.
const addressesAPage = 100

// Sees returns what the company's admins see of one address: who has it, since when, and what waits. It is nil for one
// that is not on their list. The whole list is read, and nothing on it may be more than the company's to know.
func (v *Visit) Sees(address string) *pb.TenantAddress {
	v.w.T.Helper()
	domains := v.domains()
	var seen *pb.TenantAddress
	for _, entry := range v.addresses() {
		if wrong := notTheirs(entry, domains); wrong != "" {
			v.w.T.Errorf("the admins of %s see too much of %s: %s", v.Company.Name, entry.GetAddress(), wrong)
		}
		if !slices.ContainsFunc(addressesOf(entry), func(one string) bool { return strings.EqualFold(one, address) }) {
			continue
		}
		if seen != nil {
			v.w.T.Fatalf("the admins of %s see %s twice", v.Company.Name, address)
		}
		seen = entry
	}
	return seen
}

// addresses is the list of the company's addresses, read page by page.
func (v *Visit) addresses() []*pb.TenantAddress {
	v.w.T.Helper()
	var all []*pb.TenantAddress
	var cursors []string
	for cursor := ""; ; {
		page := Do(v.w, v.ListTenantAddresses, &pb.ListTenantAddressesRequest{
			TenantId: v.Company.ID, Cursor: cursor, Limit: addressesAPage,
		})
		all = append(all, page.GetAddresses()...)
		cursor = page.GetNextCursor()
		if cursor == "" {
			return all
		}
		if slices.Contains(cursors, cursor) {
			v.w.T.Fatalf("the list of the addresses of %s never ends: a page came twice", v.Company.Name)
		}
		cursors = append(cursors, cursor)
	}
}

// domains are the ones the company has verified by now, whoever did it.
func (v *Visit) domains() []string {
	v.w.T.Helper()
	var verified []string
	for _, one := range Do(v.w, v.ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: v.Company.ID}).GetDomains() {
		if one.GetStatus() == domainVerified {
			verified = append(verified, one.GetDomain())
		}
	}
	return verified
}

// addressesOf are the address of an entry, and the others of the same account on the company's domains.
func addressesOf(entry *pb.TenantAddress) []string {
	return append([]string{entry.GetAddress()}, entry.GetAlso()...)
}

// notTheirs says what an entry on a company's list of addresses tells that is not the company's to know, and is empty
// where there is nothing of the kind. domains are the company's. Somebody who is no member, and whose account the
// company did not make, is no more to it than the address.
func notTheirs(entry *pb.TenantAddress, domains []string) string {
	for _, address := range addressesOf(entry) {
		if !onDomain(address, domains) {
			return address + " is on none of its domains"
		}
	}
	made := entry.GetAccountKind() == pb.AccountKind_ACCOUNT_KIND_MANAGED
	if entry.GetUserId() != "" && !made && !entry.GetIsMember() {
		return "it names the account of somebody who is no member"
	}
	if len(entry.GetAttached()) > 0 && !made {
		return "it has what somebody attached to an account of their own"
	}
	for _, login := range entry.GetAttached() {
		if showsTooMuch(login.GetShown()) {
			return "it shows more of what somebody attached than its owner knows it by"
		}
	}
	return ""
}

// Place returns a member's place as the company's admins see it, or nil for somebody who has none.
func (v *Visit) Place(who *Person) *pb.TenantMembership {
	v.w.T.Helper()
	return v.placeOf(who.ID)
}

// placeOf is the place of an account in the company, or nil.
func (v *Visit) placeOf(userID string) *pb.TenantMembership {
	v.w.T.Helper()
	var found *pb.TenantMembership
	for _, place := range Do(v.w, v.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: v.Company.ID}).GetMembers() {
		if userID == "" || place.GetUserId() != userID {
			continue
		}
		if found != nil {
			v.w.T.Fatalf("the account %s has two places in %s", userID, v.Company.Name)
		}
		found = place
	}
	return found
}

// Audited checks that the company's admins read one thing in their list: what happened, to whom or by whom. It returns
// the newest such line. with checks more of it, and may be nil. Without who, the line may be about anybody.
func (v *Visit) Audited(kind string, who *Person, with func(*pb.TenantAuditEvent)) *pb.TenantAuditEvent {
	v.w.T.Helper()
	asked, of := &pb.ListTenantAuditEventsRequest{TenantId: v.Company.ID, Type: kind}, "anybody"
	if who != nil {
		if who.ID == "" {
			v.w.T.Fatalf("no line is about somebody who reads %v: they have no account", who.Names)
		}
		asked.UserId, of = who.ID, "the account "+who.ID
	}
	lines := Do(v.w, v.ListTenantAuditEvents, asked).GetEvents()
	if len(lines) == 0 {
		v.w.T.Fatalf("the admins of %s read no line %q about %s", v.Company.Name, kind, of)
	}
	line := lines[0]
	Equal(v.w.T, "the type of a line that was asked for", line.GetType(), kind)
	if wrong := unlikely(line, newClock().Now(), v.w.Clock.Now()); wrong != "" {
		v.w.T.Errorf("the line %q about %s in the list of %s is wrong: %s", kind, of, v.Company.Name, wrong)
	}
	if !v.mayName(line) {
		v.w.T.Errorf("the line %q about %s in the list of %s names %s, which the company was never shown",
			kind, of, v.Company.Name, line.GetActorAddress())
	}
	if with != nil {
		with(line)
	}
	return line
}

// FounderBack signs the founder in again, where more time passed than a session nobody uses lasts.
func (c *Company) FounderBack() {
	c.w.T.Helper()
	c.Founder.SignIn(c.Founder.Person.signsInWith()...)
}

const (
	// staffActor is what a company reads instead of who of the product's staff did something.
	staffActor = "staff"
	// byItself is what it reads instead of an account where the service did something by itself.
	byItself = "system"
)

// unlikely says what is wrong with when and where a line of the audit list says that something happened. It is empty
// where nothing is: the time is one of the journey, whoever did it came from some network, of the product's staff it
// says neither who nor where, and what the service did by itself came from nowhere.
func unlikely(line *pb.TenantAuditEvent, began, now time.Time) string {
	if at := line.GetAt().AsTime(); at.Before(began) || at.After(now) {
		return "it happened at " + at.String() + ", which is no time of this journey"
	}
	if line.GetActorAddress() == staffActor {
		if line.GetActorUserId() != "" || line.GetIpAddress() != "" {
			return "it says who of the product's staff did it, or where they were"
		}
		return ""
	}
	if line.GetActorUserId() == byItself {
		if line.GetIpAddress() != "" {
			return "it says where the service was"
		}
		return ""
	}
	if line.GetType() == "program_connected" && line.GetIpAddress() == "" {
		return "" // The program's own server traded the yes, and where that stands says nothing of whoever said it.
	}
	if _, err := netip.ParseAddr(line.GetIpAddress()); line.GetActorUserId() != "" && err != nil {
		return "it names whoever did it, and says no network they came from"
	}
	return ""
}

// mayName says whether a line may name whoever did it by the address it does.
func (v *Visit) mayName(line *pb.TenantAuditEvent) bool {
	v.w.T.Helper()
	address := line.GetActorAddress()
	if address == "" || address == staffActor {
		return true
	}
	place, shown := v.placeOf(line.GetActorUserId()), v.Company.learnt(line.GetActorUserId())
	return companyKnows(address, append(shown, place.GetThrough(), place.GetAskedThrough()), v.domains())
}

// companyKnows says whether an address is a company's to know: it is on one of its domains, or one of those the company
// was shown of the account. Where it was shown none, as a product may hide them, nobody can tell, and it passes.
func companyKnows(address string, shown, domains []string) bool {
	shown = slices.DeleteFunc(shown, func(one string) bool { return one == "" })
	return onDomain(address, domains) || len(shown) == 0 ||
		slices.ContainsFunc(shown, func(one string) bool { return strings.EqualFold(one, address) })
}
