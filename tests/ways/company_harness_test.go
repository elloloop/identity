//go:build e2e || load

package ways

import (
	"context"
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

// companySecret is a password that a product with the usual settings takes.
const companySecret = "Correct-Kettle-9"

// companyFails runs do in a World whose test may fail, and wants it to fail with these words.
func companyFails(t *testing.T, w *World, want string, do func()) {
	t.Helper()
	assert.Contains(t, productFails(t, w, do).told(), want)
}

// companyIn makes one case of a test the one that fails when something goes wrong in the World its cases share.
func companyIn(t *testing.T, w *World) {
	t.Helper()
	theirs := w.T
	w.T = t
	t.Cleanup(func() { w.T = theirs })
}

// companyJoins has somebody join who uses the product by an address of their own, and has one at the company beside it.
func companyJoins(c *Company, name string) *Device {
	c.w.T.Helper()
	atWork := name + "@" + c.Domains[0]
	d := c.w.Person(name+"@example.com", atWork).SignUp()
	d.Add(d.Person.Code(atWork))
	d.Join(c)
	return d
}

// companyPassword gives the founder a password, and first an address of their own: the mail that sets one goes to no
// address that a company controls.
func companyPassword(c *Company, secret string) Key {
	c.w.T.Helper()
	bob := c.Founder.Person
	const own = "bob@example.net"
	bob.Names = append([]string{own}, bob.Names...)
	c.Founder.Add(bob.Code(own))
	return c.Founder.SetPassword(secret)
}

// companyMember is a World with one company and one member, beside the founder.
func companyMember(t *testing.T, options ...Option) (*World, *Company, *Device) {
	t.Helper()
	w := New(t, options...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	return w, acme, companyJoins(acme, "alice")
}

// companyOwns checks that a company has one member, and that they own it by the name they made it with.
func companyOwns(t *testing.T, c *Company, who *Person) {
	t.Helper()
	admin := c.Admin()
	assert.Equal(t, identity.RoleOwner, admin.Claims().TenantRole)
	assert.Len(t, Do(c.w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: c.ID}).GetMembers(), 1)
	place := admin.Place(who)
	require.NotNil(t, place)
	assert.Equal(t, identity.RoleOwner, place.GetRole())
	assert.Equal(t, identity.PlaceActive, place.GetStatus())
	assert.Equal(t, who.Names[0], place.GetThrough())
}

// companyAs invites somebody in a role.
func companyAs(role string) Inviting {
	return func(r *pb.CreateTenantInvitationRequest) { r.Role = role }
}

// companyService stands for the service where a test says what it answers of a company, mostly something wrong. It
// takes every token, and its calls come one after another.
type companyService struct {
	identityv1connect.UnimplementedIdentityServiceHandler
	clock *Clock
	// names are what the account of every session has, and tenants the companies on its list.
	names   []*pb.Identifier
	tenants []*pb.UserTenant
	// made, opened, asked, verified and saved are what each of the calls about a company answers.
	made     *pb.CreateTenantResponse
	opened   *pb.RefreshTokenResponse
	asked    *pb.CreateDomainResponse
	verified *pb.Domain
	saved    *pb.SetTenantRuleResponse
	// joined and rules are answered one after another, and the last of them from then on.
	joined []*pb.TenantMembership
	rules  []*pb.TenantRule
	// pages are the pages of the company's addresses, by the cursor that asks for each.
	pages   map[string]*pb.ListTenantAddressesResponse
	domains []*pb.Domain
	members []*pb.TenantMembership
	lines   []*pb.TenantAuditEvent
	// token and shown are what is answered about the company's directory.
	token string
	shown *pb.Directory
}

// companyStandIn is a World whose service is a stand-in, and the founder of Acme at its door. No letters come in it, so
// its people sign in by passwords.
func companyStandIn(t *testing.T) (*companyService, *Visit) {
	t.Helper()
	w := worldOf(t, 0, nil)
	s := &companyService{clock: w.Clock, domains: []*pb.Domain{{Id: "d-1", Domain: "acme.example", Status: domainVerified}}}
	_, handler := identityv1connect.NewIdentityServiceHandler(s)
	w.nodes = append(w.nodes, worldNode(t, w, handler))
	w.DNS = newDNS()
	w.Product = &Product{w: w, ID: "p-1", Host: "auth.harbour.example", Name: "Harbour"}

	bob := w.Person("bob@example.com")
	bob.ID = "u-1"
	bob.keeps(Password{Name: "bob@example.com", Secret: companySecret})
	laptop := bob.Device("Laptop")
	laptop.holds("access-1", "refresh-1")
	return s, laptop.visit(&Company{w: w, product: w.Product, ID: "t-1", Name: "Acme", Founder: laptop}, "company-access-1")
}

// companyNext takes the next of some answers, and leaves the last one for every call after it.
func companyNext[Answer any](answers *[]Answer) Answer {
	next := (*answers)[0]
	if len(*answers) > 1 {
		*answers = (*answers)[1:]
	}
	return next
}

func (s *companyService) StartProof(context.Context, *connect.Request[pb.StartProofRequest]) (*connect.Response[pb.StartProofResponse], error) {
	return connect.NewResponse(&pb.StartProofResponse{
		ProofId: "proof-1", ExpiresAt: timestamppb.New(s.clock.Now().Add(time.Minute)),
	}), nil
}

func (s *companyService) FinishProof(context.Context, *connect.Request[pb.FinishProofRequest]) (*connect.Response[pb.FinishProofResponse], error) {
	return connect.NewResponse(&pb.FinishProofResponse{ProofId: "proof-1", Result: &pb.FinishProofResponse_SignedIn{
		SignedIn: &pb.SignedIn{User: &pb.User{Id: "u-1"}, AccessToken: "access-2", RefreshToken: "refresh-2"},
	}}), nil
}

func (s *companyService) BeginPasskeyRegistration(context.Context, *connect.Request[pb.BeginPasskeyRegistrationRequest]) (*connect.Response[pb.BeginPasskeyRegistrationResponse], error) {
	return connect.NewResponse(&pb.BeginPasskeyRegistrationResponse{ChallengeId: "challenge-1", OptionsJson: `{"publicKey": {
		"challenge": "MDEyMzQ1Njc4OWFiY2RlZg", "rp": {"id": "harbour.example"}, "user": {"id": "dS0x"},
		"pubKeyCredParams": [{"type": "public-key", "alg": -7}], "authenticatorSelection": {"userVerification": "required"}
	}}`}), nil
}

func (s *companyService) CompletePasskeyRegistration(context.Context, *connect.Request[pb.CompletePasskeyRegistrationRequest]) (*connect.Response[pb.CompletePasskeyRegistrationResponse], error) {
	return connect.NewResponse(&pb.CompletePasskeyRegistrationResponse{}), nil
}

func (s *companyService) ListIdentifiers(context.Context, *connect.Request[pb.ListIdentifiersRequest]) (*connect.Response[pb.ListIdentifiersResponse], error) {
	return connect.NewResponse(&pb.ListIdentifiersResponse{Identifiers: s.names}), nil
}

func (s *companyService) CreateTenant(context.Context, *connect.Request[pb.CreateTenantRequest]) (*connect.Response[pb.CreateTenantResponse], error) {
	return connect.NewResponse(s.made), nil
}

func (s *companyService) RefreshToken(context.Context, *connect.Request[pb.RefreshTokenRequest]) (*connect.Response[pb.RefreshTokenResponse], error) {
	return connect.NewResponse(s.opened), nil
}

func (s *companyService) ListMyTenants(context.Context, *connect.Request[pb.ListMyTenantsRequest]) (*connect.Response[pb.ListMyTenantsResponse], error) {
	return connect.NewResponse(&pb.ListMyTenantsResponse{Tenants: s.tenants}), nil
}

func (s *companyService) CreateDomain(context.Context, *connect.Request[pb.CreateDomainRequest]) (*connect.Response[pb.CreateDomainResponse], error) {
	return connect.NewResponse(s.asked), nil
}

func (s *companyService) VerifyDomain(context.Context, *connect.Request[pb.VerifyDomainRequest]) (*connect.Response[pb.VerifyDomainResponse], error) {
	return connect.NewResponse(&pb.VerifyDomainResponse{Domain: s.verified}), nil
}

func (s *companyService) ListTenantDomains(context.Context, *connect.Request[pb.ListTenantDomainsRequest]) (*connect.Response[pb.ListTenantDomainsResponse], error) {
	return connect.NewResponse(&pb.ListTenantDomainsResponse{Domains: s.domains}), nil
}

func (s *companyService) ListJoinableTenants(context.Context, *connect.Request[pb.ListJoinableTenantsRequest]) (*connect.Response[pb.ListJoinableTenantsResponse], error) {
	return connect.NewResponse(&pb.ListJoinableTenantsResponse{Tenants: []*pb.JoinableTenant{{TenantId: "t-1", Name: "Acme"}}}), nil
}

func (s *companyService) JoinTenantByDomain(context.Context, *connect.Request[pb.JoinTenantByDomainRequest]) (*connect.Response[pb.JoinTenantByDomainResponse], error) {
	return connect.NewResponse(&pb.JoinTenantByDomainResponse{Membership: companyNext(&s.joined)}), nil
}

func (s *companyService) GetTenantRule(context.Context, *connect.Request[pb.GetTenantRuleRequest]) (*connect.Response[pb.GetTenantRuleResponse], error) {
	return connect.NewResponse(&pb.GetTenantRuleResponse{Rule: companyNext(&s.rules)}), nil
}

func (s *companyService) SetTenantRule(context.Context, *connect.Request[pb.SetTenantRuleRequest]) (*connect.Response[pb.SetTenantRuleResponse], error) {
	return connect.NewResponse(s.saved), nil
}

func (s *companyService) ListTenantAddresses(_ context.Context, r *connect.Request[pb.ListTenantAddressesRequest]) (*connect.Response[pb.ListTenantAddressesResponse], error) {
	return connect.NewResponse(s.pages[r.Msg.GetCursor()]), nil
}

func (s *companyService) ListTenantMembers(context.Context, *connect.Request[pb.ListTenantMembersRequest]) (*connect.Response[pb.ListTenantMembersResponse], error) {
	return connect.NewResponse(&pb.ListTenantMembersResponse{Members: s.members}), nil
}

func (s *companyService) ListTenantAuditEvents(context.Context, *connect.Request[pb.ListTenantAuditEventsRequest]) (*connect.Response[pb.ListTenantAuditEventsResponse], error) {
	return connect.NewResponse(&pb.ListTenantAuditEventsResponse{Events: s.lines}), nil
}

func (s *companyService) RotateDirectoryToken(context.Context, *connect.Request[pb.RotateDirectoryTokenRequest]) (*connect.Response[pb.RotateDirectoryTokenResponse], error) {
	return connect.NewResponse(&pb.RotateDirectoryTokenResponse{Token: s.token}), nil
}

func (s *companyService) GetDirectory(context.Context, *connect.Request[pb.GetDirectoryRequest]) (*connect.Response[pb.GetDirectoryResponse], error) {
	return connect.NewResponse(&pb.GetDirectoryResponse{Directory: s.shown}), nil
}

func TestACompanyIsOwnedByItsFounder(t *testing.T) {
	t.Parallel()
	w := New(t)

	t.Run("no domain", func(t *testing.T) {
		companyIn(t, w)
		bob, before := w.Person("bob@example.com"), w.Clock.Now()
		acme := w.Company("Acme", bob)
		assert.Equal(t, before, w.Clock.Now(), "nothing waits for a company without a domain")
		assert.Same(t, bob, acme.Founder.Person)
		assert.Equal(t, "Acme", acme.Name)
		assert.Empty(t, acme.Domains)
		companyOwns(t, acme, bob)
	})
	t.Run("two domains", func(t *testing.T) {
		companyIn(t, w)
		carol := w.Person("carol@example.com")
		beta := w.Company("Beta", carol, "beta.example", "beta-labs.example")
		assert.Equal(t, []string{"beta.example", "beta-labs.example"}, beta.Domains)
		assert.Equal(t, "beta.example", beta.Founder.Opens()[beta.ID].GetDomain(), "the first is the main one")
		companyOwns(t, beta, carol)
		for _, address := range []string{"dora@beta.example", "eve@beta-labs.example"} {
			assert.Equal(t, address, w.Person(address).SignUp().Join(beta).GetThrough())
		}
	})
	t.Run("a founder with an address on the domain", func(t *testing.T) {
		companyIn(t, w)
		frank := w.Person("frank@acme.example")
		labs := w.Company("Acme Labs", frank, "acme.example")
		companyOwns(t, labs, frank)
		assert.Contains(t, labs.learnt(frank.ID), "frank@acme.example")
	})
	for i, c := range []struct {
		has   string
		makes func(d *Device)
	}{
		{"a code alone", func(*Device) {}},
		{"a passkey", func(d *Device) { d.MakePasskey(d.Name) }},
		{"a password", func(d *Device) { d.SetPassword(companySecret) }},
		{"a code and an authenticator", func(d *Device) { d.MakeAuthenticator() }},
		{"a password and an authenticator", func(d *Device) {
			d.SetPassword(companySecret)
			d.MakeAuthenticator()
		}},
	} {
		t.Run("a founder with an account and "+c.has, func(t *testing.T) {
			companyIn(t, w)
			number := strconv.Itoa(i + 1)
			who := w.Person("founder" + number + "@example.com")
			laptop := who.SignUp()
			c.makes(laptop)
			id := who.ID
			made := w.Company("Company "+number, who)
			assert.Equal(t, id, who.ID)
			assert.Equal(t, "Office", made.Founder.Name)
			companyOwns(t, made, who)
			laptop.Works()
		})
	}
	t.Run("a product whose staff make every company", func(t *testing.T) {
		t.Parallel()
		w := New(t, Set("ways.companies", "staff"))
		companyFails(t, w, "the people of Harbour may not make a company: have Acme made by the product's staff", func() {
			w.Company("Acme", w.Person("bob@example.com"))
		})
	})
	for name, c := range map[string]struct {
		address string
		made    *pb.CreateTenantResponse
		want    string
	}{
		"no id":           {"bob@example.com", &pb.CreateTenantResponse{Name: "Acme"}, "Acme was made and has no id"},
		"another name":    {"bob@example.com", &pb.CreateTenantResponse{TenantId: "t-1", Name: "Beta"}, "the name of a new company"},
		"another address": {"bob@beta.example", nil, "and the account of its founder has no bob@example.com"},
	} {
		t.Run("a service that answers "+name, func(t *testing.T) {
			t.Parallel()
			s, visit := companyStandIn(t)
			s.names = []*pb.Identifier{{Id: "i-1", Kind: pb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Value: c.address}}
			s.made = c.made
			companyFails(t, visit.w, c.want, func() { visit.w.Company("Acme", visit.Device.Person) })
		})
	}
}

func TestVerifyTakesARecord(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@example.com"))
	w.Company("Beta", w.Person("carol@example.com"), "beta.example")

	t.Run("a new domain", func(t *testing.T) {
		companyIn(t, w)
		admin, before := acme.Admin(), w.Clock.Now()
		verified := admin.Verify("acme.example")
		assert.Equal(t, "acme.example", verified.GetDomain())
		assert.Equal(t, "verified", verified.GetStatus())
		assert.Equal(t, "dns_txt", verified.GetVerificationMethod())
		assert.False(t, verified.GetAllowJoin())
		assert.Equal(t, []string{"acme.example"}, acme.Domains)
		assert.Equal(t, time.Second, w.Clock.Now().Sub(before))

		alices := w.Person("alice@acme.example").SignUp()
		companyFails(t, w, "Acme is not offered to somebody who reads [alice@acme.example]", func() { alices.Join(acme) })
		Do(w, admin.SetDomainJoin, &pb.SetDomainJoinRequest{TenantId: acme.ID, DomainId: verified.GetId(), AllowJoin: true})
		alices.Join(acme)
	})
	t.Run("a wrong record first", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		asked := Do(w, admin.CreateDomain, &pb.CreateDomainRequest{
			TenantId: acme.ID, Domain: "acme-labs.example", VerificationMethod: byRecord,
		})
		checking := &pb.VerifyDomainRequest{TenantId: acme.ID, DomainId: asked.GetDomain().GetId()}
		w.DNS.Publish(asked.GetDnsTxtName(), "another text")
		Refused(w, admin.VerifyDomain, checking, connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
		assert.NotContains(t, admin.domains(), "acme-labs.example")
		w.DNS.Publish(asked.GetDnsTxtName(), asked.GetDnsTxtValue())
		assert.Equal(t, domainVerified, Do(w, admin.VerifyDomain, checking).GetDomain().GetStatus())
		assert.Contains(t, admin.domains(), "acme-labs.example")
	})
	t.Run("the domain of another company", func(t *testing.T) {
		companyIn(t, w)
		admin, before := acme.Admin(), slices.Clone(acme.Domains)
		companyFails(t, w, "CreateDomainRequest was refused: already_exists", func() { admin.Verify("beta.example") })
		assert.Equal(t, before, acme.Domains)
	})
	t.Run("while nobody answers for the domain", func(t *testing.T) {
		companyIn(t, w)
		admin, before := acme.Admin(), slices.Clone(acme.Domains)
		w.DNS.Down(true)
		defer w.DNS.Down(false)
		companyFails(t, w, "VerifyDomainRequest was refused: permission_denied", func() { admin.Verify("acme-shop.example") })
		assert.Equal(t, before, acme.Domains)
	})
	record := &pb.CreateDomainResponse{
		Domain: &pb.Domain{Id: "d-1"}, DnsTxtName: "_identity.acme.example", DnsTxtValue: "identity-verify=1",
	}
	for name, c := range map[string]struct {
		asked *pb.CreateDomainResponse
		want  string
	}{
		"no record":       {&pb.CreateDomainResponse{Domain: record.GetDomain()}, "acme.example was added to Acme, and no record is asked for"},
		"a name alone":    {&pb.CreateDomainResponse{DnsTxtName: record.GetDnsTxtName()}, "no record is asked for"},
		"a text alone":    {&pb.CreateDomainResponse{DnsTxtValue: record.GetDnsTxtValue()}, "no record is asked for"},
		"still not there": {record, `acme.example has the record that Acme was asked for, and is "pending"`},
	} {
		t.Run("a service that answers "+name, func(t *testing.T) {
			t.Parallel()
			s, visit := companyStandIn(t)
			s.asked, s.verified = c.asked, &pb.Domain{Id: "d-1", Domain: "acme.example", Status: "pending"}
			companyFails(t, visit.w, c.want, func() { visit.Verify("acme.example") })
			assert.Empty(t, visit.Company.Domains)
		})
	}
}

func TestEnterBringsTheCompanysToken(t *testing.T) {
	t.Parallel()
	w, acme, alices := companyMember(t)

	t.Run("the only one", func(t *testing.T) {
		companyIn(t, w)
		access, refresh := alices.Access, alices.Refresh
		visit := alices.Enter(acme)
		claims := visit.Claims()
		assert.Equal(t, acme.ID, claims.Tenant)
		assert.Equal(t, identity.RoleMember, claims.TenantRole)
		assert.Equal(t, "alice@acme.example", claims.Email)
		assert.Same(t, alices, visit.Device)
		assert.Same(t, acme, visit.Company)
		assert.Equal(t, access, alices.Access, "the token of their own space stays")
		assert.NotEqual(t, refresh, alices.Refresh)
		assert.Contains(t, acme.learnt(alices.Person.ID), "alice@acme.example")
		alices.Works()
	})
	t.Run("one of two", func(t *testing.T) {
		companyIn(t, w)
		beta := w.Company("Beta", w.Person("carol@beta.example"), "beta.example")
		alices.Person.NowReads("alice@beta.example")
		alices.Renew()
		alices.Add(alices.Person.Code("alice@beta.example"))
		alices.Join(beta)
		atAcme, atBeta := alices.Enter(acme).Claims(), alices.Enter(beta).Claims()
		assert.Equal(t, []string{acme.ID, "alice@acme.example"}, []string{atAcme.Tenant, atAcme.Email})
		assert.Equal(t, []string{beta.ID, "alice@beta.example"}, []string{atBeta.Tenant, atBeta.Email})
	})
	t.Run("a company they are not in", func(t *testing.T) {
		companyIn(t, w)
		doras := w.Person("dora@example.com").SignUp()
		companyFails(t, w, `"Laptop" cannot enter Acme: permission_denied`, func() { doras.Enter(acme) })
	})
	t.Run("a company that asks for more", func(t *testing.T) {
		companyIn(t, w)
		acme.Admin().SetRule(Members(TwoSteps))
		told := productFails(t, w, func() { alices.Enter(acme) }).told()
		assert.Contains(t, told, `"Laptop" cannot enter Acme: failed_precondition`)
		assert.Contains(t, told, "WAY_PASSKEY")
	})
	t.Run("a product whose tokens have no address", func(t *testing.T) {
		t.Parallel()
		_, acme, alices := companyMember(t, Set("ways.address_in_tokens", false))
		assert.Empty(t, alices.Enter(acme).Claims().Email)
		assert.Equal(t, "alice@acme.example", alices.Opens()[acme.ID].GetThrough())
	})
	t.Run("a product whose lists have no address", func(t *testing.T) {
		t.Parallel()
		_, acme, alices := companyMember(t, Set("ways.addresses_listed", false))
		assert.Equal(t, "alice@acme.example", alices.Enter(acme).Claims().Email)
		assert.Empty(t, alices.Opens()[acme.ID].GetThrough())
	})
	for name, c := range map[string]struct {
		opened *pb.RefreshTokenResponse
		want   string
	}{
		"no token": {&pb.RefreshTokenResponse{RefreshToken: "refresh-2"}, `"Laptop" entered Acme and got no token`},
		"the same refresh token": {
			&pb.RefreshTokenResponse{AccessToken: "access-2", RefreshToken: "refresh-1"},
			`"Laptop" entered Acme and kept its refresh token`,
		},
	} {
		t.Run("a service that answers "+name, func(t *testing.T) {
			t.Parallel()
			s, visit := companyStandIn(t)
			s.opened = c.opened
			companyFails(t, visit.w, c.want, func() { visit.Device.Enter(visit.Company) })
		})
	}
}

func TestATokenIsHeldAgainstTheList(t *testing.T) {
	t.Parallel()
	w, acme, alices := companyMember(t)
	good := alices.Enter(acme)
	good.isWhatTheListSays()

	companyFails(t, w, `the token that "Laptop" got for Acme is wrong: it is for the company ""`, func() {
		alices.visit(acme, alices.Access).isWhatTheListSays()
	})
	owners := acme.Admin().Access
	companyFails(t, w, "and "+alices.Person.ID+" signed in", func() { alices.visit(acme, owners).isWhatTheListSays() })
	w.Product.SetSetting("ways.times.tenant_token_seconds", 60)
	companyFails(t, w, "seconds, and may last 60", good.isWhatTheListSays)
	alices.Enter(acme)
}

func TestASettingNobodySetHasItsUsualValue(t *testing.T) {
	t.Parallel()
	w := New(t, Set("ways.times.tenant_token_seconds", 120))
	usual := settings.DefaultWays().Times
	assert.EqualValues(t, 120, settingOf(w.Product, "ways.times.tenant_token_seconds", usual.TenantTokenSeconds))
	const accounts = "ways.times.tenant_account_token_seconds"
	assert.Equal(t, usual.TenantAccountTokenSeconds, settingOf(w.Product, accounts, usual.TenantAccountTokenSeconds))
	companyFails(t, w, "reading ways.companies of Harbour", func() { settingOf(w.Product, "ways.companies", 5) })
}

func TestCannotEnterSaysWhatIsMissing(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")

	t.Run("not a member", func(t *testing.T) {
		companyIn(t, w)
		doras := w.Person("dora@example.com").SignUp()
		assert.Empty(t, doras.CannotEnter(acme, refusal.TenantNotMember).Steps())
	})
	t.Run("a suspended member", func(t *testing.T) {
		companyIn(t, w)
		eves := companyJoins(acme, "eve")
		Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: eves.Person.ID})
		eves.CannotEnter(acme, refusal.TenantNotMember)
		companyFails(t, w, "and must be with permission_denied ("+string(refusal.EntryEnded)+")", func() {
			eves.CannotEnter(acme, refusal.EntryEnded)
		})
	})
	t.Run("an address the company took back", func(t *testing.T) {
		companyIn(t, w)
		franks := companyJoins(acme, "frank")
		Do(w, acme.Admin().TakeBackAddress, &pb.TakeBackAddressRequest{
			TenantId: acme.ID, Address: "frank@acme.example", ClientRequestId: "take-back-1",
		})
		assert.Empty(t, franks.CannotEnter(acme, refusal.EntryAddressGone).Steps())
	})
	t.Run("a place that ended", func(t *testing.T) {
		companyIn(t, w)
		ginas := companyJoins(acme, "gina")
		Do(w, acme.Admin().SetMembershipEnd, &pb.SetMembershipEndRequest{
			TenantId: acme.ID, UserId: ginas.Person.ID, EndsAt: timestamppb.New(w.Clock.Now().Add(time.Hour)),
		})
		ginas.Enter(acme)
		w.Pass(2 * time.Hour)
		assert.Empty(t, ginas.CannotEnter(acme, refusal.EntryEnded).Steps())
	})
	t.Run("an open door", func(t *testing.T) {
		companyIn(t, w)
		hals := companyJoins(acme, "hal")
		companyFails(t, w, "RefreshTokenRequest must be refused with permission_denied", func() {
			hals.CannotEnter(acme, refusal.TenantNotMember)
		})
	})
	t.Run("a reason no door has", func(t *testing.T) {
		companyIn(t, w)
		companyFails(t, w, "no company's door is closed for", func() { acme.Founder.CannotEnter(acme, refusal.SessionOver) })
	})
	t.Run("a company the product's staff suspended", func(t *testing.T) {
		companyIn(t, w)
		irises := companyJoins(acme, "iris")
		Do(w, w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{
			ProjectId: w.Product.ID, TenantId: acme.ID, Reason: "An invoice is open",
		})
		irises.CannotEnter(acme, refusal.TenantNotMember)
		assert.NotContains(t, irises.Opens(), acme.ID)
	})
	t.Run("one step", func(t *testing.T) {
		t.Parallel()
		_, acme, alices := companyMember(t)
		acme.Admin().SetRule(Members(TwoSteps))
		Asks(t, alices.CannotEnter(acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PASSKEY)
		alices.Prove(alices.MakePasskey("Laptop"))
		alices.Enter(acme)
	})
	t.Run("two steps", func(t *testing.T) {
		t.Parallel()
		w, acme, alices := companyMember(t)
		alice := alices.Person
		alices.SetPassword(companySecret)
		password, app := companyPassword(acme, companySecret), acme.Founder.MakeAuthenticator()
		admin := acme.Admin()
		acme.Founder.Prove(password) // Nobody saves a rule that would shut them out.
		acme.Founder.Prove(app)
		admin.SetRule(Members(Ways(pb.Way_WAY_PASSWORD, pb.Way_WAY_AUTHENTICATOR), TwoSteps))
		w.Pass(codeEvery)
		phone := alice.Device("Phone")
		phone.SignIn(alice.Code("alice@example.com"))
		Asks(t, phone.CannotEnter(acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PASSWORD, pb.Way_WAY_AUTHENTICATOR)
	})
	t.Run("another network", func(t *testing.T) {
		t.Parallel()
		_, acme, alices := companyMember(t)
		acme.Admin().SetRule(Members(From(acme.Founder.Network)))
		assert.Empty(t, alices.CannotEnter(acme, refusal.EntryNetwork).Steps())
		acme.Admin()
	})
	t.Run("something they do not have yet", func(t *testing.T) {
		t.Parallel()
		_, acme, alices := companyMember(t)
		companyPassword(acme, companySecret)
		acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSWORD)))
		steps := alices.CannotEnter(acme, refusal.EntryMoreProof).Steps()
		Asks(t, steps, pb.Way_WAY_PASSWORD)
		assert.True(t, steps[0].GetAnyOf()[0].GetAdd(), "she has no password yet, and may add one")
	})
}

func TestJoinByADomain(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")

	t.Run("offered, and then again", func(t *testing.T) {
		companyIn(t, w)
		alices := w.Person("alice@acme.example").SignUp()
		place := alices.Join(acme)
		assert.Equal(t, identity.RoleMember, place.GetRole())
		assert.Equal(t, "domain", place.GetSource())
		assert.Equal(t, "alice@acme.example", place.GetThrough())
		assert.Contains(t, alices.Opens(), acme.ID)

		companyFails(t, w, "Acme is not offered to somebody who reads [alice@acme.example]", func() { alices.Join(acme) })
		again := Do(w, alices.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: acme.ID}).GetMembership()
		Equal(t, "the place of somebody who is in already", again, place)
	})
	t.Run("an address elsewhere", func(t *testing.T) {
		companyIn(t, w)
		doras := w.Person("dora@example.com").SignUp()
		companyFails(t, w, "Acme is not offered to somebody who reads [dora@example.com]", func() { doras.Join(acme) })
	})
	t.Run("a company without a domain", func(t *testing.T) {
		companyIn(t, w)
		labs := w.Company("Acme Labs", w.Person("carol@example.com"))
		eves := w.Person("eve@acme.example").SignUp()
		companyFails(t, w, "Acme Labs is not offered to somebody who reads [eve@acme.example]", func() { eves.Join(labs) })
	})
	t.Run("an address from before the domain was the company's", func(t *testing.T) {
		companyIn(t, w)
		frank := w.Person("frank@beta.example")
		franks := frank.SignUp()
		beta := w.Company("Beta", w.Person("gina@example.com"), "beta.example")
		companyFails(t, w, "Beta is not offered to somebody who reads [frank@beta.example]", func() { franks.Join(beta) })
		w.Pass(codeEvery)
		franks.Renew()
		franks.Prove(frank.Code("frank@beta.example"))
		franks.Join(beta)
	})
	place := func(change func(*pb.TenantMembership)) *pb.TenantMembership {
		p := &pb.TenantMembership{Id: "m-1", TenantId: "t-1", UserId: "u-1", Role: identity.RoleMember, Status: identity.PlaceActive}
		change(p)
		return p
	}
	good := func(*pb.TenantMembership) {}
	for name, c := range map[string]struct {
		answers []*pb.TenantMembership
		want    string
	}{
		"a place in another company": {
			[]*pb.TenantMembership{place(func(p *pb.TenantMembership) { p.TenantId = "t-2" })},
			`somebody joined Acme, and their place is in "t-2"`,
		},
		"the place of somebody else": {
			[]*pb.TenantMembership{place(func(p *pb.TenantMembership) { p.UserId = "u-2" })},
			"the account u-1 took a place, and it is this one",
		},
		"a place that is not open": {
			[]*pb.TenantMembership{place(func(p *pb.TenantMembership) { p.Status = identity.PlacePending })},
			"the account u-1 took a place, and it is this one",
		},
		"a place without an id": {
			[]*pb.TenantMembership{place(func(p *pb.TenantMembership) { p.Id = "" })},
			"the account u-1 took a place, and it is this one",
		},
		"two places": {
			[]*pb.TenantMembership{place(good), place(func(p *pb.TenantMembership) { p.Id = "m-2" })},
			"the place of somebody who joins twice is not as it must be",
		},
	} {
		t.Run("a service that answers "+name, func(t *testing.T) {
			t.Parallel()
			s, visit := companyStandIn(t)
			s.joined = c.answers
			companyFails(t, visit.w, c.want, func() { visit.Device.Join(visit.Company) })
		})
	}
	t.Run("a service that answers the same twice", func(t *testing.T) {
		t.Parallel()
		s, visit := companyStandIn(t)
		s.joined = []*pb.TenantMembership{place(good)}
		Equal(t, "the place", visit.Device.Join(visit.Company), place(good))
	})
}

func TestSetRuleChangesOnlyWhatIsSaid(t *testing.T) {
	t.Parallel()
	w, acme, _ := companyMember(t)

	t.Run("one field", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		before := admin.rule()
		answer := admin.SetRule(Members(TwoSteps))
		after := admin.rule()
		assert.Greater(t, after.GetVersion(), before.GetVersion())
		assert.Equal(t, after.GetVersion(), answer.GetRule().GetVersion())
		want := asSaved(before)
		want.Members.TwoSteps = true
		Equal(t, "the whole rule", asSaved(after), want)
	})
	t.Run("two changes, and one more later", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		admin.SetRule(Members(TwoSteps, AskedAgainAfter(Day)), Guests(TwoSteps))
		admin.SetRule(Guests(AskedAgainAfter(time.Hour)))
		after := admin.rule()
		assert.True(t, after.GetMembers().GetTwoSteps())
		assert.EqualValues(t, 86400, after.GetMembers().GetAgainAfterSeconds())
		assert.True(t, after.GetGuests().GetTwoSteps())
		assert.EqualValues(t, 3600, after.GetGuests().GetAgainAfterSeconds())
	})
	t.Run("networks as nobody would keep them", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		admin.SetRule(Members(From("198.51.100.200/24", "2001:db8::1")))
		assert.ElementsMatch(t, []string{"198.51.100.0/24", "2001:db8::1/128"}, admin.rule().GetMembers().GetNetworks())
	})
	t.Run("somebody is left without a way in", func(t *testing.T) {
		companyIn(t, w)
		companyPassword(acme, companySecret)
		answer := acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSWORD), func(d *pb.DoorRule) { d.TwoSteps = false }))
		assert.EqualValues(t, 1, answer.GetMembersWithoutAWay(), "Alice has no password")
	})
	t.Run("a change the service refuses", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		before := admin.rule()
		companyFails(t, w, "SetTenantRuleRequest was refused: invalid_argument", func() {
			admin.SetRule(Members(AskedAgainAfter(time.Second)))
		})
		Equal(t, "the rule", admin.rule(), before)
	})
	usual := &pb.TenantRule{TenantId: "t-1", Members: &pb.DoorRule{}, Guests: &pb.DoorRule{}}
	for name, c := range map[string]struct {
		rule  *pb.TenantRule
		saved bool
		want  string
	}{
		"that nothing was saved":        {usual, false, "a change to the rule of Acme was answered, and not saved"},
		"that it saved, and it did not": {usual, true, "the rule of Acme after a change is not as it must be"},
		"a rule without doors":          {&pb.TenantRule{TenantId: "t-1"}, true, "has no door for its members or none for its guests"},
		"a rule without one for guests": {
			&pb.TenantRule{TenantId: "t-1", Members: &pb.DoorRule{}}, true, "has no door for its members or none for its guests",
		},
	} {
		t.Run("a service that answers "+name, func(t *testing.T) {
			t.Parallel()
			s, visit := companyStandIn(t)
			s.rules, s.saved = []*pb.TenantRule{c.rule}, &pb.SetTenantRuleResponse{Saved: c.saved}
			companyFails(t, visit.w, c.want, func() { visit.SetRule(Members(TwoSteps)) })
		})
	}
}

func TestAChangeNamesTheOwnersOnlyWhereItIsAboutThem(t *testing.T) {
	t.Parallel()
	visit := &Visit{Company: &Company{ID: "t-1"}}
	read := func() *pb.TenantRule {
		return &pb.TenantRule{
			TenantId: "t-1", Members: &pb.DoorRule{}, Guests: &pb.DoorRule{}, Version: 4, BreakGlassUserIds: []string{"u-1"},
		}
	}
	before := read()

	sent := visit.changing(before, []Change{Members(TwoSteps, Ways(pb.Way_WAY_PASSKEY)), Guests(AskedAgainAfter(time.Hour))})
	assert.Equal(t, "t-1", sent.GetTenantId())
	assert.EqualValues(t, 4, sent.GetExpectedVersion())
	assert.False(t, sent.GetSetBreakGlassUserIds())
	assert.Empty(t, sent.GetBreakGlassUserIds())
	Equal(t, "the members' door", sent.GetRule().GetMembers(), &pb.DoorRule{TwoSteps: true, Ways: []pb.Way{pb.Way_WAY_PASSKEY}})
	Equal(t, "the guests' door", sent.GetRule().GetGuests(), &pb.DoorRule{AgainAfterSeconds: 3600})
	Equal(t, "the rule that was read", before, read())

	for name, owners := range map[string][]string{"another": {"u-2"}, "one more": {"u-1", "u-2"}, "none": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sent := visit.changing(read(), []Change{func(r *pb.TenantRule) { r.BreakGlassUserIds = owners }})
			assert.True(t, sent.GetSetBreakGlassUserIds())
			assert.Equal(t, owners, sent.GetBreakGlassUserIds())
		})
	}
}

func TestTryRuleSavesNothing(t *testing.T) {
	t.Parallel()
	w, acme, alices := companyMember(t)

	t.Run("a change that leaves somebody out", func(t *testing.T) {
		companyIn(t, w)
		companyPassword(acme, companySecret)
		admin := acme.Admin()
		before := admin.rule()
		answer := admin.TryRule(Members(Ways(pb.Way_WAY_PASSWORD)))
		assert.EqualValues(t, 1, answer.GetMembersWithoutAWay(), "Alice has no password")
		assert.Equal(t, before.GetVersion(), admin.rule().GetVersion())
		alices.Enter(acme)
	})
	t.Run("a change the service refuses", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		companyFails(t, w, "SetTenantRuleRequest was refused: invalid_argument", func() {
			admin.TryRule(Members(AskedAgainAfter(time.Second)))
		})
	})
	usual := &pb.TenantRule{TenantId: "t-1", Members: &pb.DoorRule{}, Guests: &pb.DoorRule{}, Version: 1}
	changed := &pb.TenantRule{TenantId: "t-1", Members: &pb.DoorRule{TwoSteps: true}, Guests: &pb.DoorRule{}, Version: 2}
	for name, c := range map[string]struct {
		saved bool
		want  string
	}{
		"that it was saved":       {true, "a change to the rule of Acme was only tried, and was saved"},
		"a changed rule after it": {false, "the rule of Acme after a change that was only tried is not as it must be"},
	} {
		t.Run("a service that answers "+name, func(t *testing.T) {
			t.Parallel()
			s, visit := companyStandIn(t)
			s.rules, s.saved = []*pb.TenantRule{usual, changed}, &pb.SetTenantRuleResponse{Saved: c.saved}
			companyFails(t, visit.w, c.want, func() { visit.TryRule(Members(TwoSteps)) })
		})
	}
}

func TestCannotSetRuleChangesNothing(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	admin := acme.Admin()
	before := admin.rule()

	assert.NotEmpty(t, admin.CannotSetRule(refusal.RuleInvalid, Members(AskedAgainAfter(time.Second))).Says)
	admin.CannotSetRule(refusal.RuleCallerShutOut, Members(From("203.0.113.0/24")))
	Equal(t, "the rule", admin.rule(), before)

	companyFails(t, w, "and must be with failed_precondition ("+string(refusal.RuleCallerShutOut)+")", func() {
		admin.CannotSetRule(refusal.RuleCallerShutOut, Members(AskedAgainAfter(time.Second)))
	})
	companyFails(t, w, "no change to a rule is refused for", func() { admin.CannotSetRule(refusal.SessionOver, Members(TwoSteps)) })
	Equal(t, "the rule", admin.rule(), before)
	companyFails(t, w, "SetTenantRuleRequest must be refused with invalid_argument", func() {
		admin.CannotSetRule(refusal.RuleInvalid, Members(TwoSteps))
	})
}

func TestTheReasonsAreTheServices(t *testing.T) {
	t.Parallel()
	has := map[refusal.Reason]bool{}
	for _, entry := range refusal.Catalog() {
		has[entry.Reason] = true
	}
	for reason := range ruleRefusedWith {
		assert.True(t, has[reason], "a rule is refused for %q", reason)
	}
	words := map[pb.TenantSelectionRefusal]bool{}
	for reason, word := range doorSays {
		assert.True(t, has[reason], "a door is closed for %q", reason)
		assert.False(t, words[word], "%v stands for two reasons", word)
		words[word] = true
	}
}

func TestInviteSendsOneMail(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")

	for role, address := range map[string]string{
		"": "alice@example.com", identity.RoleAdmin: "carol@example.com", identity.RoleGuest: "Dora@Example.com",
	} {
		t.Run("as "+strconv.Quote(role), func(t *testing.T) {
			companyIn(t, w)
			i := acme.Admin().Invite(address, companyAs(role))
			assert.NotEmpty(t, i.ID)
			assert.NotEmpty(t, i.Token)
			assert.Equal(t, invitationLetter, i.Letter.Kind)
			assert.True(t, strings.EqualFold(i.Letter.To, address), i.Letter.To)
			assert.Contains(t, i.Letter.Text, "Acme")
			assert.Len(t, w.Post.To(address), 1)
		})
	}
	t.Run("a guest whose place ends", func(t *testing.T) {
		companyIn(t, w)
		acme.Admin().Invite("eve@example.com", companyAs(identity.RoleGuest), func(r *pb.CreateTenantInvitationRequest) {
			r.EndsAt = timestamppb.New(w.Clock.Now().Add(7 * Day))
		})
	})
	t.Run("the same call sent twice", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		var sent *pb.CreateTenantInvitationRequest
		first := admin.Invite("frank@example.com", func(r *pb.CreateTenantInvitationRequest) { sent = r })
		again := Do(w, admin.CreateTenantInvitation, sent)
		assert.Equal(t, first.ID, again.GetInvitation().GetId())
		assert.Empty(t, again.GetRawToken())
		assert.Len(t, w.Post.To("frank@example.com"), 1)
	})
	t.Run("two people at once", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		both := AtOnce(w, 2, func(i int) *Invitation { return admin.Invite("guest" + strconv.Itoa(i) + "@example.com") })
		assert.NotEqual(t, both[0].ID, both[1].ID)
		assert.NotEqual(t, both[0].Token, both[1].Token)
	})
	t.Run("an owner", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		companyFails(t, w, "CreateTenantInvitationRequest was refused: invalid_argument", func() {
			admin.Invite("gina@example.com", companyAs(identity.RoleOwner))
		})
		assert.Empty(t, w.Post.To("gina@example.com"))
	})
	t.Run("while no mail goes out", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		admin := w.Company("Acme", w.Person("bob@example.com")).Admin()
		w.Post.Is(Failing)
		defer w.Post.Is(Well)
		companyFails(t, w, "Acme invited alice@example.com, and 0 letters came, where one must", func() {
			admin.Invite("alice@example.com")
		})
	})
}

func TestAcceptGivesThePlace(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	// ready is somebody with an account who may be sent another code.
	ready := func(address string) *Device {
		d := w.Person(address).SignUp()
		w.Pass(codeEvery)
		d.Renew()
		return d
	}

	t.Run("a member, who accepts again", func(t *testing.T) {
		companyIn(t, w)
		alices := ready("alice@example.com")
		invitation := acme.Admin().Invite("alice@example.com")
		place := alices.Accept(invitation, alices.Person.Code("alice@example.com"))
		assert.Equal(t, acme.ID, place.GetTenantId())
		assert.Equal(t, identity.RoleMember, place.GetRole())
		assert.Equal(t, "invited", place.GetSource())
		assert.Equal(t, "alice@example.com", place.GetThrough())
		assert.Equal(t, identity.RoleMember, alices.Enter(acme).Claims().TenantRole)

		w.Pass(codeEvery)
		alices.Renew()
		Equal(t, "the place of somebody who accepts again",
			alices.Accept(invitation, alices.Person.Code("alice@example.com")), place)
	})
	t.Run("a guest whose place ends", func(t *testing.T) {
		companyIn(t, w)
		doras := ready("dora@example.com")
		ends := w.Clock.Now().Add(7 * Day)
		invitation := acme.Admin().Invite("dora@example.com", companyAs(identity.RoleGuest), func(r *pb.CreateTenantInvitationRequest) {
			r.EndsAt = timestamppb.New(ends)
		})
		place := doras.Accept(invitation, doras.Person.Code("dora@example.com"))
		assert.Equal(t, identity.RoleGuest, place.GetRole())
		assert.True(t, ends.Equal(place.GetEndsAt().AsTime()), place.GetEndsAt())
		assert.Equal(t, identity.RoleGuest, doras.Enter(acme).Claims().TenantRole)
	})
	t.Run("an address the account did not have", func(t *testing.T) {
		companyIn(t, w)
		eves := ready("eve@example.com")
		eves.Person.NowReads("eve@acme.example")
		place := eves.Accept(acme.Admin().Invite("eve@acme.example"), eves.Person.Code("eve@acme.example"))
		assert.Equal(t, "eve@acme.example", place.GetThrough())
		assert.NotNil(t, eves.Has("eve@acme.example"))
	})
	t.Run("another address than the one that was invited", func(t *testing.T) {
		companyIn(t, w)
		franks := ready("frank@example.com")
		invitation := acme.Admin().Invite("gina@example.com")
		companyFails(t, w, "("+string(refusal.InvitationOtherAddress)+")", func() {
			franks.Accept(invitation, franks.Person.Code("frank@example.com"))
		})
		assert.Empty(t, franks.Opens())
	})
}

func TestSeesOnlyTheCompanysAddresses(t *testing.T) {
	t.Parallel()
	t.Run("in a company", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		w.Person("eve@acme.example").SignUp()
		w.Pass(time.Second) // Eve was there before Acme, and not at the same moment.
		acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
		alices := companyJoins(acme, "alice")
		w.Person("frank@acme.example").SignUp()
		admin := acme.Admin()

		member := admin.Sees("ALICE@acme.example")
		require.NotNil(t, member)
		assert.True(t, member.GetIsMember())
		assert.False(t, member.GetFromBefore())
		assert.Equal(t, alices.Person.ID, member.GetUserId())
		assert.Equal(t, pb.AccountKind_ACCOUNT_KIND_PERSONAL, member.GetAccountKind())

		stranger := admin.Sees("frank@acme.example")
		require.NotNil(t, stranger)
		assert.False(t, stranger.GetIsMember())
		assert.False(t, stranger.GetFromBefore())
		assert.Empty(t, stranger.GetUserId())

		earlier := admin.Sees("eve@acme.example")
		require.NotNil(t, earlier)
		assert.True(t, earlier.GetFromBefore())
		assert.Empty(t, earlier.GetUserId())

		assert.Nil(t, admin.Sees("nobody@acme.example"))
		assert.Nil(t, admin.Sees("alice@example.com"), "an address of their own is not the company's to know")
		assert.NotContains(t, inWords(admin.addresses()), "example.com")
	})
	entry := func(address string, also ...string) *pb.TenantAddress {
		return &pb.TenantAddress{Address: address, Also: also}
	}
	page := func(next string, entries ...*pb.TenantAddress) *pb.ListTenantAddressesResponse {
		return &pb.ListTenantAddressesResponse{Addresses: entries, NextCursor: next}
	}
	alice, bob := entry("alice@acme.example", "a.smith@acme.example"), entry("bob@acme.example")
	for name, c := range map[string]struct {
		pages map[string]*pb.ListTenantAddressesResponse
		want  string
	}{
		"an address off its domains": {
			map[string]*pb.ListTenantAddressesResponse{"": page("", bob, entry("alice@example.com"))},
			"the admins of Acme see too much of alice@example.com: alice@example.com is on none of its domains",
		},
		"one address twice": {
			map[string]*pb.ListTenantAddressesResponse{"": page("2", alice), "2": page("", entry("a.smith@acme.example"))},
			"the admins of Acme see a.smith@acme.example twice",
		},
		"pages without an end": {
			map[string]*pb.ListTenantAddressesResponse{"": page("2", alice), "2": page("3", bob), "3": page("2")},
			"the list of the addresses of Acme never ends: a page came twice",
		},
	} {
		t.Run("a service that answers "+name, func(t *testing.T) {
			t.Parallel()
			s, visit := companyStandIn(t)
			s.pages = c.pages
			companyFails(t, visit.w, c.want, func() { visit.Sees("a.smith@acme.example") })
		})
	}
	t.Run("a service that answers two pages", func(t *testing.T) {
		t.Parallel()
		s, visit := companyStandIn(t)
		s.pages = map[string]*pb.ListTenantAddressesResponse{"": page("2", bob), "2": page("", alice)}
		Equal(t, "what is seen of one of two addresses", visit.Sees("A.Smith@acme.example"), alice)
		assert.Nil(t, visit.Sees("carol@acme.example"))
	})
}

func TestPlaceFindsAMember(t *testing.T) {
	t.Parallel()
	w, acme, alices := companyMember(t)

	t.Run("a member", func(t *testing.T) {
		companyIn(t, w)
		place := acme.Admin().Place(alices.Person)
		require.NotNil(t, place)
		assert.Equal(t, alices.Person.ID, place.GetUserId())
		assert.Equal(t, identity.RoleMember, place.GetRole())
	})
	t.Run("a guest", func(t *testing.T) {
		companyIn(t, w)
		dora := w.Person("dora@example.com")
		doras := dora.SignUp()
		w.Pass(codeEvery)
		doras.Renew()
		doras.Accept(acme.Admin().Invite("dora@example.com", companyAs(identity.RoleGuest)), dora.Code("dora@example.com"))
		assert.Equal(t, identity.RoleGuest, acme.Admin().Place(dora).GetRole())
	})
	t.Run("a member whose place ended", func(t *testing.T) {
		companyIn(t, w)
		eve := companyJoins(acme, "eve").Person
		admin := acme.Admin()
		Do(w, admin.SetMembershipEnd, &pb.SetMembershipEndRequest{
			TenantId: acme.ID, UserId: eve.ID, EndsAt: timestamppb.New(w.Clock.Now().Add(-time.Second)),
		})
		place := admin.Place(eve)
		require.NotNil(t, place)
		assert.Equal(t, identity.PlacePaused, place.GetStatus())
		assert.Equal(t, identity.PausedEnded, place.GetPausedReason())
	})
	t.Run("a member who was removed", func(t *testing.T) {
		companyIn(t, w)
		frank := companyJoins(acme, "frank").Person
		admin := acme.Admin()
		require.NotNil(t, admin.Place(frank))
		Do(w, admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: frank.ID})
		assert.Nil(t, admin.Place(frank))
	})
	t.Run("somebody who never was one", func(t *testing.T) {
		companyIn(t, w)
		gina := w.Person("gina@acme.example")
		assert.Nil(t, acme.Admin().Place(gina), "they have no account")
		gina.SignUp()
		assert.Nil(t, acme.Admin().Place(gina), "they have an account, and did not join")
	})
	t.Run("a service that answers two places of one account", func(t *testing.T) {
		t.Parallel()
		s, visit := companyStandIn(t)
		s.members = []*pb.TenantMembership{{Id: "m-1", UserId: "u-1"}, {Id: "m-2", UserId: "u-2"}, {Id: "m-3", UserId: "u-1"}}
		assert.Equal(t, "m-2", visit.placeOf("u-2").GetId())
		companyFails(t, visit.w, "the account u-1 has two places in Acme", func() { visit.Place(visit.Device.Person) })
	})
	t.Run("a service that answers a place of no account", func(t *testing.T) {
		t.Parallel()
		s, visit := companyStandIn(t)
		s.members = []*pb.TenantMembership{{Id: "m-1"}}
		assert.Nil(t, visit.placeOf(""))
	})
}

func TestAuditedFindsTheLine(t *testing.T) {
	t.Parallel()
	w, acme, alices := companyMember(t)

	t.Run("by somebody", func(t *testing.T) {
		companyIn(t, w)
		alices.Enter(acme)
		var checked *pb.TenantAuditEvent
		line := acme.Admin().Audited("entered", alices.Person, func(l *pb.TenantAuditEvent) { checked = l })
		assert.Same(t, line, checked)
		assert.Equal(t, alices.Person.ID, line.GetActorUserId())
		assert.Equal(t, alices.Network, line.GetIpAddress())
		assert.True(t, line.GetSuccess())
	})
	t.Run("the newest, by anybody", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		admin.SetRule(Members(TwoSteps))
		first := admin.Audited("rule_changed", acme.Founder.Person, nil)
		w.Pass(time.Minute)
		admin = acme.Admin()
		admin.SetRule(Members(AskedAgainAfter(Day)))
		assert.NotEqual(t, first.GetId(), admin.Audited("rule_changed", nil, nil).GetId())
	})
	t.Run("not there", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		companyFails(t, w, `the admins of Acme read no line "look_changed" about anybody`, func() {
			admin.Audited("look_changed", nil, nil)
		})
		companyFails(t, w, `the admins of Acme read no line "rule_changed" about the account `+alices.Person.ID, func() {
			admin.Audited("rule_changed", alices.Person, nil)
		})
	})
	t.Run("about somebody without an account", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		companyFails(t, w, "no line is about somebody who reads [dora@example.com]: they have no account", func() {
			admin.Audited("entered", w.Person("dora@example.com"), nil)
		})
	})
	for name, c := range map[string]struct {
		change func(line *pb.TenantAuditEvent)
		want   string
	}{
		"a line of another type": {
			func(line *pb.TenantAuditEvent) { line.Type = "refused" }, "the type of a line that was asked for is not as it must be",
		},
		"a line from before the journey": {
			func(line *pb.TenantAuditEvent) { line.At = timestamppb.New(newClock().Now().Add(-time.Second)) },
			`the line "entered" about anybody in the list of Acme is wrong: it happened at `,
		},
		"an address the company was never shown": {
			func(line *pb.TenantAuditEvent) { line.ActorAddress = "alice@example.com" },
			"names alice@example.com, which the company was never shown",
		},
	} {
		t.Run("a service that answers "+name, func(t *testing.T) {
			t.Parallel()
			s, visit := companyStandIn(t)
			line := &pb.TenantAuditEvent{
				Id: "e-1", Type: "entered", ActorUserId: "u-2", ActorAddress: "alice@acme.example", Success: true,
				IpAddress: "198.51.100.2", At: timestamppb.New(visit.w.Clock.Now()),
			}
			s.lines, s.members = []*pb.TenantAuditEvent{line}, []*pb.TenantMembership{{UserId: "u-2", Through: "alice@acme.example"}}
			visit.Audited("entered", nil, nil)
			c.change(line)
			companyFails(t, visit.w, c.want, func() { visit.Audited("entered", nil, nil) })
		})
	}
}

func TestACompanyRemembersWhatItWasShown(t *testing.T) {
	t.Parallel()
	c := &Company{}
	assert.Empty(t, c.learnt("u-1"))
	c.learns("u-1", "")
	assert.Empty(t, c.learnt("u-1"), "nothing was shown")
	c.learns("u-1", "alice@acme.example")
	c.learns("u-1", "alice@example.com")
	c.learns("u-2", "bob@acme.example")
	shown := c.learnt("u-1")
	assert.Equal(t, []string{"alice@acme.example", "alice@example.com"}, shown)
	shown[0] = "somebody@example.com"
	assert.Equal(t, "alice@acme.example", c.learnt("u-1")[0], "whoever asks gets a list of their own")

	const visits = 20
	var all sync.WaitGroup
	for range visits {
		all.Go(func() { c.learns("u-3", "carol@acme.example") })
	}
	all.Wait()
	assert.Len(t, c.learnt("u-3"), visits)
}

func TestAnAddressIsOnADomain(t *testing.T) {
	t.Parallel()
	domains := []string{"acme.example", "Beta.example"}
	for address, on := range map[string]bool{
		"alice@acme.example": true, "alice@ACME.example": true, "alice@beta.example": true,
		"alice@example.com": false, "alice@mail.acme.example": false, "alice@notacme.example": false,
		"acme.example": false, "+15550100": false, "alice@": false, "": false,
	} {
		assert.Equal(t, on, onDomain(address, domains), address)
	}
	assert.False(t, onDomain("alice@acme.example", nil))
}

func TestATokenIsUnlikeTheList(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(claims *identity.Claims, listed *pb.UserTenant)
		want   string
	}{
		"the same":           {func(*identity.Claims, *pb.UserTenant) {}, ""},
		"another company":    {func(claims *identity.Claims, _ *pb.UserTenant) { claims.Tenant = "t-2" }, `it is for the company "t-2"`},
		"no company":         {func(claims *identity.Claims, _ *pb.UserTenant) { claims.Tenant = "" }, `it is for the company ""`},
		"one purpose":        {func(claims *identity.Claims, _ *pb.UserTenant) { claims.Purpose = "pick" }, "it is good only for pick"},
		"past the rule":      {func(claims *identity.Claims, _ *pb.UserTenant) { claims.BreakGlass = true }, "it came past the company's rule, which nobody asked for"},
		"a paused place":     {func(_ *identity.Claims, listed *pb.UserTenant) { listed.Paused = true }, "the person's list says the company is closed: "},
		"a suspended place":  {func(_ *identity.Claims, listed *pb.UserTenant) { listed.Suspended = true }, "the person's list says the company is closed: "},
		"a step that is due": {func(_ *identity.Claims, listed *pb.UserTenant) { listed.Steps = []*pb.ProofStep{{}} }, "the person's list says the company is closed: "},
		"another role":       {func(claims *identity.Claims, _ *pb.UserTenant) { claims.TenantRole = "admin" }, `it says "admin", and the person's list says "member"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claims, listed := identity.Claims{Tenant: "t-1", TenantRole: "member"}, &pb.UserTenant{TenantId: "t-1", Role: "member"}
			c.change(&claims, listed)
			got := unlikeTheList(claims, listed, "t-1")
			if c.want == "" {
				assert.Empty(t, got)
				return
			}
			assert.True(t, strings.HasPrefix(got, c.want), got)
		})
	}
	assert.Equal(t, "the person's list does not have the company", unlikeTheList(identity.Claims{Tenant: "t-1"}, nil, "t-1"))
}

func TestAnAddressMayBeLeftOut(t *testing.T) {
	t.Parallel()
	const address, other, number = "alice@acme.example", "alice@example.com", "+447700900123"
	for name, c := range map[string]struct {
		inToken, onList       string
		tokensHaveIt, listsDo bool
		may                   bool
	}{
		"the same":                       {address, address, true, true, true},
		"the same in capitals":           {address, strings.ToUpper(address), true, true, true},
		"neither":                        {"", "", true, true, true},
		"another":                        {address, other, true, true, false},
		"another where none is":          {address, other, false, false, false},
		"none in the token":              {"", address, true, true, false},
		"none in the token, as tokens":   {"", address, false, true, true},
		"a number, which no token has":   {"", number, true, true, true},
		"a username, which no token has": {"", "alice", true, true, true},
		"none on the list":               {address, "", true, true, false},
		"none on the list, as lists":     {address, "", true, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.may, mayDiffer(c.inToken, c.onList, c.tokensHaveIt, c.listsDo))
		})
	}
}

func TestTheClaimsOfATokenAreRead(t *testing.T) {
	t.Parallel()
	written := func(claims string) string {
		return "head." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".signature"
	}
	for name, c := range map[string]struct {
		token string
		said  tokenSaid
		wrong string
	}{
		"all of them":     {written(`{"sub":"u-1","iat":10,"exp":70,"managed":true,"role":"user"}`), tokenSaid{"u-1", 10, 70, true}, ""},
		"none":            {written(`{}`), tokenSaid{}, ""},
		"two parts":       {"head.claims", tokenSaid{}, "a token has three parts, and this has 2"},
		"nothing":         {"", tokenSaid{}, "a token has three parts, and this has 1"},
		"not in base64":   {"head.cl*ims.signature", tokenSaid{}, "the claims of the token are not in base64"},
		"no JSON":         {written("claims"), tokenSaid{}, "the claims of the token are no JSON, or of another type"},
		"of another type": {written(`{"sub":"u-1","iat":"ten"}`), tokenSaid{}, "the claims of the token are no JSON, or of another type"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			said, err := readClaims(c.token)
			if c.wrong != "" {
				require.EqualError(t, err, c.wrong)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, c.said, said)
		})
	}
}

func TestTheListSaysWhyADoorIsClosed(t *testing.T) {
	t.Parallel()
	passkey := []*pb.ProofStep{{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_PASSKEY}}}}
	password := []*pb.ProofStep{{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_PASSWORD}}}}
	never := []*pb.ProofStep{{}}
	open := &pb.UserTenant{TenantId: "t-1"}
	paused := func(reason string) *pb.UserTenant { return &pb.UserTenant{Paused: true, PausedReason: reason} }
	for name, c := range map[string]struct {
		reason refusal.Reason
		asked  []*pb.ProofStep
		listed *pb.UserTenant
		// companies is whether the session opens only companies.
		companies bool
		same      bool
	}{
		"no place":                                 {refusal.TenantNotMember, nil, nil, false, true},
		"a suspended place":                        {refusal.TenantNotMember, nil, &pb.UserTenant{Suspended: true}, false, true},
		"no place, and it is open":                 {refusal.TenantNotMember, nil, open, false, false},
		"an end":                                   {refusal.EntryEnded, nil, paused(identity.PausedEnded), false, true},
		"an end, and it was taken back":            {refusal.EntryEnded, nil, paused(identity.PausedTakenBack), false, false},
		"an end, and it is open":                   {refusal.EntryEnded, nil, open, false, false},
		"an address that is gone":                  {refusal.EntryAddressGone, nil, paused(identity.PausedTakenBack), false, true},
		"an address that is gone, and it ended":    {refusal.EntryAddressGone, nil, paused(identity.PausedEnded), false, false},
		"an address that is gone, for no reason":   {refusal.EntryAddressGone, nil, paused(""), false, false},
		"a network":                                {refusal.EntryNetwork, nil, &pb.UserTenant{Steps: never}, false, true},
		"a network, and a passkey would do":        {refusal.EntryNetwork, nil, &pb.UserTenant{Steps: passkey}, false, false},
		"a step":                                   {refusal.EntryMoreProof, passkey, &pb.UserTenant{Steps: passkey}, false, true},
		"a step, and it is another":                {refusal.EntryMoreProof, passkey, &pb.UserTenant{Steps: password}, false, false},
		"a step, and it is open":                   {refusal.EntryMoreProof, passkey, open, false, false},
		"nothing would do":                         {refusal.EntryMoreProof, nil, &pb.UserTenant{Steps: never}, false, true},
		"nothing would do, and a passkey would":    {refusal.EntryMoreProof, nil, &pb.UserTenant{Steps: passkey}, false, false},
		"a step, not there":                        {refusal.EntryMoreProof, passkey, nil, false, false},
		"a step, not there in one of companies":    {refusal.EntryMoreProof, passkey, nil, true, true},
		"a step, and another in one of companies":  {refusal.EntryMoreProof, passkey, &pb.UserTenant{Steps: password}, true, false},
		"a reason of no door, whatever is on list": {refusal.SessionOver, nil, &pb.UserTenant{Suspended: true, Paused: true}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := closedOtherwise(c.reason, c.asked, c.listed, c.companies)
			switch {
			case c.same:
				assert.Empty(t, got)
			case c.listed == nil:
				assert.Equal(t, "it is not there", got)
			default:
				assert.Equal(t, inWords(c.listed), got)
			}
		})
	}
	assert.False(t, nothingWouldDo(nil))
	assert.False(t, nothingWouldDo(passkey))
	assert.True(t, nothingWouldDo(append(slices.Clone(passkey), never...)), "a passkey is not enough there")
}

func TestARuleIsComparedAsItIsSaved(t *testing.T) {
	t.Parallel()
	members := func(d *pb.DoorRule) *pb.TenantRule { return &pb.TenantRule{Members: d} }
	usual := &pb.TenantRule{
		Members: &pb.DoorRule{Address: pb.AddressRule_ADDRESS_RULE_ANY}, Guests: &pb.DoorRule{Address: pb.AddressRule_ADDRESS_RULE_ANY},
		GuestsElsewhere: pb.GuestsElsewhere_GUESTS_ELSEWHERE_ANYWHERE,
		NonHuman:        &pb.NonHumanRule{MayAdd: pb.NonHumanAdd_NON_HUMAN_ADD_OWNERS_AND_ADMINS},
	}
	for name, c := range map[string]struct {
		sent, kept *pb.TenantRule
		same       bool
	}{
		"what is left out has its usual value": {&pb.TenantRule{}, usual, true},
		"who saved it, and when": {
			&pb.TenantRule{Version: 3, UpdatedAt: timestamppb.New(time.Unix(1, 0)), UpdatedBy: "u-1"}, &pb.TenantRule{Version: 4}, true,
		},
		"how a network is written": {
			members(&pb.DoorRule{Networks: []string{" 198.51.100.200/24", "203.0.113.7", ""}}),
			members(&pb.DoorRule{Networks: []string{"203.0.113.7/32", "198.51.100.0/24"}}), true,
		},
		"another network": {
			members(&pb.DoorRule{Networks: []string{"198.51.100.0/24"}}), members(&pb.DoorRule{Networks: []string{"198.51.100.0/25"}}), false,
		},
		"ways in another order": {
			members(&pb.DoorRule{Ways: []pb.Way{pb.Way_WAY_PASSKEY, pb.Way_WAY_PASSWORD, pb.Way_WAY_PASSKEY}}),
			members(&pb.DoorRule{Ways: []pb.Way{pb.Way_WAY_PASSWORD, pb.Way_WAY_PASSKEY}}), true,
		},
		"another way": {
			members(&pb.DoorRule{Ways: []pb.Way{pb.Way_WAY_PASSKEY}}), members(&pb.DoorRule{Ways: []pb.Way{pb.Way_WAY_PASSWORD}}), false,
		},
		"how a provider is written": {
			members(&pb.DoorRule{Providers: []string{" Google", "apple"}}), members(&pb.DoorRule{Providers: []string{"apple", "google"}}), true,
		},
		"how a calling code is written": {
			members(&pb.DoorRule{PhoneCallingCodes: []string{"+44", " 91"}}), members(&pb.DoorRule{PhoneCallingCodes: []string{"44", "91"}}), true,
		},
		"another calling code": {
			members(&pb.DoorRule{PhoneCallingCodes: []string{"+44"}}), members(&pb.DoorRule{PhoneCallingCodes: []string{"+1"}}), false,
		},
		"whose steps are taken": {
			members(&pb.DoorRule{TakesStepsOfTenantIds: []string{"t-3", "t-2"}}),
			members(&pb.DoorRule{TakesStepsOfTenantIds: []string{"t-2", "t-3"}}), true,
		},
		"two steps": {members(&pb.DoorRule{TwoSteps: true}), members(&pb.DoorRule{}), false},
		"an address of one kind": {
			members(&pb.DoorRule{Address: pb.AddressRule_ADDRESS_RULE_ON_OUR_DOMAINS}), members(&pb.DoorRule{}), false,
		},
		"the companies where no rule names them": {&pb.TenantRule{GuestsElsewhereTenantIds: []string{"t-2"}}, &pb.TenantRule{}, true},
		"the companies a rule names": {
			&pb.TenantRule{GuestsElsewhere: pb.GuestsElsewhere_GUESTS_ELSEWHERE_NAMED, GuestsElsewhereTenantIds: []string{"t-2"}},
			&pb.TenantRule{GuestsElsewhere: pb.GuestsElsewhere_GUESTS_ELSEWHERE_NAMED}, false,
		},
		"the providers of an address no provider proves": {&pb.TenantRule{AddressProviders: []string{"google"}}, &pb.TenantRule{}, true},
		"the providers of an address": {
			&pb.TenantRule{AddressWays: []pb.Way{pb.Way_WAY_PROVIDER}, AddressProviders: []string{"google"}},
			&pb.TenantRule{AddressWays: []pb.Way{pb.Way_WAY_PROVIDER}}, false,
		},
		"a door of the company's own": {&pb.TenantRule{Ours: &pb.DoorRule{}}, &pb.TenantRule{}, false},
		"a usual door of children": {
			&pb.TenantRule{Children: &pb.DoorRule{}}, &pb.TenantRule{Children: &pb.DoorRule{Address: pb.AddressRule_ADDRESS_RULE_ANY}}, true,
		},
		"who may come in past it": {
			&pb.TenantRule{BreakGlassUserIds: []string{"u-2", "u-1"}}, &pb.TenantRule{BreakGlassUserIds: []string{"u-1", "u-2"}}, true,
		},
		"another who may": {&pb.TenantRule{BreakGlassUserIds: []string{"u-1"}}, &pb.TenantRule{}, false},
		"the networks of a non-human": {
			&pb.TenantRule{NonHuman: &pb.NonHumanRule{Networks: []string{"203.0.113.7"}}},
			&pb.TenantRule{NonHuman: &pb.NonHumanRule{Networks: []string{"203.0.113.7/32"}}}, true,
		},
		"who may add a non-human": {
			&pb.TenantRule{NonHuman: &pb.NonHumanRule{MayAdd: pb.NonHumanAdd_NON_HUMAN_ADD_NOBODY}}, &pb.TenantRule{}, false,
		},
		"whether guests are allowed": {&pb.TenantRule{GuestsAllowed: true}, &pb.TenantRule{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sent, kept := proto.CloneOf(c.sent), proto.CloneOf(c.kept)
			assert.Equal(t, c.same, equal(asSaved(c.sent), asSaved(c.kept)), "%v and %v", asSaved(c.sent), asSaved(c.kept))
			Equal(t, "the rule that was sent", c.sent, sent)
			Equal(t, "the rule that was read", c.kept, kept)
		})
	}
	assert.Nil(t, doorAsSaved(nil))
}

func TestAListIsComparedAsItIsSaved(t *testing.T) {
	t.Parallel()
	assert.Nil(t, listAsSaved(nil, nameAsSaved))
	assert.Nil(t, listAsSaved([]string{"", " "}, nameAsSaved))
	assert.Equal(t, []string{"apple", "google"}, listAsSaved([]string{"Google ", "apple", "GOOGLE", ""}, nameAsSaved))

	assert.Nil(t, waysAsSaved(nil))
	assert.Nil(t, waysAsSaved([]pb.Way{}))
	given := []pb.Way{pb.Way_WAY_PASSKEY, pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PASSKEY}
	saved := waysAsSaved(given)
	assert.True(t, slices.IsSorted(saved))
	assert.ElementsMatch(t, []pb.Way{pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PASSKEY}, saved)
	assert.Equal(t, []pb.Way{pb.Way_WAY_PASSKEY, pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PASSKEY}, given)
}

func TestANetworkIsWrittenInOneForm(t *testing.T) {
	t.Parallel()
	for network, want := range map[string]string{
		"198.51.100.0/24": "198.51.100.0/24", "198.51.100.200/24": "198.51.100.0/24", " 198.51.100.7 ": "198.51.100.7/32",
		"2001:db8::1": "2001:db8::1/128", "2001:DB8:0::/32": "2001:db8::/32", "the office": "the office", "": "",
	} {
		assert.Equal(t, want, networkAsSaved(network), network)
	}
}

func TestAnEntryShowsTooMuch(t *testing.T) {
	t.Parallel()
	const managed, own = pb.AccountKind_ACCOUNT_KIND_MANAGED, pb.AccountKind_ACCOUNT_KIND_PERSONAL
	shown := func(text string) []*pb.AttachedLogin { return []*pb.AttachedLogin{{Id: "a-1", Shown: text}} }
	for name, c := range map[string]struct {
		entry *pb.TenantAddress
		want  string
	}{
		"an address":              {&pb.TenantAddress{Address: "alice@acme.example"}, ""},
		"a member":                {&pb.TenantAddress{Address: "alice@acme.example", UserId: "u-1", IsMember: true, AccountKind: own}, ""},
		"an address at an alias":  {&pb.TenantAddress{Address: "alice@acme.example", Also: []string{"alice@beta.example"}}, ""},
		"an address elsewhere":    {&pb.TenantAddress{Address: "alice@example.com"}, "alice@example.com is on none of its domains"},
		"another one elsewhere":   {&pb.TenantAddress{Address: "alice@acme.example", Also: []string{"alice@example.com"}}, "alice@example.com is on none of its domains"},
		"the account of nobody's": {&pb.TenantAddress{Address: "alice@acme.example", UserId: "u-1", AccountKind: own}, "it names the account of somebody who is no member"},
		"an account it made":      {&pb.TenantAddress{Address: "alice@acme.example", UserId: "u-1", AccountKind: managed}, ""},
		"a login at an account it made": {
			&pb.TenantAddress{Address: "alice@acme.example", UserId: "u-1", AccountKind: managed, Attached: shown("a•••@example.com")}, "",
		},
		"a login in full": {
			&pb.TenantAddress{Address: "alice@acme.example", UserId: "u-1", AccountKind: managed, Attached: shown("alice@example.com")},
			"it shows more of what somebody attached than its owner knows it by",
		},
		"a login at an account of their own": {
			&pb.TenantAddress{Address: "alice@acme.example", UserId: "u-1", IsMember: true, AccountKind: own, Attached: shown("a•••@example.com")},
			"it has what somebody attached to an account of their own",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, notTheirs(c.entry, []string{"acme.example", "beta.example"}))
		})
	}
}

func TestALineIsUnlikely(t *testing.T) {
	t.Parallel()
	began := newClock().Now()
	now := began.Add(time.Hour)
	const (
		noTime    = "which is no time of this journey"
		staffSeen = "it says who of the product's staff did it, or where they were"
		noNetwork = "it names whoever did it, and says no network they came from"
		itsOwn    = "it says where the service was"
	)
	for name, c := range map[string]struct {
		at   time.Time
		line *pb.TenantAuditEvent
		want string
	}{
		"by somebody":                  {began, &pb.TenantAuditEvent{ActorUserId: "u-1", IpAddress: "198.51.100.1"}, ""},
		"by somebody, just now":        {now, &pb.TenantAuditEvent{ActorUserId: "u-1", IpAddress: "2001:db8::1"}, ""},
		"by nobody":                    {began, &pb.TenantAuditEvent{}, ""},
		"by the service itself":        {began, &pb.TenantAuditEvent{ActorUserId: "system"}, ""},
		"by the service, from a place": {began, &pb.TenantAuditEvent{ActorUserId: "system", IpAddress: "198.51.100.1"}, itsOwn},
		"by the product's staff":       {began, &pb.TenantAuditEvent{ActorAddress: "staff"}, ""},
		"too early":                    {began.Add(-time.Millisecond), &pb.TenantAuditEvent{}, noTime},
		"too late":                     {now.Add(time.Millisecond), &pb.TenantAuditEvent{}, noTime},
		"by one of the staff":          {began, &pb.TenantAuditEvent{ActorAddress: "staff", ActorUserId: "u-1"}, staffSeen},
		"by the staff, from an office": {began, &pb.TenantAuditEvent{ActorAddress: "staff", IpAddress: "198.51.100.1"}, staffSeen},
		"from nowhere":                 {began, &pb.TenantAuditEvent{ActorUserId: "u-1"}, noNetwork},
		"from no address":              {began, &pb.TenantAuditEvent{ActorUserId: "u-1", IpAddress: "the office"}, noNetwork},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.line.At = timestamppb.New(c.at)
			got := unlikely(c.line, began, now)
			if c.want == "" {
				assert.Empty(t, got)
				return
			}
			assert.Contains(t, got, c.want)
		})
	}
}

func TestACompanyKnowsAnAddress(t *testing.T) {
	t.Parallel()
	domains := []string{"acme.example"}
	for name, c := range map[string]struct {
		address string
		shown   []string
		knows   bool
	}{
		"on its domain":          {"alice@acme.example", []string{"alice@example.com"}, true},
		"shown":                  {"alice@example.com", []string{"alice@acme.example", "Alice@Example.com"}, true},
		"never shown":            {"alice@example.com", []string{"alice@beta.example"}, false},
		"where none is ever":     {"alice@example.com", nil, true},
		"where only blanks are":  {"alice@example.com", []string{"", ""}, true},
		"a blank beside another": {"alice@example.com", []string{"", "alice@acme.example"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.knows, companyKnows(c.address, c.shown, domains))
		})
	}
}
