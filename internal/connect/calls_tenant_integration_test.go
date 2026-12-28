package connect

import (
	"context"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// tenantCallsWorld is a project with two companies: acme, which alice owns, and beta, which has a domain that staff
// vouched for. byAlice is the project as alice calls from it, who proved their address and nothing else.
type tenantCallsWorld struct {
	*tenantCallsBench
	project, byAlice context.Context
	acme, beta       string
	alice            tenantCallsHuman
}

// newTenantCallsWorld makes a world of its own for one test, with the project's settings changed by ways, if any.
func newTenantCallsWorld(t *testing.T, ways func(*identity.ProjectWays)) tenantCallsWorld {
	t.Helper()
	if ways == nil {
		ways = func(*identity.ProjectWays) {}
	}
	w := tenantCallsWorld{tenantCallsBench: newTenantCalls(t)}
	w.project = w.tenantCallsBench.project(t, ways)
	w.byAlice, w.acme, w.alice = w.tenantCallsBench.acme(w.project, t)
	w.beta = w.company(w.project, t, "beta")
	w.domain(w.project, t, w.beta, "beta.example", func(row *identity.Domain) { row.VerificationMethod = "staff" })
	return w
}

// changes sends the rule acme has now, changed by change, and returns the refusal.
func (w tenantCallsWorld) changes(ctx context.Context, t *testing.T, change func(*identitypb.SetTenantRuleRequest)) error {
	t.Helper()
	return tenantCallsOnly(ctx, t, w.SetTenantRule, w.asks(ctx, t, w.acme, change).Msg)
}

// adds gives acme a domain that waits for its record, and publishes the record where that is asked for.
func (w tenantCallsWorld) adds(t *testing.T, name string, published bool) *identitypb.Domain {
	t.Helper()
	answer, err := w.CreateDomain(w.byAlice, connect.NewRequest(&identitypb.CreateDomainRequest{TenantId: w.acme, Domain: name}))
	require.NoError(t, err)
	if published {
		w.records[answer.Msg.GetDnsTxtName()] = []string{answer.Msg.GetDnsTxtValue()}
	}
	return answer.Msg.GetDomain()
}

// tenantCallsOnly makes a call that is to be refused and returns the refusal. No answer may come beside it.
func tenantCallsOnly[Q, A any](ctx context.Context, t *testing.T, call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), asked *Q) error {
	t.Helper()
	answer, err := call(ctx, connect.NewRequest(asked))
	assert.Nil(t, answer)
	return err
}

// tenantCallsAt returns the message that holds the field a path leads to, in m or in a message of it.
func tenantCallsAt(m proto.Message, path string) protoreflect.Message {
	in, names := m.ProtoReflect(), strings.Split(path, ".")
	for _, name := range names[:len(names)-1] {
		in = in.Get(in.Descriptor().Fields().ByName(protoreflect.Name(name))).Message()
	}
	return in
}

// TestTenantCallsAnswerWhatWasSaved makes the calls about companies over the real service and tables: what one call
// saves is what the next one shows, and what cannot be is refused with the code, the reason and the detail a page reads.
func TestTenantCallsAnswerWhatWasSaved(t *testing.T) {
	t.Parallel()
	t.Run("a rule with something in every field", tenantCallsRuleIsKept)
	t.Run("a domain from its claim to its end", tenantCallsDomainIsKept)

	refusals := slices.Concat(
		tenantCallsCompanyRefusals(), tenantCallsRoleRefusals(), tenantCallsRuleRefusals(), tenantCallsClaimRefusals(),
		tenantCallsDomainRefusals(), tenantCallsAddressRefusals(), tenantCallsGroupRefusals(),
	)
	for _, tt := range refusals {
		t.Run("refused: "+tt.name, func(t *testing.T) {
			t.Parallel()
			w := newTenantCallsWorld(t, tt.ways)
			tenantCallsSays(t, tt.call(t, w), tt.code, tt.reason, tt.detail)
		})
	}
}

// tenantCallsWholeRule is a rule for acme with something in every field, written the way it is kept. Alice passes it with
// a passkey from their network: they belong by an address of acme's, so the door that judges them is ours.
func tenantCallsWholeRule(w tenantCallsWorld, groupID string) *identitypb.TenantRule {
	return &identitypb.TenantRule{
		TenantId: w.acme,
		Members: &identitypb.DoorRule{
			Ways:          []identitypb.Way{identitypb.Way_WAY_EMAIL_CODE, identitypb.Way_WAY_PASSKEY},
			Address:       identitypb.AddressRule_ADDRESS_RULE_ANY,
			TwoSteps:      true,
			VerifiedPhone: true, PhoneCallingCodes: []string{"1", "44"},
			AgainAfterSeconds: 43_200, OwnWayToo: true, Networks: []string{"198.51.100.0/24"},
			TakesStepsOfTenantIds: []string{w.beta},
		},
		Guests: &identitypb.DoorRule{
			Ways:      []identitypb.Way{identitypb.Way_WAY_EMAIL_CODE, identitypb.Way_WAY_PROVIDER},
			Providers: []string{"google"}, Address: identitypb.AddressRule_ADDRESS_RULE_ANY, IdleSeconds: 3600,
		},
		Ours: &identitypb.DoorRule{
			Ways: []identitypb.Way{
				identitypb.Way_WAY_EMAIL_CODE, identitypb.Way_WAY_PHONE_CODE, identitypb.Way_WAY_PASSKEY, identitypb.Way_WAY_PROVIDER,
			},
			Providers: []string{"google"}, Address: identitypb.AddressRule_ADDRESS_RULE_THE_ONE_THEY_BELONG_BY,
			TwoSteps: true, AgainAfterSeconds: 28_800, IdleSeconds: 7200, Networks: []string{"192.0.2.0/24"},
			TakesOtherTenantsSteps: true,
		},
		Children: &identitypb.DoorRule{
			Ways:    []identitypb.Way{identitypb.Way_WAY_PASSWORD},
			Address: identitypb.AddressRule_ADDRESS_RULE_ANY, AgainAfterSeconds: 600,
		},
		Groups: []*identitypb.GroupRule{{GroupId: groupID, Rule: &identitypb.DoorRule{
			Ways:    []identitypb.Way{identitypb.Way_WAY_PASSKEY},
			Address: identitypb.AddressRule_ADDRESS_RULE_ON_OUR_DOMAINS, TwoSteps: true,
		}}},
		GuestsAllowed:   true,
		GuestsElsewhere: identitypb.GuestsElsewhere_GUESTS_ELSEWHERE_NAMED, GuestsElsewhereTenantIds: []string{w.beta},
		GuestsEndAfterDays:  30,
		AppPasswordsAllowed: true,
		PasswordMinLength:   12,
		AddressWays:         []identitypb.Way{identitypb.Way_WAY_EMAIL_CODE, identitypb.Way_WAY_PROVIDER},
		AddressProviders:    []string{"google"},
		NonHuman: &identitypb.NonHumanRule{
			MayAdd: identitypb.NonHumanAdd_NON_HUMAN_ADD_MEMBERS, MaxKeyAgeSeconds: 2_592_000,
			Networks: []string{"203.0.113.0/24"}, OwnerWithinSeconds: 7200,
		},
		BreakGlassUserIds:     []string{w.alice.id},
		AttachedPhonesAllowed: true, AttachedAddressesAllowed: true,
		Programs: &identitypb.ProgramRule{
			Allowed: identitypb.ProgramsAllowed_PROGRAMS_ALLOWED_LISTED, ChangesAllowed: true, LongestSeconds: 86_400,
			TokensByHandAllowed: true, CodesAllowed: true, AnyNetwork: true, NonHumanAllowed: true, GuestsAllowed: true,
			GroupIds: []string{groupID},
		},
	}
}

// tenantCallsRuleIsKept saves a whole rule and reads it back. A field that somebody adds to the message and forgets here,
// in a converter or in the table fails it by its name.
func tenantCallsRuleIsKept(t *testing.T) {
	t.Parallel()
	w := newTenantCallsWorld(t, nil)
	w.passkey(w.project, t, w.alice, true)
	groupID := identity.NewID()
	added, err := store.NewGroups(w.db).Add(w.project, store.Group{
		ID: groupID, ProjectID: identity.ProjectOf(w.project).ID, TenantID: w.acme, Name: "Crew", CreatedBy: w.alice.id,
		CreatedAtMs: tenantCallsLongAgo, UpdatedAtMs: tenantCallsLongAgo,
	})
	require.NoError(t, err)
	require.True(t, added)

	sent := tenantCallsWholeRule(w, groupID)
	want := proto.CloneOf(sent)
	want.Version, want.UpdatedAt, want.UpdatedBy = 1, msToTimestamp(tenantCallsNow), w.alice.id
	fields := tenantCallsFields(want.ProtoReflect().Descriptor(), "")
	filled := map[protoreflect.FullName]bool{}
	for _, field := range fields {
		if tenantCallsAt(want, field.path).Has(field.what) {
			filled[field.what.FullName()] = true
		}
	}
	for _, field := range fields {
		require.True(t, filled[field.what.FullName()], "nothing is saved in %s, so nobody would see it lost", field.path)
	}
	isKept := func(t *testing.T, got *identitypb.TenantRule) {
		t.Helper()
		for _, field := range fields {
			kept, shown := tenantCallsAt(want, field.path).Get(field.what), tenantCallsAt(got, field.path).Get(field.what)
			assert.True(t, kept.Equal(shown), "%s\nwant %v\ngot  %v", field.path, kept, shown)
		}
	}

	saved, err := w.SetTenantRule(w.byAlice, connect.NewRequest(&identitypb.SetTenantRuleRequest{
		TenantId: w.acme, Rule: sent, BreakGlassUserIds: []string{w.alice.id}, SetBreakGlassUserIds: true,
	}))
	require.NoError(t, err)
	assert.True(t, saved.Msg.GetSaved())
	isKept(t, saved.Msg.GetRule())

	shown, err := w.GetTenantRule(w.byAlice, connect.NewRequest(&identitypb.GetTenantRuleRequest{TenantId: w.acme}))
	require.NoError(t, err)
	isKept(t, shown.Msg.GetRule())

	// What was read says the same when it is sent back, so nothing is saved a second time.
	again, err := w.SetTenantRule(w.byAlice, w.asks(w.byAlice, t, w.acme, func(*identitypb.SetTenantRuleRequest) {}))
	require.NoError(t, err)
	assert.True(t, again.Msg.GetSaved())
	isKept(t, again.Msg.GetRule())
}

// tenantCallsDomainIsKept takes a domain through every status it can have. After each call the list says of it what the
// answer said.
func tenantCallsDomainIsKept(t *testing.T) {
	t.Parallel()
	w := newTenantCallsWorld(t, nil)
	listed := func(t *testing.T, name string) *identitypb.Domain {
		t.Helper()
		answer, err := w.ListTenantDomains(w.byAlice, connect.NewRequest(&identitypb.ListTenantDomainsRequest{TenantId: w.acme}))
		require.NoError(t, err)
		for _, domain := range answer.Msg.GetDomains() {
			if domain.GetDomain() == name {
				return domain
			}
		}
		return nil
	}

	added, err := w.CreateDomain(w.byAlice, connect.NewRequest(&identitypb.CreateDomainRequest{
		TenantId: w.acme, Domain: "first.example", VerificationMethod: "dns_txt",
	}))
	require.NoError(t, err)
	want := &identitypb.Domain{
		Id: added.Msg.GetDomain().GetId(), TenantId: w.acme, Domain: "first.example", VerificationMethod: "dns_txt",
		Status: "pending", CreatedAt: msToTimestamp(tenantCallsNow), UpdatedAt: msToTimestamp(tenantCallsNow),
	}
	require.NotEmpty(t, want.GetId())
	callsSame(t, want, added.Msg.GetDomain())
	callsSame(t, want, listed(t, "first.example"))

	asked := &identitypb.VerifyDomainRequest{TenantId: w.acme, DomainId: want.GetId()}
	err = tenantCallsOnly(w.byAlice, t, w.VerifyDomain, asked)
	tenantCallsSays(t, err, connect.CodePermissionDenied, refusal.DomainRecordNotPublished, nil)
	want.Status = "failed"
	callsSame(t, want, listed(t, "first.example"))

	w.records[added.Msg.GetDnsTxtName()] = []string{added.Msg.GetDnsTxtValue()}
	for _, name := range []string{"dan", "erin", "frank"} {
		w.human(w.project, t, name, name+"@first.example")
	}
	err = tenantCallsOnly(w.byAlice, t, w.VerifyDomain, asked)
	tenantCallsSays(t, err, connect.CodeFailedPrecondition, refusal.DomainWaitsForStaff,
		&identitypb.DomainNeedsStaffDetails{AddressesInUse: 3})
	want.Status = "waiting"
	callsSame(t, want, listed(t, "first.example"))

	verified, err := w.VerifyDomain(tenantCallsStaff(w.project), connect.NewRequest(asked))
	require.NoError(t, err)
	want.Status, want.VerificationMethod, want.VerifiedAt = "verified", "staff", msToTimestamp(tenantCallsNow)
	callsSame(t, want, verified.Msg.GetDomain())
	callsSame(t, want, listed(t, "first.example"))

	main := listed(t, "acme.example")
	require.NotNil(t, main)
	aliased, err := w.SetDomainAlias(w.byAlice, connect.NewRequest(&identitypb.SetDomainAliasRequest{
		TenantId: w.acme, DomainId: want.GetId(), AliasOfDomainId: main.GetId(),
	}))
	require.NoError(t, err)
	want.AliasOfDomainId = main.GetId()
	callsSame(t, want, aliased.Msg.GetDomain())
	callsSame(t, want, listed(t, "first.example"))
	assert.Zero(t, aliased.Msg.GetJoined(), "nobody had an address on both")

	removed, err := w.RemoveDomain(w.byAlice, connect.NewRequest(&identitypb.RemoveDomainRequest{TenantId: w.acme, DomainId: want.GetId()}))
	require.NoError(t, err)
	assert.Equal(t, int32(3), removed.Msg.GetAddressesTakenBack())
	assert.Nil(t, listed(t, "first.example"))
	callsSame(t, main, listed(t, "acme.example"))
}

// tenantCallsRefusal is a call that cannot be, in a world of its own. detail is nil where the refusal carries none.
type tenantCallsRefusal struct {
	name   string
	ways   func(*identity.ProjectWays)
	call   func(t *testing.T, w tenantCallsWorld) error
	code   connect.Code
	reason refusal.Reason
	detail proto.Message
}

func tenantCallsCompanyRefusals() []tenantCallsRefusal {
	makes := func(t *testing.T, w tenantCallsWorld, asked *identitypb.CreateTenantRequest) error {
		t.Helper()
		return tenantCallsOnly(w.byAlice, t, w.CreateTenant, asked)
	}
	made := func(t *testing.T, w tenantCallsWorld, asked *identitypb.CreateTenantRequest) {
		t.Helper()
		_, err := w.CreateTenant(w.byAlice, connect.NewRequest(asked))
		require.NoError(t, err)
	}
	return []tenantCallsRefusal{
		{
			name: "a company without a name",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return makes(t, w, &identitypb.CreateTenantRequest{Name: " "})
			},
			code: connect.CodeInvalidArgument, reason: refusal.TenantNameInvalid,
		},
		{
			name: "a company where the staff make them",
			ways: func(ways *identity.ProjectWays) { ways.Companies = "staff" },
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return makes(t, w, &identitypb.CreateTenantRequest{Name: "Gamma"})
			},
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMadeHere,
		},
		{
			name: "a company of the staff's in a project without any",
			ways: func(ways *identity.ProjectWays) { ways.Companies = "none" },
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return tenantCallsOnly(tenantCallsStaff(w.project), t, w.AdminCreateTenant, &identitypb.AdminCreateTenantRequest{Name: "Gamma"})
			},
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMadeHere,
		},
		{
			name: "one company more than somebody may make",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				w.limits.MadeMost = 1
				made(t, w, &identitypb.CreateTenantRequest{Name: "Gamma"})
				return makes(t, w, &identitypb.CreateTenantRequest{Name: "Delta"})
			},
			code: connect.CodeResourceExhausted, reason: refusal.TenantTooManyMade,
		},
		{
			name: "a company by an address that is not theirs",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return makes(t, w, &identitypb.CreateTenantRequest{Name: "Gamma", IdentifierId: "somebody else's"})
			},
			code: connect.CodeFailedPrecondition, reason: refusal.TenantMakerNeedsAddress,
		},
		{
			name: "another company with a request id that was used",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				made(t, w, &identitypb.CreateTenantRequest{Name: "Gamma", ClientRequestId: "first"})
				return makes(t, w, &identitypb.CreateTenantRequest{Name: "Delta", ClientRequestId: "first"})
			},
			code: connect.CodeAlreadyExists, reason: refusal.RequestIDReused,
		},
		{
			name: "a request id that cannot be kept",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return makes(t, w, &identitypb.CreateTenantRequest{Name: "Gamma", ClientRequestId: "two\nlines"})
			},
			code: connect.CodeInvalidArgument, reason: refusal.RequestIDInvalid,
		},
		{
			name: "a cursor nobody was given",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return tenantCallsOnly(tenantCallsStaff(w.project), t, w.AdminListTenants, &identitypb.AdminListTenantsRequest{Cursor: "no cursor"})
			},
			code: connect.CodeInvalidArgument, reason: refusal.TenantCursorInvalid,
		},
		{
			name: "a time that ends before it begins",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return tenantCallsOnly(w.byAlice, t, w.ListTenantAuditEvents, &identitypb.ListTenantAuditEventsRequest{
					TenantId: w.acme, From: msToTimestamp(tenantCallsNow), To: msToTimestamp(tenantCallsLongAgo),
				})
			},
			code: connect.CodeInvalidArgument, reason: refusal.TenantRequestInvalid,
		},
		{
			name: "a company there is not",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return tenantCallsOnly(tenantCallsStaff(w.project), t, w.AdminGetTenant, &identitypb.AdminGetTenantRequest{TenantId: "nobody's"})
			},
			code: connect.CodeNotFound, reason: refusal.TenantUnknown,
		},
		{
			name: "a company suspended without a word why",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return tenantCallsOnly(tenantCallsUnexplained(w.project), t, w.AdminSuspendTenant, &identitypb.AdminSuspendTenantRequest{TenantId: w.acme})
			},
			code: connect.CodeInvalidArgument, reason: refusal.TenantReasonInvalid,
		},
		{
			name: "a company suspended that nobody has claimed",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				latent := w.company(w.project, t, "latent", tenantCallsStatus("latent"))
				return tenantCallsOnly(tenantCallsStaff(w.project), t, w.AdminSuspendTenant, &identitypb.AdminSuspendTenantRequest{TenantId: latent})
			},
			code: connect.CodeFailedPrecondition, reason: refusal.TenantLatent,
		},
		{
			name: "a company restored that nobody answers for",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				empty := w.company(w.project, t, "empty", tenantCallsStatus("suspended"))
				return tenantCallsOnly(tenantCallsStaff(w.project), t, w.AdminRestoreTenant, &identitypb.AdminRestoreTenantRequest{TenantId: empty})
			},
			code: connect.CodeFailedPrecondition, reason: refusal.TenantUnanswered,
		},
	}
}

func tenantCallsRoleRefusals() []tenantCallsRefusal {
	hands := func(ctx context.Context, t *testing.T, w tenantCallsWorld, userID string) error {
		t.Helper()
		return tenantCallsOnly(ctx, t, w.TransferTenantOwnership, &identitypb.TransferTenantOwnershipRequest{TenantId: w.acme, UserId: userID})
	}
	gives := func(t *testing.T, w tenantCallsWorld, userID, role string) error {
		t.Helper()
		return tenantCallsOnly(w.byAlice, t, w.SetTenantMemberRole, &identitypb.SetTenantMemberRoleRequest{
			TenantId: w.acme, UserId: userID, Role: role,
		})
	}
	return []tenantCallsRefusal{
		{
			name: "a company handed to whoever has it",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return hands(w.byAlice, t, w, w.alice.id)
			},
			code: connect.CodeInvalidArgument, reason: refusal.TenantRequestInvalid,
		},
		{
			name: "a company handed to a stranger",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return hands(w.byAlice, t, w, w.human(w.project, t, "carol", "carol@example.com").id)
			},
			code: connect.CodeNotFound, reason: refusal.RoleTargetUnknown,
		},
		{
			name: "a company handed over by somebody who does not own it any more",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				bob := w.belongs(w.project, t, w.acme, "bob", "bob@acme.example", identity.RoleAdmin)
				return hands(tenantCallsBy(w.project, bob), t, w, w.alice.id)
			},
			code: connect.CodeAborted, reason: refusal.TenantChangedMeanwhile,
		},
		{
			name: "another role for an owner",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return gives(t, w, w.alice.id, identity.RoleMember)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetOwner,
		},
		{
			name: "an admin who may not sign in",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				bob := w.belongs(w.project, t, w.acme, "bob", "bob@acme.example", identity.RoleMember)
				_, err := w.db.Exec(w.project, `UPDATE users SET status = $2 WHERE id = $1`, bob.id, identity.StatusDeactivated)
				require.NoError(t, err)
				return gives(t, w, bob.id, identity.RoleAdmin)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetUnfit,
		},
	}
}

func tenantCallsRuleRefusals() []tenantCallsRefusal {
	onlyBy := func(way identitypb.Way) func(*identitypb.SetTenantRuleRequest) {
		return func(m *identitypb.SetTenantRuleRequest) { m.Rule.Members.Ways = []identitypb.Way{way} }
	}
	longer := func(m *identitypb.SetTenantRuleRequest) { m.Rule.PasswordMinLength = 12 }
	return []tenantCallsRefusal{
		{
			name: "a rule that takes shorter passwords than the project",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return w.changes(w.byAlice, t, func(m *identitypb.SetTenantRuleRequest) { m.Rule.PasswordMinLength = 3 })
			},
			code: connect.CodeInvalidArgument, reason: refusal.RuleInvalid,
		},
		{
			name: "a field of a rule that is the staff's",
			ways: func(ways *identity.ProjectWays) { ways.AdminsMayChange = []string{"guests.ways"} },
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return w.changes(w.byAlice, t, longer)
			},
			code: connect.CodePermissionDenied, reason: refusal.RuleFieldFixed,
		},
		{
			name: "a rule that was saved meanwhile",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				before := w.asks(w.byAlice, t, w.acme, func(m *identitypb.SetTenantRuleRequest) { m.Rule.PasswordMinLength = 14 })
				_, err := w.SetTenantRule(w.byAlice, w.asks(w.byAlice, t, w.acme, longer))
				require.NoError(t, err)
				return tenantCallsOnly(w.byAlice, t, w.SetTenantRule, before.Msg)
			},
			code: connect.CodeAborted, reason: refusal.RuleStale,
		},
		{
			name: "nothing but the company's own sign-in, which it has not",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return w.changes(w.byAlice, t, onlyBy(identitypb.Way_WAY_COMPANY))
			},
			code: connect.CodeFailedPrecondition, reason: refusal.RuleNeedsConnection,
		},
		{
			name: "somebody past the rule who owns nothing",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				bob := w.belongs(w.project, t, w.acme, "bob", "bob@acme.example", identity.RoleMember)
				return w.changes(w.byAlice, t, func(m *identitypb.SetTenantRuleRequest) {
					m.BreakGlassUserIds, m.SetBreakGlassUserIds = []string{bob.id}, true
				})
			},
			code: connect.CodeFailedPrecondition, reason: refusal.RuleBreakGlassNotOwner,
		},
		{
			name: "nothing but the company's own sign-in, and no owner with two steps for the day it is broken",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				added, err := store.NewSignInConnections(w.db).Add(w.project, identity.SignInConnection{
					ID: identity.NewID(), ProjectID: identity.ProjectOf(w.project).ID, TenantID: w.acme, Name: "Acme",
					Protocol: "oidc", Settings: []byte(`{}`), State: "on", Version: 1, CreatedBy: w.alice.id,
					CreatedAtMs: tenantCallsLongAgo,
				})
				require.NoError(t, err)
				require.True(t, added)
				return w.changes(w.byAlice, t, func(m *identitypb.SetTenantRuleRequest) {
					onlyBy(identitypb.Way_WAY_COMPANY)(m)
					m.BreakGlassUserIds, m.SetBreakGlassUserIds = []string{w.alice.id}, true
				})
			},
			code: connect.CodeFailedPrecondition, reason: refusal.RuleNeedsBreakGlass,
		},
		{
			name: "a rule of the staff's that no owner passes",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return w.changes(tenantCallsStaff(w.project), t, onlyBy(identitypb.Way_WAY_PASSKEY))
			},
			code: connect.CodeFailedPrecondition, reason: refusal.RuleNoOwnerLeft,
		},
		{
			// The steps are written into the detail where the call ends, from what the refusal says is missing.
			name: "a rule its writer passes once they prove more",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				w.passkey(w.project, t, w.alice, false)
				return w.changes(w.byAlice, t, onlyBy(identitypb.Way_WAY_PASSKEY))
			},
			code: connect.CodeFailedPrecondition, reason: refusal.RuleCallerShutOut, detail: &identitypb.MoreProofNeededDetails{},
		},
		{
			name: "a rule its writer passes from nowhere near",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return w.changes(w.byAlice, t, func(m *identitypb.SetTenantRuleRequest) {
					m.Rule.Members.Networks = []string{"198.51.100.0/24"}
				})
			},
			code: connect.CodeFailedPrecondition, reason: refusal.RuleCallerShutOut,
		},
		{
			name: "one try more than a day has",
			ways: func(ways *identity.ProjectWays) { ways.RuleTriesADay = 1 },
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				try := w.asks(w.byAlice, t, w.acme, func(m *identitypb.SetTenantRuleRequest) {
					longer(m)
					m.TryOnly = true
				})
				_, err := w.SetTenantRule(w.byAlice, try)
				require.NoError(t, err)
				return tenantCallsOnly(w.byAlice, t, w.SetTenantRule, try.Msg)
			},
			code: connect.CodeResourceExhausted, reason: refusal.RuleTriedTooOften,
		},
	}
}

// tenantCallsClaimRefusals are about a domain a company says is its own.
func tenantCallsClaimRefusals() []tenantCallsRefusal {
	claims := func(domain, method string) func(*testing.T, tenantCallsWorld) error {
		return func(t *testing.T, w tenantCallsWorld) error {
			t.Helper()
			return tenantCallsOnly(w.byAlice, t, w.CreateDomain, &identitypb.CreateDomainRequest{
				TenantId: w.acme, Domain: domain, VerificationMethod: method,
			})
		}
	}
	return []tenantCallsRefusal{
		{
			name: "what is no domain", call: claims("no domain", ""),
			code: connect.CodeInvalidArgument, reason: refusal.DomainInvalid,
		},
		{
			name: "a public mail provider's domain", call: claims("mail.example", ""),
			code: connect.CodeInvalidArgument, reason: refusal.DomainPublicMail,
		},
		{
			name: "a domain in a way there is not", call: claims("first.example", "by hand"),
			code: connect.CodeInvalidArgument, reason: refusal.DomainMethodNotOffered,
		},
		{
			name: "a domain by mail", call: claims("first.example", "email"),
			code: connect.CodeUnimplemented, reason: refusal.DomainMethodNotOffered,
		},
		{
			name: "a domain under one of the product's own", call: claims("acme.boxes.example", ""),
			ways: func(ways *identity.ProjectWays) { ways.MailDomains = []string{"boxes.example"} },
			code: connect.CodePermissionDenied, reason: refusal.DomainOfTheProduct,
		},
		{
			name: "a domain where the staff verify them", call: claims("first.example", ""),
			ways: func(ways *identity.ProjectWays) { ways.DomainsVerifiedBy = "staff" },
			code: connect.CodePermissionDenied, reason: refusal.DomainWaitsForStaff,
		},
		{
			name: "a domain the company has", call: claims("acme.example", ""),
			code: connect.CodeAlreadyExists, reason: refusal.DomainAlreadyAdded,
		},
		{
			name: "a domain another company has", call: claims("beta.example", ""),
			code: connect.CodeAlreadyExists, reason: refusal.DomainElsewhere,
		},
		{
			name: "one claim more than a company has",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				w.limits.AttemptsMost = 1
				w.adds(t, "first.example", false)
				return claims("second.example", "")(t, w)
			},
			code: connect.CodeResourceExhausted, reason: refusal.DomainTooManyAttempts,
		},
		{
			name: "a domain without its record",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return tenantCallsOnly(w.byAlice, t, w.VerifyDomain, &identitypb.VerifyDomainRequest{
					TenantId: w.acme, DomainId: w.adds(t, "first.example", false).GetId(),
				})
			},
			code: connect.CodePermissionDenied, reason: refusal.DomainRecordNotPublished,
		},
		{
			name: "a domain many others use",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				for _, name := range []string{"dan", "erin", "frank"} {
					w.human(w.project, t, name, name+"@first.example")
				}
				return tenantCallsOnly(w.byAlice, t, w.VerifyDomain, &identitypb.VerifyDomainRequest{
					TenantId: w.acme, DomainId: w.adds(t, "first.example", true).GetId(),
				})
			},
			code: connect.CodeFailedPrecondition, reason: refusal.DomainWaitsForStaff,
			detail: &identitypb.DomainNeedsStaffDetails{AddressesInUse: 3},
		},
	}
}

// tenantCallsDomainRefusals are about a domain a company has.
func tenantCallsDomainRefusals() []tenantCallsRefusal {
	stands := func(t *testing.T, w tenantCallsWorld, domainID, main string, swap bool) error {
		t.Helper()
		return tenantCallsOnly(w.byAlice, t, w.SetDomainAlias, &identitypb.SetDomainAliasRequest{
			TenantId: w.acme, DomainId: domainID, AliasOfDomainId: main, Swap: swap,
		})
	}
	marks := func(w tenantCallsWorld, domainID string, here bool) *identitypb.SetDomainMailboxesRequest {
		return &identitypb.SetDomainMailboxesRequest{TenantId: w.acme, DomainId: domainID, MailboxesHere: here}
	}
	ofAcme := func(t *testing.T, w tenantCallsWorld) string {
		t.Helper()
		answer, err := w.ListTenantDomains(w.byAlice, connect.NewRequest(&identitypb.ListTenantDomainsRequest{TenantId: w.acme}))
		require.NoError(t, err)
		require.Len(t, answer.Msg.GetDomains(), 1)
		return answer.Msg.GetDomains()[0].GetId()
	}
	return []tenantCallsRefusal{
		{
			name: "a domain the company has not",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return tenantCallsOnly(w.byAlice, t, w.VerifyDomain, &identitypb.VerifyDomainRequest{TenantId: w.acme, DomainId: "nobody's"})
			},
			code: connect.CodeNotFound, reason: refusal.DomainUnknown,
		},
		{
			name: "a domain given up that people belong by",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				domainID := w.domain(w.project, t, w.acme, "first.example")
				w.belongs(w.project, t, w.acme, "bob", "bob@first.example", identity.RoleMember)
				w.belongs(w.project, t, w.acme, "carol", "carol@first.example", identity.RoleMember)
				w.belongs(w.project, t, w.acme, "dan", "dan@first.example", identity.RoleGuest)
				return tenantCallsOnly(w.byAlice, t, w.RemoveDomain, &identitypb.RemoveDomainRequest{TenantId: w.acme, DomainId: domainID})
			},
			code: connect.CodeFailedPrecondition, reason: refusal.DomainInUse,
			detail: &identitypb.DomainInUseDetails{Members: 2, Guests: 1},
		},
		{
			name: "an alias that is not verified",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				main := ofAcme(t, w)
				return stands(t, w, w.adds(t, "first.example", false).GetId(), main, false)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.DomainNotVerified,
		},
		{
			name: "an alias of itself",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				main := ofAcme(t, w)
				return stands(t, w, main, main, false)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.DomainAliasInvalid,
		},
		{
			name: "a swap with nothing",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return stands(t, w, ofAcme(t, w), "", true)
			},
			code: connect.CodeInvalidArgument, reason: refusal.TenantRequestInvalid,
		},
		{
			name: "an alias on which another has the same name",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				main := ofAcme(t, w)
				alias := w.domain(w.project, t, w.acme, "first.example")
				w.human(w.project, t, "kim", "alice@first.example")
				return stands(t, w, alias, main, false)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.DomainAliasNamesHeld,
			detail: &identitypb.DomainAliasRefusedDetails{Addresses: []string{"alice@first.example"}},
		},
		{
			name: "what the product said of the mailboxes, taken back by the company",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				w.passkey(w.project, t, w.alice, true)
				domainID := ofAcme(t, w)
				_, err := w.SetDomainMailboxes(tenantCallsStaff(w.project), connect.NewRequest(marks(w, domainID, true)))
				require.NoError(t, err)
				return tenantCallsOnly(w.byAlice, t, w.SetDomainMailboxes, marks(w, domainID, false))
			},
			code: connect.CodePermissionDenied, reason: refusal.MailboxesNotYours,
		},
		{
			name: "mailboxes that open with this login, and no owner with another way",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return tenantCallsOnly(w.byAlice, t, w.SetDomainMailboxes, marks(w, ofAcme(t, w), true))
			},
			code: connect.CodeFailedPrecondition, reason: refusal.RuleNoOwnerLeft,
		},
		{
			name: "mailboxes that open with this login, said by somebody who came in by one",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				w.passkey(w.project, t, w.alice, false)
				return tenantCallsOnly(w.byAlice, t, w.SetDomainMailboxes, marks(w, ofAcme(t, w), true))
			},
			code: connect.CodeFailedPrecondition, reason: refusal.RuleCallerShutOut, detail: &identitypb.MoreProofNeededDetails{},
		},
	}
}

func tenantCallsAddressRefusals() []tenantCallsRefusal {
	gives := func(t *testing.T, w tenantCallsWorld, userID, address string) error {
		t.Helper()
		return tenantCallsOnly(w.byAlice, t, w.GiveAddress, &identitypb.GiveAddressRequest{TenantId: w.acme, UserId: userID, Address: address})
	}
	return []tenantCallsRefusal{
		{
			name: "an address on a domain that is not the company's",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return gives(t, w, w.alice.id, "alice@first.example")
			},
			code: connect.CodeFailedPrecondition, reason: refusal.AddressNotOurs,
		},
		{
			name: "an address for a stranger",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return gives(t, w, w.human(w.project, t, "carol", "carol@example.com").id, "carol@acme.example")
			},
			code: connect.CodeNotFound, reason: refusal.AddressTargetUnknown,
		},
		{
			name: "an address somebody has",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				bob := w.belongs(w.project, t, w.acme, "bob", "bob@acme.example", identity.RoleMember)
				w.human(w.project, t, "carol", "carol@acme.example")
				return gives(t, w, bob.id, "carol@acme.example")
			},
			code: connect.CodeAlreadyExists, reason: refusal.AddressHeld,
		},
	}
}

// tenantCallsGroupRefusals are about the groups of a project, which its staff keep.
func tenantCallsGroupRefusals() []tenantCallsRefusal {
	makes := func(t *testing.T, w tenantCallsWorld, asked *identitypb.CreateGroupRequest) error {
		t.Helper()
		return tenantCallsOnly(tenantCallsStaff(w.project), t, w.CreateGroup, asked)
	}
	return []tenantCallsRefusal{
		{
			name: "a group without a name",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return makes(t, w, &identitypb.CreateGroupRequest{})
			},
			code: connect.CodeInvalidArgument, reason: refusal.GroupInvalid,
		},
		{
			name: "a company's group among the project's",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return makes(t, w, &identitypb.CreateGroupRequest{Name: "Crew", TenantId: w.acme})
			},
			code: connect.CodeInvalidArgument, reason: refusal.GroupInvalid,
		},
		{
			name: "a group there is not",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				return tenantCallsOnly(tenantCallsStaff(w.project), t, w.DeleteGroup, &identitypb.DeleteGroupRequest{GroupId: "nobody's"})
			},
			code: connect.CodeNotFound, reason: refusal.GroupUnknown,
		},
		{
			name: "a group of a name that is taken",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				w.group(tenantCallsStaff(w.project), t, "Crew")
				return makes(t, w, &identitypb.CreateGroupRequest{Name: "Crew"})
			},
			code: connect.CodeAlreadyExists, reason: refusal.GroupNameTaken,
		},
		{
			name: "somebody in a group who is not there",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				ctx := tenantCallsStaff(w.project)
				return tenantCallsOnly(ctx, t, w.AddGroupMember, &identitypb.AddGroupMemberRequest{
					GroupId: w.group(ctx, t, "Crew"), UserId: "nobody",
				})
			},
			code: connect.CodeNotFound, reason: refusal.GroupAccountUnknown,
		},
		{
			name: "a non-human identity put into a group by another",
			call: func(t *testing.T, w tenantCallsWorld) error {
				t.Helper()
				groupID := w.group(tenantCallsStaff(w.project), t, "Crew")
				robot := w.human(w.project, t, "robot", "robot@example.com")
				_, err := w.db.Exec(w.project, `UPDATE users SET identity_kind = $2, owner_user_id = $3 WHERE id = $1`,
					robot.id, identity.UserKindNonHuman, w.alice.id)
				require.NoError(t, err)
				byAnother := identity.WithCaller(w.project, identity.Caller{
					Procedure: "a call", UserID: "another robot", ProjectID: identity.ProjectOf(w.project).ID,
					Claims: identity.Claims{Kind: identity.ClaimNonHuman},
				})
				return tenantCallsOnly(byAnother, t, w.AddGroupMember, &identitypb.AddGroupMemberRequest{GroupId: groupID, UserId: robot.id})
			},
			code: connect.CodePermissionDenied, reason: refusal.GroupAccountUnknown,
		},
	}
}
