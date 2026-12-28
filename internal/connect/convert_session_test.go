package connect

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/store"
)

// callsFilled is a T with something in every field: a text is the name of its field, and no two numbers are the same.
func callsFilled[T any]() T {
	var filled T
	var last int64
	callsFill(reflect.ValueOf(&filled).Elem(), "", &last)
	return filled
}

func callsFill(v reflect.Value, name string, last *int64) {
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			callsFill(v.Field(i), v.Type().Field(i).Name, last)
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		callsFill(v.Index(0), name, last)
	case reflect.String:
		v.SetString(name)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		*last++
		v.SetInt(*last)
	default:
		panic("nothing to fill a " + v.Type().String() + " with")
	}
}

// callsAllArrive checks that every field of what a converter reads changes what it writes, but for those named, which
// change nothing.
func callsAllArrive[T any](t *testing.T, filled T, write func(T) proto.Message, leftOut ...string) {
	t.Helper()
	whole := write(filled)
	for _, field := range reflect.VisibleFields(reflect.TypeFor[T]()) {
		if field.Anonymous {
			continue
		}
		without := filled
		reflect.ValueOf(&without).Elem().FieldByIndex(field.Index).SetZero()
		assert.Equal(t, slices.Contains(leftOut, field.Name), proto.Equal(whole, write(without)), field.Name)
	}
}

// callsAllSet checks that a message has every field of the contract, but for those named.
func callsAllSet(t *testing.T, message proto.Message, unset ...protoreflect.Name) {
	t.Helper()
	m := message.ProtoReflect()
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		assert.Equal(t, !slices.Contains(unset, field.Name()), m.Has(field), string(field.Name()))
	}
}

func callsSame(t *testing.T, want, got proto.Message) {
	t.Helper()
	assert.True(t, proto.Equal(want, got), "want %v\ngot  %v", want, got)
}

func TestSignedInProto(t *testing.T) {
	t.Parallel()
	alice := &identity.User{ID: "alice", Email: "alice@example.com"}
	filled := callsFilled[identity.SignedIn]()
	filled.Opens, filled.SID = identity.OpensAccount, "the session"

	in := signedInProto(filled, alice)
	callsAllSet(t, in)
	callsAllArrive(t, filled, func(s identity.SignedIn) proto.Message { return signedInProto(s, alice) },
		// The account comes beside it, the token names the session, and the steps of the own space are ready to show.
		"UserID", "SID", "Own")
	callsSame(t, accountProto(alice, ""), in.GetUser())
	assert.NotContains(t, prototext.Format(in), filled.SID)

	for name, c := range map[string]struct {
		in   identity.SignedIn
		want *identitypb.SignedIn
	}{
		"no company": {
			identity.SignedIn{AccessToken: "access", RefreshToken: "refresh", ExpiresIn: 900, Opens: identity.OpensAccount, NewAccount: true, OwnWays: 1},
			&identitypb.SignedIn{
				AccessToken: "access", RefreshToken: "refresh", ExpiresIn: 900,
				Opens: identitypb.SessionOpens_SESSION_OPENS_ACCOUNT, NewAccount: true, OwnWays: 1,
			},
		},
		"two places, in their order": {
			identity.SignedIn{
				Opens: identity.OpensAccount, TenantID: "beta", OwnWays: 3, MarkedWays: 2,
				Places: []identity.Place{{TenantID: "beta", Name: "Beta"}, {TenantID: "acme", Name: "Acme"}},
			},
			&identitypb.SignedIn{
				Opens: identitypb.SessionOpens_SESSION_OPENS_ACCOUNT, TenantId: "beta", OwnWays: 3, MarkedWays: 2,
				Tenants: []*identitypb.UserTenant{{TenantId: "beta", Name: "Beta"}, {TenantId: "acme", Name: "Acme"}},
			},
		},
		"the own space is shut": {
			identity.SignedIn{
				Opens:    identity.OpensTenants,
				Own:      identity.Missing{{{Way: identity.WayPasskey}}},
				OwnSteps: []identity.Step{{{Need: identity.Need{Way: identity.WayPasskey}, Name: "Passkey"}}},
			},
			&identitypb.SignedIn{
				Opens:    identitypb.SessionOpens_SESSION_OPENS_TENANTS,
				OwnSteps: []*identitypb.ProofStep{{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PASSKEY, Name: "Passkey"}}}},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, signedInProto(c.in, nil))
		})
	}
}

func TestOpensProto(t *testing.T) {
	t.Parallel()
	words := map[identitypb.SessionOpens]string{
		identitypb.SessionOpens_SESSION_OPENS_ACCOUNT: identity.OpensAccount,
		identitypb.SessionOpens_SESSION_OPENS_TENANTS: identity.OpensTenants,
	}
	for number, name := range identitypb.SessionOpens_name {
		opens := identitypb.SessionOpens(number)
		if opens == identitypb.SessionOpens_SESSION_OPENS_UNSPECIFIED {
			continue
		}
		require.Contains(t, words, opens, name)
		assert.Equal(t, opens, opensProto(words[opens]))
	}
	assert.Equal(t, identitypb.SessionOpens_SESSION_OPENS_UNSPECIFIED, opensProto(""))
	assert.Equal(t, identitypb.SessionOpens_SESSION_OPENS_UNSPECIFIED, opensProto("everything"))
}

func TestPlacesProto(t *testing.T) {
	t.Parallel()
	assert.Empty(t, placesProto(nil))
	places := placesProto([]identity.Place{{TenantID: "beta"}, {TenantID: "acme"}})
	require.Len(t, places, 2)
	assert.Equal(t, "beta", places[0].GetTenantId(), "in the order they came in")
	assert.Equal(t, "acme", places[1].GetTenantId())
}

func TestPlaceProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[identity.Place]()
	callsAllSet(t, placeProto(filled))
	callsAllArrive(t, filled, func(p identity.Place) proto.Message { return placeProto(p) },
		// What these two say is in the steps, or in the place being paused or suspended.
		"Door", "Missing")

	acme := func(change func(*identity.Place)) identity.Place {
		p := identity.Place{TenantID: "acme", Name: "Acme", Role: "admin", Through: "alice@acme.example", LastEnteredAtMs: 1_800_000_000_123}
		change(&p)
		return p
	}
	written := func(change func(*identitypb.UserTenant)) *identitypb.UserTenant {
		p := &identitypb.UserTenant{
			TenantId: "acme", Name: "Acme", Role: "admin", Through: "alice@acme.example",
			LastEnteredAt: timestamppb.New(time.UnixMilli(1_800_000_000_123)),
		}
		change(p)
		return p
	}
	for name, c := range map[string]struct {
		place identity.Place
		want  *identitypb.UserTenant
	}{
		"open": {
			acme(func(p *identity.Place) { p.LogoURL, p.Domain = "https://acme.example/logo.png", "acme.example" }),
			written(func(p *identitypb.UserTenant) {
				p.LogoUrl, p.Domain = "https://acme.example/logo.png", "acme.example"
			}),
		},
		"two steps": {
			acme(func(p *identity.Place) {
				p.Door = door.MoreProofNeeded
				p.Steps = []identity.Step{
					{{Need: identity.Need{Way: identity.WayPasskey}}, {Need: identity.Need{Way: identity.WayAuthenticator, Add: true}}},
					{{Need: identity.Need{Way: identity.WayPhoneCode, IdentifierID: "phone"}, Shown: "+1 555 ••• 0100"}},
				}
			}),
			written(func(p *identitypb.UserTenant) {
				p.Steps = []*identitypb.ProofStep{
					{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PASSKEY}, {Way: identitypb.Way_WAY_AUTHENTICATOR, Add: true}}},
					{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PHONE_CODE, IdentifierId: "phone", Shown: "+1 555 ••• 0100"}}},
				}
			}),
		},
		"one step with no way in it": {
			acme(func(p *identity.Place) { p.Door, p.Steps = door.OtherNetwork, []identity.Step{{}} }),
			written(func(p *identitypb.UserTenant) { p.Steps = []*identitypb.ProofStep{{}} }),
		},
		"paused": {
			acme(func(p *identity.Place) {
				p.Door, p.Paused, p.PausedReason, p.EndsAtMs = door.Ended, true, "ended", 1_800_000_000_000
			}),
			written(func(p *identitypb.UserTenant) {
				p.Paused, p.PausedReason, p.EndsAt = true, "ended", timestamppb.New(time.UnixMilli(1_800_000_000_000))
			}),
		},
		"suspended": {
			acme(func(p *identity.Place) { p.Door, p.Suspended = door.NotAMember, true }),
			written(func(p *identitypb.UserTenant) { p.Suspended = true }),
		},
		"never entered": {
			acme(func(p *identity.Place) { p.LastEnteredAtMs = 0 }),
			written(func(p *identitypb.UserTenant) { p.LastEnteredAt = nil }),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, placeProto(c.place))
		})
	}
}

func TestWayOptionProto(t *testing.T) {
	t.Parallel()
	for way, provided := range map[string]struct {
		pb         identitypb.Way
		provider   string
		connection string
	}{
		identity.WayEmailCode:     {identitypb.Way_WAY_EMAIL_CODE, "", ""},
		identity.WayPhoneCode:     {identitypb.Way_WAY_PHONE_CODE, "", ""},
		identity.WayPassword:      {identitypb.Way_WAY_PASSWORD, "", ""},
		identity.WayPasskey:       {identitypb.Way_WAY_PASSKEY, "", ""},
		identity.WayProvider:      {identitypb.Way_WAY_PROVIDER, "the source", ""},
		identity.WayCompany:       {identitypb.Way_WAY_COMPANY, "", "the source"},
		identity.WayAuthenticator: {identitypb.Way_WAY_AUTHENTICATOR, "", ""},
		identity.WayRecoveryCode:  {identitypb.Way_WAY_RECOVERY_CODE, "", ""},
	} {
		t.Run(way, func(t *testing.T) {
			t.Parallel()
			callsSame(t, &identitypb.WayOption{Way: provided.pb, Provider: provided.provider, ConnectionId: provided.connection},
				wayOptionProto(identity.Option{Need: identity.Need{Way: way, Source: "the source"}}))
		})
	}

	for way, unset := range map[string]protoreflect.Name{identity.WayProvider: "connection_id", identity.WayCompany: "provider"} {
		filled := callsFilled[identity.Option]()
		filled.Way = way
		callsAllSet(t, wayOptionProto(filled), unset)
		callsAllArrive(t, filled, func(o identity.Option) proto.Message { return wayOptionProto(o) })
	}

	for name, c := range map[string]struct {
		option identity.Option
		want   *identitypb.WayOption
	}{
		"a provider": {
			identity.Option{Need: identity.Need{Way: identity.WayProvider, Source: "google", IdentifierID: "login"}, Name: "Google", Shown: "a••••@example.com"},
			&identitypb.WayOption{Way: identitypb.Way_WAY_PROVIDER, Provider: "google", IdentifierId: "login", Name: "Google", Shown: "a••••@example.com"},
		},
		"a company's sign-in": {
			identity.Option{Need: identity.Need{Way: identity.WayCompany, Source: "connection"}, Name: "Acme", LogoURL: "https://acme.example/logo.png"},
			&identitypb.WayOption{Way: identitypb.Way_WAY_COMPANY, ConnectionId: "connection", Name: "Acme", LogoUrl: "https://acme.example/logo.png"},
		},
		"an address with its middle hidden": {
			identity.Option{Need: identity.Need{Way: identity.WayEmailCode, IdentifierID: "address"}, Shown: "a••••@acme.example"},
			&identitypb.WayOption{Way: identitypb.Way_WAY_EMAIL_CODE, IdentifierId: "address", Shown: "a••••@acme.example"},
		},
		"a phone to add first, of two countries": {
			identity.Option{Need: identity.Need{Way: identity.WayPhoneCode, CallingCodes: []string{"44", "1"}, Add: true}},
			&identitypb.WayOption{Way: identitypb.Way_WAY_PHONE_CODE, PhoneCallingCodes: []string{"44", "1"}, Add: true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, wayOptionProto(c.option))
		})
	}
}

// callsShut is what a renewal answers for a closed door of a company.
func callsShut(word string, missing identity.Missing, steps ...identity.Step) error {
	refused := identity.Refuse(connect.CodePermissionDenied, refusal.TenantNotMember, "you may not come in").Until(missing)
	return &session.NotEntered{Refusal: refused, Door: word, Steps: steps}
}

func TestEntryRefused(t *testing.T) {
	t.Parallel()
	phone := func(codes ...string) identity.Need {
		return identity.Need{Way: identity.WayPhoneCode, CallingCodes: codes, Add: true}
	}
	passkey := identity.Need{Way: identity.WayPasskey}
	policy := &identitypb.TenantSelectionRefusedDetails{Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_LOGIN_POLICY}
	notMember := &identitypb.TenantSelectionRefusedDetails{Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER}
	needsProof := func(steps ...*identitypb.ProofStep) *identitypb.TenantSelectionRefusedDetails {
		return &identitypb.TenantSelectionRefusedDetails{
			Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED, Steps: steps,
		}
	}
	needsPhone := func(codes ...string) *identitypb.TenantSelectionRefusedDetails {
		return &identitypb.TenantSelectionRefusedDetails{
			Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_PHONE_VERIFICATION_REQUIRED, PhoneCallingCodes: codes,
		}
	}
	asPasskey := &identitypb.ProofStep{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PASSKEY}}}
	asPhone := func(codes ...string) *identitypb.ProofStep {
		return &identitypb.ProofStep{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PHONE_CODE, PhoneCallingCodes: codes, Add: true}}}
	}

	for name, c := range map[string]struct {
		err          error
		newer, older *identitypb.TenantSelectionRefusedDetails
	}{
		"not a member": {callsShut(door.NotAMember, nil), notMember, notMember},
		"the address is gone": {
			callsShut(door.AddressGone, nil),
			&identitypb.TenantSelectionRefusedDetails{Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ADDRESS_GONE},
			notMember,
		},
		"the place has ended": {
			callsShut(door.Ended, nil),
			&identitypb.TenantSelectionRefusedDetails{Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ENDED},
			notMember,
		},
		"another network": {
			callsShut(door.OtherNetwork, nil),
			&identitypb.TenantSelectionRefusedDetails{Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NETWORK},
			policy,
		},
		"a passkey is missing": {
			callsShut(door.MoreProofNeeded, identity.Missing{{passkey}}, identity.Step{{Need: passkey}}),
			needsProof(asPasskey), policy,
		},
		"nothing they have would do": {callsShut(door.MoreProofNeeded, nil), needsProof(), policy},
		"only a phone is missing": {
			callsShut(door.MoreProofNeeded, identity.Missing{{phone()}}, identity.Step{{Need: phone()}}),
			needsProof(asPhone()), needsPhone(),
		},
		"only a phone is missing, of two countries": {
			callsShut(door.MoreProofNeeded, identity.Missing{{phone("44", "1")}}, identity.Step{{Need: phone("44", "1")}}),
			needsProof(asPhone("44", "1")), needsPhone("44", "1"),
		},
		"one of two phones is missing, each of its countries": {
			callsShut(door.MoreProofNeeded, identity.Missing{{phone("44"), phone("1", "44")}}, identity.Step{{Need: phone("44")}}),
			needsProof(asPhone("44")), needsPhone("44", "1"),
		},
		"a phone or a passkey is missing": {
			callsShut(door.MoreProofNeeded, identity.Missing{{phone("44"), passkey}}, identity.Step{{Need: passkey}}),
			needsProof(asPasskey), policy,
		},
		"a phone and a second step are missing": {
			callsShut(door.MoreProofNeeded, identity.Missing{{phone("44")}, {passkey}}, identity.Step{{Need: phone("44")}}, identity.Step{{Need: passkey}}),
			needsProof(asPhone("44"), asPasskey), policy,
		},
		"past the rule": {
			identity.Refuse(connect.CodePermissionDenied, refusal.EntryPastRule, "you may not come in past the rule"),
			notMember, notMember,
		},
		"no company can be picked": {
			identity.Refuse(connect.CodeFailedPrecondition, refusal.TenantSelectionNotEnabled, "tenant selection is not enabled"),
			&identitypb.TenantSelectionRefusedDetails{Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_ENABLED},
			&identitypb.TenantSelectionRefusedDetails{Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_ENABLED},
		},
		"the company cannot be read": {
			identity.Refuse(connect.CodeUnavailable, refusal.TenantSelectionUnavailable, "the tenant could not be checked"),
			&identitypb.TenantSelectionRefusedDetails{Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNAVAILABLE},
			&identitypb.TenantSelectionRefusedDetails{Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNAVAILABLE},
		},
		"one that was wrapped": {fmt.Errorf("renewing: %w", callsShut(door.NotAMember, nil)), notMember, notMember},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var was *identity.Refusal
			require.ErrorAs(t, c.err, &was)
			missing := was.Missing
			for newer, want := range map[bool]*identitypb.TenantSelectionRefusedDetails{true: c.newer, false: c.older} {
				var refused *identity.Refusal
				require.ErrorAs(t, entryRefused(c.err, newer), &refused)
				callsSame(t, want, refused.Detail)
				assert.Empty(t, refused.Missing, "the steps are not worked out a second time")
				assert.Equal(t, was.Code, refused.Code)
				assert.Equal(t, was.Reason, refused.Reason)
				assert.Equal(t, was.Say, refused.Say)
			}
			assert.Equal(t, missing, was.Missing, "the refusal that came in is not changed")
			assert.Nil(t, was.Detail)
		})
	}
}

func TestEntryRefusedLeavesOthersAsTheyAre(t *testing.T) {
	t.Parallel()
	for name, err := range map[string]error{
		"a token that was used before": identity.Refuse(connect.CodeUnauthenticated, refusal.RefreshTokenReplay, "this refresh token was used before"),
		"an account that is closed":    identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotActive, "the account is not active"),
		"a fault":                      errors.New("the database is gone"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Same(t, err, entryRefused(err, true))
			assert.Same(t, err, entryRefused(err, false))
			var refused *identity.Refusal
			if errors.As(err, &refused) {
				assert.Nil(t, refused.Detail, "nothing says that the token still works")
			}
		})
	}
}

func TestDoorProto(t *testing.T) {
	t.Parallel()
	seen := map[identitypb.TenantSelectionRefusal]string{}
	for _, word := range []string{door.NotAMember, door.MoreProofNeeded, door.AddressGone, door.Ended, door.OtherNetwork} {
		reason := doorProto(word)
		assert.NotEqual(t, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNSPECIFIED, reason, word)
		assert.Empty(t, seen[reason], "%s and %s are told apart", word, seen[reason])
		seen[reason] = word
	}
	assert.Equal(t, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNSPECIFIED, doorProto(""))
}

func TestOlderEntryDetail(t *testing.T) {
	t.Parallel()
	for number, name := range identitypb.TenantSelectionRefusal_name {
		detail := olderEntryDetail(identitypb.TenantSelectionRefusal(number), nil)
		assert.LessOrEqual(t, detail.GetReason(), identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_PHONE_VERIFICATION_REQUIRED,
			"%s is told in a word an older app knows", name)
		assert.Equal(t, number == 0, detail.GetReason() == 0, name)
		assert.Empty(t, detail.GetSteps())
	}
}

func TestOnlyPhone(t *testing.T) {
	t.Parallel()
	phone, passkey := identity.Need{Way: identity.WayPhoneCode, CallingCodes: []string{"44"}}, identity.Need{Way: identity.WayPasskey}
	for name, c := range map[string]struct {
		missing identity.Missing
		codes   []string
		only    bool
	}{
		"nothing":                    {nil, nil, false},
		"a step nothing would do":    {identity.Missing{{}}, nil, false},
		"a phone":                    {identity.Missing{{phone}}, []string{"44"}, true},
		"a phone of any country":     {identity.Missing{{{Way: identity.WayPhoneCode}}}, nil, true},
		"the same country twice":     {identity.Missing{{phone, phone}}, []string{"44"}, true},
		"a phone or a passkey":       {identity.Missing{{phone, passkey}}, nil, false},
		"a phone and a passkey":      {identity.Missing{{phone}, {passkey}}, nil, false},
		"two steps, each of a phone": {identity.Missing{{phone}, {phone}}, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			codes, only := onlyPhone(c.missing)
			assert.Equal(t, c.only, only)
			assert.Equal(t, c.codes, codes)
		})
	}
}

func TestListedProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[session.Listed]()
	callsAllSet(t, listedProto(filled))
	// A session is named by its sid, which is its id as well.
	callsAllArrive(t, filled, func(l session.Listed) proto.Message { return listedProto(l) }, "ID")

	phone := store.LiveSession{
		SID: "the session", DeviceName: "Phone", IPAddress: "192.0.2.7", UserAgent: "phone/1",
		StartedAtMs: 1_800_000_000_000, LastUsedAtMs: 1_800_000_060_000, ExpiresAtMs: 1_800_000_900_000,
	}
	want := &identitypb.Session{
		SessionId: "the session", DeviceName: "Phone", IpAddress: "192.0.2.7", UserAgent: "phone/1",
		CreatedAt:  timestamppb.New(time.UnixMilli(1_800_000_000_000)),
		LastUsedAt: timestamppb.New(time.UnixMilli(1_800_000_060_000)),
		ExpiresAt:  timestamppb.New(time.UnixMilli(1_800_000_900_000)),
	}
	callsSame(t, want, listedProto(session.Listed{LiveSession: phone}))

	want.Current = true
	callsSame(t, want, listedProto(session.Listed{LiveSession: phone, Current: true}))

	phone.LastUsedAtMs, want.LastUsedAt = 0, nil
	callsSame(t, want, listedProto(session.Listed{LiveSession: phone, Current: true}))
}
