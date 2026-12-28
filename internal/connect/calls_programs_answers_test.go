package connect

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
)

// programsCallsContract are the calls of the contract about programs and about the services they act at, with what each
// is asked.
func programsCallsContract(t *testing.T) map[string]protoreflect.MessageDescriptor {
	t.Helper()
	asked := map[string]protoreflect.MessageDescriptor{}
	services := identitypb.File_identity_v1_identity_proto.Services()
	for i := range services.Len() {
		methods := services.Get(i).Methods()
		for j := range methods.Len() {
			name := string(methods.Get(j).Name())
			if strings.Contains(name, "Program") || strings.Contains(name, "ResourceServer") {
				asked[name] = methods.Get(j).Input()
			}
		}
	}
	require.NotEmpty(t, asked)
	return asked
}

// programsCallsSent sends a call by its name as alice, with a request that write fills.
func programsCallsSent(t *testing.T, calls programCalls, name string, write func(asks protoreflect.Message)) (protoreflect.Message, error) {
	t.Helper()
	call := reflect.ValueOf(calls).MethodByName(name)
	require.True(t, call.IsValid(), "%s is served by nobody", name)
	asks := reflect.New(call.Type().In(1).Elem())
	msg := asks.Elem().FieldByName("Msg")
	msg.Set(reflect.New(msg.Type().Elem()))
	write(programsCallsMessage(t, msg))

	out := call.Call([]reflect.Value{reflect.ValueOf(programsCallsAsAlice(t)), asks})
	if err, refused := out[1].Interface().(error); refused {
		return nil, err
	}
	return programsCallsMessage(t, out[0].Elem().FieldByName("Msg")), nil
}

func programsCallsMessage(t *testing.T, v reflect.Value) protoreflect.Message {
	t.Helper()
	message, ok := v.Interface().(proto.Message)
	require.True(t, ok, "%s is no message", v.Type())
	return message.ProtoReflect()
}

// programsCallsFill puts something into every field of a message. A text is the name of its field, no two numbers are the
// same, a list has one, and a word is one that every call takes. Of fields that exclude each other it is the one that
// variant counts to.
func programsCallsFill(m protoreflect.Message, variant int, last *int32) {
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		if one := field.ContainingOneof(); one != nil && one.Fields().Get(variant%one.Fields().Len()).Number() != field.Number() {
			continue
		}
		*last++
		value := func() protoreflect.Value {
			return tenantCallsValue(tenantCallsField{path: string(field.Name()), what: field}, "", 1, *last)
		}
		inside := field.Message() != nil && field.Message().FullName() != "google.protobuf.Timestamp"
		switch {
		case field.IsMap():
			m.Mutable(field).Map().Set(protoreflect.ValueOfString("en").MapKey(), protoreflect.ValueOfString(string(field.Name())))
		case field.IsList() && inside:
			programsCallsFill(m.Mutable(field).List().AppendMutable().Message(), variant, last)
		case field.IsList():
			m.Mutable(field).List().Append(value())
		case inside:
			programsCallsFill(m.Mutable(field).Message(), variant, last)
		default:
			m.Set(field, value())
		}
	}
}

// programsCallsEach calls do with every field of a message, and of the messages in it, by the names that lead there. A
// moment is a value and not a message.
func programsCallsEach(m protoreflect.Message, at string, do func(path string, in protoreflect.Message, field protoreflect.FieldDescriptor)) {
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		path := at + string(field.Name())
		do(path, m, field)
		if field.Message() == nil || field.IsMap() || field.Message().FullName() == "google.protobuf.Timestamp" || !m.Has(field) {
			continue
		}
		if !field.IsList() {
			programsCallsEach(m.Get(field).Message(), path+".", do)
			continue
		}
		list := m.Get(field).List()
		for j := range list.Len() {
			programsCallsEach(list.Get(j).Message(), path+".", do)
		}
	}
}

// programsCallsWhole are calls in front of a service that has something to say for every field of every answer.
func programsCallsWhole() (programCalls, *programsCallsService) {
	const there = "tenant_id" // The company that a filled request names.
	company, program, service := callsFilled[identity.ShownTenant](), programsCallsHelper(), callsFilled[grant.ShownService]()
	company.TenantID = there
	place := callsFilled[grant.ShownPlace]()
	place.TenantID, place.State, place.Missing = there, grant.MoreProof, identity.Missing{{{Way: identity.WayProvider}}}
	provider, connection := callsFilled[identity.Option](), callsFilled[identity.Option]()
	provider.Way, connection.Way = identity.WayProvider, identity.WayCompany

	s := &programsCallsService{
		asking: grant.Asking{
			RequestID: "the request", Revision: 2, Program: &program, Service: service, Places: []grant.ShownPlace{place},
			AnswerHost: "notes.example", ThisComputer: true, ByCode: true, AskedFrom: "192.0.2.7", AskedAtMs: 1000, ExpiresAtMs: 601_000,
		},
		next: "what follows",
		grants: []grant.ShownGrant{{
			Grant: identity.ProgramGrant{
				ID: "g1", UserID: "alice", TenantID: there, MadeAtMs: 1000, MadeFrom: "192.0.2.7", LastUsedAtMs: 2000, EndsAtMs: 9000,
			},
			Program: program, Service: service, ActsAs: &grant.Actor{UserID: "robot", Name: "Night shift"},
		}},
		offered: grant.Offered{Services: []grant.ShownService{service}, ByHand: true, Days: 90},
		company: []grant.CompanyProgram{{
			Program: program, Said: programsCallsWord(identity.ProgramAllowed), Reach: []identity.ProgramReach{callsFilled[identity.ProgramReach]()},
			People: 7, LastUsedAtMs: 9000, Asks: []identity.ProgramAsk{callsFilled[identity.ProgramAsk]()}, Waiting: 1,
		}},
		project: []grant.ProjectProgram{{
			Program: program, Said: programsCallsWord(identity.ProgramVouched), People: 7, Tenants: 3, FirstSeenAtMs: 1000,
			LastUsedAtMs: 9000, CallsItself: "notes-helper",
		}},
		servers: []identity.ResourceServer{programsCallsServer()},
		once:    programsCallsOnce,
		ended:   3,
	}
	return programCalls{
		programs: s,
		offers:   &programsCallsOffers{steps: []identity.Step{{provider, connection}}},
		looks: &programsCallsLooks{
			look: identity.Look{
				Name: "Example", LogoURL: "https://logos.example/mark.png", Color: "#204060", Support: "https://example.com/help",
				TermsURL: "https://example.com/terms", PrivacyURL: "https://example.com/privacy", Languages: []string{"en"},
			},
			companies: map[string]identity.ShownTenant{there: company},
		},
	}, s
}

func TestEveryFieldOfProgramsIsFilled(t *testing.T) {
	t.Parallel()
	contract := programsCallsContract(t)
	assert.Equal(t, len(contract), reflect.TypeFor[programCalls]().NumMethod(), "the calls of the contract, and those that are served")

	for name, asked := range contract {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			t.Run("the answer", func(t *testing.T) {
				t.Parallel()
				calls, _ := programsCallsWhole()
				answer, err := programsCallsSent(t, calls, name, func(asks protoreflect.Message) { programsCallsFill(asks, 0, new(int32)) })
				require.NoError(t, err)
				// A field is filled where any one of a list has it: a way in has a provider or a connection, and never both.
				filled := map[string]bool{}
				programsCallsEach(answer, "", func(path string, in protoreflect.Message, field protoreflect.FieldDescriptor) {
					filled[path] = filled[path] || in.Has(field)
				})
				for path, has := range filled {
					assert.True(t, has, "nothing fills %s", path)
				}
			})

			t.Run("the request", func(t *testing.T) {
				t.Parallel()
				// It takes a request for each of the fields that exclude each other.
				variants := 1
				for i := range asked.Oneofs().Len() {
					variants = max(variants, asked.Oneofs().Get(i).Fields().Len())
				}
				for variant := range variants {
					programsCallsAllReach(t, name, variant)
				}
			})
		})
	}
}

// programsCallsAllReach checks that whatever a request says reaches the service: without any one of its fields the service
// is asked something else, or the call is refused.
func programsCallsAllReach(t *testing.T, name string, variant int) {
	t.Helper()
	calls, s := programsCallsWhole()
	var paths []string
	_, err := programsCallsSent(t, calls, name, func(asks protoreflect.Message) {
		programsCallsFill(asks, variant, new(int32))
		programsCallsEach(asks, "", func(path string, in protoreflect.Message, field protoreflect.FieldDescriptor) {
			if in.Has(field) {
				paths = append(paths, path)
			}
		})
	})
	require.NoError(t, err)

	for _, without := range paths {
		calls, less := programsCallsWhole()
		_, err := programsCallsSent(t, calls, name, func(asks protoreflect.Message) {
			programsCallsFill(asks, variant, new(int32))
			programsCallsEach(asks, "", func(path string, in protoreflect.Message, field protoreflect.FieldDescriptor) {
				if path == without {
					in.Clear(field)
				}
			})
		})
		if err != nil {
			assert.Zero(t, less.times, "%s: the service was asked before the call was refused", without)
			continue
		}
		assert.NotEqual(t, s.asked, less.asked, "%s reaches nobody", without)
	}
}

func TestAListOfFiftyReadsAsAListOfOne(t *testing.T) {
	t.Parallel()
	// filled is a service with so many of each list, in so many companies.
	filled := func(many, companies int) *programsCallsService {
		s := &programsCallsService{grants: programsCallsGrants(many, companies)}
		for range many {
			s.company = append(s.company, grant.CompanyProgram{Program: programsCallsHelper(), Said: programsCallsWord(identity.ProgramAllowed)})
			s.project = append(s.project, grant.ProjectProgram{Program: programsCallsHelper(), Said: programsCallsWord(identity.ProgramVouched)})
		}
		return s
	}
	type reads struct{ service, companies, looks, steps int }
	read := func(t *testing.T, name string, s *programsCallsService) reads {
		t.Helper()
		looks, offers := &programsCallsLooks{companies: programsCallsCompanies}, &programsCallsOffers{}
		answer, err := programsCallsSent(t, programCalls{programs: s, looks: looks, offers: offers}, name,
			func(asks protoreflect.Message) { programsCallsFill(asks, 0, new(int32)) })
		require.NoError(t, err)
		lists := 0
		programsCallsEach(answer, "", func(path string, in protoreflect.Message, field protoreflect.FieldDescriptor) {
			if path == "grants" || path == "programs" {
				lists++
				assert.Equal(t, len(s.grants), in.Get(field).List().Len(), "the whole list is in the answer")
			}
		})
		assert.Equal(t, 1, lists)
		return reads{service: s.times, companies: len(looks.shown), looks: len(looks.looked), steps: len(offers.asked)}
	}

	for name, want := range map[string]reads{
		"ListMyPrograms":          {service: 1, companies: 1},
		"ListTenantProgramGrants": {service: 1, companies: 1},
		"ListTenantPrograms":      {service: 1},
		"ListProjectPrograms":     {service: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, read(t, name, filled(1, 1)), "one")
			assert.Equal(t, want, read(t, name, filled(50, 1)), "fifty in one company")
			assert.Equal(t, want, read(t, name, filled(50, 10)), "fifty in ten")
		})
	}

	t.Run("a company that is gone, and one with no look of its own", func(t *testing.T) {
		t.Parallel()
		grants := programsCallsGrants(2, 2)
		grants[0].Grant.TenantID, grants[1].Grant.TenantID = "gone", "beta"
		said := programsCallsAnswer(t, &programsCallsService{grants: grants}, programCalls.ListMyPrograms, &identitypb.ListMyProgramsRequest{})
		require.Len(t, said.Msg.GetGrants(), 2)
		callsSame(t, &identitypb.TenantLook{TenantId: "gone"}, said.Msg.GetGrants()[0].GetTenant())
		callsSame(t, &identitypb.TenantLook{TenantId: "beta", Name: "Beta"}, said.Msg.GetGrants()[1].GetTenant())
	})
}
