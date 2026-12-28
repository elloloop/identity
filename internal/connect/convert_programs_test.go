package connect

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// programsCallsCompanies are how two companies are shown. Beta saved no look of its own.
var programsCallsCompanies = map[string]identity.ShownTenant{
	"acme": {TenantID: "acme", Name: "Acme", Domain: "acme.example", LogoURL: "https://logos.example/acme.png", Version: 2, Live: true},
	"beta": {TenantID: "beta", Name: "Beta", Live: true},
}

// programsCallsHelper is a program with something in every field.
func programsCallsHelper() grant.ShownProgram {
	program := callsFilled[grant.ShownProgram]()
	program.KnownBy = identity.ProgramByAddress
	return program
}

// programsCallsSaid is programOut of a program that it can say.
func programsCallsSaid(t *testing.T, program grant.ShownProgram) *identitypb.Program {
	t.Helper()
	said, err := programOut(program)
	require.NoError(t, err)
	return said
}

// programsCallsWord is what somebody said of a program.
func programsCallsWord(word string) *identity.ProgramWord {
	return &identity.ProgramWord{
		ProjectID: "the project", TenantID: "acme", ClientID: "ClientID", Word: word, Reach: json.RawMessage(`[]`), Name: "Notes Helper",
		LogoURL: "https://logos.example/helper.png", Note: "Good for the whole team.", Revision: 4, SetBy: "dora", SetAtMs: 5000,
	}
}

// programsCallsServer is a service as its table has it, with something in every field.
func programsCallsServer() identity.ResourceServer {
	return identity.ResourceServer{
		ProjectID: "the project", ID: "service-1", Resource: "https://notes.example/api", SecretSHA256: []byte("the digest"),
		CreatedAtMs: 1000, SecretSetAtMs: 2000, Name: "Notes",
		Scopes: json.RawMessage(`[{"scope":"notes.read","labels":{"en":"Read your notes"}},` +
			`{"scope":"notes.write","labels":{"en":"Change your notes","fr":"Modifier vos notes"},"changes":true,"by_default":true}]`),
		Places: identity.PlacesTenants, NonHuman: true, Revision: 3, UpdatedBy: "dora", UpdatedAtMs: 3000,
	}
}

// programsCallsSettings is what programsCallsServer says of itself, in the words of the contract.
func programsCallsSettings() *identitypb.ResourceServerSettings {
	return &identitypb.ResourceServerSettings{
		Name: "Notes", Places: identitypb.ProgramPlaces_PROGRAM_PLACES_TENANTS, NonHuman: true,
		Scopes: []*identitypb.ResourceServerScope{
			{Scope: "notes.read", Labels: map[string]string{"en": "Read your notes"}},
			{
				Scope: "notes.write", Labels: map[string]string{"en": "Change your notes", "fr": "Modifier vos notes"},
				Changes: true, ByDefault: true,
			},
		},
	}
}

// programsCallsServerOut is programsCallsServer as the contract writes it.
func programsCallsServerOut() *identitypb.ResourceServer {
	return &identitypb.ResourceServer{
		ResourceServerId: "service-1", Resource: "https://notes.example/api", CreatedAtMs: 1000, SecretSetAtMs: 2000,
		Settings: programsCallsSettings(), Revision: 3,
	}
}

// programsCallsSaved is what programsCallsSettings asks package grant to keep.
func programsCallsSaved() *grant.ServiceSettings {
	return &grant.ServiceSettings{
		Name: "Notes", Places: identity.PlacesTenants, NonHuman: true,
		Scopes: []identity.ServiceScope{
			{Scope: "notes.read", Labels: map[string]string{"en": "Read your notes"}},
			{
				Scope: "notes.write", Labels: map[string]string{"en": "Change your notes", "fr": "Modifier vos notes"},
				Changes: true, ByDefault: true,
			},
		},
	}
}

func TestProgramOut(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		program grant.ShownProgram
		want    *identitypb.Program
	}{
		"by its address": {
			grant.ShownProgram{
				ClientID: "https://notes.example/client.json", Name: "Notes Helper", KnownBy: identity.ProgramByAddress, Host: "notes.example",
			},
			&identitypb.Program{
				ClientId: "https://notes.example/client.json", Name: "Notes Helper", Host: "notes.example",
				KnownBy: identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_ADDRESS,
			},
		},
		"by registering itself": {
			grant.ShownProgram{ClientID: "reg_1", Name: "Notes Helper", KnownBy: identity.ProgramByRegistration},
			&identitypb.Program{
				ClientId: "reg_1", Name: "Notes Helper", KnownBy: identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_REGISTRATION,
			},
		},
		"an app of a company": {
			grant.ShownProgram{
				ClientID: "app-1", Name: "Planner", KnownBy: identity.ProgramByApp, LogoURL: "https://logos.example/planner.png", TenantID: "acme",
			},
			&identitypb.Program{
				ClientId: "app-1", Name: "Planner", LogoUrl: "https://logos.example/planner.png", TenantId: "acme",
				KnownBy: identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_APP,
			},
		},
		"a token by hand": {
			grant.ShownProgram{Name: "Nightly report", KnownBy: programMadeByHand},
			&identitypb.Program{Name: "Nightly report", KnownBy: identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_PERSON},
		},
		"one that is gone": {
			grant.ShownProgram{ClientID: "app-1", Name: "app-1"},
			&identitypb.Program{ClientId: "app-1", Name: "app-1"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, programsCallsSaid(t, c.program))
		})
	}

	callsAllSet(t, programsCallsSaid(t, programsCallsHelper()))
	callsAllArrive(t, programsCallsHelper(), func(p grant.ShownProgram) proto.Message { return programsCallsSaid(t, p) })
	for number, word := range identitypb.ProgramKnownBy_name {
		if number != 0 {
			assert.Contains(t, programsKnownBy, identitypb.ProgramKnownBy(number), word)
		}
	}

	program, err := programOut(grant.ShownProgram{ClientID: "app-1", KnownBy: "hearsay"})
	requireAsksFault(t, err)
	assert.Nil(t, program)
}

func TestProgramServiceOut(t *testing.T) {
	t.Parallel()
	callsSame(t, &identitypb.ProgramService{
		Resource: "https://notes.example/api", Name: "Notes",
		Scopes: []*identitypb.ProgramScope{
			{Scope: "notes.read", Label: "Read your notes"},
			{Scope: "notes.write", Label: "Change your notes", Changes: true},
		},
	}, programServiceOut(grant.ShownService{
		Resource: "https://notes.example/api", Name: "Notes",
		Scopes: []grant.ShownScope{
			{Scope: "notes.read", Label: "Read your notes"},
			{Scope: "notes.write", Label: "Change your notes", Changes: true},
		},
	}))
	callsSame(t, &identitypb.ProgramService{Resource: "urn:notes", Name: "Notes"},
		programServiceOut(grant.ShownService{Resource: "urn:notes", Name: "Notes"}))

	filled := callsFilled[grant.ShownService]()
	callsAllSet(t, programServiceOut(filled))
	callsAllArrive(t, filled, func(s grant.ShownService) proto.Message { return programServiceOut(s) })
	callsAllArrive(t, callsFilled[grant.ShownScope](), func(s grant.ShownScope) proto.Message {
		return programServiceOut(grant.ShownService{Scopes: []grant.ShownScope{s}})
	})
}

func TestPlaceOut(t *testing.T) {
	t.Parallel()
	for state, want := range map[grant.State]identitypb.ProgramPlaceState{
		grant.Open:       identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN,
		grant.MoreProof:  identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF,
		grant.AskAdmin:   identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN,
		grant.AskedAdmin: identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASKED,
		grant.Refused:    identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED,
		99:               identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED,
	} {
		assert.Equal(t, want, placeOut(grant.ShownPlace{State: state}, nil, nil).GetState(), "state %d", state)
	}

	for name, c := range map[string]struct {
		tenantID string
		want     *identitypb.TenantLook
	}{
		"the own space": {"", nil},
		"a company": {"acme", &identitypb.TenantLook{
			TenantId: "acme", Name: "Acme", Domain: "acme.example", LogoUrl: "https://logos.example/acme.png", Version: 2,
		}},
		"a company that has no look yet": {"beta", &identitypb.TenantLook{TenantId: "beta", Name: "Beta"}},
		"a company that is gone":         {"gone", &identitypb.TenantLook{TenantId: "gone"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			place := placeOut(grant.ShownPlace{TenantID: c.tenantID, State: grant.Open}, programsCallsCompanies, nil)
			callsSame(t, &identitypb.ProgramPlace{Tenant: c.want, State: identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN}, place)
			assert.Equal(t, c.want == nil, place.GetTenant() == nil, "nothing but the own space has no company")
		})
	}

	filled := callsFilled[grant.ShownPlace]()
	write := func(p grant.ShownPlace) proto.Message {
		return placeOut(p, programsCallsCompanies, []*identitypb.ProofStep{edgePasswordOrPasskeyProto()})
	}
	callsAllSet(t, write(filled))
	callsAllArrive(t, filled, write,
		// What the caller can use for it comes beside it.
		"Missing")
}

func TestAskingOut(t *testing.T) {
	t.Parallel()
	program := programsCallsHelper()
	whole := grant.Asking{
		RequestID: "the request", Revision: 2, Program: &program, Service: callsFilled[grant.ShownService](),
		Places:     []grant.ShownPlace{{State: grant.Open}},
		AnswerHost: "notes.example", ThisComputer: true, ByCode: true, AskedFrom: "192.0.2.7", AskedAtMs: 1000, ExpiresAtMs: 601_000,
	}
	tenantCallsNoneEmpty(t, whole)
	places := []*identitypb.ProgramPlace{{State: identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN}}
	look := &identitypb.Look{Name: "Example"}
	write := func(t *testing.T, asking grant.Asking) *identitypb.GetAskingProgramResponse {
		t.Helper()
		message, err := askingOut(asking, places, look)
		require.NoError(t, err)
		return message
	}
	want := &identitypb.GetAskingProgramResponse{
		RequestId: "the request", Revision: 2, Program: programsCallsSaid(t, program), Service: programServiceOut(whole.Service),
		Places: places, AnswerHost: "notes.example", ThisComputer: true, ByCode: true, AskedFrom: "192.0.2.7",
		AskedAt: timestamppb.New(time.UnixMilli(1000)), ExpiresAt: timestamppb.New(time.UnixMilli(601_000)), Look: look,
	}

	t.Run("a whole one", func(t *testing.T) {
		t.Parallel()
		callsSame(t, want, write(t, whole))
		callsAllSet(t, want)
		callsAllArrive(t, whole, func(a grant.Asking) proto.Message { return write(t, a) },
			// They come beside it, with their companies and their steps.
			"Places")
	})

	t.Run("one with no program", func(t *testing.T) {
		t.Parallel()
		stranger := whole
		stranger.Program = nil
		said := write(t, stranger)
		callsAllSet(t, said, "program", "service", "answer_host", "this_computer")
		callsSame(t, look, said.GetLook())
	})

	t.Run("a code, with where it was asked from", func(t *testing.T) {
		t.Parallel()
		code := whole
		code.AnswerHost, code.ThisComputer = "", false
		said := write(t, code)
		callsAllSet(t, said, "answer_host", "this_computer")
		assert.True(t, said.GetByCode())
		assert.Equal(t, "192.0.2.7", said.GetAskedFrom())
	})

	t.Run("a program known in no way that the contract has", func(t *testing.T) {
		t.Parallel()
		unknown := whole
		unknown.Program = &grant.ShownProgram{KnownBy: "hearsay"}
		message, err := askingOut(unknown, places, look)
		requireAsksFault(t, err)
		assert.Nil(t, message)
	})
}

func TestGrantsOut(t *testing.T) {
	t.Parallel()
	program := programsCallsHelper()
	service := grant.ShownService{Resource: "https://notes.example/api", Name: "Notes"}
	own := grant.ShownGrant{Grant: identity.ProgramGrant{ID: "g1", UserID: "alice", MadeAtMs: 1000}, Program: program, Service: service}
	acme := grant.ShownGrant{
		Grant: identity.ProgramGrant{
			ID: "g2", UserID: "alice", TenantID: "acme", ActsAsUserID: "robot", MadeAtMs: 2000, MadeFrom: "192.0.2.7", LastUsedAtMs: 3000,
			EndsAtMs: 9000,
		},
		Program: program, Service: service, ActsAs: &grant.Actor{UserID: "robot", Name: "Night shift"},
	}
	beta := grant.ShownGrant{
		Grant: identity.ProgramGrant{ID: "g3", UserID: "alice", TenantID: "beta", MadeAtMs: 3000}, Program: program, Service: service,
	}

	t.Run("the own space, two companies and an identity", func(t *testing.T) {
		t.Parallel()
		looks := &programsCallsLooks{companies: programsCallsCompanies}
		said, err := programCalls{looks: looks}.grantsOut(t.Context(), []grant.ShownGrant{own, acme, beta})
		require.NoError(t, err)
		require.Len(t, said, 3)
		callsSame(t, &identitypb.ProgramGrant{
			GrantId: "g1", UserId: "alice", Program: programsCallsSaid(t, program), Service: programServiceOut(service),
			MadeAt: timestamppb.New(time.UnixMilli(1000)),
		}, said[0])
		assert.Nil(t, said[0].GetLastUsedAt(), "never used")
		assert.Nil(t, said[0].GetEndsAt(), "no end")
		callsSame(t, &identitypb.ProgramGrant{
			GrantId: "g2", UserId: "alice", Program: programsCallsSaid(t, program), Service: programServiceOut(service),
			Tenant: tenantLookOut(programsCallsCompanies["acme"]), ActsAs: &identitypb.ProgramActor{UserId: "robot", Name: "Night shift"},
			MadeAt: timestamppb.New(time.UnixMilli(2000)), MadeFrom: "192.0.2.7", LastUsedAt: timestamppb.New(time.UnixMilli(3000)),
			EndsAt: timestamppb.New(time.UnixMilli(9000)),
		}, said[1])
		callsAllSet(t, said[1])
		callsSame(t, &identitypb.TenantLook{TenantId: "beta", Name: "Beta"}, said[2].GetTenant())
		assert.Equal(t, [][]string{{"acme", "beta"}}, looks.shown)
	})

	t.Run("fifty read their companies once", func(t *testing.T) {
		t.Parallel()
		looks := &programsCallsLooks{companies: programsCallsCompanies}
		said, err := programCalls{looks: looks}.grantsOut(t.Context(), programsCallsGrants(50, 10))
		require.NoError(t, err)
		require.Len(t, said, 50)
		require.Len(t, looks.shown, 1)
		assert.Len(t, looks.shown[0], 10)
		for i, g := range said {
			assert.Equal(t, "g"+strconv.Itoa(i), g.GetGrantId(), "they stay in their order")
		}
	})

	t.Run("none reads nothing", func(t *testing.T) {
		t.Parallel()
		looks := &programsCallsLooks{}
		for _, grants := range [][]grant.ShownGrant{nil, {own}} {
			said, err := programCalls{looks: looks}.grantsOut(t.Context(), grants)
			require.NoError(t, err)
			assert.Len(t, said, len(grants))
		}
		assert.Empty(t, looks.shown)
	})

	t.Run("the companies do not read", func(t *testing.T) {
		t.Parallel()
		said, err := programCalls{looks: &programsCallsLooks{shownErr: errProgramsCallsDown}}.grantsOut(t.Context(), []grant.ShownGrant{acme})
		require.ErrorIs(t, err, errProgramsCallsDown)
		assert.Nil(t, said)
	})

	t.Run("a program known in no way that the contract has", func(t *testing.T) {
		t.Parallel()
		said, err := programCalls{looks: &programsCallsLooks{}}.grantsOut(t.Context(),
			[]grant.ShownGrant{own, {Program: grant.ShownProgram{KnownBy: "hearsay"}}})
		requireAsksFault(t, err)
		assert.Nil(t, said)
	})
}

func TestGrantEndMs(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		at   *timestamppb.Timestamp
		want int64
	}{
		"none named":          {nil, 0},
		"a moment":            {timestamppb.New(time.UnixMilli(1_900_000_000_123)), 1_900_000_000_123},
		"the first of all":    {&timestamppb.Timestamp{}, 1},
		"long before all now": {&timestamppb.Timestamp{Seconds: -5}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, grantEndMs(c.at))
		})
	}
}

func TestTenantProgramOut(t *testing.T) {
	t.Parallel()
	whole := grant.CompanyProgram{
		Program: programsCallsHelper(), Said: programsCallsWord(identity.ProgramAllowed),
		Reach:  []identity.ProgramReach{{Resource: "https://notes.example/api", Scopes: []string{"notes.read"}}},
		People: 7, LastUsedAtMs: 9000, Waiting: 21,
		Asks: []identity.ProgramAsk{
			{ProjectID: "the project", TenantID: "acme", ClientID: "ClientID", UserID: "alice", Note: "For my notes.", AskedAtMs: 6000},
			{ProjectID: "the project", TenantID: "acme", ClientID: "ClientID", UserID: "bob", AskedAtMs: 5000},
		},
	}
	want := &identitypb.TenantProgram{
		Program: programsCallsSaid(t, whole.Program), Word: identitypb.ProgramWord_PROGRAM_WORD_ALLOWED,
		Reach: []*identitypb.ProgramReach{{Resource: "https://notes.example/api", Scopes: []string{"notes.read"}}},
		Note:  "Good for the whole team.", SetBy: "dora", SetAt: timestamppb.New(time.UnixMilli(5000)), Revision: 4,
		People: 7, LastUsedAt: timestamppb.New(time.UnixMilli(9000)), Waiting: 21,
		Wishes: []*identitypb.ProgramWish{
			{UserId: "alice", Note: "For my notes.", AskedAt: timestamppb.New(time.UnixMilli(6000))},
			{UserId: "bob", AskedAt: timestamppb.New(time.UnixMilli(5000))},
		},
	}
	refused, silent := whole, whole
	refused.Said, refused.Reach = programsCallsWord(identity.ProgramRefused), nil
	silent.Said, silent.Reach = nil, nil
	write := func(p grant.CompanyProgram) proto.Message {
		said, err := tenantProgramOut(p)
		require.NoError(t, err)
		return said
	}

	callsSame(t, want, write(whole))
	callsAllSet(t, want)
	callsAllArrive(t, whole, write)

	want = proto.CloneOf(want)
	want.Word, want.Reach = identitypb.ProgramWord_PROGRAM_WORD_REFUSED, nil
	callsSame(t, want, write(refused))
	callsAllSet(t, write(silent), "word", "reach", "note", "set_by", "set_at", "revision")

	programsCallsWordsKnown(t, func(program grant.ShownProgram, said *identity.ProgramWord) (proto.Message, error) {
		return tenantProgramOut(grant.CompanyProgram{Program: program, Said: said})
	})
}

func TestProjectProgramOut(t *testing.T) {
	t.Parallel()
	whole := grant.ProjectProgram{
		Program: programsCallsHelper(), Said: programsCallsWord(identity.ProgramVouched),
		People: 7, Tenants: 3, FirstSeenAtMs: 1000, LastUsedAtMs: 9000, CallsItself: "notes-helper",
	}
	want := &identitypb.ProjectProgram{
		Program: programsCallsSaid(t, whole.Program), Word: identitypb.ProgramWord_PROGRAM_WORD_VOUCHED,
		Note: "Good for the whole team.", SetBy: "dora", SetAt: timestamppb.New(time.UnixMilli(5000)), Revision: 4,
		People: 7, Tenants: 3, FirstSeenAt: timestamppb.New(time.UnixMilli(1000)), LastUsedAt: timestamppb.New(time.UnixMilli(9000)),
		CallsItself: "notes-helper",
	}
	refused, silent := whole, whole
	refused.Said, silent.Said = programsCallsWord(identity.ProgramRefused), nil
	write := func(p grant.ProjectProgram) proto.Message {
		said, err := projectProgramOut(p)
		require.NoError(t, err)
		return said
	}

	callsSame(t, want, write(whole))
	callsAllSet(t, want)
	callsAllArrive(t, whole, write)

	want = proto.CloneOf(want)
	want.Word = identitypb.ProgramWord_PROGRAM_WORD_REFUSED
	callsSame(t, want, write(refused))
	callsAllSet(t, write(silent), "word", "note", "set_by", "set_at", "revision")

	programsCallsWordsKnown(t, func(program grant.ShownProgram, said *identity.ProgramWord) (proto.Message, error) {
		return projectProgramOut(grant.ProjectProgram{Program: program, Said: said})
	})
}

// programsCallsWordsKnown checks that a program somebody said something of is written only in words that the contract has.
func programsCallsWordsKnown(t *testing.T, write func(grant.ShownProgram, *identity.ProgramWord) (proto.Message, error)) {
	t.Helper()
	for number, word := range identitypb.ProgramWord_name {
		if number != 0 {
			assert.Contains(t, programWords, identitypb.ProgramWord(number), word)
		}
	}
	for _, word := range []string{"perhaps", ""} {
		_, err := write(programsCallsHelper(), programsCallsWord(word))
		requireAsksFault(t, err)
	}
	_, err := write(grant.ShownProgram{KnownBy: "hearsay"}, nil)
	requireAsksFault(t, err)
}

func TestProgramWordIn(t *testing.T) {
	t.Parallel()
	company, staff := []string{identity.ProgramAllowed, identity.ProgramRefused}, []string{identity.ProgramVouched, identity.ProgramRefused}
	for name, c := range map[string]struct {
		word identitypb.ProgramWord
		may  []string
		want string
		// refused is whether the word is none that the caller has.
		refused bool
	}{
		"a company allows":          {word: identitypb.ProgramWord_PROGRAM_WORD_ALLOWED, may: company, want: identity.ProgramAllowed},
		"a company refuses":         {word: identitypb.ProgramWord_PROGRAM_WORD_REFUSED, may: company, want: identity.ProgramRefused},
		"a company takes it back":   {word: identitypb.ProgramWord_PROGRAM_WORD_UNSPECIFIED, may: company},
		"a company vouches":         {word: identitypb.ProgramWord_PROGRAM_WORD_VOUCHED, may: company, refused: true},
		"a company, a new word":     {word: tenantCallsUnknown, may: company, refused: true},
		"the staff vouch":           {word: identitypb.ProgramWord_PROGRAM_WORD_VOUCHED, may: staff, want: identity.ProgramVouched},
		"the staff refuse":          {word: identitypb.ProgramWord_PROGRAM_WORD_REFUSED, may: staff, want: identity.ProgramRefused},
		"the staff take it back":    {word: identitypb.ProgramWord_PROGRAM_WORD_UNSPECIFIED, may: staff},
		"the staff allow":           {word: identitypb.ProgramWord_PROGRAM_WORD_ALLOWED, may: staff, refused: true},
		"the staff, a new word":     {word: tenantCallsUnknown, may: staff, refused: true},
		"the staff, a word below 0": {word: -1, may: staff, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			word, err := programWordIn(c.word, c.may...)
			assert.Equal(t, c.want, word)
			if !c.refused {
				require.NoError(t, err)
				return
			}
			refused := tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramWordInvalid)
			assert.Contains(t, refused.Say, "word must be "+c.may[0]+" or "+c.may[1])
		})
	}
}

func TestReachIn(t *testing.T) {
	t.Parallel()
	assert.Empty(t, reachOf(nil))
	assert.Equal(t, []identity.ProgramReach{
		{Resource: "https://notes.example/api", Scopes: []string{"notes.read", "notes.write"}},
		{Resource: "urn:calendar"},
	}, reachOf([]*identitypb.ProgramReach{
		{Resource: "https://notes.example/api", Scopes: []string{"notes.read", "notes.write"}},
		{Resource: "urn:calendar"},
	}))
}

func TestReachOut(t *testing.T) {
	t.Parallel()
	write := func(reach ...identity.ProgramReach) proto.Message {
		return &identitypb.TenantProgram{Reach: reachProto(reach)}
	}
	callsSame(t, &identitypb.TenantProgram{}, write())
	callsSame(t, &identitypb.TenantProgram{Reach: []*identitypb.ProgramReach{
		{Resource: "https://notes.example/api", Scopes: []string{"notes.read", "notes.write"}},
		{Resource: "urn:calendar"},
	}}, write(
		identity.ProgramReach{Resource: "https://notes.example/api", Scopes: []string{"notes.read", "notes.write"}},
		identity.ProgramReach{Resource: "urn:calendar"},
	))
	callsAllArrive(t, callsFilled[identity.ProgramReach](), func(r identity.ProgramReach) proto.Message { return write(r) })
}

func TestWhichOf(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		named programsNamed
		want  grant.Which
	}{
		"mine, one": {
			&identitypb.EndMyProgramsRequest{Which: &identitypb.EndMyProgramsRequest_GrantId{GrantId: "g1"}}, grant.Which{GrantID: "g1"},
		},
		"mine, of a program": {
			&identitypb.EndMyProgramsRequest{Which: &identitypb.EndMyProgramsRequest_ClientId{ClientId: "app-1"}},
			grant.Which{ClientID: "app-1"},
		},
		"mine, all": {&identitypb.EndMyProgramsRequest{Which: &identitypb.EndMyProgramsRequest_All{All: true}}, grant.Which{All: true}},
		"mine, all is false": {
			&identitypb.EndMyProgramsRequest{Which: &identitypb.EndMyProgramsRequest_All{All: false}}, grant.Which{},
		},
		"mine, nothing": {&identitypb.EndMyProgramsRequest{}, grant.Which{}},
		"a company's, one": {
			&identitypb.EndTenantProgramsRequest{Which: &identitypb.EndTenantProgramsRequest_GrantId{GrantId: "g1"}},
			grant.Which{GrantID: "g1"},
		},
		"a company's, of a program": {
			&identitypb.EndTenantProgramsRequest{Which: &identitypb.EndTenantProgramsRequest_ClientId{ClientId: "app-1"}},
			grant.Which{ClientID: "app-1"},
		},
		"a company's, of a person": {
			&identitypb.EndTenantProgramsRequest{Which: &identitypb.EndTenantProgramsRequest_UserId{UserId: "alice"}},
			grant.Which{UserID: "alice"},
		},
		"a company's, all": {
			&identitypb.EndTenantProgramsRequest{Which: &identitypb.EndTenantProgramsRequest_All{All: true}}, grant.Which{All: true},
		},
		"a company's, nothing": {&identitypb.EndTenantProgramsRequest{TenantId: "acme", Reason: "It is not safe."}, grant.Which{}},
		"a project's, one": {
			&identitypb.EndProjectProgramsRequest{Which: &identitypb.EndProjectProgramsRequest_GrantId{GrantId: "g1"}},
			grant.Which{GrantID: "g1"},
		},
		"a project's, of a program": {
			&identitypb.EndProjectProgramsRequest{Which: &identitypb.EndProjectProgramsRequest_ClientId{ClientId: "app-1"}},
			grant.Which{ClientID: "app-1"},
		},
		"a project's, of a person": {
			&identitypb.EndProjectProgramsRequest{Which: &identitypb.EndProjectProgramsRequest_UserId{UserId: "alice"}},
			grant.Which{UserID: "alice"},
		},
		"a project's, nothing": {&identitypb.EndProjectProgramsRequest{ProjectId: "the project"}, grant.Which{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, whichOf(c.named))
		})
	}

	// A way to name grants that the contract gets later may not be read as naming nothing.
	for _, m := range []proto.Message{
		&identitypb.EndMyProgramsRequest{}, &identitypb.EndTenantProgramsRequest{}, &identitypb.EndProjectProgramsRequest{},
	} {
		ways := m.ProtoReflect().Descriptor().Oneofs().ByName("which").Fields()
		for i := range ways.Len() {
			named, way := proto.Clone(m), ways.Get(i)
			value := protoreflect.ValueOfString("somebody")
			if way.Kind() == protoreflect.BoolKind {
				value = protoreflect.ValueOfBool(true)
			}
			named.ProtoReflect().Set(way, value)
			which, ok := named.(programsNamed)
			require.True(t, ok)
			assert.NotZero(t, whichOf(which), string(way.FullName()))
		}
	}
}

func TestSettingsIn(t *testing.T) {
	t.Parallel()
	settings, err := settingsIn(programsCallsSettings())
	require.NoError(t, err)
	assert.Equal(t, programsCallsSaved(), settings)
	tenantCallsNoneEmpty(t, *settings)

	settings, err = settingsIn(nil)
	require.NoError(t, err)
	assert.Nil(t, settings, "nothing sent is not the same as a service with nothing in it")

	settings, err = settingsIn(&identitypb.ResourceServerSettings{})
	require.NoError(t, err)
	assert.Equal(t, &grant.ServiceSettings{Scopes: []identity.ServiceScope{}, Places: identity.PlacesBoth}, settings)

	for number, word := range identitypb.ProgramPlaces_name {
		assert.Contains(t, programPlaces, identitypb.ProgramPlaces(number), word)
	}
	settings, err = settingsIn(&identitypb.ResourceServerSettings{Places: tenantCallsUnknown})
	assert.Nil(t, settings)
	assert.Contains(t, tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ServiceInvalid).Say, "settings.places")
}

func TestServerOut(t *testing.T) {
	t.Parallel()
	tenantCallsNoneEmpty(t, programsCallsServer())
	server, err := serverOut(programsCallsServer())
	require.NoError(t, err)
	callsSame(t, programsCallsServerOut(), server)
	callsAllSet(t, server)
	callsAllArrive(t, programsCallsServer(), func(row identity.ResourceServer) proto.Message {
		server, err := serverOut(row)
		if err != nil {
			return &identitypb.ResourceServer{} // Without a word for its places a service is not shown at all.
		}
		return server
	},
		// Whoever reads the list knows the project, and who changed a service last is in the audit log.
		"ProjectID", "UpdatedBy", "UpdatedAtMs",
		// What is kept of the secret is nobody's to see.
		"SecretSHA256")

	for name, c := range map[string]struct {
		scopes json.RawMessage
		places string
		want   *identitypb.ResourceServerSettings
	}{
		"no scopes were ever written": {nil, identity.PlacesBoth, &identitypb.ResourceServerSettings{}},
		"no scopes":                   {json.RawMessage(`[]`), identity.PlacesBoth, &identitypb.ResourceServerSettings{}},
		"in the own space alone": {json.RawMessage(`[]`), identity.PlacesOwnSpace, &identitypb.ResourceServerSettings{
			Places: identitypb.ProgramPlaces_PROGRAM_PLACES_OWN_SPACE,
		}},
		"scopes that cannot be read":        {json.RawMessage(`{"scope"`), identity.PlacesBoth, nil},
		"places that nobody has a word for": {json.RawMessage(`[]`), "elsewhere", nil},
		"places that were never said":       {json.RawMessage(`[]`), "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server, err := serverOut(identity.ResourceServer{ID: "service-1", Scopes: c.scopes, Places: c.places})
			if c.want == nil {
				requireAsksFault(t, err)
				assert.Nil(t, server)
				return
			}
			require.NoError(t, err)
			callsSame(t, &identitypb.ResourceServer{ResourceServerId: "service-1", Settings: c.want}, server)
		})
	}
}
