package connect

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
)

const (
	programsCallsProject = "the project the call names"
	programsCallsNotes   = "https://notes.example/api"
	// programsCallsOnce is what an answer shows a single time: a token made by hand, or the secret of a service.
	programsCallsOnce = "shown this one time"
)

// errProgramsCallsDown is a fault behind the calls.
var errProgramsCallsDown = errors.New("the store is down")

// programsCallsService answers what the test gave it, and keeps what it was asked last.
type programsCallsService struct {
	asking grant.Asking
	// next is where a browser goes with an answer, and the cursor of the page that follows a list.
	next    string
	grants  []grant.ShownGrant
	offered grant.Offered
	company []grant.CompanyProgram
	project []grant.ProjectProgram
	servers []identity.ResourceServer
	once    string
	ended   int
	err     error
	// asked are the arguments of the last call, but for its context, and nil while there was none. times is how many
	// there were.
	asked []any
	times int
}

func (s *programsCallsService) keep(asked ...any) { s.asked, s.times = asked, s.times+1 }

// programsCallsFirst is the first of what the test gave, and nothing where it gave none.
func programsCallsFirst[T any](given []T) T {
	var first T
	if len(given) > 0 {
		first = given[0]
	}
	return first
}

func (s *programsCallsService) Look(_ context.Context, requestID, code string) (grant.Asking, error) {
	s.keep(requestID, code)
	return s.asking, s.err
}

func (s *programsCallsService) Answer(_ context.Context, a grant.Answer) (string, error) {
	s.keep(a)
	return s.next, s.err
}

func (s *programsCallsService) AskTenant(_ context.Context, requestID, tenantID, note string) error {
	s.keep(requestID, tenantID, note)
	return s.err
}

func (s *programsCallsService) Mine(_ context.Context, cursor string, limit int) ([]grant.ShownGrant, string, error) {
	s.keep(cursor, limit)
	return s.grants, s.next, s.err
}

func (s *programsCallsService) EndMine(_ context.Context, which grant.Which) (int, error) {
	s.keep(which)
	return s.ended, s.err
}

func (s *programsCallsService) Offered(context.Context) (grant.Offered, error) {
	s.keep()
	return s.offered, s.err
}

func (s *programsCallsService) Make(_ context.Context, m grant.HandMade) (grant.ShownGrant, string, error) {
	s.keep(m)
	return programsCallsFirst(s.grants), s.once, s.err
}

func (s *programsCallsService) OfCompany(_ context.Context, tenantID string, waiting bool, cursor string, limit int) ([]grant.CompanyProgram, string, error) {
	s.keep(tenantID, waiting, cursor, limit)
	return s.company, s.next, s.err
}

func (s *programsCallsService) SetForCompany(_ context.Context, said grant.SaidByCompany) (grant.CompanyProgram, error) {
	s.keep(said)
	return programsCallsFirst(s.company), s.err
}

func (s *programsCallsService) GrantsOfCompany(_ context.Context, tenantID string, of grant.Which, cursor string, limit int) ([]grant.ShownGrant, string, error) {
	s.keep(tenantID, of, cursor, limit)
	return s.grants, s.next, s.err
}

func (s *programsCallsService) EndForCompany(_ context.Context, tenantID string, which grant.Which, reason string) (int, error) {
	s.keep(tenantID, which, reason)
	return s.ended, s.err
}

func (s *programsCallsService) OfProject(_ context.Context, projectID, search, cursor string, limit int) ([]grant.ProjectProgram, string, error) {
	s.keep(projectID, search, cursor, limit)
	return s.project, s.next, s.err
}

func (s *programsCallsService) SetForProject(_ context.Context, projectID string, said grant.SaidByProject) (grant.ProjectProgram, error) {
	s.keep(projectID, said)
	return programsCallsFirst(s.project), s.err
}

func (s *programsCallsService) EndForProject(_ context.Context, projectID string, which grant.Which, reason string) (int, error) {
	s.keep(projectID, which, reason)
	return s.ended, s.err
}

func (s *programsCallsService) AddService(_ context.Context, projectID, resource string, settings *grant.ServiceSettings) (identity.ResourceServer, string, error) {
	s.keep(projectID, resource, settings)
	return programsCallsFirst(s.servers), s.once, s.err
}

func (s *programsCallsService) ServicesOf(_ context.Context, projectID string) ([]identity.ResourceServer, error) {
	s.keep(projectID)
	return s.servers, s.err
}

func (s *programsCallsService) UpdateService(_ context.Context, projectID, id string, settings grant.ServiceSettings, was int64) (identity.ResourceServer, error) {
	s.keep(projectID, id, settings, was)
	return programsCallsFirst(s.servers), s.err
}

func (s *programsCallsService) RotateSecret(_ context.Context, projectID, id string) (identity.ResourceServer, string, error) {
	s.keep(projectID, id)
	return programsCallsFirst(s.servers), s.once, s.err
}

func (s *programsCallsService) RemoveService(_ context.Context, projectID, id string) error {
	s.keep(projectID, id)
	return s.err
}

// programsCallsLooks are the look of the project and those of its companies. It keeps which it was asked for.
type programsCallsLooks struct {
	look      identity.Look
	companies map[string]identity.ShownTenant
	lookErr   error
	shownErr  error
	looked    []string
	shown     [][]string
}

func (l *programsCallsLooks) Look(_ context.Context, tenantID string) (identity.Look, error) {
	l.looked = append(l.looked, tenantID)
	look := l.look
	if company, ok := l.companies[tenantID]; ok {
		look.Tenant = &company
	}
	return look, l.lookErr
}

func (l *programsCallsLooks) Shown(_ context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
	l.shown = append(l.shown, tenantIDs)
	there := maps.Clone(l.companies)
	maps.DeleteFunc(there, func(id string, _ identity.ShownTenant) bool { return !slices.Contains(tenantIDs, id) })
	return there, l.shownErr
}

// programsCallsOffers offers what the test gave it, and else each way that is missing. It keeps whose ways it was asked
// for.
type programsCallsOffers struct {
	steps []identity.Step
	err   error
	asked []string
}

func (o *programsCallsOffers) Steps(ctx context.Context, userID string, missing identity.Missing) ([]identity.Step, error) {
	o.asked = append(o.asked, userID)
	if o.steps != nil || o.err != nil {
		return o.steps, o.err
	}
	return gateCallsOffers{}.Steps(ctx, userID, missing)
}

// programsCallsBy are the calls in front of a service, in a project with two companies.
func programsCallsBy(s *programsCallsService) programCalls {
	return programCalls{
		programs: s, offers: &programsCallsOffers{},
		looks: &programsCallsLooks{look: identity.Look{Name: "Example"}, companies: programsCallsCompanies},
	}
}

// programsCallsAsAlice is the context of a call that alice makes.
func programsCallsAsAlice(t *testing.T) context.Context {
	t.Helper()
	return identity.WithCaller(t.Context(), identity.Caller{UserID: "alice"})
}

// programsCallsAnswer sends a call as alice, and returns what she is answered.
func programsCallsAnswer[Q, A any](
	t *testing.T, s *programsCallsService,
	call func(programCalls, context.Context, *connect.Request[Q]) (*connect.Response[A], error), asks *Q,
) *connect.Response[A] {
	t.Helper()
	res, err := call(programsCallsBy(s), programsCallsAsAlice(t), connect.NewRequest(asks))
	require.NoError(t, err)
	return res
}

// programsCallsGoesBack checks that what the service refuses, and what fails there, is the answer of a call as it is.
func programsCallsGoesBack[Q, A any](
	t *testing.T, call func(programCalls, context.Context, *connect.Request[Q]) (*connect.Response[A], error), asks *Q,
) {
	t.Helper()
	for _, want := range []error{
		identity.Refuse(connect.CodeNotFound, refusal.ProgramGrantUnknown, "there is no such program of yours"), errProgramsCallsDown,
	} {
		s := &programsCallsService{err: want}
		res, err := call(programsCallsBy(s), programsCallsAsAlice(t), connect.NewRequest(asks))
		assert.Nil(t, res)
		assert.Same(t, want, err)
		assert.Equal(t, 1, s.times, "a call asks once")
	}
}

// programsCallsRefused checks that a call is refused before the service is asked anything.
func programsCallsRefused[Q, A any](
	t *testing.T, call func(programCalls, context.Context, *connect.Request[Q]) (*connect.Response[A], error), asks *Q,
	reason refusal.Reason,
) {
	t.Helper()
	s := &programsCallsService{}
	res, err := call(programsCallsBy(s), programsCallsAsAlice(t), connect.NewRequest(asks))
	assert.Nil(t, res)
	requireAsksRefusal(t, err, connect.CodeInvalidArgument, reason)
	assert.Zero(t, s.times)
}

// programsCallsUnsaid checks that a call fails where the service answers something that the contract has no word for.
func programsCallsUnsaid[Q, A any](
	t *testing.T, s *programsCallsService,
	call func(programCalls, context.Context, *connect.Request[Q]) (*connect.Response[A], error), asks *Q,
) {
	t.Helper()
	res, err := call(programsCallsBy(s), programsCallsAsAlice(t), connect.NewRequest(asks))
	assert.Nil(t, res)
	requireAsksFault(t, err)
}

// programsCallsGrants are grants of alice, in as many companies as there should be, one after the other.
func programsCallsGrants(many, companies int) []grant.ShownGrant {
	grants := make([]grant.ShownGrant, many)
	for i := range grants {
		grants[i] = grant.ShownGrant{
			Grant: identity.ProgramGrant{
				ID: "g" + strconv.Itoa(i), UserID: "alice", TenantID: "company-" + strconv.Itoa(i%companies), MadeAtMs: 1000,
			},
			Program: programsCallsHelper(),
		}
	}
	return grants
}

// programsCallsUnknownBy is a program that is known in a way the contract has no word for.
func programsCallsUnknownBy() grant.ShownProgram { return grant.ShownProgram{KnownBy: "hearsay"} }

func TestGetAskingProgram(t *testing.T) {
	t.Parallel()
	helper := programsCallsHelper()
	notes := grant.ShownService{Resource: programsCallsNotes, Name: "Notes", Scopes: []grant.ShownScope{{Scope: "notes.read", Label: "Read"}}}
	at := func(places ...grant.ShownPlace) grant.Asking {
		return grant.Asking{
			RequestID: "the request", Revision: 2, Program: &helper, Service: notes, Places: places, AnswerHost: "notes.example",
			AskedAtMs: 1000, ExpiresAtMs: 601_000,
		}
	}
	proof := identity.Missing{{{Way: identity.WayPasskey}}}
	ask := func(t *testing.T, asking grant.Asking) (*identitypb.GetAskingProgramResponse, *programsCallsLooks, *programsCallsOffers) {
		t.Helper()
		looks := &programsCallsLooks{look: identity.Look{Name: "Example"}, companies: programsCallsCompanies}
		offers := &programsCallsOffers{}
		res, err := programCalls{programs: &programsCallsService{asking: asking}, looks: looks, offers: offers}.GetAskingProgram(
			programsCallsAsAlice(t), connect.NewRequest(&identitypb.GetAskingProgramRequest{}))
		require.NoError(t, err)
		return res.Msg, looks, offers
	}

	for name, c := range map[string]struct {
		asks *identitypb.GetAskingProgramRequest
		want []any
	}{
		"by its id": {
			&identitypb.GetAskingProgramRequest{Asked: &identitypb.GetAskingProgramRequest_RequestId{RequestId: "the request"}},
			[]any{"the request", ""},
		},
		"by a code": {
			&identitypb.GetAskingProgramRequest{Asked: &identitypb.GetAskingProgramRequest_Code{Code: "bcdf-ghjk"}},
			[]any{"", "bcdf-ghjk"},
		},
		"by neither": {&identitypb.GetAskingProgramRequest{}, []any{"", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &programsCallsService{asking: at()}
			programsCallsAnswer(t, s, programCalls.GetAskingProgram, c.asks)
			assert.Equal(t, c.want, s.asked)
			programsCallsGoesBack(t, programCalls.GetAskingProgram, c.asks)
		})
	}

	t.Run("two companies and the own space", func(t *testing.T) {
		t.Parallel()
		said, looks, offers := ask(t, at(
			grant.ShownPlace{State: grant.Open, Scopes: []string{"notes.read"}, LongestSeconds: 3600},
			grant.ShownPlace{TenantID: "beta", State: grant.AskAdmin},
			grant.ShownPlace{
				TenantID: "acme", State: grant.MoreProof, Missing: proof, Scopes: []string{"notes.read"},
				Actors: []grant.Actor{{UserID: "robot", Name: "Night shift"}},
			},
		))
		callsSame(t, &identitypb.GetAskingProgramResponse{
			RequestId: "the request", Revision: 2, Program: programsCallsSaid(t, helper), Service: programServiceOut(notes),
			AnswerHost: "notes.example", AskedAt: timestamppb.New(time.UnixMilli(1000)), ExpiresAt: timestamppb.New(time.UnixMilli(601_000)),
			Look: &identitypb.Look{Name: "Example"},
			Places: []*identitypb.ProgramPlace{
				{State: identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN, Scopes: []string{"notes.read"}, LongestSeconds: 3600},
				{
					Tenant: tenantLookOut(programsCallsCompanies["beta"]), State: identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN,
				},
				{
					Tenant: tenantLookOut(programsCallsCompanies["acme"]), State: identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF,
					Scopes: []string{"notes.read"}, Actors: []*identitypb.ProgramActor{{UserId: "robot", Name: "Night shift"}},
					Steps: []*identitypb.ProofStep{
						{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PASSKEY, Name: identity.WayPasskey}}},
					},
				},
			},
		}, said)
		assert.Equal(t, [][]string{{"acme", "beta"}}, looks.shown)
		assert.Equal(t, []string{""}, looks.looked, "a page about several places is the project's own")
		assert.Equal(t, []string{"alice"}, offers.asked, "only where a proof is missing, and only what the caller can use")
	})

	for name, c := range map[string]struct {
		places []grant.ShownPlace
		looked string
		shown  [][]string
	}{
		"one company": {[]grant.ShownPlace{{TenantID: "acme", State: grant.Open}}, "acme", [][]string{{"acme"}}},
		"the own space alone": {
			[]grant.ShownPlace{{State: grant.Open}}, "", nil,
		},
		"nowhere": {nil, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			said, looks, offers := ask(t, at(c.places...))
			assert.Equal(t, []string{c.looked}, looks.looked)
			assert.Equal(t, c.looked, said.GetLook().GetTenant().GetTenantId())
			assert.Equal(t, c.shown, looks.shown)
			assert.Empty(t, offers.asked)
		})
	}

	t.Run("somebody with no place where it could act", func(t *testing.T) {
		t.Parallel()
		stranger := at()
		stranger.Program = nil
		said, looks, _ := ask(t, stranger)
		callsAllSet(t, said, "program", "service", "places", "answer_host", "this_computer", "by_code", "asked_from")
		assert.Empty(t, looks.shown)
	})

	t.Run("fifty places read their companies once", func(t *testing.T) {
		t.Parallel()
		places := make([]grant.ShownPlace, 50)
		for i := range places {
			places[i] = grant.ShownPlace{TenantID: "company-" + strconv.Itoa(i), State: grant.Open}
		}
		said, looks, _ := ask(t, at(places...))
		assert.Len(t, said.GetPlaces(), 50)
		require.Len(t, looks.shown, 1)
		assert.Len(t, looks.shown[0], 50)
	})

	missing := at(grant.ShownPlace{TenantID: "acme", State: grant.MoreProof, Missing: proof})
	for name, calls := range map[string]programCalls{
		"the companies do not read": {looks: &programsCallsLooks{shownErr: errProgramsCallsDown}, offers: &programsCallsOffers{}},
		"the look does not read":    {looks: &programsCallsLooks{lookErr: errProgramsCallsDown}, offers: &programsCallsOffers{}},
		"the steps do not read":     {looks: &programsCallsLooks{}, offers: &programsCallsOffers{err: errProgramsCallsDown}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			calls.programs = &programsCallsService{asking: missing}
			res, err := calls.GetAskingProgram(programsCallsAsAlice(t), connect.NewRequest(&identitypb.GetAskingProgramRequest{}))
			assert.Nil(t, res)
			require.ErrorIs(t, err, errProgramsCallsDown)
		})
	}

	unknown := programsCallsUnknownBy()
	programsCallsUnsaid(t, &programsCallsService{asking: grant.Asking{Program: &unknown}}, programCalls.GetAskingProgram,
		&identitypb.GetAskingProgramRequest{})
}

func TestAnswerProgram(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		asks *identitypb.AnswerProgramRequest
		want grant.Answer
		next string
	}{
		"a yes with everything chosen": {
			&identitypb.AnswerProgramRequest{
				RequestId: "the request", ExpectedRevision: 2, Yes: true, TenantId: "acme", ActsAsUserId: "robot",
				Scopes: []string{"notes.read"}, EndsAt: timestamppb.New(time.UnixMilli(9000)),
			},
			grant.Answer{
				RequestID: "the request", ExpectedRevision: 2, Yes: true, TenantID: "acme", ActsAsUserID: "robot",
				Scopes: []string{"notes.read"}, EndsAtMs: 9000,
			},
			"https://notes.example/back?code=abc",
		},
		"a no": {
			&identitypb.AnswerProgramRequest{RequestId: "the request", ExpectedRevision: 2},
			grant.Answer{RequestID: "the request", ExpectedRevision: 2},
			"https://notes.example/back?error=access_denied",
		},
		"no end chosen, and no address for a code": {
			&identitypb.AnswerProgramRequest{RequestId: "the request", ExpectedRevision: 2, Yes: true, Scopes: []string{"notes.read"}},
			grant.Answer{RequestID: "the request", ExpectedRevision: 2, Yes: true, Scopes: []string{"notes.read"}},
			"",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &programsCallsService{next: c.next}
			res := programsCallsAnswer(t, s, programCalls.AnswerProgram, c.asks)
			callsSame(t, &identitypb.AnswerProgramResponse{RedirectUri: c.next}, res.Msg)
			assert.Equal(t, []any{c.want}, s.asked)
			proofCallsUnstored(t, res)
			programsCallsGoesBack(t, programCalls.AnswerProgram, c.asks)
		})
	}
}

func TestAskTenantForProgram(t *testing.T) {
	t.Parallel()
	asks := &identitypb.AskTenantForProgramRequest{RequestId: "the request", TenantId: "acme", Note: "For my notes."}
	s := &programsCallsService{}
	programsCallsAnswer(t, s, programCalls.AskTenantForProgram, asks)
	assert.Equal(t, []any{"the request", "acme", "For my notes."}, s.asked)
	programsCallsGoesBack(t, programCalls.AskTenantForProgram, asks)
}

func TestListMyPrograms(t *testing.T) {
	t.Parallel()
	grants := programsCallsGrants(2, 2)
	grants[0].Grant.MadeFrom, grants[1].Grant.MadeFrom = "192.0.2.7", "192.0.2.8"

	s := &programsCallsService{grants: grants[:1], next: "the second page"}
	first := programsCallsAnswer(t, s, programCalls.ListMyPrograms, &identitypb.ListMyProgramsRequest{Limit: 1}).Msg
	assert.Equal(t, []any{"", 1}, s.asked)
	assert.Equal(t, "the second page", first.GetNextCursor())
	require.Len(t, first.GetGrants(), 1)
	assert.Equal(t, "g0", first.GetGrants()[0].GetGrantId())
	assert.Equal(t, "company-0", first.GetGrants()[0].GetTenant().GetTenantId())
	assert.Equal(t, "192.0.2.7", first.GetGrants()[0].GetMadeFrom())

	s = &programsCallsService{grants: grants[1:]}
	asks := &identitypb.ListMyProgramsRequest{Cursor: first.GetNextCursor(), Limit: 1}
	second := programsCallsAnswer(t, s, programCalls.ListMyPrograms, asks).Msg
	assert.Equal(t, []any{"the second page", 1}, s.asked)
	assert.Empty(t, second.GetNextCursor())
	require.Len(t, second.GetGrants(), 1)
	assert.Equal(t, "192.0.2.8", second.GetGrants()[0].GetMadeFrom())

	programsCallsGoesBack(t, programCalls.ListMyPrograms, asks)
	programsCallsUnsaid(t, &programsCallsService{grants: []grant.ShownGrant{{Program: programsCallsUnknownBy()}}},
		programCalls.ListMyPrograms, asks)
}

func TestEndMyPrograms(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		asks *identitypb.EndMyProgramsRequest
		want grant.Which
	}{
		"one": {
			&identitypb.EndMyProgramsRequest{Which: &identitypb.EndMyProgramsRequest_GrantId{GrantId: "g1"}}, grant.Which{GrantID: "g1"},
		},
		"those of a program": {
			&identitypb.EndMyProgramsRequest{Which: &identitypb.EndMyProgramsRequest_ClientId{ClientId: "app-1"}},
			grant.Which{ClientID: "app-1"},
		},
		"all of them": {&identitypb.EndMyProgramsRequest{Which: &identitypb.EndMyProgramsRequest_All{All: true}}, grant.Which{All: true}},
		"nothing":     {&identitypb.EndMyProgramsRequest{}, grant.Which{}},
		"all, and that is false": {
			&identitypb.EndMyProgramsRequest{Which: &identitypb.EndMyProgramsRequest_All{All: false}}, grant.Which{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &programsCallsService{ended: 3}
			assert.Equal(t, int32(3), programsCallsAnswer(t, s, programCalls.EndMyPrograms, c.asks).Msg.GetEnded())
			assert.Equal(t, []any{c.want}, s.asked, "what is named badly is the service's to refuse")
			programsCallsGoesBack(t, programCalls.EndMyPrograms, c.asks)
		})
	}
}

func TestListProgramServices(t *testing.T) {
	t.Parallel()
	notes := grant.ShownService{Resource: programsCallsNotes, Name: "Notes", Scopes: []grant.ShownScope{{Scope: "notes.read", Label: "Read"}}}
	calendar := grant.ShownService{Resource: "urn:calendar", Name: "Calendar"}
	for name, c := range map[string]struct {
		offered grant.Offered
		want    *identitypb.ListProgramServicesResponse
	}{
		"none": {grant.Offered{ByHand: true, Days: 90}, &identitypb.ListProgramServicesResponse{TokensByHand: true, ByHandDays: 90}},
		"two": {
			grant.Offered{Services: []grant.ShownService{notes, calendar}, ByHand: true, Days: 90},
			&identitypb.ListProgramServicesResponse{
				Services: []*identitypb.ProgramService{programServiceOut(notes), programServiceOut(calendar)}, TokensByHand: true, ByHandDays: 90,
			},
		},
		"tokens by hand are off": {
			grant.Offered{Services: []grant.ShownService{notes}},
			&identitypb.ListProgramServicesResponse{Services: []*identitypb.ProgramService{programServiceOut(notes)}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, programsCallsAnswer(t, &programsCallsService{offered: c.offered}, programCalls.ListProgramServices,
				&identitypb.ListProgramServicesRequest{}).Msg)
		})
	}
	programsCallsGoesBack(t, programCalls.ListProgramServices, &identitypb.ListProgramServicesRequest{})
}

func TestCreateProgramToken(t *testing.T) {
	t.Parallel()
	asks := &identitypb.CreateProgramTokenRequest{
		Name: "Nightly report", Resource: programsCallsNotes, Scopes: []string{"notes.read"}, TenantId: "acme", ActsAsUserId: "robot",
		EndsAt: timestamppb.New(time.UnixMilli(9000)), ClientRequestId: "try 1",
	}
	made := grant.ShownGrant{
		Grant:   identity.ProgramGrant{ID: "g1", UserID: "alice", TenantID: "acme", MadeAtMs: 1000, EndsAtMs: 9000},
		Program: grant.ShownProgram{Name: "Nightly report", KnownBy: programMadeByHand},
	}
	given, err := grantOut(made, programsCallsCompanies)
	require.NoError(t, err)

	for name, token := range map[string]string{"made": programsCallsOnce, "sent again there is a grant and no token": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &programsCallsService{grants: []grant.ShownGrant{made}, once: token}
			res := programsCallsAnswer(t, s, programCalls.CreateProgramToken, asks)
			callsSame(t, &identitypb.CreateProgramTokenResponse{Grant: given, Token: token}, res.Msg)
			assert.Equal(t, "Acme", res.Msg.GetGrant().GetTenant().GetName())
			assert.Equal(t, []any{grant.HandMade{
				Name: "Nightly report", Resource: programsCallsNotes, Scopes: []string{"notes.read"}, TenantID: "acme", ActsAsUserID: "robot",
				EndsAtMs: 9000, ClientRequestID: "try 1",
			}}, s.asked)
			proofCallsUnstored(t, res)
		})
	}

	t.Run("in the own space, with no end chosen", func(t *testing.T) {
		t.Parallel()
		s, looks := &programsCallsService{grants: []grant.ShownGrant{{Program: made.Program}}}, &programsCallsLooks{}
		res, err := programCalls{programs: s, looks: looks}.CreateProgramToken(programsCallsAsAlice(t),
			connect.NewRequest(&identitypb.CreateProgramTokenRequest{Name: "Nightly report"}))
		require.NoError(t, err)
		assert.Nil(t, res.Msg.GetGrant().GetTenant())
		assert.Equal(t, []any{grant.HandMade{Name: "Nightly report"}}, s.asked)
		assert.Empty(t, looks.shown)
	})

	t.Run("nothing is made while the company does not read", func(t *testing.T) {
		t.Parallel()
		s := &programsCallsService{}
		res, err := programCalls{programs: s, looks: &programsCallsLooks{shownErr: errProgramsCallsDown}}.CreateProgramToken(
			programsCallsAsAlice(t), connect.NewRequest(asks))
		assert.Nil(t, res)
		require.ErrorIs(t, err, errProgramsCallsDown)
		assert.Zero(t, s.times, "a token that was made and not shown is lost")
	})

	programsCallsGoesBack(t, programCalls.CreateProgramToken, asks)
	programsCallsUnsaid(t, &programsCallsService{grants: []grant.ShownGrant{{Program: programsCallsUnknownBy()}}},
		programCalls.CreateProgramToken, asks)
}

func TestListTenantPrograms(t *testing.T) {
	t.Parallel()
	allowed := grant.CompanyProgram{
		Program: programsCallsHelper(), Said: programsCallsWord(identity.ProgramAllowed), People: 7, LastUsedAtMs: 9000,
		Reach: []identity.ProgramReach{{Resource: programsCallsNotes, Scopes: []string{"notes.read"}}},
	}
	wanted := grant.CompanyProgram{Program: programsCallsHelper(), Asks: []identity.ProgramAsk{{UserID: "bob", AskedAtMs: 5000}}, Waiting: 1}
	want := make([]*identitypb.TenantProgram, 2)
	for i, program := range []grant.CompanyProgram{allowed, wanted} {
		var err error
		want[i], err = tenantProgramOut(program)
		require.NoError(t, err)
	}

	s := &programsCallsService{company: []grant.CompanyProgram{allowed, wanted}, next: "the second page"}
	callsSame(t, &identitypb.ListTenantProgramsResponse{Programs: want, NextCursor: "the second page"},
		programsCallsAnswer(t, s, programCalls.ListTenantPrograms, &identitypb.ListTenantProgramsRequest{TenantId: "acme", Limit: 2}).Msg)
	assert.Equal(t, []any{"acme", false, "", 2}, s.asked)

	s = &programsCallsService{company: []grant.CompanyProgram{wanted}}
	asks := &identitypb.ListTenantProgramsRequest{TenantId: "acme", Waiting: true, Cursor: "the second page"}
	callsSame(t, &identitypb.ListTenantProgramsResponse{Programs: want[1:]},
		programsCallsAnswer(t, s, programCalls.ListTenantPrograms, asks).Msg)
	assert.Equal(t, []any{"acme", true, "the second page", 0}, s.asked)

	programsCallsGoesBack(t, programCalls.ListTenantPrograms, asks)
	programsCallsUnsaid(t, &programsCallsService{company: []grant.CompanyProgram{{Program: programsCallsUnknownBy()}}},
		programCalls.ListTenantPrograms, asks)
}

func TestSetTenantProgram(t *testing.T) {
	t.Parallel()
	asks := func(word identitypb.ProgramWord) *identitypb.SetTenantProgramRequest {
		return &identitypb.SetTenantProgramRequest{
			TenantId: "acme", ClientId: "app-1", Word: word, Note: "Good for the whole team.", ExpectedRevision: 3,
			Reach: []*identitypb.ProgramReach{{Resource: programsCallsNotes, Scopes: []string{"notes.read"}}, {Resource: "urn:calendar"}},
		}
	}
	for name, c := range map[string]struct {
		word identitypb.ProgramWord
		want string
	}{
		"allowed":    {identitypb.ProgramWord_PROGRAM_WORD_ALLOWED, identity.ProgramAllowed},
		"refused":    {identitypb.ProgramWord_PROGRAM_WORD_REFUSED, identity.ProgramRefused},
		"taken back": {identitypb.ProgramWord_PROGRAM_WORD_UNSPECIFIED, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			set := grant.CompanyProgram{Program: programsCallsHelper(), People: 7}
			if c.want != "" {
				set.Said = programsCallsWord(c.want)
			}
			want, err := tenantProgramOut(set)
			require.NoError(t, err)
			s := &programsCallsService{company: []grant.CompanyProgram{set}}
			callsSame(t, want, programsCallsAnswer(t, s, programCalls.SetTenantProgram, asks(c.word)).Msg.GetProgram())
			assert.Equal(t, []any{grant.SaidByCompany{
				TenantID: "acme", ClientID: "app-1", Word: c.want, Note: "Good for the whole team.", ExpectedRevision: 3,
				Reach: []identity.ProgramReach{{Resource: programsCallsNotes, Scopes: []string{"notes.read"}}, {Resource: "urn:calendar"}},
			}}, s.asked)
		})
	}

	for _, word := range []identitypb.ProgramWord{identitypb.ProgramWord_PROGRAM_WORD_VOUCHED, tenantCallsUnknown} {
		programsCallsRefused(t, programCalls.SetTenantProgram, asks(word), refusal.ProgramWordInvalid)
	}
	allows := asks(identitypb.ProgramWord_PROGRAM_WORD_ALLOWED)
	programsCallsGoesBack(t, programCalls.SetTenantProgram, allows)
	programsCallsUnsaid(t, &programsCallsService{company: []grant.CompanyProgram{{Program: programsCallsUnknownBy()}}},
		programCalls.SetTenantProgram, allows)
}

func TestListTenantProgramGrants(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		asks *identitypb.ListTenantProgramGrantsRequest
		want []any
	}{
		"of a program and a person": {
			&identitypb.ListTenantProgramGrantsRequest{TenantId: "acme", ClientId: "app-1", UserId: "alice", Cursor: "the second page", Limit: 20},
			[]any{"acme", grant.Which{ClientID: "app-1", UserID: "alice"}, "the second page", 20},
		},
		"of a program": {
			&identitypb.ListTenantProgramGrantsRequest{TenantId: "acme", ClientId: "app-1"}, []any{"acme", grant.Which{ClientID: "app-1"}, "", 0},
		},
		"of a person": {
			&identitypb.ListTenantProgramGrantsRequest{TenantId: "acme", UserId: "alice"}, []any{"acme", grant.Which{UserID: "alice"}, "", 0},
		},
		"all": {&identitypb.ListTenantProgramGrantsRequest{TenantId: "acme"}, []any{"acme", grant.Which{}, "", 0}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &programsCallsService{grants: programsCallsGrants(2, 1), next: "the page after"}
			said := programsCallsAnswer(t, s, programCalls.ListTenantProgramGrants, c.asks).Msg
			assert.Equal(t, c.want, s.asked)
			assert.Equal(t, "the page after", said.GetNextCursor())
			require.Len(t, said.GetGrants(), 2)
			for _, given := range said.GetGrants() {
				assert.Equal(t, "alice", given.GetUserId())
				assert.Empty(t, given.GetMadeFrom(), "a company is not told where its people were")
			}
			programsCallsGoesBack(t, programCalls.ListTenantProgramGrants, c.asks)
		})
	}
	programsCallsUnsaid(t, &programsCallsService{grants: []grant.ShownGrant{{Program: programsCallsUnknownBy()}}},
		programCalls.ListTenantProgramGrants, &identitypb.ListTenantProgramGrantsRequest{TenantId: "acme"})
}

func TestEndTenantPrograms(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		asks *identitypb.EndTenantProgramsRequest
		want grant.Which
	}{
		"those of a program": {
			&identitypb.EndTenantProgramsRequest{Which: &identitypb.EndTenantProgramsRequest_ClientId{ClientId: "app-1"}},
			grant.Which{ClientID: "app-1"},
		},
		"those of a person": {
			&identitypb.EndTenantProgramsRequest{Which: &identitypb.EndTenantProgramsRequest_UserId{UserId: "alice"}},
			grant.Which{UserID: "alice"},
		},
		"one": {
			&identitypb.EndTenantProgramsRequest{Which: &identitypb.EndTenantProgramsRequest_GrantId{GrantId: "g1"}},
			grant.Which{GrantID: "g1"},
		},
		"all of them": {
			&identitypb.EndTenantProgramsRequest{Which: &identitypb.EndTenantProgramsRequest_All{All: true}}, grant.Which{All: true},
		},
		"nothing": {&identitypb.EndTenantProgramsRequest{}, grant.Which{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.asks.TenantId, c.asks.Reason = "acme", "It is no longer needed."
			s := &programsCallsService{ended: 3}
			assert.Equal(t, int32(3), programsCallsAnswer(t, s, programCalls.EndTenantPrograms, c.asks).Msg.GetEnded())
			assert.Equal(t, []any{"acme", c.want, "It is no longer needed."}, s.asked)
			programsCallsGoesBack(t, programCalls.EndTenantPrograms, c.asks)
		})
	}
}

func TestListProjectPrograms(t *testing.T) {
	t.Parallel()
	vouched := grant.ProjectProgram{
		Program: programsCallsHelper(), Said: programsCallsWord(identity.ProgramVouched), People: 7, Tenants: 3,
		FirstSeenAtMs: 1000, LastUsedAtMs: 9000, CallsItself: "notes-helper",
	}
	silent := grant.ProjectProgram{Program: programsCallsHelper(), FirstSeenAtMs: 1000}
	want := make([]*identitypb.ProjectProgram, 2)
	for i, program := range []grant.ProjectProgram{vouched, silent} {
		var err error
		want[i], err = projectProgramOut(program)
		require.NoError(t, err)
	}

	s := &programsCallsService{project: []grant.ProjectProgram{vouched, silent}, next: "the second page"}
	callsSame(t, &identitypb.ListProjectProgramsResponse{Programs: want, NextCursor: "the second page"},
		programsCallsAnswer(t, s, programCalls.ListProjectPrograms,
			&identitypb.ListProjectProgramsRequest{ProjectId: programsCallsProject, Search: "notes", Limit: 2}).Msg)
	assert.Equal(t, []any{programsCallsProject, "notes", "", 2}, s.asked)

	s = &programsCallsService{}
	asks := &identitypb.ListProjectProgramsRequest{ProjectId: programsCallsProject, Cursor: "the second page"}
	callsSame(t, &identitypb.ListProjectProgramsResponse{}, programsCallsAnswer(t, s, programCalls.ListProjectPrograms, asks).Msg)
	assert.Equal(t, []any{programsCallsProject, "", "the second page", 0}, s.asked)

	programsCallsGoesBack(t, programCalls.ListProjectPrograms, asks)
	programsCallsRefused(t, programCalls.ListProjectPrograms, &identitypb.ListProjectProgramsRequest{Search: "notes"}, refusal.ProjectNotNamed)
	programsCallsUnsaid(t, &programsCallsService{project: []grant.ProjectProgram{{Program: programsCallsUnknownBy()}}},
		programCalls.ListProjectPrograms, asks)
}

func TestSetProjectProgram(t *testing.T) {
	t.Parallel()
	asks := func(word identitypb.ProgramWord) *identitypb.SetProjectProgramRequest {
		return &identitypb.SetProjectProgramRequest{
			ProjectId: programsCallsProject, ClientId: "app-1", Word: word, Name: "Notes Helper", LogoUrl: "https://logos.example/helper.png",
			Reason: "We know who makes it.", ExpectedRevision: 3,
		}
	}
	for name, c := range map[string]struct {
		word identitypb.ProgramWord
		want string
	}{
		"vouched for": {identitypb.ProgramWord_PROGRAM_WORD_VOUCHED, identity.ProgramVouched},
		"refused":     {identitypb.ProgramWord_PROGRAM_WORD_REFUSED, identity.ProgramRefused},
		"taken back":  {identitypb.ProgramWord_PROGRAM_WORD_UNSPECIFIED, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			set := grant.ProjectProgram{Program: programsCallsHelper(), People: 7}
			if c.want != "" {
				set.Said = programsCallsWord(c.want)
			}
			want, err := projectProgramOut(set)
			require.NoError(t, err)
			s := &programsCallsService{project: []grant.ProjectProgram{set}}
			callsSame(t, want, programsCallsAnswer(t, s, programCalls.SetProjectProgram, asks(c.word)).Msg.GetProgram())
			assert.Equal(t, []any{programsCallsProject, grant.SaidByProject{
				ClientID: "app-1", Word: c.want, Name: "Notes Helper", LogoURL: "https://logos.example/helper.png",
				Reason: "We know who makes it.", ExpectedRevision: 3,
			}}, s.asked)
		})
	}

	for _, word := range []identitypb.ProgramWord{identitypb.ProgramWord_PROGRAM_WORD_ALLOWED, tenantCallsUnknown} {
		programsCallsRefused(t, programCalls.SetProjectProgram, asks(word), refusal.ProgramWordInvalid)
	}
	vouches := asks(identitypb.ProgramWord_PROGRAM_WORD_VOUCHED)
	programsCallsGoesBack(t, programCalls.SetProjectProgram, vouches)
	programsCallsRefused(t, programCalls.SetProjectProgram, &identitypb.SetProjectProgramRequest{ClientId: "app-1"}, refusal.ProjectNotNamed)
	programsCallsUnsaid(t, &programsCallsService{project: []grant.ProjectProgram{{Program: programsCallsUnknownBy()}}},
		programCalls.SetProjectProgram, vouches)
}

func TestEndProjectPrograms(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		asks *identitypb.EndProjectProgramsRequest
		want grant.Which
	}{
		"those of a program": {
			&identitypb.EndProjectProgramsRequest{Which: &identitypb.EndProjectProgramsRequest_ClientId{ClientId: "app-1"}},
			grant.Which{ClientID: "app-1"},
		},
		"those of a person": {
			&identitypb.EndProjectProgramsRequest{Which: &identitypb.EndProjectProgramsRequest_UserId{UserId: "alice"}},
			grant.Which{UserID: "alice"},
		},
		"one": {
			&identitypb.EndProjectProgramsRequest{Which: &identitypb.EndProjectProgramsRequest_GrantId{GrantId: "g1"}},
			grant.Which{GrantID: "g1"},
		},
		"nothing": {&identitypb.EndProjectProgramsRequest{}, grant.Which{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.asks.ProjectId, c.asks.Reason = programsCallsProject, "It gives notes away."
			s := &programsCallsService{ended: 3}
			assert.Equal(t, int32(3), programsCallsAnswer(t, s, programCalls.EndProjectPrograms, c.asks).Msg.GetEnded())
			assert.Equal(t, []any{programsCallsProject, c.want, "It gives notes away."}, s.asked)
			programsCallsGoesBack(t, programCalls.EndProjectPrograms, c.asks)
		})
	}
	programsCallsRefused(t, programCalls.EndProjectPrograms, &identitypb.EndProjectProgramsRequest{Reason: "It gives notes away."},
		refusal.ProjectNotNamed)
}

func TestProgramAddService(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		settings *identitypb.ResourceServerSettings
		want     *grant.ServiceSettings
	}{
		"with settings":    {programsCallsSettings(), programsCallsSaved()},
		"without settings": {nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &programsCallsService{servers: []identity.ResourceServer{programsCallsServer()}, once: programsCallsOnce}
			server, secret, err := programsCallsBy(s).addService(t.Context(), programsCallsProject, programsCallsNotes, c.settings)
			require.NoError(t, err)
			callsSame(t, programsCallsServerOut(), server)
			assert.Equal(t, programsCallsOnce, secret)
			assert.Equal(t, []any{programsCallsProject, programsCallsNotes, c.want}, s.asked)
		})
	}

	for name, c := range map[string]struct {
		projectID string
		settings  *identitypb.ResourceServerSettings
		reason    refusal.Reason
	}{
		"settings that cannot be read": {
			programsCallsProject, &identitypb.ResourceServerSettings{Places: tenantCallsUnknown}, refusal.ServiceInvalid,
		},
		"no project named": {" ", programsCallsSettings(), refusal.ProjectNotNamed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &programsCallsService{}
			server, secret, err := programsCallsBy(s).addService(t.Context(), c.projectID, programsCallsNotes, c.settings)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, c.reason)
			assert.Nil(t, server)
			assert.Empty(t, secret)
			assert.Zero(t, s.times)
		})
	}

	t.Run("no secret with an error", func(t *testing.T) {
		t.Parallel()
		for _, s := range []*programsCallsService{
			{err: errProgramsCallsDown, once: programsCallsOnce},
			{servers: []identity.ResourceServer{{Places: "elsewhere"}}, once: programsCallsOnce},
		} {
			server, secret, err := programsCallsBy(s).addService(t.Context(), programsCallsProject, programsCallsNotes, nil)
			requireAsksFault(t, err)
			assert.Nil(t, server)
			assert.Empty(t, secret)
		}
	})
}

func TestProgramListServices(t *testing.T) {
	t.Parallel()
	other := identity.ResourceServer{ID: "service-2", Resource: "urn:calendar", Places: identity.PlacesBoth, SecretSHA256: []byte("another digest")}
	for name, c := range map[string]struct {
		rows []identity.ResourceServer
		want []*identitypb.ResourceServer
	}{
		"none": {nil, nil},
		"two, without a word of their secrets": {[]identity.ResourceServer{programsCallsServer(), other}, []*identitypb.ResourceServer{
			programsCallsServerOut(),
			{ResourceServerId: "service-2", Resource: "urn:calendar", Settings: &identitypb.ResourceServerSettings{}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &programsCallsService{servers: c.rows}
			servers, err := programsCallsBy(s).listServices(t.Context(), programsCallsProject)
			require.NoError(t, err)
			callsSame(t, &identitypb.AdminListResourceServersResponse{ResourceServers: c.want},
				&identitypb.AdminListResourceServersResponse{ResourceServers: servers})
			assert.Equal(t, []any{programsCallsProject}, s.asked)
		})
	}

	servers, err := programsCallsBy(&programsCallsService{}).listServices(t.Context(), "")
	requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
	assert.Nil(t, servers)
	for _, s := range []*programsCallsService{
		{err: errProgramsCallsDown}, {servers: []identity.ResourceServer{programsCallsServer(), {Places: "elsewhere"}}},
	} {
		servers, err := programsCallsBy(s).listServices(t.Context(), programsCallsProject)
		requireAsksFault(t, err)
		assert.Nil(t, servers, "a list with one missing would pass for the whole")
	}
}

func TestProgramUpdateService(t *testing.T) {
	t.Parallel()
	s := &programsCallsService{servers: []identity.ResourceServer{programsCallsServer()}}
	server, err := programsCallsBy(s).updateService(t.Context(), programsCallsProject, "service-1", programsCallsSettings(), 2)
	require.NoError(t, err)
	callsSame(t, programsCallsServerOut(), server)
	assert.Equal(t, []any{programsCallsProject, "service-1", *programsCallsSaved(), int64(2)}, s.asked)

	for name, c := range map[string]struct {
		projectID string
		settings  *identitypb.ResourceServerSettings
		reason    refusal.Reason
	}{
		"no settings": {programsCallsProject, nil, refusal.ServiceInvalid},
		"settings that cannot be read": {
			programsCallsProject, &identitypb.ResourceServerSettings{Places: tenantCallsUnknown}, refusal.ServiceInvalid,
		},
		"no project named": {"", programsCallsSettings(), refusal.ProjectNotNamed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &programsCallsService{}
			server, err := programsCallsBy(s).updateService(t.Context(), c.projectID, "service-1", c.settings, 2)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, c.reason)
			assert.Nil(t, server)
			assert.Zero(t, s.times, "a service that is asked nothing keeps its scopes")
		})
	}

	for _, s := range []*programsCallsService{
		{err: errProgramsCallsDown}, {servers: []identity.ResourceServer{{Places: "elsewhere"}}},
	} {
		server, err := programsCallsBy(s).updateService(t.Context(), programsCallsProject, "service-1", programsCallsSettings(), 2)
		requireAsksFault(t, err)
		assert.Nil(t, server)
	}
}

func TestProgramRotateService(t *testing.T) {
	t.Parallel()
	s := &programsCallsService{servers: []identity.ResourceServer{programsCallsServer()}, once: programsCallsOnce}
	server, secret, err := programsCallsBy(s).rotateService(t.Context(), programsCallsProject, "service-1")
	require.NoError(t, err)
	assert.Equal(t, programsCallsOnce, secret)
	callsSame(t, programsCallsServerOut(), server)
	assert.NotContains(t, server.String(), programsCallsOnce, "the secret is in the answer once")
	assert.Equal(t, []any{programsCallsProject, "service-1"}, s.asked)

	_, _, err = programsCallsBy(s).rotateService(t.Context(), "", "service-1")
	requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
	for _, s := range []*programsCallsService{
		{err: errProgramsCallsDown, once: programsCallsOnce},
		{servers: []identity.ResourceServer{{Places: "elsewhere"}}, once: programsCallsOnce},
	} {
		server, secret, err := programsCallsBy(s).rotateService(t.Context(), programsCallsProject, "service-1")
		requireAsksFault(t, err)
		assert.Nil(t, server)
		assert.Empty(t, secret)
	}
}

// programsCallsShowsSecret checks a call that answers with a service and its new secret, which nothing on the way may keep.
func programsCallsShowsSecret[Q, A any, P interface {
	*A
	GetResourceServer() *identitypb.ResourceServer
	GetSecret() string
}](
	t *testing.T, call func(programCalls, context.Context, *connect.Request[Q]) (*connect.Response[A], error), asks *Q, want ...any,
) {
	t.Helper()
	s := &programsCallsService{servers: []identity.ResourceServer{programsCallsServer()}, once: programsCallsOnce}
	res := programsCallsAnswer(t, s, call, asks)
	callsSame(t, programsCallsServerOut(), P(res.Msg).GetResourceServer())
	assert.Equal(t, programsCallsOnce, P(res.Msg).GetSecret())
	assert.Equal(t, want, s.asked)
	proofCallsUnstored(t, res)
	programsCallsGoesBack(t, call, asks)
}

// programsCallsListsTwo checks a call that lists the services of a project.
func programsCallsListsTwo[Q, A any, P interface {
	*A
	GetResourceServers() []*identitypb.ResourceServer
}](t *testing.T, call func(programCalls, context.Context, *connect.Request[Q]) (*connect.Response[A], error), asks *Q) {
	t.Helper()
	s := &programsCallsService{servers: []identity.ResourceServer{programsCallsServer(), programsCallsServer()}}
	servers := P(programsCallsAnswer(t, s, call, asks).Msg).GetResourceServers()
	require.Len(t, servers, 2)
	for _, server := range servers {
		callsSame(t, programsCallsServerOut(), server)
	}
	assert.Equal(t, []any{programsCallsProject}, s.asked)
	programsCallsGoesBack(t, call, asks)
}

// programsCallsUpdates checks a call that replaces what a service says of itself.
func programsCallsUpdates[Q, A any, P interface {
	*A
	GetResourceServer() *identitypb.ResourceServer
}](t *testing.T, call func(programCalls, context.Context, *connect.Request[Q]) (*connect.Response[A], error), asks *Q) {
	t.Helper()
	s := &programsCallsService{servers: []identity.ResourceServer{programsCallsServer()}}
	callsSame(t, programsCallsServerOut(), P(programsCallsAnswer(t, s, call, asks).Msg).GetResourceServer())
	assert.Equal(t, []any{programsCallsProject, "service-1", *programsCallsSaved(), int64(2)}, s.asked)
	programsCallsGoesBack(t, call, asks)
}

// programsCallsRemoves checks a call that removes a service. unnamed is the same with no project in it.
func programsCallsRemoves[Q, A any](
	t *testing.T, call func(programCalls, context.Context, *connect.Request[Q]) (*connect.Response[A], error), asks, unnamed *Q,
) {
	t.Helper()
	s := &programsCallsService{}
	programsCallsAnswer(t, s, call, asks)
	assert.Equal(t, []any{programsCallsProject, "service-1"}, s.asked)
	programsCallsRefused(t, call, unnamed, refusal.ProjectNotNamed)

	none := identity.Refuse(connect.CodeNotFound, refusal.ServiceUnknown, "there is no such service")
	res, err := call(programsCallsBy(&programsCallsService{err: none}), programsCallsAsAlice(t), connect.NewRequest(asks))
	assert.Nil(t, res)
	assert.Same(t, none, err)
}

func TestAdminRegisterResourceServer(t *testing.T) {
	t.Parallel()
	programsCallsShowsSecret(t, programCalls.AdminRegisterResourceServer, &identitypb.AdminRegisterResourceServerRequest{
		ProjectId: programsCallsProject, Resource: programsCallsNotes, Settings: programsCallsSettings(),
	}, programsCallsProject, programsCallsNotes, programsCallsSaved())
}

func TestAdminListResourceServers(t *testing.T) {
	t.Parallel()
	programsCallsListsTwo(t, programCalls.AdminListResourceServers,
		&identitypb.AdminListResourceServersRequest{ProjectId: programsCallsProject})
}

func TestAdminUpdateResourceServer(t *testing.T) {
	t.Parallel()
	programsCallsUpdates(t, programCalls.AdminUpdateResourceServer, &identitypb.AdminUpdateResourceServerRequest{
		ProjectId: programsCallsProject, ResourceServerId: "service-1", Settings: programsCallsSettings(), ExpectedRevision: 2,
	})
}

func TestAdminRotateResourceServerSecret(t *testing.T) {
	t.Parallel()
	programsCallsShowsSecret(t, programCalls.AdminRotateResourceServerSecret, &identitypb.AdminRotateResourceServerSecretRequest{
		ProjectId: programsCallsProject, ResourceServerId: "service-1",
	}, programsCallsProject, "service-1")
}

func TestAdminDeleteResourceServer(t *testing.T) {
	t.Parallel()
	programsCallsRemoves(t, programCalls.AdminDeleteResourceServer,
		&identitypb.AdminDeleteResourceServerRequest{ProjectId: programsCallsProject, ResourceServerId: "service-1"},
		&identitypb.AdminDeleteResourceServerRequest{ResourceServerId: "service-1"})
}

func TestRegisterProjectResourceServer(t *testing.T) {
	t.Parallel()
	programsCallsShowsSecret(t, programCalls.RegisterProjectResourceServer, &identitypb.RegisterProjectResourceServerRequest{
		ProjectId: programsCallsProject, Resource: programsCallsNotes, Settings: programsCallsSettings(),
	}, programsCallsProject, programsCallsNotes, programsCallsSaved())
}

func TestListProjectResourceServers(t *testing.T) {
	t.Parallel()
	programsCallsListsTwo(t, programCalls.ListProjectResourceServers,
		&identitypb.ListProjectResourceServersRequest{ProjectId: programsCallsProject})
}

func TestUpdateProjectResourceServer(t *testing.T) {
	t.Parallel()
	programsCallsUpdates(t, programCalls.UpdateProjectResourceServer, &identitypb.UpdateProjectResourceServerRequest{
		ProjectId: programsCallsProject, ResourceServerId: "service-1", Settings: programsCallsSettings(), ExpectedRevision: 2,
	})
}

func TestRotateProjectResourceServerSecret(t *testing.T) {
	t.Parallel()
	programsCallsShowsSecret(t, programCalls.RotateProjectResourceServerSecret, &identitypb.RotateProjectResourceServerSecretRequest{
		ProjectId: programsCallsProject, ResourceServerId: "service-1",
	}, programsCallsProject, "service-1")
}

func TestDeleteProjectResourceServer(t *testing.T) {
	t.Parallel()
	programsCallsRemoves(t, programCalls.DeleteProjectResourceServer,
		&identitypb.DeleteProjectResourceServerRequest{ProjectId: programsCallsProject, ResourceServerId: "service-1"},
		&identitypb.DeleteProjectResourceServerRequest{ResourceServerId: "service-1"})
}

// programsCallsConsole is a console that lets the owners of projects do what may says.
type programsCallsConsole struct {
	may []string
	err error
}

func (c programsCallsConsole) OwnerActions(context.Context) (onPeople, onNonHumans []string, err error) {
	return nil, c.may, c.err
}

// Whoever runs the server says in the console's own project what the owners of the others may do to their services. A
// call that leaves them as they are is not asked.
func TestTheConsoleSaysWhetherOwnersChangeServices(t *testing.T) {
	t.Parallel()
	changes := map[string]func(context.Context, programCalls) error{
		"RegisterProjectResourceServer": func(ctx context.Context, c programCalls) error {
			_, err := c.RegisterProjectResourceServer(ctx, connect.NewRequest(&identitypb.RegisterProjectResourceServerRequest{
				ProjectId: programsCallsProject, Resource: programsCallsNotes, Settings: programsCallsSettings(),
			}))
			return err
		},
		"UpdateProjectResourceServer": func(ctx context.Context, c programCalls) error {
			_, err := c.UpdateProjectResourceServer(ctx, connect.NewRequest(&identitypb.UpdateProjectResourceServerRequest{
				ProjectId: programsCallsProject, ResourceServerId: "service-1", Settings: programsCallsSettings(), ExpectedRevision: 2,
			}))
			return err
		},
		"RotateProjectResourceServerSecret": func(ctx context.Context, c programCalls) error {
			_, err := c.RotateProjectResourceServerSecret(ctx, connect.NewRequest(&identitypb.RotateProjectResourceServerSecretRequest{
				ProjectId: programsCallsProject, ResourceServerId: "service-1",
			}))
			return err
		},
		"DeleteProjectResourceServer": func(ctx context.Context, c programCalls) error {
			_, err := c.DeleteProjectResourceServer(ctx, connect.NewRequest(&identitypb.DeleteProjectResourceServerRequest{
				ProjectId: programsCallsProject, ResourceServerId: "service-1",
			}))
			return err
		},
	}
	asked := func(t *testing.T, owners ProjectOwners) (programCalls, *programsCallsService) {
		t.Helper()
		s := &programsCallsService{servers: []identity.ResourceServer{programsCallsServer()}, once: programsCallsOnce}
		calls := programsCallsBy(s)
		calls.owners = owners
		return calls, s
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := programsCallsAsAlice(t)

			calls, s := asked(t, programsCallsConsole{may: []string{service.NonHumanIdentityActionManageResourceServers}})
			require.NoError(t, change(ctx, calls))
			assert.NotEmpty(t, s.asked)

			calls, s = asked(t, programsCallsConsole{may: []string{service.NonHumanIdentityActionDelete}})
			refused, is := errors.AsType[*identity.Refusal](change(ctx, calls))
			require.True(t, is)
			assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
			assert.Equal(t, refusal.ConsoleActionOff, refused.Reason)
			assert.Contains(t, refused.Say, "owner_action_disabled", "the word of the contract")
			assert.Empty(t, s.asked, "the change was made")

			calls, s = asked(t, programsCallsConsole{err: errProgramsCallsDown})
			require.ErrorIs(t, change(ctx, calls), errProgramsCallsDown)
			assert.Empty(t, s.asked, "the change was made")

			calls, _ = asked(t, ownersOf(nil))
			require.NoError(t, change(ctx, calls), "without a console only staff call")
		})
	}

	calls, _ := asked(t, programsCallsConsole{})
	_, err := calls.ListProjectResourceServers(programsCallsAsAlice(t),
		connect.NewRequest(&identitypb.ListProjectResourceServersRequest{ProjectId: programsCallsProject}))
	require.NoError(t, err, "a list changes nothing")
}
