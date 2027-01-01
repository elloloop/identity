//go:build browsere2e

package browsere2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/chromedp/chromedp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/grant/grantpages"
	"github.com/elloloop/identity/internal/grant/grantweb"
)

const (
	programsRequest  = "request-of-notes"
	programsRevision = 3
	// programsCode is the code that the program on another screen shows, as the service keeps it in mind.
	programsCode = "BCDFGHJK"
	// programsStill is how long nobody can have said yes after the page read a request.
	programsStill = time.Second

	programsRead  = "notes:read"
	programsTags  = "notes.tags"
	programsWrite = "notes:write"

	programsAskedBy = "203.0.113.7"
	programsHelper  = "helper-of-alice"
)

// programsHost is the two pages about programs as a browser meets them, with a program at an origin of its own. The
// calls that the pages make are answered here, in the shapes of the contract and from the few facts below. Signing in
// is answered by the pagesHost inside it, as these pages do that with the same script.
type programsHost struct {
	*pagesHost

	program *httptest.Server

	mu sync.Mutex
	// asking is what is there by a request's id or its code, and nobody else's address finds it.
	asking map[string]*identitypb.GetAskingProgramResponse
	// taken says who opened each request first, by its id. To anybody else there is no such request.
	taken map[string]string
	// goesTo is where the answer to a request goes, where that is not the program's own server.
	goesTo map[string]string
	// tired is how often the service still says that a sign-in is too old for what the page asks.
	tired int
	// readAt is when the page read a request last, as a yes that comes at once is not one.
	readAt map[string]time.Time
	// nameless says whose account has no name yet, by their address. A program is let in nowhere for them.
	nameless map[string]bool
	// named are the names that people gave their accounts, in the order they came.
	named []string
	// answered and asked are what people sent, in the order it came.
	answered []*identitypb.AnswerProgramRequest
	asked    []*identitypb.AskTenantForProgramRequest
}

// newProgramsHost serves the pages with these requests of a program, or with programsAsks alone where none is given.
func newProgramsHost(t *testing.T, asks ...*identitypb.GetAskingProgramResponse) *programsHost {
	t.Helper()
	h := &programsHost{
		pagesHost: newPagesHost(t),
		asking:    map[string]*identitypb.GetAskingProgramResponse{}, taken: map[string]string{}, goesTo: map[string]string{},
		readAt: map[string]time.Time{}, nameless: map[string]bool{},
	}
	if len(asks) == 0 {
		asks = append(asks, programsAsks())
	}
	for _, one := range asks {
		h.asking[one.GetRequestId()] = one
		if one.GetByCode() {
			h.asking[programsCode] = one
		}
	}

	program := http.NewServeMux()
	program.HandleFunc("GET /start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, h.pages.URL+grant.AskPage+"?"+url.Values{"request_id": {asks[0].GetRequestId()}}.Encode(), http.StatusFound)
	})
	program.HandleFunc("GET /back", func(w http.ResponseWriter, r *http.Request) {
		title := "Notes Helper is in"
		if r.FormValue("error") != "" {
			title = "Notes Helper stays out"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html><html lang="en"><title>%[1]s</title><h1>%[1]s</h1>`, title)
	})
	h.program = httptest.NewServer(program)
	t.Cleanup(h.program.Close)

	mux := http.NewServeMux()
	procedures, calls := identityv1connect.NewIdentityServiceHandler(h)
	mux.HandleFunc(procedures, func(w http.ResponseWriter, r *http.Request) {
		h.pagesHost.mu.Lock()
		h.called = append(h.called, path.Base(r.URL.Path))
		h.pagesHost.mu.Unlock()
		calls.ServeHTTP(w, r)
	})
	grantpages.New(apppages.New(pagesSettings{h.pagesHost}, zap.NewNop())).Mount(mux)
	h.pages = httptest.NewServer(grantweb.Bounds(mux))
	t.Cleanup(h.pages.Close)
	return h
}

// programsAsks is a request of a program that is known by its address and runs on the person's own computer. It may act
// in their own space and in Acme.
func programsAsks(changes ...func(*identitypb.GetAskingProgramResponse)) *identitypb.GetAskingProgramResponse {
	scopes := []string{programsRead, programsTags, programsWrite}
	asks := &identitypb.GetAskingProgramResponse{
		RequestId: programsRequest, Revision: programsRevision,
		Program: &identitypb.Program{
			ClientId: "https://notes.example/program", Name: "Notes Helper", Host: "notes.example",
			KnownBy: identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_ADDRESS,
		},
		Service: &identitypb.ProgramService{Resource: "https://api.example.com/notes", Name: "Notes", Scopes: []*identitypb.ProgramScope{
			{Scope: programsRead, Label: "Read your notes"},
			{Scope: programsTags, Label: "Schlagwörter lesen"},
			{Scope: programsWrite, Label: "Write and delete notes", Changes: true},
		}},
		Places: []*identitypb.ProgramPlace{
			{State: identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN, Scopes: scopes},
			programsAcme(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN),
		},
		ThisComputer: true, AnswerHost: "127.0.0.1",
		AskedAt: timestamppb.New(time.Now().Add(-3*time.Minute - 10*time.Second)), ExpiresAt: timestamppb.New(time.Now().Add(7 * time.Minute)),
		Look: pagesLook(),
	}
	for _, change := range changes {
		change(asks)
	}
	return asks
}

// programsAcme is a company that lets a program have two of the three things for 45 days, also as somebody's helper.
func programsAcme(state identitypb.ProgramPlaceState) *identitypb.ProgramPlace {
	place := &identitypb.ProgramPlace{
		Tenant: &identitypb.TenantLook{TenantId: "acme", Name: "Acme", Domain: "acme.example"},
		State:  state, Scopes: []string{programsRead, programsWrite}, LongestSeconds: int64((45 * 24 * time.Hour).Seconds()),
		Actors: []*identitypb.ProgramActor{{UserId: programsHelper, Name: "Build helper"}},
	}
	if state == identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF {
		place.Steps = pagesSteps()
	}
	return place
}

// programsOnlyAcme leaves the program no other place than Acme, in this state.
func programsOnlyAcme(state identitypb.ProgramPlaceState) func(*identitypb.GetAskingProgramResponse) {
	return func(asks *identitypb.GetAskingProgramResponse) {
		asks.Places = []*identitypb.ProgramPlace{programsAcme(state)}
	}
}

// programsByCode has the program run on another screen, which shows programsCode.
func programsByCode(asks *identitypb.GetAskingProgramResponse) {
	asks.ByCode, asks.ThisComputer, asks.AnswerHost, asks.AskedFrom = true, false, "", programsAskedBy
}

func (h *programsHost) asks() string {
	return h.pages.URL + grant.AskPage + "?request_id=" + programsRequest
}

// changes makes the request another one than the page read, as when a rule is changed meanwhile.
func (h *programsHost) changes(change func(*identitypb.GetAskingProgramResponse)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asking[programsRequest].Revision++
	change(h.asking[programsRequest])
}

// answers returns what people answered so far.
func (h *programsHost) answers() []*identitypb.AnswerProgramRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.answered)
}

// signedIn returns the session that a call comes from.
func (h *programsHost) signedIn(header http.Header) (pagesSession, error) {
	h.pagesHost.mu.Lock()
	defer h.pagesHost.mu.Unlock()
	return h.session(header)
}

// opensFor signs somebody in without the pages, and returns their token.
func (h *programsHost) opensFor(session pagesSession) string {
	h.pagesHost.mu.Lock()
	defer h.pagesHost.mu.Unlock()
	return h.opens(session)
}

// runsSoon starts the time that is left of a request over where the test wants to see it run out.
func (h *programsHost) runsSoon(kept *identitypb.GetAskingProgramResponse) {
	h.pagesHost.mu.Lock()
	defer h.pagesHost.mu.Unlock()
	if h.runsOut > 0 {
		kept.ExpiresAt = timestamppb.New(time.Now().Add(h.runsOut))
	}
}

// theirs returns the request that a session may read, as it stands for it: a place that asked for more is open once the
// step was shown. The caller holds the lock.
func (h *programsHost) theirs(session pagesSession, key string) (*identitypb.GetAskingProgramResponse, error) {
	kept := h.asking[key]
	if kept == nil || !time.Now().Before(kept.GetExpiresAt().AsTime()) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no request waits here"))
	}
	if owner := h.taken[kept.GetRequestId()]; owner != "" && owner != session.address {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no request waits here"))
	}
	h.taken[kept.GetRequestId()] = session.address
	h.runsSoon(kept)
	shown, _ := proto.Clone(kept).(*identitypb.GetAskingProgramResponse)
	for _, place := range shown.GetPlaces() {
		if session.stepped && place.GetState() == identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF {
			place.State, place.Steps = identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN, nil
		}
		if h.nameless[session.address] {
			place.State, place.Steps = identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED, nil
		}
	}
	return shown, nil
}

// programsPlace returns the place of a request with this id, where empty is the person's own space.
func programsPlace(asks *identitypb.GetAskingProgramResponse, tenantID string) *identitypb.ProgramPlace {
	for _, place := range asks.GetPlaces() {
		if place.GetTenant().GetTenantId() == tenantID {
			return place
		}
	}
	return nil
}

// programsTired is what the service answers to a sign-in that is too old.
func programsTired() error {
	err := connect.NewError(connect.CodeFailedPrecondition, errors.New("sign in again for this"))
	detail, broken := connect.NewErrorDetail(&identitypb.MoreProofNeededDetails{})
	if broken != nil {
		return broken
	}
	err.AddDetail(detail)
	return err
}

func (h *programsHost) GetAskingProgram(_ context.Context, req *connect.Request[identitypb.GetAskingProgramRequest]) (*connect.Response[identitypb.GetAskingProgramResponse], error) {
	session, err := h.signedIn(req.Header())
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tired > 0 {
		h.tired--
		return nil, programsTired()
	}
	key := req.Msg.GetRequestId()
	if code := req.Msg.GetCode(); code != "" {
		if key = strings.NewReplacer(" ", "", "-", "").Replace(strings.ToUpper(code)); key != programsCode {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("no program shows this code; look at it once more"))
		}
	}
	shown, err := h.theirs(session, key)
	if err != nil {
		return nil, err
	}
	h.readAt[shown.GetRequestId()] = time.Now()
	if h.people[session.address].stranger {
		return connect.NewResponse(&identitypb.GetAskingProgramResponse{
			RequestId: shown.GetRequestId(), Revision: shown.GetRevision(), ExpiresAt: shown.GetExpiresAt(), Look: shown.GetLook(),
		}), nil
	}
	return connect.NewResponse(shown), nil
}

func (h *programsHost) GetCurrentUser(_ context.Context, req *connect.Request[identitypb.GetCurrentUserRequest]) (*connect.Response[identitypb.GetCurrentUserResponse], error) {
	session, err := h.signedIn(req.Header())
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	user := &identitypb.User{Email: session.address, Name: "Ada"}
	if h.nameless[session.address] {
		user.Name = ""
	}
	return connect.NewResponse(&identitypb.GetCurrentUserResponse{User: user}), nil
}

func (h *programsHost) UpdateProfile(_ context.Context, req *connect.Request[identitypb.UpdateProfileRequest]) (*connect.Response[identitypb.UpdateProfileResponse], error) {
	session, err := h.signedIn(req.Header())
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.nameless, session.address)
	h.named = append(h.named, req.Msg.GetName())
	return connect.NewResponse(&identitypb.UpdateProfileResponse{User: &identitypb.User{Email: session.address, Name: req.Msg.GetName()}}), nil
}

// names are the names that people gave their accounts.
func (h *programsHost) names() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.named)
}

func (h *programsHost) AnswerProgram(_ context.Context, req *connect.Request[identitypb.AnswerProgramRequest]) (*connect.Response[identitypb.AnswerProgramResponse], error) {
	session, err := h.signedIn(req.Header())
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	said := req.Msg
	asks, err := h.theirs(session, said.GetRequestId())
	if err != nil {
		return nil, err
	}
	answer := url.Values{"state": {"state-of-the-program"}, "error": {"access_denied"}}
	if said.GetYes() {
		if err := h.takes(asks, said); err != nil {
			return nil, err
		}
		answer = url.Values{"state": {"state-of-the-program"}, "code": {pagesOneTime}}
	}
	h.answered = append(h.answered, said)
	delete(h.asking, said.GetRequestId())
	if asks.GetByCode() {
		delete(h.asking, programsCode)
		return connect.NewResponse(&identitypb.AnswerProgramResponse{}), nil
	}
	address := h.goesTo[said.GetRequestId()]
	if address == "" {
		address = h.program.URL + "/back"
	}
	return connect.NewResponse(&identitypb.AnswerProgramResponse{RedirectUri: address + "?" + answer.Encode()}), nil
}

// takes refuses a yes as the service does. One that comes sooner than anybody could have read the page is a fault of
// the page, so it is answered as one. The caller holds the lock.
func (h *programsHost) takes(asks *identitypb.GetAskingProgramResponse, said *identitypb.AnswerProgramRequest) error {
	if time.Since(h.readAt[asks.GetRequestId()]) < programsStill {
		return connect.NewError(connect.CodeInternal, errors.New("a yes before anybody could read what it is for"))
	}
	if said.GetExpectedRevision() != asks.GetRevision() {
		return connect.NewError(connect.CodeAborted, errors.New("the request changed; read it again"))
	}
	place := programsPlace(asks, said.GetTenantId())
	if place.GetState() != identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("the program may not act there yet"))
	}
	if len(said.GetScopes()) == 0 {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("name what the program may do"))
	}
	for _, scope := range said.GetScopes() {
		if !slices.Contains(place.GetScopes(), scope) {
			return connect.NewError(connect.CodeInvalidArgument, errors.New("the program may not do that there"))
		}
	}
	if as := said.GetActsAsUserId(); as != "" && !slices.ContainsFunc(place.GetActors(), func(one *identitypb.ProgramActor) bool { return one.GetUserId() == as }) {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("the program may not act as that identity"))
	}
	return nil
}

func (h *programsHost) AskTenantForProgram(_ context.Context, req *connect.Request[identitypb.AskTenantForProgramRequest]) (*connect.Response[identitypb.AskTenantForProgramResponse], error) {
	session, err := h.signedIn(req.Header())
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := h.theirs(session, req.Msg.GetRequestId()); err != nil {
		return nil, err
	}
	place := programsPlace(h.asking[req.Msg.GetRequestId()], req.Msg.GetTenantId())
	if place.GetState() != identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("nobody has to be asked there"))
	}
	place.State = identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASKED
	h.asked = append(h.asked, req.Msg)
	return connect.NewResponse(&identitypb.AskTenantForProgramResponse{}), nil
}

// programsEvaluate has one function of the page's own words answer, and returns that as JSON. The page has to be one of
// the two: the file is the one it runs, and nothing is copied.
func programsEvaluate(tab *pagesTab, function string, arguments ...any) (string, error) {
	given := make([]string, 0, len(arguments))
	for _, one := range arguments {
		written, err := programsWritten(one)
		if err != nil {
			return "", fmt.Errorf("writing an argument of %s: %w", function, err)
		}
		given = append(given, written)
	}
	named, err := programsWritten(function)
	if err != nil {
		return "", fmt.Errorf("writing the name of a function: %w", err)
	}
	var said string
	err = chromedp.Run(tab.ctx, chromedp.Evaluate(`JSON.stringify(words[`+named+`](`+strings.Join(given, ", ")+`))`, &said))
	if err != nil {
		return "", fmt.Errorf("asking the page for %s: %w", function, err)
	}
	return said, nil
}

// programsWritten writes an argument as the page has it: a message as the service's answer has it, and all else as JSON.
func programsWritten(argument any) (string, error) {
	if message, ok := argument.(proto.Message); ok {
		written, err := protojson.Marshal(message)
		return string(written), err
	}
	written, err := json.Marshal(argument)
	return string(written), err
}

// programsWords evaluates one function of words.js in the browser, with the arguments as the page would give them.
func programsWords(t *testing.T, tab *pagesTab, function string, arguments ...any) string {
	t.Helper()
	said, err := programsEvaluate(tab, function, arguments...)
	require.NoError(t, err)
	return said
}

// TestTheHostOfTheProgramsPages holds the bench to what the service answers, as every test of the pages leans on it.
func TestTheHostOfTheProgramsPages(t *testing.T) {
	ctx := context.Background()
	h := newProgramsHost(t, programsAsks(func(asks *identitypb.GetAskingProgramResponse) {
		asks.Places = append(asks.Places, programsAcme(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN))
		asks.Places[2].Tenant = &identitypb.TenantLook{TenantId: "beta", Name: "Beta"}
		asks.Places[1] = programsAcme(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF)
	}))
	service := identityv1connect.NewIdentityServiceClient(h.pages.Client(), h.pages.URL)
	member, other := h.opensFor(pagesSession{address: pagesMember}), h.opensFor(pagesSession{address: "bob@acme.example"})
	read := func(token, id string) (*connect.Response[identitypb.GetAskingProgramResponse], error) {
		return service.GetAskingProgram(ctx, programsAs(token, &identitypb.GetAskingProgramRequest{Asked: &identitypb.GetAskingProgramRequest_RequestId{RequestId: id}}))
	}
	says := func(token string, said *identitypb.AnswerProgramRequest) (*connect.Response[identitypb.AnswerProgramResponse], error) {
		said.RequestId, said.Yes = programsRequest, true
		return service.AnswerProgram(ctx, programsAs(token, said))
	}

	_, err := read("nobody's token", programsRequest)
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	_, err = read(member, "another request")
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))
	asked, err := read(member, programsRequest)
	require.NoError(t, err)
	assert.Equal(t, "Notes Helper", asked.Msg.GetProgram().GetName())
	_, err = read(other, programsRequest)
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err), "the first account has it")

	good := func() *identitypb.AnswerProgramRequest {
		return &identitypb.AnswerProgramRequest{ExpectedRevision: programsRevision, Scopes: []string{programsRead}}
	}
	_, err = says(member, good())
	assert.Equal(t, connect.CodeInternal, connect.CodeOf(err), "nobody reads so fast")
	h.mu.Lock()
	h.readAt[programsRequest] = time.Now().Add(-programsStill)
	h.mu.Unlock()
	for name, refused := range map[string]struct {
		change func(*identitypb.AnswerProgramRequest)
		code   connect.Code
	}{
		"another revision":        {func(said *identitypb.AnswerProgramRequest) { said.ExpectedRevision++ }, connect.CodeAborted},
		"no place of theirs":      {func(said *identitypb.AnswerProgramRequest) { said.TenantId = "gamma" }, connect.CodeFailedPrecondition},
		"a place that wants more": {func(said *identitypb.AnswerProgramRequest) { said.TenantId = "acme" }, connect.CodeFailedPrecondition},
		"nothing to do":           {func(said *identitypb.AnswerProgramRequest) { said.Scopes = nil }, connect.CodeInvalidArgument},
		"something else":          {func(said *identitypb.AnswerProgramRequest) { said.Scopes = []string{"notes.share"} }, connect.CodeInvalidArgument},
		"as somebody else's":      {func(said *identitypb.AnswerProgramRequest) { said.ActsAsUserId = programsHelper }, connect.CodeInvalidArgument},
	} {
		said := good()
		refused.change(said)
		_, err := says(member, said)
		assert.Equal(t, refused.code, connect.CodeOf(err), name)
	}
	assert.Empty(t, h.answers())

	asks := func(tenantID string) error {
		_, err := service.AskTenantForProgram(ctx, programsAs(member, &identitypb.AskTenantForProgramRequest{RequestId: programsRequest, TenantId: tenantID}))
		return err
	}
	assert.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(asks("acme")))
	require.NoError(t, asks("beta"))
	assert.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(asks("beta")), "it is asked already")
	asked, err = read(h.opensFor(pagesSession{address: pagesMember, stepped: true}), programsRequest)
	require.NoError(t, err)
	assert.Equal(t, identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN, programsPlace(asked.Msg, "acme").GetState(), "the step was shown")
	assert.Equal(t, identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASKED, programsPlace(asked.Msg, "beta").GetState())

	no, err := service.AnswerProgram(ctx, programsAs(member, &identitypb.AnswerProgramRequest{RequestId: programsRequest}))
	require.NoError(t, err)
	assert.Contains(t, no.Msg.GetRedirectUri(), h.program.URL+"/back?error=access_denied")
	_, err = read(member, programsRequest)
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err), "it is answered")

	stranger := newProgramsHost(t)
	token := stranger.opensFor(pagesSession{address: pagesStranger})
	nowhere, err := identityv1connect.NewIdentityServiceClient(stranger.pages.Client(), stranger.pages.URL).GetAskingProgram(ctx,
		programsAs(token, &identitypb.GetAskingProgramRequest{Asked: &identitypb.GetAskingProgramRequest_RequestId{RequestId: programsRequest}}))
	require.NoError(t, err)
	assert.Nil(t, nowhere.Msg.GetProgram())
	assert.Empty(t, nowhere.Msg.GetPlaces())
}

// programsAs is a call with somebody's token.
func programsAs[T any](token string, message *T) *connect.Request[T] {
	req := connect.NewRequest(message)
	req.Header().Set("Authorization", "Bearer "+token)
	return req
}

// TestTheWordsCanBeAsked holds that a function which is renamed or taken away is found out, and not read as no words.
func TestTheWordsCanBeAsked(t *testing.T) {
	h := newProgramsHost(t)
	tab := newPagesTab(t, newBrowser(t), pagesPhone)
	_, err := programsEvaluate(tab, "where", &identitypb.ProgramPlace{})
	require.Error(t, err, "a page that has no words")

	tab.goes(h.pages.URL + grant.CodePage)
	tab.asksWho(programsSignIn)
	assert.JSONEq(t, `"Your own space"`, programsWords(t, tab, "where", &identitypb.ProgramPlace{}))
	assert.JSONEq(t, `"Acme"`, programsWords(t, tab, "where", programsAcme(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN)))
	_, err = programsEvaluate(tab, "whence", &identitypb.ProgramPlace{})
	require.Error(t, err)
}
