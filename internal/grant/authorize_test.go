package grant

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// askingState is what the programs of these tests send to get back. It has to be written in another way in an address.
const askingState = "a state & more"

// askingChallenge has the form of an S256 challenge, and no test here solves it.
var askingChallenge = strings.Repeat("A", 43)

// askingGood is a request with nothing wrong in it, as change leaves it. Its answer goes to benchHere.
func askingGood(clientID, resource string, change ...func(ask *Ask)) Ask {
	ask := Ask{
		ResponseType: "code", ClientID: clientID, RedirectURI: benchHere, State: askingState, Challenge: askingChallenge,
		Method: "S256", Resources: []string{resource}, Network: benchNetwork,
	}
	for _, apply := range change {
		apply(&ask)
	}
	return ask
}

// askingPage is the id of the request whose page an address is. There is nothing else in that address.
func askingPage(t *testing.T, address string) string {
	t.Helper()
	at, err := url.Parse(address)
	require.NoError(t, err)
	query := at.Query()
	require.Equal(t, benchOrigin+AskPage+"?"+url.Values{"request_id": {query.Get("request_id")}}.Encode(), address)
	require.NotEmpty(t, query.Get("request_id"))
	return query.Get("request_id")
}

// askingSentBack is what a program is told at its own address, which has to be this one.
func askingSentBack(t *testing.T, redirect, address string) url.Values {
	t.Helper()
	at, err := url.Parse(address)
	require.NoError(t, err)
	says := at.Query()
	at.RawQuery = ""
	require.Equal(t, redirect, at.String())
	return says
}

// askingRows is how many requests of the project there are.
func askingRows(ctx context.Context, t *testing.T, b *bench) string {
	t.Helper()
	return b.text(ctx, t, `SELECT count(*)::text FROM program_requests WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
}

// askingNoPages is a project that cannot say where its pages are.
type askingNoPages struct{}

var errAskingNoPages = errors.New("nobody knows where the pages are")

func (askingNoPages) Of(context.Context) (string, error) { return "", errAskingNoPages }

func TestAuthorize(t *testing.T) {
	t.Parallel()

	t.Run("a good one", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		const redirect = "http://127.0.0.1:49152/callback"
		address, err := b.Authorize(ctx, askingGood(w.program, w.resource, func(ask *Ask) {
			ask.RedirectURI, ask.Scope = redirect, "tasks:write tasks:all tasks:read"
		}))
		require.NoError(t, err)
		id := askingPage(t, address)
		assert.Equal(t, identity.ProgramRequest{
			ID: id, ProjectID: identity.ProjectOf(ctx).ID, ClientID: w.program, Resource: w.resource,
			Scopes: []string{"tasks:read", "tasks:write"}, RedirectURI: redirect, State: askingState, Challenge: askingChallenge,
			AskedFrom: benchNetwork, AskedAtMs: benchAt, ExpiresAtMs: benchAt + requestMs, Given: []string{}, Revision: 1,
		}, answerRead(ctx, t, b, id), "it is nobody's yet, also where somebody is signed in")
		assert.Empty(t, endingTaken(t, b).events, "nothing happened to anybody")
	})

	t.Run("no address where the program named one", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		app := knownApp(ctx, t, b, "Reports", func(*store.OIDCClient, *identity.App) {})
		address, err := b.Authorize(ctx, askingGood(app, w.resource, func(ask *Ask) { ask.RedirectURI = "" }))
		require.NoError(t, err)
		assert.Equal(t, benchHere, answerRead(ctx, t, b, askingPage(t, address)).RedirectURI)
	})

	t.Run("no service named", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		ask := askingGood(w.program, "", func(ask *Ask) { ask.Resources = nil })
		address, err := b.Authorize(ctx, ask)
		require.NoError(t, err)
		assert.Equal(t, w.resource, answerRead(ctx, t, b, askingPage(t, address)).Resource, "the only one there is")

		b.serves(ctx, t, "notes", "notes:read")
		address, err = b.Authorize(ctx, ask)
		require.NoError(t, err)
		assert.Equal(t, "invalid_target", askingSentBack(t, benchHere, address).Get("error"))
	})

	t.Run("a long state", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		state := strings.Repeat("s", 2048)
		address, err := b.Authorize(ctx, askingGood(w.program, w.resource, func(ask *Ask) { ask.State = state }))
		require.NoError(t, err)
		assert.Equal(t, state, answerRead(ctx, t, b, askingPage(t, address)).State)

		address, err = b.Authorize(ctx, askingGood(w.program, w.resource, func(ask *Ask) { ask.State = state + "s" }))
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramAskInvalid)
		assert.Empty(t, address)
	})
}

// askingChange makes a good request a wrong one, or changes what it meets.
type askingChange func(ctx context.Context, t *testing.T, b *bench, w standingWorld, ask *Ask) context.Context

// askingWrong is a change of the request alone.
func askingWrong(change func(ask *Ask)) askingChange {
	return func(ctx context.Context, _ *testing.T, _ *bench, _ standingWorld, ask *Ask) context.Context {
		change(ask)
		return ctx
	}
}

// askingProject is a change of what the project says of programs.
func askingProject(change func(programs *identity.ProgramSettings)) askingChange {
	return func(ctx context.Context, _ *testing.T, b *bench, _ standingWorld, _ *Ask) context.Context {
		return b.ways(ctx, func(ways *identity.ProjectWays) { change(&ways.Programs) })
	}
}

func TestAuthorizeSendsNobodyAnywhere(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change askingChange
		code   connect.Code
		reason refusal.Reason
		why    string
	}{
		"programs are off": {
			askingProject(func(programs *identity.ProgramSettings) { programs.On = false }),
			connect.CodeFailedPrecondition, refusal.ProgramsOff, "",
		},
		"programs with an address are not taken": {
			askingProject(func(programs *identity.ProgramSettings) { programs.KnownBy = []string{identity.ProgramByRegistration} }),
			connect.CodeFailedPrecondition, refusal.ProgramUnknown, whyKnownBy,
		},
		"its network asked too often": {
			func(ctx context.Context, _ *testing.T, b *bench, _ standingWorld, _ *Ask) context.Context {
				b.d.Network = newKnownLimit(0)
				return ctx
			}, connect.CodeResourceExhausted, refusal.ProgramsAskTooOften, "",
		},
		"no program": {
			askingWrong(func(ask *Ask) { ask.ClientID = "" }), connect.CodeFailedPrecondition, refusal.ProgramUnknown, whyNoProgram,
		},
		"nobody's program": {
			askingWrong(func(ask *Ask) { ask.ClientID = "reg_" + identity.NewID() }),
			connect.CodeFailedPrecondition, refusal.ProgramUnknown, whyNoProgram,
		},
		"an address that none can have": {
			askingWrong(func(ask *Ask) { ask.ClientID = "https://editor.example.com" }),
			connect.CodeInvalidArgument, refusal.ProgramAddressInvalid, "",
		},
		"a host that does not answer": {
			askingWrong(func(ask *Ask) { ask.ClientID = "https://nobody.example.com/program.json" }),
			connect.CodeUnavailable, refusal.ProgramSilent, "",
		},
		"an address it never named": {
			askingWrong(func(ask *Ask) { ask.RedirectURI = "http://127.0.0.1/another" }),
			connect.CodeInvalidArgument, refusal.ProgramRedirectInvalid, "",
		},
		"none where it named two": {
			askingWrong(func(ask *Ask) { ask.RedirectURI = "" }), connect.CodeInvalidArgument, refusal.ProgramRedirectInvalid, "",
		},
		"no challenge": {
			askingWrong(func(ask *Ask) { ask.Challenge = "" }), connect.CodeInvalidArgument, refusal.ProgramAskInvalid, "",
		},
		"a state that is no text": {
			askingWrong(func(ask *Ask) { ask.State = "\xff" }), connect.CodeInvalidArgument, refusal.ProgramAskInvalid, "",
		},
		"the program was refused, at a web address": {
			func(ctx context.Context, t *testing.T, b *bench, w standingWorld, ask *Ask) context.Context {
				t.Helper()
				standingSays(ctx, t, b, "", w.program, identity.ProgramRefused)
				ask.RedirectURI = "https://editor.example.com/callback"
				return ctx
			}, connect.CodeFailedPrecondition, refusal.ProgramUnknown, whyStaff,
		},
		"another answer than a code, at a web address": {
			askingWrong(func(ask *Ask) { ask.RedirectURI, ask.ResponseType = "https://editor.example.com/callback", "token" }),
			connect.CodeInvalidArgument, refusal.ProgramAskInvalid, "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, w := newStandingWorld(t)
			ask := askingGood(w.program, w.resource)
			address, err := b.Authorize(c.change(ctx, t, b, w, &ask), ask)
			refused := benchRefused(t, err, c.code, c.reason)
			assert.Equal(t, c.why, refused.Whom.Why)
			assert.Empty(t, address)
			assert.Equal(t, "0", askingRows(ctx, t, b))
			if c.why == whyKnownBy {
				assert.Zero(t, b.hosts.asked.Load(), "no host is asked for nothing")
			}
		})
	}

	t.Run("a fault", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		address, err := b.Authorize(ctx, askingGood(w.program, servicesBroken(ctx, t, b, "notes")))
		require.Error(t, err)
		_, isRefusal := errors.AsType[*identity.Refusal](err)
		assert.False(t, isRefusal, "%v", err)
		assert.Empty(t, address, "a program is never told of a fault of ours")

		b.d.Origins = askingNoPages{}
		address, err = b.Authorize(ctx, askingGood(w.program, w.resource))
		require.ErrorIs(t, err, errAskingNoPages)
		assert.Empty(t, address)
	})
}

func TestAuthorizeSendsBack(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change askingChange
		word   string
	}{
		"another answer than a code": {askingWrong(func(ask *Ask) { ask.ResponseType = "token" }), "invalid_request"},
		"no kind of answer":          {askingWrong(func(ask *Ask) { ask.ResponseType = "" }), "invalid_request"},
		"a plain challenge":          {askingWrong(func(ask *Ask) { ask.Method = "plain" }), "invalid_request"},
		"no kind of challenge":       {askingWrong(func(ask *Ask) { ask.Method = "" }), "invalid_request"},
		"a scope there is none of":   {askingWrong(func(ask *Ask) { ask.Scope = "tasks:all" }), "invalid_scope"},
		"a service there is none of": {
			askingWrong(func(ask *Ask) { ask.Resources = []string{"https://nobody.example.com"} }), "invalid_target",
		},
		"two services": {
			func(ctx context.Context, t *testing.T, b *bench, _ standingWorld, ask *Ask) context.Context {
				t.Helper()
				notes, _ := b.serves(ctx, t, "notes", "notes:read")
				ask.Resources = append(ask.Resources, notes.Resource)
				return ctx
			}, "invalid_target",
		},
		"the program was refused": {
			func(ctx context.Context, t *testing.T, b *bench, w standingWorld, _ *Ask) context.Context {
				t.Helper()
				standingSays(ctx, t, b, "", w.program, identity.ProgramRefused)
				return ctx
			}, "unauthorized_client",
		},
		"programs that register themselves are not taken": {
			func(ctx context.Context, t *testing.T, b *bench, _ standingWorld, ask *Ask) context.Context {
				t.Helper()
				ask.ClientID = b.known(ctx, t, "script", identity.ProgramByRegistration)
				return b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.KnownBy = []string{identity.ProgramByAddress} })
			}, "unauthorized_client",
		},
		"too many wait": {
			func(ctx context.Context, _ *testing.T, b *bench, _ standingWorld, _ *Ask) context.Context {
				b.d.Limits.Waiting = 0
				return ctx
			}, "temporarily_unavailable",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, w := newStandingWorld(t)
			ask := askingGood(w.program, w.resource)
			address, err := b.Authorize(c.change(ctx, t, b, w, &ask), ask)
			require.NoError(t, err)
			assert.Equal(t, url.Values{"error": {c.word}, "state": {askingState}, "iss": {benchOrigin}},
				askingSentBack(t, benchHere, address))
			assert.Equal(t, "0", askingRows(ctx, t, b))
		})
	}
}

func TestIsChallenge(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		text string
		is   bool
	}{
		"43 letters":                 {askingChallenge, true},
		"every kind of letter":       {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", true},
		"none":                       {"", false},
		"one too few":                {askingChallenge[1:], false},
		"one too many":               {askingChallenge + "A", false},
		"a letter of no address":     {askingChallenge[1:] + "+", false},
		"with what fills it up":      {askingChallenge + "=", false},
		"with a new line":            {askingChallenge + "\n", false},
		"a new line in the middle":   {askingChallenge[:20] + "\n" + askingChallenge[20:], false},
		"bits that belong to no sum": {askingChallenge[1:] + "B", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.is, isChallenge(c.text))
		})
	}
}

func TestRedirectOf(t *testing.T) {
	t.Parallel()
	const web, another = "https://editor.example.com/callback", "http://127.0.0.1:49152/callback"
	for name, c := range map[string]struct {
		knownBy string
		named   []string
		asked   string
		webToo  bool // the project sends a program that registered itself to a web address
		goes    string
		reason  refusal.Reason
	}{
		"one it named":                   {identity.ProgramByAddress, []string{benchHere, web}, web, false, web, ""},
		"another port on this computer":  {identity.ProgramByAddress, []string{benchHere, web}, another, false, another, ""},
		"another port of a web address":  {identity.ProgramByAddress, []string{web}, "https://editor.example.com:8443/callback", false, "", refusal.ProgramRedirectInvalid},
		"one it never named":             {identity.ProgramByAddress, []string{benchHere, web}, "https://mallory.example.net/", false, "", refusal.ProgramRedirectInvalid},
		"another path":                   {identity.ProgramByAddress, []string{web}, web + "/more", false, "", refusal.ProgramRedirectInvalid},
		"none asked, and one named":      {identity.ProgramByAddress, []string{web}, "", false, web, ""},
		"none asked, and two named":      {identity.ProgramByAddress, []string{benchHere, web}, "", false, "", refusal.ProgramRedirectInvalid},
		"none asked, and none named":     {identity.ProgramByAddress, nil, "", false, "", refusal.ProgramRedirectInvalid},
		"one that leads nowhere":         {identity.ProgramByApp, []string{"javascript:alert(1)"}, "javascript:alert(1)", false, "", refusal.ProgramRedirectInvalid},
		"the only one, and it is none":   {identity.ProgramByApp, []string{"http://editor.example.com/"}, "", false, "", refusal.ProgramRedirectInvalid},
		"registered, on this computer":   {identity.ProgramByRegistration, []string{benchHere}, another, false, another, ""},
		"registered, at a web address":   {identity.ProgramByRegistration, []string{web}, web, false, "", refusal.ProgramAnswerNotHere},
		"registered, with none asked":    {identity.ProgramByRegistration, []string{web}, "", false, "", refusal.ProgramAnswerNotHere},
		"registered, where that is let":  {identity.ProgramByRegistration, []string{web}, web, true, web, ""},
		"registered, let, never named":   {identity.ProgramByRegistration, []string{web}, web + "/more", true, "", refusal.ProgramRedirectInvalid},
		"an app is not asked that":       {identity.ProgramByApp, []string{web}, web, false, web, ""},
		"nor is one that has an address": {identity.ProgramByAddress, []string{web}, web, false, web, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			goes, err := redirectOf(known{ClientID: "a program", KnownBy: c.knownBy, RedirectURIs: c.named}, c.asked,
				identity.ProgramSettings{On: true, RegisteredWeb: c.webToo})
			assert.Equal(t, c.goes, goes)
			switch c.reason {
			case "":
				require.NoError(t, err)
			case refusal.ProgramAnswerNotHere:
				benchRefused(t, err, connect.CodeFailedPrecondition, c.reason)
			default:
				benchRefused(t, err, connect.CodeInvalidArgument, c.reason)
			}
		})
	}
}

func TestOffered(t *testing.T) {
	t.Parallel()
	const tasks, notes = "https://tasks.example.com", "https://notes.example.com"
	svc := service{Resource: tasks, Scopes: []identity.ServiceScope{
		{Scope: "tasks:read", ByDefault: true}, {Scope: "tasks:write", Changes: true}, {Scope: "tasks:plan"},
	}}
	app := func(reach ...identity.ProgramReach) known {
		return known{KnownBy: identity.ProgramByApp, ActsAt: reach}
	}
	for name, c := range map[string]struct {
		program known
		asked   string
		scopes  []string
	}{
		"a program":                     {known{KnownBy: identity.ProgramByAddress}, "tasks:plan tasks:read", []string{"tasks:read", "tasks:plan"}},
		"one that registered itself":    {known{KnownBy: identity.ProgramByRegistration}, "tasks:write", []string{"tasks:write"}},
		"one that names none":           {known{KnownBy: identity.ProgramByAddress}, "", []string{"tasks:read"}},
		"one the service does not have": {known{KnownBy: identity.ProgramByAddress}, "tasks:read tasks:all", []string{"tasks:read"}},
		"nothing the service has":       {known{KnownBy: identity.ProgramByAddress}, "tasks:all", nil},
		"an app that may have all":      {app(identity.ProgramReach{Resource: tasks}), "tasks:read tasks:write", []string{"tasks:read", "tasks:write"}},
		"an app with less than it asks for": {
			app(identity.ProgramReach{Resource: tasks, Scopes: []string{"tasks:write"}}), "tasks:read tasks:write", []string{"tasks:write"},
		},
		"an app with a scope that is gone": {
			app(identity.ProgramReach{Resource: tasks, Scopes: []string{"tasks:read", "tasks:all"}}), "tasks:read tasks:all", []string{"tasks:read"},
		},
		"an app that asks for what it may not have": {
			app(identity.ProgramReach{Resource: tasks, Scopes: []string{"tasks:write"}}), "tasks:plan", nil,
		},
		"an app that names none and may not have the usual one": {
			app(identity.ProgramReach{Resource: tasks, Scopes: []string{"tasks:write"}}), "", nil,
		},
		"an app with nothing at this service": {app(identity.ProgramReach{Resource: notes}), "tasks:read", nil},
		"an app that acts nowhere":            {app(), "tasks:read", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scopes, err := offered(c.program, svc, c.asked)
			assert.Equal(t, c.scopes, scopes)
			if c.scopes == nil {
				benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramScopeUnknown)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestSentBack(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	b.serves(ctx, t, "tasks", "tasks:read")
	const web = "https://editor.example.com/callback"
	refused := identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramScopeUnknown, "Nothing to give.").Of(identity.Whom{Why: "a reason"})
	program := func(knownBy, word string) known {
		p, err := b.program(ctx, b.known(ctx, t, "editor-"+strings.ToLower(knownBy+word), knownBy))
		require.NoError(t, err)
		require.NotNil(t, p)
		if word != "" {
			standingSays(ctx, t, b, "", p.ClientID, word)
		}
		return *p
	}
	stranger, vouched := program(identity.ProgramByAddress, ""), program(identity.ProgramByAddress, identity.ProgramVouched)
	app, registered := program(identity.ProgramByApp, ""), program(identity.ProgramByRegistration, "")
	outcast := program(identity.ProgramByAddress, identity.ProgramRefused)

	t.Run("sent on", func(t *testing.T) {
		for name, c := range map[string]struct {
			program  known
			redirect string
		}{
			"an app":                             {app, web},
			"one that the staff vouched for":     {vouched, web},
			"on this computer":                   {stranger, benchHere},
			"registered itself on this computer": {registered, benchHere},
			"an app on this computer":            {app, benchHere},
		} {
			b.logs.TakeAll()
			address, err := b.sentBack(ctx, c.program, c.redirect, askingState, fmt.Errorf("asking: %w", refused))
			require.NoError(t, err, name)
			assert.Equal(t, url.Values{"error": {"invalid_scope"}, "state": {askingState}, "iss": {benchOrigin}},
				askingSentBack(t, c.redirect, address), name)

			lines := endingLogged(b, refusal.MsgRPC)
			require.Len(t, lines, 1, name)
			assert.Equal(t, map[string]any{
				"reason": string(refusal.ProgramScopeUnknown), "project_id": identity.ProjectOf(ctx).ID,
				"client_id": c.program.ClientID, "why": "a reason",
			}, lines[0], name)
		}
	})

	t.Run("kept here", func(t *testing.T) {
		for name, p := range map[string]known{
			"nobody answers for it":    stranger,
			"it registered itself":     registered,
			"the staff refused it":     outcast,
			"there is no such program": {ClientID: "nobody", KnownBy: identity.ProgramByRegistration},
			"it is known in no way":    {ClientID: "nobody"},
		} {
			address, err := b.sentBack(ctx, p, web, askingState, refused)
			assert.Empty(t, address, name)
			assert.Equal(t, *refused, benchRefused(t, err, refused.Code, refused.Reason), name)
		}
		assert.Empty(t, endingLogged(b, refusal.MsgRPC), "whoever shows the page writes the line")
	})

	t.Run("without a state", func(t *testing.T) {
		address, err := b.sentBack(ctx, app, web, "", refused)
		require.NoError(t, err)
		assert.Equal(t, url.Values{"error": {"invalid_scope"}, "iss": {benchOrigin}}, askingSentBack(t, web, address))
	})

	t.Run("what no program is told", func(t *testing.T) {
		fault := errors.New("the disk is full")
		address, err := b.sentBack(ctx, app, web, askingState, fault)
		require.ErrorIs(t, err, fault)
		assert.Empty(t, address)

		other := identity.Refuse(connect.CodeNotFound, refusal.ProgramRequestUnknown, "no such request")
		require.Empty(t, WireCode(other.Reason))
		address, err = b.sentBack(ctx, app, web, askingState, other)
		require.ErrorIs(t, err, other)
		assert.Empty(t, address)
	})
}

func TestSentBackFails(t *testing.T) {
	t.Parallel()
	b, ctx, w := newStandingWorld(t)
	p, err := b.program(ctx, w.program)
	require.NoError(t, err)
	refused := badAsk("The response type is not code.")

	stopped, stop := context.WithCancel(ctx)
	stop()
	address, err := b.sentBack(stopped, *p, "https://editor.example.com/callback", "", refused)
	require.ErrorIs(t, err, context.Canceled, "who answers for it cannot be read")
	assert.Empty(t, address)

	b.d.Origins = askingNoPages{}
	address, err = b.sentBack(ctx, *p, benchHere, "", refused)
	require.ErrorIs(t, err, errAskingNoPages)
	assert.Empty(t, address)
	assert.Empty(t, endingLogged(b, refusal.MsgRPC), "nobody was sent back")
}

func TestAnswerAddress(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	const web = "https://editor.example.com/callback"
	for name, c := range map[string]struct {
		redirect, state string
		answer          url.Values
		says            url.Values
	}{
		"a code": {web, askingState, url.Values{"code": {"one"}}, url.Values{"code": {"one"}, "state": {askingState}, "iss": {benchOrigin}}},
		"a no": {
			web, askingState,
			url.Values{"error": {"access_denied"}},
			url.Values{"error": {"access_denied"}, "state": {askingState}, "iss": {benchOrigin}},
		},
		"no state": {web, "", url.Values{"code": {"one"}}, url.Values{"code": {"one"}, "iss": {benchOrigin}}},
		"on this computer": {
			"http://127.0.0.1:49152/callback", askingState,
			url.Values{"code": {"one"}},
			url.Values{"code": {"one"}, "state": {askingState}, "iss": {benchOrigin}},
		},
		"what the program has there itself stays": {
			web + "?from=here&iss=https%3A%2F%2Fmallory.example.net", askingState,
			url.Values{"code": {"one"}},
			url.Values{"from": {"here"}, "code": {"one"}, "state": {askingState}, "iss": {benchOrigin}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := len(c.answer)
			address, err := b.answerAddress(ctx, c.redirect, c.state, c.answer)
			require.NoError(t, err)
			place, _, _ := strings.Cut(c.redirect, "?")
			assert.Equal(t, c.says, askingSentBack(t, place, address))
			assert.Len(t, c.answer, before, "what was given is left as it was")
		})
	}

	t.Run("an address that leads nowhere", func(t *testing.T) {
		t.Parallel()
		address, err := b.answerAddress(ctx, "javascript:mallory", "", url.Values{"code": {"one"}})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "mallory")
		assert.NotContains(t, err.Error(), "one")
		assert.Empty(t, address)
	})
	t.Run("nobody knows where the pages are", func(t *testing.T) {
		t.Parallel()
		with := b.d
		with.Origins = askingNoPages{}
		address, err := New(with).answerAddress(ctx, web, "", url.Values{"code": {"one"}})
		require.ErrorIs(t, err, errAskingNoPages)
		assert.Empty(t, address)
	})
}
