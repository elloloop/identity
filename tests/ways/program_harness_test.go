//go:build e2e || load

package ways

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

const (
	programReads  = "notes:read"
	programWrites = "notes:write"
)

// programOf is a program of each kind that the stand-in takes.
func programOf(w *World, s *programStand, kind ProgramKind) *Program {
	if kind == AsAnApp {
		return programStandsAlone(w, s)
	}
	return w.Product.NewProgram("Notes Helper", kind)
}

// programKinds are the kinds, by what a test calls them.
var programKinds = map[string]ProgramKind{
	"by its address": ByItsAddress, "by its address, with a key": ByItsAddressWithKeys, "registers itself": ByRegistration, "is an app": AsAnApp,
}

func TestAServiceOfTheHarness(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)

	notes := w.Product.AddProgramService("Notes")
	assert.True(t, strings.HasPrefix(notes.Server.URL, "https://notes.harbour.example:"), notes.Server.URL)
	assert.Equal(t, notes.Server.URL, notes.Row.GetResource())
	assert.Equal(t, "Notes", notes.name())
	assert.NotEmpty(t, notes.Secret)
	assert.Equal(t, []string{programReads, programWrites}, notes.scopes())
	reads, writes := notes.Row.GetSettings().GetScopes()[0], notes.Row.GetSettings().GetScopes()[1]
	assert.True(t, reads.GetByDefault() && !reads.GetChanges(), "whoever names no scope may read and change nothing")
	assert.True(t, writes.GetChanges() && !writes.GetByDefault())
	for _, scope := range notes.Row.GetSettings().GetScopes() {
		assert.NotEmpty(t, scope.GetLabels()["en"])
		assert.NotEmpty(t, scope.GetLabels()["de"])
	}

	tasks := w.Product.AddProgramService("Tasks", ProgramScope("tasks:all", "Everything", "Alles", true, true))
	assert.Equal(t, []string{"tasks:all"}, tasks.scopes())
	lists := w.Product.addProgramService("Lists", &pb.ResourceServerSettings{Name: "Lists"})
	assert.Empty(t, lists.scopes(), "a service that lets programs do nothing says so")
	assert.Zero(t, lists.questions())

	stand.keeps = true
	own := productFails(t, w, func() { w.Product.AddProgramService("Boards") })
	assert.Contains(t, own.told(), "got a secret: false")
}

func TestAServiceOfTheHarnessAnswers(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	d, notes, tasks := programAlice(w), w.Product.AddProgramService("Notes"), w.Product.AddProgramService("Tasks")
	g := w.Product.NewProgram("Notes Helper", ByItsAddress)

	var says map[string]any
	require.NoError(t, g.reads(t.Context(), notes.Server.URL+programServicePath, &says))
	assert.Equal(t, notes.Server.URL, says["resource"])
	assert.Equal(t, "Notes", says["resource_name"])
	assert.Equal(t, []any{"https://auth.harbour.example"}, says["authorization_servers"])
	assert.Equal(t, []any{programReads, programWrites}, says["scopes_supported"])

	document := notes.Server.URL + programServicePath
	none, err := g.opens(t.Context(), notes.Server.URL+"/"+programReads)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, none.status)
	assert.Equal(t, document, programHint(none.header, "resource_metadata"))
	assert.Empty(t, programHint(none.header, "error"), "nothing is wrong with a token that is not there")

	c := g.Asks(d, notes).Yes()
	good, err := c.calls(programReads)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, good.status)
	assert.Contains(t, string(good.text), `"sub":"u-1"`)
	assert.Equal(t, g.ID, notes.last().Client)

	lacks, err := c.calls(programWrites)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, lacks.status)
	assert.Equal(t, "insufficient_scope", programHint(lacks.header, "error"))
	assert.Equal(t, programReads+" "+programWrites, programHint(lacks.header, "scope"), "it asks for what it has too")
	assert.Equal(t, document, programHint(lacks.header, "resource_metadata"))

	dead, err := (&Connected{Program: g, Service: notes, Device: d, Access: "a token of nobody"}).calls(programReads)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, dead.status)
	assert.Equal(t, "invalid_token", programHint(dead.header, "error"))
	assert.Equal(t, document, programHint(dead.header, "resource_metadata"))

	there := &Connected{Program: g, Service: tasks, Device: d, Access: c.Access}
	assert.Equal(t, http.StatusUnauthorized, there.Calls("tasks:read"), "a token for one service is nothing at another")

	for what, wrong := range map[string]struct {
		worth map[string]any
		says  string
	}{
		"a token for another service is good":       {map[string]any{"aud": tasks.Server.URL}, "for another one"},
		"a dead token comes with why":               {map[string]any{"active": false}, "worth nothing"},
		"what it is good for cannot be read at all": {map[string]any{"scope": 7}, "read what a token is worth"},
	} {
		stand.worth = wrong.worth
		w.Clock.Pass(11 * time.Second)
		said, err := c.calls(programReads)
		require.NoError(t, err, what)
		assert.Equal(t, http.StatusInternalServerError, said.status, what)
		assert.Contains(t, string(said.text), wrong.says, what)
	}
	stand.worth = nil
	w.Clock.Pass(11 * time.Second) // Whatever the service still believes of the token has run out.
	notes.Secret = "another secret"
	refused, err := c.calls(programReads)
	require.NoError(t, err)
	assert.Contains(t, string(refused.text), "status 401 invalid_client")
}

func TestAServiceOfTheHarnessAsks(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	c := w.Product.NewProgram("Notes Helper", ByItsAddress).Asks(d, notes).Yes()

	for range 2 {
		assert.Equal(t, http.StatusOK, c.Calls(programReads))
	}
	assert.Equal(t, 1, notes.questions(), "it believes an answer for as long as the product said")
	w.Clock.Pass(9 * time.Second)
	assert.Equal(t, http.StatusOK, c.Calls(programReads))
	assert.Equal(t, 1, notes.questions())
	w.Clock.Pass(time.Second)
	assert.Equal(t, http.StatusOK, c.Calls(programReads))
	assert.Equal(t, 2, notes.questions(), "it asks again once that time is over")
	assert.Equal(t, []string{d.Network, d.Network}, stand.seen)

	elsewhere := c.Copy()
	elsewhere.Device = programAlice(w)
	assert.Equal(t, http.StatusOK, elsewhere.Calls(programReads))
	assert.Equal(t, 3, notes.questions(), "an answer for one network is none for another")
	assert.Equal(t, elsewhere.Device.Network, stand.seen[2])

	notes.says(false)
	w.Clock.Pass(10 * time.Second)
	assert.Equal(t, http.StatusOK, c.Calls(programReads))
	assert.Empty(t, stand.seen[3])
	notes.says(true)
	w.Clock.Pass(10 * time.Second)
	assert.Equal(t, http.StatusOK, c.Calls(programReads))
	assert.Equal(t, d.Network, stand.seen[4])
}

func TestAServiceOfTheHarnessChanges(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	notes := w.Product.AddProgramService("Notes")
	secret := notes.Secret

	notes.Changed(func(s *pb.ResourceServerSettings) { s.Scopes = s.GetScopes()[:1] }, func(s *pb.ResourceServerSettings) { s.NonHuman = true })
	assert.Equal(t, []string{programReads}, notes.scopes())
	assert.True(t, notes.Row.GetSettings().GetNonHuman())
	assert.EqualValues(t, 2, notes.Row.GetRevision())
	assert.Equal(t, secret, notes.Secret)

	stand.stays = true
	own := productFails(t, w, func() { notes.Changed() })
	assert.Contains(t, own.told(), "is still at revision 2")
}

func TestAProgramOfTheHarnessMeetsAService(t *testing.T) {
	t.Parallel()
	for what, kind := range programKinds {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w, stand := programWorld(t)
			g, notes := programOf(w, stand, kind), w.Product.AddProgramService("Notes")
			require.NoError(t, g.meets(t.Context(), notes))
			assert.Equal(t, "https://auth.harbour.example/oauth/token", g.known().Token)
			id := g.id()
			assert.NotEmpty(t, id)
			require.NoError(t, g.meets(t.Context(), notes))
			assert.Equal(t, id, g.id(), "it is the same program the next time")
		})
	}

	for what, wrong := range map[string]struct {
		metadata map[string]any
		says     string
	}{
		"another issuer":            {map[string]any{"issuer": "https://auth.other.example"}, "another issuer"},
		"no S256":                   {map[string]any{"code_challenge_methods_supported": []string{"plain"}}, "no S256"},
		"no word of who answers":    {map[string]any{"authorization_response_iss_parameter_supported": nil}, "no word of who answers"},
		"nowhere to ask":            {map[string]any{"authorization_endpoint": nil}, "no address to ask at"},
		"only programs with secret": {map[string]any{"token_endpoint_auth_methods_supported": []string{"client_secret_basic"}}, "keeps no secret"},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w, stand := programWorld(t)
			g, notes := programOf(w, stand, ByItsAddress), w.Product.AddProgramService("Notes")
			stand.metadata = wrong.metadata
			var err error
			own := productFails(t, w, func() { err = g.meets(t.Context(), notes) })
			require.ErrorContains(t, err, wrong.says)
			assert.Contains(t, own.told(), wrong.says)
			assert.Empty(t, g.known().Issuer, "it keeps nothing of a product it does not believe")
		})
	}

	for what, off := range map[string]struct {
		kind     ProgramKind
		metadata map[string]any
	}{
		"takes none with an address":                      {ByItsAddress, map[string]any{"client_id_metadata_document_supported": false}},
		"takes none that signs":                           {ByItsAddressWithKeys, map[string]any{"token_endpoint_auth_methods_supported": []string{"none"}}},
		"takes none that registers":                       {ByRegistration, map[string]any{"registration_endpoint": nil}},
		"takes none with an address, even one that signs": {ByItsAddressWithKeys, map[string]any{"client_id_metadata_document_supported": nil}},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w, stand := programWorld(t)
			g, notes := programOf(w, stand, off.kind), w.Product.AddProgramService("Notes")
			stand.metadata = off.metadata
			require.ErrorIs(t, g.meets(t.Context(), notes), errProgramNoWay)
			assert.NotEmpty(t, g.known().Authorize, "it still knows where the product asks people")
		})
	}
}

func TestAProgramOfTheHarnessMeetsAnotherService(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	notes := w.Product.AddProgramService("Notes")
	beta := w.hosting().product("p-2", "Beta")
	beta.Owner, beta.ownerSince = w.Product.Owner, w.Clock.Now()
	w.hosting().takes(beta)
	theirs := beta.AddProgramService("Notes")

	registered := programOf(w, stand, ByRegistration)
	require.NoError(t, registered.meets(t.Context(), notes))
	require.ErrorContains(t, registered.meets(t.Context(), theirs), "from another product")
	known := programOf(w, stand, ByItsAddress)
	require.NoError(t, known.meets(t.Context(), notes))
	require.NoError(t, known.meets(t.Context(), theirs), "one with an address is the same program everywhere")
	assert.Equal(t, "https://auth.beta.example", known.known().Issuer)

	silent := &ProgramService{w: w, product: w.Product, Server: w.Outside.Serve("silent.example", http.NotFoundHandler())}
	require.ErrorContains(t, known.meets(t.Context(), silent), "does not say whom to ask")
	lies := w.Outside.Serve("lies.example", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == programServicePath {
			programJSON(w, http.StatusOK, map[string]any{"resource": notes.Server.URL, "authorization_servers": []string{"https://auth.harbour.example"}})
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://`+r.Host+programServicePath+`"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	require.ErrorContains(t, known.meets(t.Context(), &ProgramService{w: w, product: w.Product, Server: lies}), "is of another one")

	assert.Equal(t, "https://auth.harbour.example"+programServerPath, programServerOf("https://auth.harbour.example"))
	assert.Equal(t, "https://auth.example"+programServerPath+"/harbour", programServerOf("https://auth.example/harbour/"))
}

func TestAProgramOfTheHarnessRegisters(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	g := w.Product.NewProgram("Notes Helper", ByRegistration)
	refused := g.registers(t.Context(), nil)
	require.NotNil(t, refused, "it has read of no product that it could register at")
	assert.Zero(t, refused.Status)

	require.NoError(t, g.meets(t.Context(), w.Product.AddProgramService("Notes")))
	assert.Equal(t, "reg-1", g.id())
	port := strings.TrimPrefix(g.Back, "http://127.0.0.1")
	assert.Equal(t, map[string]any{
		"client_name": "Notes Helper", "token_endpoint_auth_method": "none",
		"redirect_uris": []any{g.Back, "http://localhost" + port},
		"grant_types":   []any{"authorization_code", "refresh_token"}, "response_types": []any{"code"},
	}, stand.registered[0])

	require.Nil(t, g.registers(t.Context(), map[string]any{"client_name": "Another"}))
	assert.Equal(t, "reg-2", g.id(), "whoever registers twice is two programs")
	assert.Equal(t, "Another", stand.registered[1]["client_name"])

	refused = g.registers(t.Context(), map[string]any{"redirect_uris": []string{"https://helper.example/back"}})
	require.NotNil(t, refused)
	assert.Equal(t, http.StatusBadRequest, refused.Status)
	assert.Equal(t, "invalid_redirect_uri", refused.Word)
	assert.Equal(t, "reg-2", g.id())
}

func TestTheDocumentOfAProgram(t *testing.T) {
	t.Parallel()
	w, _ := programWorld(t)
	plain, signs := w.Product.NewProgram("Helper", ByItsAddress), w.Product.NewProgram("Signer", ByItsAddressWithKeys)
	shows := w.Product.NewProgram("Set-top box", ByItsAddress).ShowsCodes()

	says := plain.document()
	assert.Equal(t, plain.ID, says["client_id"])
	assert.Equal(t, "Helper", says["client_name"])
	assert.Equal(t, "none", says["token_endpoint_auth_method"])
	assert.NotContains(t, says, "jwks_uri")
	assert.Contains(t, says["redirect_uris"], plain.Back)

	says = signs.document()
	assert.Equal(t, "private_key_jwt", says["token_endpoint_auth_method"])
	assert.Equal(t, signs.Server.URL+programKeysPath, says["jwks_uri"])

	says = shows.document()
	assert.NotContains(t, says, "redirect_uris", "nothing can be sent to one with no browser")
	assert.Equal(t, []string{programByCode, "refresh_token"}, says["grant_types"])

	none, err := plain.opens(t.Context(), plain.Server.URL+programKeysPath)
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, none.status, "one that signs nothing has no keys")
}

func TestAProgramOfTheHarnessPosts(t *testing.T) {
	t.Parallel()
	for what, how := range map[string]string{
		"by its address": "none", "by its address, with a key": "signed", "registers itself": "none", "is an app": "secret",
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w, stand := programWorld(t)
			g := programOf(w, stand, programKinds[what])
			require.NoError(t, g.meets(t.Context(), w.Product.AddProgramService("Notes")))
			_, refused := g.posts(t.Context(), nil, g.known().Token, url.Values{"grant_type": {"password"}})
			require.NotNil(t, refused)
			assert.Equal(t, http.StatusBadRequest, refused.Status)
			assert.Equal(t, "unsupported_grant_type", refused.Word, "it is known, and asks for what nobody has")
			assert.Equal(t, []string{how}, stand.proved)
			assert.Equal(t, "password", g.posted[0].Get("grant_type"))
		})
	}

	w, stand := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	app := programOf(w, stand, AsAnApp)
	require.NoError(t, app.meets(t.Context(), notes))
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {app.ID}}
	_, refused := app.posts(t.Context(), d, app.known().Token, form)
	require.NotNil(t, refused)
	assert.Equal(t, []string{"none"}, stand.proved, "a form that says who sends it stays as it is")
	app.secret = "another secret"
	_, refused = app.posts(t.Context(), d, app.known().Token, url.Values{"grant_type": {"refresh_token"}})
	require.NotNil(t, refused)
	assert.Equal(t, http.StatusUnauthorized, refused.Status)
	assert.Equal(t, "invalid_client", refused.Word)
	assert.Equal(t, "Basic", refused.header.Get("WWW-Authenticate"))
	_, refused = app.posts(t.Context(), d, "https://"+w.Product.Host+"/nowhere", url.Values{})
	require.NotNil(t, refused)
	assert.Equal(t, http.StatusNotFound, refused.Status)
	assert.Empty(t, refused.Word)
	assert.Contains(t, refused.String(), "no refusal in the words of the standard")

	helper := programOf(w, stand, ByItsAddress)
	stand.stored = true
	own := productFails(t, w, func() { helper.Asks(d, notes).Yes() })
	assert.Contains(t, own.told(), "may be stored on its way")
	broken := w.Outside.Serve("broken.example", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("no JSON"))
	}))
	own = productFails(t, w, func() { helper.posts(t.Context(), d, broken.URL, url.Values{}) })
	assert.Contains(t, own.told(), "that it cannot read")
}

func TestAnAssertionOfTheHarness(t *testing.T) {
	t.Parallel()
	w, _ := programWorld(t)
	g := w.Product.NewProgram("Signer", ByItsAddressWithKeys)
	require.NoError(t, g.meets(t.Context(), w.Product.AddProgramService("Notes")))
	published, err := g.opens(t.Context(), g.Server.URL+programKeysPath)
	require.NoError(t, err)
	keys, err := jwk.Parse(published.text)
	require.NoError(t, err)

	read := func(assertion string) map[string]any {
		signed, err := jws.Verify([]byte(assertion), jws.WithKeySet(keys))
		require.NoError(t, err)
		var says map[string]any
		require.NoError(t, json.Unmarshal(signed, &says))
		return says
	}
	one, other := read(g.assertion(nil)), read(g.assertion(nil))
	assert.Equal(t, g.ID, one["iss"])
	assert.Equal(t, g.ID, one["sub"])
	assert.Equal(t, g.known().Token, one["aud"])
	assert.InDelta(t, programProofLasts.Seconds(), one["exp"].(float64)-one["iat"].(float64), 0)
	assert.NotEqual(t, one["jti"], other["jti"], "a word is used once, so each is another one")

	changed := read(g.assertion(func(claims map[string]any) { claims["aud"] = "https://other.example" }))
	assert.Equal(t, "https://other.example", changed["aud"])

	g.key = w.newProgramKey()
	_, err = jws.Verify([]byte(g.assertion(nil)), jws.WithKeySet(keys))
	require.Error(t, err, "a key that it did not publish is not its own")
}

func TestAnAnswerArrivesAtAProgram(t *testing.T) {
	t.Parallel()
	w, _ := programWorld(t)
	k := w.Product.NewProgram("Notes Helper", ByItsAddress).Asks(programAlice(w), w.Product.AddProgramService("Notes"))
	answer := func(changed map[string]string) string {
		says := url.Values{"state": {k.state}, "iss": {"https://auth.harbour.example"}, "code": {"the code of a yes"}}
		for name, value := range changed {
			says.Set(name, value)
			if value == "" {
				says.Del(name)
			}
		}
		return k.Program.Back + "?" + says.Encode()
	}

	code, refused, err := k.arrives(answer(nil))
	require.NoError(t, err)
	assert.Equal(t, "the code of a yes", code)
	assert.Empty(t, refused)
	code, refused, err = k.arrives(answer(map[string]string{"code": "", "error": "access_denied"}))
	require.NoError(t, err)
	assert.Empty(t, code)
	assert.Equal(t, "access_denied", refused)

	for what, wrong := range map[string]struct{ address, says string }{
		"another address":    {"https://other.example/?" + strings.SplitN(answer(nil), "?", 2)[1], "another address"},
		"another state":      {answer(map[string]string{"state": "another"}), "another request"},
		"no state":           {answer(map[string]string{"state": ""}), "another request"},
		"nobody who answers": {answer(map[string]string{"iss": ""}), "the product that was asked"},
		"another one":        {answer(map[string]string{"iss": "https://auth.other.example"}), "the product that was asked"},
		"a yes and a no":     {answer(map[string]string{"error": "access_denied"}), "neither a yes nor a no"},
		"neither":            {answer(map[string]string{"code": ""}), "neither a yes nor a no"},
		"no address":         {"http://127.0.0.1:back", "no address"},
	} {
		code, refused, err := k.arrives(wrong.address)
		require.ErrorContains(t, err, wrong.says, what)
		assert.Empty(t, code, what)
		assert.Empty(t, refused, what)
	}
}

func TestAProgramOfTheHarnessTrades(t *testing.T) {
	t.Parallel()
	w, _ := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	k := w.Product.NewProgram("Notes Helper", ByItsAddress).Asks(d, notes)
	code, refused, err := k.arrives(Do(w, d.AnswerProgram, k.said(true)).GetRedirectUri())
	require.NoError(t, err)
	require.Empty(t, refused)

	other := *k
	other.verifier = randomHex(32)
	_, not := other.trades(t.Context(), code)
	require.NotNil(t, not, "a code is good only for whoever asked")
	assert.Equal(t, "invalid_grant", not.Word)

	c, not := k.trades(t.Context(), code)
	require.Nil(t, not)
	assert.Equal(t, []string{programReads}, c.Scopes)
	assert.Equal(t, int(programStandLasts/time.Second), c.Lasts)
	assert.Same(t, d, c.Device)
	for _, secret := range []string{code, c.Access, c.Refresh, k.verifier} {
		assert.True(t, slices.ContainsFunc(w.secrets, func(s secretOf) bool { return s.text == secret }), "it is sought wherever a secret must not be")
	}
	_, not = k.trades(t.Context(), code)
	require.NotNil(t, not, "a code is good once")
}

func TestAProgramOfTheHarnessPolls(t *testing.T) {
	t.Parallel()
	w, _ := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	k := w.Product.NewProgram("Set-top box", ByItsAddress).ShowsCodes().AsksWithACode(d, notes)

	for _, word := range []string{"authorization_pending", "slow_down"} {
		_, refused := k.polls(t.Context())
		require.NotNil(t, refused)
		assert.Equal(t, word, refused.Word)
	}
	Do(w, d.AnswerProgram, k.said(true))
	w.Clock.Pass(k.every)
	c, refused := k.polls(t.Context())
	require.Nil(t, refused)
	assert.Equal(t, http.StatusOK, c.Calls(programReads))
}

func TestAProgramOfTheHarness(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	g := w.Product.NewProgram("Notes Helper", ByItsAddress)
	assert.True(t, strings.HasPrefix(g.ID, "https://notes-helper.example:"), g.ID)
	assert.True(t, strings.HasPrefix(g.Back, "http://127.0.0.1:"), g.Back)
	var says map[string]any
	require.NoError(t, g.reads(t.Context(), g.ID, &says))
	assert.Equal(t, g.ID, says["client_id"], "a document names its own address, byte for byte")
	assert.Contains(t, says["redirect_uris"], g.Back)

	twin := w.Product.NewProgram("Notes Helper", ByItsAddress)
	assert.True(t, strings.HasPrefix(twin.ID, "https://notes-helper-2.example:"), "anybody may take any name, and has an address of their own")
	assert.NotEqual(t, g.Back, twin.Back)
	nameless := w.Product.NewProgram("…", ByItsAddress)
	assert.True(t, strings.HasPrefix(nameless.ID, "https://program.example:"), nameless.ID)
	long := w.Product.NewProgram(strings.Repeat("a very long name ", 8), ByItsAddress)
	assert.LessOrEqual(t, strings.Index(long.Server.Name, "."), 40)
	assert.True(t, strings.HasSuffix(long.Server.Name, ".example"))

	registers := w.Product.NewProgram("Notes Helper", ByRegistration)
	assert.Empty(t, registers.ID, "it has none before it met a service")
	assert.Nil(t, registers.Server)
	assert.Empty(t, registers.ShowsCodes().Back)

	app := programOf(w, stand, AsAnApp)
	assert.Equal(t, "app-1", app.ID)
	assert.Equal(t, app.Server.URL+appBack, app.Back)

	assert.Equal(t, "198.51.100.77", (&Program{w: w, Network: "198.51.100.77", near: "198.51.100.78"}).stands(programAlice(w)))
	assert.Equal(t, "198.51.100.78", (&Program{w: w, near: "198.51.100.78"}).stands(nil))
	assert.Equal(t, []Setting{{"ways.programs.on", true}, {"ways.programs.codes", true}}, programSettings(Setting{"ways.programs.codes", true}))
}

func TestAProgramOfTheHarnessAsks(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	g := w.Product.NewProgram("Notes Helper", ByItsAddress)

	k := g.Asks(d, notes, programReads, programWrites)
	assert.NotEmpty(t, k.RequestID)
	assert.Empty(t, k.Code)
	q := stand.asked[0]
	assert.Equal(t, g.ID, q.Get("client_id"))
	assert.Equal(t, g.Back, q.Get("redirect_uri"))
	assert.Equal(t, notes.Server.URL, q.Get("resource"))
	assert.Equal(t, programReads+" "+programWrites, q.Get("scope"))
	assert.Equal(t, "S256", q.Get("code_challenge_method"))
	assert.NotContains(t, q.Encode(), k.verifier, "what it proves the request with stays with it")
	assert.Equal(t, d.Network, g.near)

	other := g.Asks(d, notes)
	assert.NotEqual(t, k.RequestID, other.RequestID)
	assert.NotEqual(t, q.Get("state"), stand.asked[1].Get("state"))
	assert.NotEqual(t, q.Get("code_challenge"), stand.asked[1].Get("code_challenge"))
	assert.False(t, stand.asked[1].Has("scope"), "it leaves out what it does not know")

	own := productFails(t, w, func() { g.Asks(d, notes, programStandAway) })
	assert.Contains(t, own.told(), `nobody was asked: 127.0.0.1`)
	assert.Contains(t, own.told(), "invalid_scope")
	for leads, says := range map[string]string{
		"/oauth/sign-in?request_id=ask-1": "it is not at the page for programs, but at auth.harbour.example/oauth/sign-in",
		programAskPage:                    "it is not at the page for programs",
		"/oauth/authorize":                "arrived nowhere",
	} {
		stand.leads = leads
		own = productFails(t, w, func() { g.Asks(d, notes) })
		assert.Contains(t, own.told(), says, leads)
	}
	stand.leads, stand.metadata = "", map[string]any{"client_id_metadata_document_supported": nil}
	own = productFails(t, w, func() { g.Asks(d, notes) })
	assert.Contains(t, own.told(), errProgramNoWay.Error())
}

func TestAProgramOfTheHarnessIsTold(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	g := w.Product.NewProgram("Notes Helper", ByItsAddress)
	away := func(q url.Values) { q.Set("scope", programStandAway) }

	back, page := g.AsksAndIsTold(d, notes, away)
	assert.Equal(t, "invalid_scope", back.Get("error"))
	assert.Equal(t, "https://auth.harbour.example", back.Get("iss"))
	assert.Equal(t, stand.asked[0].Get("state"), back.Get("state"))
	assert.Zero(t, page.status, "nobody reads a page when the program is told")

	back, _ = g.AsksAndIsTold(d, notes, func(q url.Values) { away(q); q.Set("state", "one of its own") })
	assert.Equal(t, "one of its own", back.Get("state"))

	back, page = g.AsksAndIsTold(d, notes, func(q url.Values) { q.Del("client_id") })
	assert.Nil(t, back, "a page of the product's tells the program nothing")
	assert.Equal(t, http.StatusBadRequest, page.status)

	stand.metadata = map[string]any{"client_id_metadata_document_supported": nil}
	back, _ = g.AsksAndIsTold(d, notes, away)
	assert.Equal(t, "invalid_scope", back.Get("error"), "one that the product does not take asks all the same")
	stand.metadata = nil

	own := productFails(t, w, func() { g.AsksAndIsTold(d, notes, nil) })
	assert.Contains(t, own.told(), "must not be")
	stand.answer = map[string]any{"iss": nil}
	own = productFails(t, w, func() { g.AsksAndIsTold(d, notes, away) })
	assert.Contains(t, own.told(), "does not believe the answer")
}

func TestAProgramOfTheHarnessShowsACode(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	g := w.Product.NewProgram("Set-top box", ByItsAddress).ShowsCodes()

	k := g.AsksWithACode(d, notes, programReads, programWrites)
	assert.NotEmpty(t, k.Code)
	assert.NotEmpty(t, k.poll)
	assert.Empty(t, k.RequestID)
	assert.Equal(t, "https://auth.harbour.example/oauth/device", k.page)
	assert.Equal(t, programStandEvery, k.every)
	assert.Equal(t, 10*time.Minute, k.lasts)
	assert.Len(t, k.Sees().GetService().GetScopes(), 2)

	stand.codes = map[string]any{"interval": nil}
	assert.Equal(t, programWaits*time.Second, g.AsksWithACode(d, notes).every, "where nobody says, it is what the standard has")
	for what, wrong := range map[string]struct {
		codes map[string]any
		says  string
	}{
		"no code":               {map[string]any{"user_code": nil}, "is missing"},
		"nowhere to type it":    {map[string]any{"verification_uri": nil}, "is missing"},
		"no end":                {map[string]any{"expires_in": nil}, "is missing"},
		"an address with it":    {map[string]any{"verification_uri_complete": "https://auth.harbour.example/oauth/device?code=1"}, "the code in it"},
		"an address made of it": {map[string]any{"user_code": "ABCD1234", "verification_uri": "https://auth.harbour.example/ABCD1234"}, "the code in it"},
		"what cannot be read":   {map[string]any{"expires_in": "soon"}, "read the codes"},
	} {
		stand.codes = wrong.codes
		own := productFails(t, w, func() { g.AsksWithACode(d, notes) })
		assert.Contains(t, own.told(), wrong.says, what)
	}

	stand.codes, stand.metadata = nil, map[string]any{"device_authorization_endpoint": nil}
	own := productFails(t, w, func() { g.AsksWithACode(d, notes) })
	assert.Contains(t, own.told(), "gives no codes")
	stand.metadata, g.ID = nil, ""
	own = productFails(t, w, func() { g.AsksWithACode(d, notes) })
	assert.Contains(t, own.told(), "asked for a code and got none")
}

func TestAYesOfTheHarness(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	stand.company, stand.offers = "c-1", []string{programReads}
	acme := &Company{w: w, product: w.Product, ID: "c-1", Name: "Acme"}
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	g := w.Product.NewProgram("Notes Helper", ByItsAddress)
	both := []string{programReads, programWrites}

	c := g.Asks(d, notes, both...).Yes()
	assert.Equal(t, both, c.Scopes)
	assert.Empty(t, stand.said[0].GetTenantId())
	c = g.Asks(d, notes, both...).Yes(InCompany(acme))
	assert.Equal(t, "c-1", stand.said[1].GetTenantId())
	assert.Equal(t, []string{programReads}, c.Scopes, "the page of Acme offers no more than Acme lets it do")
	g.Asks(d, notes).Yes(AsNonHuman(&NonHuman{ID: "nh-1"}))
	assert.Equal(t, "nh-1", stand.said[2].GetActsAsUserId())
	c = g.Asks(d, notes, both...).Yes(func(r *pb.AnswerProgramRequest) { r.Scopes = []string{programWrites} })
	assert.Equal(t, []string{programWrites}, c.Scopes, "somebody may let it do less than it asks for")

	shows := w.Product.NewProgram("Set-top box", ByItsAddress).ShowsCodes()
	assert.Equal(t, http.StatusOK, shows.AsksWithACode(d, notes).Yes().Calls(programReads))

	k := g.Asks(d, notes)
	k.verifier = randomHex(32)
	own := productFails(t, w, func() { k.Yes() })
	assert.Contains(t, own.told(), "gets nothing for its code")
	for says, answer := range map[string]map[string]any{
		"another request":            {"state": "another"},
		"the product that was asked": {"iss": nil},
		`is told "server_error"`:     {"code": nil, "error": "server_error"},
	} {
		stand.answer = answer
		own := productFails(t, w, func() { g.Asks(d, notes).Yes() })
		assert.Contains(t, own.told(), says)
	}
	stand.answer, stand.tokens = nil, map[string]any{"scope": programReads + " " + programWrites}
	own = productFails(t, w, func() { g.Asks(d, notes).Yes() })
	assert.Contains(t, own.told(), "where the person said yes to")
}

func TestANoOfTheHarness(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	g := w.Product.NewProgram("Notes Helper", ByItsAddress)

	assert.Equal(t, "access_denied", g.Asks(d, notes).No())
	assert.False(t, stand.said[0].GetYes())
	assert.Empty(t, stand.said[0].GetScopes(), "a no is about nothing else")
	shows := w.Product.NewProgram("Set-top box", ByItsAddress).ShowsCodes()
	assert.Equal(t, "access_denied", shows.AsksWithACode(d, notes).No())

	stand.answer = map[string]any{"error": nil, "code": "a code all the same"}
	own := productFails(t, w, func() { g.Asks(d, notes).No() })
	assert.Contains(t, own.told(), "was refused, and was given a code")
	stand.answer = map[string]any{"state": "another"}
	own = productFails(t, w, func() { g.Asks(d, notes).No() })
	assert.Contains(t, own.told(), "does not believe the answer")
}

func TestWhatAHumanSays(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	k := w.Product.NewProgram("Notes Helper", ByItsAddress).Asks(d, notes, programReads, programWrites)

	first := k.said(true)
	assert.Equal(t, k.RequestID, first.GetRequestId())
	assert.Equal(t, []string{programReads, programWrites}, first.GetScopes())
	second := k.said(true)
	assert.Greater(t, second.GetExpectedRevision(), first.GetExpectedRevision(), "it answers what it saw last")
	_, refused := Try(w, d.AnswerProgram, first)
	require.NotNil(t, refused)
	assert.Equal(t, connect.CodeAborted, refused.Code)
	Do(w, d.AnswerProgram, second)

	nowhere := &Company{ID: "c-9"}
	assert.Equal(t, []string{programReads, programWrites}, k.said(true, InCompany(nowhere)).GetScopes(), "a place that is not on the page changes nothing")

	shown := w.Product.NewProgram("Set-top box", ByItsAddress).ShowsCodes().AsksWithACode(d, notes)
	assert.NotEmpty(t, shown.said(false).GetRequestId(), "whoever types a code answers the request behind it")

	stand.called = ""
	k.Sees()
	assert.Equal(t, "Alice", stand.called, "nobody nameless lets a program in")
}

func TestAConnectedProgramOfTheHarness(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	g := w.Product.NewProgram("Notes Helper", ByItsAddress)

	c := g.Asks(d, notes).Yes()
	assert.Equal(t, http.StatusOK, c.Calls(programReads))
	assert.Equal(t, http.StatusForbidden, c.Calls(programWrites))
	w.Clock.Pass(programStandLasts)
	assert.Equal(t, http.StatusUnauthorized, c.Calls(programReads), "it ran out, and nothing renews it unasked")
	ended := g.Asks(d, notes).Yes()
	ended.Leaves()
	assert.Equal(t, http.StatusUnauthorized, ended.Calls(programReads))

	c = g.Asks(d, notes).Yes()
	stand.worth = map[string]any{"aud": "https://other.example"}
	own := productFails(t, w, func() { c.Calls(programReads) })
	assert.Contains(t, own.told(), "could not use the service, which says")
	notes.Server.Is(Gone)
	own = productFails(t, w, func() { c.Calls(programReads) })
	assert.Contains(t, own.told(), "could not use the service")
}

func TestAProgramOfTheHarnessRenews(t *testing.T) {
	t.Parallel()
	w, stand := programWorld(t)
	d, notes := programAlice(w), w.Product.AddProgramService("Notes")
	g := w.Product.NewProgram("Notes Helper", ByItsAddress)
	c := g.Asks(d, notes, programReads, programWrites).Yes()

	before := c.Copy()
	assert.Empty(t, c.Renews())
	assert.NotEqual(t, before.Access, c.Access)
	assert.NotEqual(t, before.Refresh, c.Refresh)
	assert.Equal(t, "invalid_grant", before.Renews(), "a copy hears of nothing the other does")

	kept := *c
	assert.Equal(t, "invalid_scope", c.Renews(programStandAway))
	assert.Equal(t, kept, *c, "one that is refused keeps what it has")
	assert.Empty(t, c.Renews(programReads))
	assert.Equal(t, []string{programReads}, c.Scopes)

	stranger := &Connected{Program: w.Product.NewProgram("Another", ByItsAddress), Service: notes, Device: d, Refresh: c.Refresh}
	assert.Equal(t, "invalid_grant", stranger.Renews(), "one that met nobody yet finds where to ask, and has no right to it")

	stand.tokens = map[string]any{"refresh_token": "the same each time"}
	c = g.Asks(d, notes).Yes()
	own := productFails(t, w, func() { c.Renews() })
	assert.Contains(t, own.told(), "a token that it had before")
}

func TestAProgramOfTheHarnessLeaves(t *testing.T) {
	t.Parallel()
	for what, kind := range programKinds {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w, stand := programWorld(t)
			d, notes, g := programAlice(w), w.Product.AddProgramService("Notes"), programOf(w, stand, kind)
			c := g.Asks(d, notes).Yes()
			c.Leaves()
			assert.Equal(t, http.StatusUnauthorized, c.Calls(programReads))
			assert.Equal(t, "invalid_grant", c.Renews())
			c.Leaves() // Whoever is done already is told the same.

			byHand := &Connected{Program: g, Service: notes, Device: d, Access: g.Asks(d, notes).Yes().Access}
			byHand.Leaves()
			assert.Equal(t, http.StatusUnauthorized, byHand.Calls(programReads), "one without a second token says it with the first")

			stand.revoked = http.StatusBadRequest
			own := productFails(t, w, func() { c.Leaves() })
			assert.Contains(t, own.told(), "said that it is done, and was answered")
		})
	}
}

// programGoesItsWay is all that a program does at a service: it is sent away, asks, is let in, acts, goes on, and leaves.
func programGoesItsWay(g *Program, d *Device, s *ProgramService) {
	g.w.T.Helper()
	c := g.Asks(d, s).Yes()
	for range 2 {
		if status := c.Calls(programReads); status != http.StatusOK {
			g.w.T.Errorf("a program that was let in is answered with %d", status)
		}
		if refused := c.Renews(); refused != "" {
			g.w.T.Errorf("a program that was let in may not go on: %s", refused)
		}
	}
	c.Leaves()
	if status := c.Calls(programReads); status != http.StatusUnauthorized {
		g.w.T.Errorf("a program that left is answered with %d", status)
	}
	if refused := c.Renews(); refused != "invalid_grant" {
		g.w.T.Errorf("a program that left goes on: %s", refused)
	}
}

func TestTheProgramOfTheHarnessKnowsOnlyTheWire(t *testing.T) {
	t.Parallel()
	const here = "github.com/elloloop/identity/"
	for _, name := range []string{"programs.go", "program_wire.go", "program_service.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		require.NoError(t, err)
		for _, one := range file.Imports {
			path, err := strconv.Unquote(one.Path.Value)
			require.NoError(t, err)
			if strings.HasPrefix(path, here) {
				assert.Equal(t, here+"gen/go/identity/v1", path, "%s knows more of the service than a stranger does", name)
			}
		}
	}

	for what, kind := range programKinds {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w, stand := programWorld(t)
			programGoesItsWay(programOf(w, stand, kind), programAlice(w), w.Product.AddProgramService("Notes"))
		})
	}

	for what, broken := range map[string]struct {
		breaks func(*programStand)
		says   string
	}{
		"its metadata is of another issuer": {
			func(s *programStand) { s.metadata = map[string]any{"issuer": "https://auth.other.example"} }, "another issuer than the one",
		},
		"it takes no S256": {
			func(s *programStand) { s.metadata = map[string]any{"code_challenge_methods_supported": nil} }, "no S256",
		},
		"it takes only programs with a secret": {
			func(s *programStand) {
				s.metadata = map[string]any{"token_endpoint_auth_methods_supported": []string{"client_secret_basic"}}
			}, "no way for a program that keeps no secret",
		},
		"it does not promise to say who answers": {
			func(s *programStand) {
				s.metadata = map[string]any{"authorization_response_iss_parameter_supported": false}
			}, "no word of who answers",
		},
		"its answer does not say who answers": {
			func(s *programStand) { s.answer = map[string]any{"iss": nil} }, "does not say that it is from the product",
		},
		"its answer has another state": {
			func(s *programStand) { s.answer = map[string]any{"state": "another"} }, "its state is not this one's",
		},
		"its tokens may be stored on the way": {
			func(s *programStand) { s.stored = true }, "may be stored on its way",
		},
		"its tokens are of another type": {
			func(s *programStand) { s.tokens = map[string]any{"token_type": "mac"} }, "a token of the type mac",
		},
		"it gives nothing to go on with": {
			func(s *programStand) { s.tokens = map[string]any{"refresh_token": nil} }, "no refresh token",
		},
		"what it goes on with does not change": {
			func(s *programStand) { s.tokens = map[string]any{"refresh_token": "the same each time"} }, "a token that it had before",
		},
		"it does not say how long a token lasts": {
			func(s *programStand) { s.tokens = map[string]any{"expires_in": nil} }, "no word of how long the token lasts",
		},
		"it gives more than the person did": {
			func(s *programStand) { s.tokens = map[string]any{"scope": programReads + " " + programWrites} }, "where the person said yes to",
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w, stand := programWorld(t)
			g, d, notes := programOf(w, stand, ByItsAddress), programAlice(w), w.Product.AddProgramService("Notes")
			broken.breaks(stand)
			own := productFails(t, w, func() { programGoesItsWay(g, d, notes) })
			assert.Contains(t, own.told(), broken.says)
		})
	}
}

func TestEveryKindOfProgramMailIsCaused(t *testing.T) {
	t.Parallel()
	file, err := parser.ParseFile(token.NewFileSet(), "programs_test.go", nil, 0)
	require.NoError(t, err)
	named := map[string]bool{}
	for _, one := range file.Decls {
		journey, is := one.(*ast.FuncDecl)
		if !is || journey.Name.Name != "TestMailTellsOfPrograms" {
			continue
		}
		ast.Inspect(journey.Body, func(n ast.Node) bool {
			if text, is := n.(*ast.BasicLit); is && text.Kind == token.STRING {
				word, err := strconv.Unquote(text.Value)
				require.NoError(t, err)
				named[word] = true
			}
			return true
		})
	}
	kinds := 0
	for kind := range identity.Kinds {
		if strings.HasPrefix(kind, "program_") {
			kinds++
			assert.True(t, named[kind], "TestMailTellsOfPrograms causes no %s", kind)
		}
	}
	assert.NotZero(t, kinds)
}
