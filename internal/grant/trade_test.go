package grant

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// tradeScene is Alice, a member of Acme, with a program that reads and writes her notes there. In in she is signed in and
// has Acme open.
type tradeScene struct {
	*bench
	in                  context.Context
	alice, acme, editor string
	notes               identity.ResourceServer
	secret              string
}

// newTradeScene returns a scene of its own database.
func newTradeScene(t *testing.T, change ...func(*pgxpool.Config)) (tradeScene, context.Context) {
	t.Helper()
	b, ctx := newBench(t, change...)
	notes, secret := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	s := tradeScene{
		bench: b, alice: b.person(ctx, t, "alice"), acme: b.company(ctx, t, "Acme", nil),
		editor: b.known(ctx, t, "editor", identity.ProgramByAddress), notes: notes, secret: secret,
	}
	b.place(ctx, t, s.acme, s.alice, identity.RoleMember, identity.PlaceActive)
	s.in = b.signedIn(ctx, t, s.alice, s.acme)
	return s, ctx
}

// yes has Alice say yes at Acme to the editor. It returns what was asked, and the code for it.
func (s tradeScene) yes(t *testing.T) (asked benchAsked, code string) {
	t.Helper()
	return endingAnswered(s.in, t, s.bench, s.editor, s.notes.Resource)
}

// learns is what the service learns of a token.
func (s tradeScene) learns(ctx context.Context, t *testing.T, token string) Worth {
	t.Helper()
	worth, err := wordsAsks(ctx, s.bench, s.notes.ID, s.secret, token)
	require.NoError(t, err)
	return worth
}

// tradeWrong is each way in which a code can be shown by somebody whom it is not for, or wrongly.
func tradeWrong(other string) map[string]func(c *Credentials, redirect, verifier *string, resources *[]string) {
	return map[string]func(c *Credentials, redirect, verifier *string, resources *[]string){
		"another program":      func(c *Credentials, _, _ *string, _ *[]string) { c.ClientID = other },
		"another verifier":     func(_ *Credentials, _, verifier *string, _ *[]string) { *verifier = benchSecret() },
		"no verifier":          func(_ *Credentials, _, verifier *string, _ *[]string) { *verifier = "" },
		"the challenge itself": func(_ *Credentials, _, verifier *string, _ *[]string) { *verifier = tradeChallenge(*verifier) },
		"another address": func(_ *Credentials, redirect, _ *string, _ *[]string) {
			*redirect = "https://editor.example.com/callback"
		},
		"another port": func(_ *Credentials, redirect, _ *string, _ *[]string) { *redirect = "http://127.0.0.1:8123/callback" },
		"no address":   func(_ *Credentials, redirect, _ *string, _ *[]string) { *redirect = "" },
		"another service": func(_ *Credentials, _, _ *string, resources *[]string) {
			*resources = []string{"https://tasks.example.com"}
		},
		"a second service": func(_ *Credentials, _, _ *string, resources *[]string) {
			*resources = append(*resources, "https://tasks.example.com")
		},
	}
}

// tradeChallenge is what a program sends of its verifier when it asks.
func tradeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestTrade(t *testing.T) {
	t.Parallel()
	s, ctx := newTradeScene(t)
	other := s.known(ctx, t, "other", identity.ProgramByAddress)
	asked, code := s.yes(t)

	for name, change := range tradeWrong(other) {
		c, redirect, verifier, resources := Credentials{ClientID: s.editor, Network: benchNetwork}, asked.Redirect, asked.Verifier, []string{asked.Resource}
		change(&c, &redirect, &verifier, &resources)
		tokens, err := s.Trade(ctx, c, code, redirect, verifier, resources)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramTradeInvalid)
		assert.Empty(t, tokens, name)
		assert.Zero(t, answerRead(ctx, t, s.bench, asked.RequestID).TradedAtMs, "%s spends no code", name)
	}
	for name, dead := range map[string]string{
		"nothing": "", "another code": benchSecret(), "the id of the request": asked.RequestID, "the program's state": asked.State,
		"the code with one letter less": code[:len(code)-1],
	} {
		_, err := endingTrades(ctx, s.bench, asked, dead)
		refused := benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCodeDead)
		assert.Equal(t, codeDeadSay, refused.Error(), name)
	}
	_, err := endingTrades(s.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.On = false }), s.bench, asked, code)
	benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramsOff)
	_, err = endingTrades(knownOther(ctx, t, s.bench), s.bench, asked, code)
	require.Error(t, err, "another project knows neither the program nor its code")
	assert.Zero(t, answerActing(ctx, t, s.bench, s.alice), "nothing acts for her until its program comes")

	tokens, err := endingTrades(ctx, s.bench, asked, code)
	require.NoError(t, err, "and the code is still good for whom it is for")
	assert.Equal(t, []string{"notes:read"}, tokens.Scopes)
	assert.Equal(t, identity.ProjectOf(ctx).Ways.Programs.TokenSeconds, tokens.Seconds)
	assert.True(t, strings.HasPrefix(tokens.Refresh, identity.ProgramRefreshPrefix))
	worth := s.learns(ctx, t, tokens.Access)
	assert.True(t, worth.Active, "what comes back opens the service")
	assert.Equal(t, []string{s.alice, s.acme, identity.RoleMember, "notes:read", s.editor},
		[]string{worth.Subject, worth.Tenant, worth.TenantRole, worth.Scope, worth.ClientID})

	for name, resources := range map[string][]string{"it names no service": nil, "it sends an empty one": {""}, "it names it twice": {s.notes.Resource, s.notes.Resource}} {
		asked, code := s.yes(t)
		_, err := s.Trade(ctx, Credentials{ClientID: s.editor}, code, asked.Redirect, asked.Verifier, resources)
		require.NoError(t, err, name)
	}

	asked, code = s.yes(t)
	ends := answerRead(ctx, t, s.bench, asked.RequestID).ExpiresAtMs
	require.Equal(t, s.now()+tradeMs, ends)
	s.clock.Store(ends)
	_, err = endingTrades(ctx, s.bench, asked, code)
	benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCodeDead)
	s.clock.Store(ends - 1)
	_, err = endingTrades(ctx, s.bench, asked, code)
	require.NoError(t, err, "a moment before its time is over")
}

func TestTradeTwice(t *testing.T) {
	t.Parallel()

	t.Run("a second time ends the grant with its tokens", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		asked, code := s.yes(t)
		tokens, err := endingTrades(ctx, s.bench, asked, code)
		require.NoError(t, err)

		// Somebody who has the code and not what it is for can end nothing.
		_, err = s.Trade(ctx, Credentials{ClientID: s.editor}, code, asked.Redirect, benchSecret(), nil)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramTradeInvalid)
		require.True(t, s.learns(ctx, t, tokens.Access).Active)

		s.clock.Add(tokenHour) // Its minute is long over.
		_, err = endingTrades(ctx, s.bench, asked, code)
		refused := benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCodeReused)
		assert.Equal(t, codeDeadSay, refused.Error(), "whoever has a copy learns not that it was noticed")
		assert.Empty(t, s.alive(ctx, t, s.alice))
		assert.Equal(t, endedCodeReused, endingRead(ctx, t, s.bench, answerRead(ctx, t, s.bench, asked.RequestID).GrantID).EndedWhy)
		_, err = s.Renew(ctx, Credentials{ClientID: s.editor}, tokens.Refresh, "", nil)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramRenewalDead)
	})

	t.Run("twice at the same moment", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		servers := []*Service{s.Service, s.second()}
		for range 12 {
			asked, code := s.yes(t)
			got := make([]Tokens, len(servers))
			errs := together(t, len(servers), func(i int) (err error) {
				got[i], err = servers[i].Trade(ctx, Credentials{ClientID: s.editor}, code, asked.Redirect, asked.Verifier, nil)
				return err
			})
			won := slices.Index(errs, nil)
			require.NotEqual(t, -1, won, "%v", errs)
			benchRefused(t, errs[1-won], connect.CodeInvalidArgument, refusal.ProgramCodeReused)
			assert.Empty(t, s.alive(ctx, t, s.alice), "one of the two has a copy")
			_, err := s.Renew(ctx, Credentials{ClientID: s.editor}, got[won].Refresh, "", nil)
			benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramRenewalDead)
		}
	})
}

func TestBelongs(t *testing.T) {
	t.Parallel()
	verifier := strings.Repeat("v", leastVerifier)
	r := identity.ProgramRequest{
		ClientID: "editor", RedirectURI: "http://127.0.0.1:8123/callback", Challenge: tradeChallenge(verifier),
		Resource: "https://notes.example.com",
	}
	notes := []string{r.Resource}
	for name, tc := range map[string]struct {
		clientID, redirect, verifier string
		resources                    []string
		want                         string
	}{
		"all of it is right":                  {"editor", r.RedirectURI, verifier, notes, ""},
		"it names no service":                 {"editor", r.RedirectURI, verifier, nil, ""},
		"another program":                     {"other", r.RedirectURI, verifier, notes, whyOtherProgram},
		"no program":                          {"", r.RedirectURI, verifier, notes, whyOtherProgram},
		"another address":                     {"editor", "http://127.0.0.1:8123/other", verifier, notes, whyOtherAddress},
		"the same address with another port":  {"editor", "http://127.0.0.1:8124/callback", verifier, notes, whyOtherAddress},
		"the same address in another writing": {"editor", "HTTP://127.0.0.1:8123/callback", verifier, notes, whyOtherAddress},
		"no address":                          {"editor", "", verifier, notes, whyOtherAddress},
		"another verifier":                    {"editor", r.RedirectURI, strings.Repeat("w", leastVerifier), notes, whyOtherVerifier},
		"no verifier":                         {"editor", r.RedirectURI, "", notes, whyOtherVerifier},
		"another service":                     {"editor", r.RedirectURI, verifier, []string{"https://tasks.example.com"}, whyOtherService},
		"two services":                        {"editor", r.RedirectURI, verifier, []string{r.Resource, "https://tasks.example.com"}, whyOtherService},
		"everything is wrong":                 {"other", "", "", []string{"https://tasks.example.com"}, whyOtherProgram},
	} {
		assert.Equal(t, tc.want, belongs(r, tc.clientID, tc.redirect, tc.verifier, tc.resources), name)
	}

	// A code that was shown on a screen has no address to come back to, and is traded by its own way alone.
	typed := r
	typed.RedirectURI = ""
	assert.Equal(t, whyOtherAddress, belongs(typed, "editor", "", verifier, notes))
}

func TestIsOnly(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		named []string
		want  bool
	}{
		"none": {nil, true}, "an empty one": {[]string{""}, true}, "the one": {[]string{"notes"}, true},
		"the one and an empty one": {[]string{"", "notes"}, true}, "another": {[]string{"tasks"}, false},
		"the one and another": {[]string{"notes", "tasks"}, false}, "the one with a slash": {[]string{"notes/"}, false},
	} {
		assert.Equal(t, tc.want, isOnly(tc.named, "notes"), name)
	}
}

func TestBegin(t *testing.T) {
	t.Parallel()

	t.Run("what it writes and tells", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		asked, code := s.yes(t)
		request := answerRead(ctx, t, s.bench, asked.RequestID)
		endingTaken(t, s.bench)
		s.clock.Add(1500)
		tokens, err := endingTrades(ctx, s.bench, asked, code)
		require.NoError(t, err)

		traded := answerRead(ctx, t, s.bench, asked.RequestID)
		assert.Equal(t, s.now(), traded.TradedAtMs)
		grant := endingRead(ctx, t, s.bench, traded.GrantID)
		want := granted(request, traded.GrantID)
		assert.JSONEq(t, string(want.Proofs), string(grant.Proofs))
		want.Proofs = grant.Proofs
		assert.Equal(t, want, grant)

		// Neither the code nor a token is in the database, in no table and in no writing.
		for _, table := range []string{"program_requests", "program_grants", "program_tokens", "programs"} {
			rows := s.text(ctx, t, `SELECT coalesce(json_agg(kept)::text, '') FROM `+table+` AS kept WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
			require.NotEmpty(t, rows, table)
			for name, secret := range map[string]string{"the code": code, "the refresh token": tokens.Refresh, "the access token": tokens.Access} {
				assert.NotContains(t, rows, strings.TrimPrefix(secret, identity.ProgramRefreshPrefix), "%s is in %s", name, table)
			}
		}
		assert.Equal(t, "1", s.text(ctx, t, `SELECT count(*)::text FROM program_tokens WHERE grant_id = $1 AND sha256 = $2 AND kind = $3
			AND made_at_ms = $4 AND expires_at_ms = $5 AND used_at_ms = 0`,
			grant.ID, digest(tokens.Refresh), identity.ProgramRefresh, s.now(), grant.EndsAtMs))
		assert.Equal(t, strconv.FormatInt(s.now(), 10),
			s.text(ctx, t, `SELECT last_used_at_ms::text FROM programs WHERE client_id = $1`, s.editor), "the program acts for somebody now")

		told := endingTaken(t, s.bench)
		assert.Len(t, wordsMails(told, mailConnected), 1)
		assert.Equal(t, 1, wordsLines(told, auditConnected))
	})

	t.Run("as an identity in a company", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		asked, a := answerAsks(s.in, t, s.bench, s.editor, s.notes.Resource, "notes:read")
		a.ActsAsUserID = s.nonHuman(ctx, t, s.alice, s.acme)
		back, err := s.Answer(s.in, a)
		require.NoError(t, err)
		tokens, err := endingTrades(ctx, s.bench, asked, answerCode(t, asked, back))
		require.NoError(t, err)
		signer, ok := s.d.Signer.(*jwttest.Signer)
		require.True(t, ok)
		says, err := jwt.VerifyProgramToken(tokens.Access, signer, benchOrigin)
		require.NoError(t, err)
		assert.Equal(t, []string{a.ActsAsUserID, identity.ClaimNonHuman, s.alice, s.acme}, []string{says.Sub, says.Kind, says.Owner, says.Tenant})
		worth := s.learns(ctx, t, tokens.Access)
		assert.Equal(t, []string{a.ActsAsUserID, s.alice}, []string{worth.Subject, worth.Owner})
	})

	t.Run("a signer that does not answer spends no code", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		asked, code := s.yes(t)
		deps := s.d
		deps.Signer = tokenSigner{deps.Signer}
		_, err := New(deps).Trade(ctx, Credentials{ClientID: s.editor}, code, asked.Redirect, asked.Verifier, nil)
		require.ErrorIs(t, err, errTokenSigner)
		assert.Zero(t, answerActing(ctx, t, s.bench, s.alice))
		_, err = endingTrades(ctx, s.bench, asked, code)
		require.NoError(t, err)
	})

	t.Run("an event that cannot be written spends no code", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		asked, code := s.yes(t)
		s.wrote.mu.Lock()
		s.wrote.fault = errStanding
		s.wrote.mu.Unlock()
		_, err := endingTrades(ctx, s.bench, asked, code)
		require.ErrorIs(t, err, errStanding)
		assert.Zero(t, answerActing(ctx, t, s.bench, s.alice))
		_, err = endingTrades(ctx, s.bench, asked, code)
		require.NoError(t, err)
	})

	t.Run("as many as may act for her act already", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		most := func(n int) context.Context {
			return s.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.MostGrants = n })
		}
		s.acts(s.in, t, s.editor, s.notes.Resource)
		asked, code := s.yes(t)
		_, err := endingTrades(most(1), s.bench, asked, code)
		benchRefused(t, err, connect.CodeResourceExhausted, refusal.ProgramGrantsTooMany)
		assert.Equal(t, 1, answerActing(ctx, t, s.bench, s.alice))
		_, err = endingTrades(most(2), s.bench, asked, code)
		require.NoError(t, err, "the code is still good once there is room")
	})

	t.Run("what may no more", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		asked, code := s.yes(t)
		s.place(ctx, t, s.acme, s.alice, "", identity.PlaceSuspended)
		_, err := endingTrades(ctx, s.bench, asked, code)
		benchRefused(t, err, connect.CodePermissionDenied, refusal.ProgramNotLet)
		s.place(ctx, t, s.acme, s.alice, "", identity.PlaceActive)
		_, err = endingTrades(ctx, s.bench, asked, code)
		require.NoError(t, err)
	})
}

// tradeOver fails the test unless what a program was given is worth nothing any more at any server, once something was
// taken away that it hangs on. A rule that closes ends no grant at once: each use reads it, and the sweep ends the rest.
func tradeOver(ctx context.Context, t *testing.T, b *bench, w standingWorld, round int, given ...Tokens) {
	t.Helper()
	server := b.second()
	for _, tokens := range given {
		if tokens.Refresh == "" {
			continue
		}
		var refused *identity.Refusal
		_, err := server.Renew(ctx, Credentials{ClientID: w.program}, tokens.Refresh, "", nil)
		require.ErrorAs(t, err, &refused, "round %d", round)
		h, err := server.find(ctx, tokens.Access)
		require.NoError(t, err, "round %d", round)
		require.NotNil(t, h, "round %d", round)
		if h.Grant.EndedWhy == signedOutEverywhere {
			continue // Nothing else says so. Each use reads first whether the grant ended.
		}
		worth, _, err := server.worthNow(ctx, *h, "")
		require.NoError(t, err, "round %d", round)
		require.False(t, worth.Active, "round %d", round)
	}
	_, err := server.SweepGrants(ctx)
	require.NoError(t, err, "round %d", round)
	require.Zero(t, answerActing(ctx, t, b, w.alice), "round %d", round)
}

// tradeAgainst has a program trade its code while something is taken away that the yes hangs on, each round in a world of
// its own. In the first round the trade comes first, in the second it comes last, and from then on both come at the same
// moment. Whichever way it goes, nothing is left that acts: the end saw the grant, or there is none.
func tradeAgainst(t *testing.T, ends standingEnding, rounds int, change ...func(*pgxpool.Config)) {
	t.Helper()
	b, ctx := newBench(t, change...)
	for round := range rounds {
		w := standingAdds(ctx, t, b, strconv.Itoa(round))
		in := b.signedIn(ctx, t, w.alice, w.acme)
		asked, a := answerAsks(in, t, b, w.program, w.resource, "tasks:read")
		a.ActsAsUserID = b.nonHuman(ctx, t, w.alice, w.acme)
		back, err := b.Answer(in, a)
		require.NoError(t, err)
		code := answerCode(t, asked, back)

		var tokens Tokens
		both := []func() error{
			func() (err error) { tokens, err = endingTrades(ctx, b, asked, code); return err },
			func() error { return ends(ctx, b, w, a.ActsAsUserID) },
		}
		errs, began := make([]error, 2), time.Now()
		switch round {
		case 0:
			errs[0], errs[1] = both[0](), both[1]()
			require.NoError(t, errs[0], "nothing was taken away yet")
		case 1:
			errs[1], errs[0] = both[1](), both[0]()
			require.Error(t, errs[0], "it was all gone")
		default:
			errs = together(t, 2, func(i int) error { return both[i]() })
		}
		require.Less(t, time.Since(began), 5*time.Second, "round %d", round)
		require.NoError(t, errs[1], "round %d", round)
		if errs[0] != nil {
			var refused *identity.Refusal
			require.ErrorAs(t, errs[0], &refused, "round %d", round)
			require.Empty(t, tokens, "round %d", round)
		}
		tradeOver(ctx, t, b, w, round, tokens)
	}
}

func TestBeginRaces(t *testing.T) {
	t.Parallel()
	for name, ends := range standingEndings() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tradeAgainst(t, ends, 12)
		})
	}

	t.Run("two yes for the last place", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		one := s.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.MostGrants = 1 })
		servers := []*Service{s.Service, s.second()}
		for range 12 {
			var asked [2]benchAsked
			var codes [2]string
			for i := range asked {
				asked[i], codes[i] = s.yes(t)
			}
			errs := together(t, len(servers), func(i int) error {
				_, err := servers[i].Trade(one, Credentials{ClientID: s.editor}, codes[i], asked[i].Redirect, asked[i].Verifier, nil)
				return err
			})
			won := slices.Index(errs, nil)
			require.NotEqual(t, -1, won, "%v", errs)
			benchRefused(t, errs[1-won], connect.CodeResourceExhausted, refusal.ProgramGrantsTooMany)
			require.Equal(t, 1, answerActing(ctx, t, s.bench, s.alice))
			_, err := s.EndMine(s.in, Which{GrantID: answerRead(ctx, t, s.bench, asked[won].RequestID).GrantID})
			require.NoError(t, err)
		}
	})
}

func TestGranted(t *testing.T) {
	t.Parallel()
	r := identity.ProgramRequest{
		ID: "request", ProjectID: "project", UserID: "alice", TenantID: "acme", ActsAsUserID: "builder", ClientID: "editor",
		Resource: "https://notes.example.com", Scopes: []string{"notes:read", "notes:write"}, Given: []string{"notes:read"},
		RedirectURI: benchHere, Proofs: json.RawMessage(`[{"way":"password"}]`), AskedAtMs: benchAt, AnsweredAtMs: benchAt + 1,
		AnsweredFrom: benchNetwork, EndsAtMs: benchAt + tokenHour,
	}
	want := identity.ProgramGrant{
		ID: "grant", ProjectID: "project", UserID: "alice", TenantID: "acme", ActsAsUserID: "builder", ClientID: "editor",
		Resource: "https://notes.example.com", Scopes: []string{"notes:read"}, Proofs: r.Proofs, MadeAtMs: benchAt + 1,
		MadeFrom: benchNetwork, EndsAtMs: benchAt + tokenHour,
	}
	assert.Equal(t, want, granted(r, "grant"), "it is made when the person said yes, and has what they gave")

	r.EndsAtMs, want.EndsAtMs = 0, 0
	assert.Equal(t, want, granted(r, "grant"), "no end stays none")

	r.RedirectURI, r.ShownSHA256, want.ByCode = "", []byte("digest"), true
	assert.Equal(t, want, granted(r, "grant"), "one whose code was typed")
}

func TestCodeCameTwice(t *testing.T) {
	t.Parallel()
	s, ctx := newTradeScene(t)
	asked, code := s.yes(t)
	before := answerRead(ctx, t, s.bench, asked.RequestID)
	benchRefused(t, s.codeCameTwice(ctx, before), connect.CodeInvalidArgument, refusal.ProgramCodeReused)
	assert.NotEmpty(t, s.alive(ctx, t, s.alice), "a request with no grant has nothing to end")

	tokens, err := endingTrades(ctx, s.bench, asked, code)
	require.NoError(t, err)
	require.True(t, s.learns(ctx, t, tokens.Access).Active)
	endingTaken(t, s.bench)

	// The request as it was read before the other trade was over names no grant yet.
	benchRefused(t, s.codeCameTwice(ctx, before), connect.CodeInvalidArgument, refusal.ProgramCodeReused)
	assert.Equal(t, Worth{}, s.learns(ctx, t, tokens.Access), "the service learns it at once, and no more than that")
	grant := endingRead(ctx, t, s.bench, answerRead(ctx, t, s.bench, asked.RequestID).GrantID)
	assert.Equal(t, []any{endedCodeReused, s.now()}, []any{grant.EndedWhy, grant.EndedAtMs})
	told := endingTaken(t, s.bench)
	assert.Len(t, wordsMails(told, mailEnded), 1, "its person is told")
	assert.Equal(t, 1, wordsLines(told, auditEnded))

	s.clock.Add(benchMinute)
	benchRefused(t, s.codeCameTwice(ctx, before), connect.CodeInvalidArgument, refusal.ProgramCodeReused)
	assert.Equal(t, grant, endingRead(ctx, t, s.bench, grant.ID), "it ended before")
	told = endingTaken(t, s.bench)
	assert.Empty(t, told.mails, "and is told once")
	assert.Empty(t, told.lines)

	// It ends for somebody whose account is stopped, too.
	asked, code = s.yes(t)
	_, err = endingTrades(ctx, s.bench, asked, code)
	require.NoError(t, err)
	standingAccount(ctx, t, s.bench, s.alice, identity.StatusDeactivated)
	benchRefused(t, s.codeCameTwice(ctx, identity.ProgramRequest{ID: asked.RequestID, UserID: s.alice}), connect.CodeInvalidArgument, refusal.ProgramCodeReused)
	assert.Zero(t, answerActing(ctx, t, s.bench, s.alice))
}
