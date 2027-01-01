package grant

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"slices"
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

// tokensRounds is how often each end meets a trade and a renewal: together about a thousand times each.
const tokensRounds = 125

// tokensFew gives a bench as many connections as a small server has, so that whoever waits for a second one while they
// hold the first is found.
func tokensFew(config *pgxpool.Config) { config.MaxConns = 4 }

func TestATradeAgainstAnEnd(t *testing.T) {
	t.Parallel()
	for name, ends := range standingEndings() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tradeAgainst(t, ends, tokensRounds, tokensFew)
		})
	}
}

func TestARenewalAgainstAnEnd(t *testing.T) {
	t.Parallel()
	for name, ends := range standingEndings() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			renewAgainst(t, ends, tokensRounds, tokensFew)
		})
	}
}

// TestARefreshTokenIsGoodOnce follows what a yes gave through some days of a program that runs as ten processes, until
// somebody else has a copy of its file.
func TestARefreshTokenIsGoodOnce(t *testing.T) {
	t.Parallel()
	s, ctx := newTradeScene(t)
	servers, c := []*Service{s.Service, s.second()}, Credentials{ClientID: s.editor, Network: benchNetwork}
	asked, code := s.yes(t)
	first, err := endingTrades(ctx, s.bench, asked, code)
	require.NoError(t, err)
	grantID := answerRead(ctx, t, s.bench, asked.RequestID).GrantID
	endingTaken(t, s.bench)

	chains := make([]Tokens, 10)
	for _, err := range together(t, len(chains), func(i int) (err error) {
		chains[i], err = servers[i%2].Renew(ctx, c, first.Refresh, "", nil)
		return err
	}) {
		require.NoError(t, err)
	}
	for range 4 {
		s.clock.Add(tokenHour)
		for _, err := range together(t, len(chains), func(i int) (err error) {
			chains[i], err = servers[i%2].Renew(ctx, c, chains[i].Refresh, "", nil)
			return err
		}) {
			require.NoError(t, err, "each process goes on with its own")
		}
	}
	require.Equal(t, 1, answerActing(ctx, t, s.bench, s.alice), "all of them are one grant")
	assert.Empty(t, endingTaken(t, s.bench).mails)

	_, err = servers[1].Renew(ctx, c, first.Refresh, "", nil)
	benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramRenewalReused)
	assert.Equal(t, endedRenewalReused, endingRead(ctx, t, s.bench, grantID).EndedWhy, "the end stays although the call was refused")
	for _, chain := range chains {
		_, err := servers[0].Renew(ctx, c, chain.Refresh, "", nil)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramRenewalDead)
		assert.False(t, s.learns(ctx, t, chain.Access).Active)
	}
	assert.Empty(t, s.alive(ctx, t, s.alice))
	told := endingTaken(t, s.bench)
	assert.Len(t, wordsMails(told, mailEnded), 1)
	assert.Equal(t, 1, wordsLines(told, auditReused))
	assert.Equal(t, 1, wordsLines(told, auditEnded))
}

// tokensParts are the header and the claims of a token.
func tokensParts(t *testing.T, token string) (header, claims map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	for i, into := range []*map[string]any{&header, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, into))
	}
	return header, claims
}

// TestAProgramsTokenIsNoOtherToken shows a program's token to every reader of this service's tokens, and every other
// token to the reader of a program's.
func TestAProgramsTokenIsNoOtherToken(t *testing.T) {
	t.Parallel()
	s, ctx := newTradeScene(t)
	project := identity.ProjectOf(ctx).ID
	signer, ok := s.d.Signer.(*jwttest.Signer)
	require.True(t, ok)
	home := s.signedIn(ctx, t, s.alice, "")
	builder := s.nonHuman(ctx, t, s.alice, s.acme)
	asked, code := s.yes(t)
	traded, err := endingTrades(ctx, s.bench, asked, code)
	require.NoError(t, err)
	renews := func(in context.Context, change func(g *identity.ProgramGrant)) string {
		_, tokens := s.acts(in, t, s.editor, s.notes.Resource, change)
		tokens, err := s.renews(ctx, tokens.Refresh)
		require.NoError(t, err)
		return tokens.Access
	}

	always := []string{"act", "aud", "client_id", "exp", "grant", "iat", "iss", "jti", "kind", "scope", "sub"}
	tokens := map[string]string{
		"in a company":                traded.Access,
		"in a person's own space":     renews(home, func(*identity.ProgramGrant) {}),
		"as an identity of a company": renews(s.in, func(g *identity.ProgramGrant) { g.ActsAsUserID = builder }),
	}
	for name, more := range map[string][]string{
		"in a company": {"tenant", "tenant_role"}, "in a person's own space": nil,
		"as an identity of a company": {"owner", "tenant", "tenant_role"},
	} {
		header, claims := tokensParts(t, tokens[name])
		assert.Equal(t, []any{"RS256", "at+jwt"}, []any{header["alg"], header["typ"]}, name)
		want := slices.Concat(always, more)
		slices.Sort(want)
		assert.Equal(t, want, slices.Sorted(maps.Keys(claims)), "%s: a claim nobody thought of is one that some service reads", name)
	}

	public, ok := signer.Get(signer.ActiveKID())
	require.True(t, ok)
	der, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	for name, token := range tokens {
		_, err := jwt.VerifyProgramToken(token, signer, benchOrigin)
		require.NoError(t, err, name)
		for reader, reads := range map[string]func() error{
			"a call of a session":        func() error { _, err := jwt.VerifyAccessToken(token, signer, "", "", false); return err },
			"a call for this service":    func() error { _, err := jwt.VerifyAccessToken(token, signer, "", s.notes.Resource, true); return err },
			"a call in the company":      func() error { _, err := jwt.VerifyAccessToken(token, signer, s.acme, "", false); return err },
			"a request":                  func() error { _, err := jwt.VerifyRequestToken(token, signer, "", false); return err },
			"a request for this service": func() error { _, err := jwt.VerifyRequestToken(token, signer, s.notes.Resource, true); return err },
			"a ticket to pick a tenant": func() error {
				_, err := jwt.VerifyPurposeToken(token, signer, "", "", false, jwt.PurposePickTenant)
				return err
			},
			"the hint of a sign-out": func() error { _, err := jwt.VerifyIDTokenHint(token, signer, benchOrigin); return err },
			"the ticket of a sign-out": func() error {
				_, _, err := jwt.VerifyOIDCLogoutTicket(token, signer, benchOrigin, s.editor, "")
				return err
			},
			"the assertion of an identity": func() error {
				_, err := jwt.VerifyNonHumanIdentityAssertion(token, jwt.NonHumanIdentityAssertionType, s.notes.Resource, der, "RS256")
				return err
			},
			"a program of another issuer": func() error {
				_, err := jwt.VerifyProgramToken(token, signer, "https://login.other.example")
				return err
			},
			"a program with other keys": func() error {
				_, err := jwt.VerifyProgramToken(token, jwttest.NewSigner(t, signer.ActiveKID(), jwttest.Options{Now: signer.Now}), benchOrigin)
				return err
			},
		} {
			assert.Error(t, reads(), "a token %s was read as %s", name, reader)
		}
	}

	// The same claims under another algorithm: none, and the public key as a secret that both sides know.
	_, claims := tokensParts(t, traded.Access)
	body, err := json.Marshal(claims)
	require.NoError(t, err)
	forged := map[string]string{}
	for name, key := range map[string][]byte{"none": nil, "HS256": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})} {
		head := fmt.Sprintf(`{"alg":%q,"typ":"at+jwt","kid":%q}`, name, signer.ActiveKID())
		signed, mark := base64.RawURLEncoding.EncodeToString([]byte(head))+"."+base64.RawURLEncoding.EncodeToString(body), ""
		if key != nil {
			sum := hmac.New(sha256.New, key)
			sum.Write([]byte(signed))
			mark = base64.RawURLEncoding.EncodeToString(sum.Sum(nil))
		}
		forged["signed with "+name] = signed + "." + mark
	}

	now := time.UnixMilli(s.now())
	forged["the token of a session"], err = signer.SignAccessToken(ctx, jwt.Claims{Sub: s.alice, Tenant: s.acme, Project: project}, time.Hour)
	require.NoError(t, err)
	forged["the same claims of the type of a session"], err = signer.SignClaims(ctx, claims)
	require.NoError(t, err)
	named := maps.Clone(claims)
	named["sid"] = "session"
	forged["the same claims, naming a session"], err = signer.SignProgramToken(ctx, named)
	require.NoError(t, err)
	forged["the ticket of a sign-out"], err = signer.SignOIDCLogoutTicket(ctx, jwt.OIDCLogoutTicket{
		Endpoint: benchOrigin, ClientID: s.editor, UserID: s.alice, SessionID: "session", IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	})
	require.NoError(t, err)
	forged["the word of a sign-out"], err = signer.SignLogoutToken(ctx, claims)
	require.NoError(t, err)
	for name, token := range forged {
		_, err := jwt.VerifyProgramToken(token, signer, benchOrigin)
		assert.Error(t, err, name)
		h, err := s.find(ctx, token)
		require.NoError(t, err, name)
		assert.Nil(t, h, name)
		assert.Equal(t, Worth{}, s.learns(ctx, t, token), name)
	}
}

// TestNoTokenIsWrittenDown does all that a program and its person do with secrets, also wrongly, and then looks for each
// of them in what was logged, told, refused and kept.
func TestNoTokenIsWrittenDown(t *testing.T) {
	t.Parallel()
	s, ctx := newTradeScene(t)
	ctx = mineByHand(ctx, s.bench)
	secrets, said := map[string]string{"the service's secret": s.secret}, []string{}
	refuses := func(err error) {
		t.Helper()
		require.Error(t, err)
		said = append(said, fmt.Sprintf("%v %+v", err, err))
	}
	c := Credentials{ClientID: s.editor, Network: benchNetwork}

	asked, code := s.yes(t)
	secrets["the code"], secrets["what the code is for"] = code, asked.Verifier
	_, err := s.Trade(ctx, c, code, asked.Redirect, benchSecret(), nil)
	refuses(err)
	first, err := endingTrades(ctx, s.bench, asked, code)
	require.NoError(t, err)
	secrets["the first token"], secrets["the first refresh token"] = first.Access, first.Refresh
	_, err = s.Renew(ctx, c, first.Refresh, "notes:delete", nil)
	refuses(err)
	second, err := s.renews(ctx, first.Refresh)
	require.NoError(t, err)
	secrets["the second token"], secrets["the second refresh token"] = second.Access, second.Refresh
	_, byHand, err := s.Make(mineStrong(ctx, t, s.bench, s.alice, s.acme), mineAsks(s.notes.Resource, func(m *HandMade) { m.TenantID = s.acme }))
	require.NoError(t, err)
	secrets["the token made by hand"] = byHand
	for _, token := range []string{first.Access, second.Access, byHand} {
		require.True(t, s.learns(ctx, t, token).Active)
		_, err := s.Introspect(ctx, s.notes.ID, benchSecret(), token, "")
		refuses(err)
	}

	s.clock.Add(tokenHour)
	third, err := s.renews(ctx, first.Refresh)
	require.NoError(t, err, "the second answer was lost")
	fourth, err := s.renews(ctx, third.Refresh)
	require.NoError(t, err)
	secrets["the third token"], secrets["the third refresh token"] = third.Access, third.Refresh
	secrets["the fourth token"], secrets["the fourth refresh token"] = fourth.Access, fourth.Refresh
	_, err = s.renews(ctx, first.Refresh)
	refuses(err)
	_, err = endingTrades(ctx, s.bench, asked, code)
	refuses(err)
	for name, token := range secrets {
		s.learns(ctx, t, token)
		_, err := s.renews(ctx, token)
		refuses(err)
		_, err = endingTrades(ctx, s.bench, asked, token)
		refuses(err)
		assert.NotEmpty(t, name)
	}

	told := endingTaken(t, s.bench)
	require.NotEmpty(t, told.mails)
	require.NotEmpty(t, told.lines)
	for _, what := range []any{told.events, told.lines, told.mails} {
		raw, err := json.Marshal(what)
		require.NoError(t, err)
		said = append(said, string(raw))
	}
	lines := s.logs.TakeAll()
	require.NotEmpty(t, lines)
	for _, line := range lines {
		said = append(said, fmt.Sprint(line.Message, line.ContextMap()))
	}
	all := strings.Join(said, "\n")

	tables := strings.Fields(s.text(ctx, t, `SELECT coalesce(string_agg(table_name, ' '), '') FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`))
	require.Contains(t, tables, "program_tokens")
	kept := map[string]string{}
	for _, table := range tables {
		kept[table] = s.text(ctx, t, `SELECT coalesce(json_agg(kept)::text, '') FROM `+table+` AS kept`)
	}
	for name, secret := range secrets {
		// A token and a service's secret say what they are before what is random in them. A code says nothing and is
		// random to its last letter, and an underscore is one of its letters: what follows one may be a single letter,
		// which every table holds somewhere.
		bare := secret
		for _, beginning := range []string{serviceSecretPrefix, identity.ProgramTokenPrefix, identity.ProgramRefreshPrefix} {
			if rest, cut := strings.CutPrefix(secret, beginning); cut {
				bare = rest
				break
			}
		}
		sum := sha256.Sum256([]byte(secret))
		for as, writing := range map[string]string{
			"itself": secret, "what stands behind its beginning": bare, "its digest": hex.EncodeToString(sum[:]),
			"its digest in letters": base64.RawURLEncoding.EncodeToString(sum[:]),
		} {
			assert.False(t, strings.Contains(all, writing), "%s, %s, was logged, told or refused with", name, as)
		}
		for table, rows := range kept {
			assert.False(t, strings.Contains(rows, bare), "%s is in the table %s", name, table)
		}
	}
}
