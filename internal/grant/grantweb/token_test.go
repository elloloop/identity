package grantweb

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// webTokens is what a program was given, fewer scopes than it asked for.
var webTokens = grant.Tokens{Access: "acc.e.ss", Seconds: 300, Refresh: "ref-resh", Scopes: []string{"notes:read", "offline_access"}}

// webProgram is a program that has nothing but its name.
var webProgram = grant.Credentials{ClientID: "app1", Network: webNetwork}

// It serves uc.kept and s.codeonce.
func TestToken(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		form string
		want webCall
	}{
		"for a code": {
			form: webForm("grant_type", "authorization_code", "client_id", "app1", "code", "c0de",
				"redirect_uri", "http://127.0.0.1:4711/back", "code_verifier", "v3rifier", "resource", "https://notes.example.com/mcp"),
			want: webCall{
				Name: "Trade", Who: webProgram, Sent: []string{"c0de", "http://127.0.0.1:4711/back", "v3rifier"},
				Resources: []string{"https://notes.example.com/mcp"},
			},
		},
		"for a refresh token": {
			form: webForm("grant_type", "refresh_token", "client_id", "app1", "refresh_token", "old", "scope", "notes:read"),
			want: webCall{Name: "Renew", Who: webProgram, Sent: []string{"old", "notes:read"}},
		},
		"for a code on another screen": {
			form: webForm("grant_type", "urn:ietf:params:oauth:grant-type:device_code", "client_id", "app1", "device_code", "d3vice"),
			want: webCall{Name: "Poll", Who: webProgram, Sent: []string{"d3vice"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := &webPrograms{tokens: webTokens}
			served, lines := webServed(programs)
			w := webDone(served, webAsk(http.MethodPost, grant.TokenPath, tt.form))
			assert.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, []webCall{tt.want}, programs.calls)
			assert.JSONEq(t, `{"access_token":"acc.e.ss","token_type":"Bearer","expires_in":300,"refresh_token":"ref-resh",
				"scope":"notes:read offline_access"}`, w.Body.String(), "these fields, and none more")
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			assert.Equal(t, "no-cache", w.Header().Get("Pragma"))
			assert.Equal(t, "*", w.Header().Get("Access-Control-Allow-Origin"))
			assert.Zero(t, lines.Len())
		})
	}

	const good = "grant_type=authorization_code&client_id=app1&code=c0de&code_verifier=v3rifier"
	for name, tt := range map[string]struct {
		form   string
		header string
		err    error
		status int
		word   string
		basic  string
		calls  int
	}{
		"a code that is over": {
			form: good, err: identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramCodeDead, "Start again."),
			status: http.StatusBadRequest, word: "invalid_grant", calls: 1,
		},
		"a program nobody knows": {
			form: good, err: identity.Refuse(connect.CodeUnauthenticated, refusal.ProgramProofWrong, "No."),
			status: http.StatusUnauthorized, word: "invalid_client", calls: 1,
		},
		"a wrong secret in the header": {
			form: good, header: webBasic("app1", "s3cret"),
			err:    identity.Refuse(connect.CodeUnauthenticated, refusal.ProgramProofWrong, "No."),
			status: http.StatusUnauthorized, word: "invalid_client", basic: `Basic realm="oauth"`, calls: 1,
		},
		"two proofs": {
			form: good + "&client_secret=s3cret", header: webBasic("app1", "s3cret"),
			status: http.StatusUnauthorized, word: "invalid_client", basic: `Basic realm="oauth"`,
		},
		"a grant that is not taken": {
			form: "grant_type=password&username=alice&password=pa55", status: http.StatusBadRequest, word: "unsupported_grant_type",
		},
		"nothing at all": {status: http.StatusBadRequest, word: "invalid_request"},
		"a fault": {
			form: good, err: errors.New("the database is away"), status: http.StatusInternalServerError, word: "server_error", calls: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := &webPrograms{tokens: webTokens, err: tt.err}
			served, lines := webServed(programs)
			r := webAsk(http.MethodPost, grant.TokenPath, tt.form)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			w := webDone(served, r)
			assert.Equal(t, tt.status, w.Code)
			assert.Equal(t, tt.word, webRead(t, w)["error"])
			assert.Equal(t, tt.basic, w.Header().Get("WWW-Authenticate"))
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			assert.Len(t, programs.calls, tt.calls)
			assert.Equal(t, 1, lines.Len())
			for _, never := range []string{"c0de", "v3rifier", "s3cret", "pa55", "alice", "acc.e.ss"} {
				assert.NotContains(t, webLines(t, lines), never)
				assert.NotContains(t, w.Body.String(), never)
			}
		})
	}
}

// It serves uc.kept.
func TestExchange(t *testing.T) {
	t.Parallel()
	two := []string{"https://notes.example.com/mcp", "https://mail.example.com/mcp"}
	for name, tt := range map[string]struct {
		form url.Values
		want webCall
	}{
		"a code": {
			form: url.Values{"grant_type": {grantCode}, "code": {"c"}, "redirect_uri": {"u"}, "code_verifier": {"v"}, "resource": two},
			want: webCall{Name: "Trade", Who: webProgram, Sent: []string{"c", "u", "v"}, Resources: two},
		},
		"a code with no address and no resource": {
			form: url.Values{"grant_type": {grantCode}, "code": {"c"}, "code_verifier": {"v"}},
			want: webCall{Name: "Trade", Who: webProgram, Sent: []string{"c", "", "v"}},
		},
		"a refresh token": {
			form: url.Values{"grant_type": {grantRefresh}, "refresh_token": {"r"}, "scope": {"a b"}, "resource": two},
			want: webCall{Name: "Renew", Who: webProgram, Sent: []string{"r", "a b"}, Resources: two},
		},
		"a refresh token for all that there was": {
			form: url.Values{"grant_type": {grantRefresh}, "refresh_token": {"r"}},
			want: webCall{Name: "Renew", Who: webProgram, Sent: []string{"r", ""}},
		},
		"a code on another screen": {
			form: url.Values{"grant_type": {grantDevice}, "device_code": {"d"}},
			want: webCall{Name: "Poll", Who: webProgram, Sent: []string{"d"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := &webPrograms{tokens: webTokens}
			s := New(programs, webPages{}, nil)
			got, err := s.exchange(t.Context(), webProgram, tt.form)
			require.NoError(t, err)
			assert.Equal(t, webTokens, got)
			assert.Equal(t, []webCall{tt.want}, programs.calls)
		})
	}

	for name, tt := range map[string]struct {
		form url.Values
		want refusal.Reason
	}{
		"no grant_type":                      {url.Values{"code": {"c"}, "code_verifier": {"v"}}, refusal.ProgramAnswerInvalid},
		"a code left out":                    {url.Values{"grant_type": {grantCode}, "code_verifier": {"v"}}, refusal.ProgramAnswerInvalid},
		"a code whose verifier is left out":  {url.Values{"grant_type": {grantCode}, "code": {"c"}}, refusal.ProgramAnswerInvalid},
		"a refresh token left out":           {url.Values{"grant_type": {grantRefresh}, "code": {"c"}}, refusal.ProgramAnswerInvalid},
		"a code on another screen, left out": {url.Values{"grant_type": {grantDevice}, "code": {"c"}}, refusal.ProgramAnswerInvalid},
		"a password":                         {url.Values{"grant_type": {"password"}, "username": {"a"}, "password": {"p"}}, refusal.ProgramGrantTypeOff},
		"a program for itself":               {url.Values{"grant_type": {"client_credentials"}}, refusal.ProgramGrantTypeOff},
		"a name that only looks like one":    {url.Values{"grant_type": {"Authorization_Code"}, "code": {"c"}}, refusal.ProgramGrantTypeOff},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := &webPrograms{tokens: webTokens}
			got, err := New(programs, webPages{}, nil).exchange(t.Context(), webProgram, tt.form)
			refused, ok := errors.AsType[*identity.Refusal](err)
			require.True(t, ok, "%v", err)
			assert.Equal(t, tt.want, refused.Reason)
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
			assert.Zero(t, got)
			assert.Empty(t, programs.calls, "the service is not asked, so a code is not spent")
		})
	}
}

// It serves uc.kept and s.link.
func TestAskByCode(t *testing.T) {
	t.Parallel()
	codes := grant.Codes{
		Shown: "WDJB-MJHT", Poll: "d3vice", Page: "https://id.example.com/oauth/device", ExpiresSeconds: 600, EverySeconds: 5,
	}

	t.Run("a code to show", func(t *testing.T) {
		t.Parallel()
		programs := &webPrograms{codes: codes}
		served, _ := webServed(programs)
		r := webAsk(http.MethodPost, grant.DevicePath, webForm("scope", "notes:read", "resource", "https://notes.example.com/mcp",
			"resource", "https://mail.example.com/mcp", "redirect_uri", "https://elsewhere.example.com"))
		r.Header.Set("Authorization", webBasic("app1", "s3cret"))
		w := webDone(served, r)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.JSONEq(t, `{"device_code":"d3vice","user_code":"WDJB-MJHT","verification_uri":"https://id.example.com/oauth/device",
			"expires_in":600,"interval":5}`, w.Body.String(), "and no address that has the code in it")
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		assert.Empty(t, w.Header().Values("Access-Control-Allow-Origin"), "a program in a web page has a browser")
		assert.Equal(t, []webCall{{
			Name: "AskByCode", Who: grant.Credentials{ClientID: "app1", Secret: "s3cret", Network: webNetwork},
			Ask: grant.Ask{
				ClientID: "app1", Scope: "notes:read", Network: webNetwork,
				Resources: []string{"https://notes.example.com/mcp", "https://mail.example.com/mcp"},
			},
		}}, programs.calls)
	})

	for name, tt := range map[string]struct {
		form   string
		err    error
		status int
		word   string
	}{
		"off": {
			"client_id=app1", identity.Refuse(connect.CodePermissionDenied, refusal.ProgramGrantTypeOff, "Not here."),
			http.StatusBadRequest, "unsupported_grant_type",
		},
		"a program that shows no codes": {
			"client_id=app1", identity.Refuse(connect.CodePermissionDenied, refusal.ProgramUnknown, "Not this one."),
			http.StatusBadRequest, "unauthorized_client",
		},
		"two proofs": {"client_secret=s&client_assertion=a", nil, http.StatusUnauthorized, "invalid_client"},
		"a fault":    {"client_id=app1", errors.New("the database is away"), http.StatusInternalServerError, "server_error"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			served, _ := webServed(&webPrograms{codes: codes, err: tt.err})
			w := webDone(served, webAsk(http.MethodPost, grant.DevicePath, tt.form))
			assert.Equal(t, tt.status, w.Code)
			assert.Equal(t, tt.word, webRead(t, w)["error"])
		})
	}
}

// It serves uc.kept and uc.signout.
func TestRevoke(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		form   string
		header string
		who    grant.Credentials
	}{
		"a program's own":               {form: "client_id=app1&token=t0ken", who: webProgram},
		"by an app with a secret":       {form: "token=t0ken", header: webBasic("app1", "s"), who: grant.Credentials{ClientID: "app1", Secret: "s", Network: webNetwork}},
		"one made by hand, by nobody":   {form: "token=t0ken", who: grant.Credentials{Network: webNetwork}},
		"with a word for what it is":    {form: "client_id=app1&token=t0ken&token_type_hint=refresh_token", who: webProgram},
		"with a word nobody here knows": {form: "client_id=app1&token=t0ken&token_type_hint=cookie", who: webProgram},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := &webPrograms{} // Which answers alike for a token there is none of.
			served, lines := webServed(programs)
			r := webAsk(http.MethodPost, grant.RevokePath, tt.form)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			w := webDone(served, r)
			assert.Equal(t, http.StatusOK, w.Code)
			assert.Empty(t, w.Body.String())
			assert.Equal(t, "*", w.Header().Get("Access-Control-Allow-Origin"))
			assert.Equal(t, []webCall{{Name: "Revoke", Who: tt.who, Sent: []string{"t0ken"}}}, programs.calls)
			assert.Zero(t, lines.Len())
		})
	}

	for name, tt := range map[string]struct {
		form   string
		err    error
		status int
		word   string
		calls  int
	}{
		"no token": {"client_id=app1", nil, http.StatusBadRequest, "invalid_request", 0},
		"a proof that is wrong": {
			"client_id=app1&client_secret=s&token=t0ken",
			identity.Refuse(connect.CodeUnauthenticated, refusal.ProgramProofWrong, "No."), http.StatusUnauthorized, "invalid_client", 1,
		},
		"two proofs": {"client_secret=s&client_assertion=a&token=t0ken", nil, http.StatusUnauthorized, "invalid_client", 0},
		"a fault": {
			"client_id=app1&token=t0ken", errors.New("the database is away"), http.StatusInternalServerError, "server_error", 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := &webPrograms{err: tt.err}
			served, lines := webServed(programs)
			w := webDone(served, webAsk(http.MethodPost, grant.RevokePath, tt.form))
			assert.Equal(t, tt.status, w.Code, "a program that hears of a 200 forgets the token, so a fault is none")
			assert.Equal(t, tt.word, webRead(t, w)["error"])
			assert.Len(t, programs.calls, tt.calls)
			assert.NotContains(t, webLines(t, lines), "t0ken")
		})
	}
}
