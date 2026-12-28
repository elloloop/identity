package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// providerStopped is the address of a server that no longer answers.
func providerStopped(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	return srv.URL
}

// providerBreaksOff answers 200 and closes the connection before the body it announced.
func providerBreaksOff(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Length", "100")
	_, _ = w.Write([]byte(`{"id_token":`))
}

func TestOIDCTokenExchangeKinds(t *testing.T) {
	t.Parallel()
	const plain, form = "application/json", "text/plain"
	for name, c := range map[string]struct {
		answer               http.HandlerFunc // nil: nobody answers
		unreachable, refused bool
	}{
		"no host":                    {unreachable: true},
		"the answer breaks off":      {answer: providerBreaksOff, unreachable: true},
		"503":                        {answer: rawHandler(503, form, []byte("down")), unreachable: true},
		"500 with invalid_grant":     {answer: rawHandler(500, plain, []byte(`{"error":"invalid_grant"}`)), unreachable: true},
		"429":                        {answer: rawHandler(429, plain, []byte(`{}`)), unreachable: true},
		"200 that is no JSON":        {answer: rawHandler(200, form, []byte("<html>")), unreachable: true},
		"401 with invalid_client":    {answer: rawHandler(401, plain, []byte(`{"error":"invalid_client"}`)), refused: true},
		"400 with invalid_client":    {answer: rawHandler(400, plain, []byte(`{"error":"invalid_client"}`)), refused: true},
		"400 for the kind of client": {answer: rawHandler(400, plain, []byte(`{"error":"unauthorized_client"}`)), refused: true},
		"400 with invalid_grant":     {answer: rawHandler(400, plain, []byte(`{"error":"invalid_grant"}`))},
		"400 that is no JSON":        {answer: rawHandler(400, form, []byte("no"))},
		"200 with an error":          {answer: rawHandler(200, plain, []byte(`{"error":"invalid_grant","id_token":"t"}`))},
		"200 without a token":        {answer: rawHandler(200, plain, []byte(`{"access_token":"a"}`))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := providerStopped(t)
			if c.answer != nil {
				srv := httptest.NewServer(c.answer)
				t.Cleanup(srv.Close)
				url = srv.URL
			}
			got, err := oidcTokenExchange(context.Background(), http.DefaultClient, url, codeExchangeForm("c", "s", ExchangeParams{Code: "code-1"}))
			assert.Nil(t, got)
			require.ErrorIs(t, err, ErrCodeExchangeFailed)
			if c.unreachable {
				assert.ErrorIs(t, err, ErrUnreachable)
			} else {
				assert.NotErrorIs(t, err, ErrUnreachable)
			}
			if c.refused {
				assert.ErrorIs(t, err, ErrClientRefused)
			} else {
				assert.NotErrorIs(t, err, ErrClientRefused)
			}
		})
	}
}

func TestOIDCTokenExchangeGivesTheTokens(t *testing.T) {
	t.Parallel()
	var form map[string][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = r.PostForm
		// A provider may send a number as a word, which is no reason to lose the tokens beside it.
		jsonHandler(map[string]any{"id_token": "i", "access_token": "a", "expires_in": "3600"})(w, r)
	}))
	t.Cleanup(srv.Close)

	got, err := oidcTokenExchange(context.Background(), srv.Client(), srv.URL, codeExchangeForm("c", "s", ExchangeParams{
		Code: "code-1", RedirectURI: "https://app.example.com/callback", CodeVerifier: "verifier-1",
	}))
	require.NoError(t, err)
	assert.Equal(t, &tokenResponse{IDToken: "i", AccessToken: "a"}, got)
	assert.Equal(t, map[string][]string{
		"grant_type": {"authorization_code"}, "client_id": {"c"}, "client_secret": {"s"}, "code": {"code-1"},
		"redirect_uri": {"https://app.example.com/callback"}, "code_verifier": {"verifier-1"},
	}, form)
}

func TestOIDCTokenExchangeSaysNothing(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"a description with the code in it":    `{"error":"invalid_grant","error_description":"code-1 of secret-1 was used"}`,
		"an error code that is no known word":  `{"error":"code-1 of secret-1 was used"}`,
		"a body that is no JSON":               `code-1 of secret-1 was used`,
		"a body with an error of another type": `{"error":{"message":"code-1 of secret-1 was used"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, status := range []int{200, 400, 401, 503} {
				srv := httptest.NewServer(rawHandler(status, "application/json", []byte(body)))
				t.Cleanup(srv.Close)
				_, err := oidcTokenExchange(context.Background(), srv.Client(), srv.URL,
					codeExchangeForm("client-1", "secret-1", ExchangeParams{Code: "code-1"}))
				require.ErrorIs(t, err, ErrCodeExchangeFailed)
				assert.NotContains(t, err.Error(), "code-1")
				assert.NotContains(t, err.Error(), "secret-1")
			}
		})
	}
}
