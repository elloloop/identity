package grantpages

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/grant"
)

// pageHost is a host that asks for a captcha, as that one alone changes what a page may load.
type pageHost struct{}

func (pageHost) Captcha(context.Context) (apppages.Captcha, error) {
	return apppages.Captcha{Provider: "turnstile", SiteKey: "site-key", Script: "https://check.example.com", Frame: "https://picture.example.com"}, nil
}

func (pageHost) Look(context.Context) apppages.Look { return apppages.Look{} }

var (
	pageScripts = regexp.MustCompile(`(?i)<script([^>]*)>`)
	pageNonce   = regexp.MustCompile(` nonce="([^"]{16,})"`)
	// pageLoads finds an element that fetches something, or sends the browser somewhere.
	pageLoads = regexp.MustCompile(`(?i)<(img|iframe|frame|object|embed|link|base|form|audio|video|source)\b|http-equiv`)
)

// pagePolicy reads a policy as a browser does: the first of each name counts.
func pagePolicy(t *testing.T, header http.Header) map[string][]string {
	t.Helper()
	policies := header.Values("Content-Security-Policy")
	require.Len(t, policies, 1)
	read := map[string][]string{}
	for _, part := range strings.Split(policies[0], ";") {
		words := strings.Fields(part)
		require.NotEmpty(t, words, "an empty part of the policy")
		require.NotContains(t, read, words[0], "the policy says it twice")
		read[words[0]] = words[1:]
	}
	return read
}

// TestTheProgramsPagesSayNothingOfAStranger serves both pages in the real frame, and looks at the answer as whoever
// sends somebody a link would like it to be. It serves s.appname, s.words and s.link.
func TestTheProgramsPagesSayNothingOfAStranger(t *testing.T) {
	t.Parallel()
	core, logs := observer.New(zapcore.DebugLevel)
	mux := http.NewServeMux()
	New(apppages.New(pageHost{}, zap.New(core))).Mount(mux)
	serve := func(method, address string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, address, nil))
		return w
	}

	pages := map[string]string{grant.AskPage: "Connect a program", grant.CodePage: "Enter the code"}
	for at, title := range pages {
		plain := serve(http.MethodGet, at)
		require.Equal(t, http.StatusOK, plain.Code)
		without := pageNonce.ReplaceAllString(plain.Body.String(), "")

		for name, query := range map[string]url.Values{
			"an id":               {"request_id": {"request-planted"}},
			"an id with a tag":    {"request_id": {`</script><script>planted()</script>`}},
			"an id with quotes":   {"request_id": {`"'planted"` + "`"}},
			"an id with a line":   {"request_id": {"planted\r\nSet-Cookie: planted=1\u2028planted"}},
			"a code":              {"code": {"PLNT-DPLN"}, "user_code": {"PLNT-DPLN"}},
			"a name":              {"client_name": {"Planted Helper"}, "client_id": {"https://planted.example/program"}},
			"a person":            {"login_hint": {"planted@acme.example"}, "tenant": {"Planted Company"}},
			"a host":              {"redirect_uri": {"https://planted.example/back"}, "request_id": {"//planted.example"}},
			"a sign-in elsewhere": {"state": {"planted"}, "error": {"planted"}, "error_description": {"planted <b>planted</b>"}},
		} {
			t.Run(title+"/"+name, func(t *testing.T) {
				t.Parallel()
				w := serve(http.MethodGet, at+"?"+query.Encode())
				require.Equal(t, http.StatusOK, w.Code)
				body := w.Body.String()
				assert.Contains(t, body, "<title>"+title+"</title>")
				assert.Equal(t, without, pageNonce.ReplaceAllString(body, ""), "it is the same page for whoever comes, but for its nonce")
				for name, values := range w.Header() {
					assert.NotContains(t, strings.ToLower(strings.Join(values, " ")), "planted", name)
				}
				assert.Empty(t, w.Header().Values("Set-Cookie"))

				opened := pageScripts.FindAllStringSubmatch(body, -1)
				require.Len(t, opened, 1)
				assert.NotContains(t, strings.ToLower(opened[0][1]), "src")
				nonce := pageNonce.FindStringSubmatch(opened[0][1])
				require.NotNil(t, nonce)
				policy := pagePolicy(t, w.Header())
				assert.Equal(t, []string{"'nonce-" + nonce[1] + "'", "https://check.example.com"}, policy["script-src"], "this answer's nonce, and the captcha of the host")
				assert.NotContains(t, plain.Body.String(), nonce[1], "a nonce is there once")
			})
		}

		t.Run(title+"/its headers", func(t *testing.T) {
			t.Parallel()
			policy := pagePolicy(t, plain.Header())
			assert.Equal(t, []string{"'none'"}, policy["default-src"])
			for _, one := range []string{"base-uri", "form-action", "frame-ancestors"} {
				assert.Equal(t, []string{"'none'"}, policy[one], one)
			}
			assert.Equal(t, []string{"https:"}, policy["img-src"], "a mark is on another host, and an address that is not https is none")
			for name, value := range map[string]string{
				"X-Frame-Options": "DENY", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
				"Content-Type": "text/html; charset=utf-8",
			} {
				assert.Equal(t, value, plain.Header().Get(name), name)
			}
			markup := pageScripts.Split(plain.Body.String(), 2)[0]
			assert.Empty(t, pageLoads.FindAllString(markup, -1), "nothing is fetched and nothing is sent from what is served")
		})

		t.Run(title+"/only a GET, and only here", func(t *testing.T) {
			t.Parallel()
			for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead} {
				w := serve(method, at)
				assert.Equal(t, http.StatusMethodNotAllowed, w.Code, method)
				assert.Equal(t, http.MethodGet, w.Header().Get("Allow"), method)
			}
			for _, address := range []string{at + "/", at + "/more", at + "/more?request_id=request-planted"} {
				assert.Equal(t, http.StatusNotFound, serve(http.MethodGet, address).Code, address)
			}
		})
	}
	t.Cleanup(func() { assert.Zero(t, logs.Len(), "a page that is opened writes no line") })
}
