package apppages

import (
	"html/template"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/apps"
)

func TestPolicyScript(t *testing.T) {
	t.Parallel()
	const own = policyPlain + "; script-src 'nonce-once'"
	for _, c := range []struct {
		name    string
		captcha Captcha
		want    string
	}{
		{"without a captcha", Captcha{}, own + "; connect-src 'self'"},
		{
			"with one", pagesCaptcha,
			own + " https://check.example.com; connect-src 'self' https://check.example.com; frame-src https://picture.example.com",
		},
		{
			"an origin with a semicolon",
			Captcha{Script: "https://check.example.com; script-src *", Frame: "https://picture.example.com;"},
			own + "; connect-src 'self'",
		},
		{"an origin with a path", Captcha{Script: "https://check.example.com/api.js"}, own + "; connect-src 'self'"},
		{"an origin that is not https", Captcha{Script: "http://127.0.0.1:8080", Frame: "*"}, own + "; connect-src 'self'"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, policyScript("once", c.captcha))
		})
	}
}

func TestPolicyForm(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, target, nonce string
		wants, wantsNot     string
	}{
		{"ourselves", "'self'", "", "; form-action 'self';", "script-src"},
		{"an app's origin", "https://wiki.example.com", "", "; form-action https://wiki.example.com;", "script-src"},
		{"with a script", "https://wiki.example.com", "once", "; script-src 'nonce-once'", "form-action 'none'"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			policy := policyForm(c.target, c.nonce)
			assert.Contains(t, policy, c.wants)
			assert.NotContains(t, policy, c.wantsNot)
			assert.Equal(t, 1, strings.Count(policy, "form-action"))
			assert.True(t, strings.HasPrefix(policy, "default-src 'none';"))
		})
	}
}

func TestOriginOf(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, address, origin string
	}{
		{"https", "https://wiki.example.com/back?a=b#c", "https://wiki.example.com"},
		{"with a port", "https://wiki.example.com:8443/back", "https://wiki.example.com:8443"},
		{"this machine", "http://127.0.0.1:3000/back", "http://127.0.0.1:3000"},
		{"this machine by its other number", "http://[::1]:3000/back", "http://[::1]:3000"},
		{"http elsewhere", "http://wiki.example.com/back", ""},
		{"this machine by a name", "http://localhost:3000/back", ""},
		{"a script", "javascript:alert(1)", ""},
		{"an app's own scheme", "com.example.wiki:/back", ""},
		{"with a user", "https://alice@wiki.example.com/back", ""},
		{"a semicolon in the host", "https://wiki.example.com;script-src/back", ""},
		{"a star for a host", "https://*/back", ""},
		{"no host", "https:///back", ""},
		{"nothing", "", ""},
		{"no address", "https://wiki.example.com/%zz", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			origin, ok := originOf(c.address)
			assert.Equal(t, c.origin, origin)
			assert.Equal(t, c.origin != "", ok)
		})
	}
}

func TestWrite(t *testing.T) {
	t.Parallel()
	data := map[string]any{
		"scripted.html":   framed{Title: "Sign in", Captcha: pagesCaptcha},
		"signed_out.html": nil,
		"declined.html":   nil,
		"sign_out.html":   asked{Action: "/oidc/logout/confirm", ClientName: "Wiki"},
		"post.html":       apps.Post{Action: "https://wiki.example.com/acs", Field: "SAMLResponse", Value: "answer"},
		"problem.html":    "this app is not open to you",
	}
	files, err := fs.Glob(assets, "assets/*.html")
	require.NoError(t, err)
	require.Len(t, files, len(data)+1, "each page of assets has its data here, and brand.html is a part of all")

	for _, file := range files {
		name := strings.TrimPrefix(file, "assets/")
		if name == "brand.html" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Contains(t, data, name)
			p, logs := newPagesBench(pagesSettings{})
			w := httptest.NewRecorder()
			p.write(w, pagesAsk(), page{Name: name, Status: http.StatusTeapot, Policy: "default-src 'none'", Nonce: "once", Data: data[name]})

			assert.Equal(t, http.StatusTeapot, w.Code)
			pagesHeaders(t, w, "default-src 'none'", noReferrer)
			body := w.Body.String()
			assert.True(t, strings.HasPrefix(body, "<!doctype html>\n<html lang=\"en\">"))
			assert.True(t, strings.HasSuffix(body, "</html>\n"))
			assert.Contains(t, body, string(style))
			assert.Contains(t, body, `<meta name="viewport" content="width=device-width, initial-scale=1">`)
			assert.Equal(t, 1, strings.Count(body, "<h1>"))
			assert.Equal(t, 1, strings.Count(body, "<main"))
			assert.NotContains(t, body, "ZgotmplZ", "a value that html/template would not write")
			assert.Zero(t, logs.Len())
		})
	}

	t.Run("data that does not fit the page gives no half page", func(t *testing.T) {
		t.Parallel()
		p, logs := newPagesBench(pagesSettings{})
		w := httptest.NewRecorder()
		p.write(w, pagesAsk(), page{Name: "sign_out.html", Status: http.StatusOK, Policy: policyPlain, Data: "no form"})

		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.Equal(t, somethingWrong+"\n", w.Body.String())
		assert.Equal(t, "text/plain; charset=utf-8", w.Header().Get("Content-Type"))
		require.Equal(t, 1, logs.Len())
		assert.Equal(t, zapcore.ErrorLevel, logs.All()[0].Level)
	})

	t.Run("the headers of whoever serves the address are replaced", func(t *testing.T) {
		t.Parallel()
		p, _ := newPagesBench(pagesSettings{})
		w := httptest.NewRecorder()
		w.Header().Set("Content-Security-Policy", "default-src *")
		w.Header().Set("Cache-Control", "max-age=60")
		p.write(w, pagesAsk(), page{Name: "signed_out.html", Status: http.StatusOK, Policy: policyPlain, Referrer: "strict-origin"})
		pagesHeaders(t, w, policyPlain, "strict-origin")
	})
}

// A script that held one of these would end the page's own, or begin a comment in it.
func TestTheScriptsStayInTheirPage(t *testing.T) {
	t.Parallel()
	for name, script := range map[string]template.JS{
		"the shared one": proveScript, "the one of an app's request": signInScript, "the one of the list": appsScript,
	} {
		assert.NotEmpty(t, script, name)
		low := strings.ToLower(string(script))
		assert.NotContains(t, low, "</script", name)
		assert.NotContains(t, low, "<!--", name)
		assert.NotContains(t, low, "innerhtml", name)
	}
	assert.NotContains(t, strings.ToLower(string(style)), "</style")
	assert.IsType(t, template.CSS(""), style)
}

func TestNonce(t *testing.T) {
	t.Parallel()
	first, second := nonce(), nonce()
	assert.NotEqual(t, first, second)
	assert.GreaterOrEqual(t, len(first), 22, "at least 128 bits")

	p, _ := newPagesBench(pagesSettings{})
	assert.NotEqual(t, pagesNonce(t, pagesGet(t, p, apps.SignInPath)), pagesNonce(t, pagesGet(t, p, apps.SignInPath)))
}
