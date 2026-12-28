package ui

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/directory"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/scim"
)

// consoleCSPNonce captures the nonce the console's policy admits scripts by.
var consoleCSPNonce = regexp.MustCompile(`script-src 'nonce-([A-Za-z0-9_-]+)'`)

// absoluteWebURL matches an http(s) URL anywhere in the page, up to whatever
// ends it in markup, a style or a script string.
var absoluteWebURL = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)]*`)

// consoleExampleDomain is the reserved domain the page's help text may name:
// it resolves nowhere, so a URL under it loads nothing.
const consoleExampleDomain = "example.com"

// consoleRPCService is the service every call the page makes belongs to.
const consoleRPCService = "identity.v1.IdentityService/"

func serveConsole(t *testing.T, opts ConsoleOptions, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	ConsoleHandler([]string{"accept-invitation", "reset-password"}, func(*http.Request) (ConsoleOptions, error) { return opts, nil }).
		ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

// consoleMarkup is the served page taken apart: every tag it opens, and the
// text of its style and script.
type consoleMarkup struct {
	tags   []html.Token
	style  string
	script string
}

func parseConsole(t *testing.T, body string) consoleMarkup {
	t.Helper()
	var page consoleMarkup
	tokens := html.NewTokenizer(strings.NewReader(body))
	element := ""
	for {
		switch tokens.Next() {
		case html.ErrorToken:
			if !errors.Is(tokens.Err(), io.EOF) {
				t.Fatalf("the page does not parse: %v", tokens.Err())
			}
			return page
		case html.StartTagToken, html.SelfClosingTagToken:
			tag := tokens.Token()
			page.tags = append(page.tags, tag)
			element = tag.Data
		case html.EndTagToken:
			element = ""
		case html.TextToken:
			switch element {
			case "style":
				page.style += string(tokens.Text())
			case "script":
				page.script += string(tokens.Text())
			}
		}
	}
}

func attribute(tag html.Token, name string) (string, bool) {
	for _, attr := range tag.Attr {
		if attr.Key == name {
			return attr.Val, true
		}
	}
	return "", false
}

func servedConsole(t *testing.T) consoleMarkup {
	t.Helper()
	rec := serveConsole(t, ConsoleOptions{}, http.MethodGet, ConsolePath)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	return parseConsole(t, rec.Body.String())
}

// The page signs a human in and holds their tokens, so every answer carries
// its protections and a policy that admits nothing but the page's own style
// and script.
func TestConsoleServesThePageWithItsProtections(t *testing.T) {
	rec := serveConsole(t, ConsoleOptions{}, http.MethodGet, ConsolePath)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	h := rec.Header()
	for name, want := range map[string]string{
		"Cache-Control":          "no-store",
		"Content-Type":           "text/html; charset=utf-8",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
		"X-Frame-Options":        "DENY",
	} {
		if got := h.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	csp := h.Get("Content-Security-Policy")
	nonce := consoleCSPNonce.FindStringSubmatch(csp)
	if nonce == nil {
		t.Fatalf("the policy admits scripts by no nonce: %q", csp)
	}
	want := "default-src 'none'; script-src 'nonce-" + nonce[1] + "'; style-src 'nonce-" + nonce[1] + "'; " +
		"connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	if csp != want {
		t.Errorf("Content-Security-Policy = %q, want %q", csp, want)
	}
	if !strings.HasPrefix(rec.Body.String(), "<!doctype html>") {
		t.Errorf("the body is not the page: %.60q", rec.Body.String())
	}
}

// The page has one style and one script, and each runs only under the nonce
// its own response's policy names. A nonce that repeated would admit a
// script injected into a later response.
func TestConsoleNonceIsPerResponseAndOnThePagesOwnStyleAndScript(t *testing.T) {
	seen := map[string]bool{}
	for range 3 {
		rec := serveConsole(t, ConsoleOptions{}, http.MethodGet, ConsolePath)
		match := consoleCSPNonce.FindStringSubmatch(rec.Header().Get("Content-Security-Policy"))
		if match == nil {
			t.Fatalf("no nonce in the policy: %q", rec.Header().Get("Content-Security-Policy"))
		}
		nonce := match[1]
		if len(nonce) < 32 {
			t.Errorf("nonce %q is too short to be unguessable", nonce)
		}
		if seen[nonce] {
			t.Fatalf("nonce %q was served twice", nonce)
		}
		seen[nonce] = true

		count := map[string]int{}
		for _, tag := range parseConsole(t, rec.Body.String()).tags {
			if tag.Data != "style" && tag.Data != "script" {
				if _, has := attribute(tag, "nonce"); has {
					t.Errorf("<%s> carries a nonce", tag.Data)
				}
				continue
			}
			count[tag.Data]++
			if got, _ := attribute(tag, "nonce"); got != nonce {
				t.Errorf("<%s> nonce = %q, want the policy's %q", tag.Data, got, nonce)
			}
		}
		if count["style"] != 1 || count["script"] != 1 {
			t.Errorf("the page has %d style and %d script elements, want one of each", count["style"], count["script"])
		}
	}
}

// The options reach the script as one JSON object, whatever they hold.
func TestConsoleTellsThePageTheServersOptions(t *testing.T) {
	for _, tc := range []struct {
		opts ConsoleOptions
		want string
	}{
		{ConsoleOptions{}, `{"projectKey":"","settingsApplyWithinSeconds":0,"signUp":"","passwordReset":false,"policyRanges":null}`},
		{ConsoleOptions{ProjectKey: "pk_developers"}, `{"projectKey":"pk_developers","settingsApplyWithinSeconds":0,"signUp":"","passwordReset":false,"policyRanges":null}`},
		{ConsoleOptions{SettingsApplyWithinSeconds: 30}, `{"projectKey":"","settingsApplyWithinSeconds":30,"signUp":"","passwordReset":false,"policyRanges":null}`},
		{
			ConsoleOptions{ProjectKey: "pk_developers", SettingsApplyWithinSeconds: 300, SignUp: ConsoleSignUpHere, PasswordReset: true},
			`{"projectKey":"pk_developers","settingsApplyWithinSeconds":300,"signUp":"console","passwordReset":true,"policyRanges":null}`,
		},
		// A key is data in the page's script whatever it holds.
		{ConsoleOptions{ProjectKey: `</script><script>alert(1)`}, `{"projectKey":"\u003c/script\u003e\u003cscript\u003ealert(1)","settingsApplyWithinSeconds":0,"signUp":"","passwordReset":false,"policyRanges":null}`},
	} {
		script := parseConsole(t, serveConsole(t, tc.opts, http.MethodGet, ConsolePath).Body.String()).script
		if got := strings.Count(script, "const serverOptions = "+tc.want+";"); got != 1 {
			t.Errorf("options %+v: the script is given %s %d times, want once", tc.opts, tc.want, got)
		}
	}
}

// An option the page is given and never reads tells the human nothing: the
// script decides what to offer and what to say from each of them.
func TestConsoleScriptReadsEveryOption(t *testing.T) {
	script := servedConsole(t).script
	for _, option := range []string{"projectKey", "settingsApplyWithinSeconds", "signUp", "passwordReset", "policyRanges"} {
		if !strings.Contains(script, "serverOptions."+option) {
			t.Errorf("the script never reads the %s option", option)
		}
	}
}

// Every call the page makes names the developer project by its key, sign-in
// included: the page may be open on an address that resolves to another
// project.
func TestConsoleScriptSendsTheProjectKeyWithEveryCall(t *testing.T) {
	script := servedConsole(t).script
	if got := strings.Count(script, "await fetch("); got != 1 {
		t.Fatalf("the script calls the server from %d places, want the one that sets the headers", got)
	}
	if !strings.Contains(script, "headers[PROJECT_KEY_HEADER] = serverOptions.projectKey") {
		t.Error("the script's one call does not send the project key")
	}
}

// A page that cannot read its options is an error, not a page without them.
func TestConsoleFailsWithoutItsOptions(t *testing.T) {
	rec := httptest.NewRecorder()
	ConsoleHandler(nil, func(*http.Request) (ConsoleOptions, error) { return ConsoleOptions{}, errors.New("store down") }).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ConsolePath, nil))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "<script") {
		t.Errorf("status %d with the page in the body: %v; want 500 and no page", rec.Code, strings.Contains(rec.Body.String(), "<script"))
	}
}

// A HEAD is the GET without its body.
func TestConsoleAnswersHead(t *testing.T) {
	rec := serveConsole(t, ConsoleOptions{}, http.MethodHead, ConsolePath)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("status %d with a %d-byte body, want 200 and none", rec.Code, rec.Body.Len())
	}
	h := rec.Header()
	if h.Get("Content-Length") == "" || h.Get("Content-Length") == "0" || h.Get("Cache-Control") != "no-store" ||
		!strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("a HEAD lacks the page's headers: %v", h)
	}
}

// A link in the developer project's mail opens the page at an address of the
// link's own, right under the console's.
func TestConsoleServesThePagesItsMailLinksTo(t *testing.T) {
	console := serveConsole(t, ConsoleOptions{}, http.MethodGet, ConsolePath)
	for _, page := range []string{"accept-invitation", "reset-password"} {
		opened := serveConsole(t, ConsoleOptions{}, http.MethodGet, ConsolePath+page+"?token=t")
		if opened.Code != http.StatusOK || parseConsole(t, opened.Body.String()).script != parseConsole(t, console.Body.String()).script {
			t.Errorf("%s: status %d, want the console's page", page, opened.Code)
		}
		if got := opened.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("%s: Referrer-Policy = %q: a page it opens may see the token", page, got)
		}
		if posted := serveConsole(t, ConsoleOptions{}, http.MethodPost, ConsolePath+page); posted.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: status %d, want 405", page, posted.Code)
		}
	}
}

// The page calls the API by addresses relative to ConsolePath, so beside the
// pages of its links it is served there alone: further down those addresses
// would point somewhere else.
func TestConsoleServesNothingUnderItsPath(t *testing.T) {
	for _, path := range []string{
		ConsolePath + "accept-invitation/",
		ConsolePath + "projects/reset-password",
		ConsolePath + "index.html",
		ConsolePath + "projects",
		ConsolePath + "assets/app.js",
		ConsolePath + "/",
		strings.TrimSuffix(ConsolePath, "/"),
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			rec := serveConsole(t, ConsoleOptions{}, method, path)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s: status %d, want 404", method, path, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "<script") {
				t.Errorf("%s %s: the 404 carries the page", method, path)
			}
		}
	}
}

func TestConsoleRejectsOtherMethods(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := serveConsole(t, ConsoleOptions{}, method, ConsolePath)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: status %d, Allow %q; want 405 allowing GET, HEAD", method, rec.Code, rec.Header().Get("Allow"))
		}
		if strings.Contains(rec.Body.String(), "<script") {
			t.Errorf("%s: the 405 carries the page", method)
		}
	}
}

// The policy admits no outside source, so anything the page tried to load
// from one would fail in the browser without a word. The page is one
// document: no element fetches anything, every link stays under the server's
// own prefix, and the only web addresses in it are examples in help text.
func TestConsolePageLoadsNothingFromElsewhere(t *testing.T) {
	page := servedConsole(t)
	fetching := map[string]bool{
		"link": true, "img": true, "iframe": true, "frame": true, "object": true, "embed": true,
		"base": true, "audio": true, "video": true, "source": true, "track": true, "picture": true,
	}
	addressed := []string{"href", "src", "srcset", "action", "formaction", "poster", "data", "ping", "manifest", "xlink:href"}
	for _, tag := range page.tags {
		if fetching[tag.Data] {
			t.Errorf("<%s> loads a resource of its own", tag.Data)
		}
		for _, name := range addressed {
			ref, has := attribute(tag, name)
			if has && !strings.HasPrefix(ref, "#") && !strings.HasPrefix(ref, "../") {
				t.Errorf("<%s %s=%q> does not stay relative to the page", tag.Data, name, ref)
			}
		}
	}
	for _, at := range []string{"@import", "url("} {
		if strings.Contains(page.style, at) {
			t.Errorf("the style uses %s", at)
		}
	}

	body := serveConsole(t, ConsoleOptions{}, http.MethodGet, ConsolePath).Body.String()
	for _, found := range absoluteWebURL.FindAllString(body, -1) {
		// Help text ends a sentence on some of them.
		found = strings.TrimRight(found, ".,")
		parsed, err := url.Parse(found)
		if err != nil {
			t.Errorf("the page names %q, which is no URL: %v", found, err)
			continue
		}
		host := strings.TrimPrefix(parsed.Hostname(), "*.")
		if host != consoleExampleDomain && !strings.HasSuffix(host, "."+consoleExampleDomain) {
			t.Errorf("the page names the absolute URL %q", found)
		}
	}
}

// The policy has no 'unsafe-inline', so an inline event handler would never
// run and a style attribute would never apply.
func TestConsolePageHasNoInlineHandlersOrStyles(t *testing.T) {
	page := servedConsole(t)
	for _, tag := range page.tags {
		for _, attr := range tag.Attr {
			if strings.HasPrefix(attr.Key, "on") {
				t.Errorf("<%s> has the inline event handler %s", tag.Data, attr.Key)
			}
			if attr.Key == "style" {
				t.Errorf("<%s> has a style attribute", tag.Data)
			}
		}
		if _, has := attribute(tag, "src"); has && tag.Data == "script" {
			t.Error("the script is loaded by address instead of being inline")
		}
	}
	// The script builds the rest of the page; it must not do so from markup
	// text, which is how a handler or a server's string would get in.
	for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
		if strings.Contains(page.script, sink) {
			t.Errorf("the script uses %s", sink)
		}
	}
}

// The page must work when the whole server is published under a path prefix,
// so it reaches the API, and the sign-up page, relative to itself.
func TestConsolePageCallsTheAPIRelativeToItself(t *testing.T) {
	page := servedConsole(t)
	calls := 0
	for rest := page.script; ; {
		at := strings.Index(rest, consoleRPCService)
		if at < 0 {
			break
		}
		calls++
		if !strings.HasSuffix(rest[:at], "'../") {
			t.Errorf("the script names the API by an address that is not relative to the page: %.40q", rest[max(0, at-20):])
		}
		rest = rest[at+len(consoleRPCService):]
	}
	if calls == 0 {
		t.Fatal("the script names no API address")
	}
	for _, quoted := range []string{`'/`, `"/`} {
		if strings.Contains(page.script, "fetch("+quoted) {
			t.Errorf("the script fetches an address that starts at the server's root")
		}
	}
	signUp := false
	for _, tag := range page.tags {
		if ref, _ := attribute(tag, "href"); tag.Data == "a" && ref == "../auth/" {
			signUp = true
		}
	}
	if !signUp {
		t.Error("the page does not link to ../auth/ for creating an account")
	}
}

// Tokens live in the page's memory alone: nothing the script can reach
// outlives the page or is readable by another one.
func TestConsoleScriptKeepsTokensOutOfStorage(t *testing.T) {
	script := servedConsole(t).script
	for _, store := range []string{"localStorage", "sessionStorage", "indexedDB", "document.cookie"} {
		if strings.Contains(script, store) {
			t.Errorf("the script uses %s", store)
		}
	}
}

// The page signs people up itself, except where the server asks for a check
// that a human is human at sign-up, which only the server's own sign-in page
// can show; where the developer project lets nobody sign up, it offers no way.
func TestConsoleSignUp(t *testing.T) {
	for _, tc := range []struct {
		name    string
		captcha service.HostedUICaptcha
		open    bool
		want    string
	}{
		{"closed", service.HostedUICaptcha{}, false, ConsoleSignUpNone},
		{"open", service.HostedUICaptcha{}, true, ConsoleSignUpHere},
		{"open, a check asked at sign-in only", service.HostedUICaptcha{EnforceLogin: true}, true, ConsoleSignUpHere},
		{"open, a check asked at sign-up", service.HostedUICaptcha{EnforceSignup: true}, true, ConsoleSignUpHosted},
		{"closed, a check asked at sign-up", service.HostedUICaptcha{EnforceSignup: true}, false, ConsoleSignUpNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ConsoleSignUp(tc.captcha, tc.open); got != tc.want {
				t.Fatalf("ConsoleSignUp = %q, want %q", got, tc.want)
			}
		})
	}
}

// A reset link is offered where the server mails one without first asking
// for a check the page cannot show.
func TestConsolePasswordReset(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cfg     config.Config
		captcha service.HostedUICaptcha
		want    bool
	}{
		{"resets off", config.Config{}, service.HostedUICaptcha{}, false},
		{"resets on", config.Config{PasswordResetEnabled: true}, service.HostedUICaptcha{}, true},
		{"resets on, a check asked at sign-in only", config.Config{PasswordResetEnabled: true}, service.HostedUICaptcha{EnforceLogin: true}, true},
		{"resets on, a check asked", config.Config{PasswordResetEnabled: true}, service.HostedUICaptcha{EnforceReset: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ConsolePasswordReset(tc.cfg.PasswordResetEnabled, tc.captcha); got != tc.want {
				t.Fatalf("ConsolePasswordReset = %v, want %v", got, tc.want)
			}
		})
	}
}

// The page reads the server's words: where sign-up is, and the token and the
// pages of the links the developer project's emails carry to it.
func TestConsoleScriptSpeaksTheServersWords(t *testing.T) {
	script := servedConsole(t).script
	for _, want := range []string{
		"here: '" + ConsoleSignUpHere + "', hosted: '" + ConsoleSignUpHosted + "'",
		"LINK_TOKEN_PARAM = 'token'",
		"invitation: 'accept-invitation', resetPassword: 'reset-password', verifyEmail: 'verify-email'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the script does not say %s", want)
		}
	}
}

// The page asks for each of a project's non-human identity actions by the
// word the server lists it as, and calls every RPC that takes one; a word the
// server renamed, or an RPC left unused, would leave a button that does
// nothing or a refusal the page cannot explain.
func TestConsoleScriptSpeaksTheNonHumanIdentityActions(t *testing.T) {
	script := servedConsole(t).script
	for _, action := range []string{
		service.NonHumanIdentityActionCreate, service.NonHumanIdentityActionUpdate, service.NonHumanIdentityActionDeactivate,
		service.NonHumanIdentityActionReactivate, service.NonHumanIdentityActionDelete, service.NonHumanIdentityActionTransfer,
		service.NonHumanIdentityActionAddKey, service.NonHumanIdentityActionRevokeKey, service.NonHumanIdentityActionRevokeSessions,
		service.NonHumanIdentityActionSetRole, service.NonHumanIdentityActionSetAllowedNetwork, service.NonHumanIdentityActionSuspendAll,
		service.NonHumanIdentityActionManageResourceServers,
	} {
		if !strings.Contains(script, "'"+action+"'") {
			t.Errorf("the script does not offer the action %q", action)
		}
	}
	for _, method := range []string{
		"ListProjectNonHumanIdentities", "CreateProjectNonHumanIdentity", "UpdateProjectNonHumanIdentity",
		"DeactivateProjectNonHumanIdentity", "ReactivateProjectNonHumanIdentity", "DeleteProjectNonHumanIdentity",
		"TransferProjectNonHumanIdentity", "AddProjectNonHumanIdentityKey", "ListProjectNonHumanIdentityKeys",
		"RevokeProjectNonHumanIdentityKey", "ListProjectNonHumanIdentitySessions", "RevokeProjectNonHumanIdentitySessions",
		"SetProjectNonHumanIdentityRole", "SetProjectNonHumanIdentityAllowedNetworks", "SuspendProjectNonHumanIdentities",
	} {
		if !strings.Contains(script, "'"+method+"'") {
			t.Errorf("the script never calls %s", method)
		}
	}
}

// The page manages a project's resource servers through the console's
// calls and knows the limit the server holds a project to.
func TestConsoleScriptSpeaksTheResourceServers(t *testing.T) {
	script := servedConsole(t).script
	for _, method := range []string{
		"ListProjectResourceServers", "RegisterProjectResourceServer",
		"RotateProjectResourceServerSecret", "DeleteProjectResourceServer",
	} {
		if !strings.Contains(script, "'"+method+"'") {
			t.Errorf("the script never calls %s", method)
		}
	}
	if want := "RESOURCE_SERVER_LIMIT = " + strconv.Itoa(grant.ServicesMost) + ";"; !strings.Contains(script, want) {
		t.Errorf("the script does not hold the limit %q", want)
	}
}

// A private key never leaves the page: it is refused where it is pasted, and
// the page says to paste the public half only.
func TestConsoleScriptRefusesAPrivateKey(t *testing.T) {
	script := servedConsole(t).script
	for _, want := range []string{"PRIVATE KEY", "paste only the public half"} {
		if !strings.Contains(script, want) {
			t.Errorf("the script does not say %q", want)
		}
	}
}

// The delivery page names the secret the way the server does and calls both
// of the console's secret RPCs, so a renamed secret or an unused RPC cannot
// leave a token box that sets nothing.
func TestConsoleScriptSpeaksTheProjectSecrets(t *testing.T) {
	script := servedConsole(t).script
	for _, want := range []string{
		"WHATSAPP_TOKEN = '" + service.ProjectSecretWhatsAppAccessToken + "'",
		"SMTP_PASSWORD = '" + service.ProjectSecretSMTPPassword + "'",
		"SMTP_PORTS = Object.freeze([587, 465, 25, 2525])",
		"'SetProjectSecret'",
		"'ListProjectSecrets'",
		"type: 'password'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the script does not say %q", want)
		}
	}
}

// The Webhooks & SCIM page calls every console RPC of a project's
// subscriptions and SCIM token, offers every event type the server delivers,
// and reads the server's own limit and SCIM path, so none of them can drift
// from what the page says.
func TestConsoleScriptSpeaksTheProjectRegistrations(t *testing.T) {
	script := servedConsole(t).script
	want := []string{
		"'CreateProjectWebhookSubscription'",
		"'ListProjectWebhookSubscriptions'",
		"'DeleteProjectWebhookSubscription'",
		"'RotateProjectWebhookSubscriptionSecret'",
		"'RotateProjectSCIMToken'",
		"'RevokeProjectSCIMToken'",
		"'GetProjectSCIMToken'",
		"WEBHOOK_LIMIT = 16;", // As many as internal/event keeps for a project.
		"SCIM_BASE_PATH = '" + scim.DefaultBasePath + "'",
		"SCIM_BASE_PATH + '/projects/'",
	}
	for _, eventType := range []events.EventType{
		events.EventUserCreated, events.EventUserUpdated, events.EventUserDeactivated, events.EventUserDeleted, events.EventUserMerged,
	} {
		want = append(want, "value: '"+string(eventType)+"'")
	}
	for _, w := range want {
		if !strings.Contains(script, w) {
			t.Errorf("the script does not say %q", w)
		}
	}
}

// The page tells some refusals apart from others of the same code by a phrase of the server's own sentence, which
// must stay in it.
func TestConsoleScriptRecognisesTheRefusalsBySentence(t *testing.T) {
	script := servedConsole(t).script
	for mark, sentences := range map[string][]string{
		"EMAIL_VERIFICATION_MARK": {older.SayVerifyFirst, service.ErrEmailVerificationRequired.Error()},
		"HUMAN_CHECK_MARK":        {proof.SayNotAssured},
		"ACTION_OFF_MARK": {
			connect.SayOwnersMayNotServices, event.SayOwnersMayNot, nonhuman.SayOwnersMayNot,
		},
		"OWNERS_MARK": {
			connect.SayOwnersMayNotDo, connect.SayOwnersMayNotDirectories, connect.SayOwnersMayNotChange,
			account.SayOwnersMayNot,
		},
		"NO_MAIL_MARK":          {message.SayNoMail},
		"NO_RESET_MARK":         {account.SayNoResetLinks},
		"NO_RESET_ADDRESS_MARK": {account.SayNoResetAddress},
		"MANAGED_ACCOUNT_MARK":  {account.SayOfCompany},
		"OIDC_DISABLED_MARK":    {apps.SayAppProviderOff},
		"WEBHOOKS_OFF_MARK":     {event.SayNotDelivered},
		"SCIM_OFF_MARK":         {directory.SayNotServed},
	} {
		found := regexp.MustCompile(`const ` + mark + ` = '([^']+)'`).FindStringSubmatch(script)
		if found == nil {
			t.Fatalf("the script has no %s", mark)
		}
		for _, sentence := range sentences {
			if !strings.Contains(strings.ToLower(sentence), found[1]) {
				t.Errorf("%s %q is not in the server's %q", mark, found[1], sentence)
			}
		}
	}
}

// Where a refusal comes with a message, the page knows it by the message's type, and it says every way of proving who
// somebody is that a step may ask for.
func TestConsoleScriptRecognisesTheRefusalsByDetail(t *testing.T) {
	script := servedConsole(t).script
	for name, message := range map[string]proto.Message{
		"DETAIL_MORE_PROOF":      &identitypb.MoreProofNeededDetails{},
		"DETAIL_HOLD":            &identitypb.RecoveryHoldDetails{},
		"DETAIL_PASSWORD_CHANGE": &identitypb.PasswordChangeRequiredDetails{},
		"DETAIL_DATE_OF_BIRTH":   &identitypb.DOBRequiredDetails{},
	} {
		want := "const " + name + " = '" + string(message.ProtoReflect().Descriptor().FullName()) + "';"
		if !strings.Contains(script, want) {
			t.Errorf("the script has no %s", want)
		}
	}
	for number, way := range identitypb.Way_name {
		if number != int32(identitypb.Way_WAY_UNSPECIFIED) && !strings.Contains(script, "    "+way+": ") {
			t.Errorf("the script says nothing for %s", way)
		}
	}
}

// The text message and bot protection pages name each secret and each setting
// the way the server does, so a renamed one cannot leave a box that sets
// nothing or a form the server refuses.
func TestConsoleScriptSpeaksTheSMSAndCaptchaSettings(t *testing.T) {
	script := servedConsole(t).script
	for _, secret := range []string{
		service.ProjectSecretSMSTwilioAuthToken,
		service.ProjectSecretSMSSNSSecretAccessKey,
		service.ProjectSecretSMSAzureConnectionString,
		service.ProjectSecretWebCaptchaSecret,
	} {
		if !strings.Contains(script, "'"+secret+"'") {
			t.Errorf("the script does not name the secret %q", secret)
		}
	}
	for _, key := range []string{
		"account_sid", "access_key_id", "sender_id", "site_key", "score_threshold_percent", "region",
		"password_login", "password_signup", "password_reset", "magic_link", "email_login_code", "passkey_signup", "anonymous",
		"'" + service.PhoneChannelSMS + "'",
		"'" + service.IntegrationSourceHostDefault + "'",
	} {
		if !strings.Contains(script, key) {
			t.Errorf("the script does not say %q", key)
		}
	}
}
