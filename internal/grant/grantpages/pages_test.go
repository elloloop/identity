package grantpages

import (
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant"
)

// pageFrame writes a page as plainly as can be, and remembers what it was given.
type pageFrame struct {
	title  string
	script template.JS
	asked  *http.Request
}

func (f *pageFrame) Scripted(w http.ResponseWriter, r *http.Request, title string, script template.JS) {
	f.title, f.script, f.asked = title, script, r
	_, _ = io.WriteString(w, title+"\n"+string(script))
}

// pageServed answers a GET by the mux that the pages are on, and returns what the frame was given and what was served.
func pageServed(t *testing.T, address string) (*pageFrame, string) {
	t.Helper()
	frame := &pageFrame{}
	mux := http.NewServeMux()
	New(frame).Mount(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, address, nil))
	require.NotNil(t, frame.asked, "the frame writes the page")
	return frame, w.Body.String()
}

// pageOrder checks that some texts stand in another one, each after the one before it.
func pageOrder(t *testing.T, text string, parts ...string) {
	t.Helper()
	from := 0
	for _, part := range parts {
		require.NotEmpty(t, part)
		at := strings.Index(text[from:], part)
		require.GreaterOrEqual(t, at, 0, "it is not there, or not in its order: %.60q", part)
		from += at + len(part)
	}
}

func TestAsk(t *testing.T) {
	t.Parallel()
	const id = "request-of-a-program"
	frame, served := pageServed(t, grant.AskPage+"?"+url.Values{"request_id": {id}, "name": {"Notes Helper"}}.Encode())
	assert.Equal(t, "Let a program act for you", frame.title)
	pageOrder(t, served, wordsScript, askingScript, beginRequest)
	assert.NotContains(t, served, beginCode)
	assert.NotContains(t, served, id, "the page reads it out of its own address")
	assert.NotContains(t, served, "Notes Helper")
	assert.Equal(t, id, frame.asked.URL.Query().Get("request_id"), "the frame is handed the request as it came")
}

func TestTypeCode(t *testing.T) {
	t.Parallel()
	frame, served := pageServed(t, grant.CodePage+"?"+url.Values{"code": {"BCDF-GHJK"}, "user_code": {"LMNP-QRST"}}.Encode())
	assert.Equal(t, "Type the code", frame.title)
	pageOrder(t, served, wordsScript, askingScript, beginCode)
	assert.NotContains(t, served, beginRequest)
	assert.NotContains(t, served, "BCDF")
	assert.NotContains(t, served, "LMNP")
}

func TestScript(t *testing.T) {
	t.Parallel()
	for name, begin := range map[string]string{"by a request": beginRequest, "by a code": beginCode} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, file := range []string{wordsScript, askingScript, begin} {
				assert.NotEmpty(t, strings.TrimSpace(file))
			}
			assert.Equal(t, wordsScript+"\n"+askingScript+"\n"+begin+"\n", string(script(begin)))
		})
	}
}

// pageLeaves finds what could bring a text into the page as something that runs, end the script it stands in, or fetch
// something from elsewhere.
var pageLeaves = regexp.MustCompile(`(?i)</script|<!--|innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\b|new\s+Function|https?://|["'` + "`" + `]//[a-z0-9]`)

func TestTheProgramsPagesStayInTheirPage(t *testing.T) {
	t.Parallel()
	for name, file := range map[string]string{
		"words.js": wordsScript, "asking.js": askingScript, "begin_request.js": beginRequest, "begin_code.js": beginCode,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, pageLeaves.FindAllString(file, -1))
		})
	}
	for _, leaves := range []string{
		"</SCRIPT>", "<!-- ", "a.innerHTML = b", "a.outerHTML", "insertAdjacentHTML(", "document.write(", "eval(", "new Function(", "https://example.com", "'//example.com",
	} {
		assert.Regexp(t, pageLeaves, leaves, "the rule itself finds it")
	}
}
