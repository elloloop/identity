package document

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLeadOf(t *testing.T) {
	t.Parallel()

	long := "https://example.com/" + strings.Repeat("a", mostAddress-len("https://example.com/"))
	for says, tc := range map[string]struct {
		address string
		lead    Lead
	}{
		"a web site":                       {"https://notes.example.com/oauth/callback", Web},
		"one with no path":                 {"https://example.com", Web},
		"one with a port":                  {"https://example.com:8443/callback", Web},
		"one with a query":                 {"https://example.com/callback?from=notes&a=%20", Web},
		"one with an empty query":          {"https://example.com/callback?", Web},
		"one with a capital in its name":   {"https://Example.com/callback", Web},
		"one with a dash that is no label": {"https://my_notes.example.com/callback", Web},
		"one by its number":                {"https://10.0.0.1/callback", Web},
		"one by its number in IPv6":        {"https://[2001:db8::1]:8443/callback", Web},
		"this computer over https":         {"https://localhost:8443/callback", Web},
		"512 characters":                   {long, Web},
		"IPv4 of this computer":            {"http://127.0.0.1:43210/callback", ThisComputer},
		"the same with no port":            {"http://127.0.0.1/callback", ThisComputer},
		"the same with a port of nothing":  {"http://127.0.0.1:/callback", ThisComputer},
		"IPv6 of this computer":            {"http://[::1]:43210/callback", ThisComputer},
		"the same in IPv6 with no port":    {"http://[::1]/callback", ThisComputer},
		"localhost":                        {"http://localhost:43210/callback", ThisComputer},
		"localhost with no path":           {"http://localhost", ThisComputer},
		"a scheme of its own":              {"com.example.notes:/callback", ThisComputer},
		"one with a host":                  {"notes://oauth/callback", ThisComputer},
		"one with no slash":                {"com.example.notes:callback", ThisComputer},
		"one with three slashes":           {"com.example.notes:///callback", ThisComputer},

		"nothing":                              {"", Nowhere},
		"a path alone":                         {"/callback", Nowhere},
		"a host alone":                         {"example.com/callback", Nowhere},
		"a host and a path":                    {"//example.com/callback", Nowhere},
		"http to a name":                       {"http://example.com/callback", Nowhere},
		"http to another number":               {"http://127.0.0.2/callback", Nowhere},
		"http to a number inside":              {"http://10.0.0.1/callback", Nowhere},
		"http to all of this computer":         {"http://0.0.0.0/callback", Nowhere},
		"http to a short number":               {"http://127.1/callback", Nowhere},
		"http to one whole number":             {"http://2130706433/callback", Nowhere},
		"http to a long way to write ::1":      {"http://[0:0:0:0:0:0:0:1]/callback", Nowhere},
		"http to IPv4 in IPv6":                 {"http://[::ffff:127.0.0.1]/callback", Nowhere},
		"http to IPv4 in brackets":             {"http://[127.0.0.1]/callback", Nowhere},
		"localhost with a dot after it":        {"http://localhost./callback", Nowhere},
		"a name that begins with localhost":    {"http://localhost.example.com/callback", Nowhere},
		"a name that begins with the number":   {"http://127.0.0.1.example.com/callback", Nowhere},
		"localhost in capitals":                {"http://LOCALHOST/callback", Nowhere},
		"http with no host":                    {"http:///callback", Nowhere},
		"a user before the host":               {"https://alice@example.com/callback", Nowhere},
		"a user that looks like the host":      {"https://example.com@beta.example/callback", Nowhere},
		"a user before this computer":          {"http://alice@127.0.0.1/callback", Nowhere},
		"this computer as the user":            {"http://127.0.0.1@beta.example/callback", Nowhere},
		"this computer as user and word":       {"http://127.0.0.1:80@beta.example/callback", Nowhere},
		"a user in a scheme of its own":        {"notes://alice@oauth/callback", Nowhere},
		"a fragment":                           {"https://example.com/callback#a", Nowhere},
		"an empty fragment":                    {"https://example.com/callback#", Nowhere},
		"a fragment in a scheme of its own":    {"com.example.notes:/callback#a", Nowhere},
		"a wildcard":                           {"https://*.example.com/callback", Nowhere},
		"a wildcard in a scheme of its own":    {"notes://*/callback", Nowhere},
		"a new line inside":                    {"https://example.com/call\nback", Nowhere},
		"a tab inside":                         {"https://exam\tple.com/callback", Nowhere},
		"a space inside":                       {"https://example.com/call back", Nowhere},
		"a space before":                       {" https://example.com/callback", Nowhere},
		"a backslash":                          {`https://example.com\@beta.example/callback`, Nowhere},
		"a backslash in the query":             {`https://example.com/callback?a=\`, Nowhere},
		"markup in the query":                  {`https://example.com/callback?a="><script>`, Nowhere},
		"a letter outside ASCII":               {"https://b\u00fccher.example/callback", Nowhere},
		"an escaped one":                       {"https://b%C3%BCcher.example/callback", Nowhere},
		"a host with a semicolon":              {"https://example.com;.beta.example/callback", Nowhere},
		"a host with a comma":                  {"https://example.com,beta.example/callback", Nowhere},
		"https with no host":                   {"https:///callback", Nowhere},
		"https with a port alone":              {"https://:8443/callback", Nowhere},
		"https with no slashes":                {"https:example.com/callback", Nowhere},
		"https in capitals":                    {"HTTPS://example.com/callback", Nowhere},
		"a scheme of its own in capitals":      {"com.Example.notes:/callback", Nowhere},
		"javascript":                           {"javascript:alert(1)", Nowhere},
		"javascript that looks like a comment": {"javascript://example.com/%0aalert(1)", Nowhere},
		"javascript in capitals":               {"JavaScript:alert(1)", Nowhere},
		"data":                                 {"data:text/html,hello", Nowhere},
		"a file":                               {"file:///etc/hosts", Nowhere},
		"a drive":                              {"c:/notes", Nowhere},
		"Windows itself":                       {"ms-settings:network", Nowhere},
		"half an escape in the path":           {"https://example.com/%2", Nowhere},
		"513 characters":                       {long + "a", Nowhere},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.lead, LeadOf(tc.address))
		})
	}
}

func FuzzLeadOf(f *testing.F) {
	for _, seed := range []string{
		"https://example.com/callback", "http://127.0.0.1:1/callback", "http://[::1]/", "com.example.notes:/callback",
		"javascript:alert(1)", "java\nscript:alert(1)", "JAVASCRIPT:alert(1)", "\x01javascript:alert(1)", "data:text/html,a",
		"view-source:javascript:alert(1)", "https://example.com@beta.example", `https:\\example.com`, "ms-settings:", "vbscript:a",
	} {
		f.Add(seed)
	}
	runs := []string{"javascript", "vbscript", "data", "file", "blob", "filesystem", "about", "view-source", "jar"}
	f.Fuzz(func(t *testing.T, address string) {
		lead := LeadOf(address)
		if lead == Nowhere {
			return
		}
		require.LessOrEqual(t, len(address), mostAddress)
		// A browser leaves out blanks before an address and line ends inside it, and knows no capitals in a scheme.
		read := strings.ToLower(strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(strings.TrimLeft(address, " \x00\x01\x1f")))
		scheme, _, _ := strings.Cut(read, ":")
		require.NotContains(t, runs, scheme)
		switch scheme {
		case "https":
			require.Equal(t, Web, lead)
		case "http":
			at, err := url.Parse(address)
			require.NoError(t, err)
			require.Contains(t, []string{"127.0.0.1", "::1", "localhost"}, at.Hostname())
			require.Equal(t, ThisComputer, lead)
		default:
			require.Equal(t, ThisComputer, lead)
		}
		require.NotContains(t, address, "#")
		require.NotContains(t, address, `\`)
	})
}

func TestOwnScheme(t *testing.T) {
	t.Parallel()

	for _, scheme := range []string{
		"com.example.notes", "notes", "example-notes", "example+notes", "notes2", "ab", "msnotes", "web+notes", "datanotes",
		strings.Repeat("a", 64),
	} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			assert.True(t, ownScheme(scheme))
		})
	}

	for _, scheme := range []string{
		"http", "https", "javascript", "data", "file", "filesystem", "blob", "about", "vbscript", "ws", "wss", "ftp", "mailto",
		"tel", "sms", "intent", "android-app", "view-source", "chrome", "chrome-extension", "moz-extension", "resource", "jar",
		"sftp", "ssh", "smb", "telnet", "res", "mhtml", "shell", "search", "search-ms",
		"ms-settings", "ms-word", "ms-",
		"", "c", "Notes", "com.Example.notes", "2notes", "-notes", ".notes", "+notes", "my_notes", "my notes", "notes:",
		"n\u00f6tes", strings.Repeat("a", 65),
	} {
		t.Run("not "+scheme, func(t *testing.T) {
			t.Parallel()
			assert.False(t, ownScheme(scheme))
		})
	}
}

// documentReturns are so many good addresses, each another one.
func documentReturns(count int) []string {
	addresses := make([]string, 0, count)
	for i := range count {
		addresses = append(addresses, "https://example.com/callback/"+strconv.Itoa(i))
	}
	return addresses
}

func TestGoodRedirects(t *testing.T) {
	t.Parallel()

	for says, tc := range map[string]struct {
		addresses []string
		host      string
		wrong     string
	}{
		"three kinds at once": {
			addresses: []string{"https://example.com/callback", "http://127.0.0.1/callback", "com.example.notes:/callback"},
			host:      "example.com",
		},
		"the same with no host to ask": {
			addresses: []string{"https://example.com/callback", "http://127.0.0.1/callback", "com.example.notes:/callback"},
		},
		"this computer by its three names": {
			addresses: []string{"http://127.0.0.1/callback", "http://[::1]/callback", "http://localhost/callback"},
			host:      "example.com",
		},
		"twenty":                       {addresses: documentReturns(20), host: "example.com"},
		"below the program's host":     {addresses: []string{"https://app.example.com/callback"}, host: "example.com"},
		"another port on that host":    {addresses: []string{"https://example.com:8443/callback"}, host: "example.com"},
		"elsewhere, no host to ask":    {addresses: []string{"https://beta.example/callback"}},
		"none":                         {wrong: "there is none"},
		"twenty-one":                   {addresses: documentReturns(21), wrong: "there are more than 20"},
		"one twice":                    {addresses: append(documentReturns(2), documentReturns(1)...), wrong: "number 3 is there twice"},
		"elsewhere":                    {addresses: []string{"https://example.com/callback", "https://beta.example/callback"}, host: "example.com", wrong: "number 2 is on another host than the program"},
		"above the program's host":     {addresses: []string{"https://example.com/callback"}, host: "notes.example.com", wrong: "number 1 is on another host than the program"},
		"a host that ends like it":     {addresses: []string{"https://myexample.com/callback"}, host: "example.com", wrong: "number 1 is on another host than the program"},
		"that host in capitals":        {addresses: []string{"https://Example.com/callback"}, host: "example.com", wrong: "number 1 is on another host than the program"},
		"a number, and a host to ask":  {addresses: []string{"https://10.0.0.1/callback"}, host: "example.com", wrong: "number 1 is on another host than the program"},
		"one that leads nowhere":       {addresses: []string{"https://example.com/callback", "javascript:alert(1)"}, wrong: "number 2 is no address that an answer can be sent to"},
		"one that is empty":            {addresses: []string{""}, wrong: "number 1 is no address that an answer can be sent to"},
		"one with a fragment, by host": {addresses: []string{"https://example.com/callback#a"}, host: "example.com", wrong: "number 1 is no address that an answer can be sent to"},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			err := GoodRedirects(tc.addresses, tc.host)
			if tc.wrong == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrRedirects)
			assert.Equal(t, ErrRedirects.Error()+": "+tc.wrong, err.Error(), "the error has nothing of the address")
		})
	}
}

func TestMatches(t *testing.T) {
	t.Parallel()

	named := []string{
		"https://example.com/callback", "https://example.com:8443/callback", "https://example.com/back?from=notes",
		"http://127.0.0.1/callback", "http://localhost:1234/callback?from=notes", "com.example.notes:/callback",
	}
	inIPv6 := []string{"http://[::1]:1234/callback"}
	for says, tc := range map[string]struct {
		named   []string
		asked   string
		matches bool
	}{
		"nothing asked":                      {named, "", false},
		"another port on 127.0.0.1":          {named, "http://127.0.0.1:43210/callback", true},
		"another port on localhost":          {named, "http://localhost:43210/callback?from=notes", true},
		"no port on localhost":               {named, "http://localhost/callback?from=notes", true},
		"another port on [::1]":              {inIPv6, "http://[::1]:43210/callback", true},
		"no port on [::1]":                   {inIPv6, "http://[::1]/callback", true},
		"localhost for 127.0.0.1":            {named, "http://localhost:43210/callback", false},
		"[::1] for 127.0.0.1":                {named, "http://[::1]/callback", false},
		"127.0.0.1 for [::1]":                {inIPv6, "http://127.0.0.1:1234/callback", false},
		"another path on 127.0.0.1":          {named, "http://127.0.0.1:43210/other", false},
		"another query on localhost":         {named, "http://localhost:43210/callback?from=other", false},
		"a query more on 127.0.0.1":          {named, "http://127.0.0.1:43210/callback?a=1", false},
		"https on 127.0.0.1":                 {named, "https://127.0.0.1/callback", false},
		"a user on 127.0.0.1":                {named, "http://alice@127.0.0.1/callback", false},
		"a host behind the port":             {named, "http://127.0.0.1:80@beta.example/callback", false},
		"a fragment on 127.0.0.1":            {named, "http://127.0.0.1:43210/callback#a", false},
		"another path":                       {named, "https://example.com/other", false},
		"a path further down":                {named, "https://example.com/callback/more", false},
		"a slash more":                       {named, "https://example.com/callback/", false},
		"another query":                      {named, "https://example.com/back?from=other", false},
		"no query where there is one":        {named, "https://example.com/back", false},
		"another port on https":              {named, "https://example.com:43210/callback", false},
		"the port that https has":            {named, "https://example.com:443/callback", false},
		"another host":                       {named, "https://beta.example/callback", false},
		"a capital":                          {named, "https://example.com/Callback", false},
		"http for https":                     {named, "http://example.com/callback", false},
		"a scheme of its own, a path more":   {named, "com.example.notes:/callback/more", false},
		"a scheme of its own, a port":        {[]string{"notes://oauth/callback"}, "notes://oauth:43210/callback", false},
		"the program named none":             {nil, "https://example.com/callback", false},
		"nothing asked, and none was named":  {nil, "", false},
		"nothing asked, and nothing is good": {[]string{""}, "", false},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.matches, Matches(tc.named, tc.asked))
		})
	}

	t.Run("each one that was named", func(t *testing.T) {
		t.Parallel()
		for _, one := range slices.Concat(named, inIPv6) {
			assert.True(t, Matches(slices.Concat(named, inIPv6), one), one)
		}
	})
}

func TestWithoutPort(t *testing.T) {
	t.Parallel()

	for says, tc := range map[string]struct{ address, without string }{
		"with a port":                    {"http://127.0.0.1:43210/callback", "http://127.0.0.1/callback"},
		"without one":                    {"http://127.0.0.1/callback", "http://127.0.0.1/callback"},
		"with an empty one":              {"http://127.0.0.1:/callback", "http://127.0.0.1/callback"},
		"with a port and no path":        {"http://localhost:43210", "http://localhost"},
		"with a port and a query":        {"http://localhost:43210?a=1:2", "http://localhost?a=1:2"},
		"[::1] with a port":              {"http://[::1]:43210/callback", "http://[::1]/callback"},
		"[::1] without one":              {"http://[::1]/callback", "http://[::1]/callback"},
		"a path with a colon":            {"http://127.0.0.1/call:80/back", "http://127.0.0.1/call:80/back"},
		"a path with a colon and a port": {"http://127.0.0.1:43210/call:80/back", "http://127.0.0.1/call:80/back"},
		"what net/url writes otherwise":  {"http://127.0.0.1:43210/%7ea?b=c d", "http://127.0.0.1/%7ea?b=c d"},
		"no host":                        {"com.example.notes:/callback", "com.example.notes:/callback"},
		"nothing":                        {"", ""},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.without, withoutPort(tc.address))
		})
	}
}

func TestWithAnswer(t *testing.T) {
	t.Parallel()

	answer := url.Values{"code": {"c1"}, "state": {"s1"}}
	for says, tc := range map[string]struct {
		address string
		answer  url.Values
		sent    string
	}{
		"no query":                  {"https://example.com/callback", answer, "https://example.com/callback?code=c1&state=s1"},
		"no path":                   {"https://example.com", answer, "https://example.com?code=c1&state=s1"},
		"an empty query":            {"https://example.com/callback?", answer, "https://example.com/callback?code=c1&state=s1"},
		"a query of its own":        {"https://example.com/callback?z=1&a=%7e", answer, "https://example.com/callback?z=1&a=%7e&code=c1&state=s1"},
		"state of its own":          {"https://example.com/callback?state=mine&a=1", answer, "https://example.com/callback?a=1&code=c1&state=s1"},
		"state of its own, twice":   {"https://example.com/callback?state=1&a=1&state=2", answer, "https://example.com/callback?a=1&code=c1&state=s1"},
		"state of its own, escaped": {"https://example.com/callback?st%61te=mine", answer, "https://example.com/callback?code=c1&state=s1"},
		"state with no value":       {"https://example.com/callback?state", answer, "https://example.com/callback?code=c1&state=s1"},
		"a name that begins so":     {"https://example.com/callback?state2=mine", answer, "https://example.com/callback?state2=mine&code=c1&state=s1"},
		"a value with an ampersand": {"https://example.com/callback", url.Values{"state": {"a&code=other"}}, "https://example.com/callback?state=a%26code%3Dother"},
		"a value with a new line":   {"https://example.com/callback", url.Values{"state": {"a\r\nLocation: b"}}, "https://example.com/callback?state=a%0D%0ALocation%3A+b"},
		"a value with a hash":       {"https://example.com/callback", url.Values{"state": {"a#b"}}, "https://example.com/callback?state=a%23b"},
		"this computer":             {"http://127.0.0.1:43210/callback", answer, "http://127.0.0.1:43210/callback?code=c1&state=s1"},
		"a scheme with no host":     {"com.example.notes:/callback", answer, "com.example.notes:/callback?code=c1&state=s1"},
		"a scheme with no slash":    {"com.example.notes:callback", answer, "com.example.notes:callback?code=c1&state=s1"},
		"nothing to answer":         {"https://example.com/callback?a=1", nil, "https://example.com/callback?a=1"},
		"nothing at all":            {"https://example.com/callback", nil, "https://example.com/callback"},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			sent, err := WithAnswer(tc.address, tc.answer)
			require.NoError(t, err)
			assert.Equal(t, tc.sent, sent)
		})
	}

	for _, address := range []string{"", "javascript:alert(1)", "https://example.com/callback#a", "http://example.com/callback"} {
		t.Run("nowhere "+address, func(t *testing.T) {
			t.Parallel()
			sent, err := WithAnswer(address, answer)
			require.Error(t, err)
			assert.Empty(t, sent)
			if address != "" {
				assert.NotContains(t, err.Error(), address)
			}
		})
	}
}
