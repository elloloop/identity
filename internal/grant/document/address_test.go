package document

import (
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadAddress(t *testing.T) {
	t.Parallel()

	long := "https://example.com/" + strings.Repeat("a", mostAddress-len("https://example.com/"))
	for says, tc := range map[string]struct{ sent, host string }{
		"a good one":                       {"https://notes.example.com/client.json", "notes.example.com"},
		"a deeper one":                     {"https://example.com/oauth/client-metadata.json", "example.com"},
		"one with a port":                  {"https://example.com:8443/client.json", "example.com"},
		"one with a slash at its end":      {"https://example.com/notes/", "example.com"},
		"one with an escaped letter":       {"https://example.com/caf%C3%A9", "example.com"},
		"one that keeps a needless escape": {"https://example.com/%7Enotes", "example.com"},
		"a host in another script":         {"https://xn--bcher-kva.example/client", "xn--bcher-kva.example"},
		"a dot that begins a name":         {"https://example.com/.well-known/client", "example.com"},
		"three dots":                       {"https://example.com/.../client", "example.com"},
		"512 characters":                   {long, "example.com"},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			at, err := ReadAddress(tc.sent)
			require.NoError(t, err)
			assert.Equal(t, Address{URL: tc.sent, Host: tc.host}, at)
		})
	}

	for says, sent := range map[string]string{
		"nothing":                            "",
		"http":                               "http://example.com/client.json",
		"https in capitals":                  "HTTPS://example.com/client.json",
		"no scheme":                          "example.com/client.json",
		"no host":                            "https:///client.json",
		"no slashes":                         "https:example.com/client.json",
		"a user":                             "https://alice@example.com/client.json",
		"a user with nothing in it":          "https://@example.com/client.json",
		"a user and a word":                  "https://alice:word@example.com/client.json",
		"a query":                            "https://example.com/client.json?a=1",
		"an empty query":                     "https://example.com/client.json?",
		"a fragment":                         "https://example.com/client.json#a",
		"an empty fragment":                  "https://example.com/client.json#",
		"no path":                            "https://example.com",
		"a slash alone":                      "https://example.com/",
		"an escaped slash alone":             "https://example.com%2f",
		"a dot segment":                      "https://example.com/a/./client.json",
		"two dots":                           "https://example.com/a/../client.json",
		"two dots at the end":                "https://example.com/a/..",
		"an escaped dot":                     "https://example.com/a/%2e/client.json",
		"two escaped dots":                   "https://example.com/a/%2e%2e/client.json",
		"two escaped dots, in capitals":      "https://example.com/a/%2E%2E/client.json",
		"one dot escaped and one not":        "https://example.com/a/.%2e/client.json",
		"two dots between escaped slashes":   "https://example.com/a%2f..%2fclient.json",
		"a capital in the host":              "https://Example.com/client.json",
		"a letter outside ASCII in the host": "https://b\u00fccher.example/client.json",
		"one in the path":                    "https://example.com/caf\u00e9",
		"an escaped one in the host":         "https://b%C3%BCcher.example/client.json",
		"a backslash":                        `https://example.com/a\client.json`,
		"a backslash for a slash":            `https://example.com\client.json`,
		"a space":                            "https://example.com/a client.json",
		"a space before":                     " https://example.com/client.json",
		"a new line":                         "https://example.com/client.json\n",
		"a nought":                           "https://example.com/client.json\x00",
		"markup":                             "https://example.com/<b>",
		"half an escape":                     "https://example.com/%2",
		"the port that https has":            "https://example.com:443/client.json",
		"that port with a nought before":     "https://example.com:0443/client.json",
		"a port with nothing in it":          "https://example.com:/client.json",
		"port nought":                        "https://example.com:0/client.json",
		"a port there is not":                "https://example.com:65536/client.json",
		"a port that is a word":              "https://example.com:https/client.json",
		"a dot at the end of the host":       "https://example.com./client.json",
		"an address inside, by number":       "https://10.0.0.1/client.json",
		"the machine itself, by number":      "https://127.0.0.1/client.json",
		"the same in IPv6":                   "https://[::1]/client.json",
		"an address anywhere, by number":     "https://8.8.8.8/client.json",
		"a name inside a network":            "https://notes.internal/client.json",
		"the machine itself, by name":        "https://localhost/client.json",
		"513 characters":                     long + "a",
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			at, err := ReadAddress(sent)
			assert.Equal(t, ErrAddress, err, "the error has nothing of what was sent")
			assert.Zero(t, at)
		})
	}
}

func FuzzReadAddress(f *testing.F) {
	for _, seed := range []string{
		"https://example.com/client.json", "https://example.com:8443/a/%2e%2e/b", "https://0x7f.1/a", "https://2130706433/a",
		"https://[::ffff:10.0.0.1]/a", "https://alice@example.com/a", "https://example.com/a?#", `https://example.com\a`,
		"https://1.2.3.4.example/a", "https://example.com:/a", "https://xn--a.example/%C3%A9",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, sent string) {
		at, err := ReadAddress(sent)
		if err != nil {
			require.Equal(t, ErrAddress, err)
			require.Zero(t, at)
			return
		}
		require.Equal(t, sent, at.URL)
		require.True(t, IsAddress(sent))
		again, err := url.Parse(sent)
		require.NoError(t, err)
		require.Equal(t, sent, again.String())
		require.Equal(t, at.Host, again.Hostname())
		_, err = netip.ParseAddr(at.Host)
		require.Error(t, err, "a host by number")
		require.Regexp(t, `\.[a-z][a-z0-9-]*$`, at.Host)
	})
}

func TestPublicName(t *testing.T) {
	t.Parallel()

	label := strings.Repeat("a", 63)
	for says, host := range map[string]string{
		"two labels":                      "example.com",
		"five labels":                     "a.b.c.example.com",
		"a dash and a digit":              "my-notes2.example.com",
		"a label that is a number":        "127.example.com",
		"four numbers before the ending":  "127.0.0.1.example",
		"another script":                  "xn--bcher-kva.xn--p1ai",
		"a label of 63":                   label + ".example",
		"253 in all":                      strings.Repeat(label+".", 3) + strings.Repeat("a", 53) + ".example",
		"an ending with local at its end": "notes.nonlocal",
		"local further up":                "local.example.com",
		"localhost further up":            "localhost.example.com",
		"internal further up":             "internal.example.com",
		"test at the beginning":           "notes.testing",
		"arpa inside":                     "home.arpanet",
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.True(t, publicName(host))
		})
	}

	for says, host := range map[string]string{
		"nothing":                       "",
		"a dot":                         ".",
		"a name with no dot":            "notes",
		"localhost":                     "localhost",
		"under localhost":               "notes.localhost",
		"local":                         "notes.local",
		"internal":                      "notes.internal",
		"home.arpa":                     "notes.home.arpa",
		"arpa":                          "1.0.0.127.in-addr.arpa",
		"test":                          "notes.test",
		"invalid":                       "notes.invalid",
		"onion":                         "notes.onion",
		"four numbers":                  "127.0.0.1",
		"two numbers":                   "127.1",
		"three numbers":                 "127.0.1",
		"one whole number":              "2130706433",
		"one in hexadecimal":            "0x7f000001",
		"parts in hexadecimal":          "0x7f.0x0.0x0.0x1",
		"the last part in hexadecimal":  "127.0.0.0x1",
		"parts in octal":                "0177.0.0.01",
		"a hexadecimal with no digits":  "127.0.0.0x",
		"IPv6":                          "::1",
		"IPv6 in brackets":              "[::1]",
		"IPv4 inside IPv6":              "[::ffff:127.0.0.1]",
		"a number, and a dot after it":  "127.0.0.1.",
		"a dot at the end":              "example.com.",
		"a dot at the beginning":        ".example.com",
		"two dots together":             "example..com",
		"a capital":                     "Example.com",
		"a capital in the ending":       "notes.LOCAL",
		"an underscore":                 "my_notes.example.com",
		"a star":                        "*.example.com",
		"a space":                       "my notes.example.com",
		"a letter outside ASCII":        "b\u00fccher.example",
		"a dash at the beginning":       "-notes.example.com",
		"a dash at the end":             "notes-.example.com",
		"a label of 64":                 label + "a.example",
		"254 in all":                    strings.Repeat(label+".", 3) + strings.Repeat("a", 54) + ".example",
		"a port":                        "example.com:8443",
		"a number behind a public name": "example.com.1",
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.False(t, publicName(host))
		})
	}
}

func TestOnHost(t *testing.T) {
	t.Parallel()

	for says, tc := range map[string]struct {
		host string
		on   bool
	}{
		"the same":                         {"notes.example.com", true},
		"one below":                        {"app.notes.example.com", true},
		"two below":                        {"a.app.notes.example.com", true},
		"the name above":                   {"example.com", false},
		"a name beside":                    {"mail.example.com", false},
		"one that ends with the same":      {"mynotes.example.com", false},
		"one that begins with the same":    {"notes.example.com.beta.example", false},
		"a capital, which is another text": {"Notes.example.com", false},
		"nothing":                          {"", false},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.on, onHost(tc.host, "notes.example.com"))
		})
	}
}
