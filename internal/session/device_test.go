package session

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDeviceName(t *testing.T) {
	t.Parallel()
	const webKit = " AppleWebKit/537.36 (KHTML, like Gecko)"
	cases := map[string]struct{ agent, want string }{
		"nothing": {"", "Unknown device"},
		"Chrome on Windows": {
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64)" + webKit + " Chrome/140.0.0.0 Safari/537.36", "Chrome on Windows",
		},
		"Chrome on macOS": {
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" + webKit + " Chrome/140.0.0.0 Safari/537.36", "Chrome on macOS",
		},
		"Edge, which says Chrome and Safari as well": {
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64)" + webKit + " Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", "Edge on Windows",
		},
		"Firefox on Linux": {
			"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Firefox on Linux",
		},
		"Safari on macOS": {
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15",
			"Safari on macOS",
		},
		"an iPhone, which says Mac OS X as well": {
			"Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1",
			"Safari on iOS",
		},
		"an iPad": {
			"Mozilla/5.0 (iPad; CPU OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1",
			"Safari on iOS",
		},
		"Android, which says Linux as well": {
			"Mozilla/5.0 (Linux; Android 16; Pixel 10)" + webKit + " Chrome/140.0.0.0 Mobile Safari/537.36", "Chrome on Android",
		},
		"an app of a phone":  {"Acme/3.1 (iPhone; iOS 19.0)", "Browser on iOS"},
		"Postman":            {"PostmanRuntime/7.40.0", "Postman on Unknown OS"},
		"curl":               {"curl/8.9.1", "curl on Unknown OS"},
		"in capital letters": {"CURL/8.9.1 (LINUX)", "curl on Linux"},
		"nothing of a text that somebody chose": {
			"Your account is locked, open https://example.com/unlock now", "Browser on Unknown OS",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, deviceName(c.agent))
		})
	}
}

func TestCutUserAgent(t *testing.T) {
	t.Parallel()
	most := strings.Repeat("a", userAgentMost)
	cases := map[string]struct{ agent, want string }{
		"nothing":                         {"", ""},
		"short":                           {"curl/8.9.1", "curl/8.9.1"},
		"exactly the most":                {most, most},
		"one more":                        {most + "a", most},
		"a character that ends at it":     {most[:userAgentMost-3] + "€", most[:userAgentMost-3] + "€"},
		"a character across it":           {most[:userAgentMost-1] + "€", most[:userAgentMost-1]},
		"a character with one byte over":  {most[:userAgentMost-2] + "€", most[:userAgentMost-2]},
		"a character that begins past it": {most + "€", most},
		"bytes that are no text":          {"curl\xff\xfe/8", "curl/8"},
		"half of a character at the end":  {"curl\xe2\x82", "curl"},
		"a zero byte":                     {"curl\x00/8", "curl/8"},
		"no text that would be too long":  {most[:userAgentMost-1] + "\xff\xffb", most[:userAgentMost-1] + "b"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, cutUserAgent(c.agent))
		})
	}
}
