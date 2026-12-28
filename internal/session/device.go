package session

import "strings"

// userAgentMost is how many bytes of a user agent are kept.
const userAgentMost = 512

// deviceName is a device in a few words, from what its app or browser says of itself.
//
// Nothing of the text itself is ever in the answer, as whoever signs in chooses it and others read it in a mail.
func deviceName(agent string) string {
	if agent == "" {
		return "Unknown device"
	}
	agent = strings.ToLower(agent)
	return browserOf(agent) + " on " + systemOf(agent)
}

// browserOf names the browser of a user agent in lower case. Edge says that it is Chrome as well, and Chrome that it is
// Safari, hence the order.
func browserOf(agent string) string {
	says := func(word string) bool { return strings.Contains(agent, word) }
	switch {
	case says("edg/"):
		return "Edge"
	case says("chrome/") && says("safari/"):
		return "Chrome"
	case says("firefox/"):
		return "Firefox"
	case says("safari/") && !says("chrome/"):
		return "Safari"
	case says("postman"):
		return "Postman"
	case says("curl/"):
		return "curl"
	default:
		return "Browser"
	}
}

// systemOf names the system of a user agent in lower case. An iPhone says Mac OS X as well, and Android says Linux,
// hence the order.
func systemOf(agent string) string {
	says := func(word string) bool { return strings.Contains(agent, word) }
	switch {
	case says("iphone"), says("ipad"), says("ipod"):
		return "iOS"
	case says("android"):
		return "Android"
	case says("windows nt"):
		return "Windows"
	case says("mac os x"), says("macintosh"):
		return "macOS"
	case says("linux"):
		return "Linux"
	default:
		return "Unknown OS"
	}
}

// cutUserAgent is a user agent as it is kept: valid UTF-8, and at most userAgentMost bytes. The database refuses half a
// character, and a zero byte.
func cutUserAgent(agent string) string {
	agent = strings.ReplaceAll(strings.ToValidUTF8(agent, ""), "\x00", "")
	if len(agent) <= userAgentMost {
		return agent
	}
	return strings.ToValidUTF8(agent[:userAgentMost], "")
}
