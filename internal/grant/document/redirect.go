package document

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// Lead says where an answer goes.
type Lead int

// Where an answer goes: to a web site, to a program on the computer that the browser runs on, or nowhere it may.
const (
	Nowhere Lead = iota
	Web
	ThisComputer
)

// thisHosts are the names of the computer that the browser itself runs on, as RFC 8252 has them.
var thisHosts = []string{"127.0.0.1", "[::1]", "localhost"}

// LeadOf says where the answer goes that is sent to an address, and Nowhere for one that no answer is sent to.
//
// The text has to be exactly what net/url writes back: a browser that read it in another way would take the answer to
// another place than the one that was judged here.
func LeadOf(address string) Lead {
	if !isWritten(address) || strings.Contains(address, "#") {
		return Nowhere
	}
	at, err := url.Parse(address)
	if err != nil || at.String() != address || at.User != nil || strings.Contains(at.Host, "*") {
		return Nowhere
	}
	switch {
	case at.Scheme == "https" && isHost(hostOf(at)):
		return Web
	case at.Scheme == "http" && slices.Contains(thisHosts, hostOf(at)):
		return ThisComputer
	case ownScheme(at.Scheme):
		return ThisComputer
	}
	return Nowhere
}

// hostOf is the host of an address without its port, in brackets where it is IPv6.
func hostOf(at *url.URL) string { return strings.TrimSuffix(at.Host, ":"+at.Port()) }

// isHost says whether a text is the host of a web site: a name, or a number. net/url lets commas, semicolons, quotes and
// brackets into a name, and a host that holds them could look like two.
func isHost(host string) bool {
	if inside, isIPv6 := strings.CutPrefix(host, "["); isIPv6 {
		_, err := netip.ParseAddr(strings.TrimSuffix(inside, "]"))
		return err == nil
	}
	for _, c := range []byte(host) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
			return false
		}
	}
	return host != ""
}

// takenSchemes are those that a browser or a system gives a meaning to, so that they are no program's own.
var takenSchemes = []string{
	"http", "https", "ws", "wss", "ftp", "sftp", "ssh", "smb", "telnet",
	"javascript", "vbscript", "data", "blob", "about", "view-source", "jar", "resource", "res", "mhtml",
	"file", "filesystem", "shell", "search", "search-ms",
	"chrome", "chrome-extension", "moz-extension", "intent", "android-app",
	"mailto", "tel", "sms",
}

// ownScheme says whether a scheme is a program's own, so that the computer hands the address to that program. One that a
// browser or a system gives a meaning to is nobody's own.
//
// One letter alone is the name of a drive, and what begins with "ms-" opens parts of Windows.
func ownScheme(scheme string) bool {
	if len(scheme) < 2 || len(scheme) > 64 || scheme[0] < 'a' || scheme[0] > 'z' {
		return false
	}
	for _, c := range []byte(scheme) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return !slices.Contains(takenSchemes, scheme) && !strings.HasPrefix(scheme, "ms-")
}

// GoodRedirects refuses a list of addresses that a program names for its answers: none, more than mostRedirects, one twice,
// or one that is Nowhere. The error is ErrRedirects, and names the place in the list and never the address, as that is a
// stranger's text.
//
// host is the program's own where it is known by its address. An https address is then on it or on a name below it: who
// shows a document proves nothing about any other host. An empty one asks nothing.
func GoodRedirects(addresses []string, host string) error {
	switch {
	case len(addresses) == 0:
		return fmt.Errorf("%w: there is none", ErrRedirects)
	case len(addresses) > mostRedirects:
		return fmt.Errorf("%w: there are more than %d", ErrRedirects, mostRedirects)
	}
	for i, address := range addresses {
		switch lead := LeadOf(address); {
		case lead == Nowhere:
			return fmt.Errorf("%w: number %d is no address that an answer can be sent to", ErrRedirects, i+1)
		case slices.Contains(addresses[:i], address):
			return fmt.Errorf("%w: number %d is there twice", ErrRedirects, i+1)
		case lead == Web && host != "" && !isOn(address, host):
			return fmt.Errorf("%w: number %d is on another host than the program", ErrRedirects, i+1)
		}
	}
	return nil
}

// isOn says whether an https address is on a program's host.
func isOn(address, host string) bool {
	at, err := url.Parse(address)
	return err == nil && onHost(hostOf(at), host)
}

// Matches says whether the address a request names is one of those the program named before.
//
// It is compared byte for byte. Only the port of http on 127.0.0.1, [::1] and localhost may be another one, as a program
// takes whichever is free. None of the three stands for another.
func Matches(named []string, asked string) bool {
	if asked == "" {
		return false
	}
	return slices.Contains(named, asked) || (portIsFree(asked) && slices.ContainsFunc(named, func(one string) bool {
		return portIsFree(one) && withoutPort(one) == withoutPort(asked)
	}))
}

// portIsFree says whether an address is one of http on this computer, where the port says nothing.
func portIsFree(address string) bool {
	return strings.HasPrefix(address, "http://") && LeadOf(address) == ThisComputer
}

// withoutPort takes the port from an address on this computer, and changes nothing else in the text. It cuts the text
// and never writes the parsed address, which could come out changed.
func withoutPort(address string) string {
	begin := strings.Index(address, "://")
	if begin < 0 {
		return address
	}
	begin += len("://")
	end := len(address)
	if path := strings.IndexAny(address[begin:], "/?"); path >= 0 {
		end = begin + path
	}
	host := address[begin:end]
	colon := strings.LastIndexByte(host, ':')
	if colon < 0 || strings.HasSuffix(host, "]") {
		return address
	}
	return address[:begin+colon] + address[end:]
}

// WithAnswer returns the address with the answer in its query, after whatever the program itself put there. A program that
// has one of the answer's names in its own query gets the answer's value and no other.
//
// Whoever calls has asked before where the address leads, so one that leads nowhere is a fault.
func WithAnswer(address string, answer url.Values) (string, error) {
	if LeadOf(address) == Nowhere {
		return "", errors.New("an answer was to be sent to an address that leads nowhere")
	}
	place, own, _ := strings.Cut(address, "?")
	query := slices.DeleteFunc(strings.Split(own, "&"), func(part string) bool {
		name, _, _ := strings.Cut(part, "=")
		name, err := url.QueryUnescape(name)
		return part == "" || (err == nil && answer.Has(name))
	})
	if said := answer.Encode(); said != "" {
		query = append(query, said)
	}
	if len(query) == 0 {
		return place, nil
	}
	return place + "?" + strings.Join(query, "&"), nil
}
