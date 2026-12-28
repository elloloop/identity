// Package document reads what a program says of itself: the document at its own address, the keys it signs with, and
// what it sends to register itself.
//
// All of it is a stranger's word. What is proved is one thing: that the host of an address serves that document. So
// everything here is refused that a careful reader would have to guess about, and nothing is put right on the way. An
// address is compared byte for byte and never cleaned up first.
//
// The Fetcher goes only through the client it is given, which refuses addresses inside the host's own network, follows
// no redirect and gives up in time.
package document

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// The most an address and a list of them may be.
const (
	mostAddress   = 512
	mostRedirects = 20
)

// ErrAddress says that a client id is no address a program can be known by. ErrDocument says that what its host served is
// no document of that program. ErrSilent says that the host gave no answer, or an error of its own: what was read last
// may still count.
var (
	ErrAddress  = errors.New("the client id is no address of a program")
	ErrDocument = errors.New("the address serves no document of this program")
	ErrSilent   = errors.New("the host of the program's address does not answer")
)

// Address is a program's own address, as it was sent. Host is its host, without a port.
type Address struct {
	URL  string
	Host string
}

// IsAddress says whether a client id means an address, whether or not it is a good one.
func IsAddress(clientID string) bool { return strings.HasPrefix(clientID, "https://") }

// ReadAddress reads a client id as an address, or answers with ErrAddress.
//
// The text has to be exactly what net/url writes back, so that nothing here and nothing at the host reads it in two ways.
// A host in another script comes as the browser writes it, xn--, and is shown so: two names that look alike are then not
// the same to read.
func ReadAddress(clientID string) (Address, error) {
	if !isWritten(clientID) {
		return Address{}, ErrAddress
	}
	at, err := url.Parse(clientID)
	if err != nil || at.String() != clientID || at.Scheme != "https" {
		return Address{}, ErrAddress
	}
	if at.User != nil || at.RawQuery != "" || at.ForceQuery || at.Fragment != "" {
		return Address{}, ErrAddress
	}
	if at.Path == "" || at.Path == "/" || climbs(at.Path) {
		return Address{}, ErrAddress
	}
	host, port, hasPort := strings.Cut(at.Host, ":")
	if !publicName(host) || (hasPort && !isOtherPort(port)) {
		return Address{}, ErrAddress
	}
	return Address{URL: clientID, Host: host}, nil
}

// isWritten says whether a text is short enough for an address and has only characters that one is written with (RFC
// 3986). A browser takes some of the others for something else, such as a backslash for a slash.
func isWritten(address string) bool {
	if len(address) > mostAddress {
		return false
	}
	for _, c := range []byte(address) {
		if c <= ' ' || c > '~' || strings.ContainsRune("\"<>\\^`{|}", rune(c)) {
			return false
		}
	}
	return true
}

// climbs says whether a path has a segment that means another place than it says. It is asked of the path without its
// percent signs, so %2e is a dot and %2f ends a segment, as some hosts read it.
func climbs(path string) bool {
	return slices.ContainsFunc(strings.Split(path, "/"), func(segment string) bool {
		return segment == "." || segment == ".."
	})
}

// isOtherPort says whether a port is written the one way a number has, and is not the one that https has anyway.
func isOtherPort(port string) bool {
	number, err := strconv.ParseUint(port, 10, 16)
	return err == nil && number != 0 && number != 443 && strconv.FormatUint(number, 10) == port
}

// The endings of names that mean something inside a network or nothing at all. home.arpa is under arpa.
var insideEndings = []string{"local", "localhost", "internal", "arpa", "test", "invalid", "onion"}

// publicName says whether a host is a name that anybody can look up. It is only the first look: the client that fetches
// refuses the numbers a name leads to.
//
// The last label begins with a letter, as every ending there is does. That leaves out every way to write a number: the
// parts of one may be decimal, octal or hexadecimal, and there may be fewer than four of them.
func publicName(host string) bool {
	labels := strings.Split(host, ".")
	ending := labels[len(labels)-1]
	if len(host) > 253 || len(labels) < 2 || slices.Contains(insideEndings, ending) {
		return false
	}
	return !slices.ContainsFunc(labels, func(label string) bool { return !isLabel(label) }) &&
		ending[0] >= 'a' && ending[0] <= 'z'
}

// isLabel says whether one part of a name has 1 to 63 small letters, digits and dashes, and no dash at an end.
func isLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, c := range []byte(label) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// onHost says whether an address is on a program's host or on a name below it.
func onHost(host, of string) bool { return host == of || strings.HasSuffix(host, "."+of) }
