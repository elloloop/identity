package netguard

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// SMTPPorts are the ports a project-supplied SMTP host may use: the SMTP
// relay, implicit-TLS submission, STARTTLS submission, and the alternative
// submission port some providers offer where 25 is blocked.
var SMTPPorts = []int{25, 465, 587, 2525}

const (
	maxPort        = 65535
	maxHostLen     = 253
	maxLabelLen    = 63
	listSeparators = ", \t\r\n"
)

// nat64PrefixLengths are the prefix lengths RFC 6052 defines for embedding an
// IPv4 address in an IPv6 one.
var nat64PrefixLengths = []int{32, 40, 48, 56, 64, 96}

// splitList splits an operator's list of networks, separated by commas or
// whitespace.
func splitList(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool { return strings.ContainsRune(listSeparators, r) })
}

// ParseNAT64Prefixes parses the operator's list of network-specific NAT64
// prefixes, separated by commas or whitespace. An empty list is valid. Each
// entry must be an IPv6 network written in full, of a length RFC 6052 defines
// (32, 40, 48, 56, 64 or 96).
func ParseNAT64Prefixes(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range splitList(raw) {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("NAT64 prefix %q is not a CIDR such as 2001:db8:64::/96: %w", entry, err)
		}
		if !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
			return nil, fmt.Errorf("NAT64 prefix %q is not an IPv6 network", entry)
		}
		if !slices.Contains(nat64PrefixLengths, prefix.Bits()) {
			return nil, fmt.Errorf("NAT64 prefix %q has length /%d; RFC 6052 allows /32, /40, /48, /56, /64 and /96", entry, prefix.Bits())
		}
		if prefix != prefix.Masked() {
			return nil, fmt.Errorf("NAT64 prefix %q has host bits set; write %s", entry, prefix.Masked())
		}
		out = append(out, prefix)
	}
	return out, nil
}

// ParseCIDRs parses the operator's list of ranges that may be reached despite
// being non-global, separated by commas or whitespace. An empty list is valid
// and allows nothing. Each entry must be a network written in full (no host
// bits set) and narrower than the whole address space: a /0 would switch the
// guard off.
func ParseCIDRs(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range splitList(raw) {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("outbound allow range %q is not a CIDR such as 10.1.0.0/16: %w", entry, err)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, fmt.Errorf("outbound allow range %q is an IPv4-mapped IPv6 range wider than its IPv4 part; write it as an IPv4 CIDR", entry)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = netip.PrefixFrom(prefix.Addr().WithZone(""), prefix.Bits())
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("outbound allow range %q matches every address; list only the networks you need", entry)
		}
		if prefix != prefix.Masked() {
			return nil, fmt.Errorf("outbound allow range %q has host bits set; write %s", entry, prefix.Masked())
		}
		out = append(out, prefix)
	}
	return out, nil
}

// ValidateHTTPSURL checks the shape of a URL a project supplies for a server
// call: absolute, https, a host, no embedded credentials and a well-formed
// port. The error never repeats the URL, which may carry a secret. It does not
// look at the address behind the host; that belongs to the dial, which sees
// what the name resolves to and the operator's allow ranges. field names the
// setting in the error.
func ValidateHTTPSURL(raw, field string) error {
	u, err := url.Parse(raw)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return fmt.Errorf("%s is not a valid URL: %w", field, err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("%s must be an absolute https:// URL", field)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%s has no host", field)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not embed credentials in the URL", field)
	}
	if port := u.Port(); port != "" {
		if err := checkPortNumber(port, field); err != nil {
			return err
		}
	}
	return nil
}

func checkPortNumber(port, field string) error {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > maxPort {
		return fmt.Errorf("%s has an invalid port %q", field, port)
	}
	return nil
}

// ValidateHost checks that host is a bare host name or IP literal, as a
// project supplies for an SMTP server: no scheme, path, port, credentials or
// spaces. field names the setting in the error.
func ValidateHost(host, field string) error {
	if host == "" {
		return fmt.Errorf("%s is required", field)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if strings.ContainsAny(host, "/:@ \t\r\n?#[]") {
		return fmt.Errorf("%s %q must be a bare host name, without a scheme, port, path or credentials", field, host)
	}
	if len(host) > maxHostLen {
		return fmt.Errorf("%s is longer than %d characters", field, maxHostLen)
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !validLabel(label) {
			return fmt.Errorf("%s %q is not a valid host name", field, host)
		}
	}
	return nil
}

// ValidatePort checks that port is one of allowed. field names the setting in
// the error. An empty allowed list accepts any valid port.
func ValidatePort(port int, allowed []int, field string) error {
	if port < 1 || port > maxPort {
		return fmt.Errorf("%s %d is not a valid port", field, port)
	}
	if len(allowed) > 0 && !slices.Contains(allowed, port) {
		return fmt.Errorf("%s %d is not allowed; use one of %s", field, port, joinPorts(allowed))
	}
	return nil
}

func validLabel(label string) bool {
	if label == "" || len(label) > maxLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func joinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}
