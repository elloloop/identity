package netguard

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	maxPort         = 65535
	allowSeparators = ", \t\r\n"
)

// ParseCIDRs parses the operator's list of ranges that may be reached despite
// being non-global, separated by commas or whitespace. An empty list is valid
// and allows nothing. Each entry must be a network written in full (no host
// bits set) and narrower than the whole address space: a /0 would switch the
// guard off.
func ParseCIDRs(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range strings.FieldsFunc(raw, func(r rune) bool { return strings.ContainsRune(allowSeparators, r) }) {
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
// port. The error never repeats the URL, which may carry a secret. It does not look at the address behind the host; that belongs to the
// dial, which sees what the name resolves to and the operator's allow ranges.
// field names the setting in the error.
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
