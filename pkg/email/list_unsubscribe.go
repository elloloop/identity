package email

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"unicode"
)

const (
	// MaxListUnsubscribeLen bounds a List-Unsubscribe value: mail servers
	// fold or refuse a header line much longer than this.
	MaxListUnsubscribeLen = 1024

	// maxListUnsubscribeEntries bounds the entries of one value. RFC 2369
	// allows several ways to unsubscribe; more than a couple is a sign of a
	// value written for something else.
	maxListUnsubscribeEntries = 3

	listUnsubscribeSeparator = ","
	mailtoScheme             = "mailto:"
	httpsScheme              = "https"
)

// ValidateListUnsubscribe checks a List-Unsubscribe header value (RFC 2369):
// one or more entries, comma separated, each a <mailto:address> or an
// <https://...> URL in angle brackets. Empty is valid and omits the header.
// The value is written into a header as it is, so a character that could end
// the header line is refused.
func ValidateListUnsubscribe(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > MaxListUnsubscribeLen {
		return fmt.Errorf("must be at most %d bytes", MaxListUnsubscribeLen)
	}
	if strings.ContainsFunc(value, isHeaderControl) {
		return errors.New("must not contain a control character")
	}
	entries := strings.Split(value, listUnsubscribeSeparator)
	if len(entries) > maxListUnsubscribeEntries {
		return fmt.Errorf("must hold at most %d entries", maxListUnsubscribeEntries)
	}
	for _, entry := range entries {
		if err := validateListUnsubscribeEntry(strings.TrimSpace(entry)); err != nil {
			return err
		}
	}
	return nil
}

func validateListUnsubscribeEntry(entry string) error {
	inner, ok := strings.CutPrefix(entry, "<")
	if !ok {
		return fmt.Errorf("entry %q must be in angle brackets", entry)
	}
	inner, ok = strings.CutSuffix(inner, ">")
	if !ok {
		return fmt.Errorf("entry %q must be in angle brackets", entry)
	}
	if strings.ContainsFunc(inner, unicode.IsSpace) || strings.ContainsAny(inner, "<>") {
		return fmt.Errorf("entry %q must not contain spaces or angle brackets", entry)
	}
	if address, isMailto := strings.CutPrefix(inner, mailtoScheme); isMailto {
		address, _, _ = strings.Cut(address, "?")
		if parsed, err := mail.ParseAddress(address); err != nil || parsed.Address != address {
			return fmt.Errorf("entry %q must name a bare email address", entry)
		}
		return nil
	}
	u, err := url.Parse(inner)
	if err != nil || u.Scheme != httpsScheme || u.Host == "" || u.User != nil {
		return fmt.Errorf("entry %q must be a mailto: address or an https URL without userinfo", entry)
	}
	return nil
}
