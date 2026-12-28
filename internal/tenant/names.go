package tenant

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// How long a domain name and one part of it may be, as DNS has it.
const (
	domainMost = 253
	labelMost  = 63
)

// tidyName returns a company's name as it is kept, or says why it is none. A name goes into mails to strangers, where
// a link would be followed, so one that reads as an address or a page is refused.
func (s *Service) tidyName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || !utf8.ValidString(name) {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.TenantNameInvalid, "name must be text and not blank")
	}
	if err := s.d.Names.CheckTyped("name", name, identity.MostTenantName, false); err != nil {
		return "", err
	}
	return name, nil
}

// tidyDomain returns a domain name in the one form it is kept, or says why it is none: in lower case, without its last
// dot, and with other scripts written the way DNS has them.
func tidyDomain(domain string) (string, error) {
	domain = emailaddr.CanonicalizeDomain(domain)
	if !isDomain(domain) {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.DomainInvalid, "domain must be a domain name, such as example.com")
	}
	return domain, nil
}

// isDomain says whether a text is a domain name as DNS keeps it, of at least two parts.
func isDomain(name string) bool {
	if _, err := netip.ParseAddr(name); err == nil || len(name) > domainMost {
		return false
	}
	labels := strings.Split(name, ".")
	return len(labels) > 1 && !slices.ContainsFunc(labels, func(label string) bool { return !isLabel(label) })
}

// isLabel says whether a text is one part of a domain name as DNS keeps it.
func isLabel(text string) bool {
	return text != "" && len(text) <= labelMost && !strings.HasPrefix(text, "-") && !strings.HasSuffix(text, "-") &&
		!strings.ContainsFunc(text, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-'
		})
}

// whyGiven returns why staff do something that nobody may do without a reason. Gate has read it already (Caller.Reason):
// it is trimmed, short and on one line, and a person of the staff cannot leave it out. A program can, and is refused
// here.
func whyGiven(c identity.Caller) (string, error) {
	if c.Reason == "" {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.TenantReasonInvalid, "reason is required")
	}
	return c.Reason, nil
}

// staffChange is the audit line that has every owner and admin of a company told what the product's staff did to it.
// what is one of the words a message has for it. Nothing in it says who of the staff it was.
func staffChange(c identity.Caller, tenantID, target, what string) (identity.AuditEvent, error) {
	details, err := json.Marshal(struct {
		What   string `json:"what"`
		Reason string `json:"reason,omitempty"`
	}{what, c.Reason})
	if err != nil {
		return identity.AuditEvent{}, fmt.Errorf("writing what staff did to a company: %w", err)
	}
	return identity.AuditEvent{
		EventType: "staff_change", TenantID: tenantID, Target: target, Success: true, Details: details,
	}, nil
}
