package service

import (
	"strings"
)

// emailDomain returns the domain part of an email. It splits on the LAST '@'
// so it computes exactly the same domain as emailaddr.Canonicalize — a quoted local
// part may itself contain '@' (e.g. "a@b"@example.com), and splitting on the
// first '@' would yield a bogus domain that mis-resolves the tenant LoginPolicy
// and the access allowlist. Returns "" when the address has no '@'.
func emailDomain(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return ""
	}
	return email[at+1:]
}
