package emailaddr

import "strings"

// throwaway are the best known services that give anybody a mailbox for some minutes. The list is short on purpose: it
// keeps out what is used most, and does not try to be complete.
var throwaway = map[string]bool{
	"10minutemail.com":  true,
	"dispostable.com":   true,
	"fakeinbox.com":     true,
	"getnada.com":       true,
	"guerrillamail.com": true,
	"maildrop.cc":       true,
	"mailinator.com":    true,
	"mailnesia.com":     true,
	"mintemail.com":     true,
	"sharklasers.com":   true, // guerrillamail under another name
	"tempmail.org":      true,
	"throwawaymail.com": true,
	"trashmail.com":     true,
	"yopmail.com":       true,
}

// Throwaway says whether a domain, in its canonical form, belongs to a service of throwaway mailboxes. The names under
// such a domain belong to the same service.
func Throwaway(domain string) bool {
	for {
		if throwaway[domain] {
			return true
		}
		_, parent, more := strings.Cut(domain, ".")
		if !more {
			return false
		}
		domain = parent
	}
}
