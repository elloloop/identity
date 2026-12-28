package identity

import (
	"slices"
	"strings"
)

// domainNames are the local parts that speak for a domain and not for a person: the mailboxes of RFC 2142, those that
// certificate authorities ask, the names of common systems, and those a help desk or an office reads together. They are
// written as SpeaksForDomain compares them, without dots, dashes and underscores.
var domainNames = []string{
	"abuse", "accounting", "accounts", "admin", "administrator", "all", "billing", "careers", "compliance", "contact",
	"customercare", "customerservice", "donotreply", "enquiries", "everybody", "everyone", "feedback", "finance", "ftp",
	"hello", "help", "helpdesk", "hostmaster", "hr", "info", "inquiries", "invoices", "it", "jobs", "legal",
	"mailerdaemon", "marketing", "news", "noc", "noreply", "office", "orders", "payments", "payroll", "postmaster",
	"press", "privacy", "reception", "root", "sales", "security", "service", "servicedesk", "ssladmin", "sslwebmaster",
	"staff", "support", "sysadmin", "team", "tickets", "usenet", "uucp", "webmaster", "www",
}

// SpeaksForDomain says whether the part of an address before the "@" names a mailbox that speaks for its domain, such
// as support, so that whoever reads it is not known to be one person. A mail system gives a ticket or a tag a part of
// its own after a "+", which is left out, as are dots, dashes, underscores and the case.
func SpeaksForDomain(local string) bool {
	name, _, _ := strings.Cut(strings.ToLower(local), "+")
	return slices.Contains(domainNames, strings.NewReplacer(".", "", "-", "", "_", "").Replace(name))
}
