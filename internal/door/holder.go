package door

import (
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// Held is one way an account has, and whose it is.
//
// Kind is a kind of identity.CredentialUnderTenant: "password", "passkey", "authenticator", "recovery_codes" or
// "identifier". ID names a passkey or an identifier and is empty for the others, of which an account has one. TenantID
// is the company whose way it counts as, and is empty for one that is nobody's to give. Own says it is the person's
// own. Live says it can prove something now: a suspended address is still a way the account has, and proves nothing.
type Held struct {
	Kind     string
	ID       string
	TenantID string
	Own      bool
	Live     bool
}

// The kinds of Held.
const (
	HeldPassword      = "password"
	HeldPasskey       = "passkey"
	HeldAuthenticator = "authenticator"
	HeldRecoveryCodes = "recovery_codes"
	HeldIdentifier    = "identifier"
)

// ownPublicMail is the word of identity.ProjectWays.OwnAddresses under which only an address at a public mail provider
// is a person's own.
const ownPublicMail = "public_mail"

// Ways lists every way an account has, and whose each is: the credentials as they were read, then the identifiers. A
// username is none, as a name proves nothing by itself, and neither is an address that only names a non-human identity.
// Nor is an identifier that was never proved, is only offered or was taken back, nor a phone or an address that is only
// attached.
func Ways(v identity.Visitor) []Held {
	ways := make([]Held, 0, len(v.Credentials)+len(v.Identifiers))
	for _, c := range v.Credentials {
		tenantID := markOf(v, c.Kind, c.ID)
		ways = append(ways, Held{Kind: c.Kind, ID: c.ID, TenantID: tenantID, Own: tenantID == "", Live: true})
	}
	for _, i := range v.Identifiers {
		live := i.State == identity.IdentifierActive
		if i.Kind == identity.KindUsername || i.Use == identity.ForName || (!live && i.State != identity.IdentifierSuspended) {
			continue
		}
		ways = append(ways, Held{
			Kind: HeldIdentifier, ID: i.ID, TenantID: controllerOf(v, i), Own: ownIdentifier(v, i), Live: live,
		})
	}
	return ways
}

// signsIn says whether somebody signs in with an identifier. One for recovery only gets the account back, and one that
// is only a name does nothing at all.
func signsIn(i identity.Identifier) bool {
	return i.Use != identity.ForRecovery && i.Use != identity.ForName
}

// saysWho tells a first step, which says who somebody is, from the rest. An authenticator and recovery codes are a
// second step only.
func (h Held) saysWho() bool {
	return h.Kind != HeldAuthenticator && h.Kind != HeldRecoveryCodes
}

// OwnWays counts the first steps of the person's own: what opens their own space whatever a company does. An
// authenticator and recovery codes are a second step only, and are not counted. A suspended address is, so the account
// is not taken for one without a way while that address is under dispute.
func OwnWays(v identity.Visitor) int {
	count := 0
	for _, way := range Ways(v) {
		if way.Own && way.saysWho() {
			count++
		}
	}
	return count
}

// MarkedWays counts the ways that count as a company's: marked when they were added, or on its domain. An
// authenticator and recovery codes are among them.
func MarkedWays(v identity.Visitor) int {
	count := 0
	for _, way := range Ways(v) {
		if way.TenantID != "" {
			count++
		}
	}
	return count
}

// HeldBy is the one company whose ways open the account, where the person has none of their own. It is that company's
// to open, and what is added to it counts as the company's: else a company that opens an account today could add a way
// that is taken for the person's own tomorrow. It is empty where the person has a way of their own, where the ways are
// of two companies or more, and where there is none.
//
// Only a company with a way that can prove something now counts, as the own space opens by those alone (heldSteps).
// While none can, it is the company that all the ways are of. A way that is neither the person's own nor any company's,
// such as a work address on a domain nobody verified where only public mail is a person's own, opens nothing and is
// passed over.
func HeldBy(v identity.Visitor) string {
	if OwnWays(v) > 0 {
		return ""
	}
	companies := companiesOf(v)
	if len(companies) == 0 {
		companies = companiesOfAll(v)
	}
	if len(companies) != 1 {
		return ""
	}
	return companies[0]
}

// companiesOfAll are the companies that have a first step of the account, whether or not it can prove something now, in
// the order they come.
func companiesOfAll(v identity.Visitor) []string {
	var companies []string
	for _, way := range Ways(v) {
		if way.saysWho() && way.TenantID != "" && !slices.Contains(companies, way.TenantID) {
			companies = append(companies, way.TenantID)
		}
	}
	return companies
}

// controllerOf is the company an identifier belongs to, or empty: the one whose verified domain it is on now, else the
// one it is marked for, as it was added while only that company's ways could open the account.
func controllerOf(v identity.Visitor, i identity.Identifier) string {
	if tenantID := v.ControlledBy[i.ID]; tenantID != "" {
		return tenantID
	}
	return markOf(v, HeldIdentifier, i.ID)
}

// ownIdentifier says whether an address, a number or a provider account is the person's own. A company's own sign-in
// never is, also once the domain it was for is nobody's. Where only public mail is a person's own, one that names
// another domain is not, whether or not a company here has verified it.
func ownIdentifier(v identity.Visitor, i identity.Identifier) bool {
	if i.Kind == identity.KindCompany || controllerOf(v, i) != "" {
		return false
	}
	return i.Domain == "" || ownDomain(v, i.Domain, i.ID)
}

// ownDomain says whether the project counts an address on a domain that no company has as a person's own. id is the
// identifier or the attached login it is. One on a domain that the product keeps to give companies names under never is:
// the mail service that makes the mailboxes there may hand the same address to somebody else.
func ownDomain(v identity.Visitor, domain, id string) bool {
	return !OfProduct(v.Project.MailDomains, domain) && (v.Project.OwnAddresses != ownPublicMail || v.PublicMail[id])
}

// markOf is the company a password, passkey, authenticator, recovery codes or identifier counts as, or empty. The id
// is empty but for a passkey and an identifier.
func markOf(v identity.Visitor, kind, id string) string {
	for _, mark := range v.UnderTenant {
		if mark.Kind == kind && mark.CredentialID == id {
			return mark.TenantID
		}
	}
	return ""
}
