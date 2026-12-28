package gate

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// alwaysSaysWhy are the calls of the credential tenant_operator whose contract asks a reason of the credential too. On the
// others that take it only a person has to give one, as whoever holds it keeps its reasons in records of their own.
var alwaysSaysWhy = []string{"AdminRecoverTenantOwnership", "AdminRestoreTenant", "AdminSuspendTenant"}

// The characters inside a word that show nothing and are no mistake: they join and part letters in several scripts.
const (
	zeroWidthNonJoiner = '\u200c'
	zeroWidthJoiner    = '\u200d'
)

// whyDone returns the reason a call gives, as it is kept and told, and refuses one the product's staff left out. What
// staff do to a tenant is told to its owners and admins with the reason, so there is none to leave out.
//
// The answer is empty for a request without such a field, for a call that only reads, and for one that is not among
// those staff make about a tenant: what such a request calls a reason is its handler's. A reason the tenant's own people
// give goes to the same list, so it is held to the same length and to one line. The refusal never repeats what was sent.
func whyDone(a asked, v verdict) (string, error) {
	ofStaff := a.rule.Staff || a.rule.Credential == tenantOperator
	if a.named.Reason == nil || a.rule.Held || !ofStaff {
		return "", nil
	}
	reason := strings.TrimSpace(*a.named.Reason)
	switch {
	case reason == "" && saysWhy(a, v):
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.CallReasonInvalid,
			"reason: say why, as the tenant's owners and admins are told")
	case !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > identity.MostReason ||
		strings.ContainsFunc(reason, breaksLine):
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.CallReasonInvalid,
			"reason: at most "+strconv.Itoa(identity.MostReason)+" characters, on one line")
	default:
		return reason, nil
	}
}

// saysWhy says whether a caller has to give a reason.
func saysWhy(a asked, v verdict) bool {
	if !v.Staff {
		return false
	}
	person := a.caller.Credential == "" && !byNonHuman(a)
	return a.rule.Staff || person || slices.Contains(alwaysSaysWhy, a.procedure)
}

// breaksLine says whether a character ends a line, does something else than show, or could turn the text round it.
func breaksLine(r rune) bool {
	if r == zeroWidthNonJoiner || r == zeroWidthJoiner {
		return false
	}
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}
