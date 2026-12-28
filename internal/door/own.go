package door

import (
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// ownSteps says what is missing for the own space of an account that has a way of its own. since is the time a proof
// must be at or after, 0 for any. The one proof of a session from before proofs were kept has an unknown age, so it
// counts only where any will do.
//
// A phone that went quiet may be somebody else's by now. It opens nothing alone where the person has another way.
func ownSteps(v identity.Visitor, since int64) identity.Missing {
	quietShown := false
	for _, p := range ownProofs(v) {
		if p.ProvedAtMs < since || (since > 0 && p.Way == identity.WayEarlier) {
			continue
		}
		if p.Identifier == nil || !isQuiet(v, *p.Identifier) {
			return nil
		}
		quietShown = true
	}
	options := ownFirst(v)
	others := slices.DeleteFunc(slices.Clone(options), func(option identity.Need) bool {
		i := identifierAmong(v.Identifiers, option.IdentifierID)
		return i != nil && isQuiet(v, *i)
	})
	if len(others) > 0 {
		return identity.Missing{others}
	}
	if quietShown {
		return nil
	}
	return identity.Missing{options}
}

// isQuiet says whether a phone went unused for longer than the project lets one be.
func isQuiet(v identity.Visitor, i identity.Identifier) bool {
	return Quiet(i, v.Project.Times.PhoneQuietDays, v.NowMs)
}

// heldSteps says what is missing for the own space of an account that has no way of its own. since is as in ownSteps.
//
// Where all its ways are one company's, any of them opens it: a company may open what it made. Where they are of two
// companies or more, none of them opens it alone. It takes a way of two different ones, both proved within the
// project's recent_seconds whatever since is, so that a code one company got last year and one the other gets today are
// never put together. A way that counts as nobody's opens nothing, and an attached login is no way of the account.
func heldSteps(v identity.Visitor, since int64) identity.Missing {
	companies := companiesOf(v)
	switch len(companies) {
	case 0:
		return Never()
	case 1:
		if len(companiesShown(v, companies, since)) > 0 {
			return nil
		}
		return identity.Missing{heldFirst(v, companies)}
	}
	shown := companiesShown(v, companies, max(since, v.NowMs-millis(v.Project.Times.RecentSeconds)))
	switch len(shown) {
	case 0:
		return identity.Missing{heldFirst(v, companies), heldFirst(v, companies[1:])}
	case 1:
		others := slices.DeleteFunc(companies, func(tenantID string) bool { return tenantID == shown[0] })
		return identity.Missing{heldFirst(v, others)}
	default:
		return nil
	}
}

// companiesOf are the companies that have a first step of the account that can be proved now, in the order they come.
func companiesOf(v identity.Visitor) []string {
	var companies []string
	for _, way := range Ways(v) {
		if way.Live && way.saysWho() && way.TenantID != "" && !slices.Contains(companies, way.TenantID) {
			companies = append(companies, way.TenantID)
		}
	}
	return companies
}

// companiesShown are those of some companies of which the session proved a first step at or after a moment.
func companiesShown(v identity.Visitor, companies []string, since int64) []string {
	var shown []string
	for _, p := range stands(v) {
		if p.secondStep() || p.ProvedAtMs < since || !slices.Contains(companies, p.TenantID) ||
			slices.Contains(shown, p.TenantID) {
			continue
		}
		shown = append(shown, p.TenantID)
	}
	return shown
}

// ownFirst are the options of the person's own that prove who they are. The result is never nil.
func ownFirst(v identity.Visitor) []identity.Need {
	return firstOptions(v, func(way Held) bool { return way.Own })
}

// heldFirst are the options that some companies' ways prove who somebody is by. The result is never nil.
func heldFirst(v identity.Visitor, companies []string) []identity.Need {
	return firstOptions(v, func(way Held) bool { return slices.Contains(companies, way.TenantID) })
}

// firstOptions are the options for those first steps of the account that are wanted and can prove something now, where
// the project has the way. Several passkeys are one option. An address for recovery is an option only for a session in
// a recovery hold, as that one came by it.
func firstOptions(v identity.Visitor, wanted func(Held) bool) []identity.Need {
	options := []identity.Need{}
	inHold := InHold(v)
	for _, way := range Ways(v) {
		if !way.Live || !way.saysWho() || !wanted(way) {
			continue
		}
		if way.Kind != HeldIdentifier {
			options = withCredential(v, options, way.Kind)
			continue
		}
		i := identifierAmong(v.Identifiers, way.ID)
		if i != nil && (signsIn(*i) || inHold) {
			options = append(options, addressOptions(v, *i)...)
		}
	}
	return options
}

// withCredential adds the option a credential is proved by to others, once, where the project has that way.
func withCredential(v identity.Visitor, options []identity.Need, kind string) []identity.Need {
	way := wayOfCredential(kind)
	if !projectHas(v.Project, way) {
		return options
	}
	return withOption(options, identity.Need{Way: way})
}
