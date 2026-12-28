package door

import (
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// firstWays are the ways that say who somebody is. An authenticator and a recovery code say nothing alone.
var firstWays = []string{
	identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
	identity.WayCompany,
}

// secondWays are the ways that make two steps of a sign-in. An unlocked passkey and a company's own sign-in may do so
// alone.
var secondWays = []string{
	identity.WayPasskey, identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
}

// loginWays are the first steps that prove an address whose mailbox opens with this login: whoever signs in to the
// account opens the mailbox.
var loginWays = []string{identity.WayPasskey, identity.WayPassword, identity.WayCompany}

// isFirst says whether a proof made in this way is a first step. The one proof of a session from before proofs were
// kept is, whatever it was made with.
func isFirst(way string) bool {
	return way == identity.WayEarlier || slices.Contains(firstWays, way)
}

// stepsAt says what is missing at a company's door under a rule, all of it at once, with these proofs counted. The
// phone is last, so an app that can only say that a phone is missing says it when nothing else is.
func stepsAt(v identity.Visitor, rule identity.DoorRule, counted []standing) identity.Missing {
	return ask(
		firstStep(v, rule, counted),
		belongStep(v, rule, counted),
		secondStep(v, rule, counted),
		ownStep(v, rule),
		phoneStep(v, rule),
	)
}

// ask puts the steps that are not met together, and leaves out those that another brings about. A step that is met is
// nil. Where one of them has no way that meets it, no proof would do.
func ask(steps ...[]identity.Need) identity.Missing {
	var missing identity.Missing
	for _, step := range steps {
		if step != nil {
			missing = append(missing, step)
		}
	}
	if IsNever(missing) {
		return Never()
	}
	return fewest(missing)
}

// firstStep is the step that says who somebody is at this company: any one way its rule takes. It is nil when a proof
// that counts is one.
//
// A password or a passkey meets it whatever the address part of the rule says: it proves the account, and addressGone
// and belongStep look after the address. So somebody who has none that counts here may add one, and that option comes
// after what they have already.
func firstStep(v identity.Visitor, rule identity.DoorRule, counted []standing) []identity.Need {
	if slices.ContainsFunc(counted, func(p standing) bool { return isFirst(p.Way) }) {
		return nil
	}
	return firstOffers(v, rule, firstWays)
}

// firstOffers lists the first steps among some ways that somebody can take at a company's door: with what they have, and
// with a passkey or a password they may add. Like offers it is never nil.
func firstOffers(v identity.Visitor, rule identity.DoorRule, ways []string) []identity.Need {
	options := offers(v, rule, ways)
	for _, way := range []string{identity.WayPasskey, identity.WayPassword} {
		had := slices.ContainsFunc(options, func(option identity.Need) bool { return option.Way == way })
		if slices.Contains(rule.Ways, way) && !had && mayAdd(v, rule, way) {
			options = append(options, identity.Need{Way: way, Add: true})
		}
	}
	return options
}

// mayAdd says whether somebody can give their account a passkey or a password by themselves, and whether it would then
// count at this company's door.
//
// Only an account with a name takes one, and only from its own space. What is added to an account that one company
// holds is that company's way, so at the door of another it counts no more than the others of that company do. An
// account has one password, and gets its first by a link that is mailed.
func mayAdd(v identity.Visitor, rule identity.DoorRule, way string) bool {
	holder := HeldBy(v)
	if !addsWays(v) || !takesStepOf(rule, v.Membership.TenantID, holder) {
		return false
	}
	return way != identity.WayPassword || (!stillThere(v, HeldPassword, "") && getsLink(v, holder))
}

// addsWays says whether somebody can give their account a way at all.
func addsWays(v identity.Visitor) bool {
	return v.Kind != identity.ClaimAnonymous && !IsNever(Door{}.OwnSpace(v))
}

// getsLink says whether an account has an address that a link which sets a password is mailed to: one of the person's
// own, or one of the company that holds the whole account. None goes to a mailbox that opens with this login.
func getsLink(v identity.Visitor, holder string) bool {
	return slices.ContainsFunc(v.Identifiers, func(i identity.Identifier) bool {
		return i.Kind == identity.KindEmail && i.State == identity.IdentifierActive && i.Use == identity.ForSignIn &&
			!v.MailboxesHere[i.ID] && (ownIdentifier(v, i) || holder != "" && controllerOf(v, i) == holder)
	})
}

// belongStep asks somebody to prove the company's address again where they last did so before the company came to
// control it. No other way stands in for it, a passkey neither. An address this company gave the account itself is
// not asked for: its word is enough, and there may be no mailbox behind it.
//
// How the address is proved is for the company that controls it to say, and not for the ways of its door. Where its
// mailbox opens with this login, no mail proves it: a first step of the account does, as fresh as that step is.
func belongStep(v identity.Visitor, rule identity.DoorRule, counted []standing) []identity.Need {
	belongs := identifierAmong(v.Identifiers, v.Membership.IdentifierID)
	if belongs == nil || v.ControlledBy[belongs.ID] == "" || v.ControlledBy[belongs.ID] != v.Membership.TenantID {
		return nil
	}
	if since, known := v.ControlledSince[belongs.ID]; known && belongs.ProvedAtMs > since {
		return nil
	}
	if belongs.GivenBy(v.Membership.TenantID) {
		return nil
	}
	provedNow := slices.ContainsFunc(counted, func(p standing) bool {
		return p.Identifier != nil && sameAddress(*p.Identifier, *belongs)
	})
	if provedNow {
		return nil
	}
	if v.MailboxesHere[belongs.ID] && belongs.Stands(v.Membership.TenantID) {
		if slices.ContainsFunc(counted, func(p standing) bool { return slices.Contains(loginWays, p.Way) }) {
			return nil
		}
		return firstOffers(v, rule, loginWays)
	}
	return addressOptions(v, *belongs)
}

// secondStep is the second of two steps where the rule asks for two. It is nil when the counted proofs are two.
//
// Somebody with no passkey and no authenticator that counts here may add one, where what they add would count. The
// company's own sign-in may stand beside that, as nobody knows before whether its provider will ask for two.
//
// A passkey that was shown and not unlocked may be one that never can be. So it is no reason to offer nothing else: any
// other first way makes two steps with it, and another way may be added.
func secondStep(v identity.Visitor, rule identity.DoorRule, counted []standing) []identity.Need {
	here := v.Membership.TenantID
	if !rule.TwoSteps || twoSteps(rule, here, counted) {
		return nil
	}
	ways, touched := secondWays, slices.ContainsFunc(counted, isPasskey)
	if touched {
		ways = slices.Concat(firstWays, secondWays)
	}
	options := slices.DeleteFunc(offers(v, rule, ways), func(option identity.Need) bool {
		i := identifierAmong(v.Identifiers, option.IdentifierID)
		return i != nil && !takesStepOf(rule, here, controllerOf(v, *i))
	})
	has := func(option identity.Need) bool {
		return option.Way == identity.WayAuthenticator || option.Way == identity.WayPasskey && !touched
	}
	if slices.ContainsFunc(options, has) {
		return options
	}
	for _, way := range []string{identity.WayPasskey, identity.WayAuthenticator} {
		if slices.Contains(rule.Ways, way) && mayAdd(v, rule, way) {
			options = append(options, identity.Need{Way: way, Add: true})
		}
	}
	return options
}

// twoSteps says whether these proofs are two steps at one company. A passkey, an authenticator and a recovery code that
// another company controls are steps only where the rule takes that company's, and so are the two of its own sign-in,
// which count only while it is known which company says so.
func twoSteps(rule identity.DoorRule, here string, counted []standing) bool {
	var proofs []identity.SessionProof
	for _, p := range counted {
		proof, taken := p.SessionProof, takesStepOf(rule, here, p.TenantID)
		if !taken && (p.secondStep() || isPasskey(p)) {
			continue
		}
		if p.Way == identity.WayCompany && (!taken || p.TenantID == "") {
			proof.TwoSteps = false
		}
		proofs = append(proofs, proof)
	}
	return Two(proofs)
}

// Two says whether proofs that count are two steps of a sign-in: a passkey that was unlocked, a company's own sign-in
// that says its provider asked for two, or a first step with an authenticator or a recovery code beside it. A passkey
// that was only touched says that somebody holds the device and not who, so it is one step, and a second one beside a
// first of another way.
//
// Two first steps are not two, however many: a password and a code to the same mailbox are one secret twice. A session
// from before proofs were kept has one step at most, whatever it once recorded about a second.
func Two(proofs []identity.SessionProof) bool {
	first, touched, second := false, false, false
	for _, p := range proofs {
		switch p.Way {
		case identity.WayPasskey:
			if p.TwoSteps {
				return true
			}
			touched = true
		case identity.WayAuthenticator, identity.WayRecoveryCode:
			second = true
		default:
			if p.Way == identity.WayCompany && p.TwoSteps {
				return true
			}
			first = first || isFirst(p.Way)
		}
	}
	return first && (touched || second) || touched && second
}

// isPasskey says whether a proof was made with a passkey.
func isPasskey(p standing) bool { return p.Way == identity.WayPasskey }

// ownStep asks for a way of the person's own beside whatever the company takes, where the rule says so. A digest of a
// work address is then never the only thing that stands between a company and somebody's place there.
//
// Any proof of one's own meets it, however old and by any way the project has: the rule's ways and its age limit are
// about the company's own steps. Somebody with no way of their own adds one, a passkey where the project has them.
//
// Where one company holds the whole account, nothing meets it: whatever is added counts as that company's way until it
// lets the account go. Else whoever runs the mailbox could come in by it, add a passkey, and be the person by that.
func ownStep(v identity.Visitor, rule identity.DoorRule) []identity.Need {
	if !rule.OwnWayToo || len(ownProofs(v)) > 0 {
		return nil
	}
	options := ownFirst(v)
	if len(options) > 0 || HeldBy(v) != "" || !addsWays(v) {
		return options
	}
	if projectHas(v.Project, identity.WayPasskey) {
		return []identity.Need{{Way: identity.WayPasskey, Add: true}}
	}
	for _, way := range []string{identity.WayPhoneCode, identity.WayEmailCode} {
		if projectHas(v.Project, way) {
			options = append(options, identity.Need{Way: way, Add: true})
		}
	}
	return options
}

// offers lists the ways somebody has that would count at the company's door, as options, in the order of the rule's
// ways. Several passkeys are one option. What would not count is never offered: an address the rule does not take, a
// way of another company it does not take, a suspended address or one that is only offered, and one for recovery.
//
// The result is never nil, so that "nothing would do" is told from "nothing is asked".
func offers(v identity.Visitor, rule identity.DoorRule, ways []string) []identity.Need {
	options := []identity.Need{}
	proofs := provable(v)
	for _, way := range rule.Ways {
		if !slices.Contains(ways, way) {
			continue
		}
		for _, proof := range proofs {
			if proof.Way != way {
				continue
			}
			if p, stands := standingOf(v, proof); stands && doorTakes(v, rule, p) {
				options = withOption(options, identity.Need{
					Way: proof.Way, Source: proof.Source, IdentifierID: proof.IdentifierID,
				})
			}
		}
	}
	return options
}

// provable lists the proofs somebody could make now with what their account has: one of each credential, one of each
// active address, number and provider account by each way it may be proved, and one of each attached login. An address
// for recovery is not among them, as it only gets the account back, and neither is a way the project does not have. A
// passkey is taken for one that will be unlocked, as every challenge asks for that.
func provable(v identity.Visitor) []identity.SessionProof {
	var proofs []identity.SessionProof
	add := func(proof identity.SessionProof) {
		if projectHas(v.Project, proof.Way) {
			proof.ProvedAtMs = v.NowMs
			proofs = append(proofs, proof)
		}
	}
	for _, c := range v.Credentials {
		add(identity.SessionProof{Way: wayOfCredential(c.Kind), CredentialID: c.ID, TwoSteps: c.Kind == HeldPasskey})
	}
	for _, i := range v.Identifiers {
		if i.State != identity.IdentifierActive || !signsIn(i) {
			continue
		}
		for _, option := range addressOptions(v, i) {
			add(identity.SessionProof{Way: option.Way, Source: option.Source, IdentifierID: i.ID})
		}
	}
	for _, login := range v.Attached {
		way := identity.WayEmailCode
		if login.Kind == identity.KindPhone {
			way = identity.WayPhoneCode
		}
		add(identity.SessionProof{Way: way, IdentifierID: login.ID})
	}
	return proofs
}

// wayOfCredential is the way a credential is proved by, or empty for what is no credential.
func wayOfCredential(kind string) string {
	switch kind {
	case HeldPassword:
		return identity.WayPassword
	case HeldPasskey:
		return identity.WayPasskey
	case HeldAuthenticator:
		return identity.WayAuthenticator
	case HeldRecoveryCodes:
		return identity.WayRecoveryCode
	default:
		return ""
	}
}

// addressOptions are the ways one identifier may be proved, as whoever controls it says. An address on a company's
// domain is proved as that company says, wherever it is used. A company's own sign-in is one only while it is on. The
// result is never nil, and has no way the project does not have.
func addressOptions(v identity.Visitor, i identity.Identifier) []identity.Need {
	var all []identity.Need
	switch i.Kind {
	case identity.KindEmail:
		all = emailOptions(v, i)
	case identity.KindPhone:
		all = []identity.Need{{Way: identity.WayPhoneCode}}
	case identity.KindProvider:
		all = []identity.Need{{Way: identity.WayProvider, Source: i.Source}}
	case identity.KindCompany:
		all = companyOptions(v, i)
	}
	options := []identity.Need{}
	for _, option := range all {
		if projectHas(v.Project, option.Way) {
			option.IdentifierID = i.ID
			options = append(options, option)
		}
	}
	return options
}

// emailOptions are the ways an email address is proved: by a code, or as the company says whose domain it is on.
func emailOptions(v identity.Visitor, i identity.Identifier) []identity.Need {
	owner := v.ControlledBy[i.ID]
	if owner == "" {
		return []identity.Need{{Way: identity.WayEmailCode}}
	}
	var options []identity.Need
	ways, providers := addressWays(v, i.ID)
	for _, way := range ways {
		switch way {
		case identity.WayProvider:
			for _, provider := range providers {
				options = append(options, identity.Need{Way: way, Source: provider})
			}
		case identity.WayCompany:
			options = append(options, companyOptions(v, i)...)
		default:
			options = append(options, identity.Need{Way: way})
		}
	}
	return options
}

// companyOptions is the sign-in of the company whose domain an identifier is on, where one is on for it.
func companyOptions(v identity.Visitor, i identity.Identifier) []identity.Need {
	connection := v.Connections[i.ID]
	if connection == "" {
		return nil
	}
	return []identity.Need{{Way: identity.WayCompany, Source: connection}}
}

// withOption adds an option to others unless it is among them.
func withOption(options []identity.Need, option identity.Need) []identity.Need {
	if slices.ContainsFunc(options, func(other identity.Need) bool { return doesFor(option, other) }) {
		return options
	}
	return append(options, option)
}

// fewest leaves out every step that another one brings about: whoever meets the one meets the other too. That is so
// where the other step's options are all among its own. Of two equal steps the first stays, and so does the order. A
// step with no option is never left out, and brings nothing about.
func fewest(steps identity.Missing) identity.Missing {
	var kept identity.Missing
	for n := range steps {
		if !broughtAbout(steps, n) {
			kept = append(kept, steps[n])
		}
	}
	return kept
}

// broughtAbout says whether whoever meets one of the other steps meets the step at n too.
func broughtAbout(steps identity.Missing, n int) bool {
	for other, options := range steps {
		if other == n || len(options) == 0 || !allAmong(options, steps[n]) {
			continue
		}
		if other < n || !allAmong(steps[n], options) {
			return true
		}
	}
	return false
}

// allAmong says whether each of some options does for one of others.
func allAmong(options, others []identity.Need) bool {
	return !slices.ContainsFunc(options, func(option identity.Need) bool {
		return !slices.ContainsFunc(others, func(other identity.Need) bool { return doesFor(option, other) })
	})
}

// doesFor says whether whoever takes one option has taken the other too. A phone of a named country is a phone, but not
// the other way round.
func doesFor(option, other identity.Need) bool {
	return option.Way == other.Way && option.Source == other.Source && option.IdentifierID == other.IdentifierID &&
		option.Add == other.Add &&
		(len(other.CallingCodes) == 0 || slices.Equal(option.CallingCodes, other.CallingCodes))
}
