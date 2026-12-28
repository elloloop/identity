package proof

import (
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// checkStart refuses a request that makes no sense before anything is read: a use or a way that is none, or a field
// that way needs and did not get.
func checkStart(st identity.Start, project identity.ProjectWays, signedIn bool) error {
	if err := checkUse(st, signedIn); err != nil {
		return err
	}
	if !canBegin(st.Way) {
		return invalid("Say which way this is proved by.")
	}
	if !allows(project, st.Way) {
		return wayOff()
	}
	if st.IdentifierID != "" && !signedIn {
		// No option before a sign-in names one, so whoever sends one has it from somewhere else.
		return invalid("Send the address, number or name itself. An id goes with a session.")
	}
	return checkFields(st, signedIn)
}

// checkUse refuses what a proof is for: a use that is none, one that needs a session where there is none, and an
// invitation where nobody is signed in or let in.
func checkUse(st identity.Start, signedIn bool) error {
	switch st.Use {
	case identity.ProofSignIn:
		return nil
	case identity.ProofSession, identity.ProofOneCall:
	default:
		return invalid("Say what the proof is for.")
	}
	if !signedIn {
		return identity.Refuse(connect.CodeUnauthenticated, refusal.ProofNeedsSession, "Sign in first.")
	}
	if st.Use == identity.ProofOneCall && st.InvitationToken != "" {
		return invalid("An invitation goes with a sign-in, or with a proof for the session. It does not go with one call.")
	}
	return nil
}

// canBegin says whether a word is a way that somebody can begin a proof by. Those that only name how a session came to
// be are not.
func canBegin(way string) bool {
	switch way {
	case identity.WayPassword, identity.WayPasskey, identity.WayAuthenticator, identity.WayRecoveryCode:
		return true
	default:
		return kindOf(way) != ""
	}
}

// allows says whether a project has a way. Recovery codes are what an authenticator is replaced by, so a project that
// has the one has the other.
func allows(project identity.ProjectWays, way string) bool {
	return slices.Contains(project.Allowed, way) ||
		way == identity.WayRecoveryCode && slices.Contains(project.Allowed, identity.WayAuthenticator)
}

// wayOff refuses a way that the project does not have.
func wayOff() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed, "This way of signing in is not turned on here.")
}

// checkFields refuses a request without what its way needs. An address may come beside the id of a name: where only a
// digest of an address is kept, a code needs both.
func checkFields(st identity.Start, signedIn bool) error {
	named := strings.TrimSpace(st.Address) != "" || st.IdentifierID != ""
	switch st.Way {
	case identity.WayEmailCode, identity.WayPhoneCode:
		if !named {
			return invalid("Say which address or number the code goes to.")
		}
	case identity.WayPassword:
		if !named && st.AfterProofID == "" && !signedIn {
			return invalid("Say which address, number or username the password is for.")
		}
	case identity.WayProvider:
		// Without an address to return to, the provider's own kit in a phone app is asked.
		if st.Provider == "" {
			return invalid("Say which provider this is proved at.")
		}
	case identity.WayCompany:
		if st.ConnectionID == "" {
			return invalid("Say which company sign-in this is proved at.")
		}
		if st.RedirectURI == "" {
			return invalid("Say where the company's sign-in page returns to.")
		}
	case identity.WayAuthenticator, identity.WayRecoveryCode:
		if st.AfterProofID == "" && st.Use == identity.ProofSignIn {
			return invalid("This is a second step. Name the proof it follows.")
		}
	}
	return nil
}

// kindOf says which kind of name a way proves, or empty for one that proves the account itself.
func kindOf(way string) string {
	switch way {
	case identity.WayEmailCode:
		return identity.KindEmail
	case identity.WayPhoneCode:
		return identity.KindPhone
	case identity.WayProvider:
		return identity.KindProvider
	case identity.WayCompany:
		return identity.KindCompany
	default:
		return ""
	}
}

// taken lists the ways a company lets its own addresses be proved by, as the one step that is missing. ok says that the
// way asked for is among them, or that it says nothing of an address. A company that names none takes a code, and its
// own sign-in once that is on. own are the company's own sign-ins. One that is not on yet, or not any more, may be
// begun, as its prover says who may try it. It is never listed.
func taken(rule identity.TenantRule, own []identity.SignInConnection, way, source string) (step identity.Missing, ok bool) {
	ways := rule.AddressWays
	if len(ways) == 0 {
		ways = []string{identity.WayEmailCode, identity.WayCompany}
	}
	switch way {
	case identity.WayEmailCode:
		ok = slices.Contains(ways, way)
	case identity.WayProvider:
		ok = slices.Contains(ways, way) && slices.Contains(rule.AddressProviders, source)
	case identity.WayCompany:
		ok = slices.ContainsFunc(own, func(c identity.SignInConnection) bool {
			return c.ID == source && (c.State != connectionOn || slices.Contains(ways, way))
		})
	default:
		ok = true
	}
	if ok {
		return nil, true
	}

	var needs []identity.Need
	for _, w := range ways {
		switch w {
		case identity.WayProvider:
			for _, provider := range rule.AddressProviders {
				needs = append(needs, identity.Need{Way: w, Source: provider})
			}
		case identity.WayCompany:
			for _, c := range turnedOn(own) {
				needs = append(needs, identity.Need{Way: w, Source: c.ID})
			}
		default:
			needs = append(needs, identity.Need{Way: w})
		}
	}
	return identity.Missing{needs}, false
}

// tooMany says whether an address or a number took as many wrong answers as the project allows.
func tooMany(recent store.RecentProofs, limits Limits) bool {
	return recent.Wrong >= limits.NameTries
}

// againAt returns when the next code may go to the same address or number, or 0 when it may go now.
func againAt(recent store.RecentProofs, kind string, limits Limits, nowMs int64) int64 {
	var waitMs int64
	switch kind {
	case identity.KindEmail:
		waitMs = limits.EmailAgainMs
	case identity.KindPhone:
		waitMs = limits.PhoneAgainMs
	}
	at := recent.LastAskedAtMs + waitMs
	if recent.LastAskedAtMs == 0 || at <= nowMs {
		return 0
	}
	return at
}

// found is everything that decides whose account a right answer opens.
type found struct {
	project identity.ProjectWays
	// proven is what the last answer proved, and first what the proof before it did, where there was one.
	proven identity.Proven
	first  *identity.Proven
	// holders is who holds each of proven.Names now, in the same order, nil where nobody does.
	holders []*identity.Identifier
	// controller is the company on the proved address's domain, or nil. heldBy is the company whose ways are all the
	// holder's account has, or empty, and elsewhere says that company has people whose addresses are on other domains.
	controller *identity.Controller
	heldBy     string
	elsewhere  bool
	// managedBy is the company that made the holder's account, or empty. The company gives it its names, and nothing
	// else does.
	managedBy string
	// newcomer says that the company's own sign-in came with somebody the holder's account does not know.
	newcomer bool
	// notPublic says that the proved address is at no public mail provider.
	notPublic bool
	// attached are the accounts a company made that the proved phone or address opens now.
	attached []identity.AttachedLogin
	// invited says an open invitation waits for the address, and waiting that a company's directory has a joiner for it.
	// A project that lets in only whoever is asked for takes such a joiner, and whom a company brings by what its owner
	// lets companies bring people by. withInvitation says that the proof came with an invitation, whoever sent it: a
	// company somebody made by themselves opens no such project.
	invited        bool
	waiting        bool
	brought        bool
	withInvitation bool
	// codeMakes says that a code to the proved address may make an account.
	codeMakes bool
	// wantsNew and pick are what the person chose: a new account, or one of several.
	wantsNew bool
	pick     string
	// recovery says the project lets a name that only gets an account back do that.
	recovery bool
}

// verdict is whose account it is, or why that is not settled yet.
type verdict struct {
	// userID is the account to open. link are the names it does not have yet and gets, and unclaim the identifiers
	// others added and never proved.
	userID string
	link   []identity.Name
	// recovers says the name used only gets the account back.
	recovers bool
	// attachedTo is the company whose account is opened by a login that is only attached to it.
	attachedTo string
	// create are the names an account is to be made with, and takeBack says the address goes from who holds it first.
	create   []identity.Name
	takeBack bool
	// ask is set when the person has to choose: "unheld" or "pick".
	ask string
	// before says the address was held since before its company came, and accounts are the ones to pick from.
	before   bool
	accounts []string
}

// whose decides which account a right answer to a sign-in opens. It reads nothing, so each rule is a line in a table
// of tests. An error is a Refusal.
//
// The steps of one sign-in are one account's. Whoever proved an account of their own first and then one thing of
// another's would else be taken to have proved two of the other's.
func whose(f found) (verdict, error) {
	v, err := decide(f)
	if err != nil {
		return verdict{}, err
	}
	if f.first != nil && f.first.UserID != "" && f.first.UserID != v.userID {
		return verdict{}, refused(refusal.ProofOpensNothing)
	}
	return v, nil
}

// decide is whose for the last answer.
func decide(f found) (verdict, error) {
	if f.proven.UserID != "" {
		if f.pick != "" {
			return verdict{}, notListed()
		}
		return verdict{userID: f.proven.UserID}, nil
	}

	c := claimsOf(f)
	if err := mayOpen(f, c.owner); err != nil {
		if len(f.attached) == 0 {
			return verdict{}, err
		}
		c.owner = nil
	}
	accounts := openable(c.owner, f.attached)
	chosen := f.pick
	switch {
	case f.pick != "" && !slices.Contains(accounts, f.pick):
		return verdict{}, notListed()
	case len(accounts) == 0:
		return nobodys(f)
	case f.pick != "":
		// It opens also where it is the only one left of those that were listed.
	case len(accounts) == 1:
		chosen = accounts[0]
	case f.first != nil && slices.Contains(accounts, f.first.UserID):
		chosen = f.first.UserID
	default:
		return verdict{ask: outcomePick, accounts: accounts}, nil
	}
	if c.owner != nil && c.owner.UserID == chosen {
		return owned(f, c), nil
	}
	i := slices.IndexFunc(f.attached, func(login identity.AttachedLogin) bool { return login.UserID == chosen })
	return verdict{userID: chosen, attachedTo: f.attached[i].TenantID}, nil
}

// claims is who the proved names belong to.
type claims struct {
	// owner is the identifier that decides, or nil: the first of the names that somebody holds, a provider's own
	// account before the address it proves. Where another account holds the address, it stays there.
	owner *identity.Identifier
	// free are the names nobody holds, or that somebody typed once and never proved. Those are in unclaim.
	free    []identity.Name
	unclaim []string
}

// claimsOf sorts the proved names by who holds them. A name that was never proved belongs to nobody, or whoever typed
// somebody's address first would get into the account made with it. It is the account's own only where the same person
// showed that account another way.
func claimsOf(f found) claims {
	var c claims
	for i, h := range f.holders {
		shown := h != nil && (f.first != nil && f.first.UserID == h.UserID || c.owner != nil && c.owner.UserID == h.UserID)
		switch {
		case h == nil:
			c.free = append(c.free, f.proven.Names[i])
		case h.State == identity.IdentifierUnproved && !shown:
			c.free = append(c.free, f.proven.Names[i])
			c.unclaim = append(c.unclaim, h.ID)
		case c.owner == nil:
			c.owner = h
		}
	}
	return c
}

// mayOpen refuses a name that opens nothing, though somebody holds it. owner may be nil.
func mayOpen(f found, owner *identity.Identifier) error {
	switch {
	case owner == nil:
		return nil
	case owner.State == identity.IdentifierOffered:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofAddressOffered,
			"This address was offered to an account that has not taken it yet. Sign in to that account another way.")
	case owner.State == identity.IdentifierSuspended:
		return identity.Refuse(connect.CodePermissionDenied, refusal.AccountNotActive,
			"This address does not sign in at the moment. Ask an admin of its company.")
	case owner.Use == identity.ForName || owner.Use == identity.ForRecovery && !f.recovery:
		return refused(refusal.ProofOpensNothing)
	default:
		return nil
	}
}

// openable lists the accounts a proof can open, the person's own first.
func openable(owner *identity.Identifier, attached []identity.AttachedLogin) []string {
	var accounts []string
	if owner != nil {
		accounts = append(accounts, owner.UserID)
	}
	for _, login := range attached {
		if !slices.Contains(accounts, login.UserID) {
			accounts = append(accounts, login.UserID)
		}
	}
	return accounts
}

// owned is the verdict for the account that holds a proved name. It gets the names nobody holds, unless a company made
// it: that one has only what the company gives it, which its account at the company's own sign-in is. One that a single
// company's ways open gets only what is on that company's domains. A name for recovery brings no other with it.
func owned(f found, c claims) verdict {
	if f.newcomer || fromBefore(f, c.owner.UserID) {
		if f.wantsNew && f.waiting {
			return verdict{takeBack: true}
		}
		return verdict{ask: outcomeUnheld, before: true}
	}
	v := verdict{userID: c.owner.UserID, recovers: c.owner.Use == identity.ForRecovery}
	switch {
	case v.recovers:
	case f.managedBy != "":
		if controls(f.controller, f.managedBy) {
			v.link = ofCompany(c.free)
		}
	case f.heldBy == "" || controls(f.controller, f.heldBy):
		v.link, _ = c.free, c.unclaim
	}
	return v
}

// ofCompany returns the names that are accounts at a company's own sign-in.
func ofCompany(names []identity.Name) []identity.Name {
	var of []identity.Name
	for _, n := range names {
		if n.Kind == identity.KindCompany {
			of = append(of, n)
		}
	}
	return of
}

// controls says whether the company on an address's domain is this one.
func controls(controller *identity.Controller, tenantID string) bool {
	return controller != nil && controller.TenantID == tenantID
}

// fromBefore says whether an account has the proved address since before the company on its domain came, and nothing
// says that it is still the same person's: no other way of the account was shown, none of what was proved was proved
// since, and the company neither gave the address nor has a hold on the account.
func fromBefore(f found, userID string) bool {
	if f.controller == nil || controls(f.controller, f.heldBy) || f.first != nil && f.first.UserID == userID {
		return false
	}
	before := false
	for i, h := range f.holders {
		if h == nil || h.UserID != userID || h.State == identity.IdentifierUnproved {
			continue
		}
		if h.GivenBy(f.controller.TenantID) || h.ProvedAtMs >= f.controller.VerifiedAtMs {
			return false
		}
		before = before || f.proven.Names[i].Kind == identity.KindEmail
	}
	return before
}

// nobodys is the verdict for names no account holds. A new one is made, unless the person may have an account under
// another address and was not asked yet.
func nobodys(f found) (verdict, error) {
	company := f.proven.Way == identity.WayCompany || f.proven.ProviderRunsAccount
	if !f.wantsNew && (f.invited || f.withInvitation || company && f.elsewhere) {
		return verdict{ask: outcomeUnheld}, nil
	}
	alone := !slices.ContainsFunc(f.proven.Names, func(n identity.Name) bool { return n.Kind != identity.KindEmail })
	if alone && f.project.OwnAddresses == ownPublicMail && f.controller == nil && f.notPublic {
		return verdict{}, off(notOwn())
	}
	return verdict{create: f.proven.Names}, nil
}

// notOwn refuses an address that the project does not take for a person's own, and that no company here speaks for.
func notOwn() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofAddressNotOwn,
		"Addresses of this kind do not sign in alone. Sign in another way, then add this one.")
}

// notListed refuses to open an account that was picked and is not one of those the proof can open.
func notListed() error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.ProofAccountNotListed,
		"This proof does not open that account. Pick one that was listed.")
}

// owed is what decides whether one proof is enough to sign in.
type owed struct {
	project  identity.ProjectWays
	limits   Limits
	proven   identity.Proven
	first    *identity.Proven
	recovers bool
	attached bool
	// answers are the account's ways beside its names, and names its live identifiers.
	answers []string
	names   []identity.Identifier
	// controls says which company has the domain of an address now, by the address's id. It is there for those a company
	// gave the account and nobody proved.
	controls map[string]string
	nowMs    int64
}

// owes returns the steps a sign-in still needs, the one to ask first in front, or nothing.
//
// An authenticator is asked for whatever the project says, as the person turned it on. A name that gets an account back
// asks for nothing else: the other ways are what was lost.
func owes(o owed) identity.Missing {
	var missing identity.Missing
	switch {
	case o.authenticatorDue():
		missing = append(missing, authenticatorStep(o.answers))
	case o.recovers || o.twoShown():
	default:
		if step := o.another(); len(step) > 0 {
			missing = append(missing, step)
		}
	}
	if step := o.addressDue(); len(step) > 0 {
		missing = append(missing, step)
	}
	return missing
}

// authenticatorDue says whether the account has an authenticator that this sign-in did not show, nor a way that is two
// steps by itself.
func (o owed) authenticatorDue() bool {
	if !slices.Contains(o.answers, identity.WayAuthenticator) || !slices.Contains(o.project.Allowed, identity.WayAuthenticator) {
		return false
	}
	shown := isTwo(o.proven) || o.firstIsTheirs() && isTwo(*o.first)
	return !shown
}

// authenticatorStep asks for the authenticator of an account, or for a recovery code in its place where it has any left.
// answers are the account's ways beside its names.
func authenticatorStep(answers []string) []identity.Need {
	step := []identity.Need{{Way: identity.WayAuthenticator}}
	if slices.Contains(answers, identity.WayRecoveryCode) {
		step = append(step, identity.Need{Way: identity.WayRecoveryCode})
	}
	return step
}

// isTwo says whether an answer stands for a second step: one that was two steps by itself, or that is only ever asked
// for after another.
func isTwo(p identity.Proven) bool {
	return p.TwoSteps || p.Way == identity.WayAuthenticator || p.Way == identity.WayRecoveryCode
}

// firstIsTheirs says whether the step before the last one proved the same account. One that proved some other name was
// a step of nobody's here, and does not count.
func (o owed) firstIsTheirs() bool {
	if o.first == nil {
		return false
	}
	return o.first.UserID != "" ||
		slices.ContainsFunc(o.first.Names, func(n identity.Name) bool { return rowOf(o.names, n) != nil })
}

// twoShown says whether the account was shown twice over, by two ways that are not one mailbox.
func (o owed) twoShown() bool {
	if isTwo(o.proven) {
		return true
	}
	if !o.firstIsTheirs() {
		return false
	}
	return isTwo(*o.first) || apart(*o.first, o.proven)
}

// apart says whether two answers are by two ways that are not one mailbox.
func apart(a, b identity.Proven) bool {
	return a.Way != b.Way && !slices.ContainsFunc(a.Names, func(n identity.Name) bool { return ofMailbox(n, b) })
}

// ofMailbox says whether a name stands for the mailbox that an answer proved.
func ofMailbox(n identity.Name, p identity.Proven) bool {
	return slices.ContainsFunc(p.Names, func(used identity.Name) bool {
		if n.Kind == identity.KindEmail && used.Kind == identity.KindEmail && (n.Names(used.Value) || used.Names(n.Value)) {
			return true
		}
		return n.Address != "" && strings.EqualFold(n.Address, used.Address)
	})
}

// another returns the ways of the account that do as a second step, where one is needed: because the project asks for
// two of everybody, or because the phone that was used went quiet for so long that it may be somebody else's by now.
// An account that has no other way owes nothing here. The session's own door says what to add.
func (o owed) another() []identity.Need {
	if o.project.TwoSteps {
		step := o.ways(func(i identity.Identifier) bool {
			return wayOfKind(i.Kind) != o.proven.Way && !ofMailbox(i.Name(), o.proven)
		})
		if len(step) > 0 {
			return step
		}
	}
	if !o.byQuietPhone() {
		return nil
	}
	return o.ways(func(i identity.Identifier) bool { return !o.isQuiet(i) })
}

// byQuietPhone says whether the last answer was a code to a number of the account's own that went quiet. One that is
// only attached has a limit of its own, which ended it already.
func (o owed) byQuietPhone() bool {
	if o.attached || o.proven.Way != identity.WayPhoneCode {
		return false
	}
	return slices.ContainsFunc(o.proven.Names, func(n identity.Name) bool {
		row := rowOf(o.names, n)
		return row != nil && o.isQuiet(*row)
	})
}

func (o owed) isQuiet(i identity.Identifier) bool {
	return door.Quiet(i, o.project.Times.PhoneQuietDays, o.nowMs)
}

// ways lists what the account can answer with now: its password and its passkey, unless that was just used, and those
// of its names that sign in and that wanted says yes to.
func (o owed) ways(wanted func(identity.Identifier) bool) []identity.Need {
	var needs []identity.Need
	for _, way := range []string{identity.WayPassword, identity.WayPasskey} {
		if way != o.proven.Way && slices.Contains(o.answers, way) && slices.Contains(o.project.Allowed, way) {
			needs = append(needs, identity.Need{Way: way})
		}
	}
	for _, i := range o.names {
		way := wayOfKind(i.Kind)
		if i.State != identity.IdentifierActive || i.Use != identity.ForSignIn || !slices.Contains(o.project.Allowed, way) || !wanted(i) {
			continue
		}
		needs = append(needs, identity.Need{Way: way, Source: i.Source, IdentifierID: i.ID})
	}
	return needs
}

// wayOfKind is the way that proves a kind of name, or empty for a username, which nothing proves.
func wayOfKind(kind string) string {
	for _, way := range []string{identity.WayEmailCode, identity.WayPhoneCode, identity.WayProvider, identity.WayCompany} {
		if kindOf(way) == kind {
			return way
		}
	}
	return ""
}

// addressDue returns a code to the address of an account that has none that counts, where the project wants one proved
// and this sign-in proved none either: a password or a passkey says nothing of the address. One that a company gave
// counts by that company's word for as long as the domain is its own.
func (o owed) addressDue() []identity.Need {
	if !o.limits.ProvedAddress || !slices.Contains(o.project.Allowed, identity.WayEmailCode) {
		return nil
	}
	shown := []identity.Proven{o.proven}
	if o.firstIsTheirs() {
		shown = append(shown, *o.first)
	}
	if !slices.ContainsFunc(shown, func(p identity.Proven) bool { return p.UserID != "" }) {
		return nil
	}

	var needs []identity.Need
	for _, i := range o.names {
		provedNow := slices.ContainsFunc(shown, func(p identity.Proven) bool {
			return slices.ContainsFunc(p.Names, func(n identity.Name) bool { return rowOf([]identity.Identifier{i}, n) != nil })
		})
		switch {
		case i.Kind != identity.KindEmail || i.State == identity.IdentifierOffered || i.Use == identity.ForName:
			// It says nothing: it is no address, or one that is not theirs yet, or one that is only a name.
		case i.State == identity.IdentifierSuspended || i.Stands(o.controls[i.ID]) || provedNow:
			return nil
		case i.Use == identity.ForSignIn:
			needs = append(needs, identity.Need{Way: identity.WayEmailCode, IdentifierID: i.ID})
		}
	}
	return needs
}

// proofsOf binds each proof of a chain to what it proved, as the session keeps it: one row for each name that the
// account holds, or for the login that is only attached to it, and one for a way that proves the account itself. A name
// the account does not hold gives none. Each row has the time of its own proof, so an hour between two steps does not
// make the first one fresh.
func proofsOf(chain []step, held []identity.Identifier, attached *identity.AttachedLogin) []identity.SessionProof {
	var rows []identity.SessionProof
	for _, st := range chain {
		row := identity.SessionProof{
			ProjectID:    st.attempt.ProjectID,
			AttemptID:    st.attempt.ID,
			CredentialID: st.proven.CredentialID,
			Way:          st.attempt.Way,
			Source:       st.proven.Source,
			TwoSteps:     st.proven.TwoSteps,
			ProvedAtMs:   st.attempt.ProvedAtMs,
		}
		if kindOf(row.Way) == "" {
			rows = append(rows, row)
			continue
		}
		for _, n := range st.proven.Names {
			if i := rowOf(held, n); i != nil {
				row.IdentifierID = i.ID
				rows = append(rows, row)
			} else if attached != nil && attached.Kind == n.Kind && n.Names(attached.Value) {
				row.IdentifierID = attached.ID
				rows = append(rows, row)
			}
		}
	}
	return rows
}
