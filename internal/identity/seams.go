package identity

import (
	"context"

	"google.golang.org/protobuf/proto"
)

// The interfaces here are how one part of the service asks another for something. Each is served by one package, and
// internal/app puts them together, so no package imports another and there is one place where each thing is done.
//
// All of them work in the project of the context (ProjectOf) and for its caller (CallerOf). One that writes joins the
// transaction of the context, so what it writes stands or falls with the change it is part of. Where one must run
// inside a transaction, it says so.
//
// Whoever gives an account something, such as a name, a way in, a place, an invitation, a non-human identity, an app
// password or a session, first locks its row in the same transaction and refuses one that was merged into another. What
// is given then goes to the account that stays, or is there for a merge to move, and never to one that is gone.
//
// Rows are locked in one order everywhere: accounts by their id, then companies by theirs, then the rest. So two calls
// never wait for each other in a ring.

// Events writes what happened, in the transaction of the change, so nothing is told of a change that did not happen
// and nothing that happened goes untold.
type Events interface {
	// Write keeps each event for the project's listeners. It fills in the id, the project and the time where they are
	// empty. It also tells the people a message of that event's type goes to (Kinds, Teller.Tell), so no writer can
	// forget them.
	Write(ctx context.Context, events ...Event) error
	// Audit writes lines of the audit list. It fills in who did it and from where, from the caller.
	Audit(ctx context.Context, lines ...AuditEvent) error
	// Once runs do in a transaction, once for each requestID of a caller: the client_request_id of request. The same
	// request again gets the first result, read into result, and do is not run. Another request under the same id is
	// refused. With an empty id it only runs do in a transaction.
	Once(ctx context.Context, requestID string, request proto.Message, result any, do func(ctx context.Context) error) error
}

// Proofs lets one call use a proof that was finished for it.
type Proofs interface {
	// Take uses up a finished proof of the caller's own session, in the transaction of the call that asked for it. It
	// refuses one that was used, ran out, or was made by another session.
	Take(ctx context.Context, proofID string) (Proven, error)
	// Taken returns what a proof proved that the caller used up before, or nil for any other. A call that takes a proof
	// asks it first: the same call sent again is answered as the first was, where what it did still
	// stands, and goes on to Take, which refuses, where it does not.
	Taken(ctx context.Context, proofID string) (*Proven, error)
	// Proves returns the names a finished proof of the caller's own session proves, without using it up or holding it.
	// It is empty for any other proof, and says nothing of why. It is for knowing whose rows to lock before the
	// transaction that takes the proof; only Take decides.
	Proves(ctx context.Context, proofID string) ([]Name, error)
	// Rows returns the steps of a proof as a session of userID would keep them, so its door can be asked whether they
	// would open that account. The caller may take the proof or has taken it, also a moment ago in the same
	// transaction. For any other proof it is empty.
	Rows(ctx context.Context, proofID, userID string) ([]SessionProof, error)
	// BySecret returns the attempt of one way whose secret has this digest and that may still be answered, or nil.
	// The way's own page finds by it the sign-in that somebody comes back to. Its Challenge is what Ask returned.
	BySecret(ctx context.Context, way string, secretSHA256 []byte) (*ProofAttempt, error)
	// Verify mails an account the proof of an address it has already, once the transaction that gave it the address is
	// over. sid is the session the proof may be added to, and is empty where there is none: the mail then has a code
	// and no link, as a link proves nothing without the session that asked for it. An error is the mail's alone, and
	// whoever made the account logs it: the person can ask for another.
	Verify(ctx context.Context, userID, sid, returnTo string) error
	// Approve checks the caller's own passkey for one action on one account in their care, and uses its challenge up.
	// action is a guardian.* name of the contract. resourceID is the child, and is empty for guardian.create_child,
	// where there is none yet, and for guardian.accept_invitation, where whoever accepts does not know it.
	// Whatever is wrong, it refuses alike, with ReauthenticationFailed.
	Approve(ctx context.Context, challengeID, credentialJSON, action, resourceID string) error
	// Void ends every proof of the names that is unfinished, or finished and not used, as they are no longer whose they
	// were.
	Void(ctx context.Context, names ...Name) (int, error)
}

// Sessions opens sessions, adds to them, and says what each opens.
type Sessions interface {
	// Open opens a session for an account that was just proved, in the transaction that finishes the proof. It refuses
	// an account that may not sign in.
	Open(ctx context.Context, n NewSession) (SignedIn, error)
	// Add gives a session more proofs. Where tenantID is set and its door now opens, the token is for that company.
	Add(ctx context.Context, sid string, proved []SessionProof, tenantID string) (Token, error)
	// Enter gives a token for one company, or for the caller's own space where tenantID is empty. It writes the visit
	// and the audit line. Where the door is closed it refuses, with what is missing.
	Enter(ctx context.Context, sid, tenantID string) (Token, error)
	// Places says what a session opens: every company of the caller's with what each still asks for, and the same for
	// their own space.
	Places(ctx context.Context, sid string) (places []Place, own Missing, err error)
	// Own says what is missing for the caller's own space. With recent, a way proved longer ago than the project's
	// recent_seconds does not count.
	Own(ctx context.Context, sid string, recent bool) (Missing, error)
	// Used says that a session is used inside a company now, by an app of it, so its visit does not run out. It
	// refuses, with what is missing, where the session or its visit is over and the company's door does not open to it.
	// A session that was not in the company yet enters it here, with the visit and the audit line of Enter.
	Used(ctx context.Context, sid, tenantID string) error
}

// Offers turns what is missing into the options a page shows: names, marks and addresses with their middle hidden,
// and of those only what the caller's session may know.
type Offers interface {
	Steps(ctx context.Context, userID string, missing Missing) ([]Step, error)
}

// Accounts makes, finds and closes accounts. It is the only writer of what an account is known by and signs in with, but
// for Merging, which moves the names of one account to another.
type Accounts interface {
	// Holder returns the live identifier that holds a name, or nil when nobody holds it.
	Holder(ctx context.Context, n Name) (*Identifier, error)
	// Make makes an account with its names, and nothing else: it gives it no place in a company, uses up no invitation
	// and makes no company. Whoever calls it does that in the same transaction. It refuses a name somebody holds, and
	// whoever the project does not let sign up, unless n.ByAdmin.
	Make(ctx context.Context, n NewAccount) (*User, error)
	// Add gives an account one more name, for signing in or only for recovery. It marks the name as a company's way
	// where only that company's ways could open the account.
	Add(ctx context.Context, userID string, n Name, use string) (Identifier, error)
	// TakeBack ends every identifier of an address, on whichever account, for the company whose domain it is on. It
	// returns those it ended.
	TakeBack(ctx context.Context, address Name, tenantID, reason string) ([]Identifier, error)
	// DropUnder deletes the passkeys, password, authenticator, addresses and numbers of an account that count as a
	// company's way, and says how many. It ends what hung on them too: the sessions they opened and the app passwords
	// of those addresses. So whoever calls it ends nothing of that a second time.
	DropUnder(ctx context.Context, userID, tenantID string) (int, error)
	// Close closes an account: it ends its sessions, its places and everything only it could use. why is one of
	// EndReasons.
	Close(ctx context.Context, userID, why string) error
}

// Rules reads the rules of companies, and says whose an address is.
type Rules interface {
	// Of returns a company's rule: its own, or the project's default at version 0 where it has set none.
	Of(ctx context.Context, tenantID string) (TenantRule, error)
	// Hold returns the rule with its row locked until the transaction ends. Whoever writes something a rule allows
	// takes it first, so that never crosses with the rule being changed.
	Hold(ctx context.Context, tenantID string) (TenantRule, error)
	// Controller returns the company that verified a domain, or nil when none did.
	Controller(ctx context.Context, domain string) (*Controller, error)
	// Leaves takes somebody who is no longer an active owner off the list of those who may come in past the rule.
	// Where that would empty it, every active owner is named.
	Leaves(ctx context.Context, tenantID, userID string) error
	// PeopleElsewhere says whether anybody is in the company by an address that is not on a domain of its own. The
	// company's own sign-in then asks somebody new whether they have an account here already, before it makes a second
	// one. It names nobody and says no number, as whoever is asked is not signed in.
	PeopleElsewhere(ctx context.Context, tenantID string) (bool, error)
	// ShutOut says how many people of the company could not come in if left were all its own sign-ins that are on. An
	// owner who may come past the rule counts as shut out too: that is for the day nothing else works. The caller holds
	// the rule (Hold).
	ShutOut(ctx context.Context, tenantID string, left []SignInConnection) (int, error)
}

// Members gives and ends places in companies. It is the only writer of them, but for Merging, which moves those of one
// account to another. Each change writes its event and audit line, ends the app sessions that hung on the place, and
// keeps the last active owner where they are.
type Members interface {
	// Join gives somebody a place. Joining twice is joining once. One that was removed may be given again.
	Join(ctx context.Context, p NewPlace) (TenantMembership, error)
	// Move makes a place hang on another of the person's identifiers.
	Move(ctx context.Context, tenantID, userID, identifierID string) error
	// Pause and Restore stop places and open them again, and say how many. reason is one of the Paused words. Restore
	// opens only those that were paused for that reason.
	Pause(ctx context.Context, which Places, reason string) (int, error)
	Restore(ctx context.Context, which Places, reason string) (int, error)
	// Stop suspends one place and keeps all it had: only an admin of the company, or the directory that asked for it,
	// opens it again. It refuses to stop the last active owner. Stopping twice changes nothing.
	Stop(ctx context.Context, tenantID, userID string) error
	// End ends a place.
	End(ctx context.Context, tenantID, userID string) error
}

// Invitations finds and accepts invitations.
type Invitations interface {
	// Waits says whether an open invitation waits for an address.
	Waits(ctx context.Context, address Name) (bool, error)
	// Brings says whether a company brings the holder of an address into a project that makes accounts only for whoever
	// was asked for: by an invitation that waits, or because it lets the people of that domain join.
	Brings(ctx context.Context, address Name) (bool, error)
	// ByToken returns the open invitation a token names, or nil.
	ByToken(ctx context.Context, token string) (*TenantInvitation, error)
	// Accept gives the place an invitation offers to an account that proved the invited address. Accepting twice is
	// accepting once.
	Accept(ctx context.Context, invitationID, userID, identifierID string) (TenantMembership, error)
}

// Connections finds the sign-in of a company's own that speaks for a domain.
type Connections interface {
	// For returns the connection that is on for a verified domain, or nil.
	For(ctx context.Context, domain string) (*SignInConnection, error)
	// Of returns a company's connections, drafts included.
	Of(ctx context.Context, tenantID string) ([]SignInConnection, error)
	// Dropped ends the connections that speak for a domain the company is giving up.
	Dropped(ctx context.Context, tenantID, domainID string) error
}

// Waiting is the joiners a company's directory sent whose address somebody holds from before.
type Waiting interface {
	// Waits says whether a joiner waits for an address.
	Waits(ctx context.Context, address Name) (bool, error)
	// Arrived lets in a joiner who waited for an address, in the transaction that settled whose it is. Whoever settles
	// that calls it: Leaving, when it takes the address back; the proof by which its holder confirms it for the
	// company; and Invitations, when its holder accepts one. Where nobody waits it does nothing.
	Arrived(ctx context.Context, tenantID string, address Name) error
}

// NonHumans is what happens to non-human identities when a person comes or goes.
type NonHumans interface {
	// Left revokes every live key of a company's own identities that somebody first added, one rotated from theirs
	// included, and says how many.
	Left(ctx context.Context, tenantID, userID string) (int, error)
	// Stopped tells the company's admins that keys somebody first added enter nothing while that person is switched
	// off or without the duty.
	Stopped(ctx context.Context, tenantID, userID string) error
	// Owned ends what the identities a person owns may do in a company the person has left.
	Owned(ctx context.Context, tenantID, userID string) error
	// TenantSuspended ends every session of non-human identities in a company that is suspended.
	TenantSuspended(ctx context.Context, tenantID string) error
}

// AppPasswords ends app passwords with what they hang on.
type AppPasswords interface {
	// End ends those of an identifier, and says how many.
	End(ctx context.Context, identifierID string) (int, error)
	// EndIn ends those of every address on a company's domains, when its rule stops allowing them.
	EndIn(ctx context.Context, tenantID string) (int, error)
	// Move gives those of one identifier to another of the same account, when the two come to name one address. A mail app
	// goes on with the password it has.
	Move(ctx context.Context, fromIdentifierID, toIdentifierID string) error
}

// Languages keeps which language a person reads in.
type Languages interface {
	// Heard keeps the language an app was in when a proof of theirs finished, unless they chose one themselves.
	Heard(ctx context.Context, userID, language string) error
	// Choose keeps the language a person chose, which no app changes any more. An empty one takes the choice back, and
	// the next app that is heard decides again. It refuses a tag that names no language.
	Choose(ctx context.Context, userID, language string) error
	// Of returns the language kept for a person, chosen or heard. It is empty where there is none.
	Of(ctx context.Context, userID string) (string, error)
	// Forget drops what is kept, with the account.
	Forget(ctx context.Context, userID string) error
}

// Projects runs work that nobody asked for, such as a sweep, for each project in turn.
type Projects interface {
	// Each runs do once for each live project, with that project in the context. One that fails does not stop the
	// others, and the errors come back joined.
	Each(ctx context.Context, do func(ctx context.Context) error) error
	// With returns the context for work on one project.
	With(ctx context.Context, projectID string) (context.Context, error)
	// Hold returns the context with the project's settings as they are at this moment, and keeps them so until the
	// transaction ends. Whoever saves something the settings decide, such as a company's rule, goes on with the context
	// it returns. Several may hold them at once, and only a write of the settings waits. Outside a transaction it is an
	// error. Accounts and companies are locked before it, never after.
	Hold(ctx context.Context) (context.Context, error)
}

// Ages is what a project's rules say of how old somebody is. A project that draws no lines lets everybody in, and its
// people have no band. Nothing here says anything about a status of an account that has nothing to do with age.
type Ages interface {
	// Age checks the date of birth somebody gives while they sign up, nil for none. child says that the account waits
	// for a parent's consent: it is made with that status, and without a session.
	Age(ctx context.Context, dateOfBirthMs *int64, market string) (child bool, err error)
	// Enter refuses to open or renew a session for somebody whose age, consent or identity check does not let them in
	// yet. n is the session that would be opened. A date of birth that is missing is refused with a ticket to give it
	// with, so the sign-in goes on where it stopped.
	Enter(ctx context.Context, u *User, n NewSession) error
	// Fill puts the age band, and whether they are a minor, on accounts that are about to be shown. Neither is kept, as
	// both follow from the date of birth, the market and the day.
	Fill(ctx context.Context, users ...*User) error
}

// Guardians says who is in whose care. A child who has reached the adult age is in nobody's.
type Guardians interface {
	// Manages says whether parentID is a guardian of a child who is still in their care.
	Manages(ctx context.Context, parentID, childID string) (bool, error)
	// Managed says whether an account is in a guardian's care, so that its holder does not change the ways into it,
	// merge it or say which market it is in. A child without a guardian here is not.
	Managed(ctx context.Context, userID string) (bool, error)
	// HasGuardian says whether anybody is on record as an account's guardian, whatever its holder's age is now. Such an
	// account signs in whomever else the project lets in, as its guardian was let in.
	HasGuardian(ctx context.Context, userID string) (bool, error)
}
