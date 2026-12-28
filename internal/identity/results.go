package identity

import (
	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/refusal"
)

// NewSession is a session to open for an account that was just proved to be the caller's. Where the call came from is
// in the context (CallerOf).
//
// Proved are its proofs, each bound to the identifier or the credential it was made with. TenantID is the company to
// enter at once, where its door opens: nothing is refused when it does not, and the answer says what is missing.
// Recovers says the way it was opened by only gets an account back, so it changes nothing until its hold is over.
type NewSession struct {
	UserID     string
	Proved     []SessionProof
	TenantID   string
	NewAccount bool
	Recovers   bool
}

// SignedIn is a session just opened, as an app's first screen needs it.
//
// Opens is OpensAccount or OpensTenants. Places are the caller's companies with what each still asks for, and Own is
// the same for their own space. TenantID is the company the token is for. OwnWays counts the ways of the caller's own,
// and MarkedWays those that count as a company's. HeldByTenantID is the company whose ways are all the account has.
//
// OwnSteps are the steps of Own as a page offers them (Offers.Steps), and are empty where nothing is missing.
//
// Proto: identity.v1.SignedIn
type SignedIn struct {
	UserID         string
	SID            string
	AccessToken    string
	RefreshToken   string
	ExpiresIn      int64
	Opens          string
	NewAccount     bool
	Places         []Place
	Own            Missing
	OwnSteps       []Step
	TenantID       string
	OwnWays        int
	MarkedWays     int
	NeedsAddress   bool
	HeldByTenantID string
}

// Token is an access token, for a company or for the caller's own space.
type Token struct {
	AccessToken string
	ExpiresIn   int64
	TenantID    string
	Opens       string
}

// Place is one company of the caller's, and what this session still needs to enter it.
//
// Door is empty while the place could be entered, and otherwise why no proof would open it: "not_a_member",
// "address_gone", "ended" or "network". It is "more_proof_needed" while Missing would, and Steps are those of Missing as
// a page offers them (Offers.Steps). Where nothing the person could prove would open it, Steps are one step without an
// option and Shut says why: "network", or "no_way". A place that is paused or suspended says so itself, and has neither.
//
// Proto: identity.v1.UserTenant
type Place struct {
	TenantID        string
	Name            string
	Role            string
	Through         string
	Door            string
	Missing         Missing
	Steps           []Step
	Shut            string
	Paused          bool
	PausedReason    string
	Suspended       bool
	LastEnteredAtMs int64
	EndsAtMs        int64
	LogoURL         string
	Domain          string
}

// Option is one way of a step, as a page offers it. Shown is the address or the number it would use, with its middle
// hidden, and only where the session may know it.
//
// Proto: identity.v1.WayOption
type Option struct {
	Need
	Name    string
	Shown   string
	LogoURL string
}

// Step is one step as a page offers it: any one of its options will do.
//
// Proto: identity.v1.ProofStep
type Step []Option

// NewAccount is an account to make. Names are what it is known by, its main one first. Each was just proved, unless
// Unproved, ByAdmin or TenantID says otherwise. Recovery is one more address that only gets the account back, and nil
// where none was given.
//
// UserID is the id the account gets, where something was already made under it, such as a passkey that names its
// holder. It is empty otherwise, and Accounts.Make makes one. PasswordHash is the digest of the password it starts
// with, checked and made by whoever took the password. It is empty where it starts with none.
//
// TenantID is the company it is made for, by an admin, a directory or that company's sign-in: such an account is the
// company's to open and to take back. Without one it is the person's own. InvitationID names the invitation that lets
// it be made, where the project makes accounts only for the invited. It is not used up here: Invitations.Accept does
// that.
//
// Status is StatusInvited for an account that waits for its holder to set it up, as one does that a company's admin or
// directory makes. It is empty for one that may be used at once, such as one that a company's own sign-in makes for
// whoever is signing in. An account whose holder waits for a parent's consent is found out from DateOfBirthMs and Market (Ages.Age), and
// not asked for here. Market is the country whose rules on age hold, and is empty where nobody named one.
//
// Unproved says that somebody typed Names while they signed up and proved none, so whoever proves one takes it.
// Anonymous says that the account has no name at all, and Names are then empty. ByAdmin says that an admin, a directory
// or a guardian makes it: its Names are this account's to sign in with, though nobody proved them yet. The project's
// rule on who may sign up is about people who come by themselves, so it is not asked then, nor where TenantID is set.
type NewAccount struct {
	UserID        string
	Names         []Name
	Recovery      *Name
	Profile       Profile
	PasswordHash  string
	TenantID      string
	Language      string
	DateOfBirthMs *int64
	Market        string
	InvitationID  string
	Status        string
	Unproved      bool
	Anonymous     bool
	ByAdmin       bool
}

// NewPlace is a place in a company to give somebody. IdentifierID is what they belong by, and is empty for a
// non-human identity. Source is one of the By words, such as ByInvitation. EndsAtMs is when the place ends by itself,
// and 0 for never, or for the end that the company's rule gives a guest.
type NewPlace struct {
	TenantID     string
	UserID       string
	IdentifierID string
	Source       string
	Role         string
	Duties       []string
	EndsAtMs     int64
}

// Places names the places in companies that a change is about: all that match every field that is set. All of them
// empty is refused.
type Places struct {
	TenantID     string
	UserID       string
	IdentifierID string
	// NotTenantID leaves out one company, such as the one whose rule no longer lets its addresses be used elsewhere.
	NotTenantID string
}

// Controller is the company an address belongs to, because it verified the address's domain. DomainID and Domain are
// the domain people are kept under: the one an alias stands for.
type Controller struct {
	TenantID     string
	DomainID     string
	Domain       string
	VerifiedAtMs int64
	Rule         TenantRule
	// MailboxesHere says that the mailboxes on the domain that was asked for open with this login. So a code or a link
	// that is sent there proves nothing, and none is. An alias has a mark of its own.
	MailboxesHere bool
}

// NoSignUp refuses somebody who would sign up with an address on the company's domain where its mailboxes open with
// this login: nobody could prove that address, as only whoever is in the account already reads the mail there. The
// company makes the accounts for its addresses. It says this of the domain, whoever has the address.
func (c *Controller) NoSignUp() error {
	if c == nil || !c.MailboxesHere {
		return nil
	}
	return Refuse(connect.CodeFailedPrecondition, refusal.MailboxBehindLogin,
		"The company on this domain makes the accounts for its addresses. Ask one of its admins for yours.")
}
