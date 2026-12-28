package account

import (
	"context"
	"encoding/json"
	"time"

	"github.com/elloloop/identity/internal/identity"
)

// Proofs uses up what somebody proved.
type Proofs interface {
	identity.Proofs
	// Taken returns a proof the caller used up already, so that a call sent twice is answered as it was the first time.
	// It is nil for any other proof.
	Taken(ctx context.Context, proofID string) (*identity.Proven, error)
	// Proves returns the names a finished proof of the caller's proves, without using it up or locking it, so that a
	// call can lock the accounts of whoever has them before it takes the proof. It is empty for any other proof, which
	// Take then refuses.
	Proves(ctx context.Context, proofID string) ([]identity.Name, error)
}

// Ending ends sessions.
type Ending interface {
	identity.Ending
	// Unproved deletes the proofs made with identifiers or credentials, ends each session left without one, and says
	// how many ended.
	Unproved(ctx context.Context, projectID string, ids []string, end identity.End) (int, error)
}

// Moving moves places in companies for those who have them.
type Moving interface {
	// SetAddress moves the caller's own place in a company to another address of theirs, where the company's rule takes
	// it. A place that is paused is only asked for by it, and an admin of the company says yes.
	SetAddress(ctx context.Context, tenantID, identifierID string) (identity.Place, error)
}

// Attaching keeps the phones and addresses people attach to an account a company made for them.
type Attaching interface {
	identity.Attaching
	// Of returns the attached logins of accounts.
	Of(ctx context.Context, userIDs ...string) ([]identity.AttachedLogin, error)
}

// Languages keeps the language somebody is written to in.
type Languages interface {
	identity.Languages
	// Of returns the language of an account, or nothing where none is known.
	Of(ctx context.Context, userID string) (string, error)
	// Choose keeps the language a person chose. An empty one takes the choice back.
	Choose(ctx context.Context, userID, language string) error
	Forget(ctx context.Context, userID string) error
}

// Reading reads the caller's own account as their session may read it.
type Reading interface {
	// User returns the account of a session. One that only a company opened has the id, the name, the picture and the
	// address it was proved with.
	User(ctx context.Context, sid string) (*identity.User, error)
}

// Digests makes what is kept in place of an address where the project keeps none.
type Digests interface {
	// Digests returns the digest of a value under each key that lives, the newest first, and the newest key's number.
	Digests(ctx context.Context, value string) (forms []string, newest int32, err error)
	// EndingKey returns the number of the key that is about to go, or 0.
	EndingKey(ctx context.Context) (int32, error)
	// Hold keeps the project's settings as they are until the transaction ends, and returns a context with them. It is
	// the last lock of a transaction.
	Hold(ctx context.Context) (context.Context, error)
}

// PublicMail says which domains are public mail providers', where an address is always the person's own.
type PublicMail interface {
	IsPublicEmailDomain(emailOrDomain string) bool
}

// Access is the project's own word on whom it lets in: its mode, its lists and its switches.
type Access interface {
	// SignIn refuses a name the project keeps out.
	SignIn(ctx context.Context, n identity.Name) error
	// SignUp refuses a name the project makes no account for. invited says that an invitation, a company or an admin
	// asked for the person.
	SignUp(ctx context.Context, n identity.Name, invited bool) error
	// ProvedFirst says that nobody gets a session before an address of theirs is proved.
	ProvedFirst(ctx context.Context) (bool, error)
}

// Family says what a project asks of somebody because of their age.
type Family interface {
	// Market returns a market as it is kept, or refuses one the project draws no lines for.
	Market(ctx context.Context, market string) (string, error)
	// Regate puts an account whose market changed behind a parent's consent, where the new one calls them a child.
	Regate(ctx context.Context, userID string) error
	// Managed says whether an account is one a guardian made and cares for.
	Managed(ctx context.Context, userID string) (bool, error)
	// ManagedAmong returns those of the accounts that Managed says yes to, in one statement.
	ManagedAmong(ctx context.Context, userIDs ...string) (map[string]bool, error)
	// Fill puts the age band on accounts that are about to be shown.
	Fill(ctx context.Context, users ...*identity.User) error
	// KeepsLess says whether the project keeps less about this person because they are a child.
	KeepsLess(ctx context.Context, u *identity.User) (bool, error)
	// Enrols says whether a ticket for a child's passkeys, by what it carries, still puts one on the account.
	Enrols(ctx context.Context, childID string, carried json.RawMessage) (bool, error)
	// ChildrenOf returns the ids of the children somebody looks after.
	ChildrenOf(ctx context.Context, guardianID string) ([]string, error)
	// LeaveChildren ends somebody's care of all their children, in the transaction that deletes their account and before
	// it does. A child whom nobody else's consent covers waits for one again.
	LeaveChildren(ctx context.Context, guardianID string) error
}

// Returns says whether a page is one the project lets a mail lead back to.
type Returns interface {
	Allows(ctx context.Context, address string) (bool, error)
}

// Ceremonies makes and checks the challenges passkeys answer.
type Ceremonies interface {
	// BeginAdd makes the options for one more passkey of an account. label and shown are what the device lists it by.
	BeginAdd(ctx context.Context, userID, label, shown string) (optionsJSON, challengeID string, err error)
	// CheckAdd checks the new passkey. Proven.Spend uses the challenge up and keeps the passkey, through
	// Service.AddPasskey. approves says whether it may approve things.
	CheckAdd(ctx context.Context, challengeID, credentialJSON, userID, device string, approves bool) (identity.Proven, error)
	// BeginNamed asks for one passkey of an account by its id.
	BeginNamed(ctx context.Context, userID, credentialID string) (optionsJSON, challengeID string, err error)
	CheckNamed(ctx context.Context, challengeID, credentialJSON, userID, credentialID string) (identity.Proven, error)
}

// Tickets are signed notes that let somebody without a session do one thing for a short while.
type Tickets interface {
	Mint(ctx context.Context, purpose, userID string, carried json.RawMessage, lasts time.Duration) (string, error)
	// Read returns whom a ticket stands for and what it carries, and ok false for one that is wrong or too old.
	Read(ctx context.Context, purpose, ticket string) (userID string, carried json.RawMessage, ok bool, err error)
}

// Inviter mails somebody the link that sets up an account an admin made for them.
type Inviter interface {
	// Invite makes an account that waits for its holder, and mails them the link.
	Invite(ctx context.Context, email, name, role string) (identity.User, error)
}

// Limiter counts what somebody may do only so often.
type Limiter interface {
	// Allow counts one more of key, and says whether that is still within most in windowMs.
	Allow(ctx context.Context, key string, most int, windowMs int64) (bool, error)
}

// NonHumans looks after the identities of software, which a person may own.
type NonHumans interface {
	// Erased starts the time within which the identities a deleted person owned need another owner. It is called after
	// the account is deleted, in the same transaction.
	Erased(ctx context.Context, userID string) error
}
