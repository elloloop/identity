package identity

import (
	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/refusal"
)

// Refusal is a call refused for something its caller may know. Any other error is a fault: it is logged whole, and the
// caller is told nothing of it.
//
// Say is one sentence for a developer, and holds nothing about anybody. Missing are the steps that would open what was
// refused. The edge turns them into the options a page can offer, and puts them in Detail where that message has a
// field for them, or in MoreProofNeededDetails where there is no Detail. Detail is the contract's own message for this
// refusal, where it has one.
//
// OfUserID is the account whose steps Missing are, where that is not the caller's: the other account of a merge, which
// its holder still has to prove. It is empty for the caller's own.
//
// Tried are the accounts a wrong password was tried on. One address may find several, and the wrong answer counts
// against each of them. Whoever finishes the proof counts it. It is never told to a caller, not even how many there
// were, as that would say who has an account.
//
// Whom is whom the refusal is about, where the call's own token does not say it.
type Refusal struct { //nolint:errname // It is what the caller is told, and an error on the way there.
	Code     connect.Code
	Reason   refusal.Reason
	Say      string
	Missing  Missing
	OfUserID string
	Tried    []string
	Whom     Whom
	Detail   proto.Message
}

// Whom is whom a refusal is about. A sign-in that is refused has no caller yet, and a renewal comes with a refresh token
// alone, so whoever refuses one says here what the log could not know. Whoever answers the call writes it, in the one
// line there is for a refusal. It is never told to a caller.
//
// Why is a word of the server's own that says more than the reason does, such as what ended a session.
type Whom struct {
	UserID   string
	TenantID string
	SID      string
	Why      string
}

func (r *Refusal) Error() string { return r.Say }

// Refuse makes a Refusal.
func Refuse(code connect.Code, reason refusal.Reason, say string) *Refusal {
	return &Refusal{Code: code, Reason: reason, Say: say}
}

// NoSuchDomain, NoSuchConnection and NoSuchInvitation are what a tenant is told of an id that is not one of its own,
// whether nobody has it or another tenant does. The gate and the handlers both say it, so it is written once: nobody
// finds out by trying ids what another tenant has.
func NoSuchDomain() *Refusal {
	return Refuse(connect.CodeNotFound, refusal.DomainUnknown, "The company has no domain with this id.")
}

func NoSuchConnection() *Refusal {
	return Refuse(connect.CodeNotFound, refusal.ConnectionNotFound, "There is no such company sign-in.")
}

func NoSuchInvitation() *Refusal {
	return Refuse(connect.CodeNotFound, refusal.InvitationNotFound, "There is no such invitation.")
}

// With returns the refusal with the contract's message for it.
func (r *Refusal) With(detail proto.Message) *Refusal {
	c := *r
	c.Detail = detail
	return &c
}

// Until returns the refusal with the steps of the caller's that would open what it refused.
func (r *Refusal) Until(missing Missing) *Refusal {
	c := *r
	c.Missing = missing
	c.OfUserID = ""
	return &c
}

// UntilFor returns the refusal with the steps that would open what it refused, where they are steps of another account
// than the caller's.
func (r *Refusal) UntilFor(userID string, missing Missing) *Refusal {
	c := *r
	c.Missing = missing
	c.OfUserID = userID
	return &c
}

// Of returns the refusal with whom it is about.
func (r *Refusal) Of(whom Whom) *Refusal {
	c := *r
	c.Whom = whom
	return &c
}

// OnAccounts returns the refusal with the accounts that the wrong answer it refuses was tried on.
func (r *Refusal) OnAccounts(userIDs ...string) *Refusal {
	c := *r
	c.Tried = userIDs
	return &c
}
