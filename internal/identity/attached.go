package identity

import "context"

// AttachedLogin is a phone or an address of a person's own that signs in to an account a company made. It opens that
// account and nothing else. It is no way of the person's own, so the account stays the company's.
//
// LastUsedAtMs is when it was last proved, for a sign-in or when it was added, so it is never 0.
//
// Table: attached_logins
// Proto: identity.v1.AttachedLogin
type AttachedLogin struct {
	ID           string `db:"id"`
	ProjectID    string `db:"project_id"`
	TenantID     string `db:"tenant_id"`
	UserID       string `db:"user_id"`
	Kind         string `db:"kind"`
	Value        string `db:"value"`
	AddedAtMs    int64  `db:"added_at_ms"`
	LastUsedAtMs int64  `db:"last_used_at_ms"`
}

// StopsAtMs is when it stops signing in, unless it is used before that. unusedDays is ProjectWays.AttachedUnusedDays. It
// opens its account until that moment and no longer at it.
func (a AttachedLogin) StopsAtMs(unusedDays int) int64 {
	return a.LastUsedAtMs + int64(unusedDays)*24*60*60*1000
}

// Attaching is the one place attached logins are written. Each write is one transaction with its audit line and the
// message that tells the holder. It writes no event, as the project's listeners know the account by its own names and
// not by what is attached to it. Attaching one, and dropping those of a whole company, take the company's rule row
// first, so attaching and turning the setting off never cross.
type Attaching interface {
	// Attach adds one that a finished proof proved. It is refused for an account no company made, where the rule does
	// not allow that kind, for an address on a domain a company verified, where another account of the same company
	// has it, and for a session without a recent proof of the company's own way.
	Attach(ctx context.Context, userID, proofID string) (AttachedLogin, error)
	// Accounts lists the accounts a proved phone or address is attached to and opens now: the rule allows it, the
	// account is neither suspended nor switched off by the company's directory, and it was used within
	// AttachedUnusedDays. The person's own account is not among them.
	Accounts(ctx context.Context, projectID, kind, value string) ([]AttachedLogin, error)
	// Use stamps one as used just now and returns it. Whoever finishes a proof made with one calls it first, in the
	// same transaction. The row stays locked until that ends, so one that is taken off at the same moment either is
	// refused here, or waits and then ends the session this one opened. It refuses one that opens userID no more.
	Use(ctx context.Context, id, userID string) (AttachedLogin, error)
	// Of returns what is attached to some accounts and still signs in, in the order it was attached. The values are
	// whole. Whoever shows them to somebody else shows Hidden of them.
	Of(ctx context.Context, userIDs ...string) ([]AttachedLogin, error)
	// Remove deletes one, for its holder or an admin, and ends the sessions that have no other proof. by is who asked,
	// as Caller.By gives it. One that is gone already is no error.
	Remove(ctx context.Context, tenantID, userID, id, by string) error
	// Drop deletes every one a change leaves without a reason: a kind the rule no longer allows, a domain a company
	// has verified, an account that was reset or deleted, or one unused for too long. It says how many.
	Drop(ctx context.Context, which Dropped) (int, error)
	// Count says how many Drop would delete, and changes nothing. A company that tries a rule is told it before it
	// saves.
	Count(ctx context.Context, which Dropped) (int, error)
}

// Dropped names what Attaching.Drop deletes: all that match every field that is set. All of them empty is refused.
// UnusedMs is how long one has gone unused, and 0 where that is not asked.
type Dropped struct {
	ProjectID string
	TenantID  string
	UserID    string
	Kind      string
	Domain    string
	UnusedMs  int64
}

// Ending is the one place a session ends, whatever ends it. It writes the end and one audit line with the reason in
// the same transaction. End.Why is one of EndReasons, and a test fails for a writer that ends a session any other way.
// What was opened from a session, such as another app, ends with it. A renewal that is refused writes a log line with
// the same reason, and says to the app only that the session is over.
type Ending interface {
	// Session ends one session. One that is over already is no error, and keeps the reason it ended for.
	Session(ctx context.Context, sid string, end End) error
	// Sessions ends every session of an account, and says how many.
	Sessions(ctx context.Context, projectID, userID string, end End) (int, error)
	// Unproved deletes the proofs made with ways that are gone, and ends the sessions that have none left. It says how
	// many ended. ids are of identifiers, attached logins, passkeys and other credentials. It joins the transaction
	// that took the ways away, whose caller has locked the account. A session with a proof left goes on.
	Unproved(ctx context.Context, projectID string, ids []string, end End) (int, error)
	// Joined has what was proved with one identifier of an account count as proved with another of it, as the two turned
	// out to name the same and only the other stays. Nothing ends. It joins the transaction that makes the two one, whose
	// caller has locked the account.
	Joined(ctx context.Context, projectID, goesID, staysID string) error
}

// End is why a session ended, and who or what ended it. By is as Caller.By gives it: an account, "credential:" and its
// name, or "system" where a time ran out.
type End struct {
	Why string
	By  string
}

// EndReasons are the reasons a session may end for. rule_changed: its company's rule no longer lets it in.
// tenant_suspended: the company it was in was suspended. access_changed: what it was opened by was taken from the
// person, such as a place, a role or a group. key_stopped: a non-human identity's key ended, or enters nothing for now.
// way_unknown: it is from before proofs were kept, and the account has ways of more than one side.
var EndReasons = []string{
	"signed_out", "signed_out_elsewhere", "signed_out_everywhere", "expired", "idle", "renewal_reused",
	"password_changed", "ways_changed", "account_reset", "account_released", "account_merged", "account_closed",
	"account_suspended", "way_taken_back", "attached_removed", "by_staff",
	"rule_changed", "tenant_suspended", "access_changed", "key_stopped", "way_unknown",
}
