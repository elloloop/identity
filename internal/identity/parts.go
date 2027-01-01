package identity

import (
	"context"
	"encoding/json"
	"slices"
)

// ProjectWays is the "ways" section of a project's settings: what its owner allows for everybody. A company may only
// narrow it. DescribeProjectSettings lists each value, what it may be and what it starts as, for the project's own
// owners; AdminDescribeProjectSettings does for the host. So a product for companies, for families or for people who
// stay unnamed differs in these values and in nothing else. A new project starts with the values the host's server
// settings give, copied once: nothing is shared between two projects after that.
//
// Companies says who may make a company: "none" (the product has none), "people" (anybody, such as a founder or a
// parent) or "staff" (only the product's staff, such as for schools). DomainsVerifiedBy is "companies", by a DNS
// record, or "staff". DefaultRule is the rule a company starts with, and AdminsMayChange the fields its own admins
// may change: none, and only the project's staff set it.
//
// MailDomains are the project's own domains under which its mail service gives a company one, such as
// mail.product.example for acme.mail.product.example. None at the start. No company claims one of them or one under it.
//
// OwnAddresses is "any", or "public_mail": then only an address at a public mail provider counts as a person's own.
// Any other is treated as somebody's, such as an employer's, whether or not a company here has verified it: it signs
// nobody in by itself, is added to an account that has a way of its own, and enters only the company on its domain.
// AddressInTokens and AddressesListed can be turned off, where nobody is to be named: no token, no list of members
// and no list of the caller's companies then carries an address, and no service is told the address or the name of whom
// a program acts for. AddressesKept is "all", or "digest_of_work": then
// an address that is not a person's own is kept only as its domain and a keyed digest, enough to tell one holder
// from another and to know the company, and nothing that can be read back or mailed. That goes for every place an
// address is written: identifiers, proof_attempts, audit_events and directory_people. Nobody is invited to a company
// by such an address there: people join by proving one. The person types the address each time it is proved. The key
// is a secret of the project, kept encrypted with the server's key, so the tables alone give nobody a name. Two keys
// live at most, and every lookup digests under both, so a new key never lets two people hold one address
// (identifiers.value_key_version). The domain stays readable, which is what makes the key worth guarding.
//
// BasicAuth is "app_passwords", or "tenant_password_too": then, for an address a company controls and whose company
// asks for one step, a password that counts as that company's way may serve where an app knows only an address and
// a password. A password of the person's own, one with no such mark, never does. NonHumanKeyMaxAgeSeconds is the longest a key
// of a non-human identity may live, whoever it is of. RuleTriesADay is how many tries of a rule a company is answered
// in a day. TenantApps is how many apps of its own a company may add for its people to open with their login: 10, and
// 0 for none. AttachedUnusedDays is how long an attached phone or address may go unused before it stops signing in: 90.
// MergeAccounts lets a person merge two accounts of their own. It is off until the project's owner turns it on, as a
// product that does not act on user.merged loses what it kept under the account that went.
//
// Check is run by every writer of a project's settings. It refuses a change that would leave a company nobody could
// enter, and counts them for a try.
type ProjectWays struct {
	Allowed                    []string        `json:"allowed"`
	TwoSteps                   bool            `json:"two_steps"`
	MaxEmails                  int             `json:"max_emails"`
	MaxPhones                  int             `json:"max_phones"`
	MaxProviders               int             `json:"max_providers"`
	AppPasswords               bool            `json:"app_passwords"`
	BasicAuth                  string          `json:"basic_auth"`
	Companies                  string          `json:"companies"`
	DomainsVerifiedBy          string          `json:"domains_verified_by"`
	CompanySignIn              bool            `json:"company_sign_in"`
	DefaultRule                json.RawMessage `json:"default_rule"`
	AdminsMayChange            []string        `json:"admins_may_change"`
	OwnAddresses               string          `json:"own_addresses"`
	AddressInTokens            bool            `json:"address_in_tokens"`
	AddressesListed            bool            `json:"addresses_listed"`
	AddressesKept              string          `json:"addresses_kept"`
	DomainAddressesBeforeStaff int             `json:"domain_addresses_before_staff"`
	DirectoryHoldAbove         int             `json:"directory_hold_above"`
	NonHumanKeyMaxAgeSeconds   int64           `json:"non_human_key_max_age_seconds"`
	RuleTriesADay              int             `json:"rule_tries_a_day"`
	TenantApps                 int             `json:"tenant_apps"`
	MailDomains                []string        `json:"mail_domains"`
	AttachedUnusedDays         int             `json:"attached_unused_days"`
	MergeAccounts              bool            `json:"merge_accounts"`
	Programs                   ProgramSettings `json:"programs"`
	Times                      Times           `json:"times"`
}

// RecoversByAddress reports whether an account may have an address that only gets it back. One address is the one to
// sign in with. An account is got back by another one, with a code that goes to it.
func (w ProjectWays) RecoversByAddress() bool {
	return w.MaxEmails > 1 && slices.Contains(w.Allowed, WayEmailCode)
}

// LongestReplaySeconds is the most a project may set Times.ReplaySeconds to. Whoever writes down that something was used
// too long ago to come again goes by it.
const LongestReplaySeconds = 600

// MostLostAnswers is how often the answer to one refresh token may be lost: of a session, a program or an app alike. Each
// time the token comes late and is answered anew counts once, however many tokens are taken back then. Once it was lost
// that often, the next time the token comes late it is a copy. An answer is seldom lost twice, while whoever has an old
// copy could else take new tokens with it without end, and each of them is a row that stays.
const MostLostAnswers = 10

// Times are the waits and lifetimes a project may set. Each has the value it starts with.
type Times struct {
	// RecentSeconds is how new one of the person's own ways must be for a change to the ways in. 900.
	RecentSeconds int64 `json:"recent_seconds"`
	// ProofSeconds is how long a started proof may be answered, and OneCallSeconds how long a finished one serves its
	// one call. 600 and 900.
	ProofSeconds   int64 `json:"proof_seconds"`
	OneCallSeconds int64 `json:"one_call_seconds"`
	// ReplaySeconds is how long the same answer gets the same session again, and how long a refresh token that was used
	// is answered again with both answers going on. At 0 no refresh token is answered a second time, not even one whose
	// answer was lost. 60, and LongestReplaySeconds at most.
	ReplaySeconds int64 `json:"replay_seconds"`
	// TenantTokenSeconds is how long a company's token lasts, and TenantAccountTokenSeconds one for an account a
	// company made. 300 and 60.
	TenantTokenSeconds        int64 `json:"tenant_token_seconds"`
	TenantAccountTokenSeconds int64 `json:"tenant_account_token_seconds"`
	// NewAddressDays is how long a password still finds the account by an address that was taken back, so its owner
	// can sign in and add another. 30. After that only a passkey or another name of the account opens it.
	NewAddressDays int `json:"new_address_days"`
	// BreakGlassSeconds is how long the token of an owner who came in past the rule lasts. 900.
	BreakGlassSeconds int64 `json:"break_glass_seconds"`
	// DirectoryHoldSeconds is the time over which a directory's leavers are counted against its limit. 600.
	DirectoryHoldSeconds int64 `json:"directory_hold_seconds"`
	// DirectoryTokenBeforeSeconds is how long the token a directory used until now works on once a new one was made, so
	// nobody has to change both sides at one moment. 86400, and 0 for not at all.
	DirectoryTokenBeforeSeconds int64 `json:"directory_token_before_seconds"`
	// ProofKeptSeconds is how long an ended proof is kept, and EventsKeptDays a delivered event. 86400 and 30.
	ProofKeptSeconds int64 `json:"proof_kept_seconds"`
	EventsKeptDays   int   `json:"events_kept_days"`
	// RequestKeptSeconds is how long a call's client_request_id is remembered, so a repeat does nothing twice. 86400.
	RequestKeptSeconds int64 `json:"request_kept_seconds"`
	// SetupCodeSeconds is how long a set-up code lasts that an admin hands to a person with no mailbox. 3600.
	SetupCodeSeconds int64 `json:"setup_code_seconds"`
	// AuditKeptDays is how long an audit event is kept. 400.
	AuditKeptDays int `json:"audit_kept_days"`
	// DigestKeyDays is how long the digest key from before lives once a new one came. 90.
	DigestKeyDays int `json:"digest_key_days"`
	// PhoneQuietDays is how long a phone may go unused before it needs a second way. 90.
	PhoneQuietDays int `json:"phone_quiet_days"`
	// RecoveryHoldDays is how long a session that got the account back changes nothing. 7.
	RecoveryHoldDays int `json:"recovery_hold_days"`
}

// Claims are what an access token says that this design adds, changes or decides by. Email is the address the person
// belongs to this company by, never their main one. It is empty when they belong by a name or a phone, and where the
// project keeps addresses out of tokens. EmailVerified is true whenever Email is set, as an address somebody belongs
// by is proved.
//
// Role is the account's role in its own project, as a token already says today: "admin", or empty. Kind says what
// the account is, one of the Claim words: "person", "child" for one a parent manages, "non_human" or "anonymous".
// Gate decides by both, so neither needs a read. In the token itself the claim "kind" stays "human" or "non_human",
// because every verifier refuses a word it does not know. "anonymous" and "child" are claims of their own beside
// it, each there only when true, and Kind is worked out from the three.
//
// Opens is "account" or "tenants": whether the session behind the token has the person's own space open. It is on
// every token that opens anything, a non-human identity's included, which is always "account". A service that serves
// what is the person's own, whatever Tenant says, refuses "tenants". The gateway's and every service's own copy of
// these claims carries it, and a test in each such service proves the refusal.
//
// TenantRole is the person's role in the tenant the token names, and is left out of a token that names none.
// TenantDuties are an admin's duties, left out when they have all. BreakGlass marks the short token of an owner who
// came in past the rule, and is left out of any other: it passes only the rows of Asks that have Glass, and every
// other service refuses it.
//
// AMR and AuthTime come only from the proofs that counted at this token's door: for a company, those its rule took;
// for no company, the person's own. So a fresh code from a company's mailbox never looks like a recent sign-in in
// their own space, and a second step another company controls is not claimed here.
//
// Purpose marks a token that opens nothing yet, which every service already refuses.
type Claims struct {
	Role          string   `json:"role"`
	Kind          string   `json:"kind"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	Tenant        string   `json:"tenant"`
	TenantRole    string   `json:"tenant_role"`
	TenantDuties  []string `json:"tenant_duties"`
	BreakGlass    bool     `json:"break_glass"`
	Opens         string   `json:"opens"`
	AMR           []string `json:"amr"`
	AuthTime      int64    `json:"auth_time"`
	Purpose       string   `json:"purpose"`
}

// Event is what a project's listeners are told. Its types are EventTypes. rule.shuts_out goes to each other company
// whose guests a saved rule paused, with how many of its own in Count and no names. directory.waits tells the holder
// of an address from before that its company's directory has a joiner waiting for it. non_human.key_stopped tells a
// company's admins that keys enter nothing because the person who first added them is switched off or lost that
// duty. Address is only ever the one that company knows, and is empty where the project keeps addresses out of
// tokens. People keeps its own list of members in step from these, so a call that was cut short between the two is
// put right.
//
// MergedIntoUserID is only in user.merged: the account that stays, while UserID is the one that went into it. A
// listener moves what it kept under UserID there. NonHumanID is only in non_human.key_revoked and
// non_human.key_stopped: the identity whose keys these are. For a company's own, TenantID is that company, whose owners
// and admins are told, and UserID whoever first added the keys. For a person's, TenantID is empty, and UserID the owner,
// who is told. Both fields are left out of every other event.
//
// In guardian.added and guardian.removed UserID is the guardian who came or went. The child is not named, as no field
// says that an account is a child's.
type Event struct {
	ID               string `json:"id"`
	Type             string `json:"type"`
	ProjectID        string `json:"project_id"`
	TenantID         string `json:"tenant_id"`
	UserID           string `json:"user_id"`
	Role             string `json:"role"`
	Address          string `json:"address"`
	Count            int    `json:"count"`
	AtMs             int64  `json:"at_ms"`
	MergedIntoUserID string `json:"merged_into_user_id,omitempty"`
	NonHumanID       string `json:"non_human_id,omitempty"`
	ClientID         string `json:"client_id,omitempty"`
	Resource         string `json:"resource,omitempty"`
	GrantID          string `json:"grant_id,omitempty"`
}

// EventTypes are the types this design adds to what listeners are told. DescribeProjectSettings lists them with the
// ones from before, and a test fails for an event of a type that is not listed.
var EventTypes = []string{
	"member.joined", "member.removed", "member.paused", "member.restored", "member.suspended", "member.ended",
	"address.taken_back", "address.offered", "address.given", "user.merged", "domain.verified", "domain.removed",
	"rule.changed", "rule.shuts_out", "sign_in.changed", "directory.held", "directory.waits", "break_glass.used",
	"break_glass.named", "account.release_asked", "account.released", "domain.mailboxes_changed", "member.ends_soon", "guardian.added",
	"guardian.removed", "non_human.key_revoked", "non_human.key_stopped",
	"address.unreachable", "invitation.reported", "invitations.held", "sender.not_ready", "sign_in.failing",
	"sign_in.ending",
	"program.connected", "program.ended", "program.asked", "program.decided",
}

// AuditEventTypes are the types this design adds to the audit list, and some from before that it writes too. Every type
// of pkg/audit stays valid beside them, such as those of the non-human identities and of signing in: Events.Audit takes
// a type that is in either, and refuses any other. A company reads the lines written with its id.
//
// operator_call is one call of the host's staff, whatever became of it, under the name of whoever made it. sign_up is
// an account that somebody made or was given.
var AuditEventTypes = []string{
	"entered", "refused", "call_refused", "rule_changed", "rule_tried", "connection_changed", "directory_changed",
	"domain_changed", "member_changed", "address_taken_back", "address_given", "address_kept", "guardian_changed", "release_asked", "account_released", "break_glass",
	"staff_change", "owner_appointed", "look_changed", "words_changed", "invitation_reported",
	"app_changed", "app_opened", "app_refused", "app_closed",
	"login_attached", "attached_removed", "session_ended",
	"operator_call", "sign_up", "account_merged", "app_password_made", "app_password_ended", "user_invited",
	"directory_phone_match", "tenant_created", "tenant_suspended", "tenant_restored", "tenant_ownership_transferred",
	"domain_join_set", "group_changed",
	"program_connected", "program_ended", "program_refused", "program_decided", "program_token_made",
	"program_renewal_reused", "program_service_changed",
}

// Visitor is everything a decision at a door needs, read in one query. ControlledBy names, for each identifier, the
// company whose verified domain it is on now, ControlledSince when that domain was verified, and ControllerRules the
// rule of each such company: how its addresses are proved, and where they may be used. UnderTenant are the account's
// passkeys, password and authenticator that count as a company's way. ManagedChild says the account is a child that
// a member of this company manages. Attached are the phones and addresses attached to an account a company made.
// Network is where the call came from.
//
// MailboxesHere names each identifier whose mailbox opens with this login: no code goes there. GroupIDs are the groups
// of the company that the account is in, by which a rule for one group is found.
//
// UserID is the account at the door, and Kind what it is, one of the Claim words. Credentials are the ways it has
// beside its names, each once, whoever's they count as: so its ways are counted, and a page says "add one" only of
// what the person does not have. Connections names, for each identifier on a domain that a company's own sign-in is on
// for, that connection. PublicMail has the identifiers whose address is at a public mail provider, each with true. All
// four are filled by whoever makes a Visitor. An identifier that is not in one of the maps is on no company's domain,
// has no company's sign-in or is at no public mail provider.
type Visitor struct {
	UserID          string
	Kind            string
	Membership      TenantMembership
	Rule            TenantRule
	Project         ProjectWays
	Identifiers     []Identifier
	ControlledBy    map[string]string
	ControlledSince map[string]int64
	ControllerRules map[string]TenantRule
	Connections     map[string]string
	PublicMail      map[string]bool
	MailboxesHere   map[string]bool
	GroupIDs        []string
	Credentials     []Credential
	UnderTenant     []CredentialUnderTenant
	Attached        []AttachedLogin
	Proofs          []SessionProof
	Visit           TenantVisit
	ManagedChild    bool
	Network         string
	NowMs           int64
}

// Credential is one way an account has beside its names. Kind is a kind of CredentialUnderTenant: "password", "passkey",
// "authenticator" or "recovery_codes". ID is a passkey's, and empty for the others, of which an account has one.
type Credential struct {
	Kind string
	ID   string
}

// Missing is what a session still has to prove. Every step is needed, and any one way of a step will do. A step with no
// way in it is one that nothing would do: whoever shows a Missing that has one says that this cannot be opened from
// here, and offers nothing, not even the other steps. An empty Missing asks for nothing.
type Missing [][]Need

// Need is one way of a step. Source is the provider's name for WayProvider, such as "google", and the connection's id
// for WayCompany. IdentifierID is the one address, number, name or attached login that will do, and is empty for a way
// that proves the account whatever it is made with. CallingCodes are the countries a phone may be of, where the rule
// names some. Add says that the person has none yet, and adds one first.
type Need struct {
	Way          string
	Source       string
	IdentifierID string
	CallingCodes []string
	Add          bool
}

// Named is what a request names that Gate compares with its caller. It is read by an accessor generated from the
// contract for each request message, so no handler can forget it and a new call gets it without anybody writing it.
// The accessor reads the messages inside a request too, such as the connection a request carries. Each field is filled
// from the request's fields of that meaning, by their names in the contract, and is empty where the request has none or
// has it empty.
//
// UserID is the person acted on, and Address an address whose holder is. OwnerUserID is the person whose non-human
// identities a list or a suspension names. ChildUserID is a managed child the request names. DomainIDs, InvitationID
// and ConnectionID must each be the tenant's: a call that makes one domain an alias of another names two. GrantRole
// is a role the call would give. Ticket is a ticket carried in the request. Reason is why the call is made, as it was
// sent: nil where the request has no field for one, and an empty text where it has and nobody filled it. Sets are the
// fields of the request that are filled and that some row keeps for owners, for staff, for the project's admins or for
// a person.
type Named struct {
	ProjectID    string
	TenantID     string
	NonHumanID   string
	UserID       string
	Address      string
	OwnerUserID  string
	ChildUserID  string
	DomainIDs    []string
	InvitationID string
	ConnectionID string
	GrantRole    string
	Ticket       string
	Reason       *string
	Sets         []string
}

// What a request may name of a tenant's own.
const (
	NamedDomain     = "domain"
	NamedInvitation = "invitation"
	NamedConnection = "connection"
)

// Seen is what Gate reads about what a request names, in one query, where the token cannot say it. Every id is
// looked up inside the token's project and nowhere else, as every key begins with the project.
//
// TenantState is "live", "suspended" or "latent", and HasMembers says whether anybody belongs to it. Elsewhere is which
// of what is named is another tenant's: NamedDomain, NamedInvitation, NamedConnection, or empty. One that nobody has
// passes: the handler answers for it, and a call that removed it and is sent again is answered as the first was. TargetRole and
// TargetDuties are the place, in that tenant, of the person named, or the role an invitation named carries.
// ManagesChild says the child named is the caller's, and AwaitsConsent that the child waits for this caller's consent.
// NonHumanOwner and NonHumanTenant say whose the identity named is, NonHumanOutranks that it holds a role above the
// caller's own, in the project or in some tenant, and SuspendedFromAbove that somebody who stands above the caller
// suspended it. ProjectRole is the caller's role in the project named. MayAddNonHuman is what the tenant's rule says of
// bringing one in. AdminRolesAllowed is the project's word on a non-human identity holding an admin role. InHold says
// the session is in a recovery hold.
type Seen struct {
	TenantState        string
	HasMembers         bool
	Elsewhere          string
	TargetRole         string
	TargetDuties       []string
	ManagesChild       bool
	AwaitsConsent      bool
	NonHumanOwner      string
	NonHumanTenant     string
	NonHumanOutranks   bool
	SuspendedFromAbove bool
	ProjectRole        string
	MayAddNonHuman     string
	AdminRolesAllowed  bool
	InHold             bool
}

// Prover runs one way of proving: it asks, then checks the answer. There is one for each way, and a new way is a new
// one in its own file. The calls that stay from before this design run on these too, so they keep the same rules.
//
// Neither runs inside a transaction, as each may wait for a relay or a provider. Ask sends the code or makes the
// challenge, and returns the attempt as it is to be kept. Check reads an answer. A wrong one is a Refusal, and whoever
// called counts it against the attempt. Check writes nothing itself: what a right answer uses up is Proven.Spend.
type Prover interface {
	Way() string
	Ask(ctx context.Context, a ProofAttempt, s Start) (Asked, error)
	Check(ctx context.Context, a ProofAttempt, answer Answer) (Proven, error)
}

// Taken counts what taking addresses back ended.
type Taken struct {
	Addresses          int
	SessionsEnded      int
	InvitationsRevoked int
	AppPasswordsEnded  int
	CredentialsDeleted int
	PlacesPaused       int
	KeysRevoked        int
	AccountsClosed     int
}

// Leaving is the one place an address is taken back, whoever asks: an admin, the directory, a domain given up, or
// the company deleting the account it made. All of it is one transaction, with the events in it.
//
// It takes the address from every identifier that holds or names it, on whichever account. It voids proofs of it
// that are unfinished or unused, revokes open invitations to it, ends its app passwords, and pauses the places in
// other companies that hung on it. A company's last active owner is not paused.
//
// A passkey, password, authenticator, address or number on that account that counted as this company's way is
// deleted. It is never made the person's own: the company could have planted it. Then the sessions that have no
// proof left end. An account that is left with no way in at all is closed, and the person is told at the address
// that went. So an account only this company could ever open goes with its address, whatever was added to it. What
// was attached to an account the company made is deleted with the account, or when the company resets it.
//
// On the company's own non-human identities, every live key the leaver first added is revoked, also one rotated
// from theirs. A joiner the directory had waiting for the address gets the company's account at once. Whoever stops
// being an active owner leaves the rule's list of those who may come in past it, and where that would empty it,
// every active owner is named.
//
// A call that carries a client_request_id is answered from client_requests when it comes again, and takes nothing
// more: by then the address may be somebody else's.
type Leaving interface {
	// Names takes back names of the company's in the form they are kept in, together: a project that keeps digests has
	// nothing else to name an address by. A domain that is given up goes this way. None does nothing.
	Names(ctx context.Context, tenantID, reason, by string, names ...Name) (Taken, error)
	// Person takes back every address an account has on the company's domains.
	Person(ctx context.Context, tenantID, userID, reason, by string) (Taken, error)
	// Suspend switches a person off for the company's directory: their place is suspended, their addresses on its
	// domains stop signing in, and places elsewhere that hang on them are paused. Sessions that only those addresses
	// opened end. On the company's own non-human identities, the keys they first added enter nothing while they are
	// off, and the company's admins are told. Nothing is freed or deleted.
	Suspend(ctx context.Context, tenantID, userID, by string) error
	// Resume undoes Suspend: nothing was freed, so nothing can have gone to somebody else. A place the person moved
	// to another address meanwhile stays where they moved it.
	Resume(ctx context.Context, tenantID, userID string) error
}
