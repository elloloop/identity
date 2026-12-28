// Package identity holds what identity keeps for this design, and the parts that decide on it.
package identity

import "encoding/json"

// Identifier is one thing that names an account. Nobody else in the project can hold it while it is theirs. An address
// has one holder: the account with its email identifier. One that was never proved leaves for whoever proves it, so
// nobody can sit on another person's address. One that a company offered signs nothing in until the person takes it.
// One held from before its company came enters nothing of that company until its holder proves it again.
//
// Table: identifiers
// Proto: identity.v1.Identifier
type Identifier struct {
	ID                  string `db:"id"`
	ProjectID           string `db:"project_id"`
	UserID              string `db:"user_id"`
	Kind                string `db:"kind"`
	Value               string `db:"value"`
	Source              string `db:"source"`
	Address             string `db:"address"`
	Domain              string `db:"domain"`
	Use                 string `db:"use"`
	IsMain              bool   `db:"is_main"`
	State               string `db:"state"`
	AddedAtMs           int64  `db:"added_at_ms"`
	ProvedAtMs          int64  `db:"proved_at_ms"`
	LastUsedAtMs        int64  `db:"last_used_at_ms"`
	HoldStartedAtMs     int64  `db:"hold_started_at_ms"`
	TakenBackAtMs       int64  `db:"taken_back_at_ms"`
	TakenBackByTenantID string `db:"taken_back_by_tenant_id"`
	TakenBackReason     string `db:"taken_back_reason"`
	Findable            bool   `db:"findable"`
	OfferedByTenantID   string `db:"offered_by_tenant_id"`
	OfferMovesPlace     bool   `db:"offer_moves_place"`
	SuspendedAtMs       int64  `db:"suspended_at_ms"`
	ValueKeyVersion     int32  `db:"value_key_version"`
}

// ProofAttempt is one proof somebody started. A finished one serves once: a session, or a call that takes it.
// Finishing is one write that names the state it read, so the same answer sent twice at once finishes it once: a code,
// a link and a passkey's answer alike.
// CodeStep is the step an authenticator code was for: the table lets one proof of an account finish on a step, so
// the same code is never taken twice. A recovery code is spent in the transaction that finishes its proof.
//
// Table: proof_attempts
// Proto: identity.v1.StartProofResponse
type ProofAttempt struct {
	ID             string          `db:"id"`
	ProjectID      string          `db:"project_id"`
	Use            string          `db:"use"`
	Way            string          `db:"way"`
	UserID         string          `db:"user_id"`
	SID            string          `db:"sid"`
	TenantID       string          `db:"tenant_id"`
	Kind           string          `db:"kind"`
	Value          string          `db:"value"`
	Source         string          `db:"source"`
	AfterAttemptID string          `db:"after_attempt_id"`
	SecretSHA256   []byte          `db:"secret_sha256"`
	Challenge      json.RawMessage `db:"challenge"`
	WrongAnswers   int32           `db:"wrong_answers"`
	TwoSteps       bool            `db:"two_steps"`
	CreatedAtMs    int64           `db:"created_at_ms"`
	ExpiresAtMs    int64           `db:"expires_at_ms"`
	ProvedAtMs     int64           `db:"proved_at_ms"`
	UsedAtMs       int64           `db:"used_at_ms"`
	Language       string          `db:"language"`
	CodeStep       int64           `db:"code_step"`
}

// SessionProof is one thing a session has proved. Taking an identifier back deletes its proofs, and one written at
// the same moment does not count, as the identifier is read with it. A session with no proof left ends.
//
// Table: session_proofs
type SessionProof struct {
	ProjectID    string `db:"project_id"`
	SID          string `db:"sid"`
	AttemptID    string `db:"attempt_id"`
	IdentifierID string `db:"identifier_id"`
	CredentialID string `db:"credential_id"`
	Way          string `db:"way"`
	Source       string `db:"source"`
	TwoSteps     bool   `db:"two_steps"`
	ProvedAtMs   int64  `db:"proved_at_ms"`
}

// CredentialUnderTenant marks a password, passkey, authenticator, address or number that was added while only one
// company's ways could open the account. It counts as that company's way, so such an account gains no way of its own
// by itself. Added again from a way of the person's own, it is theirs. When the company takes its addresses back, it
// is deleted: it never becomes the person's own unless the company lets the account go.
//
// Table: credentials_under_tenant
type CredentialUnderTenant struct {
	ProjectID        string `db:"project_id"`
	UserID           string `db:"user_id"`
	Kind             string `db:"kind"`
	CredentialID     string `db:"credential_id"`
	TenantID         string `db:"tenant_id"`
	AddedAtMs        int64  `db:"added_at_ms"`
	ReleaseAskedAtMs int64  `db:"release_asked_at_ms"`
}

// TenantVisit is one session inside one company.
//
// EnteredAtMs is when the company's rule last let the session in, and 0 once the visit was ended. LastUsedAtMs is when
// the session was last in there, by a token for the company or an app of it, and 0 for never: the idle time of the
// company's rule counts from it. GlassBrokenAtMs is when a named owner came in past the rule, and 0 where they came in
// by it. EndedAtMs is when the visit was ended, by an admin, by a changed rule or with the place, and 0 for never. What
// the session had proved by then counts no more at this company's door, also after it entered anew.
//
// Table: tenant_visits
type TenantVisit struct {
	ProjectID       string `db:"project_id"`
	SID             string `db:"sid"`
	TenantID        string `db:"tenant_id"`
	MembershipID    string `db:"membership_id"`
	EnteredAtMs     int64  `db:"entered_at_ms"`
	LastUsedAtMs    int64  `db:"last_used_at_ms"`
	GlassBrokenAtMs int64  `db:"break_glass_at_ms"`
	EndedAtMs       int64  `db:"ended_at_ms"`
}

// Domain is a domain a company says is its own. Only a verified one makes its addresses the company's. One that is an
// alias of another holds the same people: a name on it is the same address as on the other.
//
// MailboxesHere says that whoever signs in opens the mailboxes on the domain with it, as where the product runs the
// company's mail. A code sent there would prove nothing, so none is. MailboxesSaidBy is who said so, one of the
// Mailboxes words.
//
// Table: domains
// Proto: identity.v1.Domain
type Domain struct {
	ID                 string `db:"id"`
	ProjectID          string `db:"project_id"`
	TenantID           string `db:"tenant_id"`
	Domain             string `db:"domain"`
	VerificationMethod string `db:"verification_method"`
	Status             string `db:"status"`
	VerifiedAtMs       int64  `db:"verified_at_ms"`
	AllowJoin          bool   `db:"allow_join"`
	AliasOfDomainID    string `db:"alias_of_domain_id"`
	LegacyTxtChallenge bool   `db:"legacy_txt_challenge"`
	MailboxesHere      bool   `db:"mailboxes_here"`
	MailboxesSaidBy    string `db:"mailboxes_said_by"`
	CreatedAtMs        int64  `db:"created_at_ms"`
	UpdatedAtMs        int64  `db:"updated_at_ms"`
}

// TenantRule is how one company lets people in. Members, Guests, Ours and Children hold a DoorRule each, NonHuman a
// NonHumanRule, Programs a ProgramRule, and Groups a list of GroupRule.
//
// Table: tenant_rules
// Proto: identity.v1.TenantRule
type TenantRule struct {
	ProjectID                string          `db:"project_id"`
	TenantID                 string          `db:"tenant_id"`
	Members                  json.RawMessage `db:"members"`
	Guests                   json.RawMessage `db:"guests"`
	GuestsAllowed            bool            `db:"guests_allowed"`
	GuestsElsewhere          string          `db:"guests_elsewhere"`
	GuestsElsewhereTenantIDs []string        `db:"guests_elsewhere_tenant_ids"`
	GuestsEndAfterDays       int32           `db:"guests_end_after_days"`
	Children                 json.RawMessage `db:"children"`
	BreakGlassUserIDs        []string        `db:"break_glass_user_ids"`
	AppPasswordsAllowed      bool            `db:"app_passwords_allowed"`
	PasswordMinLength        int32           `db:"password_min_length"`
	Ours                     json.RawMessage `db:"ours"`
	AddressWays              []string        `db:"address_ways"`
	AddressProviders         []string        `db:"address_providers"`
	NonHuman                 json.RawMessage `db:"non_human"`
	Programs                 json.RawMessage `db:"programs"`
	Groups                   json.RawMessage `db:"groups"`
	AdminsMayChange          []string        `db:"admins_may_change"`
	AttachedPhonesAllowed    bool            `db:"attached_phones_allowed"`
	AttachedAddressesAllowed bool            `db:"attached_addresses_allowed"`
	Version                  int64           `db:"version"`
	UpdatedBy                string          `db:"updated_by"`
	UpdatedAtMs              int64           `db:"updated_at_ms"`
}

// SignInConnection is a company's own identity provider.
//
// Table: sign_in_connections
// Proto: identity.v1.SignInConnection
type SignInConnection struct {
	ID              string          `db:"id"`
	ProjectID       string          `db:"project_id"`
	TenantID        string          `db:"tenant_id"`
	Name            string          `db:"name"`
	Protocol        string          `db:"protocol"`
	Settings        json.RawMessage `db:"settings"`
	SecretEncrypted []byte          `db:"secret_encrypted"`
	State           string          `db:"state"`
	MakesAccounts   bool            `db:"makes_accounts"`
	DomainID        string          `db:"domain_id"`
	ReplacesID      string          `db:"replaces_id"`
	TriedAtMs       int64           `db:"tried_at_ms"`
	TriedBy         string          `db:"tried_by"`
	TrierUserID     string          `db:"trier_user_id"`
	Version         int64           `db:"version"`
	CreatedBy       string          `db:"created_by"`
	CreatedAtMs     int64           `db:"created_at_ms"`
	LastUsedAtMs    int64           `db:"last_used_at_ms"`
}

// TenantMembership is one account in one company, by one of its addresses. The identifier cannot be removed while the
// place hangs on it. A place may have an end, and an admin's place may be limited to some duties.
//
// EndCountsFromMs is since when the days of the company's rule count for a guest: when the place began, or was renewed.
// EndsAtMs follows from it when the rule changes. It is 0 where a person set the end, or where there is none.
// EndsToldAtMs is when its holder was told that it ends soon.
//
// SuspendedBy is who suspended it, one of the Suspended words: a directory brings back only what it suspended itself.
//
// Table: tenant_memberships
// Proto: identity.v1.TenantMembership
type TenantMembership struct {
	ID                string   `db:"id"`
	ProjectID         string   `db:"project_id"`
	TenantID          string   `db:"tenant_id"`
	UserID            string   `db:"user_id"`
	IdentifierID      string   `db:"identifier_id"`
	AskedIdentifierID string   `db:"asked_identifier_id"`
	Source            string   `db:"source"`
	Role              string   `db:"role"`
	Status            string   `db:"status"`
	RoleGrantedBy     string   `db:"role_granted_by"`
	Duties            []string `db:"duties"`
	PausedReason      string   `db:"paused_reason"`
	SuspendedBy       string   `db:"suspended_by"`

	EndsAtMs        int64 `db:"ends_at_ms"`
	EndCountsFromMs int64 `db:"end_counts_from_ms"`
	EndsToldAtMs    int64 `db:"ends_told_at_ms"`
	CreatedAtMs     int64 `db:"created_at_ms"`
	UpdatedAtMs     int64 `db:"updated_at_ms"`
}

// DirectoryToken lets one company's directory send its joiners and leavers.
//
// TokenSHA256 is empty before a first token is made and after the last was revoked: then nothing is taken from the
// directory, and what is known of it stays. BeforeSHA256 is the token from before the one in use, which is taken too
// until BeforeUntilMs. It is empty, and BeforeUntilMs 0, where there is none.
//
// Table: directory_tokens
// Proto: identity.v1.Directory
type DirectoryToken struct {
	ProjectID     string `db:"project_id"`
	TenantID      string `db:"tenant_id"`
	TokenSHA256   []byte `db:"token_sha256"`
	BeforeSHA256  []byte `db:"before_sha256"`
	BeforeUntilMs int64  `db:"before_until_ms"`
	SetBy         string `db:"set_by"`
	SetAtMs       int64  `db:"set_at_ms"`
	LastHeardAtMs int64  `db:"last_heard_at_ms"`
	HoldAbove     int32  `db:"hold_above"`
}

// DirectoryHuman is one person as a directory knows them. TenantID is the company whose directory it is, and is empty
// for the directory of the project itself.
//
// ID is what the directory is told the person is known by here, and never changes. ExternalID is the directory's own id
// for them, and UserName the name it signs them in with, often an address. GivenName and FamilyName are the halves of
// the name it sent. Each is empty where it sent none.
//
// Address is the address the person has now, and Domain the domain of it. AskedAddress and AskedDomain are the ones the
// directory asked for that they do not have yet, and are empty where it asked for no other. An address the project keeps
// only a digest of is that digest in both, and only the domain can be read.
//
// Waiting says what the directory asked for that has not happened yet: "off" to switch the person off, "delete" to
// remove them or "address" to change their address, asked with too many others at once, or "holder" for a joiner whose
// address somebody holds from before. It is empty where nothing waits. AskedAtMs is when what waits was asked, and 0
// where nothing was.
//
// UserID and IdentifierID are empty while a joiner waits for the holder. RemovedAtMs is when the directory removed the
// person, and 0 while it has them. The row of one who was removed says nothing of who they were, and stays only while
// it counts for the limit of leavers.
//
// Table: directory_people
type DirectoryHuman struct {
	ID           string `db:"id"`
	ProjectID    string `db:"project_id"`
	TenantID     string `db:"tenant_id"`
	ExternalID   string `db:"external_id"`
	UserID       string `db:"user_id"`
	IdentifierID string `db:"identifier_id"`
	UserName     string `db:"user_name"`
	GivenName    string `db:"given_name"`
	FamilyName   string `db:"family_name"`
	Address      string `db:"address"`
	Domain       string `db:"domain"`
	AskedAddress string `db:"asked_address"`
	AskedDomain  string `db:"asked_domain"`
	Active       bool   `db:"active"`
	Waiting      string `db:"waiting"`
	AskedAtMs    int64  `db:"asked_at_ms"`
	UpdatedAtMs  int64  `db:"updated_at_ms"`
	RemovedAtMs  int64  `db:"removed_at_ms"`
}

// AppPassword is a password for one app, tied to one address.
//
// Table: app_passwords
// Proto: identity.v1.AppPassword
type AppPassword struct {
	ID           string `db:"id"`
	ProjectID    string `db:"project_id"`
	UserID       string `db:"user_id"`
	IdentifierID string `db:"identifier_id"`
	Name         string `db:"name"`
	Resource     string `db:"resource"`
	SecretSHA256 []byte `db:"secret_sha256"`
	CreatedAtMs  int64  `db:"created_at_ms"`
	LastUsedAtMs int64  `db:"last_used_at_ms"`
	EndedAtMs    int64  `db:"ended_at_ms"`
}

// ClientRequest remembers what a call did, by the id its caller gave, so the same call sent again does nothing twice.
//
// Table: client_requests
type ClientRequest struct {
	ProjectID       string          `db:"project_id"`
	UserID          string          `db:"user_id"`
	Procedure       string          `db:"procedure"`
	ClientRequestID string          `db:"client_request_id"`
	ResultID        string          `db:"result_id"`
	Result          json.RawMessage `db:"result"`
	RequestDigest   string          `db:"request_digest"`
	CreatedAtMs     int64           `db:"created_at_ms"`
}

// AuditEvent is one thing that happened. A company lists only its own, and sees an actor only by the address they
// belong to it by.
//
// Table: audit_events
// Proto: identity.v1.TenantAuditEvent
type AuditEvent struct {
	ID           string          `db:"id"`
	ProjectID    string          `db:"project_id"`
	TenantID     string          `db:"tenant_id"`
	EventType    string          `db:"event_type"`
	Actor        string          `db:"actor"`
	ActorAddress string          `db:"actor_address"`
	Target       string          `db:"target"`
	IPAddress    string          `db:"ip_address"`
	UserAgent    string          `db:"user_agent"`
	Success      bool            `db:"success"`
	Details      json.RawMessage `db:"details"`
	OccurredAtMs int64           `db:"occurred_at_ms"`
}

// AuditChange is one setting that somebody changed, as the details of an audit line keep it under "changes" and the
// company reads it. Field is named as in the contract. Was and Now are its values as JSON: empty where there was or is
// none, and both empty for a value that is not shown.
//
// Proto: identity.v1.AuditChange
type AuditChange struct {
	Field string          `json:"field"`
	Was   json.RawMessage `json:"was,omitempty"`
	Now   json.RawMessage `json:"now,omitempty"`
}

// NonHumanKey is a key a non-human identity signs in with. FirstAddedBy is the person at the start of its line of
// rotations, and FirstAddedAtMs when that was. So a key neither outlives that person's place in the company nor gets
// younger by being rotated.
//
// Table: non_human_identity_keys
// Proto: identity.v1.NonHumanIdentityKey
type NonHumanKey struct {
	ProjectID        string `db:"project_id"`
	ID               string `db:"id"`
	IdentityID       string `db:"identity_id"`
	Name             string `db:"name"`
	Algorithm        string `db:"algorithm"`
	PublicKey        []byte `db:"public_key"`
	CreatedBy        string `db:"created_by"`
	FirstAddedBy     string `db:"first_added_by"`
	FirstAddedAtMs   int64  `db:"first_added_at_ms"`
	CreatedAtMs      int64  `db:"created_at_ms"`
	ExpiresAtMs      int64  `db:"expires_at_ms"`
	LastUsedAtMs     int64  `db:"last_used_at_ms"`
	RevokedAtMs      int64  `db:"revoked_at_ms"`
	RevocationReason string `db:"revocation_reason"`
}

// KeptAddress is an address on a company's domain that it keeps for nobody, such as its help desk's. No account gets it.
//
// Value and ValueKeyVersion are as an identifier has them, so the two are compared as they stand. Address can always be
// read, as it is no person's.
//
// Table: kept_addresses
// Proto: identity.v1.TenantAddress
type KeptAddress struct {
	ProjectID       string `db:"project_id"`
	TenantID        string `db:"tenant_id"`
	Value           string `db:"value"`
	ValueKeyVersion int32  `db:"value_key_version"`
	Address         string `db:"address"`
	Domain          string `db:"domain"`
	Note            string `db:"note"`
	KeptBy          string `db:"kept_by"`
	CreatedAtMs     int64  `db:"created_at_ms"`
	UpdatedAtMs     int64  `db:"updated_at_ms"`
}

// GuardianInvitation asks an adult by mail to look after a child beside the guardians it has. Status is "open",
// "accepted" or "cancelled". An open one is over at ExpiresAtMs too.
//
// Table: guardian_invitations
// Proto: identity.v1.GuardianInvitation
type GuardianInvitation struct {
	ID               string `db:"id"`
	ProjectID        string `db:"project_id"`
	ChildUserID      string `db:"child_user_id"`
	Email            string `db:"email"`
	InvitedByUserID  string `db:"invited_by_user_id"`
	TokenSHA256      []byte `db:"token_sha256"`
	Language         string `db:"language"`
	Status           string `db:"status"`
	AcceptedByUserID string `db:"accepted_by_user_id"`
	CreatedAtMs      int64  `db:"created_at_ms"`
	ExpiresAtMs      int64  `db:"expires_at_ms"`
	EndedAtMs        int64  `db:"ended_at_ms"`
}
