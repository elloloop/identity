package identity

// SessionRecord represents a stored access-token-bound session, used
// by `GATEWAY_REVOCATION_MODE=session` deployments. The SID is the
// stable per-session identifier carried as the `sid` claim on access
// tokens; the verification middleware looks the row up on every
// authenticated request (via an in-process cache).
//
// In `mode=ttl` deployments (the default) this record type is not
// written or read — the row type costs zero on the hot path for
// deployers who never opt in.
type SessionRecord struct {
	NodeID      string
	SID         string
	UserID      string
	CreatedAtMs int64 // epoch ms
	RevokedAtMs int64 // epoch ms; 0 = active
	// SecondFactor records that the sign-in which opened the session proved
	// a second factor: a TOTP code or recovery code after the primary
	// method, or a passkey with user verification. It is written once, when
	// the session is created, and a refresh keeps the session, so it holds
	// for the session's whole life. Access tokens do not carry it; a check
	// that needs it reads the session.
	SecondFactor bool
}

// PasskeyCredRecord represents a stored passkey credential.
type PasskeyCredRecord struct {
	NodeID                   string
	CredentialID             string
	UserID                   string
	PublicKey                string
	ReauthenticationEligible bool
	SignCount                int64
	DeviceName               string
	AAGUID                   string
	Transports               string
	// BackupEligible / BackupState are the WebAuthn backup flags captured at
	// registration. They must be persisted and replayed at login: go-webauthn
	// rejects an assertion whose backup flags are inconsistent with the stored
	// credential, and every synced platform passkey (iCloud Keychain, Google
	// Password Manager) sets BackupEligible, so dropping them breaks login.
	BackupEligible bool
	BackupState    bool
	CreatedAt      int64
	LastUsedAt     int64
}

// TotpCredRecord represents a stored TOTP credential.
type TotpCredRecord struct {
	NodeID          string
	UserID          string
	SecretEncrypted string
	Verified        bool
	CreatedAt       int64
	LastUsedAt      int64
}

// Tenant is a governance entity within a Project: a company or a team. It
// forms in one of three ways: auto-formed from a user's non-public email
// domain, `latent` until one of its domains is verified and then `claimed`;
// created `claimed` by an operator; or created `claimed`, with no domain, by
// a signed-in user through CreateTenant where the project allows it
// (ADR-0018). It owns email Domains, a LoginPolicy and tenant memberships.
// It is never a workspace: identity models nothing below a tenant.
//
// Table: tenants
type Tenant struct {
	ID            string `db:"id"`
	ProjectID     string `db:"project_id"`
	Name          string `db:"name"`
	PrimaryDomain string `db:"primary_domain"`
	Status        string `db:"status"`
	// CreatedBy is the user who created the tenant through CreateTenant, and
	// empty on a tenant made any other way. Provenance only, never a foreign
	// key: deleting that user leaves it in place.
	CreatedBy string `db:"created_by"`
	// CreatorOperatorKind is the OperatorKind that authorized the
	// AdminCreateTenant that made the tenant, empty on a tenant made any
	// other way or before it was recorded. A tenant_operator credential's
	// holder answers for the tenants a credential made, so a credential may
	// restore one nobody governs (requireAnswerable).
	CreatorOperatorKind string `db:"creator_operator_kind"`
	CreatedAtMs         int64  `db:"created_at_ms"`
	UpdatedAtMs         int64  `db:"updated_at_ms"`
}

// TenantInvitation is a pending offer to join a Tenant, addressed to an
// email and redeemed by a hashed token. At most one open (pending)
// invitation per (project, tenant, email).
//
// Table: tenant_invitations
type TenantInvitation struct {
	ID        string `db:"id"`
	ProjectID string `db:"project_id"`
	TenantID  string `db:"tenant_id"`
	TokenHash string `db:"token_hash"`
	Email     string `db:"email"`
	// InvitedBy is provenance only — intentionally not an FK, so deleting
	// the inviter neither blocks the delete nor rewrites the audit trail.
	InvitedBy    string `db:"invited_by"`
	Role         string `db:"role"`
	Status       string `db:"status"`
	ExpiresAtMs  int64  `db:"expires_at_ms"`
	AcceptedAtMs int64  `db:"accepted_at_ms"`
	CreatedAtMs  int64  `db:"created_at_ms"`
	// TokenOnlyInEmail records that the raw token went into the invitation
	// email and nowhere else: CreateTenantInvitation sets it only where the
	// mailer delivers, as it then hands no token to the inviter. Only such a
	// token proves the invited address, so only it creates an account
	// (SignUpWithTenantInvitation) or learns whether the address has one
	// (GetTenantInvitation). It is false for an invitation stored before it
	// was recorded, whose token may have gone anywhere.
	TokenOnlyInEmail bool `db:"token_only_in_email"`
	// UserID is set on a managed account's set-up link: the account it sets
	// up, whose address is Email. "" on an ordinary invitation.
	UserID string `db:"user_id"`
	// DeliveryEmail is where a set-up link was sent; "" on an ordinary
	// invitation, which goes to Email.
	DeliveryEmail string `db:"delivery_email"`
	// SetupEpoch is the account's setup_epoch the link was issued for; only
	// a link whose epoch is the account's current one sets it up.
	SetupEpoch int64 `db:"setup_epoch"`
	// Note is the plain-text line the inviter wrote for the invitee, as
	// normalizeInvitationNote left it: "" when none was given, and always ""
	// on a managed account's set-up link. It is untrusted text, shown only
	// escaped and labelled as the inviter's own words.
	Note string `db:"note"`
	// EndsAtMs is when the place it gives ends by itself. 0: what the
	// company's rule says for a guest when they accept, and never for
	// anybody else.
	EndsAtMs int64 `db:"ends_at_ms"`
	// Language is the one the invitation goes out in, as the inviter chose
	// it. "" when they chose none: then it is the company's own.
	Language string `db:"language"`
	// HandedOver says that this is a set-up code an admin hands to a person
	// who has no mailbox, so it was mailed to nobody and DeliveryEmail is "".
	HandedOver bool `db:"handed_over"`
	// WrongCodes is how many wrong set-up codes were tried for it. The fifth
	// ends it. It stays 0 for an invitation that is no such code.
	WrongCodes int `db:"wrong_codes"`
}

// IsManagedSetup reports whether inv is a managed account's set-up link.
func (inv *TenantInvitation) IsManagedSetup() bool { return inv.UserID != "" }
