// Package memory is the in-process Repository driver. It backs both
// fast unit tests (no gRPC, no docker) and local-development runs
// where a full datastore is overkill.
//
// All operations are mutex-protected so tests using t.Parallel() are
// race-free. The driver keeps the same surface as the postgres-backed
// driver — service.Repository plus a no-op service.DB — so the
// driver-selection helper in internal/repo/driver.go can hand it
// back from Build like any other backend.
package memory

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/elloloop/identity/internal/graph"

	"github.com/elloloop/identity/internal/service"
)

// Repo is the in-memory implementation of service.Repository.
//
// Project isolation (ADR-0002): each Repo instance owns an independent set
// of data-plane maps, so two projects share no rows and uniqueness (e.g.
// email) is per-project, mirroring the postgres `WHERE project_id = $1`
// boundary and the graph per-project partition. WithProject returns the
// sibling Repo for a given project, lazily created and memoised in a shared
// registry so repeated lookups of the same project reuse one store.
type Repo struct {
	// projectID is the storage shard this Repo instance is bound to. The
	// boot-default instance carries the empty string; siblings carry the
	// resolved project id.
	projectID string
	// registry is shared by every sibling produced via WithProject so they
	// can find one another by project id. The boot Repo creates it; each
	// sibling points at the same map.
	registry *projectRegistry

	mu sync.Mutex

	seq                               int64
	oauthClients                      map[string]*service.OAuthClient
	oidcClients                       map[string]*service.OIDCClient
	oidcAuthorizations                map[string]*service.OIDCAuthorization
	oidcConsents                      map[[2]string]*service.OIDCConsent
	nonHumanIdentityAuthorizations    map[string]*service.NonHumanIdentityAuthorization
	nonHumanIdentityDelegationCodes   map[string]string
	nonHumanIdentityDelegationRefresh map[string]*service.NonHumanIdentityDelegationRefresh
	users                             map[string]*service.User
	nonHumanIdentityCreations         map[[2]string]service.NonHumanIdentityCreationReceipt
	refreshTokens                     map[string]*service.RefreshTokenRecord
	passkeyCreds                      map[string]*service.PasskeyCredRecord
	attestedDevices                   map[string]*service.AttestedDeviceRecord
	assuranceChallenges               map[string]*service.AssuranceChallengeRecord
	passkeyChallenges                 map[string]*service.PasskeyChallengeRecord
	qrSessions                        map[string]*service.QrLoginSessionRecord
	oauthOneTimeCodes                 map[string]*service.OAuthOneTimeCodeRecord
	nativeRedemptions                 map[string]*service.NativeTokenRedemptionRecord
	emailLoginCodes                   map[string]*service.EmailLoginCodeRecord
	magicLinkTokens                   map[string]*service.MagicLinkTokenRecord
	phoneVerifyCodes                  map[string]*service.PhoneVerificationCodeRecord
	recoveryEmailCodes                map[string]*service.RecoveryEmailCodeRecord
	recoveryEmails                    map[string][]*service.RecoveryEmail
	phoneClaims                       map[string]phoneClaim
	totpCreds                         map[string]*service.TotpCredRecord
	recoveryCodes                     map[string]*service.RecoveryCodeRecord
	loginChallenges                   map[string]*service.LoginChallengeRecord
	invitations                       map[string]*service.InvitationRecord
	passwordResets                    map[string]*service.PasswordResetToken
	emailVerifications                map[string]*service.EmailVerificationToken
	emailChanges                      map[string]*service.EmailChangeToken
	oauthIdentities                   map[string]*service.OAuthIdentity
	idvRecords                        map[string]*service.IdentityVerificationRecord
	parentalConsents                  map[string]*service.ParentalConsentRecord
	guardianEdges                     map[string]*service.GuardianEdge
	guardianDeletions                 map[[2]string]int64
	sessions                          map[string]*service.SessionRecord
	auditEvents                       map[string]*service.AuditEvent

	nonHumanIdentityKeys map[string]*service.NonHumanIdentityKey
	// nonHumanIdentityRetiredKeys is every public key of a revoked key, as a
	// string, kept after the key itself is deleted with its identity.
	nonHumanIdentityRetiredKeys map[string]struct{}
	nonHumanIdentityAssertions  map[nonHumanIdentityAssertion]int64
	nonHumanIdentitySessions    map[string]*service.NonHumanIdentitySession
	nonHumanIdentityStates      map[string]*service.NonHumanIdentityState
}

// projectRegistry memoises the per-project Repo siblings produced by
// WithProject so repeated lookups of one project reuse a single store. It
// is shared (by pointer) across every sibling of a New()-rooted Repo.
type projectRegistry struct {
	mu       sync.Mutex
	byID     map[string]*Repo
	makeRepo func(projectID string) *Repo
	// now is the store's clock: one for every project, as a database's is.
	now func() time.Time
}

// Option configures the store New returns.
type Option func(*projectRegistry)

// WithClock makes now the store's clock in place of the system's, for every
// project of the store. It is what a test moves time with: the methods that
// judge by the store's own clock (service.NonHumanIdentityRepository) read
// it and nothing else.
func WithClock(now func() time.Time) Option {
	return func(reg *projectRegistry) { reg.now = now }
}

// New returns an empty Repo bound to the boot-default project (the empty
// project id). Data written without an explicit project scope lands here;
// WithProject derives isolated siblings for other projects.
func New(opts ...Option) *Repo {
	reg := &projectRegistry{byID: make(map[string]*Repo), now: time.Now}
	for _, opt := range opts {
		opt(reg)
	}
	reg.makeRepo = func(projectID string) *Repo {
		r := newStore()
		r.projectID = projectID
		r.registry = reg
		return r
	}
	root := reg.makeRepo("")
	reg.byID[""] = root
	return root
}

// newStore allocates a Repo with empty, independent data-plane maps. It
// carries no project binding or registry; New / WithProject set those.
func newStore() *Repo {
	return &Repo{
		oauthClients:              make(map[string]*service.OAuthClient),
		oidcClients:               make(map[string]*service.OIDCClient),
		oidcAuthorizations:        make(map[string]*service.OIDCAuthorization),
		oidcConsents:              make(map[[2]string]*service.OIDCConsent),
		users:                     make(map[string]*service.User),
		nonHumanIdentityCreations: make(map[[2]string]service.NonHumanIdentityCreationReceipt),
		refreshTokens:             make(map[string]*service.RefreshTokenRecord),
		passkeyCreds:              make(map[string]*service.PasskeyCredRecord),
		attestedDevices:           make(map[string]*service.AttestedDeviceRecord),
		assuranceChallenges:       make(map[string]*service.AssuranceChallengeRecord),
		passkeyChallenges:         make(map[string]*service.PasskeyChallengeRecord),
		qrSessions:                make(map[string]*service.QrLoginSessionRecord),
		oauthOneTimeCodes:         make(map[string]*service.OAuthOneTimeCodeRecord),
		nativeRedemptions:         make(map[string]*service.NativeTokenRedemptionRecord),
		emailLoginCodes:           make(map[string]*service.EmailLoginCodeRecord),
		magicLinkTokens:           make(map[string]*service.MagicLinkTokenRecord),
		phoneVerifyCodes:          make(map[string]*service.PhoneVerificationCodeRecord),
		recoveryEmailCodes:        make(map[string]*service.RecoveryEmailCodeRecord),
		recoveryEmails:            make(map[string][]*service.RecoveryEmail),
		phoneClaims:               make(map[string]phoneClaim),
		totpCreds:                 make(map[string]*service.TotpCredRecord),
		recoveryCodes:             make(map[string]*service.RecoveryCodeRecord),
		loginChallenges:           make(map[string]*service.LoginChallengeRecord),
		invitations:               make(map[string]*service.InvitationRecord),
		passwordResets:            make(map[string]*service.PasswordResetToken),
		emailVerifications:        make(map[string]*service.EmailVerificationToken),
		emailChanges:              make(map[string]*service.EmailChangeToken),
		oauthIdentities:           make(map[string]*service.OAuthIdentity),
		idvRecords:                make(map[string]*service.IdentityVerificationRecord),
		parentalConsents:          make(map[string]*service.ParentalConsentRecord),
		guardianEdges:             make(map[string]*service.GuardianEdge),
		sessions:                  make(map[string]*service.SessionRecord),
		auditEvents:               make(map[string]*service.AuditEvent),

		nonHumanIdentityKeys:        make(map[string]*service.NonHumanIdentityKey),
		nonHumanIdentityRetiredKeys: make(map[string]struct{}),
		nonHumanIdentityAssertions:  make(map[nonHumanIdentityAssertion]int64),
		nonHumanIdentitySessions:    make(map[string]*service.NonHumanIdentitySession),
		nonHumanIdentityStates:      make(map[string]*service.NonHumanIdentityState),
	}
}

// WithProject returns the Repo bound to projectID, mirroring the postgres
// `WHERE project_id = $1` boundary and the graph per-project partition
// (ADR-0002). Each project gets a fully independent store, so two projects
// never see each other's rows and a unique key (email) is scoped per
// project. The sibling is memoised so repeated calls for one project return
// the same store; passing this Repo's own project id returns itself.
func (r *Repo) WithProject(projectID string) service.Repository {
	if projectID == r.projectID {
		return r
	}
	reg := r.registry
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if sibling, ok := reg.byID[projectID]; ok {
		return sibling
	}
	sibling := reg.makeRepo(projectID)
	reg.byID[projectID] = sibling
	return sibling
}

func (r *Repo) nextID() string {
	r.seq++
	return fmt.Sprintf("mem-%d", r.seq)
}

// CountRefreshTokensForUser is a test helper for assertions about
// session count.
func (r *Repo) CountRefreshTokensForUser(userID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, t := range r.refreshTokens {
		if t.UserID == userID {
			n++
		}
	}
	return n
}

// CountPasswordResetTokens is a test helper used by the sweeper
// regression to infer "rows deleted" from "rows still present" after
// the v1.14.0 contract dropped the row-count return.
func (r *Repo) CountPasswordResetTokens() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.passwordResets)
}

// CountEmailVerificationTokens is a test helper; see CountPasswordResetTokens.
func (r *Repo) CountEmailVerificationTokens() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.emailVerifications)
}

// CountEmailChangeTokens is a test helper; see CountPasswordResetTokens.
func (r *Repo) CountEmailChangeTokens() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.emailChanges)
}

// CountLoginChallenges is a test helper; see CountPasswordResetTokens.
func (r *Repo) CountLoginChallenges() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.loginChallenges)
}

// CountPasskeyChallenges is a test helper; see CountPasswordResetTokens.
func (r *Repo) CountPasskeyChallenges() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.passkeyChallenges)
}

// ── Users ─────────────────────────────────────────────────────────

func (r *Repo) FindUserByEmail(_ context.Context, email string) (*service.User, error) {
	// An empty address matches nobody, mirroring the SQL drivers' early
	// return. Without this an anonymous user (Email == "") would be
	// resolvable by a lookup for the empty string.
	if email == "" {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := service.FoldEmail(email)
	for _, u := range r.users {
		if u.Email != "" && service.FoldEmail(u.Email) == key {
			cp := *u.Clone()
			return &cp, nil
		}
	}
	return nil, nil
}

// FindUserByUsername resolves a managed child account by its project-unique
// username, mirroring the SQL drivers' partial-index lookup (empty matches
// nobody).
func (r *Repo) FindUserByUsername(_ context.Context, username string) (*service.User, error) {
	if username == "" {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, u := range r.users {
		if u.Username != "" && u.Username == username {
			cp := *u.Clone()
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) GetUser(_ context.Context, userID string) (*service.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok {
		return nil, nil
	}
	cp := *u.Clone()
	return &cp, nil
}

func (r *Repo) ListUsers(_ context.Context, filter service.UserListFilter) ([]*service.User, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = service.DefaultUserListLimit
	}
	if limit > service.MaxUserListLimit {
		limit = service.MaxUserListLimit
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	r.mu.Lock()
	matched := make([]*service.User, 0, len(r.users))
	for _, u := range r.users {
		if !filter.Matches(u) {
			continue
		}
		cp := *u.Clone()
		matched = append(matched, &cp)
	}
	r.mu.Unlock()

	// Stable ordering identical to the SQL drivers: created_at asc, then id.
	sort.Slice(matched, func(i, j int) bool {
		ti, tj := matched[i].CreatedAt.UnixMilli(), matched[j].CreatedAt.UnixMilli()
		if ti != tj {
			return ti < tj
		}
		return matched[i].ID < matched[j].ID
	})

	if offset >= len(matched) {
		return nil, nil
	}
	end := offset + limit
	if end > len(matched) {
		end = len(matched)
	}
	return matched[offset:end], nil
}

// ListUsersPendingDeletionBefore returns users whose self-service deletion
// grace window has elapsed (status = pending_deletion, deletion_scheduled_at_ms
// in (0, cutoffMs]), ordered by deletion_scheduled_at_ms then id, capped at
// limit. It backs the account-deletion sweeper. limit <= 0 is rejected so the
// contract matches the SQL drivers, which refuse an uncapped scan.
func (r *Repo) ListUsersPendingDeletionBefore(_ context.Context, cutoffMs int64, limit int) ([]*service.User, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("memory: ListUsersPendingDeletionBefore: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	matched := make([]*service.User, 0)
	for _, u := range r.users {
		if u.Status != service.StatusPendingDeletion {
			continue
		}
		if u.DeletionScheduledAtMs <= 0 || u.DeletionScheduledAtMs > cutoffMs {
			continue
		}
		cp := *u.Clone()
		matched = append(matched, &cp)
	}
	r.mu.Unlock()

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].DeletionScheduledAtMs != matched[j].DeletionScheduledAtMs {
			return matched[i].DeletionScheduledAtMs < matched[j].DeletionScheduledAtMs
		}
		return matched[i].ID < matched[j].ID
	})
	if len(matched) > limit {
		matched = matched[:limit]
	}
	return matched, nil
}

// CountUsers returns the total number of users matching filter's equality
// predicates (Email/ExternalID), ignoring Offset/Limit. It backs the SCIM
// /Users totalResults so a page reports the true match count rather than the
// page size. Mirrors the SQL drivers.
func (r *Repo) CountUsers(_ context.Context, filter service.UserListFilter) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, u := range r.users {
		if !filter.Matches(u) {
			continue
		}
		n++
	}
	return n, nil
}

func (r *Repo) CreateUser(_ context.Context, u *service.User) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u.Email != "" && r.recoveryEmailHeldLocked(u.Email) {
		return "", fmt.Errorf("email %q is a recovery email: %w", u.Email, service.ErrAlreadyExists)
	}
	for _, existing := range r.users {
		// Under FoldEmail, mirroring the SQL drivers' folded-email unique
		// index: every backend signals a duplicate identically (the SCIM
		// server maps this sentinel to HTTP 409 Conflict). The index is
		// PARTIAL (WHERE email <> ''), so users without an address — every
		// anonymous user — do not collide with each other.
		if u.Email != "" && service.FoldEmail(existing.Email) == service.FoldEmail(u.Email) {
			return "", fmt.Errorf("user %q: %w", u.Email, service.ErrAlreadyExists)
		}
		if u.ExternalID != "" && existing.ExternalID == u.ExternalID {
			return "", fmt.Errorf("external_id %q: %w", u.ExternalID, service.ErrAlreadyExists)
		}
		// Mirrors the SQL drivers' partial unique index on
		// (project_id, username) WHERE username <> ''.
		if u.Username != "" && existing.Username == u.Username {
			return "", fmt.Errorf("username %q: %w", u.Username, service.ErrAlreadyExists)
		}
		// And on (project_id, account_address) WHERE account_address <> ''.
		if u.AccountAddress != "" && existing.AccountAddress == u.AccountAddress {
			return "", fmt.Errorf("account address %q: %w", u.AccountAddress, service.ErrAlreadyExists)
		}
	}
	// Honour a caller-provided id (matching the postgres/sqlite drivers).
	// Passkey-first signup mints the user id during the Begin step and binds
	// it as the WebAuthn user handle; CreateUser must persist that exact id so
	// the credential's handle matches the stored user at login time.
	id := u.ID
	if id == "" {
		id = r.nextID()
	} else if _, clash := r.users[id]; clash {
		return "", fmt.Errorf("user id %q: %w", id, service.ErrAlreadyExists)
	}
	u.ID = id
	if u.Kind == "" {
		u.Kind = service.UserKindHuman
	}
	// As the SQL drivers do, stamp an account the caller left unstamped, here
	// with the store's clock.
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.UnixMilli(r.nowMs())
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = u.CreatedAt
	}
	cp := *u.Clone()
	r.users[id] = &cp
	return id, nil
}

func (r *Repo) UpdateUser(_ context.Context, userID string, fields map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.updateUserLocked(userID, fields)
}

func (r *Repo) UpdateUserIfStatus(_ context.Context, userID, expectStatus string, fields map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok {
		return fmt.Errorf("user %s: %w", userID, service.ErrNotFound)
	}
	if !strings.EqualFold(u.Status, expectStatus) || u.MergedIntoUserID != "" {
		return fmt.Errorf("user %s: %w", userID, service.ErrAccountChanged)
	}
	return r.updateUserLocked(userID, fields)
}

// updateUserLocked is UpdateUser with r.mu held.
func (r *Repo) updateUserLocked(userID string, fields map[string]any) error {
	u, ok := r.users[userID]
	if !ok {
		return fmt.Errorf("user %s not found", userID)
	}
	if email, _ := fields["email"].(string); email != "" && r.recoveryEmailHeldLocked(email) {
		return fmt.Errorf("email %q is a recovery email: %w", email, service.ErrAlreadyExists)
	}
	if v, ok := fields["external_id"]; ok {
		if ext, _ := v.(string); ext != "" {
			for id, other := range r.users {
				if id != userID && other.ExternalID == ext {
					return fmt.Errorf("external_id %q: %w", ext, service.ErrAlreadyExists)
				}
			}
		}
	}
	// Mirror the SQL drivers' per-project folded-email unique index: an
	// email change that collides with another user is a conflict, so a SCIM
	// PUT/PATCH that reuses an address fails identically across backends.
	if v, ok := fields["email"]; ok {
		if email, _ := v.(string); email != "" {
			for id, other := range r.users {
				if id != userID && service.FoldEmail(other.Email) == service.FoldEmail(email) {
					return fmt.Errorf("email %q: %w", email, service.ErrAlreadyExists)
				}
			}
		}
	}
	// Same for the (project_id, username) partial unique index.
	if v, ok := fields["username"]; ok {
		if username, _ := v.(string); username != "" {
			for id, other := range r.users {
				if id != userID && other.Username == username {
					return fmt.Errorf("username %q: %w", username, service.ErrAlreadyExists)
				}
			}
		}
	}
	// And for the (project_id, account_address) partial unique index.
	if v, ok := fields["account_address"]; ok {
		if addr, _ := v.(string); addr != "" {
			for id, other := range r.users {
				if id != userID && other.AccountAddress == addr {
					return fmt.Errorf("account address %q: %w", addr, service.ErrAlreadyExists)
				}
			}
		}
	}
	before := *u
	applyUserFields(u, fields)
	r.markReactivatedLocked(&before, u)
	if service.NonHumanIdentityCreationAuthorityLost(&before, u) {
		r.invalidateNonHumanIdentityCreations(userID)
	}
	r.revokeNonHumanIdentityDelegationUserLocked(&before, u, time.Now().UnixMilli())
	return nil
}

// DeleteUser physically removes the user and every user-owned row. It
// is idempotent (a missing user is a no-op). The email-keyed login
// codes / magic-link tokens are intentionally left untouched (they
// carry no user_id and are short-lived pre-account artifacts); the
// audit store has no in-memory equivalent so nothing to retain. The
// phone-verification codes are user-keyed and durable, so they are
// drained here like the other user-owned types.
// SetDateOfBirthOnce sets the date of birth only while the account still has
// none, under the same lock hold the SQL drivers get from a single UPDATE.
// GetUsersByIDs fetches many users at once, ordered by id like the SQL
// drivers. Unknown ids are absent rather than an error.
func (r *Repo) GetUsersByIDs(_ context.Context, ids []string) ([]*service.User, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*service.User, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if u, ok := r.users[id]; ok {
			cp := *u.Clone()
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// FindUsersByEmails mirrors the SQL drivers' batch email fetch: exact match
// under FoldEmail, accounts with no email never match, ordered by id.
func (r *Repo) FindUsersByEmails(_ context.Context, emails []string) ([]*service.User, error) {
	if len(emails) == 0 {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	wanted := make(map[string]bool, len(emails))
	for _, e := range emails {
		wanted[service.FoldEmail(e)] = true
	}
	out := make([]*service.User, 0, len(emails))
	for _, u := range r.users {
		if u.Email != "" && wanted[service.FoldEmail(u.Email)] {
			cp := *u.Clone()
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (r *Repo) SetDateOfBirthOnce(
	_ context.Context, userID string, dobMs int64, status string, nowMs int64,
) (bool, error) {
	if userID == "" {
		return false, errors.New("memory: SetDateOfBirthOnce: missing user id")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok || u.DateOfBirthMs != nil {
		return false, nil
	}
	before := *u
	u.DateOfBirthMs = new(dobMs)
	if status != "" {
		u.Status = status
	}
	u.UpdatedAt = time.UnixMilli(nowMs)
	if service.NonHumanIdentityCreationAuthorityLost(&before, u) {
		r.invalidateNonHumanIdentityCreations(userID)
	}
	r.revokeNonHumanIdentityDelegationUserLocked(&before, u, nowMs)
	return true, nil
}

func (r *Repo) DeleteUser(_ context.Context, userID string) error {
	if userID == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deleteUserLocked(userID)
	return nil
}

// deleteUserLocked drains a user and every user-owned row. The caller must
// hold r.mu — it exists so a sweep can select and delete under ONE lock
// rather than snapshotting ids and deleting after releasing it.
func (r *Repo) deleteUserLocked(userID string) {
	r.markOrphansLocked(userID)
	r.deleteNonHumanIdentityLocked(userID)
	r.invalidateNonHumanIdentityCreations(userID)
	r.revokeNonHumanIdentityDelegationUserLocked(r.users[userID], nil, time.Now().UnixMilli())
	deleteByUser(r.refreshTokens, userID, func(t *service.RefreshTokenRecord) string { return t.UserID })
	deleteByUser(r.sessions, userID, func(s *service.SessionRecord) string { return s.UserID })
	deleteByUser(r.passkeyCreds, userID, func(c *service.PasskeyCredRecord) string { return c.UserID })
	deleteByUser(r.passkeyChallenges, userID, func(c *service.PasskeyChallengeRecord) string { return c.UserID })
	deleteByUser(r.qrSessions, userID, func(s *service.QrLoginSessionRecord) string { return s.UserID })
	deleteByUser(r.oauthOneTimeCodes, userID, func(c *service.OAuthOneTimeCodeRecord) string { return c.UserID })
	deleteByUser(r.totpCreds, userID, func(c *service.TotpCredRecord) string { return c.UserID })
	deleteByUser(r.recoveryCodes, userID, func(c *service.RecoveryCodeRecord) string { return c.UserID })
	deleteByUser(r.loginChallenges, userID, func(c *service.LoginChallengeRecord) string { return c.UserID })
	deleteByUser(r.invitations, userID, func(i *service.InvitationRecord) string { return i.UserID })
	deleteByUser(r.passwordResets, userID, func(t *service.PasswordResetToken) string { return t.UserID })
	deleteByUser(r.emailVerifications, userID, func(t *service.EmailVerificationToken) string { return t.UserID })
	deleteByUser(r.emailChanges, userID, func(t *service.EmailChangeToken) string { return t.UserID })
	deleteByUser(r.oauthIdentities, userID, func(o *service.OAuthIdentity) string { return o.UserID })
	deleteByUser(r.idvRecords, userID, func(rec *service.IdentityVerificationRecord) string { return rec.UserID })
	deleteByUser(r.phoneVerifyCodes, userID, func(c *service.PhoneVerificationCodeRecord) string { return c.UserID })
	delete(r.recoveryEmailCodes, userID)
	delete(r.recoveryEmails, userID)
	r.releasePhoneClaimsLocked(userID)
	// Guardian edges are live authorization state, so — matching the SQL
	// drivers' ON DELETE CASCADE on both user FK columns — they drain when
	// the user is deleted as guardian OR as child.
	for key, e := range r.guardianEdges {
		if e.GuardianUserID == userID || e.ChildUserID == userID {
			r.revokeNonHumanIdentityDelegationOwnerLocked(e.ChildUserID, time.Now().UnixMilli())
			delete(r.guardianEdges, key)
		}
	}
	delete(r.users, userID)
}

// deleteByUser removes every entry of m whose record's user id (read via
// userID) equals want. Shared by DeleteUser so each user-owned map drains
// with one call instead of an inline loop per type.
func deleteByUser[V any](m map[string]V, want string, userID func(V) string) {
	for id, v := range m {
		if userID(v) == want {
			delete(m, id)
		}
	}
}

func (r *Repo) IncrementFailedLoginCount(_ context.Context, userID string) (int32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok {
		return 0, fmt.Errorf("user %s not found", userID)
	}
	if u.FailedLoginCount >= math.MaxInt32 {
		return 0, fmt.Errorf("failed login count overflow for user %s", userID)
	}
	u.FailedLoginCount++
	return int32(u.FailedLoginCount), nil // #nosec G115 -- bounds checked above.
}

func (r *Repo) ResetFailedLoginCount(_ context.Context, userID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok {
		return fmt.Errorf("user %s not found", userID)
	}
	u.FailedLoginCount = 0
	u.LockedUntil = 0
	return nil
}

func (r *Repo) SetUserLockedUntil(_ context.Context, userID string, lockedUntilMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok {
		return fmt.Errorf("user %s not found", userID)
	}
	u.LockedUntil = lockedUntilMs
	return nil
}

// fieldInt64 coerces a fields-map numeric value to int64. Production
// callers pass timestamps and counters as int64; plain int literals reach
// the map from tests and helpers, so both are accepted.
func fieldInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	}
	return 0, false
}

// The three field tables below map a Repository UpdateUser field name to the
// User field it writes, one table per underlying type. The SQL drivers key
// the same field names to columns (userFieldColumns); keeping the memory
// driver's mapping a table too means a new user field is one line per driver
// rather than another switch arm, and holds applyUserFields flat.
//
// A value of the wrong type is SKIPPED, not written as the zero value —
// matching what the SQL drivers do (nullableString and friends return
// ok=false and the field is left out of the UPDATE).
var (
	userStringFields = map[string]func(*service.User) *string{
		"name":                func(u *service.User) *string { return &u.Name },
		"role":                func(u *service.User) *string { return &u.Role },
		"email":               func(u *service.User) *string { return &u.Email },
		"avatar_url":          func(u *service.User) *string { return &u.AvatarURL },
		"password_hash":       func(u *service.User) *string { return &u.PasswordHash },
		"status":              func(u *service.User) *string { return &u.Status },
		"recovery_email":      func(u *service.User) *string { return &u.RecoveryEmail },
		"external_id":         func(u *service.User) *string { return &u.ExternalID },
		"phone_number":        func(u *service.User) *string { return &u.PhoneNumber },
		"market":              func(u *service.User) *string { return &u.Market },
		"username":            func(u *service.User) *string { return &u.Username },
		"account_address":     func(u *service.User) *string { return &u.AccountAddress },
		"merged_into_user_id": func(u *service.User) *string { return &u.MergedIntoUserID },
	}

	userBoolFields = map[string]func(*service.User) *bool{
		"totp_required":            func(u *service.User) *bool { return &u.TotpRequired },
		"email_verified":           func(u *service.User) *bool { return &u.EmailVerified },
		"is_anonymous":             func(u *service.User) *bool { return &u.IsAnonymous },
		"phone_verified":           func(u *service.User) *bool { return &u.PhoneVerified },
		"password_change_required": func(u *service.User) *bool { return &u.PasswordChangeRequired },
	}

	userInt64Fields = map[string]func(*service.User) *int64{
		"locked_until":             func(u *service.User) *int64 { return &u.LockedUntil },
		"last_login_at":            func(u *service.User) *int64 { return &u.LastLoginAtMs },
		"email_verified_at":        func(u *service.User) *int64 { return &u.EmailVerifiedAt },
		"anonymous_last_seen_ms":   func(u *service.User) *int64 { return &u.AnonymousLastSeenMs },
		"phone_verified_at":        func(u *service.User) *int64 { return &u.PhoneVerifiedAt },
		"deletion_scheduled_at_ms": func(u *service.User) *int64 { return &u.DeletionScheduledAtMs },
	}
)

// applyUserFields writes a Repository UpdateUser patch onto a stored user.
// An unknown field name is ignored, exactly as the SQL drivers ignore one
// that names no column.
func applyUserFields(u *service.User, fields map[string]any) {
	for k, v := range fields {
		if field, ok := userStringFields[k]; ok {
			if s, ok := v.(string); ok {
				*field(u) = s
			}
			continue
		}
		if field, ok := userBoolFields[k]; ok {
			if b, ok := v.(bool); ok {
				*field(u) = b
			}
			continue
		}
		if field, ok := userInt64Fields[k]; ok {
			if x, ok := fieldInt64(v); ok {
				*field(u) = x
			}
			continue
		}
		// These fields have a different domain representation.
		switch k {
		case "date_of_birth_ms":
			if x, ok := fieldInt64(v); ok {
				u.DateOfBirthMs = new(x)
			}
		case "failed_login_count":
			if x, ok := fieldInt64(v); ok {
				u.FailedLoginCount = int(x)
			}
		case "updated_at":
			if x, ok := fieldInt64(v); ok {
				u.UpdatedAt = time.UnixMilli(x)
			}
		}
	}
}

// ── Refresh Tokens ────────────────────────────────────────────────

func (r *Repo) FindRefreshTokenByHash(_ context.Context, hash string) (*service.RefreshTokenRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.refreshTokens {
		if t.TokenHash == hash && t.ConsumedAtMs == 0 {
			cp := *t
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) FindRefreshTokenByHashIncludingConsumed(_ context.Context, hash string) (*service.RefreshTokenRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.refreshTokens {
		if t.TokenHash == hash {
			cp := *t
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) CreateRefreshToken(_ context.Context, rec *service.RefreshTokenRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec.RecoveryEmailID != "" && r.heldRecoveryEmailLocked(rec.UserID, recoveryEmailWithID(rec.RecoveryEmailID)) < 0 {
		return "", fmt.Errorf("memory: CreateRefreshToken: %w", service.ErrNotFound)
	}
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.refreshTokens[id] = &cp
	return id, nil
}

func (r *Repo) DeleteRefreshToken(_ context.Context, nodeID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if token := r.refreshTokens[nodeID]; token != nil {
		r.revokeNonHumanIdentityDelegationSIDLocked(token.SID, time.Now().UnixMilli())
	}
	delete(r.refreshTokens, nodeID)
	return nil
}

func (r *Repo) DeleteRefreshTokensForUser(_ context.Context, userID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, t := range r.refreshTokens {
		if t.UserID == userID {
			r.revokeNonHumanIdentityDelegationSIDLocked(t.SID, time.Now().UnixMilli())
			delete(r.refreshTokens, id)
		}
	}
	return nil
}

// ConsumeRefreshTokenByHash atomically marks the row consumed. Returns
// service.ErrUnauthenticated if the row is missing or already consumed,
// so concurrent rotations resolve to exactly one winner.
func (r *Repo) ConsumeRefreshTokenByHash(_ context.Context, hash string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.refreshTokens {
		if t.TokenHash == hash {
			if t.ConsumedAtMs != 0 {
				return service.ErrUnauthenticated
			}
			t.ConsumedAtMs = atMs
			return nil
		}
	}
	return service.ErrUnauthenticated
}

// ── Passkey Credentials ───────────────────────────────────────────

func (r *Repo) ListPasskeyCredentials(_ context.Context, userID string) ([]*service.PasskeyCredRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*service.PasskeyCredRecord
	for _, c := range r.passkeyCreds {
		if c.UserID == userID {
			cp := *c
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (r *Repo) GetPasskeyCredentialByCredID(_ context.Context, credentialID string) (*service.PasskeyCredRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.passkeyCreds {
		if c.CredentialID == credentialID {
			cp := *c
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) CreatePasskeyCredential(_ context.Context, rec *service.PasskeyCredRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.passkeyCreds[id] = &cp
	return id, nil
}

func (r *Repo) UpdatePasskeyCredential(_ context.Context, nodeID string, fields map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.passkeyCreds[nodeID]
	if !ok {
		return fmt.Errorf("passkey credential %s not found", nodeID)
	}
	if v, ok := fields["sign_count"]; ok {
		c.SignCount, _ = v.(int64)
	}
	if v, ok := fields["last_used_at"]; ok {
		c.LastUsedAt, _ = v.(int64)
	}
	return nil
}

func (r *Repo) DeletePasskeyCredentialsForUser(_ context.Context, userID string) error {
	if userID == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	deleteByUser(r.passkeyCreds, userID, func(c *service.PasskeyCredRecord) string { return c.UserID })
	return nil
}

func (r *Repo) DeletePasskeyCredential(_ context.Context, userID, credentialID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, c := range r.passkeyCreds {
		if userID != "" && c.UserID == userID && c.CredentialID == credentialID {
			delete(r.passkeyCreds, id)
			return nil
		}
	}
	return service.ErrNotFound
}

// ── Passkey Challenges ────────────────────────────────────────────

func (r *Repo) GetPasskeyChallenge(_ context.Context, nodeID string) (*service.PasskeyChallengeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.passkeyChallenges[nodeID]
	if !ok {
		return nil, nil
	}
	cp := *c
	return &cp, nil
}

func (r *Repo) CreatePasskeyChallenge(_ context.Context, rec *service.PasskeyChallengeRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.passkeyChallenges[id] = &cp
	return id, nil
}

func (r *Repo) DeletePasskeyChallenge(_ context.Context, nodeID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.passkeyChallenges, nodeID)
	return nil
}

// ── QR Login Sessions ─────────────────────────────────────────────

func (r *Repo) FindQrLoginSession(_ context.Context, sessionID string) (*service.QrLoginSessionRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.qrSessions {
		if s.SessionID == sessionID {
			cp := *s
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) CreateQrLoginSession(_ context.Context, rec *service.QrLoginSessionRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.qrSessions[id] = &cp
	return id, nil
}

func (r *Repo) UpdateQrLoginSession(_ context.Context, nodeID string, fields map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.qrSessions[nodeID]
	if !ok {
		return fmt.Errorf("qr session %s not found", nodeID)
	}
	if v, ok := fields["status"]; ok {
		s.Status, _ = v.(string)
	}
	if v, ok := fields["user_id"]; ok {
		s.UserID, _ = v.(string)
	}
	if v, ok := fields["approved_device_info"]; ok {
		s.ApprovedDeviceInfo, _ = v.(string)
	}
	if v, ok := fields["updated_at"]; ok {
		s.UpdatedAt, _ = v.(int64)
	}
	return nil
}

// ConsumeQrLoginSession atomically transitions an approved session to
// consumed. The mutex held across read+check+write makes this CAS
// trivially correct for the in-process driver: any second caller sees
// status != "approved" and returns ErrQrLoginNotPending.
func (r *Repo) ConsumeQrLoginSession(_ context.Context, nodeID string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.qrSessions[nodeID]
	if !ok {
		return service.ErrQrLoginNotPending
	}
	if s.Status != "approved" {
		return service.ErrQrLoginNotPending
	}
	s.Status = "consumed"
	s.UpdatedAt = atMs
	return nil
}

// ── OAuth One-Time Codes ──────────────────────────────────────────

func (r *Repo) CreateOAuthOneTimeCode(_ context.Context, rec *service.OAuthOneTimeCodeRecord) (string, error) {
	if rec == nil {
		return "", errors.New("memory: CreateOAuthOneTimeCode: nil record")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.oauthOneTimeCodes[id] = &cp
	return id, nil
}

// ConsumeOAuthOneTimeCode atomically marks an unconsumed, unexpired
// code bound to codeChallenge consumed and returns its record. The mutex
// held across read+check+write makes this CAS trivially correct for the
// in-process driver: any second caller, an expired code, or another
// challenge returns ErrOAuthCodeInvalid.
func (r *Repo) ConsumeOAuthOneTimeCode(_ context.Context, codeHash, codeChallenge string, atMs int64) (*service.OAuthOneTimeCodeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.oauthOneTimeCodes {
		if c.CodeHash != codeHash {
			continue
		}
		if c.ConsumedAt != 0 || c.ExpiresAt <= atMs || c.CodeChallenge != codeChallenge {
			return nil, service.ErrOAuthCodeInvalid
		}
		c.ConsumedAt = atMs
		cp := *c
		return &cp, nil
	}
	return nil, service.ErrOAuthCodeInvalid
}

// RecordNativeTokenRedemption records a redeemed native ID token's replay
// key, enforcing single-use. The mutex held across scan+insert makes the
// insert-or-reject trivially atomic for the in-process driver: the first
// call for a key inserts and returns nil; any second call with the same key
// (a replay of the same bearer token) returns ErrNativeTokenReplayed —
// matching the postgres/sqlite unique-index semantics.
func (r *Repo) RecordNativeTokenRedemption(_ context.Context, rec *service.NativeTokenRedemptionRecord) (string, error) {
	if rec == nil {
		return "", errors.New("memory: RecordNativeTokenRedemption: nil record")
	}
	if rec.ReplayKey == "" {
		return "", fmt.Errorf("%w: missing replay key", service.ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.nativeRedemptions {
		if e.ReplayKey == rec.ReplayKey {
			return "", service.ErrNativeTokenReplayed
		}
	}
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.nativeRedemptions[id] = &cp
	return id, nil
}

// ── Email Login Codes (passwordless OTP) ──────────────────────────

// UpsertEmailLoginCode replaces any existing code for the email so at
// most one is live per address. Keyed by email (the unique field).
func (r *Repo) UpsertEmailLoginCode(_ context.Context, rec *service.EmailLoginCodeRecord) (string, error) {
	if rec == nil {
		return "", errors.New("memory: UpsertEmailLoginCode: nil record")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, c := range r.emailLoginCodes {
		if c.Email == rec.Email {
			delete(r.emailLoginCodes, id)
		}
	}
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.emailLoginCodes[id] = &cp
	return id, nil
}

func (r *Repo) CountEmailLoginCodeAttempt(_ context.Context, email string, atMs int64) (*service.EmailLoginCodeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.emailLoginCodes {
		if c.Email != email {
			continue
		}
		if c.ConsumedAt != 0 || c.ExpiresAt <= atMs || (c.MaxAttempts > 0 && c.AttemptCount >= c.MaxAttempts) {
			return nil, nil
		}
		c.AttemptCount++
		cp := *c
		return &cp, nil
	}
	return nil, nil
}

// ConsumeEmailLoginCode atomically marks the email's unconsumed,
// unexpired code consumed and returns it. Any second caller, an expired
// code, or a missing code returns ErrEmailLoginCodeInvalid.
func (r *Repo) ConsumeEmailLoginCode(_ context.Context, email string, atMs int64) (*service.EmailLoginCodeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.emailLoginCodes {
		if c.Email != email {
			continue
		}
		if c.ConsumedAt != 0 || c.ExpiresAt <= atMs {
			return nil, service.ErrEmailLoginCodeInvalid
		}
		c.ConsumedAt = atMs
		cp := *c
		return &cp, nil
	}
	return nil, service.ErrEmailLoginCodeInvalid
}

// ── Magic Link Tokens (passwordless) ──────────────────────────────

func (r *Repo) CreateMagicLinkToken(_ context.Context, rec *service.MagicLinkTokenRecord) (string, error) {
	if rec == nil {
		return "", errors.New("memory: CreateMagicLinkToken: nil record")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.magicLinkTokens[id] = &cp
	return id, nil
}

// ConsumeMagicLinkToken atomically marks an unconsumed, unexpired token
// consumed and returns it. A replay, an expired token, or a missing
// token returns ErrMagicLinkInvalid.
func (r *Repo) ConsumeMagicLinkToken(_ context.Context, tokenHash string, atMs int64) (*service.MagicLinkTokenRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.magicLinkTokens {
		if t.TokenHash != tokenHash {
			continue
		}
		if t.ConsumedAt != 0 || t.ExpiresAt <= atMs {
			return nil, service.ErrMagicLinkInvalid
		}
		t.ConsumedAt = atMs
		cp := *t
		return &cp, nil
	}
	return nil, service.ErrMagicLinkInvalid
}

// ── Phone Verification Codes (SMS OTP) ─────────────────────────────

// UpsertPhoneVerificationCode replaces any existing code for the user so
// at most one is live per user. Keyed by user_id.
func (r *Repo) UpsertPhoneVerificationCode(_ context.Context, rec *service.PhoneVerificationCodeRecord) (string, error) {
	if rec == nil {
		return "", errors.New("memory: UpsertPhoneVerificationCode: nil record")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, c := range r.phoneVerifyCodes {
		if c.UserID == rec.UserID {
			delete(r.phoneVerifyCodes, id)
		}
	}
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.phoneVerifyCodes[id] = &cp
	return id, nil
}

func (r *Repo) CountPhoneVerificationCodeAttempt(_ context.Context, userID string, atMs int64) (*service.PhoneVerificationCodeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.phoneVerifyCodes {
		if c.UserID != userID {
			continue
		}
		if c.ConsumedAt != 0 || c.ExpiresAt <= atMs || (c.MaxAttempts > 0 && c.AttemptCount >= c.MaxAttempts) {
			return nil, nil
		}
		c.AttemptCount++
		cp := *c
		return &cp, nil
	}
	return nil, nil
}

// ConsumePhoneVerificationCode atomically marks the user's unconsumed,
// unexpired code consumed and returns it. Any second caller, an expired
// code, or a missing code returns ErrPhoneCodeInvalid.
func (r *Repo) ConsumePhoneVerificationCode(_ context.Context, userID string, atMs int64) (*service.PhoneVerificationCodeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.phoneVerifyCodes {
		if c.UserID != userID {
			continue
		}
		if c.ConsumedAt != 0 || c.ExpiresAt <= atMs {
			return nil, service.ErrPhoneCodeInvalid
		}
		c.ConsumedAt = atMs
		cp := *c
		return &cp, nil
	}
	return nil, service.ErrPhoneCodeInvalid
}

func (r *Repo) SetUserPhoneVerified(_ context.Context, userID, phoneNumber string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok {
		return fmt.Errorf("user %s not found", userID)
	}
	u.PhoneNumber = phoneNumber
	u.PhoneVerified = true
	u.PhoneVerifiedAt = atMs
	return nil
}

// ── TOTP Credentials ──────────────────────────────────────────────

func (r *Repo) GetTotpCredential(_ context.Context, userID string) (*service.TotpCredRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.totpCreds {
		if c.UserID == userID {
			cp := *c
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) CreateTotpCredential(_ context.Context, rec *service.TotpCredRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.totpCreds[id] = &cp
	return id, nil
}

func (r *Repo) UpdateTotpCredential(_ context.Context, nodeID string, fields map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.totpCreds[nodeID]
	if !ok {
		return fmt.Errorf("totp credential %s not found", nodeID)
	}
	if v, ok := fields["verified"]; ok {
		c.Verified, _ = v.(bool)
	}
	if v, ok := fields["last_used_at"]; ok {
		c.LastUsedAt, _ = v.(int64)
	}
	return nil
}

func (r *Repo) DeleteTotpCredential(_ context.Context, nodeID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.totpCreds, nodeID)
	return nil
}

func (r *Repo) DeleteTotpCredentialsForUser(_ context.Context, userID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, c := range r.totpCreds {
		if c.UserID == userID {
			delete(r.totpCreds, id)
		}
	}
	return nil
}

// ── Recovery Codes ────────────────────────────────────────────────

func (r *Repo) CreateRecoveryCode(_ context.Context, rec *service.RecoveryCodeRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.recoveryCodes[id] = &cp
	return id, nil
}

func (r *Repo) FindRecoveryCodeByHash(_ context.Context, userID, hash string) (*service.RecoveryCodeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rc := range r.recoveryCodes {
		if rc.UserID == userID && rc.CodeHash == hash {
			cp := *rc
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) UpdateRecoveryCode(_ context.Context, nodeID string, fields map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rc, ok := r.recoveryCodes[nodeID]
	if !ok {
		return fmt.Errorf("recovery code %s not found", nodeID)
	}
	if v, ok := fields["used"]; ok {
		rc.Used, _ = v.(bool)
	}
	if v, ok := fields["used_at"]; ok {
		rc.UsedAt, _ = v.(int64)
	}
	return nil
}

func (r *Repo) DeleteRecoveryCodesForUser(_ context.Context, userID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, rc := range r.recoveryCodes {
		if rc.UserID == userID {
			delete(r.recoveryCodes, id)
		}
	}
	return nil
}

// ── Login Challenges ──────────────────────────────────────────────

func (r *Repo) CreateLoginChallenge(_ context.Context, rec *service.LoginChallengeRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	rec.NodeID = id
	cp := *rec
	r.loginChallenges[id] = &cp
	return id, nil
}

func (r *Repo) GetLoginChallengeByChallengeID(_ context.Context, challengeID string) (*service.LoginChallengeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, lc := range r.loginChallenges {
		if lc.ChallengeID == challengeID {
			cp := *lc
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) DeleteLoginChallenge(_ context.Context, nodeID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.loginChallenges, nodeID)
	return nil
}

// ── Invitations ───────────────────────────────────────────────────

func (r *Repo) FindInvitationByHash(_ context.Context, tokenHash string) (*service.InvitationRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, inv := range r.invitations {
		if inv.TokenHash == tokenHash {
			cp := *inv
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) UpdateInvitation(_ context.Context, nodeID string, fields map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	inv, ok := r.invitations[nodeID]
	if !ok {
		return fmt.Errorf("invitation %s not found", nodeID)
	}
	if v, ok := fields["accepted_at"]; ok {
		inv.AcceptedAt, _ = v.(int64)
	}
	return nil
}

// AcceptInvitation applies one acceptance of an account invitation under one
// hold of the repository lock, so no demotion of the inviter falls between
// the check and the grant. This driver has no control plane, so an inviter
// that is not an account of the project holds nothing.
func (r *Repo) AcceptInvitation(_ context.Context, a service.InvitationAcceptance) error {
	if a.Invitation == nil || a.Invitation.NodeID == "" || a.UserID == "" {
		return errors.New("memory: AcceptInvitation: missing invitation or user id")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	inv, ok := r.invitations[a.Invitation.NodeID]
	if !ok {
		return fmt.Errorf("invitation %s not found", a.Invitation.NodeID)
	}
	if inv.AcceptedAt > 0 {
		return service.ErrInvitationUsed
	}
	var inviter *service.User
	if u, ok := r.users[inv.InvitedBy]; ok {
		inviter = u.Clone()
	}
	if !a.Inviter.Admits(inviter, "") {
		return service.ErrInviterMayNoLongerInvite
	}
	if err := r.updateUserLocked(a.UserID, a.Activation); err != nil {
		return err
	}
	inv.AcceptedAt = a.AcceptedAtMs
	return nil
}

// ── Password Reset Tokens ─────────────────────────────────────────

func (r *Repo) CreatePasswordResetToken(_ context.Context, t *service.PasswordResetToken) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	t.NodeID = id
	cp := *t
	r.passwordResets[id] = &cp
	return nil
}

func (r *Repo) FindPasswordResetTokenByHash(_ context.Context, hash string) (*service.PasswordResetToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.passwordResets {
		if t.TokenHash == hash {
			cp := *t
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) MarkPasswordResetTokenConsumed(_ context.Context, id string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.passwordResets[id]
	if !ok {
		return fmt.Errorf("password reset token %s not found", id)
	}
	t.ConsumedAt = atMs
	return nil
}

// ── Email Verification Tokens ─────────────────────────────────────

func (r *Repo) CreateEmailVerificationToken(_ context.Context, t *service.EmailVerificationToken) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	t.NodeID = id
	cp := *t
	r.emailVerifications[id] = &cp
	return nil
}

func (r *Repo) FindEmailVerificationTokenByHash(_ context.Context, hash string) (*service.EmailVerificationToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.emailVerifications {
		if t.TokenHash == hash {
			cp := *t
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) MarkEmailVerificationTokenConsumed(_ context.Context, id string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.emailVerifications[id]
	if !ok {
		return fmt.Errorf("email verification token %s not found", id)
	}
	t.ConsumedAt = atMs
	return nil
}

func (r *Repo) SetUserEmailVerified(_ context.Context, userID, email string, atMs int64, clearPassword bool) (verified, passwordCleared bool, err error) {
	if userID == "" || email == "" {
		return false, false, errors.New("memory: SetUserEmailVerified: missing user id or email")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok || u.Email != email {
		return false, false, nil
	}
	before := *u
	u.EmailVerified = true
	u.EmailVerifiedAt = atMs
	u.UpdatedAt = time.UnixMilli(atMs)
	passwordCleared = clearPassword && u.PasswordHash != ""
	if clearPassword {
		u.PasswordHash = ""
		u.PasswordChangeRequired = false
	}
	r.revokeNonHumanIdentityDelegationUserLocked(&before, u, atMs)
	return true, passwordCleared, nil
}

func (r *Repo) SetUserIDVVerified(_ context.Context, userID string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok {
		return fmt.Errorf("user %s not found", userID)
	}
	before := *u
	u.IDVVerified = true
	u.IDVVerifiedAt = atMs
	r.revokeNonHumanIdentityDelegationUserLocked(&before, u, atMs)
	return nil
}

// ── Email Change Tokens ───────────────────────────────────────────

func (r *Repo) CreateEmailChangeToken(_ context.Context, t *service.EmailChangeToken) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID()
	t.NodeID = id
	cp := *t
	r.emailChanges[id] = &cp
	return nil
}

func (r *Repo) FindEmailChangeTokenByHash(_ context.Context, hash string) (*service.EmailChangeToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.emailChanges {
		if t.TokenHash == hash {
			cp := *t
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) FindUserByProviderID(_ context.Context, provider, providerUserID string) (*service.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, oi := range r.oauthIdentities {
		if oi.Provider == provider && oi.ProviderUserID == providerUserID {
			u, ok := r.users[oi.UserID]
			if !ok {
				return nil, nil
			}
			cp := *u.Clone()
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *Repo) MarkEmailChangeTokenConsumed(_ context.Context, id string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.emailChanges[id]
	if !ok {
		return fmt.Errorf("email change token %s not found", id)
	}
	t.ConsumedAt = atMs
	return nil
}

func (r *Repo) UpdateUserEmail(_ context.Context, userID, newEmail string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok {
		return fmt.Errorf("user %s not found", userID)
	}
	if newEmail != "" && r.recoveryEmailHeldLocked(newEmail) {
		return fmt.Errorf("email %q is a recovery email: %w", newEmail, service.ErrAlreadyExists)
	}
	// The SQL drivers' folded-email unique index, as in UpdateUser.
	for id, other := range r.users {
		if id != userID && newEmail != "" && service.FoldEmail(other.Email) == service.FoldEmail(newEmail) {
			return fmt.Errorf("email %q: %w", newEmail, service.ErrAlreadyExists)
		}
	}
	before := *u
	u.Email = newEmail
	u.EmailVerified = true
	u.EmailVerifiedAt = atMs
	u.UpdatedAt = time.UnixMilli(atMs)
	r.revokeNonHumanIdentityDelegationUserLocked(&before, u, atMs)
	return nil
}

func (r *Repo) CreateOAuthIdentity(_ context.Context, oi *service.OAuthIdentity) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.oauthIdentities {
		if existing.Provider == oi.Provider && existing.ProviderUserID == oi.ProviderUserID {
			return fmt.Errorf("oauth identity %s/%s: %w", oi.Provider, oi.ProviderUserID, service.ErrAlreadyExists)
		}
	}
	id := r.nextID()
	oi.NodeID = id
	cp := *oi
	r.oauthIdentities[id] = &cp
	return nil
}

func (r *Repo) ListOAuthIdentitiesForUser(_ context.Context, userID string) ([]*service.OAuthIdentity, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*service.OAuthIdentity
	for _, oi := range r.oauthIdentities {
		if oi.UserID == userID {
			cp := *oi
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (r *Repo) DeleteOAuthIdentity(_ context.Context, userID, provider, providerUserID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, oi := range r.oauthIdentities {
		if oi.UserID == userID && oi.Provider == provider && oi.ProviderUserID == providerUserID {
			delete(r.oauthIdentities, id)
			return nil
		}
	}
	return service.ErrNotFound
}

// ── Audit Events ──────────────────────────────────────────────────

// CreateAuditEvent stores a copy of the event and returns its id. A blank
// Event.ID is server-minted; a non-empty one is honoured (so a caller can
// pin an id). The stored Details map is deep-copied so a later mutation of
// the caller's map cannot alter the persisted event.
func (r *Repo) CreateAuditEvent(_ context.Context, e *service.AuditEvent) (string, error) {
	if e == nil {
		return "", errors.New("memory: CreateAuditEvent: nil event")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	id := e.ID
	if id == "" {
		id = r.nextID()
	}
	cp := *e
	cp.ID = id
	cp.Details = copyDetails(e.Details)
	r.auditEvents[id] = &cp
	return id, nil
}

// ListAuditEventsForUser returns the events where userID is the actor OR the
// target, newest first (created-at desc, then id desc), capped at limit.
func (r *Repo) ListAuditEventsForUser(_ context.Context, userID string, limit int) ([]*service.AuditEvent, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("memory: ListAuditEventsForUser: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*service.AuditEvent, 0)
	for _, e := range r.auditEvents {
		if e.ActorUserID != userID && e.TargetUserID != userID {
			continue
		}
		cp := *e
		cp.Details = copyDetails(e.Details)
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID > out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// DeleteAuditEventsBefore removes every stored audit event whose occurred-at
// instant (CreatedAt) is strictly older than cutoffMs, returning the number
// removed. It is the in-memory equivalent of the storage-limitation sweep the
// postgres/sqlite drivers run in batches; the map fits in memory, so it deletes
// the whole eligible set in one pass.
func (r *Repo) DeleteAuditEventsBefore(_ context.Context, cutoffMs int64) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	deleted := 0
	for id, e := range r.auditEvents {
		if e.CreatedAt < cutoffMs {
			delete(r.auditEvents, id)
			deleted++
		}
	}
	return deleted, nil
}

// copyDetails returns a shallow copy of an audit event's details map so the
// stored/returned event does not alias the caller's map. Nil in, nil out.
func copyDetails(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// ── Identity Verification Records ─────────────────────────────────

func (r *Repo) CreateIdentityVerification(_ context.Context, rec *service.IdentityVerificationRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec.VerificationID == "" {
		return errors.New("identity verification: missing verification id")
	}
	if _, exists := r.idvRecords[rec.VerificationID]; exists {
		return fmt.Errorf("identity verification %s already exists", rec.VerificationID)
	}
	rec.NodeID = r.nextID()
	cp := *rec
	r.idvRecords[rec.VerificationID] = &cp
	return nil
}

func (r *Repo) GetIdentityVerification(_ context.Context, verificationID string) (*service.IdentityVerificationRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.idvRecords[verificationID]
	if !ok {
		return nil, nil
	}
	cp := *rec
	return &cp, nil
}

func (r *Repo) GetLatestIdentityVerificationForUser(_ context.Context, userID string) (*service.IdentityVerificationRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var latest *service.IdentityVerificationRecord
	for _, rec := range r.idvRecords {
		if rec.UserID != userID {
			continue
		}
		if latest == nil || rec.CreatedAt > latest.CreatedAt {
			latest = rec
		}
	}
	if latest == nil {
		return nil, nil
	}
	cp := *latest
	return &cp, nil
}

func (r *Repo) UpdateIdentityVerificationStatus(_ context.Context, verificationID, status, rejectionReason string, completedAtMs, updatedAtMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.idvRecords[verificationID]
	if !ok {
		return fmt.Errorf("identity verification %s not found", verificationID)
	}
	rec.Status = status
	rec.RejectionReason = rejectionReason
	rec.CompletedAt = completedAtMs
	rec.UpdatedAt = updatedAtMs
	return nil
}

// ── Parental consent ──────────────────────────────────────────────

func (r *Repo) CreateParentalConsent(_ context.Context, rec *service.ParentalConsentRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec.ConsentID == "" {
		return errors.New("parental consent: missing consent id")
	}
	if _, exists := r.parentalConsents[rec.ConsentID]; exists {
		return fmt.Errorf("parental consent %s already exists", rec.ConsentID)
	}
	rec.ProjectID = r.projectID
	cp := *rec
	r.parentalConsents[rec.ConsentID] = &cp
	return nil
}

func (r *Repo) GetActiveParentalConsentForChild(_ context.Context, childUserID string) (*service.ParentalConsentRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var latest *service.ParentalConsentRecord
	for _, rec := range r.parentalConsents {
		if rec.ChildUserID != childUserID || rec.RevokedAt != 0 {
			continue
		}
		if latest == nil || rec.GrantedAt > latest.GrantedAt {
			latest = rec
		}
	}
	if latest == nil {
		return nil, nil
	}
	cp := *latest
	return &cp, nil
}

// ListActiveParentalConsentsForChild returns every non-revoked consent for the
// child, newest grant first (ties broken by id, matching the SQL drivers).
func (r *Repo) ListActiveParentalConsentsForChild(_ context.Context, childUserID string) ([]*service.ParentalConsentRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*service.ParentalConsentRecord, 0, 2)
	for _, rec := range r.parentalConsents {
		if rec.ChildUserID != childUserID || rec.RevokedAt != 0 {
			continue
		}
		cp := *rec
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].GrantedAt != out[j].GrantedAt {
			return out[i].GrantedAt > out[j].GrantedAt
		}
		return out[i].ConsentID < out[j].ConsentID
	})
	return out, nil
}

func (r *Repo) MarkParentalConsentRevoked(_ context.Context, consentID, revokedByUserID string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.parentalConsents[consentID]
	if !ok {
		return fmt.Errorf("parental consent %s not found", consentID)
	}
	rec.RevokedAt = atMs
	rec.RevokedByUserID = revokedByUserID
	return nil
}

// ── Guardian edges ──────────────────────────────────────────────────

// CreateManagedChildAccount persists the three artifacts of the
// parent-creates-child flow — the child user row, the (guardian -> child)
// edge, and the parental-consent record — under ONE lock hold, the memory
// driver's equivalent of the SQL drivers' single transaction: a failure at
// any step (a duplicate username) leaves NONE of the three behind.
func (r *Repo) CreateManagedChildAccount(_ context.Context, u *service.User, edge *service.GuardianEdge, consent *service.ParentalConsentRecord) error {
	if u == nil || edge == nil || consent == nil {
		return errors.New("memory: CreateManagedChildAccount: nil user, edge, or consent")
	}
	if edge.GuardianUserID == "" {
		return errors.New("memory: CreateManagedChildAccount: missing guardian user id")
	}
	if consent.ConsentID == "" {
		return errors.New("memory: CreateManagedChildAccount: missing consent id")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Mirror the SQL drivers' partial unique index on (project_id, username)
	// WHERE username <> '' — checked BEFORE any mutation so a duplicate leaves
	// the store untouched, identically to a rolled-back transaction.
	if u.Username != "" {
		for _, existing := range r.users {
			if existing.Username == u.Username {
				return fmt.Errorf("username %q: %w", u.Username, service.ErrAlreadyExists)
			}
		}
	}
	if u.AccountAddress != "" {
		for _, existing := range r.users {
			if existing.AccountAddress == u.AccountAddress {
				return fmt.Errorf("account address %q: %w", u.AccountAddress, service.ErrAlreadyExists)
			}
		}
	}
	// The SQL drivers enforce these two inside the same transaction, via
	// users_project_email_fold_uidx and the parental_consents primary key,
	// so a colliding email or a reused consent id is ErrAlreadyExists there.
	// Checking them here keeps the drivers identical — and stops a reused
	// consent id from overwriting a retained compliance artifact in place.
	if u.Email != "" {
		for _, existing := range r.users {
			if service.FoldEmail(existing.Email) == service.FoldEmail(u.Email) {
				return fmt.Errorf("email %q: %w", u.Email, service.ErrAlreadyExists)
			}
		}
	}
	if _, clash := r.parentalConsents[consent.ConsentID]; clash {
		return fmt.Errorf("consent %q: %w", consent.ConsentID, service.ErrAlreadyExists)
	}
	// Honour a caller-provided id, matching CreateUser.
	id := u.ID
	if id == "" {
		id = r.nextID()
	} else if _, clash := r.users[id]; clash {
		return fmt.Errorf("user id %q: %w", id, service.ErrAlreadyExists)
	}
	u.ID = id
	if u.Kind == "" {
		u.Kind = service.UserKindHuman
	}
	cp := *u.Clone()
	r.users[id] = &cp

	edge.ProjectID = r.projectID
	edge.ChildUserID = id
	ecp := *edge
	r.guardianEdges[guardianEdgeKey(edge.GuardianUserID, id)] = &ecp

	consent.ProjectID = r.projectID
	consent.ChildUserID = id
	ccp := *consent
	r.parentalConsents[consent.ConsentID] = &ccp
	return nil
}

// guardianEdgeKey keys the guardianEdges map on the (guardian, child) pair;
// the NUL separator cannot appear in a user id.
func guardianEdgeKey(guardianUserID, childUserID string) string {
	return guardianUserID + "\x00" + childUserID
}

func (r *Repo) UpsertGuardianEdge(_ context.Context, e *service.GuardianEdge) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e.GuardianUserID == "" || e.ChildUserID == "" {
		return errors.New("guardian edge: missing guardian or child user id")
	}
	key := guardianEdgeKey(e.GuardianUserID, e.ChildUserID)
	if _, exists := r.guardianEdges[key]; exists {
		// Idempotent re-upsert: preserve the original created_at_ms.
		return nil
	}
	e.ProjectID = r.projectID
	cp := *e
	r.guardianEdges[key] = &cp
	return nil
}

func (r *Repo) DeleteGuardianEdge(_ context.Context, guardianUserID, childUserID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := guardianEdgeKey(guardianUserID, childUserID)
	if _, exists := r.guardianEdges[key]; exists {
		r.revokeNonHumanIdentityDelegationOwnerLocked(childUserID, time.Now().UnixMilli())
		delete(r.guardianEdges, key)
	}
	return nil
}

func (r *Repo) GetGuardianEdge(_ context.Context, guardianUserID, childUserID string) (*service.GuardianEdge, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.guardianEdges[guardianEdgeKey(guardianUserID, childUserID)]
	if !ok {
		return nil, nil
	}
	cp := *e
	return &cp, nil
}

func (r *Repo) ListGuardiansOfChild(_ context.Context, childUserID string, limit, offset int) ([]*service.GuardianEdge, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("memory: ListGuardiansOfChild: limit must be > 0, got %d", limit)
	}
	if offset < 0 {
		offset = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*service.GuardianEdge
	for _, e := range r.guardianEdges {
		if e.ChildUserID != childUserID {
			continue
		}
		cp := *e
		out = append(out, &cp)
	}
	// Stable ordering identical to the SQL drivers (ORDER BY
	// guardian_user_id): the listing reaches clients through GetGuardians,
	// so map-iteration order would make the same call answer differently
	// every time on this driver alone.
	sort.Slice(out, func(i, j int) bool { return out[i].GuardianUserID < out[j].GuardianUserID })
	if offset >= len(out) {
		return nil, nil
	}
	out = out[offset:]
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (r *Repo) ListChildrenOfGuardian(_ context.Context, guardianUserID string, limit, offset int) ([]*service.GuardianEdge, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("memory: ListChildrenOfGuardian: limit must be > 0, got %d", limit)
	}
	if offset < 0 {
		offset = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*service.GuardianEdge
	for _, e := range r.guardianEdges {
		if e.GuardianUserID != guardianUserID {
			continue
		}
		cp := *e
		out = append(out, &cp)
	}
	// Stable ordering identical to the SQL drivers (ORDER BY child_user_id).
	sort.Slice(out, func(i, j int) bool { return out[i].ChildUserID < out[j].ChildUserID })
	if offset >= len(out) {
		return nil, nil
	}
	out = out[offset:]
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ── Sweepers ──────────────────────────────────────────────────────
//
// Each sweeper walks its map deleting rows whose ExpiresAt is
// strictly less than beforeMs, up to `limit` rows. limit <= 0 is
// rejected — the Repository contract requires implementations to
// refuse an unbounded delete batch so a buggy caller cannot stall
// the in-process map under the package lock.

func (r *Repo) DeleteExpiredWebAuthnChallenges(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredWebAuthnChallenges: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, c := range r.passkeyChallenges {
		if n >= limit {
			break
		}
		if c.ExpiresAt < beforeMs {
			delete(r.passkeyChallenges, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredEmailVerificationTokens(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredEmailVerificationTokens: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, t := range r.emailVerifications {
		if n >= limit {
			break
		}
		if t.ExpiresAt < beforeMs {
			delete(r.emailVerifications, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredPasswordResetTokens(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredPasswordResetTokens: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, t := range r.passwordResets {
		if n >= limit {
			break
		}
		if t.ExpiresAt < beforeMs {
			delete(r.passwordResets, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredEmailChangeTokens(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredEmailChangeTokens: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, t := range r.emailChanges {
		if n >= limit {
			break
		}
		if t.ExpiresAt < beforeMs {
			delete(r.emailChanges, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredLoginChallenges(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredLoginChallenges: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, c := range r.loginChallenges {
		if n >= limit {
			break
		}
		if c.ExpiresAt < beforeMs {
			delete(r.loginChallenges, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredOAuthOneTimeCodes(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredOAuthOneTimeCodes: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, c := range r.oauthOneTimeCodes {
		if n >= limit {
			break
		}
		if c.ExpiresAt < beforeMs {
			delete(r.oauthOneTimeCodes, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredNativeTokenRedemptions(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredNativeTokenRedemptions: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, e := range r.nativeRedemptions {
		if n >= limit {
			break
		}
		if e.ExpiresAt < beforeMs {
			delete(r.nativeRedemptions, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredEmailLoginCodes(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredEmailLoginCodes: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, c := range r.emailLoginCodes {
		if n >= limit {
			break
		}
		if c.ExpiresAt < beforeMs {
			delete(r.emailLoginCodes, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredMagicLinkTokens(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredMagicLinkTokens: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, t := range r.magicLinkTokens {
		if n >= limit {
			break
		}
		if t.ExpiresAt < beforeMs {
			delete(r.magicLinkTokens, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredPhoneVerificationCodes(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredPhoneVerificationCodes: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, c := range r.phoneVerifyCodes {
		if n >= limit {
			break
		}
		if c.ExpiresAt < beforeMs {
			delete(r.phoneVerifyCodes, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredQrLoginSessions(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredQrLoginSessions: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, s := range r.qrSessions {
		if n >= limit {
			break
		}
		if s.ExpiresAt < beforeMs {
			delete(r.qrSessions, id)
			n++
		}
	}
	return nil
}

func (r *Repo) DeleteExpiredInvitations(_ context.Context, beforeMs int64, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("memory: DeleteExpiredInvitations: limit must be > 0, got %d", limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, inv := range r.invitations {
		if n >= limit {
			break
		}
		if inv.ExpiresAt < beforeMs {
			delete(r.invitations, id)
			n++
		}
	}
	return nil
}

// ── Sessions ──────────────────────────────────────────────────────

func (r *Repo) CreateSession(_ context.Context, s *service.SessionRecord) (string, error) {
	if s == nil {
		return "", errors.New("memory: CreateSession: nil session")
	}
	if s.SID == "" {
		return "", fmt.Errorf("%w: missing sid", service.ErrInvalidArgument)
	}
	if s.UserID == "" {
		return "", fmt.Errorf("%w: missing user_id", service.ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.sessions {
		if existing.SID == s.SID {
			return "", fmt.Errorf("%w: sid %q", service.ErrAlreadyExists, s.SID)
		}
	}
	id := r.nextID()
	s.NodeID = id
	cp := *s
	r.sessions[id] = &cp
	return id, nil
}

func (r *Repo) GetSessionBySid(_ context.Context, sid string) (*service.SessionRecord, error) {
	if sid == "" {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sessions {
		if s.SID == sid {
			cp := *s
			return &cp, nil
		}
	}
	return nil, nil
}

// RevokeSession is idempotent: a no-op if the session does not exist
// or is already revoked. Concurrent revoke calls converge on the same
// final state rather than racing each other into failure.
func (r *Repo) RevokeSession(_ context.Context, sid string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revokeSessionLocked(sid, atMs)
	return nil
}

// revokeSessionLocked is RevokeSession with r.mu held.
func (r *Repo) revokeSessionLocked(sid string, atMs int64) {
	if sid == "" {
		return
	}
	for _, s := range r.sessions {
		if s.SID == sid {
			if s.RevokedAtMs == 0 {
				s.RevokedAtMs = atMs
				r.revokeNonHumanIdentityDelegationSIDLocked(s.SID, atMs)
			}
			return
		}
	}
}

// RevokeSessionsForUser revokes every active session for the user.
// Existing revoked rows are left alone so the original revoke
// timestamp survives.
func (r *Repo) RevokeSessionsForUser(_ context.Context, userID string, atMs int64) error {
	if userID == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sessions {
		if s.UserID == userID && s.RevokedAtMs == 0 {
			s.RevokedAtMs = atMs
			r.revokeNonHumanIdentityDelegationSIDLocked(s.SID, atMs)
		}
	}
	return nil
}

// ── service.DB stub ───────────────────────────────────────────────
//
// The memory driver is Repository-first; raw-node access is not
// meaningful for the in-process map store. The DB stub returns
// service.ErrServiceUnavailable so services that do call into DB
// surface a clear error rather than silent corruption.

var errMemoryDBUnsupported = service.ErrServiceUnavailable

func (r *Repo) GetNode(context.Context, string, string, int, string) (*graph.Node, error) {
	return nil, errMemoryDBUnsupported
}

func (r *Repo) QueryNodes(context.Context, string, string, int, map[string]any) ([]*graph.Node, error) {
	return nil, errMemoryDBUnsupported
}

func (r *Repo) ExecuteAtomic(context.Context, string, string, []graph.Operation) (*graph.CommitResult, error) {
	return &graph.CommitResult{Success: true, Applied: true}, nil
}

func (r *Repo) GetEdgesFrom(context.Context, string, string, string, int) ([]*graph.Edge, error) {
	return nil, nil
}

func (r *Repo) GetEdgesTo(context.Context, string, string, string, int) ([]*graph.Edge, error) {
	return nil, nil
}

func (r *Repo) SearchNodes(context.Context, string, string, int, string) ([]*graph.Node, error) {
	return nil, errMemoryDBUnsupported
}

// RegisterUserInTenant is a no-op on the in-memory driver. The
// in-memory store bypasses the graph two-tier model entirely, so
// there is no global registry / tenant-membership to enforce.
func (r *Repo) RegisterUserInTenant(_ context.Context, _, _, _, _, _ string) error {
	return nil
}

// compile-time interface assertion
var (
	_ service.Repository = (*Repo)(nil)
	_ service.DB         = (*Repo)(nil)
)

func (r *Repo) AssignAccountAddress(_ context.Context, userID, address string) (string, error) {
	if userID == "" || address == "" {
		return "", errors.New("memory: AssignAccountAddress: missing user id or address")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[userID]
	if !ok {
		return "", nil
	}
	if u.AccountAddress != "" {
		return u.AccountAddress, nil
	}
	for id, other := range r.users {
		if id != userID && other.AccountAddress == address {
			return "", fmt.Errorf("account address %q: %w", address, service.ErrAlreadyExists)
		}
	}
	u.AccountAddress = address
	return address, nil
}

// SettleNonHumanIdentityTransfer settles the transfer under the store's lock,
// only while it still waits on pendingOwnerID.
func (r *Repo) SettleNonHumanIdentityTransfer(_ context.Context, nonHumanIdentityID, pendingOwnerID string, accept bool, atMs int64) (bool, []string, error) {
	if nonHumanIdentityID == "" || pendingOwnerID == "" {
		return false, nil, errors.New("memory: SettleNonHumanIdentityTransfer: missing non-human identity or pending owner id")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.users[nonHumanIdentityID]
	if u == nil {
		return false, nil, nil
	}
	before := *u
	changed := u.SettleNonHumanIdentityTransfer(pendingOwnerID, accept, atMs)
	var revoked []string
	if changed && before.OwnerUserID != u.OwnerUserID {
		revoked = r.ownerChangedLocked(nonHumanIdentityID)
	}
	if changed && service.NonHumanIdentityCreationAuthorityLost(&before, u) {
		r.invalidateNonHumanIdentityCreations(nonHumanIdentityID)
	}
	if changed {
		r.revokeNonHumanIdentityDelegationUserLocked(&before, u, atMs)
	}
	return changed, revoked, nil
}

// SetNonHumanIdentityOwnership writes the non-human identity's owners under
// the store's lock, only while expectedOwnerID still owns it.
func (r *Repo) SetNonHumanIdentityOwnership(_ context.Context, nonHumanIdentityID, expectedOwnerID, ownerID, pendingOwnerID string, atMs int64) (bool, []string, error) {
	if nonHumanIdentityID == "" || expectedOwnerID == "" || ownerID == "" {
		return false, nil, errors.New("memory: SetNonHumanIdentityOwnership: missing non-human identity or owner id")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.users[nonHumanIdentityID]
	if u == nil {
		return false, nil, nil
	}
	before := *u
	changed := u.SetNonHumanIdentityOwnership(expectedOwnerID, ownerID, pendingOwnerID, atMs)
	var revoked []string
	if changed && before.OwnerUserID != u.OwnerUserID {
		revoked = r.ownerChangedLocked(nonHumanIdentityID)
	}
	if changed && service.NonHumanIdentityCreationAuthorityLost(&before, u) {
		r.invalidateNonHumanIdentityCreations(nonHumanIdentityID)
	}
	if changed {
		r.revokeNonHumanIdentityDelegationUserLocked(&before, u, atMs)
	}
	return changed, revoked, nil
}

// ApplyAccountMerge is the merge under the store's lock: the records change
// through AccountMerge.ApplyToUsers, then the side tables follow.
func (r *Repo) ApplyAccountMerge(_ context.Context, m service.AccountMerge) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	before := make(map[string]service.User, len(r.users))
	for id, u := range r.users {
		before[id] = *u
	}
	defer func() {
		for id, u := range before {
			if now := r.users[id]; now != nil && now.OwnerUserID != u.OwnerUserID {
				r.ownerChangedLocked(id)
			}
			r.revokeNonHumanIdentityDelegationUserLocked(&u, r.users[id], m.AtMs)
		}
	}()
	// A missing account is nil, which ApplyToUsers refuses.
	if err := m.ApplyToUsers(r.users[m.SurvivorID], r.users[m.OtherID], r.recoveryEmails, service.OwnedNonHumanIdentities(r.users)); err != nil {
		return err
	}
	r.mergePhoneClaimsLocked(m)
	r.invalidateNonHumanIdentityCreations(m.OtherID)
	for _, u := range r.users {
		before := *u
		m.ApplyToNonHumanIdentity(u)
		if service.NonHumanIdentityCreationAuthorityLost(&before, u) {
			r.invalidateNonHumanIdentityCreations(u.ID)
		}
	}
	for _, oi := range r.oauthIdentities {
		if oi.UserID == m.OtherID {
			oi.UserID = m.SurvivorID
		}
	}
	for h, rt := range r.refreshTokens {
		if rt.UserID == m.OtherID {
			delete(r.refreshTokens, h)
		}
	}
	for _, se := range r.sessions {
		if se.UserID == m.OtherID && se.RevokedAtMs == 0 {
			se.RevokedAtMs = m.AtMs
		}
	}
	return nil
}

func (r *Repo) ConsumeReauthenticationChallenge(_ context.Context, nodeID, userID, action, resourceID string, atMs int64) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	record := r.passkeyChallenges[nodeID]
	if record == nil || action == "" || userID == "" || record.UserID != userID || record.Action != action || record.ResourceID != resourceID || record.ExpiresAt <= atMs || record.CreatedAt > atMs || record.ChallengeType != "authentication" {
		return false, nil
	}
	delete(r.passkeyChallenges, nodeID)
	return true, nil
}

func (r *Repo) HasGuardianDeletionReceipt(_ context.Context, guardianID, childID string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, found := r.guardianDeletions[[2]string{guardianID, childID}]
	return found, nil
}

func (r *Repo) DeleteUserWithGuardianReceipt(_ context.Context, userID, guardianID string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	edgeFound := r.guardianEdges[guardianEdgeKey(guardianID, userID)] != nil
	if userID == "" || guardianID == "" || userID == guardianID || atMs <= 0 || !edgeFound || !service.GuardianDeletionParticipantsAllowed(r.users[guardianID], r.users[userID]) {
		return service.ErrPermissionDenied
	}
	if r.guardianDeletions == nil {
		r.guardianDeletions = make(map[[2]string]int64)
	}
	r.deleteUserLocked(userID)
	r.guardianDeletions[[2]string{guardianID, userID}] = atMs
	return nil
}

func (r *Repo) MarkPasskeyReauthenticationEligible(_ context.Context, verified *service.PasskeyCredRecord) (bool, error) {
	if verified == nil {
		return false, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	current := r.passkeyCreds[verified.NodeID]
	if current == nil || verified.NodeID == "" || verified.UserID == "" || verified.PublicKey == "" || current.UserID != verified.UserID || current.CredentialID != verified.CredentialID || current.PublicKey != verified.PublicKey {
		return false, nil
	}
	current.ReauthenticationEligible = true
	return true, nil
}
