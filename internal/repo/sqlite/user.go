package sqlite

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/service"
)

// userColumns is the canonical SELECT list for the users table, listed once
// so every reader decodes the same column ordering (mirrors the postgres
// driver). SQLite stores booleans as INTEGER 0/1, so scanUser reads the bool
// columns into int64 and converts — database/sql does not coerce int->bool.
const userColumns = `
	id, email, name, role, avatar_url, status, recovery_email,
	password_hash, quota_bytes, totp_required,
	failed_login_count, locked_until_ms,
	email_verified, email_verified_at_ms,
	idv_verified, idv_verified_at_ms,
	phone_number, phone_verified, phone_verified_at_ms,
	date_of_birth_ms,
	last_login_at_ms,
	external_id,
	deletion_scheduled_at_ms,
	is_anonymous, anonymous_last_seen_ms,
	market, username, account_address, merged_into_user_id,
	password_change_required,
	identity_kind, owner_user_id, pending_owner_user_id,
	managed_by_tenant_id, set_up_at_ms, setup_epoch,
	created_at_ms, updated_at_ms, date_of_birth_present`

// userColumnsPrefixed qualifies every column with the given table alias so
// joins keep the shared column list — and scanUser ordering — authoritative.
func userColumnsPrefixed(alias string) string {
	cols := strings.Split(userColumns, ",")
	for i, c := range cols {
		cols[i] = alias + "." + strings.TrimSpace(c)
	}
	return strings.Join(cols, ", ")
}

func scanUser(s scanner) (*service.User, error) {
	var (
		u                                                      service.User
		dateOfBirthPresent                                     bool
		createdAtMs, updatedAtMs                               int64
		quotaBytes, lockedUntilMs                              int64
		failedLoginCount                                       int64
		emailVerifiedAtMs, idvVerifiedAtMs, lastLoginAtMs      int64
		phoneVerifiedAtMs, dateOfBirthMs                       int64
		deletionScheduledAtMs, anonymousLastSeenMs             int64
		emailVerified, idvVerified, totpRequired               int64
		phoneVerified, isAnonymous                             int64
		id, email, name, role, avatar, status, recovery, phash string
		phoneNumber                                            string
		externalID                                             string
		market, username, accountAddress, mergedInto           string
		passwordChangeRequired                                 int64
	)
	if err := s.Scan(
		&id, &email, &name, &role, &avatar, &status, &recovery,
		&phash, &quotaBytes, &totpRequired,
		&failedLoginCount, &lockedUntilMs,
		&emailVerified, &emailVerifiedAtMs,
		&idvVerified, &idvVerifiedAtMs,
		&phoneNumber, &phoneVerified, &phoneVerifiedAtMs,
		&dateOfBirthMs,
		&lastLoginAtMs,
		&externalID,
		&deletionScheduledAtMs,
		&isAnonymous, &anonymousLastSeenMs,
		&market, &username, &accountAddress, &mergedInto,
		&passwordChangeRequired,
		&u.Kind, &u.OwnerUserID, &u.PendingOwnerUserID,
		&u.ManagedByTenantID, &u.SetUpAtMs, &u.SetupEpoch,
		&createdAtMs, &updatedAtMs, &dateOfBirthPresent,
	); err != nil {
		return nil, err
	}
	u.ID = id
	u.Email = email
	u.Name = name
	u.Role = role
	u.AvatarURL = avatar
	u.Status = status
	u.RecoveryEmail = recovery
	u.PasswordHash = phash
	u.QuotaBytes = quotaBytes
	u.TotpRequired = totpRequired != 0
	u.FailedLoginCount = int(failedLoginCount)
	u.LockedUntil = lockedUntilMs
	u.EmailVerified = emailVerified != 0
	u.EmailVerifiedAt = emailVerifiedAtMs
	u.IDVVerified = idvVerified != 0
	u.IDVVerifiedAt = idvVerifiedAtMs
	u.PhoneNumber = phoneNumber
	u.PhoneVerified = phoneVerified != 0
	u.PhoneVerifiedAt = phoneVerifiedAtMs
	if dateOfBirthMs > 0 || dateOfBirthPresent {
		u.DateOfBirthMs = new(dateOfBirthMs)
	}
	u.LastLoginAtMs = lastLoginAtMs
	u.ExternalID = externalID
	u.DeletionScheduledAtMs = deletionScheduledAtMs
	u.IsAnonymous = isAnonymous != 0
	u.AnonymousLastSeenMs = anonymousLastSeenMs
	u.Market = market
	u.Username = username
	u.AccountAddress = accountAddress
	u.MergedIntoUserID = mergedInto
	u.PasswordChangeRequired = passwordChangeRequired != 0
	u.CreatedAt = time.UnixMilli(createdAtMs)
	u.UpdatedAt = time.UnixMilli(updatedAtMs)
	return &u, nil
}

// FindUserByEmail, like every account-email comparison in this driver,
// compares lower(email), the expression users_project_email_partial_uidx is
// built on, with a parameter folded by service.FoldEmail. SQLite's built-in
// lower() folds ASCII letters only, which is exactly FoldEmail's rule.
func (r *sqliteRepository) FindUserByEmail(ctx context.Context, email string) (*service.User, error) {
	if email == "" {
		return nil, nil
	}
	const q = `SELECT ` + userColumns + `
		FROM users
		WHERE project_id = $1 AND email <> '' AND lower(email) = $2
		LIMIT 1`
	u, err := scanUser(r.db.QueryRow(ctx, q, r.projectID, service.FoldEmail(email)))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapErr("FindUserByEmail", err)
	}
	return u, nil
}

func (r *sqliteRepository) GetUser(ctx context.Context, userID string) (*service.User, error) {
	if userID == "" {
		return nil, nil
	}
	const q = `SELECT ` + userColumns + `
		FROM users
		WHERE project_id = $1 AND id = $2`
	u, err := scanUser(r.db.QueryRow(ctx, q, r.projectID, userID))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapErr("GetUser", err)
	}
	return u, nil
}

// FindUserByUsername resolves a managed child account by its project-unique
// username. The username <> ” predicate keeps the partial unique index
// (0017) usable, mirroring the email lookup. Mirrors the postgres driver.
func (r *sqliteRepository) FindUserByUsername(ctx context.Context, username string) (*service.User, error) {
	if username == "" {
		return nil, nil
	}
	const q = `SELECT ` + userColumns + `
		FROM users
		WHERE project_id = $1 AND username <> '' AND username = $2
		LIMIT 1`
	u, err := scanUser(r.db.QueryRow(ctx, q, r.projectID, username))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapErr("FindUserByUsername", err)
	}
	return u, nil
}

func (r *sqliteRepository) ListUsers(ctx context.Context, filter service.UserListFilter) ([]*service.User, error) {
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

	where, args := r.userFilterWhere(filter)
	args = append(args, limit, offset)
	q := fmt.Sprintf(`SELECT %s
		FROM users
		WHERE %s
		ORDER BY created_at_ms ASC, id ASC
		LIMIT $%d OFFSET $%d`,
		userColumns, strings.Join(where, " AND "), len(args)-1, len(args))

	rows, err := r.db.Query(ctx, q, args...)
	if err != nil {
		return nil, wrapErr("ListUsers", err)
	}
	defer rows.Close()

	var out []*service.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, wrapErr("ListUsers", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, wrapErr("ListUsers", err)
	}
	return out, nil
}

// CountUsers returns the total number of users matching filter's equality
// predicates (Email/ExternalID), ignoring Offset/Limit. It backs the SCIM
// /Users totalResults so a page reports the true match count rather than the
// page size — and never silently truncates large projects at the page cap.
// Mirrors the postgres driver.
func (r *sqliteRepository) CountUsers(ctx context.Context, filter service.UserListFilter) (int, error) {
	where, args := r.userFilterWhere(filter)
	q := `SELECT count(*) FROM users WHERE ` + strings.Join(where, " AND ")
	var n int
	if err := r.db.QueryRow(ctx, q, args...).Scan(&n); err != nil {
		return 0, wrapErr("CountUsers", err)
	}
	return n, nil
}

// userFilterWhere builds the project-scoped WHERE predicates and positional
// args shared by ListUsers and CountUsers, so the two never drift on which
// rows match. The mandatory project_id = $1 boundary is always first.
func (r *sqliteRepository) userFilterWhere(filter service.UserListFilter) (where []string, args []any) {
	where = []string{"project_id = $1"}
	args = []any{r.projectID}
	if filter.Email != "" {
		args = append(args, service.FoldEmail(filter.Email))
		// email <> '' keeps the partial unique index (0013) usable; without
		// it the planner cannot prove the index covers this filter.
		where = append(where, fmt.Sprintf("email <> '' AND lower(email) = $%d", len(args)))
	}
	if filter.ExternalID != "" {
		args = append(args, filter.ExternalID)
		where = append(where, fmt.Sprintf("external_id = $%d", len(args)))
	}
	if !filter.IncludeAnonymous {
		// Anonymous accounts have no email, so every consumer that presents
		// users by address would render them blank. Excluded here rather
		// than by the caller so ListUsers and CountUsers agree.
		where = append(where, "NOT is_anonymous")
	}
	switch filter.Kinds {
	case service.UserKindsHuman:
		where = append(where, "identity_kind <> 'non_human'")
	case service.UserKindsNonHuman:
		where = append(where, "identity_kind = 'non_human'")
	}
	if filter.OwnerUserID != "" {
		// The redundant owner_user_id <> '' repeats the owner index's
		// predicate, so the planner can use that partial index.
		args = append(args, filter.OwnerUserID)
		where = append(where, fmt.Sprintf("owner_user_id <> '' AND owner_user_id = $%d", len(args)))
	}
	if filter.PendingOwnerUserID != "" {
		// As above, for the pending-owner index.
		args = append(args, filter.PendingOwnerUserID)
		where = append(where, fmt.Sprintf("pending_owner_user_id <> '' AND pending_owner_user_id = $%d", len(args)))
	}
	return where, args
}

// insertUserQuery is the canonical users INSERT, shared by CreateUser and the
// transactional CreateManagedChildAccount so the two never drift on column
// order. Mirrors the postgres driver.
const insertUserQuery = `
	INSERT INTO users (
		id, project_id, email, name, role, avatar_url, status,
		recovery_email, password_hash, quota_bytes, totp_required,
		failed_login_count, locked_until_ms,
		email_verified, email_verified_at_ms,
		idv_verified, idv_verified_at_ms,
		phone_number, phone_verified, phone_verified_at_ms,
		date_of_birth_ms,
		last_login_at_ms,
		external_id,
		deletion_scheduled_at_ms,
		is_anonymous, anonymous_last_seen_ms,
		market, username, account_address, merged_into_user_id,
		password_change_required,
		identity_kind, owner_user_id, pending_owner_user_id,
		managed_by_tenant_id, set_up_at_ms, setup_epoch,
		created_at_ms, updated_at_ms, date_of_birth_present
	) VALUES (
		$1, $2, $3, $4, $5, $6, $7,
		$8, $9, $10, $11,
		$12, $13,
		$14, $15,
		$16, $17,
		$18, $19, $20,
		COALESCE($21, 0),
		$22,
		$23,
		$24,
		$25, $26,
		$27, $28, $29, $30,
		$31,
		$32, $33, $34,
		$35, $36, $37,
		$38, $39, $40
	)`

// insertUserArgs renders the bind args for insertUserQuery in column order.
// projectID is the shard; id/role/status carry the caller-defaulted values.
func insertUserArgs(projectID, id, role, status string, u *service.User) []any {
	return []any{
		id, projectID, u.Email, u.Name, role, u.AvatarURL, status,
		u.RecoveryEmail, u.PasswordHash, u.QuotaBytes, u.TotpRequired,
		int64(u.FailedLoginCount), u.LockedUntil,
		u.EmailVerified, u.EmailVerifiedAt,
		u.IDVVerified, u.IDVVerifiedAt,
		u.PhoneNumber, u.PhoneVerified, u.PhoneVerifiedAt,
		u.DateOfBirthMs,
		u.LastLoginAtMs,
		u.ExternalID,
		u.DeletionScheduledAtMs,
		u.IsAnonymous, u.AnonymousLastSeenMs,
		u.Market, u.Username, u.AccountAddress, u.MergedIntoUserID,
		u.PasswordChangeRequired,
		u.Kind, u.OwnerUserID, u.PendingOwnerUserID,
		u.ManagedByTenantID, u.SetUpAtMs, u.SetupEpoch,
		u.CreatedAt.UnixMilli(), u.UpdatedAt.UnixMilli(), u.DateOfBirthMs != nil,
	}
}

// defaultNewUserFields fills the zero-value fields of a user about to be
// inserted (timestamps, id, role, status, kind), shared by CreateUser and
// CreateManagedChildAccount.
func defaultNewUserFields(u *service.User) (id, role, status string) {
	now := nowMs()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.UnixMilli(now)
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = u.CreatedAt
	}
	id = u.ID
	if id == "" {
		id = newID()
	}
	role = u.Role
	if role == "" {
		role = "member"
	}
	status = u.Status
	if status == "" {
		status = "active"
	}
	if u.Kind == "" {
		u.Kind = service.UserKindHuman
	}
	return id, role, status
}

func (r *sqliteRepository) CreateUser(ctx context.Context, u *service.User) (string, error) {
	if u == nil {
		return "", errors.New("sqlite: CreateUser: nil user")
	}
	id, role, status := defaultNewUserFields(u)
	if _, err := r.execHoldingAddress(ctx, "CreateUser", u.Email, insertUserQuery, insertUserArgs(r.projectID, id, role, status, u)...); err != nil {
		return "", err
	}
	u.ID = id
	return id, nil
}

// userFieldColumns maps service-layer field names to (column, value-coercer).
// Unknown keys are dropped to match the other drivers' behaviour.
var userFieldColumns = map[string]struct {
	col  string
	kind string // "string" | "bool" | "int64"
}{
	"email":                    {"email", "string"},
	"name":                     {"name", "string"},
	"role":                     {"role", "string"},
	"avatar_url":               {"avatar_url", "string"},
	"password_hash":            {"password_hash", "string"},
	"totp_required":            {"totp_required", "bool"},
	"failed_login_count":       {"failed_login_count", "int64"},
	"locked_until":             {"locked_until_ms", "int64"},
	"status":                   {"status", "string"},
	"recovery_email":           {"recovery_email", "string"},
	"quota_bytes":              {"quota_bytes", "int64"},
	"last_login_at":            {"last_login_at_ms", "int64"},
	"updated_at":               {"updated_at_ms", "int64"},
	"email_verified":           {"email_verified", "bool"},
	"email_verified_at":        {"email_verified_at_ms", "int64"},
	"idv_verified":             {"idv_verified", "bool"},
	"idv_verified_at":          {"idv_verified_at_ms", "int64"},
	"phone_number":             {"phone_number", "string"},
	"phone_verified":           {"phone_verified", "bool"},
	"phone_verified_at":        {"phone_verified_at_ms", "int64"},
	"date_of_birth_ms":         {"date_of_birth_ms", "int64"},
	"external_id":              {"external_id", "string"},
	"deletion_scheduled_at_ms": {"deletion_scheduled_at_ms", "int64"},
	"is_anonymous":             {"is_anonymous", "bool"},
	"anonymous_last_seen_ms":   {"anonymous_last_seen_ms", "int64"},
	"market":                   {"market", "string"},
	"username":                 {"username", "string"},
	"account_address":          {"account_address", "string"},
	"merged_into_user_id":      {"merged_into_user_id", "string"},
	"password_change_required": {"password_change_required", "bool"},
}

// userUpdateStatement is the UPDATE that writes fields on userID of
// projectID and its arguments, or "" when none of fields maps to a column.
// UpdateUser runs it alone and AcceptInvitation inside its transaction. A
// non-nil expectStatus adds the guard of UpdateUserIfStatus: the row must
// still hold that status (case-insensitively) and not be merged away.
func userUpdateStatement(projectID, userID string, expectStatus *string, fields map[string]any) (string, []any) {
	sets := make([]string, 0, len(fields))
	args := make([]any, 0, len(fields)+2)
	idx := 1
	for k, v := range fields {
		spec, ok := userFieldColumns[k]
		if !ok {
			continue
		}
		var arg any
		switch spec.kind {
		case "string":
			s, ok := nullableString(v)
			if !ok {
				continue
			}
			arg = s
		case "bool":
			b, ok := nullableBool(v)
			if !ok {
				continue
			}
			arg = b
		case "int64":
			n, ok := nullableInt64(v)
			if !ok {
				continue
			}
			arg = n
		}
		if k == "date_of_birth_ms" {
			sets = append(sets, "date_of_birth_present = TRUE")
		}
		sets = append(sets, fmt.Sprintf("%s = $%d", spec.col, idx))
		args = append(args, arg)
		idx++
	}
	if len(sets) == 0 {
		return "", nil
	}
	args = append(args, projectID, userID)
	where := fmt.Sprintf("project_id = $%d AND id = $%d", idx, idx+1)
	if expectStatus != nil {
		where += fmt.Sprintf(" AND lower(status) = lower($%d) AND merged_into_user_id = ''", idx+2)
		args = append(args, *expectStatus)
	}
	return fmt.Sprintf(`UPDATE users SET %s WHERE %s`, strings.Join(sets, ", "), where), args
}

func (r *sqliteRepository) UpdateUser(ctx context.Context, userID string, fields map[string]any) error {
	if userID == "" {
		return errors.New("sqlite: UpdateUser: missing user id")
	}
	if len(fields) == 0 {
		return nil
	}
	q, args := userUpdateStatement(r.projectID, userID, nil, fields)
	if q == "" {
		return nil
	}
	email, _ := fields["email"].(string)
	_, err := r.execHoldingAddress(ctx, "UpdateUser", email, q, args...)
	return err
}

func (r *sqliteRepository) UpdateUserIfStatus(ctx context.Context, userID, expectStatus string, fields map[string]any) error {
	if userID == "" {
		return errors.New("sqlite: UpdateUserIfStatus: missing user id")
	}
	q, args := userUpdateStatement(r.projectID, userID, &expectStatus, fields)
	if q == "" {
		return errors.New("sqlite: UpdateUserIfStatus: no writable fields")
	}
	email, _ := fields["email"].(string)
	tag, err := r.execHoldingAddress(ctx, "UpdateUserIfStatus", email, q, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	// No row matched: the user is gone, or no longer holds the expectation.
	var exists bool
	if err := r.db.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE project_id = $1 AND id = $2)`, r.projectID, userID,
	).Scan(&exists); err != nil {
		return wrapErr("UpdateUserIfStatus", err)
	}
	if !exists {
		return fmt.Errorf("sqlite: UpdateUserIfStatus: user %s: %w", userID, service.ErrNotFound)
	}
	return fmt.Errorf("sqlite: UpdateUserIfStatus: user %s: %w", userID, service.ErrAccountChanged)
}

// userDeleteNonFKTables lists the user-keyed tables whose user_id column has
// no FK to users(id) — they default to ” so they can legitimately hold rows
// with no owning user. DeleteUser removes their rows explicitly; the FK ON
// DELETE CASCADE on every other user-keyed table fires automatically when the
// users row is deleted (foreign_keys is enabled per-connection).
var userDeleteNonFKTables = []string{
	"email_verification_tokens",
	"passkey_challenges",
	"qr_login_sessions",
	"user_invitations",
}

// SetDateOfBirthOnce sets the date of birth only while the row still has none,
// applying the optional status in the same statement. Reports whether this
// call was the one that set it.
// GetUsersByIDs fetches many users in one query, ordered by id. Unknown ids
// are absent from the result rather than an error. SQLite has no array
// parameter, so the id list becomes placeholders.
func (r *sqliteRepository) GetUsersByIDs(ctx context.Context, ids []string) ([]*service.User, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(ids)+1)
	args = append(args, r.projectID)
	placeholders := make([]string, 0, len(ids))
	for i, id := range ids {
		placeholders = append(placeholders, fmt.Sprintf("$%d", i+2))
		args = append(args, id)
	}
	q := `SELECT ` + userColumns + `
		FROM users
		WHERE project_id = $1 AND id IN (` + strings.Join(placeholders, ", ") + `)
		ORDER BY id ASC`
	rows, err := r.db.Query(ctx, q, args...)
	if err != nil {
		return nil, wrapErr("GetUsersByIDs", err)
	}
	defer rows.Close()

	out := make([]*service.User, 0, len(ids))
	for rows.Next() {
		u, scanErr := scanUser(rows)
		if scanErr != nil {
			return nil, wrapErr("GetUsersByIDs", scanErr)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, wrapErr("GetUsersByIDs", err)
	}
	return out, nil
}

func (r *sqliteRepository) FindUsersByEmails(ctx context.Context, emails []string) ([]*service.User, error) {
	if len(emails) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(emails)+1)
	args = append(args, r.projectID)
	placeholders := make([]string, 0, len(emails))
	for i, e := range emails {
		placeholders = append(placeholders, fmt.Sprintf("$%d", i+2))
		args = append(args, service.FoldEmail(e))
	}
	q := `SELECT ` + userColumns + `
		FROM users
		WHERE project_id = $1 AND email <> ''
		  AND lower(email) IN (` + strings.Join(placeholders, ", ") + `)
		ORDER BY id ASC`
	rows, err := r.db.Query(ctx, q, args...)
	if err != nil {
		return nil, wrapErr("FindUsersByEmails", err)
	}
	defer rows.Close()

	out := make([]*service.User, 0, len(emails))
	for rows.Next() {
		u, scanErr := scanUser(rows)
		if scanErr != nil {
			return nil, wrapErr("FindUsersByEmails", scanErr)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, wrapErr("FindUsersByEmails", err)
	}
	return out, nil
}

func (r *sqliteRepository) SetDateOfBirthOnce(
	ctx context.Context, userID string, dobMs int64, status string, nowMs int64,
) (bool, error) {
	if userID == "" {
		return false, errors.New("sqlite: SetDateOfBirthOnce: missing user id")
	}
	const q = `
		UPDATE users
		   SET date_of_birth_ms = $3,
		       date_of_birth_present = TRUE,
		       status          = CASE WHEN $4 = '' THEN status ELSE $4 END,
		       updated_at_ms   = $5
		 WHERE project_id = $1 AND id = $2 AND date_of_birth_ms <= 0 AND NOT date_of_birth_present`
	res, err := r.db.Exec(ctx, q, r.projectID, userID, dobMs, status, nowMs)
	if err != nil {
		return false, wrapErr("SetDateOfBirthOnce", err)
	}
	return res.RowsAffected() > 0, nil
}

func (r *sqliteRepository) DeleteUser(ctx context.Context, userID string) error {
	return r.deleteUser(ctx, userID, "", 0)
}

func (r *sqliteRepository) DeleteUserWithGuardianReceipt(ctx context.Context, userID, guardianID string, atMs int64) error {
	if userID == "" || guardianID == "" || userID == guardianID || atMs <= 0 {
		return service.ErrPermissionDenied
	}
	return r.deleteUser(ctx, userID, guardianID, atMs)
}

func (r *sqliteRepository) HasGuardianDeletionReceipt(ctx context.Context, guardianID, childID string) (bool, error) {
	var found bool
	err := r.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM guardian_deletion_receipts WHERE project_id=$1 AND guardian_user_id=$2 AND child_user_id=$3)`, r.projectID, guardianID, childID).Scan(&found)
	if err != nil {
		return false, wrapErr("HasGuardianDeletionReceipt", err)
	}
	return found, nil
}

func (r *sqliteRepository) deleteUser(ctx context.Context, userID, guardianID string, atMs int64) error {
	if userID == "" {
		return nil
	}
	t, err := r.db.Begin(ctx)
	if err != nil {
		return wrapErr("DeleteUser", err)
	}
	defer func() { _ = t.Rollback(ctx) }()

	if guardianID != "" {
		var id string
		err := t.QueryRow(ctx, `SELECT child.id FROM users child
 JOIN users guardian ON guardian.project_id=child.project_id AND guardian.id=$3
 JOIN guardian_edges edge ON edge.project_id=child.project_id AND edge.child_user_id=child.id AND edge.guardian_user_id=guardian.id
 WHERE child.project_id=$1 AND child.id=$2
 AND lower(guardian.status) IN ('','active') AND lower(child.status) IN ('','active','deactivated','pending_deletion')
 AND NOT guardian.is_anonymous AND guardian.identity_kind<>'non_human' AND guardian.merged_into_user_id=''
 AND NOT child.is_anonymous AND child.identity_kind<>'non_human' AND child.merged_into_user_id='' `, r.projectID, userID, guardianID).Scan(&id)
		if noRows(err) {
			return service.ErrPermissionDenied
		}
		if err != nil {
			return wrapErr("DeleteUser(guardian authority)", err)
		}
		_, err = t.Exec(ctx, `INSERT INTO guardian_deletion_receipts(project_id,guardian_user_id,child_user_id,completed_at_ms) VALUES ($1,$2,$3,$4)`, r.projectID, guardianID, userID, atMs)
		if err != nil {
			return wrapErr("DeleteUser(guardian receipt)", err)
		}
	}

	for _, tbl := range userDeleteNonFKTables {
		if _, err := t.Exec(ctx,
			fmt.Sprintf(`DELETE FROM %s WHERE project_id = $1 AND user_id = $2`, tbl),
			r.projectID, userID); err != nil {
			return wrapErr("DeleteUser("+tbl+")", err)
		}
	}
	if _, err := t.Exec(ctx,
		`DELETE FROM users WHERE project_id = $1 AND id = $2`,
		r.projectID, userID); err != nil {
		return wrapErr("DeleteUser(users)", err)
	}
	if err := t.Commit(ctx); err != nil {
		return wrapErr("DeleteUser", err)
	}
	return nil
}

// ListUsersPendingDeletionBefore returns users whose self-service deletion
// grace window has elapsed (status = pending_deletion, deletion_scheduled_at_ms
// in (0, cutoffMs]), ordered by deletion_scheduled_at_ms then id, capped at
// limit. It backs the account-deletion sweeper. limit <= 0 is rejected so an
// uncapped scan can never lock the users table. Mirrors the postgres driver.
func (r *sqliteRepository) ListUsersPendingDeletionBefore(ctx context.Context, cutoffMs int64, limit int) ([]*service.User, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("sqlite: ListUsersPendingDeletionBefore: limit must be > 0, got %d", limit)
	}
	q := `SELECT ` + userColumns + `
		FROM users
		WHERE project_id = $1
		  AND status = $2
		  AND deletion_scheduled_at_ms > 0
		  AND deletion_scheduled_at_ms <= $3
		ORDER BY deletion_scheduled_at_ms ASC, id ASC
		LIMIT $4`
	rows, err := r.db.Query(ctx, q, r.projectID, service.StatusPendingDeletion, cutoffMs, limit)
	if err != nil {
		return nil, wrapErr("ListUsersPendingDeletionBefore", err)
	}
	defer rows.Close()

	var out []*service.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, wrapErr("ListUsersPendingDeletionBefore", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, wrapErr("ListUsersPendingDeletionBefore", err)
	}
	return out, nil
}

// ── Lockout state ─────────────────────────────────────────────────

func (r *sqliteRepository) IncrementFailedLoginCount(ctx context.Context, userID string) (int32, error) {
	if userID == "" {
		return 0, errors.New("sqlite: IncrementFailedLoginCount: missing user id")
	}
	const q = `
		UPDATE users
		   SET failed_login_count = failed_login_count + 1
		 WHERE project_id = $1 AND id = $2
		RETURNING failed_login_count`
	var newCount int64
	err := r.db.QueryRow(ctx, q, r.projectID, userID).Scan(&newCount)
	if noRows(err) {
		return 0, errors.New("sqlite: IncrementFailedLoginCount: user not found")
	}
	if err != nil {
		return 0, wrapErr("IncrementFailedLoginCount", err)
	}
	if newCount > int64(math.MaxInt32) {
		return 0, errors.New("sqlite: IncrementFailedLoginCount: count overflow")
	}
	return int32(newCount), nil // #nosec G115 -- bounds checked above.
}

func (r *sqliteRepository) ResetFailedLoginCount(ctx context.Context, userID string) error {
	if userID == "" {
		return errors.New("sqlite: ResetFailedLoginCount: missing user id")
	}
	const q = `
		UPDATE users
		   SET failed_login_count = 0, locked_until_ms = 0
		 WHERE project_id = $1 AND id = $2`
	if _, err := r.db.Exec(ctx, q, r.projectID, userID); err != nil {
		return wrapErr("ResetFailedLoginCount", err)
	}
	return nil
}

func (r *sqliteRepository) SetUserLockedUntil(ctx context.Context, userID string, lockedUntilMs int64) error {
	if userID == "" {
		return errors.New("sqlite: SetUserLockedUntil: missing user id")
	}
	const q = `UPDATE users SET locked_until_ms = $3 WHERE project_id = $1 AND id = $2`
	if _, err := r.db.Exec(ctx, q, r.projectID, userID, lockedUntilMs); err != nil {
		return wrapErr("SetUserLockedUntil", err)
	}
	return nil
}

func (r *sqliteRepository) SetUserEmailVerified(ctx context.Context, userID, email string, atMs int64, clearPassword bool) (verified, passwordCleared bool, err error) {
	if userID == "" || email == "" {
		return false, false, errors.New("sqlite: SetUserEmailVerified: missing user id or email")
	}
	// SQLite's RETURNING sees only the updated row, so the password is
	// cleared by its own statement, in the same transaction, to learn
	// whether there was one. A deferred transaction is enough: its first
	// statement is an UPDATE, which takes the write lock before it reads, so
	// no other writer can change the row between the two statements.
	t, err := r.db.Begin(ctx)
	if err != nil {
		return false, false, wrapErr("SetUserEmailVerified", err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	if clearPassword {
		const clear = `
			UPDATE users SET password_hash = ''
			 WHERE project_id = $1 AND id = $2 AND email = $3 AND password_hash <> ''`
		tag, err := t.Exec(ctx, clear, r.projectID, userID, email)
		if err != nil {
			return false, false, wrapErr("SetUserEmailVerified", err)
		}
		passwordCleared = tag.RowsAffected() == 1
	}
	const q = `
		UPDATE users
		   SET email_verified = 1, email_verified_at_ms = $4, updated_at_ms = $4,
		       password_change_required = CASE WHEN $5 THEN 0 ELSE password_change_required END
		 WHERE project_id = $1 AND id = $2 AND email = $3`
	tag, err := t.Exec(ctx, q, r.projectID, userID, email, atMs, clearPassword)
	if err != nil {
		return false, false, wrapErr("SetUserEmailVerified", err)
	}
	if tag.RowsAffected() != 1 {
		return false, false, nil
	}
	if err := t.Commit(ctx); err != nil {
		return false, false, wrapErr("SetUserEmailVerified", err)
	}
	return true, passwordCleared, nil
}

func (r *sqliteRepository) SetUserIDVVerified(ctx context.Context, userID string, atMs int64) error {
	if userID == "" {
		return errors.New("sqlite: SetUserIDVVerified: missing user id")
	}
	const q = `
		UPDATE users
		   SET idv_verified = 1, idv_verified_at_ms = $3, updated_at_ms = $3
		 WHERE project_id = $1 AND id = $2`
	if _, err := r.db.Exec(ctx, q, r.projectID, userID, atMs); err != nil {
		return wrapErr("SetUserIDVVerified", err)
	}
	return nil
}

func (r *sqliteRepository) SetUserPhoneVerified(ctx context.Context, userID, phoneNumber string, atMs int64) error {
	if userID == "" {
		return errors.New("sqlite: SetUserPhoneVerified: missing user id")
	}
	const q = `
		UPDATE users
		   SET phone_number = $3, phone_verified = 1, phone_verified_at_ms = $4, updated_at_ms = $4
		 WHERE project_id = $1 AND id = $2`
	if _, err := r.db.Exec(ctx, q, r.projectID, userID, phoneNumber, atMs); err != nil {
		return wrapErr("SetUserPhoneVerified", err)
	}
	return nil
}

func (r *sqliteRepository) UpdateUserEmail(ctx context.Context, userID, newEmail string, atMs int64) error {
	if userID == "" {
		return errors.New("sqlite: UpdateUserEmail: missing user id")
	}
	const q = `
		UPDATE users
		   SET email = $3, email_verified = 1, email_verified_at_ms = $4, updated_at_ms = $4
		 WHERE project_id = $1 AND id = $2`
	_, err := r.execHoldingAddress(ctx, "UpdateUserEmail", newEmail, q, r.projectID, userID, newEmail, atMs)
	return err
}

func (r *sqliteRepository) AssignAccountAddress(ctx context.Context, userID, address string) (string, error) {
	if userID == "" || address == "" {
		return "", errors.New("sqlite: AssignAccountAddress: missing user id or address")
	}
	const set = `
		UPDATE users
		   SET account_address = $3
		 WHERE project_id = $1 AND id = $2 AND account_address = ''`
	tag, err := r.db.Exec(ctx, set, r.projectID, userID, address)
	if err != nil {
		return "", wrapErr("AssignAccountAddress", err)
	}
	if tag.RowsAffected() == 1 {
		return address, nil
	}
	const get = `SELECT account_address FROM users WHERE project_id = $1 AND id = $2`
	var current string
	if err := r.db.QueryRow(ctx, get, r.projectID, userID).Scan(&current); err != nil {
		if noRows(err) {
			return "", nil
		}
		return "", wrapErr("AssignAccountAddress", err)
	}
	return current, nil
}

func (r *sqliteRepository) SettleNonHumanIdentityTransfer(ctx context.Context, nonHumanIdentityID, pendingOwnerID string, accept bool, atMs int64) (bool, []string, error) {
	const op = "SettleNonHumanIdentityTransfer"
	if nonHumanIdentityID == "" || pendingOwnerID == "" {
		return false, nil, errors.New("sqlite: SettleNonHumanIdentityTransfer: missing non-human identity or pending owner id")
	}
	// One conditional statement: it settles only the transfer the caller
	// read, so a cancel or a newer transfer that landed since wins.
	const q = `
		UPDATE users
		   SET owner_user_id = CASE WHEN $4 THEN pending_owner_user_id ELSE owner_user_id END,
		       pending_owner_user_id = '',
		       updated_at_ms = $5
		 WHERE project_id = $1 AND id = $2 AND identity_kind = 'non_human'
		   AND pending_owner_user_id <> '' AND pending_owner_user_id = $3`
	nextOwner := ""
	if accept {
		nextOwner = pendingOwnerID
	}
	return r.writeNonHumanIdentityOwnership(ctx, op, nonHumanIdentityID, nextOwner, q,
		r.projectID, nonHumanIdentityID, pendingOwnerID, accept, atMs)
}

func (r *sqliteRepository) SetNonHumanIdentityOwnership(ctx context.Context, nonHumanIdentityID, expectedOwnerID, ownerID, pendingOwnerID string, atMs int64) (bool, []string, error) {
	const op = "SetNonHumanIdentityOwnership"
	if nonHumanIdentityID == "" || expectedOwnerID == "" || ownerID == "" {
		return false, nil, errors.New("sqlite: SetNonHumanIdentityOwnership: missing non-human identity or owner id")
	}
	// One conditional statement: it writes only while the non-human identity
	// is still owned by the owner the caller authorized against.
	const q = `
		UPDATE users
		   SET owner_user_id = $4, pending_owner_user_id = $5, updated_at_ms = $6
		 WHERE project_id = $1 AND id = $2 AND identity_kind = 'non_human'
		   AND owner_user_id <> '' AND owner_user_id = $3`
	return r.writeNonHumanIdentityOwnership(ctx, op, nonHumanIdentityID, ownerID, q,
		r.projectID, nonHumanIdentityID, expectedOwnerID, ownerID, pendingOwnerID, atMs)
}

// writeNonHumanIdentityOwnership runs q, the one conditional statement of a
// write to the identity's owners, in a transaction that holds the write lock.
// nextOwner is the owner q writes, or "" when it leaves the owner as it is.
// When q writes and that is not the owner the identity had, the same
// transaction revokes the identity's keys and ends its sessions, so no key of
// the previous owner outlives the change.
func (r *sqliteRepository) writeNonHumanIdentityOwnership(ctx context.Context, op, identityID, nextOwner, q string, args ...any) (bool, []string, error) {
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return false, nil, wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	previous, err := r.accountOwner(ctx, t, identityID)
	if noRows(err) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, wrapErr(op, err)
	}
	tag, err := t.Exec(ctx, q, args...)
	if err != nil {
		return false, nil, wrapErr(op, err)
	}
	if tag.RowsAffected() != 1 {
		return false, nil, nil
	}
	var revoked []string
	if nextOwner != "" && nextOwner != previous {
		if revoked, err = r.revokeOwnerChangedKeys(ctx, t, nowMs, `$2`, identityID); err != nil {
			return false, nil, wrapErr(op, err)
		}
	}
	if err = t.Commit(ctx); err != nil {
		return false, nil, wrapErr(op, err)
	}
	return true, revoked, nil
}

// mergeRow is the part of one account's row a merge reads and rewrites, its
// booleans as the INTEGER 0/1 SQLite stores.
type mergeRow struct {
	username, password, email, address, phone string
	verified, phoneVerified                   int64
	verifiedAt, phoneVerifiedAt               int64
}

// readMergeRow reads the row of account id while it may still be merged; any
// other state is a conflict.
func readMergeRow(ctx context.Context, t *tx, projectID, id string) (mergeRow, error) {
	var row mergeRow
	err := t.QueryRow(ctx, `
		SELECT username, password_hash, email, email_verified, email_verified_at_ms, account_address,
		       phone_number, phone_verified, phone_verified_at_ms
		  FROM users
		 WHERE project_id = $1 AND id = $2 AND status = 'active' AND merged_into_user_id = '' AND identity_kind = 'human'`,
		projectID, id).
		Scan(&row.username, &row.password, &row.email, &row.verified, &row.verifiedAt, &row.address,
			&row.phone, &row.phoneVerified, &row.phoneVerifiedAt)
	if noRows(err) {
		return mergeRow{}, service.ErrMergeConflict
	}
	if err != nil {
		return mergeRow{}, wrapErr("ApplyAccountMerge(read)", err)
	}
	return row, nil
}

// mergedRows returns the survivor's and the retired account's rows once m
// has moved what it moves. A move fills an empty field of the survivor; one
// the survivor filled since the merge was decided is a conflict, never
// overwritten. retired.address is the address the retired account ends with.
func mergedRows(m service.AccountMerge, survivor, other mergeRow) (kept, retired mergeRow, err error) {
	if (m.MoveUsername && survivor.username != "") || (m.MovePassword && survivor.password != "") ||
		(m.MoveEmail && survivor.email != "") || (m.MovePhone && survivor.phone != "") {
		return mergeRow{}, mergeRow{}, service.ErrMergeConflict
	}
	kept, retired = survivor, other
	if m.MoveUsername {
		kept.username, retired.username = other.username, ""
	}
	if m.MovePassword {
		kept.password = other.password
	}
	if m.MoveEmail {
		kept.email, kept.verified, kept.verifiedAt = other.email, other.verified, other.verifiedAt
		retired.email, retired.verified, retired.verifiedAt = "", 0, 0
	}
	if m.MovePhone {
		kept.phone, kept.phoneVerified, kept.phoneVerifiedAt = other.phone, other.phoneVerified, other.phoneVerifiedAt
		retired.phone, retired.phoneVerified, retired.phoneVerifiedAt = "", 0, 0
	}
	if m.SwapAddress {
		kept.address, retired.address = other.address, survivor.address
	}
	return kept, retired, nil
}

// checkMergeRecoveryEmails refuses a merge while a recovery hold is in force
// on either account, and one that would leave the survivor holding more than
// m.RecoveryEmailsMax recovery emails.
func (r *sqliteRepository) checkMergeRecoveryEmails(ctx context.Context, t *tx, m service.AccountMerge) error {
	var survivorHeld, otherHeld int
	var latestHold int64
	if err := t.QueryRow(ctx, `
		SELECT count(CASE WHEN user_id = $2 THEN 1 END), count(CASE WHEN user_id = $3 THEN 1 END),
		       coalesce(max(hold_started_at_ms), 0)
		  FROM user_recovery_emails WHERE project_id = $1 AND user_id IN ($2, $3)`,
		r.projectID, m.SurvivorID, m.OtherID).Scan(&survivorHeld, &otherHeld, &latestHold); err != nil {
		return wrapErr("ApplyAccountMerge(recovery emails)", err)
	}
	if err := m.HoldRefusal(latestHold); err != nil {
		return err
	}
	if otherHeld > 0 && survivorHeld+otherHeld > m.RecoveryEmailsMax {
		return service.ErrRecoveryEmailLimit
	}
	return nil
}

// checkMergeNonHumanIdentities refuses a merge that would leave the survivor
// owning more non-human identities than m.NonHumanIdentitiesMax. The write
// lock the transaction holds is the one CreateNonHumanIdentity counts under,
// so a creation cannot slip past the cap between this count and the commit.
func (r *sqliteRepository) checkMergeNonHumanIdentities(ctx context.Context, t *tx, m service.AccountMerge) error {
	var survivorOwned, otherOwned int
	if err := t.QueryRow(ctx, `
		SELECT count(CASE WHEN owner_user_id = $2 THEN 1 END), count(CASE WHEN owner_user_id = $3 THEN 1 END)
		  FROM users WHERE project_id = $1 AND identity_kind = 'non_human' AND owner_user_id IN ($2, $3)`,
		r.projectID, m.SurvivorID, m.OtherID).Scan(&survivorOwned, &otherOwned); err != nil {
		return wrapErr("ApplyAccountMerge(non-human identity cap)", err)
	}
	return m.NonHumanIdentityRefusal(survivorOwned, otherOwned)
}

// moveMergePhoneClaim gives the retired account's phone claim to the
// survivor when m moves the number, and releases it otherwise.
func (r *sqliteRepository) moveMergePhoneClaim(ctx context.Context, t *tx, m service.AccountMerge) error {
	q, args := `DELETE FROM phone_number_claims WHERE project_id = $1 AND user_id = $2`, []any{r.projectID, m.OtherID}
	if m.MovePhone {
		q, args = `UPDATE phone_number_claims SET user_id = $3 WHERE project_id = $1 AND user_id = $2`, append(args, m.SurvivorID)
	}
	if _, err := t.Exec(ctx, q, args...); err != nil {
		return wrapErr("ApplyAccountMerge(phone claims)", err)
	}
	return nil
}

func (r *sqliteRepository) ApplyAccountMerge(ctx context.Context, m service.AccountMerge) error {
	if m.SurvivorID == "" || m.OtherID == "" || m.SurvivorID == m.OtherID {
		return errors.New("sqlite: ApplyAccountMerge: two distinct account ids are required")
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return wrapErr("ApplyAccountMerge", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// SQLite has no row locks: the database-level write lock serializes
	// merges, and the guarded writes below catch any change made since these
	// reads.
	survivor, err := readMergeRow(ctx, tx, r.projectID, m.SurvivorID)
	if err != nil {
		return err
	}
	other, err := readMergeRow(ctx, tx, r.projectID, m.OtherID)
	if err != nil {
		return err
	}
	kept, retired, err := mergedRows(m, survivor, other)
	if err != nil {
		return err
	}
	if err := r.checkMergeRecoveryEmails(ctx, tx, m); err != nil {
		return err
	}
	if err := r.checkMergeNonHumanIdentities(ctx, tx, m); err != nil {
		return err
	}

	// Retire first, releasing what the survivor takes (each is unique). Every
	// write is guarded on the state read above, so a concurrent merge or
	// deactivation that got in between makes this one a conflict.
	const guard = ` AND status = 'active' AND merged_into_user_id = '' AND identity_kind = 'human'`
	tag, err := tx.Exec(ctx, `
		UPDATE users
		   SET status = 'deactivated', merged_into_user_id = $3,
		       username = $4, email = $5, account_address = '',
		       email_verified = $7, email_verified_at_ms = $8,
		       phone_number = $9, phone_verified = $10, phone_verified_at_ms = $11,
		       deactivated_at_ms = $6, updated_at_ms = $6
		 WHERE project_id = $1 AND id = $2`+guard,
		r.projectID, m.OtherID, m.SurvivorID, retired.username, retired.email, m.AtMs, retired.verified, retired.verifiedAt,
		retired.phone, retired.phoneVerified, retired.phoneVerifiedAt)
	if err != nil {
		return wrapErr("ApplyAccountMerge(retire)", err)
	}
	if tag.RowsAffected() != 1 {
		return service.ErrMergeConflict
	}
	tag, err = tx.Exec(ctx, `
		UPDATE users
		   SET username = $3, password_hash = $4, email = $5, email_verified = $6,
		       email_verified_at_ms = $7, account_address = $8, updated_at_ms = $9,
		       phone_number = $10, phone_verified = $11, phone_verified_at_ms = $12
		 WHERE project_id = $1 AND id = $2`+guard,
		r.projectID, m.SurvivorID, kept.username, kept.password, kept.email, kept.verified, kept.verifiedAt, kept.address, m.AtMs,
		kept.phone, kept.phoneVerified, kept.phoneVerifiedAt)
	if err != nil {
		return wrapErr("ApplyAccountMerge(survivor)", err)
	}
	if tag.RowsAffected() != 1 {
		return service.ErrMergeConflict
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET account_address = $3 WHERE project_id = $1 AND id = $2`,
		r.projectID, m.OtherID, retired.address); err != nil {
		return wrapErr("ApplyAccountMerge(retired address)", err)
	}

	if _, err := tx.Exec(ctx, `UPDATE oauth_identities SET user_id = $3 WHERE project_id = $1 AND user_id = $2`,
		r.projectID, m.OtherID, m.SurvivorID); err != nil {
		return wrapErr("ApplyAccountMerge(oauth identities)", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE user_recovery_emails SET user_id = $3 WHERE project_id = $1 AND user_id = $2`,
		r.projectID, m.OtherID, m.SurvivorID); err != nil {
		return wrapErr("ApplyAccountMerge(recovery emails)", err)
	}
	if err := r.moveMergePhoneClaim(ctx, tx, m); err != nil {
		return err
	}
	// The survivor is the same human, so it owns the retired account's
	// non-human identities. owner_user_id <> '' matches the owner index's
	// predicate.
	// The keys of the moved identities stop with the move, as with any other
	// ownership change.
	var nowMs int64
	if err := tx.QueryRow(ctx, `SELECT `+nonHumanIdentityClock).Scan(&nowMs); err != nil {
		return wrapErr("ApplyAccountMerge(non-human identity clock)", err)
	}
	if _, err := r.revokeOwnerChangedKeys(ctx, tx, nowMs,
		`SELECT id FROM users WHERE project_id = $1 AND owner_user_id <> '' AND owner_user_id = $2`, m.OtherID); err != nil {
		return wrapErr("ApplyAccountMerge(non-human identity keys)", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET owner_user_id = $3 WHERE project_id = $1 AND owner_user_id <> '' AND owner_user_id = $2`,
		r.projectID, m.OtherID, m.SurvivorID); err != nil {
		return wrapErr("ApplyAccountMerge(non-human identities)", err)
	}
	// A transfer waiting on the retired account waits on the survivor, unless
	// the survivor now owns that non-human identity, when there is nothing
	// left to accept. The second arm drops the offer the retired account made
	// to the survivor of a non-human identity the survivor now owns.
	if _, err := tx.Exec(ctx, `
		UPDATE users
		   SET pending_owner_user_id = CASE WHEN owner_user_id = $3 THEN '' ELSE $3 END
		 WHERE project_id = $1 AND pending_owner_user_id <> ''
		   AND (pending_owner_user_id = $2 OR (pending_owner_user_id = $3 AND owner_user_id = $3))`,
		r.projectID, m.OtherID, m.SurvivorID); err != nil {
		return wrapErr("ApplyAccountMerge(non-human identity transfers)", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM refresh_tokens WHERE project_id = $1 AND user_id = $2`, r.projectID, m.OtherID); err != nil {
		return wrapErr("ApplyAccountMerge(refresh tokens)", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE sessions SET revoked_at_ms = $3
		 WHERE project_id = $1 AND user_id = $2 AND revoked_at_ms = 0`, r.projectID, m.OtherID, m.AtMs); err != nil {
		return wrapErr("ApplyAccountMerge(sessions)", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return wrapErr("ApplyAccountMerge(commit)", err)
	}
	return nil
}
