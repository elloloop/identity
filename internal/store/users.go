package store

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/identity"
)

// errUserGone is a change to an account that is not there or not in the state it needs, by a caller that holds it.
var errUserGone = errors.New("store: there is no such account to change")

// Users reads and writes users, the accounts of a project. The names an account is known by are rows of identifiers;
// reading an account fills them in from there, so nobody who only shows an account reads two tables.
type Users struct{ db *DB }

// NewUsers returns the store of db.
func NewUsers(db *DB) *Users { return &Users{db: db} }

// userRow is an account as its row and its identifiers give it.
type userRow struct {
	userColumns
	userNames
}

// userColumns are the columns of users.
type userColumns struct {
	ID                     string `db:"id"`
	ProjectID              string `db:"project_id"`
	Name                   string `db:"name"`
	Role                   string `db:"role"`
	AvatarURL              string `db:"avatar_url"`
	Status                 string `db:"status"`
	PasswordHash           string `db:"password_hash"`
	QuotaBytes             int64  `db:"quota_bytes"`
	TotpRequired           bool   `db:"totp_required"`
	FailedLoginCount       int    `db:"failed_login_count"`
	LockedUntilMs          int64  `db:"locked_until_ms"`
	InvitedBy              string `db:"invited_by"`
	InvitedAtMs            int64  `db:"invited_at_ms"`
	LastLoginAtMs          int64  `db:"last_login_at_ms"`
	DeactivatedAtMs        int64  `db:"deactivated_at_ms"`
	CreatedAtMs            int64  `db:"created_at_ms"`
	UpdatedAtMs            int64  `db:"updated_at_ms"`
	IDVVerified            bool   `db:"idv_verified"`
	IDVVerifiedAtMs        int64  `db:"idv_verified_at_ms"`
	DateOfBirthMs          int64  `db:"date_of_birth_ms"`
	DateOfBirthPresent     bool   `db:"date_of_birth_present"`
	ExternalID             string `db:"external_id"`
	DeletionScheduledAtMs  int64  `db:"deletion_scheduled_at_ms"`
	IsAnonymous            bool   `db:"is_anonymous"`
	AnonymousLastSeenMs    int64  `db:"anonymous_last_seen_ms"`
	Market                 string `db:"market"`
	AccountAddress         string `db:"account_address"`
	MergedIntoUserID       string `db:"merged_into_user_id"`
	PasswordChangeRequired bool   `db:"password_change_required"`
	Kind                   string `db:"identity_kind"`
	OwnerUserID            string `db:"owner_user_id"`
	PendingOwnerUserID     string `db:"pending_owner_user_id"`
	ManagedByTenantID      string `db:"managed_by_tenant_id"`
	SetUpAtMs              int64  `db:"set_up_at_ms"`
	SetupEpoch             int64  `db:"setup_epoch"`
}

// userNames are the names an account is shown with, which userQuery reads from identifiers.
type userNames struct {
	Email           string `db:"main_email"`
	EmailState      string `db:"main_email_state"`
	EmailProvedAtMs int64  `db:"main_email_proved_at_ms"`
	// EmailOfferedByTenantID is the company that gave the main address, and EmailControllerID the one that has its domain
	// now. The second is read only where there is the first.
	EmailOfferedByTenantID string `db:"main_email_offered_by_tenant_id"`
	EmailControllerID      string `db:"main_email_controller_id"`
	Phone                  string `db:"main_phone"`
	PhoneProvedAtMs        int64  `db:"main_phone_proved_at_ms"`
	Username               string `db:"main_username"`
	RecoveryEmail          string `db:"first_recovery_email"`
}

// emailStands says whether the main address counts as its account's: somebody proved it, or the company that has its
// domain now gave it.
func (n userNames) emailStands() bool {
	main := identity.Identifier{
		State: n.EmailState, ProvedAtMs: n.EmailProvedAtMs, OfferedByTenantID: n.EmailOfferedByTenantID,
	}
	return main.Stands(n.EmailControllerID)
}

// UserFilter says which accounts List returns and Count counts. Text is looked for in the name, the addresses and the
// username. Kinds are values of identity_kind. An anonymous account is never among them, as it has nothing to be known
// by.
type UserFilter struct {
	Text   string
	Status string
	Kinds  []string
}

// UserChange is what Change writes. A field that is nil stays as it is.
type UserChange struct {
	Name       *string
	AvatarURL  *string
	Role       *string
	QuotaBytes *int64
	ExternalID *string
	Market     *string
}

// userQuery is the statement that reads accounts with the names they are known by, in one statement for one account
// and for a page of a hundred. where goes behind WHERE and names the account's row u.
//
// The index identifiers_by_user serves the names, and domains_one_verified whose domain a given address is on. An
// address the project keeps only as a digest has an empty address column, so it is shown as none and never as its digest.
func userQuery(where string) string {
	return `
		SELECT ` + columns[userColumns]("u") + `, ` + columns[userNames]("n") + `
		FROM users AS u
		LEFT JOIN LATERAL (
			SELECT
				COALESCE(max(i.address) FILTER (WHERE i.kind = 'email' AND i.is_main), '') AS main_email,
				COALESCE(max(i.state) FILTER (WHERE i.kind = 'email' AND i.is_main), '') AS main_email_state,
				COALESCE(max(i.proved_at_ms) FILTER (WHERE i.kind = 'email' AND i.is_main), 0) AS main_email_proved_at_ms,
				COALESCE(max(i.offered_by_tenant_id) FILTER (WHERE i.kind = 'email' AND i.is_main), '')
					AS main_email_offered_by_tenant_id,
				COALESCE(max((
					SELECT main.tenant_id
					FROM domains AS typed
					JOIN domains AS main ON main.project_id = typed.project_id AND main.status = 'verified'
						AND main.id = CASE typed.alias_of_domain_id WHEN '' THEN typed.id ELSE typed.alias_of_domain_id END
					WHERE i.offered_by_tenant_id <> '' AND i.domain <> '' AND typed.project_id = i.project_id
						AND lower(typed.domain) = i.domain AND typed.status = 'verified'
				)) FILTER (WHERE i.kind = 'email' AND i.is_main), '') AS main_email_controller_id,
				COALESCE((array_agg(i.value ORDER BY i.is_main DESC, i.added_at_ms, i.id)
					FILTER (WHERE i.kind = 'phone' AND (i.is_main OR i.use = 'sign_in')))[1], '') AS main_phone,
				COALESCE((array_agg(i.proved_at_ms ORDER BY i.is_main DESC, i.added_at_ms, i.id)
					FILTER (WHERE i.kind = 'phone' AND (i.is_main OR i.use = 'sign_in')))[1], 0) AS main_phone_proved_at_ms,
				COALESCE((array_agg(i.value ORDER BY i.is_main DESC, i.added_at_ms, i.id)
					FILTER (WHERE i.kind = 'username'))[1], '') AS main_username,
				COALESCE((array_agg(i.address ORDER BY i.added_at_ms, i.id)
					FILTER (WHERE i.kind = 'email' AND i.use = 'recovery'))[1], '') AS first_recovery_email
			FROM identifiers AS i
			WHERE i.project_id = u.project_id AND i.user_id = u.id AND i.state NOT IN ('taken_back', 'offered')
		) AS n ON true
		WHERE ` + where
}

// user turns a row into the account the rest of the service works with. IsMinor and AgeBand are worked out by others and
// stay empty.
func (r userRow) user() identity.User {
	u := identity.User{
		ID:                     r.ID,
		Email:                  r.Email,
		Name:                   r.Name,
		AvatarURL:              r.AvatarURL,
		Role:                   r.Role,
		CreatedAt:              time.UnixMilli(r.CreatedAtMs).UTC(),
		UpdatedAt:              time.UnixMilli(r.UpdatedAtMs).UTC(),
		TotpRequired:           r.TotpRequired,
		Status:                 r.Status,
		RecoveryEmail:          r.RecoveryEmail,
		QuotaBytes:             r.QuotaBytes,
		LastLoginAtMs:          r.LastLoginAtMs,
		PasswordHash:           r.PasswordHash,
		FailedLoginCount:       r.FailedLoginCount,
		LockedUntil:            r.LockedUntilMs,
		EmailVerified:          r.emailStands(),
		EmailVerifiedAt:        r.EmailProvedAtMs,
		IDVVerified:            r.IDVVerified,
		IDVVerifiedAt:          r.IDVVerifiedAtMs,
		PhoneNumber:            r.Phone,
		PhoneVerified:          r.PhoneProvedAtMs > 0,
		PhoneVerifiedAt:        r.PhoneProvedAtMs,
		Market:                 r.Market,
		Username:               r.Username,
		AccountAddress:         r.AccountAddress,
		MergedIntoUserID:       r.MergedIntoUserID,
		PasswordChangeRequired: r.PasswordChangeRequired,
		Kind:                   r.Kind,
		OwnerUserID:            r.OwnerUserID,
		PendingOwnerUserID:     r.PendingOwnerUserID,
		ManagedByTenantID:      r.ManagedByTenantID,
		SetUpAtMs:              r.SetUpAtMs,
		SetupEpoch:             r.SetupEpoch,
		DeletionScheduledAtMs:  r.DeletionScheduledAtMs,
		ExternalID:             r.ExternalID,
		IsAnonymous:            r.IsAnonymous,
		AnonymousLastSeenMs:    r.AnonymousLastSeenMs,
	}
	if r.DateOfBirthPresent { // 0 is a birthday too.
		u.DateOfBirthMs = new(r.DateOfBirthMs)
	}
	return u
}

// rowOfUser is the row Insert writes for an account. Its names are not in it.
func rowOfUser(projectID string, u identity.User) userColumns {
	r := userColumns{
		ID:                     u.ID,
		ProjectID:              projectID,
		Name:                   u.Name,
		Role:                   u.Role,
		AvatarURL:              u.AvatarURL,
		Status:                 u.Status,
		PasswordHash:           u.PasswordHash,
		QuotaBytes:             u.QuotaBytes,
		TotpRequired:           u.TotpRequired,
		FailedLoginCount:       u.FailedLoginCount,
		LockedUntilMs:          u.LockedUntil,
		LastLoginAtMs:          u.LastLoginAtMs,
		CreatedAtMs:            u.CreatedAt.UnixMilli(),
		UpdatedAtMs:            u.UpdatedAt.UnixMilli(),
		IDVVerified:            u.IDVVerified,
		IDVVerifiedAtMs:        u.IDVVerifiedAt,
		ExternalID:             u.ExternalID,
		DeletionScheduledAtMs:  u.DeletionScheduledAtMs,
		IsAnonymous:            u.IsAnonymous,
		AnonymousLastSeenMs:    u.AnonymousLastSeenMs,
		Market:                 u.Market,
		AccountAddress:         u.AccountAddress,
		MergedIntoUserID:       u.MergedIntoUserID,
		PasswordChangeRequired: u.PasswordChangeRequired,
		Kind:                   u.Kind,
		OwnerUserID:            u.OwnerUserID,
		PendingOwnerUserID:     u.PendingOwnerUserID,
		ManagedByTenantID:      u.ManagedByTenantID,
		SetUpAtMs:              u.SetUpAtMs,
		SetupEpoch:             u.SetupEpoch,
	}
	if u.DateOfBirthMs != nil {
		r.DateOfBirthMs, r.DateOfBirthPresent = *u.DateOfBirthMs, true
	}
	return r
}

// read returns the accounts of a userQuery, in its order.
func (u *Users) read(ctx context.Context, sql string, args ...any) ([]identity.User, error) {
	rows, err := all[userRow](ctx, u.db, sql, args...)
	if err != nil {
		return nil, err
	}
	users := make([]identity.User, len(rows))
	for i, row := range rows {
		users[i] = row.user()
	}
	return users, nil
}

// write runs a statement about one account, whose project is $1 and whose id is $2, and says whether it wrote its row.
func (u *Users) write(ctx context.Context, sql, userID string, args ...any) (bool, error) {
	tag, err := u.db.Exec(ctx, sql, append([]any{identity.ProjectOf(ctx).ID, userID}, args...)...)
	return tag.RowsAffected() > 0, err
}

// mustWrite is write for a caller that holds the account, so that no row is a mistake of theirs.
func (u *Users) mustWrite(ctx context.Context, sql, userID string, args ...any) error {
	wrote, err := u.write(ctx, sql, userID, args...)
	if err == nil && !wrote {
		return errUserGone
	}
	return err
}

// Get returns an account, or nil when there is none.
func (u *Users) Get(ctx context.Context, userID string) (*identity.User, error) {
	row, err := one[userRow](ctx, u.db, userQuery("u.project_id = $1 AND u.id = $2"), identity.ProjectOf(ctx).ID, userID)
	if err != nil || row == nil {
		return nil, err
	}
	user := row.user()
	return &user, nil
}

// Some returns those of the accounts that exist, in the order of their ids.
func (u *Users) Some(ctx context.Context, userIDs []string) ([]identity.User, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	return u.read(ctx, userQuery("u.project_id = $1 AND u.id = ANY($2) ORDER BY u.id"), identity.ProjectOf(ctx).ID, userIDs)
}

// Lock returns those of the accounts that exist, each with its row locked until the transaction ends, in the order of
// their ids, so that two calls about the same two people never wait for each other. It is the first lock of any
// transaction that changes how an account can be opened.
//
// The names are read in the same statement, before the lock is had, so whoever changes names reads identifiers again
// after this.
func (u *Users) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	return u.read(ctx, userQuery("u.project_id = $1 AND u.id = ANY($2) ORDER BY u.id FOR UPDATE OF u"),
		identity.ProjectOf(ctx).ID, userIDs)
}

// likeText escapes what LIKE reads as more than a letter.
var likeText = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// userMatch is the condition for the accounts a filter names, and its arguments from $next on. It never has a value in
// its text.
func userMatch(f UserFilter, next int) (where string, args []any) {
	where = "NOT u.is_anonymous"
	place := func(value any) string {
		args = append(args, value)
		return "$" + strconv.Itoa(next+len(args)-1)
	}
	if f.Status != "" {
		where += " AND u.status = " + place(strings.ToLower(f.Status))
	}
	if len(f.Kinds) > 0 {
		where += " AND u.identity_kind = ANY(" + place(f.Kinds) + ")"
	}
	if f.Text != "" {
		like := " LIKE " + place("%"+likeText.Replace(strings.ToLower(f.Text))+"%")
		// A value that is a digest is no text anybody looks for.
		where += ` AND (lower(u.name)` + like + ` OR EXISTS (
			SELECT 1 FROM identifiers AS i
			WHERE i.project_id = u.project_id AND i.user_id = u.id AND i.state <> 'taken_back' AND i.kind IN ('email', 'username')
				AND (i.address` + like + ` OR i.value_key_version = 0 AND i.value` + like + `)))`
	}
	return where, args
}

// List returns a page of the accounts a filter names, newest first. afterMs and afterID are the time and the id of the
// last one of the page before, 0 and empty for the first page.
//
// The indexes on (project_id, created_at_ms, id) serve the order. The page is cut before the names are joined.
func (u *Users) List(ctx context.Context, f UserFilter, afterMs int64, afterID string, limit int) ([]identity.User, error) {
	args := []any{identity.ProjectOf(ctx).ID, limit}
	where, more := userMatch(f, len(args)+1)
	args = append(args, more...)
	if afterID != "" {
		args = append(args, afterMs, afterID)
		where += " AND (u.created_at_ms, u.id) < ($" + strconv.Itoa(len(args)-1) + ", $" + strconv.Itoa(len(args)) + ")"
	}
	return u.read(ctx, userQuery(`u.project_id = $1 AND u.id IN (
			SELECT u.id FROM users AS u
			WHERE u.project_id = $1 AND `+where+`
			ORDER BY u.created_at_ms DESC, u.id DESC
			LIMIT $2
		)
		ORDER BY u.created_at_ms DESC, u.id DESC`), args...)
}

// Count says how many accounts a filter names.
func (u *Users) Count(ctx context.Context, f UserFilter) (int, error) {
	where, args := userMatch(f, 2)
	args = append([]any{identity.ProjectOf(ctx).ID}, args...)
	var n int
	err := u.db.QueryRow(ctx, `SELECT count(*) FROM users AS u WHERE u.project_id = $1 AND `+where, args...).Scan(&n)
	return n, err
}

// Insert adds an account. Its names are rows of identifiers and are added beside it, in the same transaction. An id or
// an external id that is there already is an error.
func (u *Users) Insert(ctx context.Context, user identity.User) error {
	return insert(ctx, u.db, "users", rowOfUser(identity.ProjectOf(ctx).ID, user))
}

// Change writes the fields of c that are set, and says whether the account is there. With none set it is an error, as
// a caller with nothing to write calls nothing.
func (u *Users) Change(ctx context.Context, userID string, c UserChange, atMs int64) (bool, error) {
	set, args := userSet(c, 4)
	if set == "" {
		return false, errors.New("store: a change of an account that changes nothing")
	}
	return u.write(ctx, `UPDATE users SET `+set+`, updated_at_ms = $3 WHERE project_id = $1 AND id = $2`,
		userID, append([]any{atMs}, args...)...)
}

// userSet is the list of columns c writes, and their arguments from $next on.
func userSet(c UserChange, next int) (set string, args []any) {
	var writes []string
	write := func(column string, value any) {
		writes = append(writes, column+" = $"+strconv.Itoa(next+len(args)))
		args = append(args, value)
	}
	if c.Name != nil {
		write("name", *c.Name)
	}
	if c.AvatarURL != nil {
		write("avatar_url", *c.AvatarURL)
	}
	if c.Role != nil {
		write("role", *c.Role)
	}
	if c.QuotaBytes != nil {
		write("quota_bytes", *c.QuotaBytes)
	}
	if c.ExternalID != nil {
		write("external_id", *c.ExternalID)
	}
	if c.Market != nil {
		write("market", *c.Market)
	}
	return strings.Join(writes, ", "), args
}

// SetStatus moves an account from one status to another, and says whether it had the first. Of two at the same moment
// one wins. An account that was merged into another stays as it is.
func (u *Users) SetStatus(ctx context.Context, userID, from, to string, atMs int64) (bool, error) {
	return u.write(ctx, `
		UPDATE users SET
			status = $4,
			deactivated_at_ms = CASE $4::text WHEN 'deactivated' THEN $5 WHEN 'active' THEN 0 ELSE deactivated_at_ms END,
			updated_at_ms = $5
		WHERE project_id = $1 AND id = $2 AND status = $3 AND merged_into_user_id = ''`,
		userID, from, to, atMs)
}

// SetDateOfBirth keeps the date of birth and the status of an account that has no date yet, and says whether it had
// none. It never writes over a date that is kept. Only an account that waits for its deletion keeps the time of that, so
// one that waits for a parent instead is not deleted under them.
func (u *Users) SetDateOfBirth(ctx context.Context, userID string, dateOfBirthMs int64, status string, atMs int64) (bool, error) {
	return u.write(ctx, `
		UPDATE users SET date_of_birth_ms = $3, date_of_birth_present = true, status = $4, updated_at_ms = $5,
			deletion_scheduled_at_ms = CASE $4::text WHEN 'pending_deletion' THEN deletion_scheduled_at_ms ELSE 0 END
		WHERE project_id = $1 AND id = $2 AND NOT date_of_birth_present`,
		userID, dateOfBirthMs, status, atMs)
}

// SetChecked keeps that a person's identity was checked, and when.
func (u *Users) SetChecked(ctx context.Context, userID string, atMs int64) error {
	return u.mustWrite(ctx, `
		UPDATE users SET idv_verified = true, idv_verified_at_ms = $3, updated_at_ms = $3
		WHERE project_id = $1 AND id = $2`,
		userID, atMs)
}

// HoldAccountAddress makes this transaction the only one that issues one address until it ends. A row is no lock here,
// as the address may not be there yet. Forms of one address are held in the order they are tried, so two transactions
// never wait for each other.
func (u *Users) HoldAccountAddress(ctx context.Context, address string) error {
	return hold(ctx, u.db, "account_address|"+identity.ProjectOf(ctx).ID+"|"+address)
}

// SetAccountAddress gives an account the address the project issues it, where the account still has the one named as
// from, empty for none, and nobody else has the new one. It says whether it did. Whoever calls it holds the address.
func (u *Users) SetAccountAddress(ctx context.Context, userID, from, to string, atMs int64) (bool, error) {
	return u.write(ctx, `
		UPDATE users AS u SET account_address = $4, updated_at_ms = $5
		WHERE u.project_id = $1 AND u.id = $2 AND u.account_address = $3 AND NOT EXISTS (
			SELECT 1 FROM users AS x WHERE x.project_id = $1 AND x.account_address = $4)`,
		userID, from, to, atMs)
}

// SetPassword keeps the hash of an account's password, an empty one for none. change says that the person must choose
// another before they get in. It clears the wrong tries and the lock.
func (u *Users) SetPassword(ctx context.Context, userID, hash string, change bool, atMs int64) error {
	return u.mustWrite(ctx, `
		UPDATE users SET password_hash = $3, password_change_required = $4, failed_login_count = 0, locked_until_ms = 0,
			updated_at_ms = $5
		WHERE project_id = $1 AND id = $2`,
		userID, hash, change, atMs)
}

// PasswordStill says whether an account still has the password whose hash is given and is not locked, and holds the
// account's row until the transaction ends. A password is compared before the transaction that takes it, and this is
// what stops one that was changed in between.
func (u *Users) PasswordStill(ctx context.Context, userID, hash string, nowMs int64) (bool, error) {
	still, err := one[string](ctx, u.db, `
		SELECT id FROM users
		WHERE project_id = $1 AND id = $2 AND password_hash = $3 AND password_hash <> '' AND locked_until_ms <= $4
		FOR UPDATE`,
		identity.ProjectOf(ctx).ID, userID, hash, nowMs)
	return still != nil, err
}

// CountWrong counts a wrong try at an account's password or authenticator, and locks the account until lockedUntilMs
// where the count reaches most. It returns the count after it, 0 for an account that is gone.
//
// A try while the account is locked does not lengthen the lock, and a lock that ran out starts the count anew.
func (u *Users) CountWrong(ctx context.Context, userID string, most int, lockedUntilMs, nowMs int64) (int, error) {
	const count = `CASE WHEN locked_until_ms BETWEEN 1 AND $5 THEN 1 ELSE failed_login_count + 1 END`
	n, err := one[int](ctx, u.db, `
		UPDATE users SET
			failed_login_count = `+count+`,
			locked_until_ms = CASE WHEN locked_until_ms > $5 THEN locked_until_ms WHEN `+count+` >= $3 THEN $4 ELSE 0 END
		WHERE project_id = $1 AND id = $2
		RETURNING failed_login_count`,
		identity.ProjectOf(ctx).ID, userID, most, lockedUntilMs, nowMs)
	if err != nil || n == nil {
		return 0, err
	}
	return *n, nil
}

// ClearWrong forgets the wrong tries of an account that has any. Most sign-ins have nothing to clear, and write
// nothing.
func (u *Users) ClearWrong(ctx context.Context, userID string) error {
	_, err := u.write(ctx, `
		UPDATE users SET failed_login_count = 0, locked_until_ms = 0
		WHERE project_id = $1 AND id = $2 AND failed_login_count > 0`,
		userID)
	return err
}

// SetTwoSteps keeps whether an account always asks a second step.
func (u *Users) SetTwoSteps(ctx context.Context, userID string, on bool, atMs int64) error {
	return u.mustWrite(ctx, `UPDATE users SET totp_required = $3, updated_at_ms = $4 WHERE project_id = $1 AND id = $2`,
		userID, on, atMs)
}

// SetDeletion makes an active account wait to be deleted at dueAtMs, and says whether it was active. 0 undoes it for
// an account that waits. A row that Delete took first is not there, so undoing and deleting never both happen.
func (u *Users) SetDeletion(ctx context.Context, userID string, dueAtMs, atMs int64) (bool, error) {
	from, to := identity.StatusActive, identity.StatusPendingDeletion
	if dueAtMs == 0 {
		from, to = to, from
	}
	return u.write(ctx, `
		UPDATE users SET status = $4, deletion_scheduled_at_ms = $5, updated_at_ms = $6
		WHERE project_id = $1 AND id = $2 AND status = $3`,
		userID, from, to, dueAtMs, atMs)
}

// DueForDeletion returns the ids of accounts whose waiting time ended at or before nowMs, the longest due first. The
// index on deletion_scheduled_at_ms serves it.
func (u *Users) DueForDeletion(ctx context.Context, nowMs int64, limit int) ([]string, error) {
	return all[string](ctx, u.db, `
		SELECT id FROM users
		WHERE project_id = $1 AND status = 'pending_deletion' AND deletion_scheduled_at_ms BETWEEN 1 AND $2
		ORDER BY deletion_scheduled_at_ms, id
		LIMIT $3`,
		identity.ProjectOf(ctx).ID, nowMs, limit)
}

// Idle returns accounts without a name that nobody has used since beforeMs, the longest unused first. The index on
// anonymous_last_seen_ms serves it.
func (u *Users) Idle(ctx context.Context, beforeMs int64, limit int) ([]string, error) {
	return all[string](ctx, u.db, `
		SELECT id FROM users
		WHERE project_id = $1 AND is_anonymous AND anonymous_last_seen_ms < $2
		ORDER BY anonymous_last_seen_ms, id
		LIMIT $3`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
}

// Seen keeps that an account was used: signIn says that somebody signed in, else a session of it was renewed. A renewal
// of an account with a name writes nothing.
func (u *Users) Seen(ctx context.Context, userID string, signIn bool, atMs int64) error {
	_, err := u.write(ctx, `
		UPDATE users SET
			last_login_at_ms = CASE WHEN $3 THEN GREATEST(last_login_at_ms, $4) ELSE last_login_at_ms END,
			anonymous_last_seen_ms = CASE WHEN is_anonymous THEN GREATEST(anonymous_last_seen_ms, $4) ELSE anonymous_last_seen_ms END
		WHERE project_id = $1 AND id = $2 AND ($3 OR is_anonymous)`,
		userID, signIn, atMs)
	return err
}

// GetName makes an anonymous account one of a person, and says whether it was anonymous and active.
func (u *Users) GetName(ctx context.Context, userID, name, passwordHash string, atMs int64) (bool, error) {
	return u.write(ctx, `
		UPDATE users SET is_anonymous = false, anonymous_last_seen_ms = 0, name = $3, password_hash = $4, updated_at_ms = $5
		WHERE project_id = $1 AND id = $2 AND is_anonymous AND status = 'active'`,
		userID, name, passwordHash, atMs)
}

// StartSetup gives an account a company made the number of its next set-up and returns it, so that a link or a code of
// a number before it opens nothing. again makes the account wait to be set up anew: all that signs in is gone. An
// account a person made, or one that was merged into another, is an error.
func (u *Users) StartSetup(ctx context.Context, userID string, again bool, atMs int64) (epoch int64, err error) {
	set := `setup_epoch = setup_epoch + 1, updated_at_ms = $3`
	if again {
		set += `, status = 'invited', password_hash = '', password_change_required = false, totp_required = false,
			failed_login_count = 0, locked_until_ms = 0`
	}
	next, err := one[int64](ctx, u.db, `
		UPDATE users SET `+set+`
		WHERE project_id = $1 AND id = $2 AND managed_by_tenant_id <> '' AND merged_into_user_id = ''
		RETURNING setup_epoch`,
		identity.ProjectOf(ctx).ID, userID, atMs)
	if err != nil {
		return 0, err
	}
	if next == nil {
		return 0, errUserGone
	}
	return *next, nil
}

// SetUp makes an account that waits to be set up active, with its name and its password. ok is false where it did not
// wait, first is true where it never was set up before. An empty hash is no password: a person who only proves an
// address sets none.
func (u *Users) SetUp(ctx context.Context, userID, name, passwordHash string, epoch, atMs int64) (first, ok bool, err error) {
	set, err := one[bool](ctx, u.db, `
		UPDATE users SET
			status = 'active', name = $4, password_hash = $5, setup_epoch = setup_epoch + 1, updated_at_ms = $6,
			set_up_at_ms = CASE WHEN set_up_at_ms = 0 THEN $6 ELSE set_up_at_ms END
		WHERE project_id = $1 AND id = $2 AND status = 'invited' AND setup_epoch = $3
		RETURNING set_up_at_ms = $6`,
		identity.ProjectOf(ctx).ID, userID, epoch, name, passwordHash, atMs)
	if err != nil || set == nil {
		return false, false, err
	}
	return *set, true, nil
}

// SetMerged keeps that an account was merged into another. It opens nothing from then on, holds no password, and the
// address it was issued is free.
func (u *Users) SetMerged(ctx context.Context, userID, intoUserID string, atMs int64) error {
	return u.mustWrite(ctx, `
		UPDATE users SET status = 'deactivated', deactivated_at_ms = $4, merged_into_user_id = $3, password_hash = '',
			password_change_required = false, totp_required = false, account_address = '', updated_at_ms = $4
		WHERE project_id = $1 AND id = $2 AND merged_into_user_id = ''`,
		userID, intoUserID, atMs)
}

// Delete deletes an account, and says whether it was there. status is the one it must still have, empty for any. Every
// row of the account goes with it, by its foreign key.
func (u *Users) Delete(ctx context.Context, userID, status string) (bool, error) {
	return u.write(ctx, `DELETE FROM users WHERE project_id = $1 AND id = $2 AND ($3 = '' OR status = $3)`, userID, status)
}
