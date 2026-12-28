package account

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// What an admin hears of an account a link that sets a password cannot be sent to, or that a company made. The console page looks for them.
const (
	SayOfCompany      = "the company that made this account looks after it"
	SayNoResetAddress = "the account has no address a link that sets a password may go to"
)

// The longest page of accounts, and the one a call gets that names no length.
const (
	usersPage     = 50
	usersPageMost = 500
)

// temporaryLength is how many characters a password has that the server makes for somebody without an address.
const temporaryLength = 16

// The characters a temporary password is made of: one of each kind at least, and the rest from the first three.
const (
	temporaryCapitals = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	temporarySmall    = "abcdefghijklmnopqrstuvwxyz"
	temporaryDigits   = "0123456789"
	temporarySigns    = "!@#$%^&*_-+="
)

// avatarMost is how many bytes the address of a picture has at most.
const avatarMost = 2048

// whyRoleChanged is why the open apps of an account are looked at again: some are open only to some roles.
const whyRoleChanged = "access_changed"

// UserQuery says which accounts to list. Status is empty for every one, and Kinds are values of identity_kind.
type UserQuery struct {
	Text   string
	Status string
	Kinds  []string
	Cursor string
	Limit  int
}

// UserPage is one page of accounts. Total counts every account the query names, and Next is empty on the last page.
type UserPage struct {
	Users []identity.User
	Next  string
	Total int
}

// NewUser is an account an admin makes, known by an address or by a username. Exactly one of the two is set.
type NewUser struct {
	Email     string
	Username  string
	Name      string
	AvatarURL string
	Role      string
}

// UserPatch is what an admin changes about an account. An empty field stays as it is.
type UserPatch struct {
	Name      string
	AvatarURL string
	Role      string
}

// UserOf returns an account of the project for an admin who looks at it.
func (s *Service) UserOf(ctx context.Context, userID string) (identity.User, error) {
	if userID == "" {
		return identity.User{}, noUserNamed()
	}
	u, err := s.User(ctx, userID)
	if err != nil {
		return identity.User{}, err
	}
	if u == nil {
		return identity.User{}, noUserFound()
	}
	if err := s.d.Family.Fill(ctx, u); err != nil {
		return identity.User{}, fmt.Errorf("reading the age band of an account: %w", err)
	}
	u.PasswordHash = ""
	return *u, nil
}

// Users lists accounts of the project, the newest first.
func (s *Service) Users(ctx context.Context, q UserQuery) (UserPage, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = usersPage
	}
	limit = min(limit, usersPageMost)
	afterMs, afterID, err := pageAfter(q.Cursor)
	if err != nil {
		return UserPage{}, err
	}
	filter := store.UserFilter{Text: strings.TrimSpace(q.Text), Status: q.Status, Kinds: q.Kinds}
	// One more than the page has says whether there is another page.
	users, err := s.d.Users.List(ctx, filter, afterMs, afterID, limit+1)
	if err != nil {
		return UserPage{}, fmt.Errorf("listing accounts: %w", err)
	}
	total, err := s.d.Users.Count(ctx, filter)
	if err != nil {
		return UserPage{}, fmt.Errorf("counting accounts: %w", err)
	}
	page := UserPage{Users: users, Total: total}
	if len(users) > limit {
		page.Users = users[:limit]
		page.Next = pageCursor(users[limit-1])
	}
	shown := make([]*identity.User, len(page.Users))
	for i := range page.Users {
		shown[i] = &page.Users[i]
		shown[i].PasswordHash = ""
	}
	if err := s.d.Family.Fill(ctx, shown...); err != nil {
		return UserPage{}, fmt.Errorf("reading the age bands of accounts: %w", err)
	}
	return page, nil
}

// pageCursor names the place in the list after an account.
func pageCursor(u identity.User) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(u.CreatedAt.UnixMilli(), 10) + "." + u.ID))
}

// pageAfter reads what pageCursor wrote. An empty cursor is the first page.
func pageAfter(cursor string) (afterMs int64, afterID string, err error) {
	if cursor == "" {
		return 0, "", nil
	}
	raw, notBase64 := base64.RawURLEncoding.DecodeString(cursor)
	made, id, _ := strings.Cut(string(raw), ".")
	madeMs, notNumber := strconv.ParseInt(made, 10, 64)
	if notBase64 != nil || notNumber != nil || madeMs < 0 || !readableID(id) ||
		pageCursor(identity.User{ID: id, CreatedAt: time.UnixMilli(madeMs)}) != cursor {
		return 0, "", identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
			"cursor: send the next_cursor of the page before, or none for the first page")
	}
	return madeMs, id, nil
}

// readableID says whether the id in a cursor could be one of an account: some text, which the database can compare.
func readableID(id string) bool {
	return id != "" && !strings.ContainsFunc(id, func(r rune) bool { return r == utf8.RuneError || unicode.IsControl(r) })
}

// noUserNamed refuses a call that names no account.
func noUserNamed() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "user_id: name the account")
}

// noUserFound refuses a call about an account that is not in the project. One of another project is none here.
func noUserFound() error {
	return identity.Refuse(connect.CodeNotFound, refusal.AccountUnknown, "the project has no account with this user_id")
}

// lockNamed locks the account a call names until the transaction ends.
func (s *Service) lockNamed(ctx context.Context, userID string) (identity.User, error) {
	if userID == "" {
		return identity.User{}, noUserNamed()
	}
	users, err := s.Lock(ctx, userID)
	if err != nil {
		return identity.User{}, err
	}
	if len(users) == 0 {
		return identity.User{}, noUserFound()
	}
	return users[0], nil
}

// changeLocked writes what is new about an account. The caller has seen that it is there, so none to write to is a
// fault.
func (s *Service) changeLocked(ctx context.Context, userID string, c store.UserChange) error {
	there, err := s.d.Users.Change(ctx, userID, c, s.now())
	if err != nil {
		return fmt.Errorf("changing an account: %w", err)
	}
	if !there {
		return errors.New("changing an account: it is not there any more")
	}
	return nil
}

// auditOfUser writes the line of the audit list about something an admin did to an account.
func (s *Service) auditOfUser(ctx context.Context, eventType, userID string, details map[string]string) error {
	kept, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("writing the details of %s: %w", eventType, err)
	}
	line := identity.AuditEvent{EventType: eventType, Target: userID, Success: true, Details: kept}
	if err := s.d.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line of %s: %w", eventType, err)
	}
	return nil
}

// target returns an account an admin is about to change, locked. The gate has checked that the admin stands over it.
func (s *Service) target(ctx context.Context, userID string) (identity.User, error) {
	u, err := s.lockNamed(ctx, userID)
	if err != nil {
		return identity.User{}, err
	}
	if u.IsNonHumanIdentity() {
		return identity.User{}, identity.Refuse(connect.CodeInvalidArgument, refusal.AccountNotHuman,
			"this is a non-human identity, which has calls of its own")
	}
	if u.ManagedByTenantID != "" {
		return identity.User{}, accountOfCompany()
	}
	return u, nil
}

// accountOfCompany refuses a change of an account that only the company that made it may change.
func accountOfCompany() error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.AccountOfCompany,
		SayOfCompany)
}

// notCaller refuses an admin who names their own account where the call is for somebody else's.
func notCaller(ctx context.Context, userID, say string) error {
	if userID == "" || userID != identity.CallerOf(ctx).UserID {
		return nil
	}
	return identity.Refuse(connect.CodePermissionDenied, refusal.AccountIsCaller, say)
}

// roleOf reads a role as an admin typed it. An empty one is a member's.
func roleOf(typed string) (string, error) {
	switch role := strings.ToLower(strings.TrimSpace(typed)); role {
	case "":
		return roleMember, nil
	case roleAdmin, roleMember, roleGuest:
		return role, nil
	default:
		return "", noSuchRole()
	}
}

// noSuchRole refuses a role a project does not have.
func noSuchRole() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AccountRoleInvalid, "role: one of admin, member and guest")
}

// avatarOf reads the address of a picture as an admin typed it. An empty one stays empty.
func avatarOf(typed string) (string, error) {
	address := strings.TrimSpace(typed)
	if address == "" {
		return "", nil
	}
	at, err := url.Parse(address)
	if err != nil || at.Scheme != "https" || at.Hostname() == "" || len(address) > avatarMost {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
			"avatar_url: an https address of at most 2048 bytes")
	}
	return address, nil
}

// CreateUser makes an account for somebody. One known by an address is invited by mail, and one known by a username
// comes with a password that is handed over once and has to be changed at the first sign-in.
func (s *Service) CreateUser(ctx context.Context, n NewUser) (u identity.User, password string, err error) {
	n.Email, n.Username = strings.TrimSpace(n.Email), strings.TrimSpace(n.Username)
	if (n.Email == "") == (n.Username == "") {
		return identity.User{}, "", identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
			"give an email or a username, and not both")
	}
	role, err := roleOf(n.Role)
	if err != nil {
		return identity.User{}, "", err
	}
	if n.Name, err = identity.HumanName(n.Name); err != nil {
		return identity.User{}, "", err
	}
	if n.AvatarURL, err = avatarOf(n.AvatarURL); err != nil {
		return identity.User{}, "", err
	}
	if n.Username != "" {
		return s.createByUsername(ctx, n.Username, n, role)
	}
	policy, err := s.policyNow(ctx)
	if err != nil {
		return identity.User{}, "", err
	}
	if !policy.ByEmail {
		return identity.User{}, "", identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountByAddressOff,
			"the project makes no accounts known by an address")
	}
	if u, err = s.d.Inviter.Invite(ctx, n.Email, n.Name, role); err != nil {
		return identity.User{}, "", err
	}
	if n.AvatarURL != "" {
		if err := s.changeLocked(ctx, u.ID, store.UserChange{AvatarURL: &n.AvatarURL}); err != nil {
			return identity.User{}, "", err
		}
		u.AvatarURL = n.AvatarURL
	}
	u.PasswordHash = ""
	return u, "", nil
}

// createByUsername makes an account that has no address, and the password whoever made it hands over. The password is
// kept nowhere.
func (s *Service) createByUsername(ctx context.Context, username string, n NewUser, role string) (identity.User, string, error) {
	policy, err := s.policyNow(ctx)
	if err != nil {
		return identity.User{}, "", err
	}
	if !policy.ByUsername {
		return identity.User{}, "", identity.Refuse(connect.CodeFailedPrecondition, refusal.UsernameOff,
			"the project makes no accounts known by a username")
	}
	name, err := usernameName(username)
	if err != nil {
		return identity.User{}, "", err
	}
	// An account is not made that the project would never let in.
	if err := s.d.Access.SignUp(ctx, name, true); err != nil {
		return identity.User{}, "", err
	}
	if n.Name == "" {
		n.Name = name.Value
	}
	password, err := temporaryPassword(max(temporaryLength, policy.PasswordMinLength))
	if err != nil {
		return identity.User{}, "", err
	}
	hash, err := s.Hash(ctx, password)
	if err != nil {
		return identity.User{}, "", err
	}
	var made identity.User
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.Make(ctx, identity.NewAccount{
			Names:   []identity.Name{name},
			Profile: identity.Profile{Name: n.Name, PictureURL: n.AvatarURL},
			ByAdmin: true,
		})
		if err != nil {
			return takenUsername(err)
		}
		if err := s.d.Users.SetPassword(ctx, u.ID, hash, true, s.now()); err != nil {
			return fmt.Errorf("keeping a temporary password: %w", err)
		}
		if role != roleMember {
			if err := s.changeLocked(ctx, u.ID, store.UserChange{Role: &role}); err != nil {
				return err
			}
		}
		if err := s.auditOfUser(ctx, auditInvited, u.ID, map[string]string{"username": name.Value, "role": role}); err != nil {
			return err
		}
		made, err = s.UserOf(ctx, u.ID)
		return err
	})
	if err != nil {
		return identity.User{}, "", err
	}
	return made, password, nil
}

// takenUsername says of a name that is held, which here is a username, that it is taken. Any other error stays.
func takenUsername(err error) error {
	var refused *identity.Refusal
	if errors.As(err, &refused) && refused.Reason == refusal.IdentifierHeld {
		return identity.Refuse(connect.CodeAlreadyExists, refusal.UsernameTaken, "username: somebody has it already")
	}
	return err
}

// temporaryPassword makes a password of a length that any rule for passwords takes.
func temporaryPassword(length int) (string, error) {
	kinds := []string{temporaryCapitals, temporarySmall, temporaryDigits, temporarySigns}
	password := make([]byte, 0, length)
	for i := range length {
		from := temporaryCapitals + temporarySmall + temporaryDigits
		if i < len(kinds) {
			from = kinds[i]
		}
		at, err := drawBelow(len(from))
		if err != nil {
			return "", err
		}
		password = append(password, from[at])
	}
	for i := len(password) - 1; i > 0; i-- {
		at, err := drawBelow(i + 1)
		if err != nil {
			return "", err
		}
		password[i], password[at] = password[at], password[i]
	}
	return string(password), nil
}

// drawBelow draws a number from 0 up to and without most, each as likely as the next.
func drawBelow(most int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(most)))
	if err != nil {
		return 0, fmt.Errorf("making a temporary password: %w", err)
	}
	return int(n.Int64()), nil
}

// UpdateUser changes what an admin may change about somebody's account: the name, the picture and the role.
func (s *Service) UpdateUser(ctx context.Context, userID string, p UserPatch) (identity.User, error) {
	name, err := identity.HumanName(p.Name)
	if err != nil {
		return identity.User{}, err
	}
	picture, err := avatarOf(p.AvatarURL)
	if err != nil {
		return identity.User{}, err
	}
	role := strings.TrimSpace(p.Role)
	if role != "" {
		if role, err = roleOf(role); err != nil {
			return identity.User{}, err
		}
	}
	if name == "" && picture == "" && role == "" {
		return s.UserOf(ctx, userID)
	}
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.target(ctx, userID)
		if err != nil {
			return err
		}
		if err := s.setShown(ctx, u, name, picture); err != nil {
			return err
		}
		if role == "" {
			return nil
		}
		return s.setRole(ctx, u, role)
	})
	if err != nil {
		return identity.User{}, err
	}
	return s.UserOf(ctx, userID)
}

// setShown writes the name and the picture of an account where they are given and new. The account is locked.
func (s *Service) setShown(ctx context.Context, u identity.User, name, picture string) error {
	var c store.UserChange
	if name != "" && name != u.Name {
		c.Name = &name
	}
	if picture != "" && picture != u.AvatarURL {
		c.AvatarURL = &picture
	}
	if c == (store.UserChange{}) {
		return nil
	}
	if err := s.changeLocked(ctx, u.ID, c); err != nil {
		return err
	}
	return s.tellUpdated(ctx, u.ID)
}

// tellUpdated tells the project's listeners that an account is not as it was.
func (s *Service) tellUpdated(ctx context.Context, userID string) error {
	if err := s.d.Events.Write(ctx, identity.Event{Type: eventUpdated, UserID: userID}); err != nil {
		return fmt.Errorf("writing that an account changed: %w", err)
	}
	return nil
}

// setRole gives an account another role in the project. The account is locked. Its sessions go on: each token says the
// role the account has when it is made, and the gate reads the role from the table for whatever an admin does.
func (s *Service) setRole(ctx context.Context, u identity.User, role string) error {
	if role == u.Role {
		return nil
	}
	if err := s.changeLocked(ctx, u.ID, store.UserChange{Role: &role}); err != nil {
		return err
	}
	if _, err := s.d.Apps.Recheck(ctx, identity.ProjectOf(ctx).ID, u.ID, whyRoleChanged); err != nil {
		return fmt.Errorf("looking again at the open apps of an account: %w", err)
	}
	if err := s.auditOfUser(ctx, auditRoleChanged, u.ID, map[string]string{"from": u.Role, "to": role}); err != nil {
		return err
	}
	return s.tellUpdated(ctx, u.ID)
}

// SetUserQuota sets how many bytes an account may store, 0 for the product's own measure. An account a company made
// has one too.
func (s *Service) SetUserQuota(ctx context.Context, userID string, quotaBytes int64) error {
	if quotaBytes < 0 {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "quota_bytes: 0 or more")
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.lockNamed(ctx, userID)
		if err != nil {
			return err
		}
		if u.IsNonHumanIdentity() {
			return identity.Refuse(connect.CodeInvalidArgument, refusal.AccountNotHuman, "a non-human identity stores nothing")
		}
		return s.changeLocked(ctx, u.ID, store.UserChange{QuotaBytes: &quotaBytes})
	})
}

// DeactivateUser takes somebody's account out of use until ReactivateUser. reason goes to the audit list.
func (s *Service) DeactivateUser(ctx context.Context, userID, reason string) error {
	if err := notCaller(ctx, userID, "nobody takes their own account out of use: DeleteMyAccount deletes it"); err != nil {
		return err
	}
	if utf8.RuneCountInString(reason) > identity.MostReason {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "reason: at most 500 characters")
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.target(ctx, userID)
		if err != nil {
			return err
		}
		switch u.Status {
		case identity.StatusPendingDeletion:
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountDeletionWaits,
				"the account waits for its deletion and would lose the day it goes")
		case identity.StatusInvited:
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
				"nobody can sign in to this account yet: delete it to take the invitation back")
		}
		if err := s.notLastAdmin(ctx, u.ID); err != nil {
			return err
		}
		return s.takeOut(ctx, u, identity.StatusDeactivated, identity.CallerOf(ctx).By(), reason)
	})
}

// ReactivateUser brings an account back that is out of use. Every other state has its own way out, and the refusal
// says which.
func (s *Service) ReactivateUser(ctx context.Context, userID string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.target(ctx, userID)
		if err != nil {
			return err
		}
		if u.MergedIntoUserID != "" {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountMerged,
				"the account was merged into another one, which has all it had")
		}
		if err := whyNotBack(u.Status); err != nil {
			return err
		}
		return s.bringBack(ctx, u, identity.CallerOf(ctx).By())
	})
}

// whyNotBack refuses to bring an account back from a state other than out of use.
func whyNotBack(status string) error {
	reason, say := refusal.AccountStateUnsuited, ""
	switch status {
	case identity.StatusDeactivated, identity.StatusSuspended:
		return nil
	case "", identity.StatusActive:
		say = "the account is active"
	case identity.StatusPendingParentalConsent:
		say = "a parent's consent opens this account"
	case identity.StatusPendingDeletion:
		reason, say = refusal.AccountDeletionWaits, "the account waits for its deletion, which its holder calls off by signing in"
	case identity.StatusInvited:
		say = "the invitation opens this account"
	default:
		say = "the account is " + status + ", and only one that is deactivated is brought back"
	}
	return identity.Refuse(connect.CodeFailedPrecondition, reason, say)
}

// DeleteUser deletes somebody's account and everything in it, for good.
func (s *Service) DeleteUser(ctx context.Context, userID string) error {
	if err := notCaller(ctx, userID, "delete your own account with DeleteMyAccount"); err != nil {
		return err
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.lockToClose(ctx, userID); err != nil {
			return err
		}
		u, err := s.target(ctx, userID)
		if err != nil {
			return err
		}
		return s.Close(ctx, u.ID, whyClosed)
	})
}

// ResetUserPassword has the person mailed the link that sets a password. Nothing that signs in comes back to the
// admin.
func (s *Service) ResetUserPassword(ctx context.Context, userID string, handOver bool) error {
	if handOver {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordNotHandedOver,
			"nobody is handed the password of somebody else: the link goes to the person")
	}
	if err := notCaller(ctx, userID, "change your own password with ChangePassword or RequestPasswordReset"); err != nil {
		return err
	}
	return s.resetFor(ctx, userID)
}

// resetFor mails the holder of an account the link that sets a password, and says which admin asked. The password of
// before works until the link is used.
func (s *Service) resetFor(ctx context.Context, userID string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.lockNamed(ctx, userID)
		if err != nil {
			return err
		}
		if err := mayAdminReset(u); err != nil {
			return err
		}
		to, err := s.adminResetAddress(ctx, u.ID)
		if err != nil {
			return err
		}
		policy, err := s.policyNow(ctx)
		if err != nil {
			return err
		}
		// What strangers ask for by RequestPasswordReset is counted apart, so they cannot keep an admin from helping.
		allowed, err := s.d.Limiter.Allow(ctx, "admin_reset:"+u.ID, policy.ResetMost, policy.ResetWindowMs)
		if err != nil {
			return fmt.Errorf("counting the links an account was sent: %w", err)
		}
		if !allowed {
			return identity.Refuse(connect.CodeResourceExhausted, refusal.PasswordResetTooMany,
				"the account was sent too many links in a row: try again later")
		}
		if err := s.sendReset(ctx, u, to, Reset{}, identity.CallerOf(ctx).By()); err != nil {
			return err
		}
		return s.auditOfUser(ctx, auditAdminReset, u.ID, map[string]string{"method": "email"})
	})
}

// mayAdminReset refuses to mail a link that sets a password for an account that signs in with none, or that a company
// looks after.
func mayAdminReset(u identity.User) error {
	switch {
	case u.IsNonHumanIdentity():
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotHuman, "a non-human identity has no password")
	case u.ManagedByTenantID != "":
		return accountOfCompany()
	case u.IsAnonymous:
		return noResetAddress()
	case !identity.StatusCanSignIn(u.Status):
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
			"nobody can sign in to this account as it is")
	default:
		return nil
	}
}

// noResetAddress refuses to mail a link to an account that has no address it may go to.
func noResetAddress() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNoAddress,
		SayNoResetAddress)
}

// adminResetAddress returns the address of an account that a link goes to: the main one where it may, else the first one
// added that may. A link never goes to a mailbox that some company reads while the account has a way of its own, nor to
// one that opens with this login, and an address that is kept only as a digest is not known here.
func (s *Service) adminResetAddress(ctx context.Context, userID string) (identity.Name, error) {
	v, err := s.visitor(ctx, userID)
	if err != nil {
		return identity.Name{}, err
	}
	var first *identity.Identifier
	behindLogin := false
	for i := range v.Identifiers {
		row := &v.Identifiers[i]
		if row.Address == "" || !opensAll(v.Visitor, row.ID) {
			continue
		}
		if !mayMailReset(v.Visitor, row.ID) {
			behindLogin = true
			continue
		}
		if row.IsMain {
			return row.Name(), nil
		}
		if first == nil {
			first = row
		}
	}
	switch {
	case first != nil:
		return first.Name(), nil
	case behindLogin:
		return identity.Name{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.MailboxBehindLogin,
			"the account's mailbox opens with this login, so its holder cannot read a link there: an admin of their company starts the account again")
	default:
		return identity.Name{}, noResetAddress()
	}
}
