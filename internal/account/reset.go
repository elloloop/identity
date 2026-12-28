package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// SayNoResetLinks refuses a link that sets a password where the product has no page for one. The console page looks for it.
const SayNoResetLinks = "This product mails no links that set a password."

const (
	// resetKept is how long a link that ended is kept, so somebody who comes back to it is told which it was.
	resetKept = 24 * time.Hour
	// resetsAtOnce is how many of them one statement deletes.
	resetsAtOnce = 1000
	// resetAskedByAdmin is what a reset message says of who asked, where that was an admin. Without it nobody knows who
	// asked: anybody can type an address.
	resetAskedByAdmin = "admin"
)

// Reset is what somebody asks for who forgot a password.
type Reset struct {
	Email string
	// ReturnTo is handed on in the link, so the page can lead back.
	ReturnTo string
}

// RequestPasswordReset mails a link that sets a new password to an address that can open the account's own space. It
// answers the same, in the same time, whether anybody has the address or not: everything that depends on the account
// is done after the answer.
//
// askAdmin says that no link goes to addresses on this domain, as the mailboxes there open with this login: whoever
// forgot the password cannot read it. An admin of the company helps them instead.
func (s *Service) RequestPasswordReset(ctx context.Context, r Reset) (askAdmin bool, err error) {
	r.ReturnTo = strings.TrimSpace(r.ReturnTo)
	if err := s.checkPage(ctx, r.ReturnTo); err != nil {
		return false, err
	}
	policy, err := s.policyNow(ctx)
	if err != nil {
		return false, err
	}
	log := observability.LoggerFor(ctx, s.d.Log)
	n, err := s.Typed(ctx, identity.KindEmail, r.Email)
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		log.Info("reset_no_address", zap.String("reason", string(refused.Reason)))
		return false, nil
	}
	if err != nil {
		return false, err
	}
	company, err := s.d.Rules.Controller(ctx, n.Domain)
	if err != nil {
		return false, fmt.Errorf("reading whose domain a link would go to: %w", err)
	}
	if company != nil && company.MailboxesHere {
		log.Info("reset_mailbox_here", zap.String("tenant_id", company.TenantID))
		return true, nil
	}
	if !mailsResets(ctx, policy) {
		log.Info("reset_off")
		return false, nil
	}
	if !s.d.Later(ctx, func(ctx context.Context) { s.mailReset(ctx, n, r) }) {
		log.Warn("reset_dropped")
	}
	return false, nil
}

// mailsResets says whether the project of the context mails links that set a password: it needs a page for them to lead
// to.
func mailsResets(ctx context.Context, policy Policy) bool {
	return policy.ResetMs > 0 && identity.ProjectOf(ctx).Look.LinkBase != ""
}

// checkPage refuses a page that a link may not lead back to. It reads the request alone, so its refusal says nothing
// about an account.
func (s *Service) checkPage(ctx context.Context, returnTo string) error {
	if returnTo == "" {
		return nil
	}
	allowed, err := s.d.Returns.Allows(ctx, returnTo)
	if err != nil {
		return fmt.Errorf("reading which pages a link may lead back to: %w", err)
	}
	if !allowed {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordResetPageInvalid, "A link cannot lead back to this page.")
	}
	return nil
}

// mailReset does what a request for a reset asks, off the request. Every outcome is one log line with ids and no
// address.
func (s *Service) mailReset(ctx context.Context, n identity.Name, r Reset) {
	userID, outcome, err := s.resetByAddress(ctx, n, r)
	log := observability.LoggerFor(ctx, s.d.Log)
	if userID != "" {
		log = log.With(zap.String("user_id", userID))
	}
	if err != nil {
		log.Error("reset_failed", zap.Error(err))
		return
	}
	log.Info(outcome)
}

// resetByAddress mails the holder of an address a link, where that address may have one. userID is empty where nobody
// holds it, and outcome says what came of it.
func (s *Service) resetByAddress(ctx context.Context, n identity.Name, r Reset) (userID, outcome string, err error) {
	row, err := s.Holder(ctx, n)
	if err != nil {
		return "", "", err
	}
	if row == nil {
		outcome, err = s.resetShared(ctx, n)
		return "", outcome, err
	}
	if row.State != identity.IdentifierActive {
		return "", "reset_unknown", nil
	}
	u, err := s.User(ctx, row.UserID)
	if err != nil {
		return row.UserID, "", err
	}
	if u == nil || !mayReset(*u) {
		return row.UserID, "reset_account_unsuited", nil
	}
	if out, err := s.keptOut(ctx, n); err != nil || out {
		return u.ID, "reset_kept_out", err
	}
	v, err := s.visitor(ctx, u.ID)
	if err != nil {
		return u.ID, "", err
	}
	if !mayMailReset(v.Visitor, row.ID) {
		return u.ID, "reset_not_own", nil
	}
	if allowed, err := s.mayMailAgain(ctx, row.ID); err != nil || !allowed {
		return u.ID, "reset_too_many", err
	}
	to := n
	to.Value = row.Value // What is kept with the link is the value the account has, which may be under an older key.
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if err := s.sendReset(ctx, *u, to, r, ""); err != nil {
			return err
		}
		return s.auditPassword(ctx, identity.AuditEvent{
			EventType: auditPasswordReset, Target: u.ID, Success: true, Details: []byte(`{"step":"requested"}`),
		})
	})
	return u.ID, "reset_requested", err
}

// resetShared mails an address that a company keeps for nobody that it is shared, where a link would have gone there, and
// says what came of it.
func (s *Service) resetShared(ctx context.Context, n identity.Name) (outcome string, err error) {
	kept, err := s.KeptForNobody(ctx, n)
	if err != nil {
		return "", err
	}
	if kept == nil {
		return "reset_unknown", nil
	}
	if out, err := s.keptOut(ctx, n); err != nil || out {
		return "reset_kept_out", err
	}
	if allowed, err := s.mayMailAgain(ctx, resetDigest(kept.Value)); err != nil || !allowed {
		return "reset_too_many", err
	}
	about := identity.Told{
		ProjectID: kept.ProjectID, TenantID: kept.TenantID, Typed: n.Address, Language: identity.CallerOf(ctx).Language,
	}
	if _, err := s.d.Teller.Now(ctx, "address_kept", about, nil); err != nil {
		return "", fmt.Errorf("telling an address that it is shared: %w", err)
	}
	return "reset_address_kept", nil
}

// keptOut says whether the project lets nobody with an address sign in. A mail there would tell its reader that it
// knows them.
func (s *Service) keptOut(ctx context.Context, n identity.Name) (bool, error) {
	err := s.d.Access.SignIn(ctx, n)
	var out *identity.Refusal
	if errors.As(err, &out) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading whom the project keeps out: %w", err)
	}
	return false, nil
}

// mayMailAgain counts one more link to an address, and says whether it may go.
func (s *Service) mayMailAgain(ctx context.Context, addressID string) (bool, error) {
	policy, err := s.policyNow(ctx)
	if err != nil {
		return false, err
	}
	allowed, err := s.d.Limiter.Allow(ctx, "reset:"+addressID, policy.ResetMost, policy.ResetWindowMs)
	if err != nil {
		return false, fmt.Errorf("counting the links an address was sent: %w", err)
	}
	return allowed, nil
}

// mayReset says whether an account is one whose holder sets its password with a link.
func mayReset(u identity.User) bool {
	return !u.IsNonHumanIdentity() && !u.IsAnonymous && u.MergedIntoUserID == "" && identity.StatusCanSignIn(u.Status)
}

// mayMailReset says whether a link that sets a password may go to one address of an account.
//
// Whoever runs the mail of a company reads what goes there. An address of a company's gets a link only while that
// company's ways open all there is: it gives nobody more than they had. One that is neither the person's own nor any
// company's, such as a work address where only public mail is a person's own, opens nothing and gets none. Nor does an
// address only for recovery, as it gets an account back by a proof, which starts the hold. None goes to a mailbox that
// opens with this login, also where the link was mailed before that was so.
func mayMailReset(v identity.Visitor, identifierID string) bool {
	return !v.MailboxesHere[identifierID] && opensAll(v, identifierID)
}

// opensAll says whether an address is one to sign in by that is the person's own, or of the one company whose ways open
// all there is.
func opensAll(v identity.Visitor, identifierID string) bool {
	suited := slices.ContainsFunc(v.Identifiers, func(i identity.Identifier) bool {
		return i.ID == identifierID && i.Kind == identity.KindEmail && i.State == identity.IdentifierActive && i.Use == identity.ForSignIn
	})
	if !suited {
		return false
	}
	return slices.ContainsFunc(door.Ways(v), func(way door.Held) bool {
		return way.Kind == door.HeldIdentifier && way.ID == identifierID &&
			(way.Own || way.TenantID != "" && way.TenantID == door.HeldBy(v))
	})
}

// sendReset keeps a new link for an account and mails it. asked is who asked for it, where that was an admin. It is
// called in a transaction, and the mail goes once that is kept.
func (s *Service) sendReset(ctx context.Context, u identity.User, n identity.Name, r Reset, asked string) error {
	policy, err := s.policyNow(ctx)
	if err != nil {
		return err
	}
	if !mailsResets(ctx, policy) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.PasswordResetOff, SayNoResetLinks)
	}
	if n.Address == "" {
		return noResetAddress()
	}
	var random [32]byte
	_, _ = rand.Read(random[:]) // It never fails: it ends the process when the system has no randomness.
	token := hex.EncodeToString(random[:])
	project, now := identity.ProjectOf(ctx), s.now()
	row := store.PasswordResetToken{
		ID: identity.NewID(), ProjectID: project.ID, TokenHash: resetDigest(token), UserID: u.ID, Address: n.Value,
		ExpiresAtMs: now + policy.ResetMs, CreatedAtMs: now,
	}
	if err := s.d.Resets.Insert(ctx, row); err != nil {
		return fmt.Errorf("keeping a link that sets a password: %w", err)
	}
	about := identity.Told{
		ProjectID: project.ID, UserID: u.ID, Typed: n.Address, Language: identity.CallerOf(ctx).Language,
		Fields: resetFields(r, policy.ResetMs, asked),
	}
	store.After(ctx, func(ctx context.Context) {
		if _, err := s.d.Teller.Now(ctx, tellReset, about, map[string]string{"link": token}); err != nil {
			observability.LoggerFor(ctx, s.d.Log).Warn("reset_not_sent",
				zap.String("user_id", u.ID), zap.String("reset_id", row.ID), zap.Error(err))
		}
	})
	return nil
}

// resetFields are what a reset message says beside its link, and what the link hands on.
func resetFields(r Reset, lastsMs int64, asked string) map[string]string {
	fields := map[string]string{"expires_in": strconv.FormatInt(lastsMs/1000, 10)}
	if r.ReturnTo != "" {
		fields["redirect"] = r.ReturnTo
	}
	if asked != "" {
		fields["asked"] = resetAskedByAdmin // Which admin is for the audit list. The person is told that one did.
	}
	return fields
}

// resetDigest is what is kept of the token of a link, and of an address that is counted without an account.
func resetDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// noSuchLink refuses a link that sets no password, without a word on why: that it was used, that it never was, or that
// the account lost the address it was mailed to.
func noSuchLink() error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.PasswordResetInvalid, "This link does not work. Ask for a new one.")
}

// ConfirmPasswordReset sets a new password with a link that was mailed. A link works once. It opens no session: the
// page asks for the new password.
func (s *Service) ConfirmPasswordReset(ctx context.Context, token, newPassword string) error {
	if token == "" {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordResetInvalid, "The token of the link is missing.")
	}
	// A weak password is refused before the link is looked up, so that does not say whether the link is good.
	if err := s.Fit(ctx, newPassword, identity.Name{}); err != nil {
		return err
	}
	link, err := s.d.Resets.ByHash(ctx, resetDigest(token))
	if err != nil {
		return fmt.Errorf("reading a link that sets a password: %w", err)
	}
	switch {
	case link == nil || link.ConsumedAtMs > 0:
		return noSuchLink()
	case link.ExpiresAtMs <= s.now():
		return identity.Refuse(connect.CodeUnauthenticated, refusal.PasswordResetExpired, "This link is too old. Ask for a new one.")
	}
	if err := s.fitForAddress(ctx, newPassword, *link); err != nil {
		return err
	}
	hash, err := s.Hash(ctx, newPassword)
	if err != nil {
		return err
	}
	var refused error
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		said, err := s.useLink(ctx, *link, hash)
		refused = said
		return err
	})
	if err != nil {
		return err
	}
	return refused
}

// fitForAddress refuses a password that is too short or too weak for the address a link was mailed to, whose company
// may ask for a longer one than the project.
func (s *Service) fitForAddress(ctx context.Context, password string, link store.PasswordResetToken) error {
	held, err := s.Of(ctx, link.UserID)
	if err != nil {
		return err
	}
	for _, row := range held {
		if mailedTo(link, row) {
			return s.Fit(ctx, password, row.Name())
		}
	}
	return nil // The account lost the address, which useLink refuses.
}

// mailedTo says whether a link went to an identifier.
func mailedTo(link store.PasswordResetToken, row identity.Identifier) bool {
	return row.Kind == identity.KindEmail && row.Value == link.Address
}

// useLink uses a link up and sets the password it was mailed for. It runs in a transaction of its own. A link whose
// address may set the password no more is used up as well: refused is said once that is kept.
func (s *Service) useLink(ctx context.Context, link store.PasswordResetToken, hash string) (refused, err error) {
	locked, err := s.Lock(ctx, link.UserID)
	if err != nil {
		return nil, err
	}
	if len(locked) != 1 {
		return noSuchLink(), nil
	}
	first, err := s.d.Resets.Use(ctx, link.ID, s.now())
	if err != nil {
		return nil, fmt.Errorf("using up a link that sets a password: %w", err)
	}
	if !first {
		return noSuchLink(), nil
	}
	v, err := s.visitor(ctx, link.UserID)
	if err != nil {
		return nil, err
	}
	stands := mayReset(locked[0]) && slices.ContainsFunc(v.Identifiers, func(row identity.Identifier) bool {
		return mailedTo(link, row) && mayMailReset(v.Visitor, row.ID)
	})
	if !stands {
		return noSuchLink(), nil
	}
	if err := s.setOwn(ctx, locked[0], hash); err != nil {
		return nil, err
	}
	ended, err := s.endOnPassword(ctx, link.UserID)
	if err != nil {
		return nil, err
	}
	return nil, s.auditPassword(ctx, identity.AuditEvent{
		EventType: auditPasswordReset, Target: link.UserID, Success: true,
		Details: fmt.Appendf(nil, `{"step":"confirmed","sessions_revoked":%d}`, ended),
	})
}

// SweepResets deletes links that ended more than a day ago, and says how many.
func (s *Service) SweepResets(ctx context.Context) (int, error) {
	before := s.now() - resetKept.Milliseconds()
	total := 0
	for {
		deleted, err := s.d.Resets.DeleteOld(ctx, before, resetsAtOnce)
		if err != nil {
			return total, fmt.Errorf("deleting old links that set a password: %w", err)
		}
		if deleted == 0 {
			return total, nil
		}
		total += deleted
	}
}
