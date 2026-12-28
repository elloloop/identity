package apppassword

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/passwords"
)

// Found is whose address and password a mail service asked about. All of it is empty where they are nobody's.
// AppPasswordID is empty where a password of the account was taken. TenantID is the company that controls the address.
type Found struct {
	UserID        string
	AppPasswordID string
	TenantID      string
}

// Check says whose an address and a password are, to the resource server that asks. Whatever is wrong with them, the
// answer is the same and takes as long. What it was is in the log, without the address and the password.
//
// There is no transaction, and nothing stays locked: a password that ends beside this is refused at the next sign-in. A
// right answer clears no count of wrong ones, or a program that signs in every minute would undo the count of somebody
// who guesses.
func (s *Service) Check(ctx context.Context, address, password string) (Found, error) {
	ways := identity.ProjectOf(ctx).Ways
	if !ways.AppPasswords {
		return Found{}, turnedOff()
	}
	if address == "" || password == "" || len(password) > mostTyped {
		return Found{}, identity.Refuse(connect.CodeInvalidArgument, refusal.AppPasswordCheckNotFilledIn,
			"Send an address and a password of at most 1024 bytes.")
	}
	resource, err := s.d.Resources.Of(ctx, identity.CallerOf(ctx).Credential)
	if err != nil {
		return Found{}, fmt.Errorf("reading which service asks about a password: %w", err)
	}
	n, err := s.d.Names.Typed(ctx, identity.KindEmail, address)
	if refused := (*identity.Refusal)(nil); errors.As(err, &refused) {
		s.logRefused(ctx, refusal.MailSignInNobody, Found{}, resource)
		return Found{}, nil
	}
	if err != nil {
		return Found{}, fmt.Errorf("reading an address somebody typed: %w", err)
	}

	now := s.now()
	c, h, row, err := s.read(ctx, n, password, now)
	if err != nil {
		return Found{}, err
	}
	v := opens(c, h, row, resource, now)
	if passwordMayServe(ways, c, password) { // Then it is no app password, and there is no row.
		if v, err = s.byPassword(ctx, *c, h, password); err != nil {
			return Found{}, err
		}
	}
	var found Found
	if h != nil {
		found.UserID = h.UserID
	}
	if row != nil {
		found.AppPasswordID = row.ID
	}
	if c != nil {
		found.TenantID = c.TenantID
	}
	if !v.ok {
		return Found{}, s.refused(ctx, v, found, resource)
	}
	if row != nil {
		s.used(ctx, *row)
	}
	return found, nil
}

// read reads the company that controls an address, who has the address, and the app password of theirs that was typed.
// All three are read always and in this order: an address nobody has is asked for a password too, and has none.
func (s *Service) read(ctx context.Context, n identity.Name, password string, nowMs int64) (*identity.Controller, *store.MailHolder, *identity.AppPassword, error) {
	c, err := s.controller(ctx, n.Domain)
	if err != nil {
		return nil, nil, nil, err
	}
	kept, err := s.d.Names.Kept(ctx, n)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading how the project keeps an address: %w", err)
	}
	values := make([]string, 0, len(kept))
	for _, form := range kept {
		values = append(values, form.Value)
	}
	var tenantID, userID string
	if c != nil {
		tenantID = c.TenantID
	}
	h, err := s.d.Passwords.Holder(ctx, values, n.Value, tenantID, nowMs)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading who has an address: %w", err)
	}
	if h != nil {
		userID = h.UserID
	}
	row, err := s.d.Passwords.ByDigest(ctx, userID, digestOf(typed(password)))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading an app password: %w", err)
	}
	return c, h, row, nil
}

// refused logs why a sign-in was refused, and counts it against the account where somebody guessed, which locks it as a
// wrong password at sign-in does.
//
// One that is no guess is counted too, against nobody, so that it takes as long. A caller that hangs up does not stop
// the count.
func (s *Service) refused(ctx context.Context, v verdict, whose Found, resource string) error {
	s.logRefused(ctx, v.reason, whose, resource)
	var guessed string
	if v.guess {
		guessed = whose.UserID
	}
	if err := s.d.Names.Wrong(context.WithoutCancel(ctx), guessed); err != nil {
		return fmt.Errorf("counting a wrong password of a mail program: %w", err)
	}
	return nil
}

// logRefused writes why a sign-in was refused: the reason and ids, and never the address or the password.
func (s *Service) logRefused(ctx context.Context, reason refusal.Reason, whose Found, resource string) {
	refusal.Log(ctx, s.d.Log, refusal.MsgRPC, reason,
		refusal.UserID(whose.UserID), refusal.TenantID(whose.TenantID), zap.String("resource", resource))
}

// verdict is what a check came to. guess says that it counts against the account like a wrong password.
type verdict struct {
	ok     bool
	reason refusal.Reason
	guess  bool
}

// opens says whether an app password signs in as an address, from what was read. The first thing that is wrong is the
// reason.
//
// A lock stops only what may be guessed, and nobody guesses an app password. So the right one opens a locked account
// too, or whoever guesses at the sign-in page would stop the mail on somebody's phone.
//
// One that ended, or is for another service or address, is no guess: it was right once, or is right elsewhere. A locked
// account counts none either, as at sign-in. The company's rule is read at each check, and so is the place: a person who
// was suspended or left has no mail from that moment.
func opens(c *identity.Controller, h *store.MailHolder, row *identity.AppPassword, resource string, nowMs int64) verdict {
	switch {
	case h == nil:
		return verdict{reason: refusal.MailSignInNobody}
	case h.LockedUntilMs > nowMs && !serves(h, row, resource):
		return verdict{reason: refusal.MailSignInLocked}
	case row == nil:
		return verdict{reason: refusal.MailSignInWrong, guess: true}
	case row.EndedAtMs > 0:
		return verdict{reason: refusal.MailSignInEnded}
	case row.Resource != resource:
		return verdict{reason: refusal.MailSignInOtherService}
	case row.IdentifierID != h.IdentifierID:
		return verdict{reason: refusal.MailSignInOtherAddress}
	case !identity.IsActiveStatus(h.Status):
		return verdict{reason: refusal.MailSignInAccountClosed}
	case c != nil && !c.Rule.AppPasswordsAllowed:
		return verdict{reason: refusal.MailSignInTenantForbids}
	case c != nil && h.Place != identity.PlaceActive:
		return verdict{reason: refusal.MailSignInNoPlace}
	default:
		return verdict{ok: true}
	}
}

// serves says whether what was typed is an app password that goes on, for this service and address.
func serves(h *store.MailHolder, row *identity.AppPassword, resource string) bool {
	return row != nil && row.EndedAtMs == 0 && row.Resource == resource && row.IdentifierID == h.IdentifierID
}

// passwordMayServe says whether a password of the account may stand in for an app password at all, before anything
// about the person is known. One that looks like an app password never may: it was mistyped, or has ended.
func passwordMayServe(ways identity.ProjectWays, c *identity.Controller, password string) bool {
	return ways.BasicAuth == tenantPasswordToo && c != nil && !looksMade(password)
}

// byPassword says whether a password of the account signs in as an address its company controls. It never takes one that
// is the person's own, and says of that one what it says of a wrong one, without comparing it.
//
// One hash is compared in every case, so no answer is quicker than another. It is slow on purpose, and so runs in no
// transaction. Another try may lock the account meanwhile, or somebody change the password: the right one is taken only
// where it still is, so that no more tries count than the project allows, however many come at once.
func (s *Service) byPassword(ctx context.Context, c identity.Controller, h *store.MailHolder, password string) (verdict, error) {
	now := s.now()
	v := mayTry(c, h, now)
	if !v.ok {
		passwords.Verify(password, s.dummy())
		return v, nil
	}
	wrong := verdict{reason: refusal.MailSignInWrong, guess: true}
	if !passwords.Verify(password, h.PasswordHash) || len(password) > mostHashed {
		return wrong, nil
	}
	still, err := s.d.Users.PasswordStill(ctx, h.UserID, h.PasswordHash, s.now())
	if err != nil {
		return verdict{}, fmt.Errorf("reading whether a password still serves: %w", err)
	}
	if !still {
		return wrong, nil
	}
	proved := []identity.SessionProof{{Way: identity.WayPassword, ProvedAtMs: now}}
	_, company, _, err := s.d.Reach.Would(ctx, h.UserID, proved, c.TenantID)
	if err != nil {
		return verdict{}, fmt.Errorf("reading what a password opens: %w", err)
	}
	if len(company) > 0 { // The company asks for more. Sign-in tells everybody as much, so the time says nothing new.
		return verdict{reason: refusal.MailSignInTenantForbids}, nil
	}
	return verdict{ok: true}, nil
}

// mayTry says whether the password of whoever has an address is one to compare: it counts as the way of the company that
// controls the address, and they are in it. Whoever sends another is counted, though it was not looked at.
func mayTry(c identity.Controller, h *store.MailHolder, nowMs int64) verdict {
	switch {
	case h == nil:
		return verdict{reason: refusal.MailSignInNobody}
	case h.LockedUntilMs > nowMs:
		return verdict{reason: refusal.MailSignInLocked}
	case !identity.IsActiveStatus(h.Status):
		return verdict{reason: refusal.MailSignInAccountClosed, guess: true}
	case h.Place != identity.PlaceActive:
		return verdict{reason: refusal.MailSignInNoPlace, guess: true}
	case h.PasswordHash == "" || h.ChangeFirst || h.PasswordOf != c.TenantID:
		return verdict{reason: refusal.MailSignInWrong, guess: true}
	default:
		return verdict{ok: true}
	}
}

// used keeps when an app password last worked, about every five minutes. A write that fails is logged and does not keep
// the person from their mail.
func (s *Service) used(ctx context.Context, row identity.AppPassword) {
	now := s.now()
	if now-row.LastUsedAtMs < usedAgainMs {
		return
	}
	if err := s.d.Passwords.Used(ctx, row.ID, now, now-usedAgainMs); err != nil {
		observability.LoggerFor(ctx, s.d.Log).Error("could not keep when an app password was last used",
			zap.String("app_password_id", row.ID), zap.Error(err))
	}
}
