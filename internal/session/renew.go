package session

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// tenantIDMost is the longest id of a company a renewal may name. Ours have 32 characters.
const tenantIDMost = 64

// errJustUsed is a refresh token that another renewal used between the reading of it and the writing.
var errJustUsed = errors.New("another renewal used the refresh token first")

// Renewal is a session that asks for new tokens. TenantID is the company to be in after it, empty for none. PastRule
// asks to come in past that company's rule.
type Renewal struct {
	Token    string
	TenantID string
	PastRule bool
}

// Renewed is what a renewal gives: an access token for the door that was asked for, and the next refresh token.
type Renewed struct {
	identity.Token
	RefreshToken string
	User         *identity.User
}

// How a refresh token that was found stands.
type tokenState int

const (
	tokenGood tokenState = iota
	// tokenOver is one whose session has ended.
	tokenOver
	// tokenReused is one that was used too long ago to come from an app that lost its answer, while its session lives:
	// somebody else holds a copy.
	tokenReused
	// tokenRanOut is one nobody used in time.
	tokenRanOut
)

// Renew trades a refresh token for the next one and an access token, for a company or for none. A refusal for want of
// proof, or because of what the project or the law asks, leaves the token as it is. One because of the account itself, or
// of who may be in the project, ends the session.
//
// A token that was used within the project's replay time is answered like the first time, with a next token of its own:
// an answer that was lost, two tabs and two programs that share a file all look the same from here. Both next tokens go
// on. After that time it is a copy in the wrong hands, and the session ends.
func (s *Service) Renew(ctx context.Context, r Renewal) (Renewed, error) {
	set, err := s.settings(ctx)
	if err != nil {
		return Renewed{}, err
	}
	if r.TenantID, err = wanted(r, set); err != nil {
		return Renewed{}, err
	}
	for range timesDecided {
		renewed, written, err := s.renewOnce(ctx, set, r)
		if err != nil || written {
			return renewed, err
		}
	}
	return Renewed{}, errVisitChanges
}

// renewOnce decides, signs and writes one renewal, and says whether the token and the visit were still as they were read.
// All that can fail comes before the token is used, as one that was used and got no answer ends its session where it is
// sent again too late.
func (s *Service) renewOnce(ctx context.Context, set Settings, r Renewal) (renewed Renewed, written bool, err error) {
	row, err := s.usable(ctx, digestOf(r.Token))
	if err != nil {
		return Renewed{}, false, err
	}
	who := identity.Whom{UserID: row.UserID, TenantID: r.TenantID, SID: row.SID}
	own, err := s.standing(ctx, who)
	if err != nil {
		return Renewed{}, false, err
	}
	user, err := s.d.People.User(ctx, own.Account.ID)
	if err != nil {
		return Renewed{}, false, fmt.Errorf("reading the account of a session: %w", err)
	}
	if user == nil {
		return Renewed{}, false, s.accountGone(ctx, who)
	}
	at, err := s.atDoor(ctx, set, *own, r.TenantID)
	if err != nil {
		return Renewed{}, false, err
	}
	a, err := admit(*at, set, r.PastRule)
	if err != nil {
		return Renewed{}, false, s.refused(ctx, *at, err)
	}
	signed, err := s.signed(ctx, a)
	if err != nil {
		return Renewed{}, false, err
	}
	token, next, err := s.next(ctx, set, *row, own.Session)
	if err != nil {
		return Renewed{}, false, err
	}
	written, err = s.rotate(ctx, a, *row, next)
	if err != nil || !written {
		return Renewed{}, false, err
	}
	observability.LoggerFor(ctx, s.d.Log).Debug("session_renewed",
		refusal.ProjectID(row.ProjectID), refusal.TenantID(r.TenantID), refusal.UserID(row.UserID), refusal.SessionID(row.SID))
	reads := door.Reads(own.Visitor, *user)
	return Renewed{Token: a.token(signed), RefreshToken: token, User: &reads}, true, nil
}

// wanted checks what a renewal asks before anything is read, and returns the company it means. So a slip in the id of a
// company does not cost a renewal.
func wanted(r Renewal, set Settings) (tenantID string, err error) {
	if r.Token == "" {
		return "", identity.Refuse(connect.CodeUnauthenticated, refusal.RefreshTokenMissing, "missing refresh token")
	}
	tenantID = strings.TrimSpace(r.TenantID)
	if len(tenantID) > tenantIDMost || strings.ContainsFunc(tenantID, notOfTenantID) {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.SessionTenantInvalid,
			"tenant_id must be at most 64 ASCII letters, digits, '-' or '_'")
	}
	if tenantID == set.DefaultTenantID { // A token for no company says this one.
		tenantID = ""
	}
	if r.PastRule && tenantID == "" {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.SessionTenantInvalid,
			"name the tenant whose rule you ask to come in past")
	}
	return tenantID, nil
}

// notOfTenantID says whether a character is in no id of a company.
func notOfTenantID(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		return false
	default:
		return true
	}
}

// usable returns the refresh token with a digest, under the session it renews. One that may not be used is refused, and
// what that means for its session is done.
func (s *Service) usable(ctx context.Context, digest string) (*store.RefreshTokenRow, error) {
	row, err := s.d.Renewals.ByHash(ctx, digest)
	if err != nil {
		return nil, fmt.Errorf("reading a refresh token: %w", err)
	}
	if row == nil {
		return nil, identity.Refuse(connect.CodeUnauthenticated, refusal.RefreshTokenInvalid, "invalid refresh token")
	}
	held, err := s.d.Sessions.Get(ctx, row.SID)
	if err != nil {
		return nil, fmt.Errorf("reading the session of a refresh token: %w", err)
	}
	var session store.SessionRow // None: the token is from before sessions were kept, and nothing has ended it.
	if held != nil {
		session = *held
	}
	switch stateOf(*row, session, identity.ProjectOf(ctx).Ways.Times.ReplaySeconds, s.now()) {
	case tokenOver:
		return nil, s.over(ctx, held)
	case tokenReused:
		return nil, s.reused(ctx, *row, held)
	case tokenRanOut:
		return nil, s.ranOut(ctx, *row)
	case tokenGood:
	}
	if held == nil {
		if held, err = s.adopt(ctx, *row); err != nil {
			return nil, err
		}
	}
	row.SID = held.SID
	return row, nil
}

// stateOf says how a refresh token stands. What ended is not ended again, so a used token of an ended session is only
// over, and says nothing about who holds a copy. One that was used is good for replaySeconds more, and where the project
// says none, for no moment more.
func stateOf(row store.RefreshTokenRow, session store.SessionRow, replaySeconds, nowMs int64) tokenState {
	switch {
	case session.RevokedAtMs != 0:
		return tokenOver
	case row.ConsumedAtMs != 0:
		if replaySeconds > 0 && nowMs-row.ConsumedAtMs <= replaySeconds*1000 {
			return tokenGood
		}
		return tokenReused
	case row.ExpiresAtMs <= nowMs:
		return tokenRanOut
	default:
		return tokenGood
	}
}

// ranOut refuses a refresh token that nobody used in time. Its session ends with it, unless another token of the session
// still renews it: a token that was sent twice has two that follow it, and one may lie unused while the other goes on.
func (s *Service) ranOut(ctx context.Context, row store.RefreshTokenRow) error {
	refused := identity.Refuse(connect.CodeUnauthenticated, refusal.RefreshTokenExpired, "the refresh token ran out; sign in again")
	who := identity.Whom{UserID: row.UserID, SID: row.SID}
	live, err := s.d.Renewals.LiveOf(ctx, row.UserID, s.now())
	if err != nil {
		return fmt.Errorf("reading the live sessions of an account: %w", err)
	}
	if slices.ContainsFunc(live, func(l store.LiveSession) bool { return l.SID == row.SID }) {
		return refused.Of(who)
	}
	return s.endedFor(ctx, who, whyExpired, refused)
}

// endedFor ends a session for a reason nobody chose, and returns the refusal that goes with it. The end stands though
// the call is refused.
func (s *Service) endedFor(ctx context.Context, who identity.Whom, why string, refused error) error {
	if err := s.Session(ctx, who.SID, identity.End{Why: why, By: bySystem}); err != nil {
		return err
	}
	who.Why = why
	return about(refused, who)
}

// placed ends a session of which nobody can say what it opens, and refuses it like any other that is over. Else its
// person would be told of a company they are in that they have no place there. Once they proved something in it, that
// says what it opens.
func (s *Service) placed(ctx context.Context, v store.Visiting) error {
	if !door.Unplaced(v.Visitor) {
		return nil
	}
	return s.endedFor(ctx, whomOf(v), whyWayUnknown, s.over(ctx, nil))
}

// accountGone ends a session whose account is not there any more.
func (s *Service) accountGone(ctx context.Context, who identity.Whom) error {
	return s.endedFor(ctx, who, whyAccountClosed, identity.Refuse(connect.CodeNotFound, refusal.RefreshUserNotFound, "user not found"))
}

// standing reads a session at the person's own space and asks whether it may go on at all, wherever it wants to go. who
// is the session, and the company it wants to go to, for what the project and the law ask of a sign-in to it.
func (s *Service) standing(ctx context.Context, who identity.Whom) (*store.Visiting, error) {
	v, err := s.at(ctx, who.SID, "")
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, s.accountGone(ctx, who)
	}
	if v.Session.RevokedAtMs != 0 {
		return nil, s.over(ctx, &v.Session)
	}
	asked := *v // The refusals below name the company, and the session is read at no company's door yet.
	asked.Tenant.ID = who.TenantID
	if refused := mayBe(v.Account); refused != nil {
		if why, ends := spends(v.Account); ends {
			return nil, s.endedFor(ctx, who, why, refused)
		}
		return nil, s.refused(ctx, asked, refused)
	}
	if !door.Proven(v.Visitor) {
		return nil, s.endedFor(ctx, who, whyWaysChanged, s.over(ctx, nil))
	}
	if err := s.placed(ctx, asked); err != nil {
		return nil, err
	}
	if err := s.maySignIn(ctx, asked); err != nil {
		return nil, err
	}
	return v, nil
}

// atDoor is a session at the door a renewal asks for: the person's own space, or a company.
func (s *Service) atDoor(ctx context.Context, set Settings, own store.Visiting, tenantID string) (*store.Visiting, error) {
	if tenantID == "" {
		return &own, nil
	}
	if !set.TenantTokens {
		own.Tenant.ID = tenantID
		return nil, s.refused(ctx, own, identity.Refuse(connect.CodeFailedPrecondition,
			refusal.TenantSelectionNotEnabled, "tenant selection is not enabled"))
	}
	v, err := s.live(ctx, own.Session.SID, tenantID)
	if err != nil && reasonOf(err) == "" {
		own.Tenant.ID = tenantID
		return nil, s.unavailable(ctx, whomOf(own), refusal.TenantSelectionUnavailable, "the tenant could not be checked; try again", err)
	}
	return v, err
}

// next makes the refresh token that follows another. When the session began, and when its person last proved
// themself, go with it unchanged. It says that it was never used, where the token of a sign-in says that the sign-in used
// it: useUp tells the two apart by that.
func (s *Service) next(ctx context.Context, set Settings, row store.RefreshTokenRow, session store.SessionRow) (string, store.RefreshTokenRow, error) {
	startedAtMs := row.SessionStartedAtMs
	if startedAtMs == 0 {
		startedAtMs = session.CreatedAtMs
	}
	token, next, err := s.renewal(ctx, set, row.SID, row.UserID, startedAtMs)
	if err != nil {
		return "", store.RefreshTokenRow{}, fmt.Errorf("making the next refresh token: %w", err)
	}
	next.AuthTimeMs, next.LastUsedAtMs = row.AuthTimeMs, 0
	return token, next, nil
}

// adopt gives a refresh token from before sessions were kept a session, with one proof of which nothing more is known.
// Of two renewals of the same token at once, the second is given the session the first made.
func (s *Service) adopt(ctx context.Context, row store.RefreshTokenRow) (*store.SessionRow, error) {
	var session *store.SessionRow
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		row := row
		session = nil
		may, err := s.d.Sessions.HoldAccount(ctx, row.UserID)
		if err != nil {
			return fmt.Errorf("holding the account of a refresh token: %w", err)
		}
		if !may {
			return notActive().Of(identity.Whom{UserID: row.UserID, SID: row.SID})
		}
		if row.SID == "" {
			if row.SID, err = s.bound(ctx, row.TokenHash); err != nil {
				return err
			}
		}
		session, err = s.began(ctx, row)
		return err
	})
	if err != nil {
		return nil, err
	}
	return session, nil
}

// bound puts a refresh token that names no session under a new one, and returns the sid it has then: the one another
// call gave it, where that was first.
func (s *Service) bound(ctx context.Context, digest string) (string, error) {
	if err := s.d.Renewals.Bind(ctx, digest, identity.NewID()); err != nil {
		return "", fmt.Errorf("putting a refresh token under a session: %w", err)
	}
	row, err := s.d.Renewals.ByHash(ctx, digest)
	if err != nil {
		return "", fmt.Errorf("reading a refresh token again: %w", err)
	}
	if row == nil {
		return "", identity.Refuse(connect.CodeUnauthenticated, refusal.RefreshTokenInvalid, "invalid refresh token")
	}
	return row.SID, nil
}

// began writes the session of a refresh token that is from before there was one, as it was when it began, or returns
// the one another call wrote meanwhile.
func (s *Service) began(ctx context.Context, row store.RefreshTokenRow) (*store.SessionRow, error) {
	held, err := s.d.Sessions.Get(ctx, row.SID)
	if err != nil {
		return nil, fmt.Errorf("reading the session of a refresh token: %w", err)
	}
	if held != nil {
		return held, nil
	}
	beganAtMs := row.SessionStartedAtMs
	if beganAtMs == 0 {
		beganAtMs = row.CreatedAtMs
	}
	session := store.SessionRow{
		ID: identity.NewID(), ProjectID: row.ProjectID, SID: row.SID, UserID: row.UserID, CreatedAtMs: beganAtMs,
	}
	proof := identity.SessionProof{
		ProjectID: row.ProjectID, SID: row.SID, AttemptID: row.SID, Way: identity.WayEarlier, ProvedAtMs: beganAtMs,
	}
	insertErr := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if err := s.d.Sessions.Insert(ctx, session); err != nil {
			return err
		}
		return s.d.Proofs.Insert(ctx, []identity.SessionProof{proof})
	})
	if insertErr == nil {
		return &session, nil
	}
	// A sid is one session's alone, so the second of two waited here for the first and was then refused its row.
	held, err = s.d.Sessions.Get(ctx, row.SID)
	if err != nil || held == nil {
		return nil, fmt.Errorf("writing the session of an older refresh token: %w", insertErr)
	}
	return held, nil
}

// reused ends the session of a refresh token that came again after its replay time: one of two holds a copy, and nobody
// can tell which. The other sessions of the account were opened by somebody who proved it, and go on.
func (s *Service) reused(ctx context.Context, row store.RefreshTokenRow, held *store.SessionRow) error {
	end := identity.End{Why: whyRenewalReused, By: "the refresh token " + row.ID}
	if row.SID != "" && held == nil {
		// The session was never written. It is now, to end: else the token that came after this one would go on.
		if _, err := s.adopt(ctx, row); err != nil {
			return err
		}
	}
	var err error
	if row.SID == "" {
		// Nothing says which session this token was for, so all of the account's end.
		_, err = s.Sessions(ctx, row.ProjectID, row.UserID, end)
	} else {
		err = s.Session(ctx, row.SID, end)
	}
	if err != nil {
		return err
	}
	return identity.Refuse(connect.CodeUnauthenticated, refusal.RefreshTokenReplay, "the refresh token was used before; sign in again").
		Of(identity.Whom{UserID: row.UserID, SID: row.SID, Why: end.Why})
}

// rotate writes a renewal that was decided and signed, in one transaction, and says whether what it was decided on
// still held. Where it did not, nothing is used and nothing is written, and the renewal is decided again: of two with one
// token at the same moment, the second then finds a token that was just used.
//
// The account's row is shared and not locked for writing, so renewals of one account on two devices do not wait for
// each other.
func (s *Service) rotate(ctx context.Context, a admission, row, next store.RefreshTokenRow) (bool, error) {
	written := false
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		written = false
		same, err := s.write(ctx, a)
		if err != nil || !same {
			return err
		}
		if row.ConsumedAtMs == 0 {
			if err := s.useUp(ctx, row); err != nil {
				return err
			}
		}
		if err := s.d.Renewals.Insert(ctx, next); err != nil {
			return fmt.Errorf("writing the next refresh token: %w", err)
		}
		written = true
		return nil
	})
	if errors.Is(err, errJustUsed) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return written, nil
}

// useUp uses a refresh token for the first time.
//
// A sign-in whose answer was asked for twice has given two tokens. The one that is used first is the one that arrived,
// and the other ends here, so whoever caught it on its way holds nothing. Tokens that renewals gave stay.
func (s *Service) useUp(ctx context.Context, row store.RefreshTokenRow) error {
	first, err := s.d.Renewals.Consume(ctx, row.TokenHash, s.now())
	if err != nil {
		return fmt.Errorf("using a refresh token up: %w", err)
	}
	if !first {
		return errJustUsed
	}
	if row.LastUsedAtMs == 0 {
		return nil
	}
	if err := s.d.Renewals.DropOthers(ctx, row.SID, row.TokenHash); err != nil {
		return fmt.Errorf("ending the other refresh tokens of a session: %w", err)
	}
	return nil
}

// digestOf is what is kept of a refresh token.
func digestOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
