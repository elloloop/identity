package apps

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// renewalPrefix marks a renewal token, so that one found in a log is known for what it is.
const renewalPrefix = "oidcr_"

const (
	// renewalIDLen is how long the id of an app session is, in hex.
	renewalIDLen = 32
	// renewalSecretLen is how long the secret after it is: two of rand.Text, which gives 26 characters of base32.
	renewalSecretLen = 52
)

// errCopy rolls back a renewal whose token two hold a copy of. The caller of renewWith never sees it.
var errCopy = errors.New("apps: a renewal token came again")

// renewWith is Renew, and keeps the digest of a new access token with the token that comes next, where one is given. The
// access token given out with the one shown stops in the same transaction.
func (s *Service) renewWith(ctx context.Context, clientID, token string, access []byte, accessEndsAtMs int64) (identity.AppSession, string, error) {
	id, ours := readRenewal(token)
	if !ours {
		return identity.AppSession{}, "", renewalRefused(refusal.AppSessionEnded)
	}
	r := renewal{
		ID: id, ClientID: clientID, Shown: token, Next: newRenewal(id),
		Access: access, AccessEndsAtMs: accessEndsAtMs, NowMs: s.now(),
	}
	renewed, err := s.replaceRenewal(ctx, r)
	if errors.Is(err, errCopy) {
		return identity.AppSession{}, "", s.endCopied(ctx, r)
	}
	if err != nil {
		return identity.AppSession{}, "", err
	}
	if renewed == nil {
		return identity.AppSession{}, "", renewalRefused(refusal.AppSessionEnded)
	}
	if err := s.d.Apps.Saw(ctx, clientID, store.SeenRenewing, r.NowMs); err != nil {
		// The token shown is used up by now, so the app gets the next one all the same.
		observability.LoggerFor(ctx, s.d.Log).Error("writing that an app renews failed",
			refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.String("client_id", clientID), zap.Error(err))
	}
	return *renewed, r.Next, nil
}

// renewal is one renewal: the app session it is of, the token shown and the one that comes next, and the digest and
// the end of a new access token. Without one the digest is nil.
type renewal struct {
	ID             string
	ClientID       string
	Shown          string
	Next           string
	Access         []byte
	AccessEndsAtMs int64
	NowMs          int64
}

// replaceRenewal trades the token shown for the next one, and returns the app session as it is then. Nil is a session
// that ends here, as what it hung on is over: that is written, and so it is no error.
//
// One that was traded longer ago than the replay time is traded once more where its answer was lost, and is a copy where
// it was not.
//
// A token of ours that nobody gave out is refused and ends nothing. The id in it is no secret, so whoever knows it could
// put somebody out otherwise.
func (s *Service) replaceRenewal(ctx context.Context, r renewal) (*identity.AppSession, error) {
	var renewed *identity.AppSession
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		renewed = nil
		row, err := s.d.Openings.Get(ctx, r.ID, r.ClientID)
		if err != nil {
			return fmt.Errorf("reading an app session: %w", err)
		}
		if row == nil || row.EndedAtMs != 0 || row.ExpiresAtMs <= r.NowMs {
			return renewalRefused(refusal.AppSessionEnded)
		}

		err = s.d.Sessions.Used(ctx, row.SID, row.TenantID)
		var over *identity.Refusal
		if errors.As(err, &over) {
			_, err := s.shut(ctx, store.AppSessionsOf{ClientID: r.ClientID, SID: row.SID}, EndedVisits)
			return err
		}
		if err != nil {
			return fmt.Errorf("writing that a session was used by an app: %w", err)
		}

		live, err := s.d.Openings.Renewed(ctx, r.ID, r.ClientID, r.NowMs)
		if err != nil {
			return fmt.Errorf("writing that an app session was renewed: %w", err)
		}
		if !live {
			return renewalRefused(refusal.AppSessionEnded)
		}
		shown, err := s.d.Openings.Renewal(ctx, r.ID, renewalDigest(r.Shown))
		if err != nil {
			return fmt.Errorf("reading the renewal token of an app: %w", err)
		}
		if shown == nil {
			return renewalRefused(refusal.AppSessionEnded)
		}
		if !trading(*shown, identity.ProjectOf(ctx).Ways.Times.ReplaySeconds, r.NowMs) {
			if err := s.takeBack(ctx, row.AppSession, *shown, r.NowMs); err != nil {
				return err
			}
		}
		if err := s.d.Openings.UseRenewal(ctx, shown.SHA256, r.NowMs); err != nil {
			return fmt.Errorf("using up the renewal token of an app: %w", err)
		}
		if err := s.keepRenewal(ctx, r); err != nil {
			return err
		}
		row.RenewedAtMs = r.NowMs
		renewed = &row.AppSession
		return nil
	})
	if err != nil {
		return nil, err
	}
	return renewed, nil
}

// takeBack retires what was given out for a renewal token whose answer was lost: nothing of it was ever used. Where one
// was, or the token was itself taken back, two hold a copy, and it returns errCopy. So it does where its answer was lost
// identity.MostLostAnswers times before, and where the project gives no replay time, as no token is taken a second time
// there. Renewed holds the app session by now, so of two that come with the same token late, the second takes back what
// the first got.
func (s *Service) takeBack(ctx context.Context, session identity.AppSession, shown store.AppRenewal, nowMs int64) error {
	if shown.RetiredAtMs != nil || identity.ProjectOf(ctx).Ways.Times.ReplaySeconds == 0 {
		return errCopy
	}
	lost, err := s.d.Openings.AnswerLost(ctx, shown)
	if err != nil {
		return fmt.Errorf("reading what was given out for the renewal token of an app: %w", err)
	}
	if !lost {
		return errCopy
	}
	retired, err := s.d.Openings.RetireRenewals(ctx, shown, nowMs)
	if err != nil {
		return fmt.Errorf("taking back what was given out for the renewal token of an app: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("app_lost_answer_accepted",
			refusal.ProjectID(session.ProjectID), refusal.TenantID(session.TenantID), refusal.UserID(session.UserID),
			zap.String("client_id", session.ClientID), zap.String("app_session_id", session.ID),
			zap.Int64("seconds_since_use", (nowMs-shown.UsedAtMs)/1000),
			zap.Int("retired", retired.Now), zap.Int("retired_before", retired.Before))
	})
	return nil
}

// keepRenewal keeps what comes next of a renewal: the digest of the next token, of the one it was given out for, and of
// the access token given out with it. The first token of an app session was given out for none.
func (s *Service) keepRenewal(ctx context.Context, r renewal) error {
	issuedFor := []byte{}
	if r.Shown != "" {
		issuedFor = renewalDigest(r.Shown)
	}
	err := s.d.Openings.AddRenewal(ctx, store.AppRenewal{
		SHA256: renewalDigest(r.Next), ProjectID: identity.ProjectOf(ctx).ID, AppSessionID: r.ID, MadeAtMs: r.NowMs,
		AccessSHA256: r.Access, AccessExpiresAtMs: r.AccessEndsAtMs, IssuedFor: issuedFor,
	})
	if err != nil {
		return fmt.Errorf("keeping the renewal token of an app: %w", err)
	}
	return nil
}

// trading says whether a renewal token is good for one more trade, whatever became of what it gave: it was never traded,
// or first no longer ago than replaySeconds. With none of those it is good once.
func trading(shown store.AppRenewal, replaySeconds, nowMs int64) bool {
	return shown.UsedAtMs == 0 || replaySeconds > 0 && nowMs-shown.UsedAtMs <= replaySeconds*1000
}

// endCopied ends the app session of a renewal token that came again, and returns what the app is refused with. One that
// ended by itself in between is refused as that, as nobody can say then whether its token was used before.
func (s *Service) endCopied(ctx context.Context, r renewal) error {
	reason := refusal.AppSessionEnded
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		reason = refusal.AppSessionEnded
		row, err := s.d.Openings.Get(ctx, r.ID, r.ClientID)
		if err != nil {
			return fmt.Errorf("reading an app session: %w", err)
		}
		if row == nil {
			return nil
		}
		ended, err := s.endOne(ctx, row.AppSession, EndedRenewalReused)
		if err != nil || !ended {
			return err
		}
		reason = refusal.AppRenewalReused
		store.After(ctx, func(ctx context.Context) {
			refusal.Log(ctx, observability.LoggerFor(ctx, s.d.Log), refusal.MsgRPC, refusal.AppRenewalReused,
				refusal.ProjectID(row.ProjectID), refusal.TenantID(row.TenantID), refusal.UserID(row.UserID),
				zap.String("client_id", row.ClientID), zap.String("app_session_id", row.ID))
		})
		return nil
	})
	if err != nil {
		return err
	}
	return renewalRefused(reason)
}

// renewalRefused is the one answer to a renewal that gets nothing. The reason goes to the log, and the words do not
// tell a token that was stolen from one that is old.
func renewalRefused(reason refusal.Reason) *identity.Refusal {
	return identity.Refuse(connect.CodeUnauthenticated, reason, "this session has ended")
}

// newRenewal makes a renewal token of an app session. The id in it finds the row and the rest is the secret. Only the
// SHA-256 of the whole is kept.
func newRenewal(appSessionID string) string {
	return renewalPrefix + appSessionID + "." + rand.Text() + rand.Text()
}

// renewalDigest is what is kept of a renewal token: its SHA-256, as the bytes its column holds.
func renewalDigest(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// readRenewal returns the app session a renewal token is of, or false for anything that is not one by its shape.
func readRenewal(token string) (string, bool) {
	if len(token) != len(renewalPrefix)+renewalIDLen+len(".")+renewalSecretLen {
		return "", false
	}
	rest, ours := strings.CutPrefix(token, renewalPrefix)
	id, secret, dotted := strings.Cut(rest, ".")
	if !ours || !dotted || len(id) != renewalIDLen {
		return "", false
	}
	// Trimming all the letters of an alphabet leaves nothing of a word that is made of them alone.
	if strings.Trim(id, "0123456789abcdef") != "" || strings.Trim(secret, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
		return "", false
	}
	return id, true
}

// renews says whether an app learns that somebody left by renewing. An app that is told, or that asks, needs no token
// that lasts.
func renews(a identity.App) bool {
	return a.Kind == KindOIDC && a.SignOutURL == ""
}
