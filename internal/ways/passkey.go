package ways

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/passkeys"
)

// passkey proves an account by a passkey. One that checked who held it is two steps in one.
type passkey struct{ s *Service }

func (passkey) Way() string { return identity.WayPasskey }

// passkeyChallenge is what an attempt keeps for a passkey's answer. UserID is the account that has to answer, and is
// empty before sign-in, where the answer says whose it is.
type passkeyChallenge struct {
	Challenge string `json:"challenge"`
	UserID    string `json:"user_id,omitempty"`
}

// Ask makes the options an app hands to the browser or the phone. The challenge lives in the proof, so it is used up
// when the proof is, and by nothing else.
//
// Before sign-in they name no passkey, also where an address was typed. Options that listed those of a typed address
// would tell anybody whether it has an account, and which devices its owner has.
func (w passkey) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	party, err := w.s.party(ctx)
	if err != nil {
		return identity.Asked{}, err
	}
	var theirs []string
	if st.UserID != "" {
		have, err := w.s.passkeysOf(ctx, st.UserID)
		if err != nil {
			return identity.Asked{}, err
		}
		if theirs = passkeyIDs(have); len(theirs) == 0 {
			return identity.Asked{}, noPasskey()
		}
	}
	options, challenge, err := party.BeginAuthentication(theirs)
	if err != nil {
		return identity.Asked{}, fmt.Errorf("asking for a passkey: %w", err)
	}
	if a.Challenge, err = keep(passkeyChallenge{Challenge: challenge, UserID: st.UserID}); err != nil {
		return identity.Asked{}, fmt.Errorf("keeping a passkey's challenge: %w", err)
	}
	return identity.Asked{Attempt: a, PasskeyOptionsJSON: options}, nil
}

// Check verifies the answer and moves the passkey's counter when the proof finishes. The attempt is locked by then, so
// of two requests with one answer the second finds the proof finished. A passkey proves an account and no name.
func (w passkey) Check(ctx context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	ch, err := kept[passkeyChallenge](a)
	if err != nil {
		return identity.Proven{}, err
	}
	if ch.Challenge == "" {
		return identity.Proven{}, refuse(refusal.PasskeyWrong)
	}
	got, err := w.s.asserted(ctx, answer.PasskeyJSON, ch.Challenge, ch.UserID, false)
	if err != nil {
		return identity.Proven{}, err
	}
	return identity.Proven{
		Way: identity.WayPasskey, UserID: got.UserID, CredentialID: got.CredentialID, TwoSteps: got.Verified, Spend: got.spend,
	}, nil
}

// assertion is a passkey's answer that holds. Verified says that the device checked who held it, and Approves that the
// passkey may approve actions.
type assertion struct {
	UserID       string
	CredentialID string
	Verified     bool
	Approves     bool
	spend        func(ctx context.Context) error
}

// asserted verifies a passkey's answer to a challenge. Every way in which it does not hold is one refusal, so nobody
// learns which passkeys are known here. of is the account that has to answer, or empty for any. verified asks that the
// device checked who held it.
func (s *Service) asserted(ctx context.Context, answerJSON, challenge, of string, verified bool) (assertion, error) {
	credentialID, err := credentialOf(answerJSON)
	if err != nil {
		return assertion{}, s.passkeyWrong(ctx, zapcore.InfoLevel, "the answer cannot be read")
	}
	rec, err := s.Credentials.Passkey(ctx, credentialID)
	switch {
	case err != nil:
		return assertion{}, fmt.Errorf("reading a passkey: %w", err)
	case rec == nil:
		return assertion{}, s.passkeyWrong(ctx, zapcore.InfoLevel, "the passkey is not known")
	case !readable(rec):
		return assertion{}, s.passkeyWrong(ctx, zapcore.WarnLevel, "the passkey is not kept as one that can answer", passkeyRow(rec))
	case of != "" && rec.UserID != of:
		return assertion{}, s.passkeyWrong(ctx, zapcore.InfoLevel, "the passkey is of another account", passkeyRow(rec))
	}
	party, err := s.party(ctx)
	if err != nil {
		return assertion{}, err
	}
	// The backup flags go with the key: the library refuses a passkey that a phone keeps in its backup without them.
	got, err := party.Assert(answerJSON, challenge, passkeys.Kept{
		CredentialID:   rec.CredentialID,
		PublicKey:      rec.PublicKey,
		UserID:         rec.UserID,
		SignCount:      uint32(rec.SignCount), // #nosec G115 -- readable checked its bounds.
		BackupEligible: rec.BackupEligible,
		BackupState:    rec.BackupState,
	}, verified)
	if err != nil {
		level := zapcore.InfoLevel
		if errors.Is(err, passkeys.ErrCopied) {
			level = zapcore.WarnLevel
		}
		return assertion{}, s.passkeyWrong(ctx, level, "the answer does not hold", passkeyRow(rec), zap.Error(err))
	}
	return assertion{
		UserID:       rec.UserID,
		CredentialID: rec.CredentialID,
		Verified:     got.Verified,
		Approves:     rec.ReauthenticationEligible,
		// A counter that was not written would let a copy in later, so without it nothing is proved.
		spend: func(ctx context.Context) error {
			used, err := s.Credentials.PasskeyUsed(ctx, rec.CredentialID, int64(got.SignCount), got.BackupState)
			if err != nil {
				return fmt.Errorf("moving a passkey's counter: %w", err)
			}
			if !used {
				return s.passkeyWrong(ctx, zapcore.WarnLevel, "another answer moved the counter first", passkeyRow(rec))
			}
			return nil
		},
	}, nil
}

// credentialOf returns the id of the passkey an answer is from. One that is not in base64url is no id: it may hold what
// the database takes for no text at all.
func credentialOf(answerJSON string) (string, error) {
	id, err := passkeys.ExtractCredentialID(answerJSON)
	if err != nil {
		return "", err
	}
	if _, err := base64.RawURLEncoding.DecodeString(id); err != nil {
		return "", err
	}
	return id, nil
}

// readable says whether a kept passkey can be checked at all: its counter fits what a device can say.
func readable(rec *identity.PasskeyCredRecord) bool {
	return rec.SignCount >= 0 && rec.SignCount <= math.MaxUint32 && rec.PublicKey != "" && rec.UserID != ""
}

// passkeyWrong refuses a passkey's answer, and says why in the log alone. Neither has the answer or the credential.
func (s *Service) passkeyWrong(ctx context.Context, level zapcore.Level, why string, about ...zap.Field) error {
	about = append(about, refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.String("why", why))
	observability.LoggerFor(ctx, s.Log).Log(level, "passkey_wrong", about...)
	return refuse(refusal.PasskeyWrong)
}

// passkeyRow names a passkey in the log, by the id of its row.
func passkeyRow(rec *identity.PasskeyCredRecord) zap.Field {
	return zap.String("passkey_id", rec.NodeID)
}

// noPasskey refuses to ask an account for a passkey that has none to answer with.
func noPasskey() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.WayNotSetUp, "This account has no passkey for this.")
}

// passkeysOf returns the passkeys of an account.
func (s *Service) passkeysOf(ctx context.Context, userID string) ([]identity.PasskeyCredRecord, error) {
	have, err := s.Credentials.PasskeysOf(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the passkeys of an account: %w", err)
	}
	return have, nil
}

// passkeyIDs are the ids the devices gave these passkeys.
func passkeyIDs(have []identity.PasskeyCredRecord) []string {
	ids := make([]string, 0, len(have))
	for _, rec := range have {
		ids = append(ids, rec.CredentialID)
	}
	return ids
}

// party returns the relying party passkeys are made for and checked against in this request. That there is none is no
// guess of anybody's.
func (s *Service) party(ctx context.Context) (*passkeys.WebAuthnService, error) {
	set, host, err := s.Parties.Party(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the settings of passkeys: %w", err)
	}
	p, why := choose(set, host)
	if why == "" {
		party, err := s.parties.of(p)
		if err == nil {
			return party, nil
		}
		why = err.Error()
	}
	// Any caller can ask a project without passkeys all day. A setting that does not hold is for somebody to put right.
	level := zapcore.WarnLevel
	if withoutPasskeys(set) {
		level = zapcore.DebugLevel
	}
	observability.LoggerFor(ctx, s.Log).Log(level, "passkeys_unavailable",
		refusal.ProjectID(identity.ProjectOf(ctx).ID),
		zap.String("why", why),
		zap.String("host", host[:min(len(host), origin.MaxDNSNameLen)])) // It is as the caller wrote it.
	return nil, identity.Refuse(connect.CodeUnavailable, refusal.PasskeysUnavailable, "Passkeys cannot be used here.")
}
