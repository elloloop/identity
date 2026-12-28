package ways

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Ceremonies are the questions to a passkey that are not a proof of their own: making a new one, and approving one
// action with one that may. Their challenges are kept in rows of their own.
//
// Each has two halves. Begin writes the challenge and returns what the browser is asked. Check verifies the answer
// outside a transaction and returns what it proved, and its Proven.Spend, run in the transaction of the change,
// deletes the challenge first. Of two requests with one answer, one deletes the row and the other finds none, so an
// answer is good for one change however close together they come.
type Ceremonies struct{ s *Service }

// Ceremonies returns them.
func (s *Service) Ceremonies() Ceremonies { return Ceremonies{s} }

// NewKey is a passkey that is about to be made. UserID is the account it will be of, which need not be there yet.
// Address binds the question to an address in the form it is kept in, and is empty for an account that exists. Label
// and Shown are what the device lists the passkey under: the address or username, and the person's name.
type NewKey struct {
	UserID  string
	Address string
	Label   string
	Shown   string
	// Device is the name the person gave it, and Approves says that it may approve actions, as one made in a session
	// that was proved well enough may. Both are read when the answer comes.
	Device   string
	Approves bool
}

// BeginNew asks for the first passkey of an account that is still to be made, under the id of the proof its address is
// proved by. userID is the id the account will get: a passkey carries the account's id for ever, so it is fixed now.
// It reads nothing about the address, so it answers the same for one that has an account.
func (c Ceremonies) BeginNew(ctx context.Context, id, userID string, n identity.Name) (optionsJSON string, err error) {
	return c.s.begin(ctx, id, NewKey{UserID: userID, Address: n.Value, Label: n.Address, Shown: n.Address})
}

// CheckNew checks the first passkey of a new account. Proven.UserID is the id it was made for, and Proven.Spend keeps
// it, once the account is there. A wrong code of the address is to be found out before: the challenge stays good
// until Spend, so a person who mistyped the code does not have to touch their device again.
func (c Ceremonies) CheckNew(ctx context.Context, id, credentialJSON string, n identity.Name, device string) (identity.Proven, error) {
	return c.s.made(ctx, id, credentialJSON, NewKey{Address: n.Value, Device: device})
}

// BeginAdd asks an account that exists for one more passkey. It returns the id its answer comes with. Whether the
// account may get a passkey now is for the caller to ask before.
func (c Ceremonies) BeginAdd(ctx context.Context, k NewKey) (optionsJSON, challengeID string, err error) {
	challengeID = identity.NewID()
	if optionsJSON, err = c.s.begin(ctx, challengeID, k); err != nil {
		return "", "", err
	}
	return optionsJSON, challengeID, nil
}

// CheckAdd checks the answer. Proven.Spend keeps the passkey. A challenge made for another account is not found.
func (c Ceremonies) CheckAdd(ctx context.Context, challengeID, credentialJSON string, k NewKey) (identity.Proven, error) {
	return c.s.made(ctx, challengeID, credentialJSON, k)
}

// BeginBound asks a person for a passkey that may approve things, for the one action binding names.
func (c Ceremonies) BeginBound(ctx context.Context, userID, binding string) (optionsJSON, challengeID string, err error) {
	if binding == approving {
		return "", "", identity.Refuse(connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "This action cannot be approved.")
	}
	have, err := c.s.passkeysOf(ctx, userID)
	if err != nil {
		return "", "", err
	}
	var theirs []string
	for _, rec := range have {
		if rec.ReauthenticationEligible {
			theirs = append(theirs, rec.CredentialID)
		}
	}
	if len(theirs) == 0 {
		return "", "", noPasskey()
	}
	return c.s.ask(ctx, userID, theirs, binding, "")
}

// CheckBound checks the answer against the same person and the same action.
func (c Ceremonies) CheckBound(ctx context.Context, challengeID, credentialJSON, userID, binding string) (identity.Proven, error) {
	return c.s.approved(ctx, challengeID, credentialJSON, userID, binding, "")
}

// approving is the action a passkey answers for when it shows that it can approve. No product can bind a question of
// its own to it: BeginBound refuses the word.
const approving = "identity.passkey.verify_eligibility"

// longestCredentialID is the most bytes of a passkey's id that are looked at. No device makes one that long.
const longestCredentialID = 4096

// BeginNamed asks for one passkey by its id, to show that it is at hand and checks who holds it. It is how a passkey
// comes to be allowed to approve things. One of somebody else is as little there as one that never was.
func (c Ceremonies) BeginNamed(ctx context.Context, userID, credentialID string) (optionsJSON, challengeID string, err error) {
	if len(credentialID) > longestCredentialID {
		return "", "", passkeyNotFound()
	}
	have, err := c.s.passkeysOf(ctx, userID)
	if err != nil {
		return "", "", err
	}
	if !slices.Contains(passkeyIDs(have), credentialID) {
		return "", "", passkeyNotFound()
	}
	return c.s.ask(ctx, userID, []string{credentialID}, approving, credentialID)
}

// CheckNamed checks that it was this passkey that answered.
func (c Ceremonies) CheckNamed(ctx context.Context, challengeID, credentialJSON, userID, credentialID string) (identity.Proven, error) {
	return c.s.approved(ctx, challengeID, credentialJSON, userID, approving, credentialID)
}

func passkeyNotFound() error {
	return identity.Refuse(connect.CodeNotFound, refusal.PasskeyNotFound, "There is no such passkey.")
}

// begin writes the challenge for a new passkey and returns what the browser is asked. A device that has a passkey of
// the account already says so, and makes no second.
func (s *Service) begin(ctx context.Context, id string, k NewKey) (optionsJSON string, err error) {
	party, err := s.party(ctx)
	if err != nil {
		return "", err
	}
	have, err := s.passkeysOf(ctx, k.UserID)
	if err != nil {
		return "", err
	}
	optionsJSON, challenge, err := party.BeginRegistration(k.UserID, k.Label, labelled(k), passkeyIDs(have))
	if err != nil {
		return "", fmt.Errorf("asking for a new passkey: %w", err)
	}
	err = s.keepChallenge(ctx, store.PasskeyChallenge{
		ID: id, Challenge: challenge, UserID: k.UserID, Type: store.ChallengeNewKey, Email: k.Address,
	})
	if err != nil {
		return "", err
	}
	return optionsJSON, nil
}

// keepChallenge writes a challenge of the project of the context. It may be answered as long as a proof may.
func (s *Service) keepChallenge(ctx context.Context, ch store.PasskeyChallenge) error {
	project := identity.ProjectOf(ctx)
	ch.ProjectID = project.ID
	ch.CreatedAtMs = s.now()
	ch.ExpiresAtMs = ch.CreatedAtMs + project.Ways.Times.ProofSeconds*1000
	if err := s.Challenges.Insert(ctx, ch); err != nil {
		return fmt.Errorf("keeping a passkey's challenge: %w", err)
	}
	return nil
}

// labelled is the person's name a device shows for a passkey: their own, else the address or username, so that two
// children on one tablet can tell theirs apart.
func labelled(k NewKey) string {
	if k.Shown != "" {
		return k.Shown
	}
	return k.Label
}

// made checks the answer that brings a new passkey. The challenge has to be one for this account, or for this address
// where the account is still to be made, and every way in which it does not hold is one refusal.
func (s *Service) made(ctx context.Context, id, credentialJSON string, k NewKey) (identity.Proven, error) {
	ch, err := s.liveChallenge(ctx, id)
	if err != nil {
		return identity.Proven{}, err
	}
	switch {
	case ch == nil:
		return identity.Proven{}, s.passkeyWrong(ctx, zapcore.InfoLevel, "the challenge is not there")
	case k.UserID == "" && k.Address == "":
		// It would fit the challenge of any account.
		return identity.Proven{}, s.passkeyWrong(ctx, zapcore.WarnLevel, "neither an account nor an address was named")
	case ch.Type != store.ChallengeNewKey, ch.Email != k.Address, k.UserID != "" && ch.UserID != k.UserID:
		return identity.Proven{}, s.passkeyWrong(ctx, zapcore.InfoLevel, "the challenge is for something else")
	}
	party, err := s.party(ctx)
	if err != nil {
		return identity.Proven{}, err
	}
	got, err := party.CompleteRegistration(credentialJSON, ch.Challenge)
	if err != nil {
		return identity.Proven{}, s.passkeyWrong(ctx, zapcore.InfoLevel, "the answer does not hold", zap.Error(err))
	}
	return identity.Proven{
		Way: identity.WayPasskey, UserID: ch.UserID, CredentialID: got.CredentialID,
		Spend: func(ctx context.Context) error {
			if err := s.spent(ctx, *ch); err != nil {
				return err
			}
			now := s.now()
			added, err := s.Credentials.AddPasskey(ctx, identity.PasskeyCredRecord{
				NodeID:                   identity.NewID(),
				CredentialID:             got.CredentialID,
				UserID:                   ch.UserID,
				PublicKey:                got.PublicKey,
				ReauthenticationEligible: k.Approves,
				SignCount:                int64(got.SignCount),
				DeviceName:               deviceName(k.Device),
				AAGUID:                   got.AAGUID,
				Transports:               got.Transports,
				BackupEligible:           got.BackupEligible,
				BackupState:              got.BackupState,
				CreatedAt:                now,
				LastUsedAt:               now,
			})
			if err != nil {
				return fmt.Errorf("keeping a new passkey: %w", err)
			}
			if !added {
				return identity.Refuse(connect.CodeAlreadyExists, refusal.PasskeyExists, "This passkey was added before.")
			}
			return nil
		},
	}, nil
}

// longestDeviceName is how many characters of a device's name are kept.
const longestDeviceName = 64

// deviceName is what is kept of the name a person gave their device: without control characters, and not longer than a
// list can show.
func deviceName(typed string) string {
	name := []rune(strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, typed)))
	return strings.TrimSpace(string(name[:min(len(name), longestDeviceName)]))
}

// ask writes the challenge for an approval and returns what the browser is asked. The device must check who holds it,
// or it does not answer.
func (s *Service) ask(ctx context.Context, userID string, credentialIDs []string, binding, credentialID string) (optionsJSON, challengeID string, err error) {
	party, err := s.party(ctx)
	if err != nil {
		return "", "", err
	}
	optionsJSON, challenge, err := party.BeginUserVerifiedAuthentication(credentialIDs)
	if err != nil {
		return "", "", fmt.Errorf("asking for an approval by passkey: %w", err)
	}
	challengeID = identity.NewID()
	err = s.keepChallenge(ctx, store.PasskeyChallenge{
		ID: challengeID, Challenge: challenge, UserID: userID, Type: store.ChallengeAnswer, Action: binding, ResourceID: credentialID,
	})
	if err != nil {
		return "", "", err
	}
	return optionsJSON, challengeID, nil
}

// approved checks the answer to a question bound to one action. The question named only the passkeys that may answer
// it, but an answer is read as it comes, so they are held to it once more.
func (s *Service) approved(ctx context.Context, id, credentialJSON, userID, binding, credentialID string) (identity.Proven, error) {
	ch, err := s.liveChallenge(ctx, id)
	if err != nil {
		return identity.Proven{}, err
	}
	if ch == nil {
		return identity.Proven{}, s.passkeyWrong(ctx, zapcore.InfoLevel, "the challenge is not there")
	}
	if ch.Type != store.ChallengeAnswer || ch.UserID != userID || ch.Action != binding || ch.ResourceID != credentialID {
		return identity.Proven{}, s.passkeyWrong(ctx, zapcore.InfoLevel, "the challenge is for something else")
	}
	got, err := s.asserted(ctx, credentialJSON, ch.Challenge, ch.UserID, true)
	if err != nil {
		return identity.Proven{}, err
	}
	switch {
	case credentialID != "" && got.CredentialID != credentialID:
		return identity.Proven{}, s.passkeyWrong(ctx, zapcore.InfoLevel, "another passkey answered than was asked")
	case credentialID == "" && !got.Approves:
		return identity.Proven{}, s.passkeyWrong(ctx, zapcore.InfoLevel, "the passkey may not approve")
	}
	return identity.Proven{
		Way: identity.WayPasskey, UserID: got.UserID, CredentialID: got.CredentialID, TwoSteps: true,
		Spend: func(ctx context.Context) error {
			if err := s.spent(ctx, *ch); err != nil {
				return err
			}
			return got.spend(ctx)
		},
	}, nil
}

// liveChallenge returns a challenge of the project that may still be answered, or nil.
func (s *Service) liveChallenge(ctx context.Context, id string) (*store.PasskeyChallenge, error) {
	ch, err := s.Challenges.Live(ctx, identity.ProjectOf(ctx).ID, id, s.now())
	if err != nil {
		return nil, fmt.Errorf("reading a passkey's challenge: %w", err)
	}
	return ch, nil
}

// spent uses a challenge up, in the transaction of the change it was asked for. It is the first statement of the
// answer, so of two requests the second waits here and then finds nothing.
func (s *Service) spent(ctx context.Context, ch store.PasskeyChallenge) error {
	spent, err := s.Challenges.Spend(ctx, ch, s.now())
	if err != nil {
		return fmt.Errorf("using a passkey's challenge up: %w", err)
	}
	if !spent {
		return s.passkeyWrong(ctx, zapcore.InfoLevel, "the challenge was used or ran out")
	}
	return nil
}

// sweptAtOnce is how many challenges one statement of a sweep deletes.
const sweptAtOnce = 1000

// SweepChallenges deletes the challenges nobody answered in time, for the project of the context, and says how many.
// An answer never depends on it, as a challenge that ran out is not found.
func (s *Service) SweepChallenges(ctx context.Context) (int, error) {
	project, now := identity.ProjectOf(ctx).ID, s.now()
	for swept := 0; ; {
		n, err := s.Challenges.DeleteExpired(ctx, project, now, sweptAtOnce)
		swept += n
		if err != nil {
			return swept, fmt.Errorf("deleting the challenges that ran out: %w", err)
		}
		if n < sweptAtOnce {
			return swept, nil
		}
	}
}
