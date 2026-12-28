package older

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// begin begins a proof for an older call and notes that it was, so that only an older call answers it: an app that
// asked by the newer call holds its id, and nobody finishes it without. A refusal goes back as it is, as some calls say
// nothing of it.
//
// The note is written after the proof and apart from it. A mail goes out while a proof is begun, and nothing may wait
// for that with a row locked. Where the server stops between the two, the answer fits nothing and the person asks for
// another.
func (s *Service) begin(ctx context.Context, call string, st identity.Start) (identity.Asked, error) {
	if st.Language == "" {
		st.Language = identity.CallerOf(ctx).Language
	}
	asked, err := s.Proving.StartProof(ctx, st)
	if err != nil {
		return identity.Asked{}, err
	}
	if err := s.Proofs.Note(ctx, asked.Attempt.ID, call, s.now()); err != nil {
		return identity.Asked{}, fmt.Errorf("noting that an older call began a proof: %w", err)
	}
	return asked, nil
}

// answer finishes the proof an answer without a proof's id belongs to: the newest one that is open, of that way, for
// that name or that account, and begun by an older call. to is set where the caller's call takes the proof over. The id
// comes back with the result, for a call that uses the proof up.
//
// A wrong code for a name nobody asked for tells the same as one for a name somebody did.
func (s *Service) answer(ctx context.Context, which Which, to *Adopted, ans identity.Answer) (proofID string, f Finished, err error) {
	nowMs := s.now()
	a, err := s.Proofs.Latest(ctx, which, nowMs)
	if err != nil {
		return "", Finished{}, fmt.Errorf("finding the proof of an answer: %w", err)
	}
	if a == nil {
		return "", Finished{}, noProof()
	}
	if to != nil {
		taken, err := s.Proofs.Adopt(ctx, a.ID, *to, nowMs)
		if err != nil {
			return "", Finished{}, fmt.Errorf("taking over the proof of an answer: %w", err)
		}
		if !taken {
			return "", Finished{}, noProof()
		}
	}
	f, err = s.Proving.FinishProof(ctx, Finish{ProofID: a.ID, Answer: ans})
	return a.ID, f, err
}

// noProof is the refusal of an answer that belongs to no open proof. Each call says it in its own words.
func noProof() error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.ProofNotFound, "That did not work. Check it, or start again.")
}

// PasswordLogin signs in with an address or a username, and a password.
func (s *Service) PasswordLogin(ctx context.Context, name, password, assurance string) (Signed, error) {
	const call = "PasswordLogin"
	if strings.TrimSpace(name) == "" {
		return Signed{}, unfit("email or username is required")
	}
	if password == "" {
		return Signed{}, unfit("password is required")
	}
	if err := s.Today.Assured(ctx, "password_login", assurance); err != nil {
		return Signed{}, err
	}
	f, err := s.Proving.FinishProof(ctx, Finish{
		Start: &identity.Start{
			Use: identity.ProofSignIn, Way: identity.WayPassword, Address: name, Language: identity.CallerOf(ctx).Language,
		},
		Answer: identity.Answer{Password: password},
	})
	if refusedFor(err, refusal.IdentifierInvalid, refusal.UsernameInvalid) {
		// A name that nobody can have is a name that nobody has.
		err = noProof()
	}
	f.Typed = name
	return s.signed(ctx, call, f, err)
}

// SendCode mails a code to sign in with. It answers the same whoever has the address.
//
// The older call never said that an address is none, that a code went out a moment ago, that mail does not reach
// somebody, or that the project keeps an address out, so nothing is said of these here either. That a company has its own
// sign-in is said: it is about the domain and not about a person, and an app that did not hear it would wait for a code
// that never comes.
func (s *Service) SendCode(ctx context.Context, address, assurance string) error {
	const call = "RequestEmailLoginCode"
	if err := s.Today.Assured(ctx, "email_login_code", assurance); err != nil {
		return err
	}
	_, err := s.begin(ctx, call, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: address})
	var no *identity.Refusal
	if errors.As(err, &no) && neverSaid[no.Reason] {
		observability.LoggerFor(ctx, s.Log).Info("older_code_not_sent", zap.String("reason", string(no.Reason)))
		return nil
	}
	return inOldWords(call, err)
}

// neverSaid is why no code to sign in with went out where the older call answered as if one had.
var neverSaid = map[refusal.Reason]bool{
	refusal.IdentifierInvalid:       true,
	refusal.ProofRequestInvalid:     true,
	refusal.ProofAskedTooSoon:       true,
	refusal.ProofTooManyGuesses:     true,
	refusal.ProofAddressUnreachable: true,
	refusal.ProofAddressNotOwn:      true,
}

// Code signs in with a mailed code, and makes an account for an address nobody has, where the project lets people.
func (s *Service) Code(ctx context.Context, address, code string) (Signed, error) {
	const call = "VerifyEmailLoginCode"
	if address == "" || code == "" {
		return Signed{}, inOldWords(call, noProof())
	}
	n, err := s.Names.Typed(ctx, identity.KindEmail, address)
	if refusedFor(err, refusal.IdentifierInvalid) {
		err = noProof()
	}
	if err != nil {
		return Signed{}, inOldWords(call, err)
	}
	forms, err := s.Names.Kept(ctx, n)
	if err != nil {
		return Signed{}, fmt.Errorf("finding the forms an address is kept in: %w", err)
	}
	which := Which{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Names: forms}
	_, f, err := s.answer(ctx, which, nil, identity.Answer{Code: code})
	f.Typed = address
	return s.signed(ctx, call, f, err)
}

// BeginPasskey makes what a device needs to sign in with a passkey. Which passkeys an address has is not in it: a device
// finds its own. So an address that is none is left out rather than refused.
func (s *Service) BeginPasskey(ctx context.Context, address string) (optionsJSON, challengeID string, err error) {
	const call = "BeginPasskeyLogin"
	if address != "" {
		_, err := s.Names.Typed(ctx, identity.KindEmail, address)
		switch {
		case refusedFor(err, refusal.IdentifierInvalid):
			address = ""
		case err != nil:
			return "", "", inOldWords(call, err)
		}
	}
	asked, err := s.begin(ctx, call, identity.Start{Use: identity.ProofSignIn, Way: identity.WayPasskey, Address: address})
	if err != nil {
		return "", "", inOldWords(call, err)
	}
	return asked.PasskeyOptionsJSON, asked.Attempt.ID, nil
}

// Passkey signs in with a passkey's answer.
func (s *Service) Passkey(ctx context.Context, challengeID, credentialJSON string) (Signed, error) {
	const call = "CompletePasskeyLogin"
	if challengeID == "" || credentialJSON == "" {
		return Signed{}, unfit("challenge_id and credential_json are required")
	}
	a, err := s.Proofs.Open(ctx, challengeID, s.now())
	if err != nil {
		return Signed{}, fmt.Errorf("finding the challenge of a passkey: %w", err)
	}
	if a == nil || a.Way != identity.WayPasskey {
		return Signed{}, inOldWords(call, noProof())
	}
	f, err := s.Proving.FinishProof(ctx, Finish{ProofID: a.ID, Answer: identity.Answer{PasskeyJSON: credentialJSON}})
	return s.signed(ctx, call, f, err)
}
