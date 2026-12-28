package proof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// kept is what the challenge column holds of a proof: before it is answered, what the answer must match; after it, what
// it proved and what came of it, so that a further call needs no second answer.
type kept struct {
	InvitationID string `json:"invitation_id,omitempty"`
	// ReturnTo is the address the proof was begun to come back to, and Domain the one of the name it was begun for, where
	// a company may have its say on that. FinishProof asks by them whether the proof would still be begun.
	ReturnTo string          `json:"return_to,omitempty"`
	Domain   string          `json:"domain,omitempty"`
	Asked    json.RawMessage `json:"asked,omitempty"`
	Proven   *keptProof      `json:"proven,omitempty"`
	// Hosted is what a provider answered to a sign-in through this server's own pages, sealed, until the app redeems it.
	// store.ProofAttempts.KeepArrival puts it there. It stays once the proof is proved, so that a code which is redeemed
	// a second time is still known.
	Hosted json.RawMessage `json:"hosted,omitempty"`
	// AnswerSHA256 is the digest of the attempt's id and its answer. It is never kept for a password: whoever read the
	// table could try passwords against it.
	AnswerSHA256 []byte `json:"answer_sha256,omitempty"`
	// ServesCall says that a proof made for a sign-in or a session may serve one call instead: the person was asked
	// whether they have an account, or was told that another account holds the name.
	ServesCall bool `json:"serves_call,omitempty"`
}

// keptProof is identity.Proven without what cannot be kept.
type keptProof struct {
	Names               []identity.Name   `json:"names,omitempty"`
	CredentialID        string            `json:"credential_id,omitempty"`
	Profile             *identity.Profile `json:"profile,omitempty"`
	ProviderRunsAccount bool              `json:"provider_runs_account,omitempty"`
}

// read opens what a proof's challenge column holds. A field it does not know was written by another version, so the row
// is a fault and never a half-read proof.
func read(a identity.ProofAttempt) (kept, error) {
	in := json.NewDecoder(bytes.NewReader(a.Challenge))
	in.DisallowUnknownFields()
	var k kept
	if err := in.Decode(&k); err != nil {
		return kept{}, fmt.Errorf("reading what is kept beside a proof: %w", err)
	}
	return k, nil
}

// provenOf gives back what a proved attempt proved. Nothing is left to spend: that was done when it was proved.
//
// The attempt's account is what was proved only for a way that proves an account, such as a password. For any other it
// is whose session the proof is for.
func provenOf(a identity.ProofAttempt, k kept) identity.Proven {
	p := identity.Proven{Way: a.Way, Source: a.Source, CodeStep: a.CodeStep, TwoSteps: a.TwoSteps}
	if kindOf(a.Way) == "" {
		p.UserID = a.UserID
	}
	if k.Proven == nil {
		return p
	}
	p.Names = k.Proven.Names
	p.CredentialID = k.Proven.CredentialID
	p.ProviderRunsAccount = k.Proven.ProviderRunsAccount
	if k.Proven.Profile != nil {
		p.Profile = *k.Proven.Profile
	}
	return p
}

// write puts what an answer proved into the attempt, ready to be kept. names are p.Names in the form the project keeps
// them, so no address gets into a table that is not to have it. What the answer had to match is of no more use, and is
// dropped.
//
// Only the answer of a provider says which account there it was, so a proof that was begun without a name gets its
// first. Whoever ends the proofs of a name finds it by that.
func write(a identity.ProofAttempt, k kept, p identity.Proven, names []identity.Name, nowMs, untilMs int64) (identity.ProofAttempt, error) {
	k.Asked = nil
	k.Proven = &keptProof{Names: names, CredentialID: p.CredentialID, ProviderRunsAccount: p.ProviderRunsAccount}
	if p.Profile != (identity.Profile{}) {
		k.Proven.Profile = &p.Profile
	}
	challenge, err := json.Marshal(k)
	if err != nil {
		return identity.ProofAttempt{}, fmt.Errorf("writing what an answer proved: %w", err)
	}
	a.Challenge, a.SecretSHA256 = challenge, nil
	a.ProvedAtMs, a.ExpiresAtMs = nowMs, untilMs
	a.TwoSteps, a.CodeStep = p.TwoSteps, p.CodeStep
	if p.UserID != "" {
		a.UserID = p.UserID
	}
	if a.Value == "" && len(names) > 0 {
		a.Kind, a.Value, a.Source = names[0].Kind, names[0].Value, names[0].Source
	}
	return a, nil
}

// digestOf is the digest an answer is recognised by when it comes a second time, or nil for a password and for an empty
// answer. Each part has its length before it, so no two answers give the same bytes.
func digestOf(attemptID string, answer identity.Answer) []byte {
	if answer.Password != "" {
		return nil
	}
	parts := []string{answer.Code, answer.PasskeyJSON, answer.IDToken, answer.LinkSecret}
	if r := answer.Redirect; r != nil {
		parts = append(parts, r.Code, r.State, r.SAMLResponse, r.AppleUserJSON)
	}
	whole := fmt.Appendf(nil, "%d:%s", len(attemptID), attemptID)
	empty := true
	for _, part := range parts {
		whole = fmt.Appendf(whole, "%d:%s", len(part), part)
		empty = empty && part == ""
	}
	if empty {
		return nil
	}
	digest := sha256.Sum256(whole)
	return digest[:]
}

// BySecret returns the attempt of one way whose secret has this digest and that may still be answered, or nil. Its
// challenge is what the prover asked, as Prover.Check gets it.
func (s *Service) BySecret(ctx context.Context, way string, secretSHA256 []byte) (*identity.ProofAttempt, error) {
	a, err := s.Attempts.BySecret(ctx, identity.ProjectOf(ctx).ID, way, secretSHA256, s.now())
	if err != nil {
		return nil, fmt.Errorf("finding a proof by its secret: %w", err)
	}
	if a == nil {
		return nil, nil //nolint:nilnil // Nil is "no such proof waits", as in the store. The caller refuses it.
	}
	k, err := read(*a)
	if err != nil {
		return nil, err
	}
	a.Challenge = k.Asked
	return a, nil
}
