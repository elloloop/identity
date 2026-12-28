package account

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// dayMs is one day, as the settings count some times in days.
const dayMs = int64(24 * 60 * 60 * 1000)

// visitor reads everything a decision about whose an account is needs, in one statement.
//
// Under the account's lock it cannot change before the transaction ends, but for a domain that is verified or lost
// meanwhile: whoever verifies one takes no account's lock, and what was marked before stays marked.
func (s *Service) visitor(ctx context.Context, userID string) (*store.Visiting, error) {
	v, err := s.d.Visitors.Of(ctx, userID, "")
	if err != nil {
		return nil, fmt.Errorf("reading what an account is opened by: %w", err)
	}
	if v == nil {
		return nil, accountUnknown()
	}
	v.Project, v.NowMs = identity.ProjectOf(ctx).Ways, s.now()
	v.PublicMail = make(map[string]bool)
	for _, row := range v.Identifiers {
		if row.Domain != "" && s.d.PublicMail.IsPublicEmailDomain(row.Domain) {
			v.PublicMail[row.ID] = true
		}
	}
	return v, nil
}

// mark keeps whose way a credential or an identifier of an account counts as: one company's, or with an empty company
// nobody's but the person's.
//
// kind is one of the door's: door.HeldPassword and those beside it. credentialID is empty for what an account has one
// of. An address on a verified domain of the same company gets a mark all the same: the company may lose the domain,
// and the address was still planted.
func (s *Service) mark(ctx context.Context, userID, kind, credentialID, tenantID string) error {
	if tenantID == "" {
		if _, err := s.d.Marks.Clear(ctx, userID, kind, credentialID); err != nil {
			return fmt.Errorf("keeping that a way is its holder's own: %w", err)
		}
		return nil
	}
	err := s.d.Marks.Set(ctx, identity.CredentialUnderTenant{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: kind, CredentialID: credentialID, TenantID: tenantID,
		AddedAtMs: s.now(),
	})
	if err != nil {
		return fmt.Errorf("keeping whose way a credential counts as: %w", err)
	}
	return nil
}

// Answers says which ways an account can answer with beside its names: password, passkey, authenticator, recovery
// code. Each is said once, in that order. An authenticator that was begun and never finished is not among them.
func (s *Service) Answers(ctx context.Context, userID string) ([]string, error) {
	has, err := s.d.Marks.Credentials(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading what an account can answer with: %w", err)
	}
	var answers []string
	for _, way := range []struct{ kind, name string }{
		{door.HeldPassword, identity.WayPassword},
		{door.HeldPasskey, identity.WayPasskey},
		{door.HeldAuthenticator, identity.WayAuthenticator},
		{door.HeldRecoveryCodes, identity.WayRecoveryCode},
	} {
		if slices.ContainsFunc(has, func(c store.AccountCredential) bool { return c.Kind == way.kind }) {
			answers = append(answers, way.name)
		}
	}
	return answers, nil
}

// HasWayIn says whether anything can still open an account. What is attached to an account a company made does not
// count: it goes with the account.
func (s *Service) HasWayIn(ctx context.Context, userID string) (bool, error) {
	rows, err := s.Of(ctx, userID)
	if err != nil {
		return false, err
	}
	answers, err := s.Answers(ctx, userID)
	if err != nil {
		return false, err
	}
	if opens(rows, answers, false) {
		return true, nil
	}
	if !opens(rows, answers, true) {
		return false, nil
	}
	return s.foundByLost(ctx, userID)
}

// foundByLost says whether a password still finds an account by an address a company took back from it: for the days
// the project gives its holder to add another one, while nobody lost the same address later.
func (s *Service) foundByLost(ctx context.Context, userID string) (bool, error) {
	since := s.now() - int64(identity.ProjectOf(ctx).Ways.Times.NewAddressDays)*dayMs
	lost, err := s.d.Identifiers.Lost(ctx, userID, since)
	if err != nil {
		return false, fmt.Errorf("reading which addresses were taken back from an account: %w", err)
	}
	for _, value := range lost {
		last, err := s.d.Identifiers.LastHolder(ctx, []string{value}, since)
		if err != nil {
			return false, fmt.Errorf("reading who last had an address: %w", err)
		}
		if last == userID {
			return true, nil
		}
	}
	return false, nil
}

// opens says whether an account with these identifiers and answers can be signed in to.
//
// A live address, number, or account at a provider or a company opens it, proved or not, as a code or a sign-in goes
// there. A passkey does so by itself. A password needs a name to type with it: a username, or an address that is found
// by where it was, which byLost says there is. An offered identifier and a suspended one open nothing.
//
// An authenticator and recovery codes are second steps and open nothing alone. An address only for recovery gets the
// account back and is no way in, so it does not count.
func opens(rows []identity.Identifier, answers []string, byLost bool) bool {
	if slices.Contains(answers, identity.WayPasskey) {
		return true
	}
	named := byLost
	for _, row := range rows {
		live := row.State == identity.IdentifierActive || row.State == identity.IdentifierUnproved
		if !live || row.Use != identity.ForSignIn {
			continue
		}
		if row.Kind != identity.KindUsername {
			return true
		}
		named = true
	}
	return named && slices.Contains(answers, identity.WayPassword)
}

// lastWay refuses to take off what alone still opens an account: the identifier with the id leavingID, or the last
// there is of the answer leavingAnswer. Where nothing opened the account before, anything may go.
//
// An address of a company counts like any other: a person may keep only that, and the account is then the company's to
// open.
func lastWay(rows []identity.Identifier, answers []string, leavingID, leavingAnswer string) error {
	if !opens(rows, answers, false) {
		return nil
	}
	rows = slices.DeleteFunc(slices.Clone(rows), func(row identity.Identifier) bool { return row.ID == leavingID })
	answers = slices.DeleteFunc(slices.Clone(answers), func(answer string) bool { return answer == leavingAnswer })
	if opens(rows, answers, false) {
		return nil
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentifierLastWay,
		"Nothing else opens this account. Add another way to sign in first.")
}
