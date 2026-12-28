package account

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// keptDigestOfWork is what a project's addresses_kept says where a work address is kept as a digest only.
const keptDigestOfWork = "digest_of_work"

// oldKeysAtOnce is how many identifiers a sweep of an ended key reads at a time.
const oldKeysAtOnce = 200

// endedWithKey is why an identifier was taken back whose digest key is over, as its row keeps it. Of the reasons a row
// may have it is the one that says nobody took this one address.
const endedWithKey = "domain"

// Kept returns a name in the form the project keeps it in, first under the newest digest key and then under the one
// from before. The first form of an address says the digest under the key from before too (Name.Before), so a proof that
// keeps this one form still names a row that nobody wrote since the new key came. A project that keeps every address
// gets the name back as it is, and a name that is in its kept form already comes back in the forms it says itself.
//
// A key that cannot be read is an error: the address itself is never given back in place of its digest.
func (s *Service) Kept(ctx context.Context, n identity.Name) ([]identity.Name, error) {
	if n.KeyVersion != 0 {
		return formsOf(n), nil
	}
	if !keptAsDigest(identity.ProjectOf(ctx).Ways, n, s.d.PublicMail.IsPublicEmailDomain(n.Domain)) {
		return []identity.Name{n}, nil
	}
	address := n.Value
	if n.Kind != identity.KindEmail {
		// What a provider or a company names is looked up by what somebody types, so it is read the same way.
		typed, err := s.Typed(ctx, identity.KindEmail, n.Address)
		if err != nil {
			return nil, err
		}
		address = typed.Value
	}
	digests, newest, err := s.d.Digests.Digests(ctx, address)
	if err != nil {
		return nil, fmt.Errorf("making the digests of an address: %w", err)
	}
	forms := make([]identity.Name, 0, len(digests))
	version := newest
	for _, digest := range digests {
		form := n
		form.KeyVersion = version
		if n.Kind == identity.KindEmail {
			form.Value, form.Address = digest, ""
		} else {
			form.Address = digest
		}
		forms = append(forms, form)
		version--
	}
	if isAddress(n) && len(forms) > 1 {
		forms[0].Before = forms[1].Value
	}
	return forms, nil
}

// formsOf returns the forms a name says that is a digest already: the one it is in, and the one under the key from
// before where it has that.
func formsOf(n identity.Name) []identity.Name {
	if n.Before == "" {
		return []identity.Name{n}
	}
	older := n
	older.Value, older.Before, older.KeyVersion = n.Before, "", n.KeyVersion-1
	return []identity.Name{n, older}
}

// keptAsDigest says whether a name has an address the project keeps only a digest of. public says that the address is
// at a public mail provider, where it is the person's own. A value without an "@" is a digest already.
func keptAsDigest(ways identity.ProjectWays, n identity.Name, public bool) bool {
	return ways.AddressesKept == keptDigestOfWork && hasWorkAddress(n, public)
}

// hasWorkAddress says whether a name has an address that some project would keep only a digest of. public says that the
// address is at a public mail provider.
func hasWorkAddress(n identity.Name, public bool) bool {
	if public {
		return false
	}
	switch n.Kind {
	case identity.KindEmail:
		return strings.Contains(n.Value, "@")
	case identity.KindProvider, identity.KindCompany:
		return n.Address != ""
	}
	return false
}

// Values returns the values a name may be kept under, for a statement that compares one column with all of them: what
// it is looked up by, and the address it has, as an account at a provider is kept with the address it names.
func (s *Service) Values(ctx context.Context, n identity.Name) ([]string, error) {
	forms, err := s.Kept(ctx, n)
	if err != nil {
		return nil, err
	}
	var values []string
	for _, form := range forms {
		for _, value := range []string{form.Value, form.Address} {
			if value != "" && !slices.Contains(values, value) {
				values = append(values, value)
			}
		}
	}
	return values, nil
}

// Digests returns the digests an address may be kept under, the key in use first, or none where the project keeps
// addresses. What a relay says of an address is kept under them.
func (s *Service) Digests(ctx context.Context, address string) ([][]byte, error) {
	n, err := s.Typed(ctx, identity.KindEmail, address)
	if err != nil {
		return nil, err
	}
	forms, err := s.Kept(ctx, n)
	if err != nil {
		return nil, err
	}
	var digests [][]byte
	for _, form := range forms {
		if form.KeyVersion != 0 {
			digests = append(digests, []byte(form.Value))
		}
	}
	return digests, nil
}

// holdName makes this transaction the only one that gives a name to an account, and returns the name in every form it
// may be kept in, the one to write first.
//
// The form under the oldest key is what is held, so whoever knows a new key already and whoever does not yet hold the
// same thing. The project's settings are held after it, also where the project keeps addresses whole: it may begin to
// keep digests only as long as nobody has an address, and an account that is being made is not seen by who asks that.
//
// Where the key was changed since the name was read or proved, or the project began to keep digests, the call is refused
// as one to try again: what is kept in the other form cannot be found by this one. So is an address that is a digest
// and does not say the one under the key from before while that key lives, as another account may have it under that.
func (s *Service) holdName(ctx context.Context, n identity.Name) ([]identity.Name, error) {
	forms, err := s.Kept(ctx, n)
	if err != nil {
		return nil, err
	}
	oldest := forms[len(forms)-1]
	if err := s.d.Identifiers.Hold(ctx, oldest); err != nil {
		return nil, fmt.Errorf("holding a name: %w", err)
	}
	if n.KeyVersion == 0 && !hasWorkAddress(n, s.d.PublicMail.IsPublicEmailDomain(n.Domain)) {
		return forms, nil // It is kept in this form in every project.
	}
	settled, err := s.d.Digests.Hold(ctx)
	if err != nil {
		return nil, fmt.Errorf("holding how a project keeps addresses: %w", err)
	}
	if n.KeyVersion != 0 {
		// Only how many keys live and which is the newest is asked: what they make of a digest says nothing.
		live, newest, err := s.d.Digests.Digests(settled, n.Value)
		if err != nil {
			return nil, fmt.Errorf("reading the newest key of a project's digests: %w", err)
		}
		if newest != n.KeyVersion || isAddress(n) && len(live) != len(forms) {
			return nil, keyChanged()
		}
		return forms, nil
	}
	if forms, err = s.Kept(settled, n); err != nil {
		return nil, err
	}
	if forms[len(forms)-1].Value != oldest.Value {
		return nil, keyChanged()
	}
	return forms, nil
}

// keyChanged refuses a call that crossed with a new key of the project's digests, or with the first one.
func keyChanged() error {
	return identity.Refuse(connect.CodeAborted, refusal.IdentifierNotProved,
		"The project keeps addresses in another form since this one was proved. Prove it again.")
}

// SweepOldKeys takes back every address that is kept only under a key whose time is over, so the key can go, and says
// how many. An address proved since is under the newest key and stays. One that fails is left for the next run.
//
// An account that this leaves with no way in is not closed, as nobody decided to end it. Its id is in the log.
func (s *Service) SweepOldKeys(ctx context.Context) (int, error) {
	version, err := s.d.Digests.EndingKey(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading which key of the digests is over: %w", err)
	}
	if version == 0 {
		return 0, nil
	}
	log := observability.LoggerFor(ctx, s.d.Log)
	taken, after := 0, ""
	for {
		rows, err := s.d.Identifiers.OnOldKey(ctx, version, after, oldKeysAtOnce)
		if err != nil {
			return taken, fmt.Errorf("reading what is kept under an older key: %w", err)
		}
		for _, row := range rows {
			ended, err := s.endOnOldKey(ctx, row, version)
			if err != nil {
				log.Error("old_digest_not_taken_back", zap.String("user_id", row.UserID), zap.String("identifier_id", row.ID), zap.Error(err))
				continue
			}
			if ended {
				taken++
			}
		}
		if len(rows) < oldKeysAtOnce {
			break
		}
		after = rows[len(rows)-1].ID
	}
	log.Info("old_digests_taken_back", zap.Int("identifiers", taken), zap.Int32("key_version", version))
	return taken, nil
}

// endOnOldKey takes one identifier back that is kept under a key before version, with what hung on it, and says
// whether it did: it may have been proved, and so be under the newest key, since it was read.
func (s *Service) endOnOldKey(ctx context.Context, row identity.Identifier, version int32) (bool, error) {
	ended, open := false, true
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		ended, open = false, true
		if _, err := s.Lock(ctx, row.UserID); err != nil {
			return err
		}
		now, err := s.d.Identifiers.ByID(ctx, row.UserID, row.ID)
		if err != nil {
			return fmt.Errorf("reading an identifier under an older key: %w", err)
		}
		if now == nil || now.ValueKeyVersion == 0 || now.ValueKeyVersion >= version {
			return nil
		}
		tenantID := ""
		if now.Domain != "" {
			company, err := s.d.Rules.Controller(ctx, now.Domain)
			if err != nil {
				return fmt.Errorf("reading whose domain an identifier is on: %w", err)
			}
			if company != nil {
				tenantID = company.TenantID
			}
		}
		if _, err := s.end(ctx, now.UserID, []identity.Identifier{*now}, endedWithKey, tenantID); err != nil {
			return err
		}
		if err := s.endOpenedBy(ctx, now.ID, whyTakenBack); err != nil {
			return err
		}
		places := identity.Places{UserID: now.UserID, IdentifierID: now.ID}
		if _, err := s.d.Members.Pause(ctx, places, pausedTakenBack); err != nil {
			return fmt.Errorf("pausing the places of an address that was taken back: %w", err)
		}
		ended = true
		open, err = s.HasWayIn(ctx, now.UserID)
		return err
	})
	if err != nil {
		return false, err
	}
	if !open {
		observability.LoggerFor(ctx, s.d.Log).Warn("account_without_way_in", zap.String("user_id", row.UserID))
	}
	return ended, nil
}

// endOpenedBy ends what only an identifier that is gone had opened: the sessions with no other proof, and its app
// passwords. The caller holds the account.
func (s *Service) endOpenedBy(ctx context.Context, identifierID, why string) error {
	end := identity.End{Why: why, By: identity.CallerOf(ctx).By()}
	if _, err := s.d.Ending.Unproved(ctx, identity.ProjectOf(ctx).ID, []string{identifierID}, end); err != nil {
		return fmt.Errorf("ending the sessions an identifier opened: %w", err)
	}
	if _, err := s.d.AppPasswords.End(ctx, identifierID); err != nil {
		return fmt.Errorf("ending the app passwords of an identifier: %w", err)
	}
	return nil
}
