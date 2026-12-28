package account

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// sourceAtOnce is how many sign-ins of a provider or a connection that is no more are ended at a time.
const sourceAtOnce = 500

// TakeBack ends every identifier of an address, on whichever account, for the company whose domain it is on, and
// returns those it ended. What follows from it, such as sessions, places, events and messages, is the caller's: it may
// take several addresses at once and tells of them once.
//
// A sign-in at a provider that last named the address ends with it, whoever's account it is on. Where nobody has the
// address it does nothing, so one that is taken back again after a joiner got it is to be asked for once.
//
// The caller has locked the accounts that have the address (Naming says which) before any company. One that got it
// since is locked here.
func (s *Service) TakeBack(ctx context.Context, address identity.Name, tenantID, reason string) ([]identity.Identifier, error) {
	if err := s.holdToTake(ctx, address); err != nil {
		return nil, err
	}
	rows, err := s.Naming(ctx, address)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	var holders []string
	for _, row := range rows {
		if !slices.Contains(holders, row.UserID) {
			holders = append(holders, row.UserID)
		}
	}
	if _, err := s.Lock(ctx, holders...); err != nil {
		return nil, err
	}
	var ended []identity.Identifier
	for _, userID := range holders {
		theirs := slices.DeleteFunc(slices.Clone(rows), func(row identity.Identifier) bool { return row.UserID != userID })
		gone, err := s.end(ctx, userID, theirs, reason, tenantID)
		if err != nil {
			return nil, err
		}
		ended = append(ended, gone...)
	}
	return ended, nil
}

// holdToTake holds a name so that nobody gets it until the transaction ends. Unlike holdName it takes a digest under
// an older key too, as nothing is given here, and whoever has the address under that key loses it as well.
func (s *Service) holdToTake(ctx context.Context, n identity.Name) error {
	if n.KeyVersion == 0 {
		_, err := s.holdName(ctx, n)
		return err
	}
	if err := s.d.Identifiers.Hold(ctx, n); err != nil {
		return fmt.Errorf("holding a name that is taken back: %w", err)
	}
	return nil
}

// end ends identifiers of one account and puts right what hung on them inside the account: the marks on them, which
// one is the main one, the address the project issued by them, and the links that set a password mailed there.
//
// It returns the rows as they are after it. Where none was live any more nothing else is done. Sessions, app passwords
// and messages are the caller's, as each has its own reason for them.
func (s *Service) end(ctx context.Context, userID string, rows []identity.Identifier, reason, tenantID string) ([]identity.Identifier, error) {
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	ended, err := s.d.Identifiers.End(ctx, ids, reason, tenantID, s.now())
	if err != nil {
		return nil, fmt.Errorf("ending identifiers: %w", err)
	}
	if len(ended) == 0 {
		return nil, nil
	}
	if err := s.d.Marks.ClearGone(ctx, userID); err != nil {
		return nil, fmt.Errorf("clearing the marks of identifiers that are gone: %w", err)
	}
	left, err := s.settleLeft(ctx, userID)
	if err != nil {
		return nil, err
	}
	if madeIssued(rows, left) {
		if err := s.issueNow(ctx, userID, true); err != nil {
			return nil, err
		}
	}
	return ended, s.voidLinks(ctx, userID, ended)
}

// madeIssued says whether the address the project issues to an account was made of one of the names that went: its
// username, or the main address of an account that has none.
func madeIssued(gone, left []identity.Identifier) bool {
	isUsername := func(row identity.Identifier) bool { return row.Kind == identity.KindUsername }
	if slices.ContainsFunc(gone, isUsername) {
		return true
	}
	return !slices.ContainsFunc(left, isUsername) && slices.ContainsFunc(gone, func(row identity.Identifier) bool {
		return row.IsMain && row.Kind == identity.KindEmail
	})
}

// settleLeft gives an account the main identifier it should have by what it has now, and returns what that is. It tells
// nobody of it.
func (s *Service) settleLeft(ctx context.Context, userID string) ([]identity.Identifier, error) {
	left, err := s.Of(ctx, userID)
	if err != nil {
		return nil, err
	}
	_, err = s.settleMain(ctx, userID, left)
	return left, err
}

// voidLinks ends the links that set a password which were mailed to some addresses of an account.
func (s *Service) voidLinks(ctx context.Context, userID string, rows []identity.Identifier) error {
	var addresses []string
	for _, row := range rows {
		if row.Kind == identity.KindEmail {
			addresses = append(addresses, row.Value)
		}
	}
	if len(addresses) == 0 {
		return nil // To name none would end the links to every address.
	}
	if err := s.d.Resets.Void(ctx, userID, addresses, s.now()); err != nil {
		return fmt.Errorf("ending the links mailed to an address: %w", err)
	}
	return nil
}

// DropUnder deletes the passkeys, password, authenticator, recovery codes, addresses and numbers of an account that
// count as a company's way, and says how many. None of it ever becomes the person's own: the company could have
// planted it.
//
// The sessions that nothing else had opened end with it, and so do the app passwords of the addresses that went, as only
// this knows which those are, and every proof of the account that is not used yet: one may have been made with what the
// company planted. The caller has the account locked.
func (s *Service) DropUnder(ctx context.Context, userID, tenantID string) (int, error) {
	ways, ids, ended, err := s.dropMarked(ctx, userID, tenantID, false)
	if err != nil {
		return 0, err
	}
	if len(ids) > 0 {
		end := identity.End{Why: whyTakenBack, By: identity.CallerOf(ctx).By()}
		if _, err := s.d.Ending.Unproved(ctx, identity.ProjectOf(ctx).ID, ids, end); err != nil {
			return 0, fmt.Errorf("ending the sessions a company's ways opened: %w", err)
		}
	}
	if err := s.endHanging(ctx, ended); err != nil {
		return 0, err
	}
	if ways > 0 {
		if err := s.voidProofsOf(ctx, userID); err != nil {
			return 0, err
		}
	}
	return ways, nil
}

// endHanging ends the app passwords and the open proofs of identifiers that go.
func (s *Service) endHanging(ctx context.Context, rows []identity.Identifier) error {
	if len(rows) == 0 {
		return nil
	}
	names := make([]identity.Name, len(rows))
	for i, row := range rows {
		names[i] = row.Name()
		if _, err := s.d.AppPasswords.End(ctx, row.ID); err != nil {
			return fmt.Errorf("ending the app passwords of an identifier that goes: %w", err)
		}
	}
	if _, err := s.d.Proofs.Void(ctx, names...); err != nil {
		return fmt.Errorf("ending the open proofs of identifiers that go: %w", err)
	}
	return nil
}

// dropMarked deletes what counts as one company's way, or of that only its identifiers. It returns how many ways went,
// the ids sessions may have been proved with, and the identifiers as they are after it.
//
// The ids are those of the passkeys and identifiers. A password, an authenticator and recovery codes have none: the
// door no longer counts a proof by one that is gone, and the session's next renewal ends it.
func (s *Service) dropMarked(ctx context.Context, userID, tenantID string, identifiersOnly bool) (
	ways int, ids []string, ended []identity.Identifier, err error,
) {
	if tenantID == "" {
		return 0, nil, nil, errors.New("deleting what counts as a company's way: no company is named")
	}
	marks, err := s.takeMarks(ctx, userID, tenantID, identifiersOnly)
	if err != nil {
		return 0, nil, nil, err
	}
	var passkeys, identifiers []string
	for _, mark := range marks {
		switch mark.Kind {
		case door.HeldPasskey:
			passkeys = append(passkeys, mark.CredentialID)
		case door.HeldIdentifier:
			identifiers = append(identifiers, mark.CredentialID)
		default:
			err = s.dropAnswer(ctx, userID, mark.Kind)
		}
		if err != nil {
			return 0, nil, nil, err
		}
	}
	if len(passkeys) > 0 { // To name none would delete them all.
		if _, err := s.d.Passkeys.Delete(ctx, userID, passkeys...); err != nil {
			return 0, nil, nil, fmt.Errorf("deleting the passkeys that count as a company's: %w", err)
		}
	}
	if len(identifiers) > 0 {
		rows, err := s.Of(ctx, userID)
		if err != nil {
			return 0, nil, nil, err
		}
		rows = slices.DeleteFunc(rows, func(row identity.Identifier) bool { return !slices.Contains(identifiers, row.ID) })
		if ended, err = s.end(ctx, userID, rows, takenByAddress, tenantID); err != nil {
			return 0, nil, nil, err
		}
	}
	return len(marks), append(passkeys, identifiers...), ended, nil
}

// takeMarks takes the marks of one company off an account and returns them. For identifiersOnly it returns those of its
// identifiers, but for the ones on the company's own domains, which stay the company's: they go with the identifiers.
func (s *Service) takeMarks(ctx context.Context, userID, tenantID string, identifiersOnly bool) ([]identity.CredentialUnderTenant, error) {
	if !identifiersOnly {
		marks, err := s.d.Marks.DeleteOf(ctx, userID, tenantID)
		if err != nil {
			return nil, fmt.Errorf("deleting what counts as a company's way: %w", err)
		}
		return marks, nil
	}
	marks, err := s.d.Marks.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading what counts as a company's way: %w", err)
	}
	rows, err := s.d.Identifiers.Controlled(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account and whose they are: %w", err)
	}
	return slices.DeleteFunc(marks, func(mark identity.CredentialUnderTenant) bool {
		planted := slices.ContainsFunc(rows, func(row store.ControlledIdentifier) bool {
			return row.ID == mark.CredentialID && row.TenantID != tenantID
		})
		return mark.Kind != door.HeldIdentifier || mark.TenantID != tenantID || !planted
	}), nil
}

// dropAnswer deletes the password, the authenticator or the recovery codes of an account.
func (s *Service) dropAnswer(ctx context.Context, userID, kind string) error {
	var err error
	switch kind {
	case door.HeldPassword:
		err = s.d.Users.SetPassword(ctx, userID, "", false, s.now())
	case door.HeldRecoveryCodes:
		err = s.d.RecoveryCodes.Replace(ctx, userID, nil, s.now())
	case door.HeldAuthenticator:
		if _, err = s.d.Authenticators.Delete(ctx, userID); err == nil {
			err = s.d.Users.SetTwoSteps(ctx, userID, false, s.now())
		}
	default:
		err = errors.New("no such kind")
	}
	if err != nil {
		return fmt.Errorf("deleting a %s that counts as a company's: %w", kind, err)
	}
	return nil
}

// EndSource ends every identifier at one provider or connection that is no more, and says how many.
//
// It runs in the caller's transaction, which holds a company and its connections and no account. So it locks none,
// sends nothing and ends no session: whoever signed in by it has the address, which is an identifier of its own.
func (s *Service) EndSource(ctx context.Context, kind, source string) (int, error) {
	ended, after := 0, ""
	for {
		rows, err := s.d.Identifiers.OfSource(ctx, kind, source, after, sourceAtOnce)
		if err != nil {
			return ended, fmt.Errorf("reading the sign-ins of a source that is no more: %w", err)
		}
		if len(rows) == 0 {
			return ended, nil
		}
		ids := make([]string, len(rows))
		for i, row := range rows {
			ids[i] = row.ID
		}
		gone, err := s.d.Identifiers.End(ctx, ids, identity.TakenWithDomain, "", s.now())
		if err != nil {
			return ended, fmt.Errorf("ending the sign-ins of a source that is no more: %w", err)
		}
		ended, after = ended+len(gone), ids[len(ids)-1]
	}
}

// SetAside makes names of an account sign in to nothing until PutBack, and returns those it changed. It frees none of
// them, so nobody else can have them meanwhile. Only an active one changes: one that was never proved opens nothing
// yet, and one that is offered is not theirs yet. The caller has the account locked.
func (s *Service) SetAside(ctx context.Context, userID string, identifierIDs []string) ([]identity.Identifier, error) {
	off, err := s.d.Identifiers.SwitchOff(ctx, userID, identifierIDs, s.now())
	if err != nil {
		return nil, fmt.Errorf("switching names of an account off: %w", err)
	}
	if len(off) == 0 {
		return nil, nil
	}
	if _, err := s.settleLeft(ctx, userID); err != nil {
		return nil, err
	}
	return off, s.voidLinks(ctx, userID, off)
}

// PutBack undoes SetAside, and returns those it changed. One that was the main one before does not become it again
// unless nothing else is. The caller has the account locked.
func (s *Service) PutBack(ctx context.Context, userID string, identifierIDs []string) ([]identity.Identifier, error) {
	on, err := s.d.Identifiers.SwitchOn(ctx, userID, identifierIDs)
	if err != nil {
		return nil, fmt.Errorf("switching names of an account on: %w", err)
	}
	if len(on) == 0 {
		return nil, nil
	}
	if _, err := s.settleLeft(ctx, userID); err != nil {
		return nil, err
	}
	return on, nil
}

// Asks returns the ids of the identifiers by which an account's holder asks a company now to let the account go.
func (s *Service) Asks(ctx context.Context, userID, tenantID string) ([]string, error) {
	asking, err := s.d.Marks.Asks(ctx, userID, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading how an account asks to be let go: %w", err)
	}
	if len(asking) == 0 {
		return nil, nil
	}
	rows, err := s.Of(ctx, userID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(asking, func(id string) bool {
		return !slices.ContainsFunc(rows, func(row identity.Identifier) bool { return row.ID == id })
	}), nil
}

// LetGo makes one address of an account its own way, removes every other one added while it was the company's, and ends
// every ask. It returns the ids of the identifiers it removed.
//
// Each other address and number goes, as whoever ran the company's mail may have added it. The company keeps those on
// its own domains. A passkey or password that counts as the company's goes on doing so until the person adds it again.
// The caller has the account locked and has read the ask under that lock. Audit lines, events, sessions and the message
// are the caller's.
func (s *Service) LetGo(ctx context.Context, userID, tenantID, identifierID string) ([]string, error) {
	if err := s.mark(ctx, userID, door.HeldIdentifier, identifierID, ""); err != nil {
		return nil, err
	}
	_, removed, _, err := s.dropMarked(ctx, userID, tenantID, true)
	if err != nil {
		return nil, err
	}
	asking, err := s.Asks(ctx, userID, tenantID)
	if err != nil {
		return nil, err
	}
	for _, id := range asking {
		if _, err := s.d.Marks.AskRelease(ctx, userID, id, tenantID, 0); err != nil {
			return nil, fmt.Errorf("ending what else a company was asked: %w", err)
		}
	}
	if _, err := s.settleLeft(ctx, userID); err != nil {
		return nil, err
	}
	return removed, nil
}

// Revalue gives an identifier the value it has under another name of its company's domain, and joins the two where the
// account then has one name twice. joined says that it did. The address as it was typed stays, as mail still goes there.
//
// value is the name as people write it, also where the project keeps a digest of it. The caller holds every account and
// company it is about, and has seen that no other account has the name: here that is a fault, and so is a digest, which
// does not say under which keys the name is held.
func (s *Service) Revalue(ctx context.Context, userID, identifierID, value string) (joined bool, err error) {
	if !strings.Contains(value, "@") {
		return false, errors.New("giving an identifier another value: it is no name on a domain")
	}
	row, err := s.d.Identifiers.ByID(ctx, userID, identifierID)
	if err != nil {
		return false, fmt.Errorf("reading an identifier that gets another value: %w", err)
	}
	if row == nil {
		return false, errors.New("giving an identifier another value: the account does not have it")
	}
	name := row.Name()
	name.Value, name.KeyVersion = value, 0
	forms, err := s.holdName(ctx, name)
	if err != nil {
		return false, err
	}
	holders, err := s.d.Identifiers.Holders(ctx, forms, true)
	if err != nil {
		return false, fmt.Errorf("reading who holds a name: %w", err)
	}
	stays := *row
	for _, holder := range holders {
		if holder.ID == row.ID {
			continue
		}
		if holder.UserID != userID {
			return false, errors.New("giving an identifier another value: another account holds it")
		}
		if stays, err = s.join(ctx, stays, holder); err != nil {
			return false, err
		}
		joined = true
	}
	set, err := s.d.Identifiers.SetValue(ctx, stays.ID, stays.Value, forms[0].Value, forms[0].KeyVersion)
	if err != nil {
		return false, fmt.Errorf("giving an identifier another value: %w", err)
	}
	if !set {
		return false, errors.New("giving an identifier another value: it changed although its account is locked")
	}
	return joined, nil
}

// join makes one of two identifiers of an account that name the same, and returns the one that stays. The places that
// are open by the other, its mark, its app passwords, its being the main one and what was proved with it go over, so
// whoever is signed in with it stays signed in.
func (s *Service) join(ctx context.Context, one, other identity.Identifier) (identity.Identifier, error) {
	places, err := s.d.Places.Lock(ctx, identity.ProjectOf(ctx).ID, identity.Places{UserID: one.UserID})
	if err != nil {
		return identity.Identifier{}, fmt.Errorf("reading the places of an account: %w", err)
	}
	stays, goes := one, other
	if staysBefore(other, one, places) {
		stays, goes = other, one
	}
	for _, place := range places {
		if place.IdentifierID != goes.ID || place.Status != identity.PlaceActive {
			continue
		}
		if err := s.d.Members.Move(ctx, place.TenantID, place.UserID, stays.ID); err != nil {
			return identity.Identifier{}, fmt.Errorf("moving a place to the name that stays: %w", err)
		}
	}
	marks, err := s.d.Marks.Of(ctx, stays.UserID)
	if err != nil {
		return identity.Identifier{}, fmt.Errorf("reading what counts as a company's way: %w", err)
	}
	if was := identifierMark(marks, goes.ID); was != nil && identifierMark(marks, stays.ID) == nil {
		if err := s.mark(ctx, stays.UserID, door.HeldIdentifier, stays.ID, was.TenantID); err != nil {
			return identity.Identifier{}, err
		}
	}
	if goes.Use == identity.ForSignIn && stays.Use != identity.ForSignIn {
		if err := s.d.Identifiers.Change(ctx, stays.ID, store.IdentifierChange{Use: &goes.Use}); err != nil {
			return identity.Identifier{}, fmt.Errorf("letting an account sign in with the name that stays: %w", err)
		}
	}
	if goes.IsMain && stays.State == identity.IdentifierActive {
		if err := s.d.Identifiers.MakeMain(ctx, stays.UserID, stays.ID); err != nil {
			return identity.Identifier{}, fmt.Errorf("making the name that stays the main one: %w", err)
		}
		goes.IsMain = false // The account is called what it was, so it keeps the address it was issued.
	}
	if err := s.d.AppPasswords.Move(ctx, goes.ID, stays.ID); err != nil {
		return identity.Identifier{}, fmt.Errorf("moving the app passwords of a name that joins another: %w", err)
	}
	if err := s.d.Ending.Joined(ctx, identity.ProjectOf(ctx).ID, goes.ID, stays.ID); err != nil {
		return identity.Identifier{}, fmt.Errorf("moving what was proved with a name that joins another: %w", err)
	}
	if _, err := s.end(ctx, goes.UserID, []identity.Identifier{goes}, identity.TakenWithDomain, ""); err != nil {
		return identity.Identifier{}, err
	}
	return stays, nil
}

// staysBefore says whether one of two identifiers of an account that name the same is the one to stay: the one a place
// in a company hangs on, then the one that signs in now, then the one proved later.
func staysBefore(one, other identity.Identifier, places []identity.TenantMembership) bool {
	rank := func(row identity.Identifier) int {
		if slices.ContainsFunc(places, func(place identity.TenantMembership) bool { return place.IdentifierID == row.ID }) {
			return 2
		}
		if row.State == identity.IdentifierActive {
			return 1
		}
		return 0
	}
	return cmp.Or(
		cmp.Compare(rank(one), rank(other)),
		cmp.Compare(one.ProvedAtMs, other.ProvedAtMs),
		cmp.Compare(other.ID, one.ID),
	) > 0
}
