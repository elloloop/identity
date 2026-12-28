package connection

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// mayTry says whether a proof may go through a connection. One that is on serves everybody. A draft serves only a
// try: from the session of an active owner, or of the member an owner named. The refusal is one for every cause, so a
// draft's id says nothing to a stranger.
func mayTry(conn identity.SignInConnection, place *identity.TenantMembership, use string) error {
	if conn.State == StateOn {
		return nil
	}
	mayBeTheirs := conn.State == StateDraft && use == identity.ProofSession && place != nil && place.Status == identity.PlaceActive
	if mayBeTheirs && (place.Role == identity.RoleOwner || place.UserID == conn.TrierUserID) {
		return nil
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried, "This company sign-in is not on.")
}

// mayGoThrough is mayTry with the place its account has in the company now. It is read only for a draft, as whoever
// comes in through one that is on may be anybody.
func (s *Service) mayGoThrough(ctx context.Context, conn identity.SignInConnection, userID, use string) error {
	var place *identity.TenantMembership
	if conn.State == StateDraft && userID != "" {
		var err error
		if place, err = s.deps.Places.Place(ctx, conn.TenantID, userID); err != nil {
			return fmt.Errorf("reading the place of whoever tries a draft: %w", err)
		}
	}
	return mayTry(conn, place, use)
}

// triedAsThemselves refuses a try that named somebody else. The address must be one the person trying already holds
// and signs in with, so that a provider which answers with the wrong people never turns on.
func (s *Service) triedAsThemselves(ctx context.Context, userID string, address identity.Name) error {
	holder, err := s.deps.Accounts.Holder(ctx, address)
	if err != nil {
		return fmt.Errorf("reading who holds the address a draft named: %w", err)
	}
	if holder == nil || holder.UserID != userID || holder.State != identity.IdentifierActive || holder.Use != identity.ForSignIn {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionNotTheirAddress,
			"The company's sign-in named an address you do not sign in with. Add it to your account first, and try again.")
	}
	return nil
}

// lastingID is the id a draft has once it is on: that of the connection whose place it takes.
func lastingID(c identity.SignInConnection) string {
	if c.ReplacesID != "" {
		return c.ReplacesID
	}
	return c.ID
}

// takePlace makes the row that is on from a draft that was tried. The connection that was on keeps its id and gets
// what the draft holds, so everything that names it stays right: the accounts people have there, and what their
// sessions proved. on is nil where the draft replaces none.
func takePlace(draft identity.SignInConnection, on *identity.SignInConnection, userID string, nowMs int64) identity.SignInConnection {
	row := draft
	if on != nil {
		row = *on
		row.Name, row.Protocol = draft.Name, draft.Protocol
		row.Settings, row.SecretEncrypted = draft.Settings, draft.SecretEncrypted
		row.MakesAccounts, row.TrierUserID = draft.MakesAccounts, draft.TrierUserID
	}
	row.State, row.ReplacesID = StateOn, ""
	row.TriedAtMs, row.TriedBy = nowMs, userID
	return row
}

// noteProvider returns the settings of a connection that turns on, with since when the people it names are its provider's.
// before is the connection as it was, or the one whose place it takes. Where that had the same provider they are the
// same people, unless it names them anew. Otherwise all of them are new by now.
func noteProvider(row, before identity.SignInConnection, namesAnew bool, nowMs int64) (json.RawMessage, error) {
	set, err := readSettings(row)
	if err != nil {
		return nil, err
	}
	had, err := readSettings(before)
	if err != nil {
		return nil, err
	}
	id, err := set.provider()
	if err != nil {
		return nil, err
	}
	set.Provider = had.Provider
	if set.Provider.ID != id || namesAnew {
		set.Provider = Provider{ID: id, SinceMs: nowMs}
	}
	settings, err := set.row()
	if err != nil {
		return nil, fmt.Errorf("writing the settings of a connection: %w", err)
	}
	return settings, nil
}

// namesAnew says whether a draft names whoever tried it by another id than the connection with this id had for them last.
// It does so for everybody then, as where a company has its provider send another number for each person. as is the id
// it named, and empty where it names people by their address alone.
func (s *Service) namesAnew(ctx context.Context, connectionID, userID, as string) (bool, error) {
	held, err := s.deps.Names.Of(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("reading the names of whoever tried a draft: %w", err)
	}
	last, lastMs := "", int64(0)
	for _, row := range held {
		seenMs := max(row.LastUsedAtMs, row.ProvedAtMs)
		if row.Kind == identity.KindCompany && row.Source == connectionID && seenMs > lastMs {
			last, lastMs = row.Value, seenMs
		}
	}
	return lastMs > 0 && last != as, nil
}

// turnOn turns a draft on that was just tried, in the transaction that finishes the proof. Somebody who changed the
// draft meanwhile, or the connection it replaces, stops it: only what was tried turns on. Of two who try one draft at
// once, the second waits for the lock and finds the draft gone. Whoever tried it must still be one who may, as it opens
// the company to everybody the provider names. as is the id the provider gave them.
func (s *Service) turnOn(ctx context.Context, draft identity.SignInConnection, userID, as string) error {
	rows, err := s.deps.Connections.Lock(ctx, draft.TenantID)
	if err != nil {
		return fmt.Errorf("holding the connections of a company: %w", err)
	}
	now := connectionIn(rows, draft.ID)
	if now == nil || now.State != StateDraft || now.Version != draft.Version {
		return refuseChanged()
	}
	on := connectionIn(rows, draft.ReplacesID)
	if draft.ReplacesID != "" && (on == nil || on.State != StateOn) {
		return refuseChanged()
	}
	if err := s.mayGoThrough(ctx, *now, userID, identity.ProofSession); err != nil {
		return err
	}

	if on != nil {
		if _, err := s.deps.Connections.Delete(ctx, draft.ID); err != nil {
			return fmt.Errorf("removing a draft that takes another's place: %w", err)
		}
	}
	row := takePlace(*now, on, userID, s.now())
	before := now
	if on != nil {
		before = on
	}
	anew, err := s.namesAnew(ctx, row.ID, userID, as)
	if err != nil {
		return err
	}
	if row.Settings, err = noteProvider(row, *before, anew, row.TriedAtMs); err != nil {
		return err
	}
	if row, err = s.change(ctx, row); err != nil {
		return err
	}
	changes, err := s.changesFrom(before, row, whatTurnedOn)
	if err != nil {
		return fmt.Errorf("listing what changed of a connection: %w", err)
	}
	if err := s.record(ctx, row, whatTurnedOn, changes); err != nil {
		return err
	}
	store.After(ctx, func(ctx context.Context) { s.logOf(ctx, row).Info("connection_turned_on") })
	return nil
}

// connectionIn returns the row with an id, or nil where it is not among them.
func connectionIn(rows []identity.SignInConnection, id string) *identity.SignInConnection {
	at := slices.IndexFunc(rows, func(row identity.SignInConnection) bool { return row.ID == id })
	if at < 0 {
		return nil
	}
	return &rows[at]
}

// refuseChanged is the refusal where a connection is no longer what it was when the sign-in began.
func refuseChanged() error {
	return identity.Refuse(connect.CodeAborted, refusal.ConnectionChanged,
		"The company's sign-in was changed in the meantime. Begin again.")
}

// logOf is the log for a line about one connection. Its settings and its name are in none.
func (s *Service) logOf(ctx context.Context, conn identity.SignInConnection) *zap.Logger {
	return observability.LoggerFor(ctx, s.deps.Log).With(refusal.ProjectID(identity.ProjectOf(ctx).ID),
		refusal.TenantID(conn.TenantID), zap.String("connection_id", conn.ID))
}
