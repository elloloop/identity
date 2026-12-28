package account

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Holder returns the live identifier that holds a name, or nil when nobody holds it. What its state means, such as that
// it was never proved, is for whoever asks. An address that somebody's account at a provider only names is not held by
// that.
//
// It takes no lock: who writes afterwards holds the name first (holdName) and looks again. It asks the same of the
// database whether somebody holds the name or not, so how long it takes says nothing.
func (s *Service) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	forms, err := s.Kept(ctx, n)
	if err != nil {
		return nil, err
	}
	rows, err := s.d.Identifiers.Holders(ctx, forms, false)
	if err != nil {
		return nil, fmt.Errorf("reading who holds a name: %w", err)
	}
	return newestHeld(rows), nil
}

// newestHeld picks the row to go by where one name has several, which is possible only between two digest keys: the one
// under the newest. It is nil where there is none.
func newestHeld(rows []identity.Identifier) *identity.Identifier {
	var newest *identity.Identifier
	for i := range rows {
		if newest == nil || rows[i].ValueKeyVersion > newest.ValueKeyVersion {
			newest = &rows[i]
		}
	}
	return newest
}

// among returns the identifier with an id, or nil where it is not in rows.
func among(rows []identity.Identifier, id string) *identity.Identifier {
	at := slices.IndexFunc(rows, func(row identity.Identifier) bool { return row.ID == id })
	if at < 0 {
		return nil
	}
	return &rows[at]
}

// held refuses a name another account holds. It says nothing of who that is. Whoever proved the name, and so gives
// their proofID, is told what the other account still asks of them before the two can be merged. An account that a
// company made, or that one company's ways alone open, is not merged, so there it names no step.
func (s *Service) held(ctx context.Context, proofID string, by identity.Identifier) error {
	refused := identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Another account has this name.")
	if proofID == "" {
		return refused
	}
	refused = refused.With(&identitypb.IdentifierHeldDetails{ProofId: proofID})
	v, err := s.visitor(ctx, by.UserID)
	if err != nil {
		return err
	}
	if v.Account.ManagedByTenantID != "" || door.HeldBy(v.Visitor) != "" {
		return refused
	}
	if by.Use == identity.ForSignIn {
		// A name that only gets the account back opens nothing that could be given away for good.
		v.Proofs = provedBy(by, s.now())
	}
	steps := door.New().OwnSpace(v.Visitor)
	if len(steps) == 0 {
		steps = authenticatorStep(v.Visitor)
	}
	return refused.UntilFor(by.UserID, steps)
}

// authenticatorStep asks for the authenticator of an account that has one, or a recovery code in its place, as signing
// in to it and merging it do once its own space would open.
func authenticatorStep(v identity.Visitor) identity.Missing {
	has := func(kind string) bool {
		return slices.ContainsFunc(v.Credentials, func(c identity.Credential) bool { return c.Kind == kind })
	}
	if !slices.Contains(v.Project.Allowed, identity.WayAuthenticator) || !has(door.HeldAuthenticator) {
		return nil
	}
	step := []identity.Need{{Way: identity.WayAuthenticator}}
	if has(door.HeldRecoveryCodes) {
		step = append(step, identity.Need{Way: identity.WayRecoveryCode})
	}
	return identity.Missing{step}
}

// provedBy is what somebody has proved who just proved this one identifier. A username is proved by nothing.
func provedBy(i identity.Identifier, atMs int64) []identity.SessionProof {
	ways := map[string]string{
		identity.KindEmail:    identity.WayEmailCode,
		identity.KindPhone:    identity.WayPhoneCode,
		identity.KindProvider: identity.WayProvider,
		identity.KindCompany:  identity.WayCompany,
	}
	way := ways[i.Kind]
	if way == "" {
		return nil
	}
	return []identity.SessionProof{{
		ProjectID: i.ProjectID, IdentifierID: i.ID, Way: way, Source: i.Source, ProvedAtMs: atMs,
	}}
}

// Once returns the account that last had an address a company took back, while a password may still find it by that
// address, or an empty id. It does so also where somebody else has the address now: a password that does not fit their
// account may still be that of the one who had it before. A name that is no address was never a company's to take back.
//
// It is asked for every password that is typed, so it takes as long where nobody had the address.
func (s *Service) Once(ctx context.Context, n identity.Name) (string, error) {
	if n.Kind != identity.KindEmail {
		return "", nil
	}
	values, err := s.Values(ctx, n)
	if err != nil {
		return "", err
	}
	since := s.now() - int64(identity.ProjectOf(ctx).Ways.Times.NewAddressDays)*dayMs
	userID, err := s.d.Identifiers.LastHolder(ctx, values, since)
	if err != nil {
		return "", fmt.Errorf("reading who had an address before: %w", err)
	}
	u, err := s.User(ctx, userID)
	if err != nil {
		return "", err
	}
	if u == nil || u.MergedIntoUserID != "" || outOfUse(u.Status) {
		return "", nil
	}
	return u.ID, nil
}

// Of returns every live identifier of an account, its main one first, then in the order they were added. Those only
// offered, never proved, or switched off are among them. An account that does not exist has none.
func (s *Service) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	rows, err := s.d.Identifiers.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the identifiers of an account: %w", err)
	}
	return rows, nil
}

// Mine returns one live identifier of the caller's own account, or nil. Somebody else's is as one that does not exist.
func (s *Service) Mine(ctx context.Context, identifierID string) (*identity.Identifier, error) {
	rows, err := s.Of(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return nil, err
	}
	return among(rows, identifierID), nil
}

// Naming returns every live identifier that holds an address, or that last named it, such as a sign-in at a provider,
// on whichever account.
//
// It locks nothing. The rows say which accounts to lock, so a caller asks once without having any, and again once it
// has them: what an account has does not change while it is locked.
func (s *Service) Naming(ctx context.Context, address identity.Name) ([]identity.Identifier, error) {
	values, err := s.Values(ctx, address)
	if err != nil {
		return nil, err
	}
	rows, err := s.d.Identifiers.Naming(ctx, values)
	if err != nil {
		return nil, fmt.Errorf("reading what names an address: %w", err)
	}
	return rows, nil
}

// notLive refuses to go on with an identifier its account has no more.
func notLive() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentifierUnknown,
		"The account does not have this address, number or linked account any more.")
}

// Proved says that an identifier was proved at a time, and used. It is refused where the account has it no more, so a
// sign-in that lost its address meanwhile does not go through. One that nobody had proved yet is the account's from now
// on. A username is only used: a right password proves the account, and says nothing of its name.
//
// A phone that went unused for so long that it may be somebody else's by now stays so: only a session that opens the
// person's own space with it says that it is theirs still (PhoneUsed).
func (s *Service) Proved(ctx context.Context, identifierID string, atMs int64) error {
	row, err := s.toProve(ctx, identifierID)
	if err != nil {
		return err
	}
	if row == nil {
		return notLive()
	}
	provedAtMs := atMs
	if row.Kind == identity.KindUsername {
		provedAtMs = 0
	}
	if _, err := s.d.Identifiers.Prove(ctx, row.ID, provedAtMs, s.usedAt(ctx, *row, atMs)); err != nil {
		return fmt.Errorf("writing that an identifier was proved: %w", err)
	}
	if row.State != identity.IdentifierUnproved {
		return nil
	}
	return s.firstProved(ctx, *row)
}

// usedAt is when an identifier counts as used that is proved at a time: then, or 0 for a phone that has gone quiet.
func (s *Service) usedAt(ctx context.Context, row identity.Identifier, atMs int64) int64 {
	if row.ProvedAtMs > 0 && door.Quiet(row, identity.ProjectOf(ctx).Ways.Times.PhoneQuietDays, s.now()) {
		return 0
	}
	return atMs
}

// toProve reads a live identifier by its id alone, with its row locked, or returns nil. The first proof of one changes
// what its account is known by, so there the account is locked before it.
func (s *Service) toProve(ctx context.Context, identifierID string) (*identity.Identifier, error) {
	userID, err := s.d.Identifiers.Whose(ctx, identifierID)
	if err != nil {
		return nil, fmt.Errorf("reading whose an identifier is: %w", err)
	}
	rows, err := s.Of(ctx, userID)
	if err != nil {
		return nil, err
	}
	if row := among(rows, identifierID); row != nil && row.State == identity.IdentifierUnproved {
		if _, err := s.Lock(ctx, userID); err != nil {
			return nil, err
		}
	}
	return s.liveOf(ctx, userID, identifierID)
}

// liveOf reads one live identifier of an account and locks its row, or returns nil.
func (s *Service) liveOf(ctx context.Context, userID, identifierID string) (*identity.Identifier, error) {
	row, err := s.d.Identifiers.ByID(ctx, userID, identifierID)
	if err != nil {
		return nil, fmt.Errorf("reading an identifier: %w", err)
	}
	return row, nil
}

// firstProved puts right what an account is known by, now that it has proved a name it only typed. The caller has the
// account locked.
func (s *Service) firstProved(ctx context.Context, row identity.Identifier) error {
	rows, err := s.Of(ctx, row.UserID)
	if err != nil {
		return err
	}
	if _, err := s.settleMain(ctx, row.UserID, rows); err != nil {
		return err
	}
	if err := s.issueNow(ctx, row.UserID, false); err != nil {
		return err
	}
	return s.auditAbout(ctx, identity.AuditEvent{EventType: auditLinked, Target: row.UserID, Success: true},
		map[string]string{"kind": row.Kind})
}

// PhoneUsed says that a phone proved to be its holder's again just now, by a session that was already open. It does
// nothing for any other kind and for one that is gone, as the session may have been opened by something else since.
func (s *Service) PhoneUsed(ctx context.Context, identifierID string, atMs int64) error {
	userID, err := s.d.Identifiers.Whose(ctx, identifierID)
	if err != nil {
		return fmt.Errorf("reading whose a phone is: %w", err)
	}
	row, err := s.liveOf(ctx, userID, identifierID)
	if err != nil {
		return err
	}
	if row == nil || row.Kind != identity.KindPhone {
		return nil
	}
	if _, err := s.d.Identifiers.Prove(ctx, row.ID, atMs, atMs); err != nil {
		return fmt.Errorf("writing that a phone was used: %w", err)
	}
	return nil
}

// Recovered begins the time in which an account that was got back through a recovery address changes nothing, and
// returns when that is over, or 0 where the project has no such time. One that runs is not begun again, so signing in
// twice does not make it longer. It is refused where the account has the address no more.
func (s *Service) Recovered(ctx context.Context, identifierID string) (untilMs int64, err error) {
	holdMs := holdOf(ctx)
	if holdMs == 0 {
		return 0, nil
	}
	now := s.now()
	if err := s.d.Identifiers.StartHold(ctx, identifierID, now, now-holdMs); err != nil {
		return 0, fmt.Errorf("beginning the hold of an account that was got back: %w", err)
	}
	userID, err := s.d.Identifiers.Whose(ctx, identifierID)
	if err != nil {
		return 0, fmt.Errorf("reading whose a recovery address is: %w", err)
	}
	row, err := s.liveOf(ctx, userID, identifierID)
	if err != nil {
		return 0, err
	}
	if row == nil {
		return 0, notLive()
	}
	return row.HoldStartedAtMs + holdMs, nil
}

// HoldUntil returns when the hold of an account that was got back is over, or 0.
func (s *Service) HoldUntil(ctx context.Context, userID string) (int64, error) {
	rows, err := s.Of(ctx, userID)
	if err != nil {
		return 0, err
	}
	return holdEnd(rows, holdOf(ctx), s.now()), nil
}

// holdOf is how long the project holds an account that was got back.
func holdOf(ctx context.Context) int64 {
	return int64(identity.ProjectOf(ctx).Ways.Times.RecoveryHoldDays) * dayMs
}

// holdEnd is the latest end of the holds that run now, or 0.
func holdEnd(all []identity.Identifier, holdMs, nowMs int64) int64 {
	var started int64
	for _, i := range all {
		started = max(started, i.HoldStartedAtMs)
	}
	if started == 0 || started+holdMs <= nowMs {
		return 0
	}
	return started + holdMs
}

// letGoUnproved ends an unproved identifier of an account, and the sessions and app passwords that hung on it alone. The
// account keeps its password, its passkeys and everything else, and gets its next main name. Nobody is mailed: the only
// address to mail is the one that was never its own.
//
// Whoever has locked the account together with its own (lockWith) waits for nothing here. The row is read again, as its
// holder may have proved it first. Then it is refused as held.
func (s *Service) letGoUnproved(ctx context.Context, row identity.Identifier) error {
	if _, err := s.Lock(ctx, row.UserID); err != nil {
		return err
	}
	now, err := s.liveOf(ctx, row.UserID, row.ID)
	if err != nil || now == nil {
		return err
	}
	if now.State != identity.IdentifierUnproved {
		return s.held(ctx, "", *now)
	}
	if _, err := s.end(ctx, now.UserID, []identity.Identifier{*now}, "", ""); err != nil {
		return err
	}
	if err := s.endOpenedBy(ctx, now.ID, whyWaysChanged); err != nil {
		return err
	}
	return s.auditAbout(ctx, identity.AuditEvent{EventType: auditVoided, Target: now.UserID, Success: true},
		map[string]string{"kind": now.Kind})
}
