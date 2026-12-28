package account

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const identifiersMinute = int64(60_000)

// identifiersWorld is the service of a heldWorld with proofs and attached logins in the real tables, and what others are
// told when a name goes kept in memory. Its project has recovery addresses.
type identifiersWorld struct {
	*heldWorld
	proofs    *identifiersProofs
	attaching *identifiersAttaching
	moving    *identifiersMoving
	waiting   *identifiersWaiting
	apps      *identifiersApps
}

// newIdentifiersWorld makes the service in a project of its own.
func newIdentifiersWorld(t *testing.T) (*identifiersWorld, context.Context) {
	t.Helper()
	held, ctx := newHeldWorld(t)
	w := &identifiersWorld{heldWorld: held, waiting: &identifiersWaiting{}, apps: &identifiersApps{}}
	w.proofs = &identifiersProofs{
		rows: store.NewProofAttempts(w.db), now: w.clock.Load, ended: w.ended, proves: map[string][]identity.Name{},
	}
	w.attaching = &identifiersAttaching{
		heldAttaching: held.attached, rows: store.NewAttachedLogins(w.db), proofs: w.proofs, now: w.clock.Load,
	}
	w.moving = &identifiersMoving{w: held}
	w.policy.RecoveryAddresses = true
	w.s.d.Proofs, w.s.d.Attaching, w.s.d.Waiting, w.s.d.Apps = w.proofs, w.attaching, w.waiting, w.apps
	w.s.d.Moving = w.moving
	return w, ctx
}

// signedIn signs somebody in with these proofs, made just now, and returns the context of a call of theirs.
func (w *identifiersWorld) signedIn(ctx context.Context, t *testing.T, userID string, proved ...identity.SessionProof) context.Context {
	t.Helper()
	return w.asSession(ctx, w.session(ctx, t, userID, proved...), profileSession{userID: userID})
}

// proof finishes a proof of some names in the caller's session, and returns its id. Without a name it is one of a
// passkey, which names no address, number or provider's account.
func (w *identifiersWorld) proof(ctx context.Context, t *testing.T, names ...identity.Name) string {
	t.Helper()
	caller, now := identity.CallerOf(ctx), w.clock.Load()
	a := identity.ProofAttempt{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: identity.ProofOneCall, Way: identity.WayPasskey,
		UserID: caller.UserID, SID: caller.SID, CreatedAtMs: now, ExpiresAtMs: now + 10*identifiersMinute, ProvedAtMs: now,
	}
	if len(names) > 0 {
		a.Kind, a.Value, a.Source = names[0].Kind, names[0].Value, names[0].Source
		a.Way = map[string]string{
			identity.KindEmail: identity.WayEmailCode, identity.KindPhone: identity.WayPhoneCode,
			identity.KindProvider: identity.WayProvider,
		}[a.Kind]
	}
	require.NoError(t, w.proofs.rows.Insert(ctx, a))
	w.proofs.mu.Lock()
	defer w.proofs.mu.Unlock()
	w.proofs.proves[a.ID] = names
	return a.ID
}

// proofUsed says whether a call has used a proof up.
func (w *identifiersWorld) proofUsed(ctx context.Context, t *testing.T, proofID string) bool {
	t.Helper()
	a, err := w.proofs.rows.Get(ctx, identity.ProjectOf(ctx).ID, proofID)
	require.NoError(t, err)
	require.NotNil(t, a)
	return a.UsedAtMs > 0
}

// add proves some names in the caller's session and adds them, and returns the first as it is then.
func (w *identifiersWorld) add(ctx context.Context, t *testing.T, names ...identity.Name) identity.Identifier {
	t.Helper()
	added, err := w.s.AddIdentifier(ctx, w.proof(ctx, t, names...), "", false)
	require.NoError(t, err)
	return added
}

// mainOf returns the value of the main identifier of an account, or nothing.
func (w *identifiersWorld) mainOf(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	rows, err := w.s.d.Identifiers.Of(ctx, userID)
	require.NoError(t, err)
	if main := mainAmong(rows); main != nil {
		return main.Value
	}
	return ""
}

// offered gives an account an address that a company offers it, and returns its id.
func (w *identifiersWorld) offered(ctx context.Context, t *testing.T, userID, tenantID, address string, movesPlace bool) string {
	t.Helper()
	return w.gives(ctx, t, userID, profileEmail(address, profileState(identity.IdentifierOffered), func(i *identity.Identifier) {
		i.ProvedAtMs, i.OfferedByTenantID, i.OfferMovesPlace = 0, tenantID, movesPlace
	}))
}

// ofCompany gives an account an address of the company that made it, and returns its id.
func (w *identifiersWorld) ofCompany(ctx context.Context, t *testing.T, userID, tenantID, address string) string {
	t.Helper()
	return w.gives(ctx, t, userID, profileEmail(address, func(i *identity.Identifier) {
		i.ProvedAtMs, i.OfferedByTenantID = 0, tenantID
	}))
}

// placeIs gives a place this status.
func (w *identifiersWorld) placeIs(ctx context.Context, t *testing.T, tenantID, userID, status string) {
	t.Helper()
	changed, err := w.db.Exec(ctx, `
		UPDATE tenant_memberships SET status = $4 WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID, status)
	require.NoError(t, err)
	require.Equal(t, int64(1), changed.RowsAffected())
}

// placeAsks reads by which of their identifiers somebody asked to come back to a place.
func (w *identifiersWorld) placeAsks(ctx context.Context, t *testing.T, tenantID, userID string) string {
	t.Helper()
	return profileRead[string](ctx, t, w.db, `
		SELECT asked_identifier_id FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID)
}

// identifiersPhone is the name of a number.
func identifiersPhone(number string) identity.Name { return profilePhone(number).Name() }

// identifiersProofs takes a proof as the real one does, by its row. What it proved it keeps in memory.
type identifiersProofs struct {
	Proofs
	rows  *store.ProofAttempts
	now   func() int64
	ended *profileEnded

	mu     sync.Mutex
	proves map[string][]identity.Name
}

func (p *identifiersProofs) of(proofID string) []identity.Name {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.proves[proofID])
}

// open says whether a proof may still serve a call of the caller's.
func (p *identifiersProofs) open(ctx context.Context, a *identity.ProofAttempt) bool {
	return a != nil && a.SID == identity.CallerOf(ctx).SID && a.ProvedAtMs > 0 && a.UsedAtMs == 0 && a.ExpiresAtMs > p.now()
}

func (p *identifiersProofs) Proves(ctx context.Context, proofID string) ([]identity.Name, error) {
	a, err := p.rows.Get(ctx, identity.ProjectOf(ctx).ID, proofID)
	if err != nil || !p.open(ctx, a) {
		return nil, err
	}
	return p.of(proofID), nil
}

func (p *identifiersProofs) Take(ctx context.Context, proofID string) (identity.Proven, error) {
	project, caller := identity.ProjectOf(ctx).ID, identity.CallerOf(ctx)
	chain, err := p.rows.Chain(ctx, project, proofID)
	if err != nil {
		return identity.Proven{}, err
	}
	if len(chain) == 0 || !p.open(ctx, &chain[0]) {
		return identity.Proven{}, identity.Refuse(connect.CodeNotFound, refusal.ProofNotFound, "There is no such proof.")
	}
	if _, err := p.rows.Use(ctx, project, []string{proofID}, caller.UserID, caller.SID, p.now()); err != nil {
		return identity.Proven{}, err
	}
	return identity.Proven{Way: chain[0].Way, Source: chain[0].Source, Names: p.of(proofID), UserID: chain[0].UserID}, nil
}

func (p *identifiersProofs) Taken(ctx context.Context, proofID string) (*identity.Proven, error) {
	a, err := p.rows.Get(ctx, identity.ProjectOf(ctx).ID, proofID)
	if err != nil || a == nil || a.UsedAtMs == 0 || a.SID != identity.CallerOf(ctx).SID {
		return nil, err
	}
	return &identity.Proven{Way: a.Way, Source: a.Source, Names: p.of(proofID), UserID: a.UserID}, nil
}

func (p *identifiersProofs) Void(ctx context.Context, names ...identity.Name) (int, error) {
	for _, name := range names {
		p.ended.add(ctx, &p.ended.proofs, name.Value)
	}
	return p.rows.Void(ctx, identity.ProjectOf(ctx).ID, names, p.now())
}

// identifiersMoving moves the caller's own places in the real table, where the company allows it. Of a paused place it
// keeps by which identifier its holder wants to come back.
type identifiersMoving struct {
	w *heldWorld
	// refuses is what the company's rule says, or nil where it takes everything.
	refuses error
}

func (m *identifiersMoving) SetAddress(ctx context.Context, tenantID, identifierID string) (identity.Place, error) {
	if m.refuses != nil {
		return identity.Place{}, m.refuses
	}
	moved, err := m.w.db.Exec(ctx, `
		UPDATE tenant_memberships
		SET identifier_id = CASE status WHEN 'active' THEN $4 ELSE identifier_id END,
			asked_identifier_id = CASE status WHEN 'paused' THEN $4 ELSE asked_identifier_id END
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3 AND status IN ('active', 'paused')`,
		identity.ProjectOf(ctx).ID, tenantID, identity.CallerOf(ctx).UserID, identifierID)
	if err == nil && moved.RowsAffected() == 0 {
		return identity.Place{}, identity.Refuse(connect.CodePermissionDenied, refusal.MemberSuspended, "An admin suspended you.")
	}
	return identity.Place{TenantID: tenantID}, err
}

// identifiersAttaching attaches what was proved to an account a company made, where the company allows it. The account
// may have as many of a kind as an account of the project may.
type identifiersAttaching struct {
	*heldAttaching
	rows   *store.AttachedLogins
	proofs *identifiersProofs
	now    func() int64
	// refuses is what the company's rule says, or nil where it allows everything.
	refuses error
}

func (a *identifiersAttaching) Attach(ctx context.Context, userID, proofID string) (identity.AttachedLogin, error) {
	if a.refuses != nil {
		return identity.AttachedLogin{}, a.refuses
	}
	var login identity.AttachedLogin
	err := a.db.InTx(ctx, func(ctx context.Context) error {
		account, err := a.rows.LockAccount(ctx, identity.ProjectOf(ctx).ID, userID)
		if err != nil {
			return err
		}
		logins, err := a.Of(ctx, userID)
		if err != nil {
			return err
		}
		used, err := a.proofs.Taken(ctx, proofID)
		if err != nil {
			return err
		}
		if used != nil {
			at := slices.IndexFunc(logins, func(l identity.AttachedLogin) bool { return l.Value == used.Names[0].Value })
			if at < 0 {
				return errors.New("what the proof attached is not there")
			}
			login = logins[at]
			return nil
		}
		proven, err := a.proofs.Take(ctx, proofID)
		if err != nil {
			return err
		}
		logins = slices.DeleteFunc(logins, func(l identity.AttachedLogin) bool { return l.Kind != proven.Names[0].Kind })
		if at := slices.IndexFunc(logins, func(l identity.AttachedLogin) bool { return l.Value == proven.Names[0].Value }); at >= 0 {
			login = logins[at]
			return nil
		}
		ways := identity.ProjectOf(ctx).Ways
		if most := map[string]int{identity.KindEmail: ways.MaxEmails, identity.KindPhone: ways.MaxPhones}; len(logins) >= most[proven.Names[0].Kind] {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedTooMany, "This account has as many as it may have.")
		}
		login = identity.AttachedLogin{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: account.TenantID, UserID: userID,
			Kind: proven.Names[0].Kind, Value: proven.Names[0].Value, AddedAtMs: a.now(), LastUsedAtMs: a.now(),
		}
		_, err = a.rows.Insert(ctx, login)
		return err
	})
	return login, err
}

func (a *identifiersAttaching) Of(ctx context.Context, userIDs ...string) ([]identity.AttachedLogin, error) {
	unusedMs := int64(identity.ProjectOf(ctx).Ways.AttachedUnusedDays) * profileDay
	return a.rows.OfAccounts(ctx, identity.ProjectOf(ctx).ID, userIDs, a.now()-unusedMs)
}

func (a *identifiersAttaching) Remove(ctx context.Context, tenantID, userID, id, _ string) error {
	_, err := a.rows.DeleteOne(ctx, identity.ProjectOf(ctx).ID, tenantID, userID, id)
	return err
}

// identifiersWaiting keeps for whom an address was free.
type identifiersWaiting struct {
	identity.Waiting
	mu   sync.Mutex
	came []identifiersCame
}

// identifiersCame is an address that a company's joiner may have waited for.
type identifiersCame struct{ TenantID, Address string }

func (a *identifiersWaiting) Arrived(ctx context.Context, tenantID string, address identity.Name) error {
	store.After(ctx, func(context.Context) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.came = append(a.came, identifiersCame{TenantID: tenantID, Address: address.Value})
	})
	return nil
}

func (a *identifiersWaiting) all() []identifiersCame {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.came)
}

// identifiersApps keeps whose apps were asked again, and why.
type identifiersApps struct {
	identity.Apps
	mu    sync.Mutex
	again []identifiersAgain
}

type identifiersAgain struct{ UserID, Why string }

func (a *identifiersApps) Recheck(ctx context.Context, _, userID, why string) (int, error) {
	store.After(ctx, func(context.Context) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.again = append(a.again, identifiersAgain{UserID: userID, Why: why})
	})
	return 0, nil
}

func (a *identifiersApps) all() []identifiersAgain {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.again)
}
