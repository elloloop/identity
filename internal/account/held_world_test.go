package account

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// heldWorld is the service of a profileWorld with sessions, places and attached logins in the real tables, where what a
// company takes back and what an account leaves behind can be looked for.
type heldWorld struct {
	*profileWorld
	opened   *store.Sessions
	attached *heldAttaching
}

// newHeldWorld makes the service in a project of its own.
func newHeldWorld(t *testing.T) (*heldWorld, context.Context) {
	t.Helper()
	w := &heldWorld{attached: &heldAttaching{}}
	base, ctx := newProfileWorld(t, func(d *Deps) {
		d.Ending = heldEnding{w: w}
		d.Members = heldMembers{profileMembers: profileMembers{db: d.DB}, w: w}
		d.Attaching = w.attached
		w.attached.db = d.DB
	})
	w.profileWorld, w.opened = base, store.NewSessions(base.db)
	return w, ctx
}

// heldIn runs a function of the service as its callers do, in a transaction that has the account locked, and returns
// what it answers.
func heldIn[T any](ctx context.Context, w *heldWorld, userID string, do func(ctx context.Context) (T, error)) (T, error) {
	var got T
	err := w.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := w.s.Lock(ctx, userID); err != nil {
			return err
		}
		var err error
		got, err = do(ctx)
		return err
	})
	return got, err
}

// passkey gives an account a passkey with this credential.
func (w *heldWorld) passkey(ctx context.Context, t *testing.T, userID, credentialID string) {
	t.Helper()
	added, err := w.s.d.Passkeys.Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, CredentialID: credentialID, UserID: userID,
		PublicKey: "a public key", CreatedAtMs: profileStart - profileDay,
	})
	require.NoError(t, err)
	require.True(t, added)
}

// passkeys reads the credentials of the passkeys of an account, in the order of the alphabet.
func (w *heldWorld) passkeys(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	rows, err := w.s.d.Passkeys.Of(ctx, userID)
	require.NoError(t, err)
	credentials := make([]string, len(rows))
	for i, row := range rows {
		credentials[i] = row.CredentialID
	}
	slices.Sort(credentials)
	return credentials
}

func (w *heldWorld) password(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	require.NoError(t, w.s.d.Users.SetPassword(ctx, userID, "a hash", false, profileStart-profileDay))
}

// authenticator gives an account an authenticator that is asked for at every sign-in.
func (w *heldWorld) authenticator(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	w.giveAuthenticator(ctx, t, userID)
	require.NoError(t, w.s.d.Users.SetTwoSteps(ctx, userID, true, profileStart-profileDay))
}

// heldWay is one way of an account: a kind of the door's, and which one where there may be several.
type heldWay struct{ kind, id string }

// counts says that a way of an account counts as a company's.
func (w *heldWorld) counts(ctx context.Context, t *testing.T, userID, tenantID string, ways ...heldWay) {
	t.Helper()
	for _, way := range ways {
		require.NoError(t, w.s.mark(ctx, userID, way.kind, way.id, tenantID))
	}
}

// counted reads which ways of an account count as a company's, and which company's.
func (w *heldWorld) counted(ctx context.Context, t *testing.T, userID string) map[heldWay]string {
	t.Helper()
	marks, err := w.s.d.Marks.Of(ctx, userID)
	require.NoError(t, err)
	of := make(map[heldWay]string, len(marks))
	for _, mark := range marks {
		of[heldWay{kind: mark.Kind, id: mark.CredentialID}] = mark.TenantID
	}
	return of
}

// session signs an account in with these proofs, and returns the session's name.
func (w *heldWorld) session(ctx context.Context, t *testing.T, userID string, proved ...identity.SessionProof) string {
	t.Helper()
	project, sid, now := identity.ProjectOf(ctx).ID, "sid-"+identity.NewID(), w.clock.Load()
	require.NoError(t, w.opened.Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: project, SID: sid, UserID: userID, CreatedAtMs: now,
	}))
	proofs := slices.Clone(proved)
	for i := range proofs {
		proofs[i].ProjectID, proofs[i].SID, proofs[i].AttemptID, proofs[i].ProvedAtMs = project, sid, identity.NewID(), now
	}
	require.NoError(t, w.s.d.Proved.Insert(ctx, proofs))
	return sid
}

// heldCode is a proof made with a code that went to an address or a number.
func heldCode(identifierID string) identity.SessionProof {
	return identity.SessionProof{IdentifierID: identifierID, Way: identity.WayEmailCode}
}

// heldKey is a proof made with a passkey.
func heldKey(credentialID string) identity.SessionProof {
	return identity.SessionProof{CredentialID: credentialID, Way: identity.WayPasskey, TwoSteps: true}
}

// endedFor says why a session ended, or nothing where it goes on.
func (w *heldWorld) endedFor(ctx context.Context, t *testing.T, sid string) string {
	t.Helper()
	row, err := w.opened.Get(ctx, sid)
	require.NoError(t, err)
	require.NotNil(t, row)
	require.Equal(t, row.RevokedAtMs > 0, row.EndedWhy != "")
	return row.EndedWhy
}

// link mails an account a link that sets a password, to the address with this value, and returns what it is found by.
func (w *heldWorld) link(ctx context.Context, t *testing.T, userID, address string) string {
	t.Helper()
	hash := "the digest of " + identity.NewID()
	require.NoError(t, w.s.d.Resets.Insert(ctx, store.PasswordResetToken{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: hash, UserID: userID, Address: address,
		CreatedAtMs: profileStart - profileDay, ExpiresAtMs: profileStart + profileDay,
	}))
	return hash
}

// linkWorks says whether a link can still set a password.
func (w *heldWorld) linkWorks(ctx context.Context, t *testing.T, hash string) bool {
	t.Helper()
	row, err := w.s.d.Resets.ByHash(ctx, hash)
	require.NoError(t, err)
	require.NotNil(t, row)
	return row.ConsumedAtMs == 0
}

// attach puts a login into the tables that is attached to an account a company made, and returns its id.
func (w *heldWorld) attach(ctx context.Context, t *testing.T, tenantID, userID, kind, value string) string {
	t.Helper()
	id := identity.NewID()
	_, err := w.db.Exec(ctx, `
		INSERT INTO attached_logins (id, project_id, tenant_id, user_id, kind, value, added_at_ms, last_used_at_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`,
		id, identity.ProjectOf(ctx).ID, tenantID, userID, kind, value, profileStart-profileDay)
	require.NoError(t, err)
	return id
}

// row reads an identifier as it is in the tables, live or not.
func (w *heldWorld) row(ctx context.Context, t *testing.T, id string) heldRow {
	t.Helper()
	var row heldRow
	require.NoError(t, w.db.QueryRow(ctx, `
		SELECT state, taken_back_reason, taken_back_by_tenant_id, taken_back_at_ms, is_main
		FROM identifiers WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id).
		Scan(&row.State, &row.Reason, &row.TenantID, &row.AtMs, &row.IsMain))
	return row
}

// lost gives an account an address that a company took back at a moment, and returns its id. With no company named its
// holder took it off.
func (w *heldWorld) lost(ctx context.Context, t *testing.T, userID, tenantID, address string, atMs int64) string {
	t.Helper()
	id := w.gives(ctx, t, userID, profileEmail(address))
	ended, err := w.s.d.Identifiers.End(ctx, []string{id}, takenByAddress, tenantID, atMs)
	require.NoError(t, err)
	require.Len(t, ended, 1)
	return id
}

// heldRow is what an identifier's row says of how it is and how it ended.
type heldRow struct {
	State    string
	Reason   string
	TenantID string
	AtMs     int64
	IsMain   bool
}

// placeOf reads by which identifier an account has its place in a company, or an empty id where it has none.
func (w *heldWorld) placeOf(ctx context.Context, t *testing.T, tenantID, userID string) string {
	t.Helper()
	return profileRead[string](ctx, t, w.db, `
		SELECT COALESCE(max(identifier_id), '') FROM tenant_memberships
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`, identity.ProjectOf(ctx).ID, tenantID, userID)
}

// heldValues are the values of some identifiers, in the order of the alphabet.
func heldValues(rows []identity.Identifier) []string {
	values := make([]string, len(rows))
	for i, row := range rows {
		values[i] = row.Value
	}
	slices.Sort(values)
	return values
}

// keepsDigests gives the project of ctx the setting under which it keeps work addresses as digests. keys are the names of
// the keys that make them, the newest first, and newest is the number of that one.
func (w *heldWorld) keepsDigests(ctx context.Context, newest int32, keys ...string) context.Context {
	w.digests.keys, w.digests.newest = keys, newest
	w.s.d.Digests = heldDigests{profileDigests: w.digests}
	project := identity.ProjectOf(ctx)
	project.Ways.AddressesKept = keptDigestOfWork
	return identity.WithProject(ctx, project)
}

// heldDigest is an address as a key keeps it.
func heldDigest(key, address string) string { return key + ":" + strings.ReplaceAll(address, "@", "#") }

// heldDigests makes digests with no "@" in them, as no real one has one.
type heldDigests struct{ *profileDigests }

func (d heldDigests) Digests(ctx context.Context, value string) (forms []string, newest int32, err error) {
	return d.profileDigests.Digests(ctx, strings.ReplaceAll(value, "@", "#"))
}

// heldEnding ends sessions in the real tables.
type heldEnding struct {
	Ending
	w *heldWorld
}

func (e heldEnding) Sessions(ctx context.Context, _, userID string, end identity.End) (int, error) {
	ended, err := e.w.opened.EndOf(ctx, userID, end.Why, e.w.clock.Load())
	if err != nil {
		return 0, err
	}
	store.After(ctx, func(context.Context) { e.w.sessions.endAll(userID, end) })
	return len(ended), nil
}

func (e heldEnding) Unproved(ctx context.Context, _ string, ids []string, end identity.End) (int, error) {
	lost, err := e.w.s.d.Proved.DropMadeWith(ctx, ids)
	if err != nil {
		return 0, err
	}
	var over []string
	for _, session := range lost {
		if !session.Left {
			over = append(over, session.SID)
		}
	}
	ended, err := e.w.opened.End(ctx, over, end.Why, e.w.clock.Load())
	return len(ended), err
}

func (e heldEnding) Joined(ctx context.Context, _, goesID, staysID string) error {
	return e.w.s.d.Proved.MoveTo(ctx, goesID, staysID)
}

// heldMembers ends and moves places in the real table. It leaves no company without an owner who can sign in.
type heldMembers struct {
	profileMembers
	w *heldWorld
}

func (m heldMembers) End(ctx context.Context, tenantID, userID string) error {
	owners, err := m.w.s.d.Places.Owners(ctx, identity.ProjectOf(ctx).ID, tenantID, m.w.clock.Load())
	if err != nil {
		return err
	}
	if len(owners) == 1 && owners[0] == userID {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberLastOwner, "Make somebody else the owner first.")
	}
	return m.profileMembers.End(ctx, tenantID, userID)
}

func (m heldMembers) Move(ctx context.Context, tenantID, userID, identifierID string) error {
	moved, err := m.db.Exec(ctx, `
		UPDATE tenant_memberships SET identifier_id = $4
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3 AND status = 'active'`,
		identity.ProjectOf(ctx).ID, tenantID, userID, identifierID)
	if err == nil && moved.RowsAffected() != 1 {
		return errors.New("the account has no place there")
	}
	return err
}

// heldAttaching deletes attached logins from the real table, and keeps whose it was asked for.
type heldAttaching struct {
	Attaching
	db *store.DB

	mu      sync.Mutex
	dropped []identity.Dropped
}

func (a *heldAttaching) Drop(ctx context.Context, which identity.Dropped) (int, error) {
	gone, err := a.db.Exec(ctx, `DELETE FROM attached_logins WHERE project_id = $1 AND user_id = $2`,
		which.ProjectID, which.UserID)
	if err != nil {
		return 0, err
	}
	store.After(ctx, func(context.Context) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.dropped = append(a.dropped, which)
	})
	return int(gone.RowsAffected()), nil
}

// asked returns whose attached logins were to be deleted, once for each time.
func (a *heldAttaching) asked() []identity.Dropped {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.dropped)
}
