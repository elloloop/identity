package member

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// incompanyKeeps is how many days a password still finds an account by an address that was taken back.
const incompanyKeeps = 30

// incompanyWorld is a placesBench in which people also have passkeys, passwords, sessions, app passwords and
// invitations. All of them are rows. What the other areas do with them is played over those rows, so a test sees what
// is left, and what would be undone.
type incompanyWorld struct {
	*placesBench
	marks    *store.CredentialsUnderTenant
	sessions *store.Sessions
	steps    *store.SessionProofs
	passkeys *store.Passkeys

	// gate plays who may sign up, and with what.
	gate *madeWorld
	// ages is what asking for somebody's age is answered with.
	ages error
	// arrives is what happens once a name is free for whoever waits for it.
	arrives func(ctx context.Context, tenantID string, name identity.Name) error

	guard   sync.Mutex
	proofs  map[string]*incompanyProof
	closed  map[string]bool
	parents map[string]string
	// old are the sessions in which a way of the account's own was proved too long ago to change what opens it.
	old map[string]bool
}

// incompanyProof is a proof somebody finished: the session it was made in, and the names it proved.
type incompanyProof struct {
	sid   string
	names []identity.Name
	used  bool
	void  bool
}

func newIncompanyWorld(t *testing.T, change ...func(*pgxpool.Config)) *incompanyWorld {
	t.Helper()
	b := newPlacesBench(t, change...)
	b.ctx = identity.WithProject(b.ctx, identity.Project{ID: b.project, Ways: identity.ProjectWays{
		Allowed:         []string{identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider},
		AddressesListed: true, Times: identity.Times{NewAddressDays: incompanyKeeps, SetupCodeSeconds: 3600},
	}})
	meters, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	w := &incompanyWorld{
		placesBench: b, marks: store.NewCredentialsUnderTenant(b.db), sessions: store.NewSessions(b.db),
		steps: store.NewSessionProofs(b.db), passkeys: store.NewPasskeys(b.db),
		gate:   &madeWorld{db: b.db, refuses: map[string]error{}, asked: map[string]int{}},
		proofs: map[string]*incompanyProof{}, closed: map[string]bool{}, parents: map[string]string{}, old: map[string]bool{},
	}
	w.gate.clock.Store(placesNow)
	d := &b.s.d
	d.TenantInvitations, d.ProductInvitations = store.NewTenantInvitations(b.db), store.NewUserInvitations(b.db)
	d.People, d.Accounts = incompanyPeople{placesPeople: placesPeople{b: b}, w: w}, incompanyAccounts{w: w}
	d.Proofs, d.Sessions = incompanyProofs{w: w}, incompanySessions{w: w}
	d.Ending, d.Proving = incompanyEnding{w: w}, incompanyEnding{w: w}
	d.Passes, d.Waiting, d.Children = incompanyPasses{w: w}, incompanyWaiting{w: w}, incompanyChildren{w: w}
	d.Events = incompanyEvents{placesEvents: placesEvents{b: b}, once: event.New(event.Deps{
		DB: b.db, Deliveries: store.NewEventDeliveries(b.db), Listeners: store.NewWebhookSubscriptions(b.db),
		Audits: store.NewAuditEvents(b.db), Requests: store.NewClientRequests(b.db), Meters: meters, Log: zap.NewNop(),
	})}
	d.Access, d.Ages = incompanyAccess{madeAccess: &madeAccess{madeWorld: w.gate}}, incompanyAges{w: w}
	d.Passwords, d.Assurance = &madePasswords{madeWorld: w.gate}, incompanyAssurance{w: w}
	d.Verifier, d.Relay = &madeVerifier{madeWorld: w.gate}, &madeRelay{madeWorld: w.gate}
	return w
}

// by is the context of a call that somebody makes from a session of theirs.
func (w *incompanyWorld) by(userID, sid string) context.Context {
	return identity.WithCaller(w.ctx, identity.Caller{
		Procedure: "/identity.v1.TenantService/Call", UserID: userID, SID: sid, ProjectID: w.project,
	})
}

// named adds an identifier that is no plain address of its own, changed by change, and returns its id. An alias is one
// whose value is on the main domain, and a sign-in at a provider one whose address is what the provider says.
func (w *incompanyWorld) named(userID, kind, value, address string, change ...func(*identity.Identifier)) string {
	w.t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	row := identity.Identifier{
		ID: w.id(kind + ":" + value), ProjectID: w.project, UserID: userID, Kind: kind, Value: value, Address: address, Domain: domain,
		Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: placesNow, ProvedAtMs: placesNow,
	}
	if kind == identity.KindProvider {
		row.Source = "google"
	}
	for _, c := range change {
		c(&row)
	}
	added, err := w.ids.Insert(w.ctx, row)
	require.NoError(w.t, err)
	require.True(w.t, added)
	return row.ID
}

// madeBy adds an account that a company made, which signs in with a username.
func (w *incompanyWorld) madeBy(tenantID, name, username string) string {
	w.t.Helper()
	w.account(identity.User{ID: w.id(name), Name: name, Kind: identity.UserKindHuman, ManagedByTenantID: tenantID})
	w.named(w.id(name), identity.KindUsername, username, "")
	return w.id(name)
}

// under marks something of an account as a company's way.
func (w *incompanyWorld) under(tenantID, userID, kind, credentialID string) {
	w.t.Helper()
	require.NoError(w.t, w.marks.Set(w.ctx, identity.CredentialUnderTenant{
		ProjectID: w.project, UserID: userID, Kind: kind, CredentialID: credentialID, TenantID: tenantID, AddedAtMs: placesNow,
	}))
}

// asksRelease marks an address as one that was added under a company, and asks the company to let the account go by it.
func (w *incompanyWorld) asksRelease(tenantID, userID, identifierID string, atMs int64) {
	w.t.Helper()
	w.under(tenantID, userID, door.HeldIdentifier, identifierID)
	w.askAgain(tenantID, userID, identifierID, atMs)
}

// askAgain keeps when an address asked to be let go, or takes the ask back with 0.
func (w *incompanyWorld) askAgain(tenantID, userID, identifierID string, atMs int64) {
	w.t.Helper()
	asked, err := w.marks.AskRelease(w.ctx, userID, identifierID, tenantID, atMs)
	require.NoError(w.t, err)
	require.True(w.t, asked)
}

// marked returns what of an account counts as a company's way.
func (w *incompanyWorld) marked(userID string) []string {
	w.t.Helper()
	rows, err := w.marks.Of(w.ctx, userID)
	require.NoError(w.t, err)
	texts := []string{}
	for _, row := range rows {
		texts = append(texts, strings.TrimSpace(row.Kind+" "+w.short(row.CredentialID)))
	}
	slices.Sort(texts)
	return texts
}

// passkey adds a passkey to an account, and returns its credential id.
func (w *incompanyWorld) passkey(userID, name string) string {
	w.t.Helper()
	added, err := w.passkeys.Insert(w.ctx, store.Passkey{
		ID: w.id(name), ProjectID: w.project, CredentialID: w.id(name), UserID: userID, PublicKey: "key", CreatedAtMs: placesNow,
	})
	require.NoError(w.t, err)
	require.True(w.t, added)
	return w.id(name)
}

// keys returns the names of the passkeys an account has.
func (w *incompanyWorld) keys(userID string) []string {
	w.t.Helper()
	rows, err := w.passkeys.Of(w.ctx, userID)
	require.NoError(w.t, err)
	names := []string{}
	for _, row := range rows {
		names = append(names, w.short(row.CredentialID))
	}
	slices.Sort(names)
	return names
}

// password gives an account a password.
func (w *incompanyWorld) password(userID string) {
	w.t.Helper()
	require.NoError(w.t, w.users.SetPassword(w.ctx, userID, "a hash", false, placesNow))
}

// signIn opens a session of an account that was proved by these identifiers and passkeys, or by a password where there
// is none, and returns its sid.
func (w *incompanyWorld) signIn(userID, name string, madeWith ...identity.SessionProof) string {
	w.t.Helper()
	sid := w.id(name)
	require.NoError(w.t, w.sessions.Insert(w.ctx, store.SessionRow{
		ID: sid, ProjectID: w.project, SID: sid, UserID: userID, CreatedAtMs: placesNow,
	}))
	if len(madeWith) == 0 {
		madeWith = []identity.SessionProof{{Way: identity.WayPassword}}
	}
	for i := range madeWith {
		madeWith[i].ProjectID, madeWith[i].SID, madeWith[i].ProvedAtMs = w.project, sid, placesNow
		madeWith[i].AttemptID = sid + "/" + string(rune('a'+i))
	}
	require.NoError(w.t, w.steps.Insert(w.ctx, madeWith))
	return sid
}

// incompanyCode is a step made with a code to an address, and incompanyKey one made with a passkey.
func incompanyCode(identifierID string) identity.SessionProof {
	return identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: identifierID}
}

func incompanyKey(credentialID string) identity.SessionProof {
	return identity.SessionProof{Way: identity.WayPasskey, CredentialID: credentialID}
}

// ended returns why a session ended, or nothing for one that goes on.
func (w *incompanyWorld) ended(sid string) string {
	w.t.Helper()
	row, err := w.sessions.Get(w.ctx, sid)
	require.NoError(w.t, err)
	require.NotNil(w.t, row)
	return row.EndedWhy
}

// appPassword adds an app password that goes with an address.
func (w *incompanyWorld) appPassword(name, userID, identifierID string) {
	w.t.Helper()
	_, err := w.db.Exec(w.ctx, `
		INSERT INTO app_passwords (id, project_id, user_id, identifier_id, name, resource, secret_sha256, created_at_ms)
		VALUES ($2, $1, $3, $4, 'a mail program', 'mail', sha256(convert_to($2, 'UTF8')), $5)`,
		w.project, w.id(name), userID, identifierID, placesNow)
	require.NoError(w.t, err)
}

// works says whether an app password still opens anything.
func (w *incompanyWorld) works(name string) bool {
	w.t.Helper()
	var works bool
	require.NoError(w.t, w.db.QueryRow(w.ctx, `
		SELECT EXISTS (SELECT 1 FROM app_passwords WHERE project_id = $1 AND id = $2 AND ended_at_ms = 0)`,
		w.project, w.id(name)).Scan(&works))
	return works
}

// invite adds an open invitation to an address, changed by change, and returns it with its token. Its link is only in
// the mail, and it lasts for a week.
func (w *incompanyWorld) invite(tenantID, address, invitedBy, role string, change ...func(*identity.TenantInvitation)) (identity.TenantInvitation, string) {
	w.t.Helper()
	token, hash := newToken()
	row := identity.TenantInvitation{
		ID: tenantID + "/to/" + address, ProjectID: w.project, TenantID: tenantID, TokenHash: hash, Email: address, InvitedBy: invitedBy,
		Role: role, Status: identity.InvitationPending, ExpiresAtMs: placesNow + 7*placesDay, CreatedAtMs: placesNow, TokenOnlyInEmail: true,
	}
	for _, c := range change {
		c(&row)
	}
	require.NoError(w.t, w.s.d.TenantInvitations.Insert(w.ctx, row))
	return row, token
}

// became returns the status of an invitation.
func (w *incompanyWorld) became(invitationID string) string {
	w.t.Helper()
	row, err := w.s.d.TenantInvitations.Get(w.ctx, w.project, invitationID)
	require.NoError(w.t, err)
	require.NotNil(w.t, row)
	return row.Status
}

// productInvites adds an invitation of the product itself to an address, and productAsks says whether it is there.
func (w *incompanyWorld) productInvites(address string) {
	w.t.Helper()
	put, err := w.s.d.ProductInvitations.Put(w.ctx, store.UserInvitation{
		ID: w.id("product/" + address), ProjectID: w.project, TokenHash: tokenHash(w.id(address)), Email: address,
		InvitedBy: "system", Role: "member", ExpiresAtMs: placesNow + placesDay, CreatedAtMs: placesNow,
	})
	require.NoError(w.t, err)
	require.True(w.t, put)
}

func (w *incompanyWorld) productAsks(address string) bool {
	w.t.Helper()
	row, err := w.s.d.ProductInvitations.ByToken(w.ctx, w.project, tokenHash(w.id(address)))
	require.NoError(w.t, err)
	return row != nil
}

// proof adds a proof that somebody finished in a session, of addresses they can read.
func (w *incompanyWorld) proof(name, sid string, addresses ...string) string {
	w.t.Helper()
	made := &incompanyProof{sid: sid}
	for _, address := range addresses {
		typed, err := w.s.d.People.Typed(w.ctx, identity.KindEmail, address)
		require.NoError(w.t, err)
		made.names = append(made.names, typed)
	}
	w.guard.Lock()
	defer w.guard.Unlock()
	w.proofs[w.id(name)] = made
	return w.id(name)
}

// isVoid says whether a proof was made to count for nothing.
func (w *incompanyWorld) isVoid(proofID string) bool {
	w.guard.Lock()
	defer w.guard.Unlock()
	return w.proofs[proofID].void
}

// has returns the live names of an account, each with its state where that is not active.
func (w *incompanyWorld) has(userID string) []string {
	w.t.Helper()
	rows, err := w.ids.Of(w.ctx, userID)
	require.NoError(w.t, err)
	names := []string{}
	for _, row := range rows {
		text := row.Value
		if row.State != identity.IdentifierActive {
			text += " " + row.State
		}
		names = append(names, text)
	}
	slices.Sort(names)
	return names
}

// hangsOn is the short name of an address of the world, and what an address that a call added says.
func (w *incompanyWorld) hangsOn(userID, identifierID string) string {
	w.t.Helper()
	if short := w.short(identifierID); short != identifierID {
		return short
	}
	row, err := w.ids.ByID(w.ctx, userID, identifierID)
	require.NoError(w.t, err)
	require.NotNil(w.t, row)
	return row.Value
}

// at returns a place in few words: the role, the status, why it is paused, and the name it hangs on. It is empty for
// somebody who has none.
func (w *incompanyWorld) at(tenantID, userID string) string {
	w.t.Helper()
	place := w.read(tenantID, userID)
	if place == nil {
		return ""
	}
	words := []string{place.Role, place.Status}
	if place.PausedReason != "" {
		words = append(words, place.PausedReason)
	}
	if place.IdentifierID != "" {
		words = append(words, w.hangsOn(userID, place.IdentifierID))
	}
	return strings.Join(words, " ")
}

// isThere says whether an account exists.
func (w *incompanyWorld) isThere(userID string) bool {
	w.t.Helper()
	u, err := w.users.Get(w.ctx, userID)
	require.NoError(w.t, err)
	return u != nil
}

// incompanyPeople plays the accounts area as the area of members sees it.
type incompanyPeople struct {
	placesPeople
	w *incompanyWorld
}

func (p incompanyPeople) User(ctx context.Context, userID string) (*identity.User, error) {
	return p.w.users.Get(ctx, userID)
}

func (p incompanyPeople) Typed(ctx context.Context, kind, typed string) (identity.Name, error) {
	text := strings.ToLower(strings.TrimSpace(typed))
	if kind != identity.KindEmail {
		return identity.Name{Kind: kind, Value: text}, nil
	}
	value, reachable := emailaddr.Mailbox(text)
	if !reachable {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "This is no address.")
	}
	mailbox, domain, _ := strings.Cut(value, "@")
	control, err := p.w.domains.Control(ctx, domain)
	if err != nil {
		return identity.Name{}, err
	}
	if control != nil {
		domain = control.Domain.Domain
	}
	_, written, _ := strings.Cut(text, "@")
	return identity.Name{Kind: kind, Value: mailbox + "@" + domain, Address: text, Domain: written}, nil
}

func (p incompanyPeople) Naming(ctx context.Context, n identity.Name) ([]identity.Identifier, error) {
	if !store.Inside(ctx) {
		return nil, errors.New("who has a name was read outside the transaction of the change")
	}
	forms := slices.DeleteFunc([]string{n.Value, n.Address}, func(form string) bool { return form == "" })
	return p.w.ids.Naming(ctx, forms)
}

func (p incompanyPeople) SetAside(ctx context.Context, userID string, identifierIDs []string) ([]identity.Identifier, error) {
	return p.w.ids.SwitchOff(ctx, userID, identifierIDs, p.w.clock.Load())
}

func (p incompanyPeople) PutBack(ctx context.Context, userID string, identifierIDs []string) ([]identity.Identifier, error) {
	return p.w.ids.SwitchOn(ctx, userID, identifierIDs)
}

// HasWayIn counts a passkey, a name that signs in and is not a username, and a password with a username or with an
// address the account lost so lately that the password still finds it.
func (p incompanyPeople) HasWayIn(ctx context.Context, userID string) (bool, error) {
	ids, err := p.w.ids.Of(ctx, userID)
	if err != nil {
		return false, err
	}
	kept, err := p.w.marks.Credentials(ctx, userID)
	if err != nil {
		return false, err
	}
	has := func(kind string) bool {
		return slices.ContainsFunc(kept, func(c store.AccountCredential) bool { return c.Kind == kind })
	}
	if has(door.HeldPasskey) {
		return true, nil
	}
	for _, i := range ids {
		signsIn := i.Use == identity.ForSignIn && (i.State == identity.IdentifierActive || i.State == identity.IdentifierUnproved)
		if signsIn && (i.Kind != identity.KindUsername || has(door.HeldPassword)) {
			return true, nil
		}
	}
	if !has(door.HeldPassword) {
		return false, nil
	}
	since := p.w.clock.Load() - incompanyKeeps*placesDay
	lost, err := p.w.ids.Lost(ctx, userID, since)
	if err != nil {
		return false, err
	}
	for _, value := range lost {
		last, err := p.w.ids.LastHolder(ctx, []string{value}, since)
		if last == userID || err != nil {
			return err == nil, err
		}
	}
	return false, nil
}

func (p incompanyPeople) Asks(ctx context.Context, userID, tenantID string) ([]string, error) {
	return p.w.marks.Asks(ctx, userID, tenantID)
}

// LetGo makes one address the person's own, and ends the others that were added under the company and are not on a
// domain of its own.
func (p incompanyPeople) LetGo(ctx context.Context, userID, tenantID, identifierID string) ([]string, error) {
	if _, err := p.w.marks.Clear(ctx, userID, door.HeldIdentifier, identifierID); err != nil {
		return nil, err
	}
	marked, err := p.w.marks.Of(ctx, userID)
	if err != nil {
		return nil, err
	}
	live, err := p.w.ids.Controlled(ctx, userID)
	if err != nil {
		return nil, err
	}
	var off []string
	for _, i := range live {
		if i.TenantID != tenantID && slices.ContainsFunc(marked, func(m identity.CredentialUnderTenant) bool {
			return m.Kind == door.HeldIdentifier && m.CredentialID == i.ID && m.TenantID == tenantID
		}) {
			off = append(off, i.ID)
		}
	}
	if _, err := p.w.ids.End(ctx, off, "", "", p.w.clock.Load()); err != nil {
		return nil, err
	}
	for _, m := range marked {
		if m.Kind != door.HeldIdentifier {
			continue
		}
		if slices.Contains(off, m.CredentialID) {
			_, err = p.w.marks.Clear(ctx, userID, m.Kind, m.CredentialID)
		} else {
			_, err = p.w.marks.AskRelease(ctx, userID, m.CredentialID, tenantID, 0)
		}
		if err != nil {
			return nil, err
		}
	}
	return off, nil
}

func (p incompanyPeople) NextSetup(ctx context.Context, userID string) (int64, error) {
	return p.w.users.StartSetup(ctx, userID, false, p.w.clock.Load())
}

// incompanyAccounts plays the accounts area as every area sees it.
type incompanyAccounts struct {
	identity.Accounts
	w *incompanyWorld
}

func (a incompanyAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	rows, err := a.w.ids.Holders(ctx, []identity.Name{n}, false)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

func (a incompanyAccounts) Make(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	if !store.Inside(ctx) {
		return nil, errors.New("an account was made outside a transaction")
	}
	u := identity.User{
		ID: identity.NewID(), Name: n.Profile.Name, Role: "member", Kind: identity.UserKindHuman, Status: identity.StatusActive,
		PasswordHash: n.PasswordHash, CreatedAt: time.UnixMilli(a.w.clock.Load()), UpdatedAt: time.UnixMilli(a.w.clock.Load()),
	}
	if err := a.w.users.Insert(ctx, u); err != nil {
		return nil, err
	}
	for _, name := range n.Names {
		if _, err := a.insert(ctx, u.ID, name, identity.ForSignIn, !n.Unproved); err != nil {
			return nil, err
		}
	}
	return &u, nil
}

func (a incompanyAccounts) Add(ctx context.Context, userID string, n identity.Name, use string) (identity.Identifier, error) {
	if !store.Inside(ctx) {
		return identity.Identifier{}, errors.New("a name was added outside a transaction")
	}
	held, err := a.Holder(ctx, n)
	if err != nil {
		return identity.Identifier{}, err
	}
	if held != nil && held.UserID != userID && held.State == identity.IdentifierUnproved {
		// Whoever proves an address takes it from an account that never did.
		if _, err := a.w.ids.End(ctx, []string{held.ID}, "", "", a.w.clock.Load()); err != nil {
			return identity.Identifier{}, err
		}
		held = nil
	}
	if held == nil {
		return a.insert(ctx, userID, n, use, true)
	}
	if held.UserID != userID {
		return identity.Identifier{}, incompanyHeld()
	}
	if held.State == identity.IdentifierUnproved || held.ProvedAtMs == 0 {
		now := a.w.clock.Load()
		if _, err := a.w.ids.Prove(ctx, held.ID, now, now); err != nil {
			return identity.Identifier{}, err
		}
		held.State, held.ProvedAtMs = identity.IdentifierActive, now
	}
	return *held, nil
}

func (a incompanyAccounts) insert(ctx context.Context, userID string, n identity.Name, use string, proved bool) (identity.Identifier, error) {
	now := a.w.clock.Load()
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: a.w.project, UserID: userID, Kind: n.Kind, Value: n.Value, Source: n.Source, Address: n.Address,
		Domain: n.Domain, Use: use, State: identity.IdentifierUnproved, AddedAtMs: now, ValueKeyVersion: n.KeyVersion,
	}
	if proved {
		row.State, row.ProvedAtMs = identity.IdentifierActive, now
	}
	added, err := a.w.ids.Insert(ctx, row)
	if err == nil && !added {
		err = incompanyHeld()
	}
	return row, err
}

func incompanyHeld() error {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Another account has this address.")
}

func (a incompanyAccounts) TakeBack(ctx context.Context, address identity.Name, tenantID, reason string) ([]identity.Identifier, error) {
	if err := a.w.fails["take back"]; err != nil {
		return nil, err
	}
	rows, err := a.w.s.d.People.Naming(ctx, address)
	if err != nil {
		return nil, err
	}
	gone, err := a.w.ids.End(ctx, identifierIDs(rows), reason, tenantID, a.w.clock.Load())
	if err != nil {
		return nil, err
	}
	for _, row := range gone {
		if err := a.w.marks.ClearGone(ctx, row.UserID); err != nil {
			return nil, err
		}
	}
	return gone, nil
}

func (a incompanyAccounts) DropUnder(ctx context.Context, userID, tenantID string) (int, error) {
	dropped, err := a.w.marks.DeleteOf(ctx, userID, tenantID)
	if err != nil {
		return 0, err
	}
	var gone []string
	for _, m := range dropped {
		switch m.Kind {
		case door.HeldPassword:
			err = a.w.users.SetPassword(ctx, userID, "", false, a.w.clock.Load())
		case door.HeldPasskey:
			gone = append(gone, m.CredentialID)
			_, err = a.w.passkeys.Delete(ctx, userID, m.CredentialID)
		case door.HeldIdentifier:
			gone = append(gone, m.CredentialID)
			_, err = a.w.ids.End(ctx, []string{m.CredentialID}, takenRemoved, tenantID, a.w.clock.Load())
		}
		if err != nil {
			return 0, err
		}
	}
	if _, err := a.w.s.d.Proving.Unproved(ctx, a.w.project, gone, identity.End{Why: wayTakenBack}); err != nil {
		return 0, err
	}
	return len(dropped), nil
}

func (a incompanyAccounts) Close(ctx context.Context, userID, why string) error {
	if _, err := a.w.users.Delete(ctx, userID, ""); err != nil {
		return err
	}
	return a.w.ask(ctx, "close", userID, why)
}

// incompanyEnding ends sessions, all of an account or those that nothing proves any more.
type incompanyEnding struct {
	identity.Ending
	w *incompanyWorld
}

func (e incompanyEnding) Sessions(ctx context.Context, _, userID string, end identity.End) (int, error) {
	if err := e.w.fails["end sessions"]; err != nil {
		return 0, err
	}
	ended, err := e.w.sessions.EndOf(ctx, userID, end.Why, e.w.clock.Load())
	return len(ended), err
}

func (e incompanyEnding) Unproved(ctx context.Context, _ string, ids []string, end identity.End) (int, error) {
	if err := e.w.fails["unproved"]; err != nil {
		return 0, err
	}
	lost, err := e.w.steps.DropMadeWith(ctx, ids)
	if err != nil {
		return 0, err
	}
	var sids []string
	for _, session := range lost {
		if !session.Left {
			sids = append(sids, session.SID)
		}
	}
	if len(sids) == 0 {
		return 0, nil
	}
	ended, err := e.w.sessions.End(ctx, sids, end.Why, e.w.clock.Load())
	return len(ended), err
}

// incompanyPasses plays the app passwords over their rows.
type incompanyPasses struct {
	identity.AppPasswords
	w *incompanyWorld
}

func (p incompanyPasses) End(ctx context.Context, identifierID string) (int, error) {
	if identifierID == "" {
		return 0, errors.New("the app passwords of no address were to end")
	}
	done, err := p.w.db.Exec(ctx, `
		UPDATE app_passwords SET ended_at_ms = $3 WHERE project_id = $1 AND identifier_id = $2 AND ended_at_ms = 0`,
		p.w.project, identifierID, p.w.clock.Load())
	return int(done.RowsAffected()), err
}

// incompanyWaiting plays the directory that waits for a name to be free.
type incompanyWaiting struct {
	identity.Waiting
	w *incompanyWorld
}

func (a incompanyWaiting) Arrived(ctx context.Context, tenantID string, address identity.Name) error {
	if err := a.w.ask(ctx, "arrived", tenantID, address.Value); err != nil {
		return err
	}
	if a.w.arrives != nil {
		return a.w.arrives(ctx, tenantID, address)
	}
	return nil
}

type incompanyChildren struct {
	Children
	w *incompanyWorld
}

func (c incompanyChildren) Manages(_ context.Context, parentID, childID string) (bool, error) {
	return c.w.parents[childID] == parentID, c.w.fails["manages"]
}

// incompanyAccess is madeAccess in a project that may also let nobody sign up by an invitation.
type incompanyAccess struct{ *madeAccess }

func (a incompanyAccess) InvitedSignUp(context.Context) (bool, error) {
	return a.refuses["invited_sign_up"] == nil, nil
}

type incompanyAges struct{ w *incompanyWorld }

func (a incompanyAges) Age(_ context.Context, bornMs *int64, _ string) (bool, error) {
	if bornMs != nil {
		return false, errors.New("nobody was asked for a birthday")
	}
	return false, a.w.ages
}

// incompanyAssurance takes one word of an app where a test says that the project asks for it.
type incompanyAssurance struct{ w *incompanyWorld }

func (a incompanyAssurance) Assured(_ context.Context, endpoint, token string) error {
	if endpoint != signUpAssured {
		return errors.New("the app's word for another call was asked for")
	}
	if token == "a person is there" {
		return nil
	}
	return a.w.fails["assured"]
}

// incompanyProofs plays the proofs area over the proofs a test made. A proof is used up, or void, once the transaction
// that did it is there to stay.
type incompanyProofs struct {
	identity.Proofs
	w *incompanyWorld
}

// find returns a proof as it is now, and whether there is one.
func (p incompanyProofs) find(proofID string) (incompanyProof, bool) {
	p.w.guard.Lock()
	defer p.w.guard.Unlock()
	made := p.w.proofs[proofID]
	if made == nil {
		return incompanyProof{}, false
	}
	return *made, true
}

func (p incompanyProofs) set(ctx context.Context, proofID string, change func(*incompanyProof)) {
	store.After(ctx, func(context.Context) {
		p.w.guard.Lock()
		defer p.w.guard.Unlock()
		change(p.w.proofs[proofID])
	})
}

func (p incompanyProofs) Take(ctx context.Context, proofID string) (identity.Proven, error) {
	if !store.Inside(ctx) {
		return identity.Proven{}, errors.New("a proof was used up outside the transaction of what it is for")
	}
	made, found := p.find(proofID)
	switch {
	case !found || made.void:
		return identity.Proven{}, identity.Refuse(connect.CodeNotFound, refusal.ProofNotFound, "There is no such proof.")
	case made.sid != identity.CallerOf(ctx).SID:
		return identity.Proven{}, identity.Refuse(connect.CodePermissionDenied, refusal.ProofOfAnotherSession, "This proof is somebody else's.")
	case made.used:
		return identity.Proven{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofUsed, "This proof was used.")
	}
	p.set(ctx, proofID, func(made *incompanyProof) { made.used = true })
	return identity.Proven{Way: identity.WayEmailCode, Names: made.names}, nil
}

func (p incompanyProofs) Rows(ctx context.Context, proofID, userID string) ([]identity.SessionProof, error) {
	made, found := p.find(proofID)
	if !found || made.sid != identity.CallerOf(ctx).SID {
		return nil, nil
	}
	var rows []identity.SessionProof
	for _, name := range made.names {
		holder, err := p.w.s.d.Accounts.Holder(ctx, name)
		if err != nil {
			return nil, err
		}
		if holder != nil && holder.UserID == userID {
			rows = append(rows, identity.SessionProof{
				ProjectID: p.w.project, AttemptID: proofID, IdentifierID: holder.ID, Way: identity.WayEmailCode, ProvedAtMs: p.w.clock.Load(),
			})
		}
	}
	return rows, nil
}

func (p incompanyProofs) Void(ctx context.Context, names ...identity.Name) (int, error) {
	if err := p.w.fails["void"]; err != nil {
		return 0, err
	}
	open := p.of(names)
	for _, proofID := range open {
		p.set(ctx, proofID, func(made *incompanyProof) { made.void = true })
	}
	return len(open), nil
}

// of returns the ids of the proofs that are not used up and proved one of the names.
func (p incompanyProofs) of(names []identity.Name) []string {
	p.w.guard.Lock()
	defer p.w.guard.Unlock()
	var found []string
	for proofID, made := range p.w.proofs {
		proves := slices.ContainsFunc(made.names, func(proved identity.Name) bool {
			return slices.ContainsFunc(names, func(n identity.Name) bool { return proved.Kind == n.Kind && proved.Value == n.Value })
		})
		if proves && !made.used {
			found = append(found, proofID)
		}
	}
	return found
}

// incompanySessions plays the sessions area. Every company lets a session in, but one of which a test says that its
// door asks for more.
type incompanySessions struct {
	identity.Sessions
	w *incompanyWorld
}

func (s incompanySessions) Places(ctx context.Context, sid string) ([]identity.Place, identity.Missing, error) {
	session, err := s.w.sessions.Get(ctx, sid)
	if err != nil {
		return nil, nil, err
	}
	if session == nil || session.EndedWhy != "" {
		return nil, nil, errors.New("there is no such session")
	}
	tenantIDs, err := s.w.s.d.Memberships.TenantIDs(ctx, s.w.project, identity.Places{UserID: session.UserID})
	if err != nil {
		return nil, nil, err
	}
	var places []identity.Place
	for _, tenantID := range tenantIDs {
		member, err := s.w.s.Member(ctx, tenantID, session.UserID)
		if err != nil {
			return nil, nil, err
		}
		places = append(places, identity.Place{
			TenantID: tenantID, Role: member.Role, Through: member.Through, Paused: member.Status == identity.PlacePaused,
			PausedReason: member.PausedReason, Suspended: member.Status == identity.PlaceSuspended,
		})
	}
	return places, nil, nil
}

// Own asks a session that was proved too long ago for a code to an address.
func (s incompanySessions) Own(_ context.Context, sid string, recent bool) (identity.Missing, error) {
	if err := s.w.fails["own"]; err != nil {
		return nil, err
	}
	if recent && s.w.old[sid] {
		return identity.Missing{{{Way: identity.WayEmailCode}}}, nil
	}
	return nil, nil
}

func (s incompanySessions) Enter(ctx context.Context, sid, tenantID string) (identity.Token, error) {
	if err := s.w.fails["enter"]; err != nil {
		return identity.Token{}, err
	}
	if s.w.closed[tenantID] {
		return identity.Token{}, identity.Refuse(connect.CodePermissionDenied, refusal.EntryMoreProof, "Show more.").
			Until(identity.Missing{{{Way: identity.WayPasskey}}})
	}
	return identity.Token{AccessToken: s.w.short(sid + " in " + tenantID), TenantID: tenantID}, nil
}

func (s incompanySessions) Add(ctx context.Context, sid string, proved []identity.SessionProof, tenantID string) (identity.Token, error) {
	for i := range proved {
		proved[i].SID = sid
	}
	if err := s.w.steps.Insert(ctx, proved); err != nil {
		return identity.Token{}, err
	}
	if s.w.closed[tenantID] {
		return identity.Token{AccessToken: s.w.short(sid)}, nil
	}
	return s.Enter(ctx, sid, tenantID)
}

func (s incompanySessions) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	if err := s.w.fails["open"]; err != nil {
		return identity.SignedIn{}, err
	}
	sid := identity.NewID()
	if err := s.w.sessions.Insert(ctx, store.SessionRow{
		ID: sid, ProjectID: s.w.project, SID: sid, UserID: n.UserID, CreatedAtMs: s.w.clock.Load(),
	}); err != nil {
		return identity.SignedIn{}, err
	}
	rows := slices.Clone(n.Proved)
	for i := range rows {
		rows[i].SID, rows[i].AttemptID = sid, identity.NewID()
	}
	if err := s.w.steps.Insert(ctx, rows); err != nil {
		return identity.SignedIn{}, err
	}
	return identity.SignedIn{UserID: n.UserID, SID: sid, TenantID: n.TenantID, NewAccount: n.NewAccount}, nil
}

// incompanyEvents keeps the events and lines of addresses and accounts beside those of places, and runs a call once by
// the real rows of requests.
type incompanyEvents struct {
	placesEvents
	once identity.Events
}

func (e incompanyEvents) Once(ctx context.Context, requestID string, request proto.Message, result any, do func(ctx context.Context) error) error {
	return e.once.Once(ctx, requestID, request, result, do)
}

func (e incompanyEvents) Write(ctx context.Context, events ...identity.Event) error {
	for _, one := range events {
		if strings.HasPrefix(one.Type, "member.") {
			if err := e.placesEvents.Write(ctx, one); err != nil {
				return err
			}
			continue
		}
		if err := e.b.fails["write"]; err != nil {
			return err
		}
		if one.ProjectID != e.b.project || !store.Inside(ctx) {
			return errors.New("an event was written for another project, or outside the transaction of its change")
		}
		incompanyKeep(ctx, e.b, &e.b.told.events, one.Type, one.TenantID, one.UserID, one.Address)
	}
	return nil
}

func (e incompanyEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	for _, line := range lines {
		if line.EventType == "member_changed" {
			if err := e.placesEvents.Audit(ctx, line); err != nil {
				return err
			}
			continue
		}
		if err := e.b.fails["audit"]; err != nil {
			return err
		}
		var said map[string]string
		if err := json.Unmarshal(line.Details, &said); err != nil {
			return err
		}
		if line.ProjectID != e.b.project || !line.Success || !store.Inside(ctx) {
			return errors.New("an audit line was written for another project, or outside the transaction of its change")
		}
		words := []string{line.TenantID, line.Target, line.EventType}
		for _, name := range slices.Sorted(maps.Keys(said)) {
			words = append(words, name+"="+said[name])
		}
		incompanyKeep(ctx, e.b, &e.b.told.lines, words...)
	}
	return nil
}

// incompanyKeep adds a text to one of the lists of what was told, once the transaction it was told in is there to stay.
func incompanyKeep(ctx context.Context, b *placesBench, list *[]string, words ...string) {
	store.After(ctx, func(context.Context) {
		b.mu.Lock()
		defer b.mu.Unlock()
		*list = append(*list, b.short(strings.Join(words, " ")))
	})
}
