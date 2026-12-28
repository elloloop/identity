package connect

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/passwords"
)

const (
	gateCallsSecret   = "the-secret-of-this-server"
	gateCallsPassword = "Correct-horse-7-battery"
	// gateCallsInside is the one host this server may not call.
	gateCallsInside = "inside.example.com"
	// gateCallsIdle is the session that proved nothing of late.
	gateCallsIdle = "idle"
)

// Who calls, by the token they send.
const (
	gateCallsAdmin    = "an admin of the product"
	gateCallsMember   = "a member of the product"
	gateCallsOwner    = "the product's owner, in the console"
	gateCallsResting  = "the product's owner, with nothing proved of late"
	gateCallsStranger = "the owner of the other product, in the console"
	gateCallsOperator = "a platform admin"
)

// gateCallsWorld is a server with its edge in front, and a client of it: whoever may not make a call is refused before
// a handler runs, as they are on any server.
type gateCallsWorld struct {
	db     *store.DB
	client identityconnect.IdentityServiceClient
	events *event.Service
	host   gate.Host
	// The owners of product may add listeners to it, and those of other may not.
	product, other, console, staff context.Context
	// operator is the account of the platform admin, or empty where the world is new and has none.
	operator string
	fresh    bool
	machines *gateCallsMachines
	sender   *gateCallsSender
	tokens   map[string]jwt.Claims
	// reason is why the last call was refused, or empty.
	reason string
}

func newGateCallsWorld(t *testing.T, db *store.DB, change ...func(w *gateCallsWorld)) *gateCallsWorld {
	t.Helper()
	w := &gateCallsWorld{
		db: db, product: storetest.Project(t, db), other: storetest.Project(t, db), console: storetest.Project(t, db),
		staff: storetest.Project(t, db), machines: &gateCallsMachines{db: db}, sender: &gateCallsSender{},
		tokens: map[string]jwt.Claims{},
	}
	w.host = gate.Host{
		ConsoleProjectID: identity.ProjectOf(w.console).ID, StaffProjectID: identity.ProjectOf(w.staff).ID, AdminSecret: gateCallsSecret,
	}
	for _, do := range change {
		do(w)
	}

	storetest.Accounts(w.product, t, db, 2)
	w.signIn(w.product, t, gateCallsAdmin, storetest.AccountID(w.product, 1), identity.RoleAdmin)
	w.signIn(w.product, t, gateCallsMember, storetest.AccountID(w.product, 2), identity.RoleMember)
	storetest.Accounts(w.console, t, db, 2)
	owner, stranger := storetest.AccountID(w.console, 1), storetest.AccountID(w.console, 2)
	w.owns(w.product, t, owner)
	w.owns(w.other, t, stranger)
	w.signIn(w.console, t, gateCallsOwner, owner, identity.RoleMember)
	w.signIn(w.console, t, gateCallsResting, owner, identity.RoleMember)
	w.signIn(w.console, t, gateCallsStranger, stranger, identity.RoleMember)
	resting := w.tokens[gateCallsResting]
	resting.SID = gateCallsIdle
	w.tokens[gateCallsResting] = resting
	if !w.fresh {
		w.operator = w.person(t, "olivia@acme.example")
		_, err := store.NewPlatformAdmins(db).Grant(w.staff, w.operator, "", 1000)
		require.NoError(t, err)
		w.signIn(w.staff, t, gateCallsOperator, w.operator, identity.RoleMember)
	}
	w.serve(t)
	return w
}

// gateCallsServed answers the calls of the gate, and no other.
type gateCallsServed struct {
	unbuilt
	gateCalls
}

// serve starts the server, and what it answers is asked over HTTP.
func (w *gateCallsWorld) serve(t *testing.T) {
	t.Helper()
	log := zap.NewNop()
	eventMeters, err := event.NewMeters(metricnoop.Meter{})
	require.NoError(t, err)
	w.events = event.New(event.Deps{
		DB: w.db, Deliveries: store.NewEventDeliveries(w.db), Listeners: store.NewWebhookSubscriptions(w.db),
		Audits: store.NewAuditEvents(w.db), Requests: store.NewClientRequests(w.db),
		Teller: gateCallsTeller{}, Projects: gateCallsProjects{}, Seals: gateCallsSeals{}, Hosts: gateCallsHosts{},
		Owners: gateCallsOwners{not: identity.ProjectOf(w.other).ID}, Sender: w.sender,
		Sending: event.Sending{On: true, FirstWaitMs: 1000, LongestWaitMs: 60_000, EveryMs: 1000, AtOnce: 10},
		Meters:  eventMeters, Log: log,
	})
	gateMeters, err := gate.NewMeters(metricnoop.Meter{})
	require.NoError(t, err)
	decides := gate.New(gate.Deps{
		DB: w.db, Reads: store.NewGateReads(w.db), PlatformAdmins: store.NewPlatformAdmins(w.db), Sessions: gateCallsSessions{},
		Passwords: gateCallsPasswords{w.db}, Accounts: gateCallsAccounts{db: w.db}, Projects: gateCallsProjects{}, Events: w.events,
		Asks: identity.Asks, Host: w.host, Meters: gateMeters, Log: log,
	})
	names, err := gate.NewNames(identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService"), identity.Asks)
	require.NoError(t, err)

	edge := NewEdge(EdgeDeps{Gate: decides, Names: names, Projects: gateCallsProjects{}, Offers: gateCallsOffers{}, Log: log})
	_, handler := identityconnect.NewIdentityServiceHandler(
		gateCallsServed{gateCalls: gateCalls{gate: decides, events: w.events, machines: w.machines}}, connect.WithInterceptors(edge))
	server := httptest.NewServer(w.verified(handler))
	t.Cleanup(server.Close)
	w.client = identityconnect.NewIdentityServiceClient(server.Client(), server.URL)
}

// verified stands where a server looks at the token of a request, and where it writes down how the request ended.
func (w *gateCallsWorld) verified(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		outcome := &observability.RequestOutcome{}
		ctx := identity.WithProject(observability.WithRequestOutcome(r.Context(), outcome), identity.ProjectOf(w.product))
		if token, sent := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); sent {
			claims, known := w.tokens[token]
			if !known {
				http.Error(rw, "nobody has this token", http.StatusInternalServerError)
				return
			}
			ctx = identity.WithProject(ctx, identity.Project{ID: claims.Project})
			ctx = middleware.WithVerified(ctx, middleware.Verified{Claims: &claims})
		}
		next.ServeHTTP(rw, r.WithContext(ctx))
		w.reason = outcome.Snapshot().RefusalCode
	})
}

// signIn gives an account of the project of ctx a role in that project, and a token that says so.
func (w *gateCallsWorld) signIn(ctx context.Context, t *testing.T, token, userID, role string) {
	t.Helper()
	_, err := w.db.Exec(ctx, `UPDATE users SET role = $3 WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, userID, role)
	require.NoError(t, err)
	w.brings(ctx, token, userID, role)
}

// brings gives an account of the project of ctx a token that says it has a role in that project.
func (w *gateCallsWorld) brings(ctx context.Context, token, userID, role string) {
	w.tokens[token] = jwt.Claims{
		Sub: userID, Kind: "human", Role: role, Project: identity.ProjectOf(ctx).ID, SID: "session of " + token,
		Opens: jwt.OpensAccount, AuthTime: time.Now().Unix(),
	}
}

// owns makes an account of the console the owner of the project of ctx.
func (w *gateCallsWorld) owns(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	_, err := w.db.Exec(ctx, `INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES ($1, $2, 'owner', 1)`,
		identity.ProjectOf(ctx).ID, userID)
	require.NoError(t, err)
}

// person adds somebody to the staff project who suits the platform admin role: their address is proved.
func (w *gateCallsWorld) person(t *testing.T, address string) string {
	t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	user, err := gateCallsAccounts{db: w.db}.Make(w.staff, identity.NewAccount{
		Names: []identity.Name{{Kind: identity.KindEmail, Value: address, Address: address, Domain: domain}}, ByAdmin: true,
	})
	require.NoError(t, err)
	_, err = w.db.Exec(w.staff, `UPDATE identifiers SET proved_at_ms = 1 WHERE project_id = $1 AND user_id = $2`,
		identity.ProjectOf(w.staff).ID, user.ID)
	require.NoError(t, err)
	return user.ID
}

// listener adds a listener to the project of ctx, for some types of events or for all.
func (w *gateCallsWorld) listener(ctx context.Context, t *testing.T, id string, atMs int64, types ...string) {
	t.Helper()
	added, err := store.NewWebhookSubscriptions(w.db).Insert(ctx, store.WebhookSubscription{
		ID: id, URL: "https://hooks.acme.example/" + id, EventTypes: append([]string{}, types...),
		SecretEnc:   gateCallsSealed(identity.ProjectOf(ctx).ID, "webhook_subscription:"+id, gateCallsSecretOf(id)),
		CreatedAtMs: atMs, SecretSetAtMs: atMs,
	}, 16)
	require.NoError(t, err)
	require.True(t, added)
}

// gateCallsSecretOf is what a listener that listener added starts with.
func gateCallsSecretOf(id string) string { return "whsec_of_" + id }

// listeners are the ids of the listeners the project of ctx has, the oldest first.
func (w *gateCallsWorld) listeners(ctx context.Context, t *testing.T) []string {
	t.Helper()
	rows, err := store.NewWebhookSubscriptions(w.db).Of(ctx)
	require.NoError(t, err)
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	return ids
}

// signedWith sends the next event of the project of ctx, and returns the secrets it was signed with.
func (w *gateCallsWorld) signedWith(ctx context.Context, t *testing.T) []string {
	t.Helper()
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		return w.events.Write(ctx, identity.Event{Type: "member.joined", TenantID: "acme", UserID: "alice"})
	}))
	w.sender.forget()
	_, err := w.events.Deliver(ctx)
	require.NoError(t, err)
	return w.sender.secrets()
}

// admins are the accounts with the platform admin role.
func (w *gateCallsWorld) admins(t *testing.T) []string {
	t.Helper()
	rows, err := store.NewPlatformAdmins(w.db).List(w.staff)
	require.NoError(t, err)
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.UserID
	}
	return ids
}

// people is how many accounts the staff project has.
func (w *gateCallsWorld) people(t *testing.T) int {
	t.Helper()
	var n int
	require.NoError(t, w.db.QueryRow(w.staff, `SELECT count(*) FROM users WHERE project_id = $1`,
		identity.ProjectOf(w.staff).ID).Scan(&n))
	return n
}

// opens says whether a password opens an account of the staff project.
func (w *gateCallsWorld) opens(t *testing.T, userID, password string) bool {
	t.Helper()
	var hash string
	require.NoError(t, w.db.QueryRow(w.staff, `SELECT password_hash FROM users WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(w.staff).ID, userID).Scan(&hash))
	return passwords.Verify(password, hash)
}

// gateCallsRequest is a request with a token, or with none.
func gateCallsRequest[Q any](token string, msg *Q) *connect.Request[Q] {
	req := connect.NewRequest(msg)
	if token != "" {
		req.Header().Set("Authorization", "Bearer "+token)
	}
	return req
}

// gateCallsSend makes one call, and returns what a client reads.
func gateCallsSend[Q, A any](
	t *testing.T, call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), token string, msg *Q,
) (*A, error) {
	t.Helper()
	res, err := call(t.Context(), gateCallsRequest(token, msg))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// first asks for the first platform admin with the server's secret, or with a wrong one.
func (w *gateCallsWorld) first(
	t *testing.T, secret string, msg *identitypb.CreateFirstPlatformAdminRequest,
) (*identitypb.CreateFirstPlatformAdminResponse, error) {
	t.Helper()
	req := gateCallsRequest("", msg)
	req.Header().Set(middleware.AdminAPISecretHeader, secret)
	res, err := w.client.CreateFirstPlatformAdmin(t.Context(), req)
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// refused checks what a client was answered, and why, which only the server writes down.
func (w *gateCallsWorld) refused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	require.Error(t, err)
	assert.Equal(t, code.String(), connect.CodeOf(err).String())
	assert.Equal(t, string(reason), w.reason)
}

// gateCallsSame checks that two messages are the same in every field.
func gateCallsSame(t *testing.T, want, got proto.Message) {
	t.Helper()
	assert.True(t, proto.Equal(want, got), "want %v\n got %v", want, got)
}

// gateCallsMachines makes non-human identities with one key each, as rows.
type gateCallsMachines struct {
	db *store.DB
	// err is what becomes of adding a key.
	err error
}

func (m *gateCallsMachines) Create(ctx context.Context, surface nonhuman.Surface, n nonhuman.NewIdentity) (nonhuman.Identity, error) {
	if surface != nonhuman.SurfaceOperator || !store.Inside(ctx) {
		return nonhuman.Identity{}, errors.New("the server's operators make it, in the transaction that makes its owner")
	}
	id, projectID := identity.NewID(), identity.ProjectOf(ctx).ID
	_, err := m.db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $3, 'non_human', $4, 1, 1)`, projectID, id, n.Name, n.OwnerUserID)
	if err != nil {
		return nonhuman.Identity{}, err
	}
	_, err = m.db.Exec(ctx, `INSERT INTO non_human_identity_states (project_id, identity_id) VALUES ($1, $2)`, projectID, id)
	return nonhuman.Identity{NonHumanAccount: store.NonHumanAccount{ID: id, Name: n.Name, OwnerUserID: n.OwnerUserID}}, err
}

func (m *gateCallsMachines) AddKey(ctx context.Context, surface nonhuman.Surface, n nonhuman.NewKey) (identity.NonHumanKey, error) {
	if m.err != nil {
		return identity.NonHumanKey{}, m.err
	}
	if surface != nonhuman.SurfaceOperator || !store.Inside(ctx) {
		return identity.NonHumanKey{}, errors.New("the server's operators add it, in the transaction that makes the identity")
	}
	key := identity.NonHumanKey{
		ProjectID: identity.ProjectOf(ctx).ID, ID: identity.NewID(), IdentityID: n.IdentityID, Name: n.Name, Algorithm: n.Algorithm,
		PublicKey: n.PublicKey, ExpiresAtMs: n.ExpiresAtMs,
	}
	_, err := m.db.Exec(ctx, `
		INSERT INTO non_human_identity_keys (project_id, id, identity_id, name, algorithm, public_key, created_by, first_added_by,
			first_added_at_ms, created_at_ms, expires_at_ms)
		VALUES ($1, $2, $3, $4, $5, $6, 'server', 'server', 1, 1, $7)`,
		key.ProjectID, key.ID, key.IdentityID, key.Name, key.Algorithm, key.PublicKey, key.ExpiresAtMs)
	return key, err
}

// gateCallsSender takes every event for the listener, and keeps the secret it would have been signed with.
type gateCallsSender struct {
	mu   sync.Mutex
	with []string
}

func (s *gateCallsSender) Deliver(_ context.Context, _ *events.Delivery, to events.Subscription) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.with = append(s.with, to.Secret)
	return nil
}

func (s *gateCallsSender) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.with = nil
}

// secrets are those of the events that were sent, in order of the alphabet.
func (s *gateCallsSender) secrets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(slices.Values(s.with))
}

// gateCallsSessions are sessions with everything proved, and one that proved nothing of late.
type gateCallsSessions struct{}

func (gateCallsSessions) Own(context.Context, string, bool) (identity.Missing, error) {
	return nil, nil
}

func (gateCallsSessions) Strong(_ context.Context, sid, _ string) (identity.Missing, error) {
	if sid == gateCallsIdle {
		return identity.Missing{{{Way: identity.WayPasskey}}}, nil
	}
	return nil, nil
}

// Held says that a hold the gate found is one, as nobody here proves another way.
func (gateCallsSessions) Held(context.Context, string) (bool, error) { return true, nil }

// gateCallsOffers offers each way that is missing, by its own name.
type gateCallsOffers struct{}

func (gateCallsOffers) Steps(_ context.Context, _ string, missing identity.Missing) ([]identity.Step, error) {
	steps := make([]identity.Step, len(missing))
	for i, needs := range missing {
		for _, need := range needs {
			steps[i] = append(steps[i], identity.Option{Need: need, Name: need.Way})
		}
	}
	return steps, nil
}

// gateCallsProjects serves every project by its id.
type gateCallsProjects struct{ identity.Projects }

func (gateCallsProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == "" {
		return nil, errors.New("there is no such project")
	}
	return identity.WithProject(ctx, identity.Project{ID: projectID}), nil
}

// gateCallsOwners says of every project but one that its owners may add listeners.
type gateCallsOwners struct{ not string }

func (o gateCallsOwners) MayAddListeners(ctx context.Context) (bool, error) {
	return identity.ProjectOf(ctx).ID != o.not, nil
}

// gateCallsHosts reaches every host but the one inside.
type gateCallsHosts struct{}

func (gateCallsHosts) CheckHost(_ context.Context, host string) error {
	if host == gateCallsInside {
		return errors.New("it is on the server's own network")
	}
	return nil
}

// gateCallsTeller tells nobody anything.
type gateCallsTeller struct{ identity.Teller }

func (gateCallsTeller) Tell(context.Context, string, identity.Told) error { return nil }

// gateCallsSeals seals a secret by writing before it what it is sealed for, so it opens for nothing else.
type gateCallsSeals struct{}

func gateCallsSealed(projectID, binding, secret string) string {
	return projectID + "|" + binding + "|" + secret
}

func (gateCallsSeals) HasKey() bool { return true }

func (gateCallsSeals) SealRecordSecret(projectID, binding, value string, _ time.Time) (string, error) {
	return gateCallsSealed(projectID, binding, value), nil
}

func (gateCallsSeals) OpenRecordSecret(projectID, binding, ciphertext string) (string, error) {
	secret, ok := strings.CutPrefix(ciphertext, gateCallsSealed(projectID, binding, ""))
	if !ok {
		return "", errors.New("it does not open")
	}
	return secret, nil
}

// gateCallsPasswords holds a password to the rule everybody has.
type gateCallsPasswords struct{ db *store.DB }

func (gateCallsPasswords) Fit(_ context.Context, password string, _ identity.Name) error {
	if issues := passwords.ValidateStrengthWithPolicy(password, passwords.StrengthPolicy{}); len(issues) > 0 {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordTooWeak, issues[0])
	}
	return nil
}

func (gateCallsPasswords) Hash(_ context.Context, password string) (string, error) {
	return passwords.Hash(password)
}

func (p gateCallsPasswords) Keep(ctx context.Context, userID, hash string) error {
	_, err := p.db.Exec(ctx, `UPDATE users SET password_hash = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, userID, hash)
	return err
}

// gateCallsAccounts makes accounts as an admin's are made: active, with an address nobody proved.
type gateCallsAccounts struct {
	identity.Accounts
	db *store.DB
}

func (a gateCallsAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	held, err := store.NewIdentifiers(a.db).Holders(ctx, []identity.Name{n}, false)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	return &held[0], nil
}

func (a gateCallsAccounts) Make(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	at := time.UnixMilli(1)
	user := identity.User{
		ID: identity.NewID(), Role: identity.RoleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman, CreatedAt: at, UpdatedAt: at,
	}
	if err := store.NewUsers(a.db).Insert(ctx, user); err != nil {
		return nil, err
	}
	for i, name := range n.Names {
		added, err := store.NewIdentifiers(a.db).Insert(ctx, identity.Identifier{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: user.ID, Kind: name.Kind, Value: name.Value,
			Source: name.Source, Address: name.Address, Domain: name.Domain, Use: identity.ForSignIn, IsMain: i == 0,
			State: identity.IdentifierActive, AddedAtMs: 1,
		})
		if err != nil {
			return nil, err
		}
		if !added {
			return nil, identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "somebody has this name")
		}
	}
	return &user, nil
}
