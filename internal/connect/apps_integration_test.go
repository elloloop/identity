package connect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/samlidp"
)

const (
	appsWireBack = "https://wiki.example.com/back"
	// appsWireMost is how many apps each company of the product may have, and appsWireTries how many wrong secrets of
	// one app a network may send.
	appsWireMost  = 2
	appsWireTries = 2
	// appsWireProvedAgoMs is how long ago everybody here signed in.
	appsWireProvedAgoMs = 60_000

	appsWireConfidential = identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL
	appsWirePublic       = identitypb.OIDCClientType_OIDC_CLIENT_TYPE_PUBLIC
)

// appsWireWorld is a server with the calls about apps behind its edge: the real apps, their real door and the real gate,
// on the real tables. The parts that hold accounts, sessions and settings are each no bigger than what an app asks.
type appsWireWorld struct {
	*gateCallsWorld
	apps     *apps.Service
	accounts *appsWirePeople
	logs     *observer.ObservedLogs
}

func newAppsWireWorld(t *testing.T, db *store.DB) *appsWireWorld {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	log := zap.New(core)
	w := &appsWireWorld{
		gateCallsWorld: newGateCallsWorld(t, db), logs: logs,
		accounts: &appsWirePeople{users: store.NewUsers(db), kinds: map[string]string{}},
	}
	projects := appsWireProjects{takesApps: identity.ProjectOf(w.product).ID}
	meters, err := apps.NewMeters(metricnoop.Meter{})
	require.NoError(t, err)
	w.apps = apps.New(apps.Deps{
		DB:       db,
		Clients:  store.NewOIDCClients(db),
		Apps:     store.NewApps(db),
		Lines:    store.NewAppLines(db),
		Openings: store.NewAppSessions(db),
		Requests: store.NewOIDCAuthorizations(db),
		Consents: store.NewOIDCConsents(db),
		Projects: projects,
		Rules:    appsWireRules{tenants: store.NewTenants(db)},
		Sessions: appsWireSessions{},
		Events:   w.events,
		Visitors: appsWireVisitors{visitors: store.NewVisitors(db)},
		People:   w.accounts,
		Groups:   store.NewGroups(db),
		Holds:    store.NewSessions(db),
		Places:   store.NewMemberships(db),
		Services: store.NewResourceServers(db),
		Looks:    appsWireLooks{},
		Settings: appsWireSettings{off: identity.ProjectOf(w.other).ID},
		Origins:  appsWireOrigins{},
		SAMLKeys: appsWireKeys{},
		Tries:    middleware.NewFixedWindowLimiter(time.Hour, appsWireTries, 0),
		Meters:   meters,
		Limits:   apps.Limits{ProjectApps: 100, Requests: store.RequestLimits{PerClient: 100, PerRequester: 100}},
		Log:      log,
	})

	gateMeters, err := gate.NewMeters(metricnoop.Meter{})
	require.NoError(t, err)
	decides := gate.New(gate.Deps{
		DB: db, Reads: store.NewGateReads(db), PlatformAdmins: store.NewPlatformAdmins(db), Sessions: gateCallsSessions{},
		Secrets: appsWireSecrets{w.apps}, Passwords: gateCallsPasswords{db}, Accounts: gateCallsAccounts{db: db}, Projects: projects,
		Events: w.events, Asks: identity.Asks, Host: w.host, Meters: gateMeters, Log: log,
	})
	names, err := gate.NewNames(identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService"), identity.Asks)
	require.NoError(t, err)
	edge := NewEdge(EdgeDeps{Gate: decides, Names: names, Projects: projects, Offers: gateCallsOffers{}, Log: log})
	calls := areaCalls{appsCalls: appsCalls{apps: w.apps, looks: appsCallsLooks{}, offers: gateCallsOffers{}}}
	_, handler := identityconnect.NewIdentityServiceHandler(calls, connect.WithInterceptors(edge))
	server := httptest.NewServer(w.verified(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(rw, r.WithContext(projects.settled(r.Context(), identity.ProjectOf(r.Context()).ID)))
	})))
	t.Cleanup(server.Close)
	w.client = identityconnect.NewIdentityServiceClient(server.Client(), server.URL)
	return w
}

// appsWireHuman is somebody with an account, one session of theirs, and what they proved in it.
type appsWireHuman struct{ id, sid, token, identifierID string }

// appsWireMail is an address as an account is known by it.
func appsWireMail(address string) identity.Name {
	_, domain, _ := strings.Cut(address, "@")
	return identity.Name{Kind: identity.KindEmail, Value: address, Address: address, Domain: domain}
}

// arrives adds somebody to the project of ctx who signed in by this name of theirs, a minute ago.
func (w *appsWireWorld) arrives(ctx context.Context, t *testing.T, called string, by identity.Name, way string) appsWireHuman {
	t.Helper()
	project, provedAt := identity.ProjectOf(ctx).ID, identity.NowMs()-appsWireProvedAgoMs
	p := appsWireHuman{id: identity.NewID(), sid: identity.NewID(), token: called, identifierID: identity.NewID()}
	_, err := w.db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, identity_kind, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, $5, $5)`,
		p.id, project, called, identity.UserKindHuman, provedAt)
	require.NoError(t, err)
	require.NoError(t, store.NewSessions(w.db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: project, SID: p.sid, UserID: p.id, CreatedAtMs: provedAt,
	}))
	added, err := store.NewIdentifiers(w.db).Insert(ctx, identity.Identifier{
		ID: p.identifierID, ProjectID: project, UserID: p.id, Kind: by.Kind, Value: by.Value, Address: by.Address, Domain: by.Domain,
		Use: identity.ForSignIn, State: identity.IdentifierActive, IsMain: true, AddedAtMs: provedAt, ProvedAtMs: provedAt,
	})
	require.NoError(t, err)
	require.True(t, added)
	require.NoError(t, store.NewSessionProofs(w.db).Insert(ctx, []identity.SessionProof{{
		ProjectID: project, SID: p.sid, AttemptID: identity.NewID(), IdentifierID: p.identifierID, Way: way, ProvedAtMs: provedAt,
	}}))

	w.brings(ctx, p.token, p.id, identity.RoleMember)
	claims := w.tokens[p.token]
	claims.SID = p.sid
	w.tokens[p.token] = claims
	return p
}

// company adds the company Acme to the project of ctx.
func (w *appsWireWorld) company(ctx context.Context, t *testing.T) string {
	t.Helper()
	project, now := identity.ProjectOf(ctx).ID, identity.NowMs()
	id := "acme-" + project
	require.NoError(t, store.NewTenants(w.db).Add(ctx, identity.Tenant{
		ID: id, ProjectID: project, Name: "Acme", Status: "claimed", CreatedAtMs: now, UpdatedAtMs: now,
	}))
	return id
}

// runs makes somebody an admin of a company. Their token is for that company from now on.
func (w *appsWireWorld) runs(ctx context.Context, t *testing.T, p appsWireHuman, tenantID string) {
	t.Helper()
	now := identity.NowMs()
	added, err := store.NewMemberships(w.db).Insert(ctx, identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: p.id, IdentifierID: p.identifierID,
		Source: identity.ByAdding, Role: identity.RoleAdmin, Status: identity.PlaceActive, Duties: []string{},
		CreatedAtMs: now, UpdatedAtMs: now,
	})
	require.NoError(t, err)
	require.True(t, added)
	claims := w.tokens[p.token]
	claims.Tenant, claims.TenantRole = tenantID, identity.RoleAdmin
	w.tokens[p.token] = claims
}

// aliceAtAcme adds the company Acme to the product, and alice who is an admin there.
func (w *appsWireWorld) aliceAtAcme(t *testing.T) (alice appsWireHuman, acme string) {
	t.Helper()
	alice, acme = w.arrives(w.product, t, "alice", appsWireMail("alice@acme.example"), identity.WayEmailCode), w.company(w.product, t)
	w.runs(w.product, t, alice, acme)
	return alice, acme
}

// appsWireWiki is an app that asks with its secret and that anybody may open, changed by change.
func appsWireWiki(change ...func(*identitypb.OIDCClientSettings)) *identitypb.OIDCClientSettings {
	settings := &identitypb.OIDCClientSettings{
		Name: "Wiki", RedirectUris: []string{appsWireBack}, Scopes: []string{"openid"},
		App: &identitypb.AppSettings{
			Kind:   identitypb.AppKind_APP_KIND_GATE,
			Access: []*identitypb.AppAccess{{Who: &identitypb.AppAccess_Everyone{Everyone: true}, AppRole: "Editor"}},
		},
	}
	for _, c := range change {
		c(settings)
	}
	return settings
}

// appsWireSAML makes an app one that speaks SAML and knows people by an address.
func appsWireSAML(settings *identitypb.OIDCClientSettings) {
	settings.RedirectUris, settings.App.Kind = nil, identitypb.AppKind_APP_KIND_SAML
	settings.App.Saml = &identitypb.SamlApp{
		EntityId: "https://wiki.example.com/saml", AcsUrls: []string{"https://wiki.example.com/acs"}, NameId: apps.NameIDAddress,
	}
}

// appsWireApp is what the holder of an app was given.
type appsWireApp struct{ id, secret string }

// registers adds an app of the product itself, as its owner does.
func (w *appsWireWorld) registers(t *testing.T, as identitypb.OIDCClientType, change ...func(*identitypb.OIDCClientSettings)) appsWireApp {
	t.Helper()
	made, err := gateCallsSend(t, w.client.CreateProjectOIDCClient, gateCallsOwner, &identitypb.CreateProjectOIDCClientRequest{
		ProjectId: identity.ProjectOf(w.product).ID, Type: as, Settings: appsWireWiki(change...),
	})
	require.NoError(t, err)
	return appsWireApp{id: made.GetClient().GetClientId(), secret: made.GetClientSecret()}
}

// adds adds an app of a company, as an admin of it does.
func (w *appsWireWorld) adds(t *testing.T, by appsWireHuman, tenantID string) appsWireApp {
	t.Helper()
	made, err := gateCallsSend(t, w.client.SetTenantApp, by.token, &identitypb.SetTenantAppRequest{
		TenantId: tenantID, Type: appsWireConfidential, Settings: appsWireWiki(),
	})
	require.NoError(t, err)
	return appsWireApp{id: made.GetClient().GetClientId(), secret: made.GetClientSecret()}
}

// rotates gives an app of the product, which nobody changed yet, a new secret.
func (w *appsWireWorld) rotates(t *testing.T, clientID string) (*identitypb.RotateProjectOIDCClientSecretResponse, error) {
	t.Helper()
	return gateCallsSend(t, w.client.RotateProjectOIDCClientSecret, gateCallsOwner, &identitypb.RotateProjectOIDCClientSecretRequest{
		ProjectId: identity.ProjectOf(w.product).ID, ClientId: clientID, ExpectedRevision: 1,
	})
}

// asks writes a request of an app of the product that waits for somebody, changed by change, and returns its id.
func (w *appsWireWorld) asks(t *testing.T, clientID string, change ...func(*store.OIDCRequest)) string {
	t.Helper()
	client, err := store.NewOIDCClients(w.db).Get(w.product, clientID)
	require.NoError(t, err)
	require.NotNil(t, client)
	now := identity.NowMs()
	ends := now + 10*time.Minute.Milliseconds()
	row := store.OIDCRequest{
		ProjectID: client.ProjectID, ID: identity.NewID(), ClientID: clientID, ClientRevision: client.Revision, RedirectURI: appsWireBack,
		State: "the state", Scopes: []string{"openid"}, MaxAgeSec: -1, AMR: []string{}, CreatedAtMs: now, ExpiresAtMs: ends,
		RetainUntilMs: ends, Status: store.RequestPending, Revision: 1, RequesterDigest: "the digest of a network",
	}
	for _, c := range change {
		c(&row)
	}
	written, err := store.NewOIDCAuthorizations(w.db).InsertWithin(w.product, row, store.RequestLimits{PerClient: 100, PerRequester: 100})
	require.NoError(t, err)
	require.True(t, written)
	return row.ID
}

// reads is the page that shows somebody a request.
func (w *appsWireWorld) reads(t *testing.T, p appsWireHuman, requestID string) (*identitypb.GetOIDCAuthorizationResponse, error) {
	t.Helper()
	return gateCallsSend(t, w.client.GetOIDCAuthorization, p.token, &identitypb.GetOIDCAuthorizationRequest{RequestId: requestID})
}

// agrees is somebody's yes to a request they read at a revision.
func (w *appsWireWorld) agrees(
	t *testing.T, p appsWireHuman, requestID string, revision int64,
) (*identitypb.DecideOIDCAuthorizationResponse, error) {
	t.Helper()
	return gateCallsSend(t, w.client.DecideOIDCAuthorization, p.token, &identitypb.DecideOIDCAuthorizationRequest{
		RequestId: requestID, ExpectedRevision: revision, Approve: true,
	})
}

// enters lets somebody into an app that nobody is inside yet. It returns their app session, and the code the browser
// brought to the app.
func (w *appsWireWorld) enters(t *testing.T, p appsWireHuman, clientID string) (appSessionID, code string) {
	t.Helper()
	requestID := w.asks(t, clientID)
	page, err := w.reads(t, p, requestID)
	require.NoError(t, err)
	require.True(t, page.GetMayOpen())
	decided, err := w.agrees(t, p, requestID, page.GetRevision())
	require.NoError(t, err)
	back, err := url.Parse(decided.GetRedirectUri())
	require.NoError(t, err)
	code = back.Query().Get("code")
	require.NotEmpty(t, code)
	require.NoError(t, w.db.QueryRow(w.product, `SELECT id FROM app_sessions WHERE project_id = $1 AND client_id = $2`,
		identity.ProjectOf(w.product).ID, clientID).Scan(&appSessionID))
	return appSessionID, code
}

// checks is an app that asks about an app session, with its own id and secret.
func (w *appsWireWorld) checks(t *testing.T, app appsWireApp, appSessionID string) (*identitypb.CheckAppAccessResponse, error) {
	t.Helper()
	req := connect.NewRequest(&identitypb.CheckAppAccessRequest{AppSessionId: appSessionID, ClientAddress: "192.0.2.7"})
	req.Header().Set("Authorization", edgeBasic(app.id+":"+app.secret))
	res, err := w.client.CheckAppAccess(t.Context(), req)
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// appsWireErr is how a call ended, without its answer.
func appsWireErr[A any](_ *A, err error) error { return err }

func TestAppsOverTheWire(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	for name, check := range map[string]func(*testing.T, *appsWireWorld){
		"every field of an app arrives":          appsWireEveryField,
		"an app hears of its own sessions alone": appsWireOwnSessions,
		"a stranger is shown nothing of the app": appsWireStranger,
		"each refusal has its code and reason":   appsWireRefusals,
		"no secret is written down":              appsWireNoSecretKept,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			check(t, newAppsWireWorld(t, db))
		})
	}
}

// appsWireCertificate is a certificate that an app could sign its requests with.
func appsWireCertificate(t *testing.T) string {
	t.Helper()
	pair, err := samlidp.GenerateKeyPair("wiki.example.com", time.Now(), time.Hour)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.CertDER}))
}

// appsWireSet adds the full name of each field that is set in a message, and in every message inside it.
func appsWireSet(m protoreflect.Message, names map[protoreflect.FullName]bool) {
	m.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		names[field.FullName()] = true
		switch {
		case field.Message() == nil:
		case field.IsList():
			for i := range value.List().Len() {
				appsWireSet(value.List().Get(i).Message(), names)
			}
		default:
			appsWireSet(value.Message(), names)
		}
		return true
	})
}

// appsWireEveryField saves an app that has something in every field, and reads the same back. An app speaks OIDC or SAML
// and never both, so it takes two of them. A field that the contract gets and this server does not carry fails here.
func appsWireEveryField(t *testing.T, w *appsWireWorld) {
	t.Helper()
	product, groupID, now := identity.ProjectOf(w.product).ID, identity.NewID(), identity.NowMs()
	added, err := store.NewGroups(w.db).Add(w.product, store.Group{
		ID: groupID, ProjectID: product, Name: "Editors", CreatedAtMs: now, UpdatedAtMs: now,
	})
	require.NoError(t, err)
	require.True(t, added)
	for resource, scopes := range map[string]string{
		"https://files.example.com": `[{"scope": "read", "labels": {"en": "Read files"}}, {"scope": "write", "labels": {"en": "Write files"}}]`,
		"https://mail.example.com":  `[{"scope": "send", "labels": {"en": "Send mail"}}]`,
	} {
		written, taken, err := store.NewResourceServers(w.db).Insert(w.product, identity.ResourceServer{
			ProjectID: product, ID: identity.NewID(), Resource: resource, SecretSHA256: make([]byte, sha256.Size), Name: resource,
			Scopes: json.RawMessage(scopes), Places: identity.PlacesBoth, Revision: 1, CreatedAtMs: now, SecretSetAtMs: now, UpdatedAtMs: now,
		}, 2)
		require.NoError(t, err)
		require.False(t, taken)
		require.True(t, written)
	}

	oidc, saml := appsCallsSettings(), appsCallsSettings()
	oidc.App.Kind, oidc.App.Saml = identitypb.AppKind_APP_KIND_OIDC, nil
	saml.App.Saml.CertificatePem = appsWireCertificate(t)
	// An app that speaks SAML is given no token, so what it says of them is what every one of them has, and it acts for
	// nobody.
	saml.RedirectUris, saml.Scopes, saml.RequirePkce, saml.ActsAt = nil, []string{"openid"}, false, nil
	saml.AccessTokenSeconds, saml.IdTokenSeconds = 3600, 300

	arrived := map[protoreflect.FullName]bool{}
	for _, settings := range []*identitypb.OIDCClientSettings{oidc, saml} {
		settings.App.Access[0].Who = &identitypb.AppAccess_UserId{UserId: storetest.AccountID(w.product, 1)}
		settings.App.Access[1].Who = &identitypb.AppAccess_GroupId{GroupId: groupID}
		made, err := gateCallsSend(t, w.client.CreateProjectOIDCClient, gateCallsOwner, &identitypb.CreateProjectOIDCClientRequest{
			ProjectId: product, Type: appsWireConfidential, Settings: settings,
		})
		require.NoError(t, err)
		assert.NotEmpty(t, made.GetClientSecret())
		callsSame(t, settings, made.GetClient().GetSettings())

		got, err := gateCallsSend(t, w.client.GetProjectOIDCClient, gateCallsOwner, &identitypb.GetProjectOIDCClientRequest{
			ProjectId: product, ClientId: made.GetClient().GetClientId(),
		})
		require.NoError(t, err)
		callsSame(t, made.GetClient(), got.GetClient())
		empty := []protoreflect.Name{"tenant_id"} // It is an app of the project and of no company.
		if settings == oidc {
			empty = append(empty, "saml_metadata_url")
		}
		callsAllSet(t, got.GetClient(), empty...)
		appsWireSet(got.GetClient().GetSettings().ProtoReflect(), arrived)
	}
	for _, message := range []proto.Message{
		&identitypb.OIDCClientSettings{}, &identitypb.AppSettings{}, &identitypb.AppAccess{}, &identitypb.SamlApp{},
	} {
		fields := message.ProtoReflect().Descriptor().Fields()
		for i := range fields.Len() {
			name := fields.Get(i).FullName()
			assert.True(t, arrived[name], "%s: no app here has it, so nobody knows whether it is kept", name)
		}
	}
}

// appsWireOwnSessions asks with the secret of an app about a session of its own, one of another app, and one that never
// was. The last two are answered alike.
func appsWireOwnSessions(t *testing.T, w *appsWireWorld) {
	t.Helper()
	alice, acme := w.aliceAtAcme(t)
	wiki, board := w.adds(t, alice, acme), w.adds(t, alice, acme)
	atWiki, _ := w.enters(t, alice, wiki.id)
	atBoard, _ := w.enters(t, alice, board.id)

	got, err := w.checks(t, wiki, atWiki)
	require.NoError(t, err)
	assert.Greater(t, got.GetExpiresAtMs(), identity.NowMs())
	callsSame(t, &identitypb.CheckAppAccessResponse{
		Open: true, UserId: alice.id, Name: "alice", Address: "alice@acme.example", AppRole: "Editor",
		ExpiresAtMs: got.GetExpiresAtMs(), AskAgainSeconds: 60,
	}, got)
	callsAllSet(t, got)

	for name, appSessionID := range map[string]string{"of another app": atBoard, "that never was": identity.NewID()} {
		got, err := w.checks(t, wiki, appSessionID)
		require.NoError(t, err, name)
		assert.True(t, proto.Equal(&identitypb.CheckAppAccessResponse{}, got), "a session %s: %v", name, got)
	}
}

// appsWireStranger shows one request of a company's app to somebody of another company, and to an admin of its own.
func appsWireStranger(t *testing.T, w *appsWireWorld) {
	t.Helper()
	alice, acme := w.aliceAtAcme(t)
	bob := w.arrives(w.product, t, "bob", appsWireMail("bob@beta.example"), identity.WayEmailCode)
	wiki := w.adds(t, alice, acme)
	requestID := w.asks(t, wiki.id)

	shown, err := w.reads(t, bob, requestID)
	require.NoError(t, err)
	callsAllSet(t, shown, "client_name", "scopes", "consent_required", "tenant_id", "may_open", "steps", "fits", "app_role")
	assert.Equal(t, requestID, shown.GetRequestId())
	assert.Equal(t, wiki.id, shown.GetClientId())
	assert.Equal(t, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER, shown.GetDoor())
	callsSame(t, &identitypb.Look{Name: "Example"}, shown.GetLook())

	_, err = w.agrees(t, bob, requestID, shown.GetRevision())
	w.refused(t, err, connect.CodePermissionDenied, refusal.AppNotOpened)
	assert.Empty(t, proofCallsTold(t, err, connect.CodePermissionDenied), "nothing they could prove opens it")

	own, err := w.reads(t, alice, requestID)
	require.NoError(t, err)
	assert.Equal(t, "Wiki", own.GetClientName())
	assert.Equal(t, acme, own.GetTenantId())
	assert.Equal(t, acme, own.GetLook().GetTenant().GetTenantId())
	assert.Equal(t, "Editor", own.GetAppRole())
	assert.True(t, own.GetMayOpen())
}

// appsWireRefusals makes each mistake these calls can tell of. Those of the addresses of the protocol, which an app
// calls itself, are not among them.
func appsWireRefusals(t *testing.T, w *appsWireWorld) {
	t.Helper()
	product := identity.ProjectOf(w.product).ID
	alice, acme := w.aliceAtAcme(t)
	for range appsWireMost {
		w.adds(t, alice, acme)
	}
	carol := w.arrives(w.console, t, "carol", appsWireMail("carol@acme.example"), identity.WayEmailCode)
	atConsole := w.company(w.console, t)
	w.runs(w.console, t, carol, atConsole)
	dave := w.arrives(w.product, t, "dave", identity.Name{Kind: identity.KindPhone, Value: "+15550123"}, identity.WayPhoneCode)
	child := w.arrives(w.product, t, "erin", appsWireMail("erin@example.com"), identity.WayEmailCode)
	claims := w.tokens[child.token]
	claims.Child = true
	w.tokens[child.token], w.accounts.kinds[child.id] = claims, identity.ClaimChild

	wiki := w.registers(t, appsWireConfidential)
	public := w.registers(t, appsWirePublic, func(s *identitypb.OIDCClientSettings) {
		s.App.Kind, s.RequirePkce = identitypb.AppKind_APP_KIND_OIDC, true
	})
	saml := w.registers(t, appsWireConfidential, appsWireSAML)
	twoSteps := w.registers(t, appsWireConfidential, func(s *identitypb.OIDCClientSettings) { s.App.TwoSteps = true })
	changed := w.registers(t, appsWireConfidential)
	beforeChange := w.asks(t, changed.id)
	_, err := w.rotates(t, changed.id)
	require.NoError(t, err)

	creates := func(projectID, token string, change ...func(*identitypb.OIDCClientSettings)) func() error {
		return func() error {
			return appsWireErr(gateCallsSend(t, w.client.CreateProjectOIDCClient, token, &identitypb.CreateProjectOIDCClientRequest{
				ProjectId: projectID, Type: appsWireConfidential, Settings: appsWireWiki(change...),
			}))
		}
	}
	gets := func(projectID, token, clientID string) func() error {
		return func() error {
			return appsWireErr(gateCallsSend(t, w.client.GetProjectOIDCClient, token, &identitypb.GetProjectOIDCClientRequest{
				ProjectId: projectID, ClientId: clientID,
			}))
		}
	}
	sets := func(by appsWireHuman, tenantID string, as identitypb.OIDCClientType) func() error {
		return func() error {
			return appsWireErr(gateCallsSend(t, w.client.SetTenantApp, by.token, &identitypb.SetTenantAppRequest{
				TenantId: tenantID, Type: as, Settings: appsWireWiki(),
			}))
		}
	}
	shows := func(p appsWireHuman, requestID string) func() error {
		return func() error { return appsWireErr(w.reads(t, p, requestID)) }
	}
	opens := func(p appsWireHuman, requestID string, revision int64) func() error {
		return func() error { return appsWireErr(w.agrees(t, p, requestID, revision)) }
	}
	changesKey := func(overlapSeconds int64) func() error {
		return func() error {
			return appsWireErr(gateCallsSend(t, w.client.AdminRotateProjectSAMLKey, gateCallsOperator,
				&identitypb.AdminRotateProjectSAMLKeyRequest{ProjectId: product, OverlapSeconds: overlapSeconds}))
		}
	}

	for _, c := range []struct {
		name   string
		ask    func() error
		code   connect.Code
		reason refusal.Reason
		// steps says that the answer has what the person can prove to get in.
		steps bool
	}{
		{"no project is named", creates("", gateCallsAdmin), connect.CodeInvalidArgument, refusal.ProjectNotNamed, false},
		{
			"no scopes", creates(product, gateCallsOwner, func(s *identitypb.OIDCClientSettings) { s.Scopes = nil }),
			connect.CodeInvalidArgument, refusal.AppSettingsInvalid, false,
		},
		{"a line about a person of another project", creates(product, gateCallsOwner, func(s *identitypb.OIDCClientSettings) {
			s.App.Access[0].Who = &identitypb.AppAccess_UserId{UserId: storetest.AccountID(w.console, 1)}
		}), connect.CodeInvalidArgument, refusal.AppLineInvalid, false},
		{"it starts at another host", creates(product, gateCallsOwner, func(s *identitypb.OIDCClientSettings) {
			s.App.LaunchUrl = "https://elsewhere.example.com"
		}), connect.CodeInvalidArgument, refusal.AppHostInvalid, false},
		{"its mark is on another host", creates(product, gateCallsOwner, func(s *identitypb.OIDCClientSettings) {
			s.App.LogoUrl = "https://elsewhere.example.com/logo.png"
		}), connect.CodeInvalidArgument, refusal.AppMarkInvalid, false},
		{
			"another app has its entity id", creates(product, gateCallsOwner, appsWireSAML),
			connect.CodeAlreadyExists, refusal.AppEntityTaken, false,
		},
		{"there is no such app", gets(product, gateCallsOwner, "wiki"), connect.CodeNotFound, refusal.AppUnknown, false},
		{
			"the project opens no apps", gets(identity.ProjectOf(w.other).ID, gateCallsStranger, wiki.id),
			connect.CodeFailedPrecondition, refusal.AppProviderOff, false,
		},
		{"a change of an app that changed", func() error {
			return appsWireErr(gateCallsSend(t, w.client.UpdateProjectOIDCClient, gateCallsOwner, &identitypb.UpdateProjectOIDCClientRequest{
				ProjectId: product, ClientId: changed.id, ExpectedRevision: 1, Settings: appsWireWiki(),
			}))
		}, connect.CodeAborted, refusal.AppRevisionStale, false},
		{
			"a new secret of an app that keeps none", func() error { return appsWireErr(w.rotates(t, public.id)) },
			connect.CodeFailedPrecondition, refusal.AppHasNoSecret, false,
		},

		{
			"a new app of a company without its type", sets(alice, acme, identitypb.OIDCClientType_OIDC_CLIENT_TYPE_UNSPECIFIED),
			connect.CodeInvalidArgument, refusal.AppTypeFixed, false,
		},
		{
			"one app more than a company may have", sets(alice, acme, appsWireConfidential),
			connect.CodeFailedPrecondition, refusal.AppsTooMany, false,
		},
		{
			"a product that takes no apps of companies", sets(carol, atConsole, appsWireConfidential),
			connect.CodeFailedPrecondition, refusal.AppsNotTaken, false,
		},

		{"there is no such request", shows(alice, identity.NewID()), connect.CodeNotFound, refusal.AppRequestUnknown, false},
		{"the app changed after it asked", shows(alice, beforeChange), connect.CodeFailedPrecondition, refusal.AppRequestChanged, false},
		{"the request is not as it was read", opens(alice, w.asks(t, wiki.id), 9), connect.CodeAborted, refusal.AppRequestChanged, false},
		{"a child", shows(child, w.asks(t, wiki.id)), connect.CodePermissionDenied, refusal.AppPersonOnly, false},
		{
			"the app wants a new sign-in", shows(alice, w.asks(t, wiki.id, func(row *store.OIDCRequest) { row.MaxAgeSec = 0 })),
			connect.CodeFailedPrecondition, refusal.AppProofTooOld, true,
		},
		{"a second step is missing", opens(alice, w.asks(t, twoSteps.id), 1), connect.CodePermissionDenied, refusal.AppNotOpened, true},
		{
			"no address for an app that asks for one", opens(dave, w.asks(t, saml.id), 1),
			connect.CodeFailedPrecondition, refusal.AppNoAddress, false,
		},

		{"a time that is none for a certificate", changesKey(-1), connect.CodeInvalidArgument, refusal.SAMLKeyTimeInvalid, false},
		{"the certificate before is still published", changesKey(0), connect.CodeFailedPrecondition, refusal.SAMLKeyOverlaps, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := c.ask()
			w.refused(t, err, c.code, c.reason)
			details := proofCallsTold(t, err, c.code)
			if !c.steps {
				assert.Empty(t, details)
				return
			}
			require.Len(t, details, 1)
			more, ok := details[0].(*identitypb.MoreProofNeededDetails)
			require.True(t, ok, "%T", details[0])
			assert.NotEmpty(t, more.GetSteps())
		})
	}

	guess := appsWireApp{id: wiki.id, secret: "a-guess"}
	for range appsWireTries {
		_, err := w.checks(t, guess, identity.NewID())
		w.refused(t, err, connect.CodeUnauthenticated, refusal.CredentialRefused)
	}
	_, err = w.checks(t, guess, identity.NewID())
	w.refused(t, err, connect.CodeResourceExhausted, refusal.AppSecretTries)
	_, err = w.checks(t, wiki, identity.NewID())
	require.NoError(t, err, "nobody shuts an app out by guessing")
}

// appsWireNoSecretKept gives out every secret and code that these calls make, and looks for each in the log and in the
// audit list.
func appsWireNoSecretKept(t *testing.T, w *appsWireWorld) {
	t.Helper()
	alice, acme := w.aliceAtAcme(t)
	ours, theirs := w.registers(t, appsWireConfidential), w.adds(t, alice, acme)
	rotated, err := w.rotates(t, ours.id)
	require.NoError(t, err)
	again, err := gateCallsSend(t, w.client.SetTenantApp, alice.token, &identitypb.SetTenantAppRequest{
		TenantId: acme, ClientId: theirs.id, ExpectedRevision: 1, Settings: appsWireWiki(), NewSecret: true,
	})
	require.NoError(t, err)
	_, code := w.enters(t, alice, theirs.id)
	guess := appsWireApp{id: theirs.id, secret: "a-guess"}
	_, err = w.checks(t, guess, identity.NewID())
	w.refused(t, err, connect.CodeUnauthenticated, refusal.CredentialRefused)
	assert.NotContains(t, err.Error(), guess.secret)

	var logged strings.Builder
	for _, line := range w.logs.All() {
		fmt.Fprintln(&logged, line.Message, line.ContextMap())
	}
	var audited string
	require.NoError(t, w.db.QueryRow(w.product, `
		SELECT string_agg(target || ' ' || details::text, ' ') FROM audit_events WHERE project_id = $1`,
		identity.ProjectOf(w.product).ID).Scan(&audited))
	for where, said := range map[string]string{"the log": logged.String(), "the audit list": audited} {
		assert.Contains(t, said, theirs.id, "%s says nothing of the app", where)
		for what, secret := range map[string]string{
			"the first secret of a project's app": ours.secret, "its new secret": rotated.GetClientSecret(),
			"the first secret of a company's app": theirs.secret, "that one's new secret": again.GetClientSecret(),
			"a wrong secret": guess.secret, "a code": code,
		} {
			assert.NotEmpty(t, secret, what)
			assert.NotContains(t, said, secret, "%s has %s", where, what)
		}
	}
}

// appsWireProjects serves every project by its id. Companies may add apps in one of them alone.
type appsWireProjects struct {
	identity.Projects
	takesApps string
}

func (p appsWireProjects) settled(ctx context.Context, projectID string) context.Context {
	project := identity.Project{
		ID: projectID,
		// Whoever has no second step may add a passkey.
		Ways: identity.ProjectWays{
			Allowed: []string{identity.WayEmailCode, identity.WayPhoneCode, identity.WayPasskey}, AddressInTokens: true,
		},
		Look: identity.ProjectLook{Name: "Example", LogoHosts: []string{"wiki.example.com"}},
	}
	if projectID == p.takesApps {
		project.Ways.TenantApps = appsWireMost
	}
	return identity.WithProject(ctx, project)
}

func (p appsWireProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == "" {
		return nil, errors.New("there is no such project")
	}
	return p.settled(ctx, projectID), nil
}

func (p appsWireProjects) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

// appsWireSecrets are those of the apps. There is no resource server here.
type appsWireSecrets struct{ *apps.Service }

func (appsWireSecrets) ResourceServer(context.Context, string, string) (bool, error) {
	return false, nil
}

// appsWireSettings let accounts open other apps in every project but one.
type appsWireSettings struct{ off string }

func (s appsWireSettings) Provider(ctx context.Context) (apps.Provider, error) {
	return apps.Provider{
		On: identity.ProjectOf(ctx).ID != s.off, SAMLOn: true, SignInMaxAgeSeconds: 12 * 3600, MaxAccessTokenSeconds: 3600,
	}, nil
}

// appsWireRules gives every company the rule its project starts it with. Whoever holds one holds the company's row.
type appsWireRules struct {
	identity.Rules
	tenants *store.Tenants
}

func (r appsWireRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	if _, err := r.tenants.Lock(ctx, tenantID); err != nil {
		return identity.TenantRule{}, err
	}
	return door.Default(identity.ProjectOf(ctx).Ways, tenantID)
}

// appsWireSessions notes nothing of a session that was used.
type appsWireSessions struct{ identity.Sessions }

func (appsWireSessions) Used(context.Context, string, string) error { return nil }

// appsWireVisitors reads a session at a door from the tables, and fills in what no table holds.
type appsWireVisitors struct{ visitors *store.Visitors }

func (v appsWireVisitors) Visitor(ctx context.Context, sid, tenantID, network string) (identity.Visitor, error) {
	at, err := v.visitors.At(ctx, sid, tenantID)
	if err != nil {
		return identity.Visitor{}, err
	}
	if at == nil || at.Session.RevokedAtMs != 0 {
		return identity.Visitor{}, identity.Refuse(connect.CodeUnauthenticated, refusal.AppSessionEnded, "this session is over")
	}
	ways := identity.ProjectOf(ctx).Ways
	at.Project, at.NowMs, at.Kind, at.Network = ways, identity.NowMs(), identity.ClaimPerson, network
	if tenantID != "" {
		if at.Rule, err = door.Default(ways, tenantID); err != nil {
			return identity.Visitor{}, err
		}
	}
	return at.Visitor, nil
}

// appsWirePeople reads accounts from the tables. Everybody is a person but those in kinds, which has their kind by id.
type appsWirePeople struct {
	users *store.Users
	kinds map[string]string
}

func (p *appsWirePeople) Account(ctx context.Context, userID string) (*identity.User, error) {
	return p.users.Get(ctx, userID)
}

func (p *appsWirePeople) Standing(ctx context.Context, userID string) (identity.Claims, error) {
	account, err := p.users.Get(ctx, userID)
	if err != nil || account == nil {
		return identity.Claims{}, err
	}
	return identity.Claims{Kind: cmp.Or(p.kinds[userID], identity.ClaimPerson), Role: account.Role}, nil
}

// appsWireLooks shows every company as one that is live.
type appsWireLooks struct{}

func (appsWireLooks) Shown(_ context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
	shown := make(map[string]identity.ShownTenant, len(tenantIDs))
	for _, id := range tenantIDs {
		shown[id] = identity.ShownTenant{TenantID: id, Name: "Acme", Live: true}
	}
	return shown, nil
}

type appsWireOrigins struct{}

func (appsWireOrigins) Of(context.Context) (string, error) { return "https://auth.example.com", nil }

// appsWireKeys has a key for every project, and the certificate before it is published for an hour yet.
type appsWireKeys struct{ apps.SAMLKeys }

func (appsWireKeys) Replace(_ context.Context, next func(*apps.SAMLKey) (apps.SAMLKey, error)) error {
	_, err := next(&apps.SAMLKey{RetiringUntilMs: identity.NowMs() + time.Hour.Milliseconds()})
	return err
}
