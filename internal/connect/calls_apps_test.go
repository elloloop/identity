package connect

import (
	"context"
	"errors"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	appsCallsProject = "the project the call names"
	appsCallsSecret  = "the secret of the app"
)

// errAppsCallsDown is a fault of the service behind the calls.
var errAppsCallsDown = errors.New("the store is down")

// appsCallsService answers what the test gave it, and keeps what it was asked last.
type appsCallsService struct {
	shown    apps.Shown
	next     string
	mine     []apps.MyApp
	standing apps.Standing
	// listed are the apps there are. A call about one is answered with the first.
	listed  []apps.Listed
	secret  string
	changed apps.KeyChanged
	err     error
	// asked are the arguments of the last call, but for its context, and nil while there was none.
	asked []any
}

func (s *appsCallsService) one(asked ...any) (apps.Listed, error) {
	s.asked = asked
	if s.err != nil {
		return apps.Listed{}, s.err
	}
	return s.listed[0], nil
}

func (s *appsCallsService) Authorization(_ context.Context, id string) (apps.Shown, error) {
	s.asked = []any{id}
	return s.shown, s.err
}

func (s *appsCallsService) Decide(_ context.Context, id string, wasRevision int64, approve bool) (string, error) {
	s.asked = []any{id, wasRevision, approve}
	return s.next, s.err
}

func (s *appsCallsService) Mine(context.Context) ([]apps.MyApp, error) { return s.mine, s.err }

func (s *appsCallsService) Check(_ context.Context, clientID, appSessionID, network string) (apps.Standing, error) {
	s.asked = []any{clientID, appSessionID, network}
	return s.standing, s.err
}

func (s *appsCallsService) CreateClient(_ context.Context, projectID, clientType string, r apps.Registration) (apps.Listed, string, error) {
	app, err := s.one(projectID, clientType, r)
	return app, s.secret, err
}

func (s *appsCallsService) GetClient(_ context.Context, projectID, clientID string) (apps.Listed, error) {
	return s.one(projectID, clientID)
}

func (s *appsCallsService) ListClients(_ context.Context, projectID, afterID string, limit int) ([]apps.Listed, error) {
	s.asked = []any{projectID, afterID, limit}
	if s.err != nil {
		return nil, s.err
	}
	// No id is at -1, so a page after none starts at the first.
	from := slices.IndexFunc(s.listed, func(app apps.Listed) bool { return app.Client.ID == afterID }) + 1
	return s.listed[from:min(from+limit, len(s.listed))], nil
}

func (s *appsCallsService) UpdateClient(_ context.Context, projectID, clientID string, wasRevision int64, r apps.Registration) (apps.Listed, error) {
	return s.one(projectID, clientID, wasRevision, r)
}

func (s *appsCallsService) RotateSecret(_ context.Context, projectID, clientID string, wasRevision int64) (apps.Listed, string, error) {
	app, err := s.one(projectID, clientID, wasRevision)
	return app, s.secret, err
}

func (s *appsCallsService) TenantApps(_ context.Context, tenantID string) ([]apps.Listed, error) {
	s.asked = []any{tenantID}
	return s.listed, s.err
}

func (s *appsCallsService) SetTenantApp(_ context.Context, want apps.TenantApp) (apps.Listed, string, error) {
	app, err := s.one(want)
	return app, s.secret, err
}

func (s *appsCallsService) RemoveTenantApp(_ context.Context, tenantID, clientID string) error {
	s.asked = []any{tenantID, clientID}
	return s.err
}

func (s *appsCallsService) RotateSAMLKey(_ context.Context, projectID string, want apps.KeyChange) (apps.KeyChanged, error) {
	s.asked = []any{projectID, want}
	return s.changed, s.err
}

// appsCallsLooks are the look of the project, and that of a company at its door.
type appsCallsLooks struct{ err error }

func (l appsCallsLooks) Look(_ context.Context, tenantID string) (identity.Look, error) {
	look := identity.Look{Name: "Example"}
	if tenantID != "" {
		look.Tenant = &identity.ShownTenant{TenantID: tenantID, Name: "Acme"}
	}
	return look, l.err
}

// appsCallsOffers offers each way that is missing, and keeps whose ways it was asked for.
type appsCallsOffers struct {
	gateCallsOffers
	asked []string
	err   error
}

func (o *appsCallsOffers) Steps(ctx context.Context, userID string, missing identity.Missing) ([]identity.Step, error) {
	o.asked = append(o.asked, userID)
	if o.err != nil {
		return nil, o.err
	}
	return o.gateCallsOffers.Steps(ctx, userID, missing)
}

// appsCallsBy are the calls in front of a service.
func appsCallsBy(s *appsCallsService) appsCalls {
	return appsCalls{apps: s, looks: appsCallsLooks{}, offers: &appsCallsOffers{}}
}

// appsCallsAsAlice is the context of a call that alice makes.
func appsCallsAsAlice(t *testing.T) context.Context {
	t.Helper()
	return identity.WithCaller(t.Context(), identity.Caller{UserID: "alice"})
}

// appsCallsNeeds is one step: the way that is missing.
func appsCallsNeeds(way string) identity.Missing { return identity.Missing{{{Way: way}}} }

// appsCallsSaid is appProto of an app that it can say.
func appsCallsSaid(t *testing.T, app apps.Listed) *identitypb.OIDCClient {
	t.Helper()
	said, err := appProto(app)
	require.NoError(t, err)
	return said
}

func TestGetOIDCAuthorizationCall(t *testing.T) {
	t.Parallel()
	open := apps.Shown{
		RequestID: "the request", Revision: 2, ClientID: "wiki", ExpiresAtMs: 9000, ClientName: "Wiki", TenantID: "acme",
		Scopes: []string{"openid"}, Consent: true, Opening: identity.Opening{MayOpen: true, Fits: true, AppRole: "Editor"},
	}
	stepMissing := open
	stepMissing.Opening = identity.Opening{Door: door.MoreProofNeeded, Fits: true, Missing: appsCallsNeeds(identity.WayPasskey)}
	noLine := open
	noLine.Consent, noLine.Opening = false, identity.Opening{}
	stranger := apps.Shown{
		RequestID: "the request", Revision: 2, ClientID: "wiki", ExpiresAtMs: 9000, Opening: identity.Opening{Door: door.NotAMember},
	}
	atAcme := &identitypb.Look{Name: "Example", Tenant: &identitypb.TenantLook{TenantId: "acme", Name: "Acme"}}

	for name, c := range map[string]struct {
		shown apps.Shown
		want  *identitypb.GetOIDCAuthorizationResponse
	}{
		"open": {open, &identitypb.GetOIDCAuthorizationResponse{
			RequestId: "the request", Revision: 2, ClientId: "wiki", ClientName: "Wiki", Scopes: []string{"openid"},
			ConsentRequired: true, RequestExpiresAtMs: 9000, TenantId: "acme", MayOpen: true, Fits: true, AppRole: "Editor", Look: atAcme,
		}},
		"a step missing": {stepMissing, &identitypb.GetOIDCAuthorizationResponse{
			RequestId: "the request", Revision: 2, ClientId: "wiki", ClientName: "Wiki", Scopes: []string{"openid"},
			ConsentRequired: true, RequestExpiresAtMs: 9000, TenantId: "acme", Fits: true, Look: atAcme,
			Door: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED,
			Steps: []*identitypb.ProofStep{
				{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PASSKEY, Name: identity.WayPasskey}}},
			},
		}},
		"no line": {noLine, &identitypb.GetOIDCAuthorizationResponse{
			RequestId: "the request", Revision: 2, ClientId: "wiki", ClientName: "Wiki", Scopes: []string{"openid"},
			RequestExpiresAtMs: 9000, TenantId: "acme", Look: atAcme,
		}},
		"a stranger": {stranger, &identitypb.GetOIDCAuthorizationResponse{
			RequestId: "the request", Revision: 2, ClientId: "wiki", RequestExpiresAtMs: 9000, Look: &identitypb.Look{Name: "Example"},
			Door: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, offers := &appsCallsService{shown: c.shown}, &appsCallsOffers{}
			res, err := appsCalls{apps: s, looks: appsCallsLooks{}, offers: offers}.GetOIDCAuthorization(appsCallsAsAlice(t),
				connect.NewRequest(&identitypb.GetOIDCAuthorizationRequest{RequestId: "the request"}))
			require.NoError(t, err)
			callsSame(t, c.want, res.Msg)
			assert.Equal(t, []any{"the request"}, s.asked)
			if len(c.shown.Opening.Missing) == 0 {
				assert.Empty(t, offers.asked)
			} else {
				assert.Equal(t, []string{"alice"}, offers.asked, "a step holds what the caller can use, and nobody else")
			}
		})
	}

	unknown := identity.Refuse(connect.CodeNotFound, refusal.AppRequestUnknown, "this request has ended")
	for name, c := range map[string]struct {
		calls appsCalls
		want  error
	}{
		"an error goes back as it is": {appsCallsBy(&appsCallsService{err: unknown}), unknown},
		"the look does not read": {
			appsCalls{apps: &appsCallsService{shown: open}, looks: appsCallsLooks{err: errAppsCallsDown}}, errAppsCallsDown,
		},
		"the steps do not read": {
			appsCalls{apps: &appsCallsService{shown: stepMissing}, looks: appsCallsLooks{}, offers: &appsCallsOffers{err: errAppsCallsDown}},
			errAppsCallsDown,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			res, err := c.calls.GetOIDCAuthorization(appsCallsAsAlice(t), connect.NewRequest(&identitypb.GetOIDCAuthorizationRequest{}))
			assert.Nil(t, res)
			require.ErrorIs(t, err, c.want)
		})
	}
}

func TestDecideOIDCAuthorizationCall(t *testing.T) {
	t.Parallel()
	for name, approve := range map[string]bool{"approved": true, "denied": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &appsCallsService{next: "https://wiki.example.com/in?code=abc"}
			res, err := appsCallsBy(s).DecideOIDCAuthorization(appsCallsAsAlice(t), connect.NewRequest(
				&identitypb.DecideOIDCAuthorizationRequest{RequestId: "the request", ExpectedRevision: 2, Approve: approve}))
			require.NoError(t, err)
			assert.Equal(t, s.next, res.Msg.GetRedirectUri())
			assert.Equal(t, []any{"the request", int64(2), approve}, s.asked)
			proofCallsUnstored(t, res)
		})
	}

	t.Run("not open to the caller", func(t *testing.T) {
		t.Parallel()
		s := &appsCallsService{err: identity.Refuse(connect.CodePermissionDenied, refusal.AppNotOpened, "you cannot open this app").
			Until(appsCallsNeeds(identity.WayPasskey))}
		res, err := appsCallsBy(s).DecideOIDCAuthorization(appsCallsAsAlice(t),
			connect.NewRequest(&identitypb.DecideOIDCAuthorizationRequest{Approve: true}))
		assert.Nil(t, res)
		requireAsksRefusal(t, err, connect.CodePermissionDenied, refusal.AppNotOpened)

		answer, details := edgeAnswer(t, NewEdge(EdgeDeps{Offers: gateCallsOffers{}}).Answer(appsCallsAsAlice(t), err))
		assert.Equal(t, connect.CodePermissionDenied, answer.Code())
		require.Len(t, details, 1)
		callsSame(t, &identitypb.MoreProofNeededDetails{Steps: []*identitypb.ProofStep{
			{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PASSKEY, Name: identity.WayPasskey}}},
		}}, details[0])
	})
}

func TestListMyAppsCall(t *testing.T) {
	t.Parallel()
	list := func(t *testing.T, offers *appsCallsOffers, mine ...apps.MyApp) (*connect.Response[identitypb.ListMyAppsResponse], error) {
		t.Helper()
		return appsCalls{apps: &appsCallsService{mine: mine}, offers: offers}.
			ListMyApps(appsCallsAsAlice(t), connect.NewRequest(&identitypb.ListMyAppsRequest{}))
	}
	needs := func(id, tenantID, way string) apps.MyApp {
		return apps.MyApp{ClientID: id, TenantID: tenantID, Door: door.MoreProofNeeded, Missing: appsCallsNeeds(way)}
	}

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		offers := &appsCallsOffers{}
		res, err := list(t, offers)
		require.NoError(t, err)
		assert.Empty(t, res.Msg.GetApps())
		assert.Empty(t, offers.asked)
	})

	t.Run("in the order of the service, each with its step", func(t *testing.T) {
		t.Parallel()
		offers := &appsCallsOffers{}
		res, err := list(t, offers,
			apps.MyApp{ClientID: "wiki"},
			needs("mail", "acme", identity.WayPasskey), needs("board", "acme", identity.WayPasskey),
			needs("bank", "acme", identity.WayEmailCode), needs("board of beta", "beta", identity.WayPasskey),
			apps.MyApp{ClientID: "archive", TenantID: "acme", Door: door.Ended},
		)
		require.NoError(t, err)

		var got [][2]string
		for _, app := range res.Msg.GetApps() {
			row := [2]string{app.GetClientId()}
			if len(app.GetSteps()) > 0 {
				row[1] = app.GetSteps()[0].GetAnyOf()[0].GetName()
			}
			got = append(got, row)
		}
		assert.Equal(t, [][2]string{
			{"wiki"},
			{"mail", identity.WayPasskey},
			{"board", identity.WayPasskey},
			{"bank", identity.WayEmailCode},
			{"board of beta", identity.WayPasskey},
			{"archive"},
		}, got)
		assert.Equal(t, []string{"alice", "alice", "alice"}, offers.asked, "two apps of one company that miss the same are one question")
	})

	t.Run("an error goes back as it is", func(t *testing.T) {
		t.Parallel()
		_, err := appsCallsBy(&appsCallsService{err: errAppsCallsDown}).
			ListMyApps(appsCallsAsAlice(t), connect.NewRequest(&identitypb.ListMyAppsRequest{}))
		require.ErrorIs(t, err, errAppsCallsDown)
	})

	t.Run("the steps do not read", func(t *testing.T) {
		t.Parallel()
		_, err := list(t, &appsCallsOffers{err: errAppsCallsDown}, needs("mail", "acme", identity.WayPasskey))
		require.ErrorIs(t, err, errAppsCallsDown)
	})

	t.Run("a word of the door that nobody knows", func(t *testing.T) {
		t.Parallel()
		_, err := list(t, &appsCallsOffers{}, apps.MyApp{ClientID: "wiki", Door: "elsewhere"})
		requireAsksFault(t, err)
	})
}

func TestCheckAppAccessCall(t *testing.T) {
	t.Parallel()
	open := apps.Standing{Open: true, UserID: "alice", Name: "Alice", Address: "alice@acme.example", AppRole: "Editor", ExpiresAtMs: 9000}
	ask := func(t *testing.T, s *appsCallsService, address string) (*connect.Response[identitypb.CheckAppAccessResponse], error) {
		t.Helper()
		// What a gate says of itself is not asked, so the app is that of the secret.
		ctx := identity.WithCaller(t.Context(), identity.Caller{Credential: "wiki", Network: "192.0.2.9"})
		return appsCallsBy(s).CheckAppAccess(ctx,
			connect.NewRequest(&identitypb.CheckAppAccessRequest{AppSessionId: "the session", ClientAddress: address}))
	}

	t.Run("open", func(t *testing.T) {
		t.Parallel()
		res, err := ask(t, &appsCallsService{standing: open}, "")
		require.NoError(t, err)
		callsAllSet(t, res.Msg)
		callsSame(t, &identitypb.CheckAppAccessResponse{
			Open: true, UserId: "alice", Name: "Alice", Address: "alice@acme.example", AppRole: "Editor", ExpiresAtMs: 9000,
			AskAgainSeconds: 60,
		}, res.Msg)
	})

	t.Run("not open is empty, whatever else is known", func(t *testing.T) {
		t.Parallel()
		shut := open
		shut.Open = false
		for _, standing := range []apps.Standing{{}, shut} {
			res, err := ask(t, &appsCallsService{standing: standing}, "")
			require.NoError(t, err)
			callsSame(t, &identitypb.CheckAppAccessResponse{}, res.Msg)
		}
	})

	for _, address := range []string{"", "203.0.113.7", "2001:db8::7", "::ffff:203.0.113.7"} {
		t.Run("the app of the secret asks from "+address, func(t *testing.T) {
			t.Parallel()
			s := &appsCallsService{standing: open}
			_, err := ask(t, s, address)
			require.NoError(t, err)
			assert.Equal(t, []any{"wiki", "the session", address}, s.asked)
		})
	}

	for name, address := range map[string]string{
		"an address with a port": "203.0.113.7:443",
		"a list of addresses":    "203.0.113.7, 198.51.100.4",
		"a network":              "203.0.113.0/24",
		"a name":                 "wiki.example.com",
		"a space":                " ",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &appsCallsService{standing: open}
			res, err := ask(t, s, address)
			assert.Nil(t, res)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
			assert.NotContains(t, err.Error(), "203.0.113")
			assert.Nil(t, s.asked)
		})
	}

	t.Run("an error goes back as it is", func(t *testing.T) {
		t.Parallel()
		_, err := ask(t, &appsCallsService{err: errAppsCallsDown}, "")
		require.ErrorIs(t, err, errAppsCallsDown)
	})
}

func TestListTenantAppsCall(t *testing.T) {
	t.Parallel()
	wiki, board := appsCallsKept(t, "wiki", appsCallsRegistration()), appsCallsKept(t, "board", appsCallsRegistration())
	board.Inside, board.ClosesBy, board.TellingFailsSinceMs = 0, "asks", 0
	list := func(t *testing.T, s *appsCallsService) (*connect.Response[identitypb.ListTenantAppsResponse], error) {
		t.Helper()
		return appsCallsBy(s).ListTenantApps(t.Context(), connect.NewRequest(&identitypb.ListTenantAppsRequest{TenantId: "acme"}))
	}

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		res, err := list(t, &appsCallsService{})
		require.NoError(t, err)
		callsSame(t, &identitypb.ListTenantAppsResponse{}, res.Msg)
	})

	t.Run("two with their status", func(t *testing.T) {
		t.Parallel()
		s := &appsCallsService{listed: []apps.Listed{wiki, board}}
		res, err := list(t, s)
		require.NoError(t, err)
		callsSame(t, &identitypb.ListTenantAppsResponse{
			Clients: []*identitypb.OIDCClient{appsCallsSaid(t, wiki), appsCallsSaid(t, board)},
		}, res.Msg)
		assert.Equal(t, int32(4), res.Msg.GetClients()[0].GetStatus().GetOpenSessions())
		assert.Zero(t, res.Msg.GetClients()[1].GetStatus().GetOpenSessions())
		assert.Equal(t, []any{"acme"}, s.asked)
	})

	t.Run("one that cannot be said is not left out", func(t *testing.T) {
		t.Parallel()
		odd := board
		odd.App.Kind = "door"
		_, err := list(t, &appsCallsService{listed: []apps.Listed{wiki, odd}})
		requireAsksFault(t, err)
	})

	t.Run("an error goes back as it is", func(t *testing.T) {
		t.Parallel()
		_, err := list(t, &appsCallsService{err: errAppsCallsDown})
		require.ErrorIs(t, err, errAppsCallsDown)
	})
}

func TestSetTenantAppCall(t *testing.T) {
	t.Parallel()
	wiki := appsCallsKept(t, "wiki", appsCallsRegistration())
	whole := func() *identitypb.SetTenantAppRequest {
		return &identitypb.SetTenantAppRequest{
			TenantId: "acme", ClientId: "wiki", ExpectedRevision: 2, Type: identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL,
			Settings: appsCallsSettings(), NewSecret: true, ClientRequestId: "once",
		}
	}

	for name, c := range map[string]struct {
		change func(m *identitypb.SetTenantAppRequest)
		secret string
		want   func(want *apps.TenantApp)
	}{
		"a new one with its secret": {
			func(m *identitypb.SetTenantAppRequest) { m.ClientId, m.ExpectedRevision, m.NewSecret = "", 0, false },
			appsCallsSecret,
			func(want *apps.TenantApp) { want.ClientID, want.WasRevision, want.NewSecret = "", 0, false },
		},
		"a change with a new secret": {func(*identitypb.SetTenantAppRequest) {}, appsCallsSecret, func(*apps.TenantApp) {}},
		"a change without one": {
			func(m *identitypb.SetTenantAppRequest) {
				m.Type, m.NewSecret = identitypb.OIDCClientType_OIDC_CLIENT_TYPE_UNSPECIFIED, false
			},
			"",
			func(want *apps.TenantApp) { want.Type, want.NewSecret = "", false },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked := whole()
			c.change(asked)
			want := apps.TenantApp{
				TenantID: "acme", ClientID: "wiki", WasRevision: 2, Type: store.ClientConfidential, Registration: appsCallsRegistration(),
				NewSecret: true, RequestID: "once", Request: asked,
			}
			c.want(&want)

			s := &appsCallsService{listed: []apps.Listed{wiki}, secret: c.secret}
			res, err := appsCallsBy(s).SetTenantApp(t.Context(), connect.NewRequest(asked))
			require.NoError(t, err)
			callsSame(t, &identitypb.SetTenantAppResponse{Client: appsCallsSaid(t, wiki), ClientSecret: c.secret}, res.Msg)
			assert.Equal(t, []any{want}, s.asked)
			proofCallsUnstored(t, res)
		})
	}

	for name, c := range map[string]struct {
		change func(m *identitypb.SetTenantAppRequest)
		reason refusal.Reason
	}{
		"no settings":  {func(m *identitypb.SetTenantAppRequest) { m.Settings = nil }, refusal.AppSettingsInvalid},
		"no such type": {func(m *identitypb.SetTenantAppRequest) { m.Type = 99 }, refusal.AppSettingsInvalid},
		"a line that names nobody": {
			func(m *identitypb.SetTenantAppRequest) { m.Settings.App.Access[0].Who = nil }, refusal.AppLineInvalid,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked := whole()
			c.change(asked)
			s := &appsCallsService{listed: []apps.Listed{wiki}}
			res, err := appsCallsBy(s).SetTenantApp(t.Context(), connect.NewRequest(asked))
			assert.Nil(t, res)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, c.reason)
			assert.Nil(t, s.asked)
		})
	}

	t.Run("an error goes back as it is, without the secret", func(t *testing.T) {
		t.Parallel()
		stale := identity.Refuse(connect.CodeAborted, refusal.AppRevisionStale, "the app was changed since")
		odd := wiki
		odd.App.Kind = "door"
		for _, s := range []*appsCallsService{{err: stale, secret: appsCallsSecret}, {listed: []apps.Listed{odd}, secret: appsCallsSecret}} {
			res, err := appsCallsBy(s).SetTenantApp(t.Context(), connect.NewRequest(whole()))
			assert.Nil(t, res)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), appsCallsSecret)
			if s.err != nil {
				require.ErrorIs(t, err, stale)
			}
		}
	})
}

func TestRemoveTenantAppCall(t *testing.T) {
	t.Parallel()
	remove := func(t *testing.T, s *appsCallsService) (*connect.Response[identitypb.RemoveTenantAppResponse], error) {
		t.Helper()
		return appsCallsBy(s).RemoveTenantApp(t.Context(),
			connect.NewRequest(&identitypb.RemoveTenantAppRequest{TenantId: "acme", ClientId: "wiki", Reason: "nobody uses it"}))
	}

	t.Run("removed, and twice", func(t *testing.T) {
		t.Parallel()
		s := &appsCallsService{}
		for range 2 {
			res, err := remove(t, s)
			require.NoError(t, err)
			callsSame(t, &identitypb.RemoveTenantAppResponse{}, res.Msg)
			assert.Equal(t, []any{"acme", "wiki"}, s.asked)
		}
	})

	t.Run("another company's", func(t *testing.T) {
		t.Parallel()
		res, err := remove(t, &appsCallsService{err: identity.Refuse(connect.CodeNotFound, refusal.AppUnknown, "there is no such app")})
		assert.Nil(t, res)
		requireAsksRefusal(t, err, connect.CodeNotFound, refusal.AppUnknown)
	})
}

func TestAdminRotateProjectSAMLKeyCall(t *testing.T) {
	t.Parallel()
	rotate := func(t *testing.T, s *appsCallsService, projectID string, overlap int64) (*connect.Response[identitypb.AdminRotateProjectSAMLKeyResponse], error) {
		t.Helper()
		return appsCallsBy(s).AdminRotateProjectSAMLKey(t.Context(), connect.NewRequest(
			&identitypb.AdminRotateProjectSAMLKeyRequest{
				ProjectId: projectID, TenantId: "acme", OverlapSeconds: overlap, DropPrevious: true,
			}))
	}

	t.Run("the four fields", func(t *testing.T) {
		t.Parallel()
		s := &appsCallsService{changed: apps.KeyChanged{CertificateSHA256: "ab12", NotAfterMs: 9000, PreviousPublishedUntilMs: 5000}}
		res, err := rotate(t, s, appsCallsProject, 3600)
		require.NoError(t, err)
		callsAllSet(t, res.Msg)
		callsSame(t, &identitypb.AdminRotateProjectSAMLKeyResponse{
			CertificateSha256: "ab12", NotAfterMs: 9000, PreviousPublishedUntilMs: 5000,
		}, res.Msg)
		assert.Equal(t, []any{appsCallsProject, apps.KeyChange{TenantID: "acme", OverlapSeconds: 3600, DropPrevious: true}}, s.asked)
	})

	t.Run("an overlap below 0", func(t *testing.T) {
		t.Parallel()
		s := &appsCallsService{err: identity.Refuse(connect.CodeInvalidArgument, refusal.SAMLKeyTimeInvalid, "an overlap is 0 or more")}
		res, err := rotate(t, s, appsCallsProject, -1)
		assert.Nil(t, res)
		requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.SAMLKeyTimeInvalid)
		assert.Equal(t, []any{appsCallsProject, apps.KeyChange{TenantID: "acme", OverlapSeconds: -1, DropPrevious: true}}, s.asked)
	})

	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		s := &appsCallsService{}
		res, err := rotate(t, s, "", 0)
		assert.Nil(t, res)
		requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
		assert.Nil(t, s.asked)
	})
}

func TestCreateAppCall(t *testing.T) {
	t.Parallel()
	const confidential = identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL

	for name, c := range map[string]struct {
		kind       identitypb.OIDCClientType
		clientType string
		secret     string
	}{
		"confidential with its secret": {confidential, store.ClientConfidential, appsCallsSecret},
		"public without":               {identitypb.OIDCClientType_OIDC_CLIENT_TYPE_PUBLIC, store.ClientPublic, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			made := appsCallsKept(t, "wiki", appsCallsRegistration())
			made.Client.Type = c.clientType
			s := &appsCallsService{listed: []apps.Listed{made}, secret: c.secret}
			client, secret, err := appsCallsBy(s).create(t.Context(), appsCallsProject, c.kind, appsCallsSettings())
			require.NoError(t, err)
			assert.Equal(t, c.secret, secret)
			assert.Equal(t, []any{appsCallsProject, c.clientType, appsCallsRegistration()}, s.asked)
			callsSame(t, appsCallsSaid(t, made), client)
		})
	}

	toNobody := appsCallsSettings()
	toNobody.App.Access[3].Who = &identitypb.AppAccess_Everyone{}
	for name, c := range map[string]struct {
		projectID string
		kind      identitypb.OIDCClientType
		settings  *identitypb.OIDCClientSettings
		reason    refusal.Reason
	}{
		"no settings":              {appsCallsProject, confidential, nil, refusal.AppSettingsInvalid},
		"no type":                  {appsCallsProject, 0, appsCallsSettings(), refusal.AppSettingsInvalid},
		"no such type":             {appsCallsProject, 99, appsCallsSettings(), refusal.AppSettingsInvalid},
		"a line that names nobody": {appsCallsProject, confidential, toNobody, refusal.AppLineInvalid},
		"no project":               {"", confidential, appsCallsSettings(), refusal.ProjectNotNamed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &appsCallsService{}
			client, secret, err := appsCallsBy(s).create(t.Context(), c.projectID, c.kind, c.settings)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, c.reason)
			assert.Nil(t, client)
			assert.Empty(t, secret)
			assert.Nil(t, s.asked)
		})
	}

	t.Run("one that cannot be said comes without its secret", func(t *testing.T) {
		t.Parallel()
		odd := appsCallsKept(t, "wiki", appsCallsRegistration())
		odd.App.Kind = "door"
		client, secret, err := appsCallsBy(&appsCallsService{listed: []apps.Listed{odd}, secret: appsCallsSecret}).
			create(t.Context(), appsCallsProject, confidential, appsCallsSettings())
		requireAsksFault(t, err)
		assert.Nil(t, client)
		assert.Empty(t, secret)
	})
}

// appsCallsCall is a call of the handlers, whoever makes it.
type appsCallsCall[Q, A any] func(appsCalls, context.Context, *connect.Request[Q]) (*connect.Response[A], error)

// appsCallsRefuses checks that a call about a project's app hands back what the service refuses, and does not ask it
// where no project is named.
func appsCallsRefuses[Q, A any](t *testing.T, call appsCallsCall[Q, A], ask func(projectID string) *Q, code connect.Code, reason refusal.Reason) {
	t.Helper()

	t.Run("refused with "+string(reason), func(t *testing.T) {
		t.Parallel()
		s := &appsCallsService{err: identity.Refuse(code, reason, "it is refused"), secret: appsCallsSecret}
		res, err := call(appsCallsBy(s), t.Context(), connect.NewRequest(ask(appsCallsProject)))
		assert.Nil(t, res)
		requireAsksRefusal(t, err, code, reason)
	})

	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		s := &appsCallsService{}
		res, err := call(appsCallsBy(s), t.Context(), connect.NewRequest(ask("")))
		assert.Nil(t, res)
		requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
		assert.Nil(t, s.asked)
	})
}

// appsCallsMakes checks a call that makes a secret: the app and its secret in an answer that nothing may store.
func appsCallsMakes[Q, A any, M interface {
	*A
	proto.Message
	GetClient() *identitypb.OIDCClient
	GetClientSecret() string
}](t *testing.T, call appsCallsCall[Q, A], ask *Q, asked ...any) {
	t.Helper()
	t.Run("the app and its secret", func(t *testing.T) {
		t.Parallel()
		wiki := appsCallsKept(t, "wiki", appsCallsRegistration())
		s := &appsCallsService{listed: []apps.Listed{wiki}, secret: appsCallsSecret}
		res, err := call(appsCallsBy(s), t.Context(), connect.NewRequest(ask))
		require.NoError(t, err)
		answer := M(res.Msg)
		callsAllSet(t, answer)
		assert.Equal(t, "wiki", answer.GetClient().GetClientId())
		assert.Equal(t, wiki.Client.Revision, answer.GetClient().GetRevision())
		assert.Equal(t, appsCallsSecret, answer.GetClientSecret())
		assert.Equal(t, asked, s.asked)
		proofCallsUnstored(t, res)
	})
}

// appsCallsReturns checks a call that answers one app, with its status.
func appsCallsReturns[Q, A any, M interface {
	*A
	proto.Message
	GetClient() *identitypb.OIDCClient
}](t *testing.T, call appsCallsCall[Q, A], ask *Q, asked ...any) {
	t.Helper()
	t.Run("the app with its status", func(t *testing.T) {
		t.Parallel()
		wiki := appsCallsKept(t, "wiki", appsCallsRegistration())
		s := &appsCallsService{listed: []apps.Listed{wiki}}
		res, err := call(appsCallsBy(s), t.Context(), connect.NewRequest(ask))
		require.NoError(t, err)
		callsAllSet(t, M(res.Msg))
		callsSame(t, appsCallsSaid(t, wiki), M(res.Msg).GetClient())
		callsAllSet(t, M(res.Msg).GetClient().GetStatus())
		assert.Equal(t, asked, s.asked)
	})
}

// appsCallsPages checks a call that lists the apps of a project.
func appsCallsPages[Q, A any, M interface {
	*A
	GetClients() []*identitypb.OIDCClient
}](t *testing.T, call appsCallsCall[Q, A], ask func(projectID, afterID string, limit int32) *Q) {
	t.Helper()
	page := func(t *testing.T, s *appsCallsService, afterID string) []string {
		t.Helper()
		res, err := call(appsCallsBy(s), t.Context(), connect.NewRequest(ask(appsCallsProject, afterID, 2)))
		require.NoError(t, err)
		assert.Equal(t, []any{appsCallsProject, afterID, 2}, s.asked)
		var ids []string
		for _, client := range M(res.Msg).GetClients() {
			ids = append(ids, client.GetClientId())
		}
		return ids
	}

	t.Run("a page and the next", func(t *testing.T) {
		t.Parallel()
		s := &appsCallsService{}
		for _, id := range []string{"board", "mail", "wiki"} {
			s.listed = append(s.listed, appsCallsKept(t, id, appsCallsRegistration()))
		}
		assert.Equal(t, []string{"board", "mail"}, page(t, s, ""))
		assert.Equal(t, []string{"wiki"}, page(t, s, "mail"))
		assert.Empty(t, page(t, s, "wiki"))
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, page(t, &appsCallsService{}, ""))
	})

	appsCallsRefuses(t, call, func(projectID string) *Q { return ask(projectID, "", 2) },
		connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
}

func TestAdminCreateOIDCClientCall(t *testing.T) {
	t.Parallel()
	ask := func(projectID string) *identitypb.AdminCreateOIDCClientRequest {
		return &identitypb.AdminCreateOIDCClientRequest{
			ProjectId: projectID, Type: identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: appsCallsSettings(),
		}
	}
	appsCallsMakes(t, appsCalls.AdminCreateOIDCClient, ask(appsCallsProject),
		appsCallsProject, store.ClientConfidential, appsCallsRegistration())
	appsCallsRefuses(t, appsCalls.AdminCreateOIDCClient, ask, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
}

func TestAdminGetOIDCClientCall(t *testing.T) {
	t.Parallel()
	ask := func(projectID string) *identitypb.AdminGetOIDCClientRequest {
		return &identitypb.AdminGetOIDCClientRequest{ProjectId: projectID, ClientId: "wiki"}
	}
	appsCallsReturns(t, appsCalls.AdminGetOIDCClient, ask(appsCallsProject), appsCallsProject, "wiki")
	appsCallsRefuses(t, appsCalls.AdminGetOIDCClient, ask, connect.CodeNotFound, refusal.AppUnknown)
}

func TestAdminListOIDCClientsCall(t *testing.T) {
	t.Parallel()
	appsCallsPages(t, appsCalls.AdminListOIDCClients, func(projectID, afterID string, limit int32) *identitypb.AdminListOIDCClientsRequest {
		return &identitypb.AdminListOIDCClientsRequest{ProjectId: projectID, AfterClientId: afterID, Limit: limit}
	})
}

func TestAdminUpdateOIDCClientCall(t *testing.T) {
	t.Parallel()
	ask := func(projectID string) *identitypb.AdminUpdateOIDCClientRequest {
		return &identitypb.AdminUpdateOIDCClientRequest{
			ProjectId: projectID, ClientId: "wiki", ExpectedRevision: 2, Settings: appsCallsSettings(),
		}
	}
	appsCallsReturns(t, appsCalls.AdminUpdateOIDCClient, ask(appsCallsProject), appsCallsProject, "wiki", int64(2), appsCallsRegistration())
	appsCallsRefuses(t, appsCalls.AdminUpdateOIDCClient, ask, connect.CodeAborted, refusal.AppRevisionStale)
	appsCallsNeedsSettings(t, appsCalls.AdminUpdateOIDCClient,
		&identitypb.AdminUpdateOIDCClientRequest{ProjectId: appsCallsProject, ClientId: "wiki", ExpectedRevision: 2})
}

// appsCallsNeedsSettings checks that a change without settings is refused, and never one that clears them all.
func appsCallsNeedsSettings[Q, A any](t *testing.T, call appsCallsCall[Q, A], ask *Q) {
	t.Helper()
	t.Run("no settings", func(t *testing.T) {
		t.Parallel()
		s := &appsCallsService{}
		res, err := call(appsCallsBy(s), t.Context(), connect.NewRequest(ask))
		assert.Nil(t, res)
		requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
		assert.Nil(t, s.asked)
	})
}

func TestAdminRotateOIDCClientSecretCall(t *testing.T) {
	t.Parallel()
	ask := func(projectID string) *identitypb.AdminRotateOIDCClientSecretRequest {
		return &identitypb.AdminRotateOIDCClientSecretRequest{ProjectId: projectID, ClientId: "wiki", ExpectedRevision: 2}
	}
	appsCallsMakes(t, appsCalls.AdminRotateOIDCClientSecret, ask(appsCallsProject), appsCallsProject, "wiki", int64(2))
	appsCallsRefuses(t, appsCalls.AdminRotateOIDCClientSecret, ask, connect.CodeFailedPrecondition, refusal.AppHasNoSecret)
}

func TestCreateProjectOIDCClientCall(t *testing.T) {
	t.Parallel()
	ask := func(projectID string) *identitypb.CreateProjectOIDCClientRequest {
		return &identitypb.CreateProjectOIDCClientRequest{
			ProjectId: projectID, Type: identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: appsCallsSettings(),
		}
	}
	appsCallsMakes(t, appsCalls.CreateProjectOIDCClient, ask(appsCallsProject),
		appsCallsProject, store.ClientConfidential, appsCallsRegistration())
	appsCallsRefuses(t, appsCalls.CreateProjectOIDCClient, ask, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
}

func TestGetProjectOIDCClientCall(t *testing.T) {
	t.Parallel()
	ask := func(projectID string) *identitypb.GetProjectOIDCClientRequest {
		return &identitypb.GetProjectOIDCClientRequest{ProjectId: projectID, ClientId: "wiki"}
	}
	appsCallsReturns(t, appsCalls.GetProjectOIDCClient, ask(appsCallsProject), appsCallsProject, "wiki")
	appsCallsRefuses(t, appsCalls.GetProjectOIDCClient, ask, connect.CodeNotFound, refusal.AppUnknown)
}

func TestListProjectOIDCClientsCall(t *testing.T) {
	t.Parallel()
	appsCallsPages(t, appsCalls.ListProjectOIDCClients, func(projectID, afterID string, limit int32) *identitypb.ListProjectOIDCClientsRequest {
		return &identitypb.ListProjectOIDCClientsRequest{ProjectId: projectID, AfterClientId: afterID, Limit: limit}
	})
}

func TestUpdateProjectOIDCClientCall(t *testing.T) {
	t.Parallel()
	ask := func(projectID string) *identitypb.UpdateProjectOIDCClientRequest {
		return &identitypb.UpdateProjectOIDCClientRequest{
			ProjectId: projectID, ClientId: "wiki", ExpectedRevision: 2, Settings: appsCallsSettings(),
		}
	}
	appsCallsReturns(t, appsCalls.UpdateProjectOIDCClient, ask(appsCallsProject), appsCallsProject, "wiki", int64(2), appsCallsRegistration())
	appsCallsRefuses(t, appsCalls.UpdateProjectOIDCClient, ask, connect.CodeAborted, refusal.AppRevisionStale)
	appsCallsNeedsSettings(t, appsCalls.UpdateProjectOIDCClient,
		&identitypb.UpdateProjectOIDCClientRequest{ProjectId: appsCallsProject, ClientId: "wiki", ExpectedRevision: 2})
}

func TestRotateProjectOIDCClientSecretCall(t *testing.T) {
	t.Parallel()
	ask := func(projectID string) *identitypb.RotateProjectOIDCClientSecretRequest {
		return &identitypb.RotateProjectOIDCClientSecretRequest{ProjectId: projectID, ClientId: "wiki", ExpectedRevision: 2}
	}
	appsCallsMakes(t, appsCalls.RotateProjectOIDCClientSecret, ask(appsCallsProject), appsCallsProject, "wiki", int64(2))
	appsCallsRefuses(t, appsCalls.RotateProjectOIDCClientSecret, ask, connect.CodeFailedPrecondition, refusal.AppHasNoSecret)
}
