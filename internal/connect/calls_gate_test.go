package connect

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestSaysProject(t *testing.T) {
	t.Parallel()
	require.NoError(t, saysProject("a project"))

	var refused *identity.Refusal
	require.ErrorAs(t, saysProject(""), &refused)
	assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
	assert.Equal(t, refusal.ProjectNotNamed, refused.Reason)
}

func TestGateCallsListAuditEvents(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newGateCallsWorld(t, db)
	project := identity.ProjectOf(w.product).ID
	line := func(n int, eventType, actor, target string) identity.AuditEvent {
		return identity.AuditEvent{
			ID: fmt.Sprintf("%s-line-%d", project, n), ProjectID: project, EventType: eventType, Actor: actor, Target: target,
			Success: true, Details: json.RawMessage(`{}`), OccurredAtMs: int64(1000 * n),
		}
	}
	require.NoError(t, store.NewAuditEvents(db).Insert(w.product, []identity.AuditEvent{
		line(1, "sign_up", "alice", "alice"), line(2, "entered", "alice", "acme"), line(3, "entered", "bob", "acme"),
		line(4, "member_changed", "bob", "alice"),
	}))
	list := func(t *testing.T, token string, asks *identitypb.ListAuditEventsRequest) (numbers []int, next string, err error) {
		t.Helper()
		page, err := gateCallsSend(t, w.client.ListAuditEvents, token, asks)
		numbers = make([]int, len(page.GetEvents()))
		for i, e := range page.GetEvents() {
			_, scanErr := fmt.Sscanf(e.GetId(), project+"-line-%d", &numbers[i])
			require.NoError(t, scanErr)
		}
		return numbers, page.GetNextCursor(), err
	}

	t.Run("in two pages", func(t *testing.T) {
		first, next, err := list(t, gateCallsAdmin, &identitypb.ListAuditEventsRequest{Limit: 3})
		require.NoError(t, err)
		assert.Equal(t, []int{4, 3, 2}, first, "the newest first")
		require.NotEmpty(t, next)

		second, next, err := list(t, gateCallsAdmin, &identitypb.ListAuditEventsRequest{Limit: 3, Cursor: next})
		require.NoError(t, err)
		assert.Equal(t, []int{1}, second)
		assert.Empty(t, next)
	})

	for name, tc := range map[string]struct {
		asks *identitypb.ListAuditEventsRequest
		want []int
	}{
		"by who did it":        {&identitypb.ListAuditEventsRequest{ActorUserId: "bob"}, []int{4, 3}},
		"by whom it was about": {&identitypb.ListAuditEventsRequest{TargetUserId: "alice"}, []int{4, 1}},
		"by its type":          {&identitypb.ListAuditEventsRequest{EventType: "entered"}, []int{3, 2}},
		"from a time":          {&identitypb.ListAuditEventsRequest{StartTimeMs: 3000}, []int{4, 3}},
		"to a time":            {&identitypb.ListAuditEventsRequest{EndTimeMs: 2000}, []int{2, 1}},
		"by all of them": {
			&identitypb.ListAuditEventsRequest{ActorUserId: "alice", TargetUserId: "acme", EventType: "entered", StartTimeMs: 1000, EndTimeMs: 3000},
			[]int{2},
		},
		"by a type nobody writes": {&identitypb.ListAuditEventsRequest{EventType: "an_older_type"}, []int{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, next, err := list(t, gateCallsAdmin, tc.asks)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Empty(t, next)
		})
	}

	t.Run("a cursor somebody made up", func(t *testing.T) {
		_, _, err := list(t, gateCallsAdmin, &identitypb.ListAuditEventsRequest{Cursor: "made-up"})
		w.refused(t, err, connect.CodeInvalidArgument, refusal.AuditCursorInvalid)
	})

	t.Run("a member is refused", func(t *testing.T) {
		_, _, err := list(t, gateCallsMember, &identitypb.ListAuditEventsRequest{})
		w.refused(t, err, connect.CodePermissionDenied, refusal.CallerProjectRole)
	})

	t.Run("nobody is refused", func(t *testing.T) {
		_, _, err := list(t, "", &identitypb.ListAuditEventsRequest{})
		w.refused(t, err, connect.CodeUnauthenticated, refusal.MissingBearer)
	})

	t.Run("what the staff did to a company says why", func(t *testing.T) {
		ctx := identity.WithCaller(w.product, identity.Caller{UserID: "sam", Staff: true, Reason: "the owner lost their phone"})
		require.NoError(t, w.events.Audit(ctx, identity.AuditEvent{
			TenantID: "acme", EventType: "staff_change", Success: true, Details: json.RawMessage(`{"what":"rule_changed"}`),
		}))
		page, err := gateCallsSend(t, w.client.ListAuditEvents, gateCallsAdmin, &identitypb.ListAuditEventsRequest{EventType: "staff_change"})
		require.NoError(t, err)
		require.Len(t, page.GetEvents(), 1)
		assert.JSONEq(t, `{"what":"rule_changed","reason":"the owner lost their phone"}`, page.GetEvents()[0].GetDetails())
	})
}

// gateCallsNew is a server that has no platform admin yet.
func gateCallsNew(w *gateCallsWorld) { w.fresh = true }

func TestGateCallsCreateFirstPlatformAdmin(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	alice := func(key *identitypb.AddNonHumanIdentityKeyRequest) *identitypb.CreateFirstPlatformAdminRequest {
		return &identitypb.CreateFirstPlatformAdminRequest{Email: "alice@acme.example", Password: gateCallsPassword, MachineKey: key}
	}
	setup := func() *identitypb.AddNonHumanIdentityKeyRequest {
		return &identitypb.AddNonHumanIdentityKeyRequest{
			Name: "setup", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, PublicKey: []byte("the public key of setup"),
			ExpiresAt: &timestamppb.Timestamp{Seconds: 9_000_000_000},
		}
	}

	t.Run("made, and signs in", func(t *testing.T) {
		w := newGateCallsWorld(t, db, gateCallsNew)
		made, err := w.first(t, gateCallsSecret, alice(nil))
		require.NoError(t, err)
		require.NotEmpty(t, made.GetAdminId())
		gateCallsSame(t, &identitypb.CreateFirstPlatformAdminResponse{AdminId: made.GetAdminId(), Email: "alice@acme.example"}, made)
		assert.True(t, w.opens(t, made.GetAdminId(), gateCallsPassword))
		assert.Equal(t, []string{made.GetAdminId()}, w.admins(t))

		w.signIn(w.staff, t, gateCallsOperator, made.GetAdminId(), identity.RoleAdmin)
		_, err = gateCallsSend(t, w.client.AdminListPlatformAdmins, gateCallsOperator, &identitypb.AdminListPlatformAdminsRequest{})
		require.NoError(t, err, "with a session of theirs they are the operator")
	})

	t.Run("with a password made here", func(t *testing.T) {
		w := newGateCallsWorld(t, db, gateCallsNew)
		made, err := w.first(t, gateCallsSecret, &identitypb.CreateFirstPlatformAdminRequest{Email: "alice@acme.example"})
		require.NoError(t, err)
		require.NotEmpty(t, made.GetGeneratedPassword())
		assert.True(t, w.opens(t, made.GetAdminId(), made.GetGeneratedPassword()))
	})

	t.Run("a second", func(t *testing.T) {
		w := newGateCallsWorld(t, db, gateCallsNew)
		made, err := w.first(t, gateCallsSecret, alice(nil))
		require.NoError(t, err)
		_, err = w.first(t, gateCallsSecret, &identitypb.CreateFirstPlatformAdminRequest{Email: "bob@acme.example", Password: gateCallsPassword})
		w.refused(t, err, connect.CodeFailedPrecondition, refusal.FirstAdminExists)
		assert.Equal(t, []string{made.GetAdminId()}, w.admins(t))
		assert.Equal(t, 1, w.people(t))
	})

	for name, tc := range map[string]struct {
		change func(t *testing.T, w *gateCallsWorld)
		secret string
		asks   *identitypb.CreateFirstPlatformAdminRequest
		code   connect.Code
		reason refusal.Reason
	}{
		"a wrong secret": {
			secret: "another-secret", asks: alice(nil), code: connect.CodePermissionDenied, reason: refusal.OperatorSecretWrong,
		},
		"no staff project": {
			change: func(_ *testing.T, w *gateCallsWorld) { w.host.StaffProjectID = "" }, secret: gateCallsSecret, asks: alice(nil),
			code: connect.CodeUnimplemented, reason: refusal.OperatorNotSetUp,
		},
		"a server that makes none this way": {
			change: func(_ *testing.T, w *gateCallsWorld) { w.host.FirstAdminOff = true }, secret: gateCallsSecret, asks: alice(nil),
			code: connect.CodeFailedPrecondition, reason: refusal.FirstAdminOff,
		},
		"an address somebody has": {
			change: func(t *testing.T, w *gateCallsWorld) {
				t.Helper()
				w.person(t, "alice@acme.example")
			},
			secret: gateCallsSecret, asks: alice(nil), code: connect.CodeAlreadyExists, reason: refusal.FirstAdminHeld,
		},
		"a weak password": {
			secret: gateCallsSecret, asks: &identitypb.CreateFirstPlatformAdminRequest{Email: "alice@acme.example", Password: "alice"},
			code: connect.CodeInvalidArgument, reason: refusal.PasswordTooWeak,
		},
		"no address": {
			secret: gateCallsSecret, asks: &identitypb.CreateFirstPlatformAdminRequest{Password: gateCallsPassword},
			code: connect.CodeInvalidArgument, reason: refusal.FirstAdminInvalid,
		},
		"a key of an identity there is": {
			secret: gateCallsSecret, asks: alice(&identitypb.AddNonHumanIdentityKeyRequest{NonHumanIdentityId: "somebody"}),
			code: connect.CodeInvalidArgument, reason: refusal.NonHumanInvalid,
		},
		"an identity that cannot be made": {
			change: func(_ *testing.T, w *gateCallsWorld) {
				w.machines.err = identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid, "public_key: is no key")
			},
			secret: gateCallsSecret, asks: alice(setup()), code: connect.CodeInvalidArgument, reason: refusal.NonHumanInvalid,
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newGateCallsWorld(t, db, gateCallsNew)
			if tc.change != nil {
				tc.change(t, w)
				w.serve(t)
			}
			people := w.people(t)
			made, err := w.first(t, tc.secret, tc.asks)
			w.refused(t, err, tc.code, tc.reason)
			assert.Nil(t, made)
			assert.Empty(t, w.admins(t))
			assert.Equal(t, people, w.people(t), "nothing is left of it")
		})
	}

	t.Run("with a key for a script", func(t *testing.T) {
		w := newGateCallsWorld(t, db, gateCallsNew)
		made, err := w.first(t, gateCallsSecret, alice(setup()))
		require.NoError(t, err)
		require.NotEmpty(t, made.GetNonHumanIdentityId())
		require.NotEmpty(t, made.GetKeyId())
		gateCallsSame(t, &identitypb.CreateFirstPlatformAdminResponse{
			AdminId: made.GetAdminId(), Email: "alice@acme.example", NonHumanIdentityId: made.GetNonHumanIdentityId(), KeyId: made.GetKeyId(),
		}, made)
		assert.ElementsMatch(t, []string{made.GetAdminId(), made.GetNonHumanIdentityId()}, w.admins(t), "both have the role")

		var name, owner, key, algorithm string
		var expires int64
		require.NoError(t, db.QueryRow(w.staff, `
			SELECT u.name, u.owner_user_id, k.name, k.algorithm, k.expires_at_ms
			FROM users u
			JOIN non_human_identity_keys k ON k.project_id = u.project_id AND k.identity_id = u.id
			WHERE u.project_id = $1 AND u.id = $2 AND k.id = $3 AND k.public_key = $4`,
			identity.ProjectOf(w.staff).ID, made.GetNonHumanIdentityId(), made.GetKeyId(), []byte("the public key of setup"),
		).Scan(&name, &owner, &key, &algorithm, &expires))
		assert.Equal(t, []string{"setup", made.GetAdminId(), "setup", "eddsa"}, []string{name, owner, key, algorithm})
		assert.Equal(t, int64(9_000_000_000_000), expires)
	})

	t.Run("with a key for a script, sent again", func(t *testing.T) {
		w := newGateCallsWorld(t, db, gateCallsNew)
		asks := &identitypb.CreateFirstPlatformAdminRequest{Email: "alice@acme.example", MachineKey: setup()}
		made, err := w.first(t, gateCallsSecret, asks)
		require.NoError(t, err)
		require.NotEmpty(t, made.GetGeneratedPassword())

		again, err := w.first(t, gateCallsSecret, asks)
		require.NoError(t, err)
		gateCallsSame(t, &identitypb.CreateFirstPlatformAdminResponse{
			AdminId: made.GetAdminId(), Email: "alice@acme.example", NonHumanIdentityId: made.GetNonHumanIdentityId(), KeyId: made.GetKeyId(),
		}, again)
		assert.True(t, w.opens(t, made.GetAdminId(), made.GetGeneratedPassword()), "the password they have stays")
		assert.Len(t, w.admins(t), 2)
	})
}

func TestGateCallsAdminGrantPlatformAdmin(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newGateCallsWorld(t, db)
	bob := w.person(t, "bob@acme.example")
	grant := func(t *testing.T, token, userID string) (bool, error) {
		t.Helper()
		res, err := gateCallsSend(t, w.client.AdminGrantPlatformAdmin, token, &identitypb.AdminGrantPlatformAdminRequest{UserId: userID})
		return res.GetGranted(), err
	}

	granted, err := grant(t, gateCallsOperator, bob)
	require.NoError(t, err)
	assert.True(t, granted)
	assert.Equal(t, []string{w.operator, bob}, w.admins(t))

	granted, err = grant(t, gateCallsOperator, bob)
	require.NoError(t, err)
	assert.False(t, granted, "they have it already")

	_, err = grant(t, gateCallsOperator, "nobody")
	w.refused(t, err, connect.CodeNotFound, refusal.PlatformAdminUnknown)

	_, err = grant(t, gateCallsOwner, bob)
	w.refused(t, err, connect.CodePermissionDenied, refusal.CallerNotOperator)

	t.Run("the server's secret stands for no person", func(t *testing.T) {
		carol := w.person(t, "carol@acme.example")
		req := gateCallsRequest("", &identitypb.AdminGrantPlatformAdminRequest{UserId: carol})
		req.Header().Set(middleware.AdminAPISecretHeader, gateCallsSecret)
		_, err := w.client.AdminGrantPlatformAdmin(t.Context(), req)
		w.refused(t, err, connect.CodeUnauthenticated, refusal.MissingBearer)
		assert.NotContains(t, w.admins(t), carol)
	})
}

func TestGateCallsAdminRevokePlatformAdmin(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	revoke := func(t *testing.T, w *gateCallsWorld, userID string) (bool, error) {
		t.Helper()
		res, err := gateCallsSend(t, w.client.AdminRevokePlatformAdmin, gateCallsOperator, &identitypb.AdminRevokePlatformAdminRequest{UserId: userID})
		return res.GetRevoked(), err
	}

	t.Run("taken away, and gone from the token they have", func(t *testing.T) {
		w := newGateCallsWorld(t, db)
		bob := w.person(t, "bob@acme.example")
		_, err := store.NewPlatformAdmins(db).Grant(w.staff, bob, w.operator, 2000)
		require.NoError(t, err)
		w.signIn(w.staff, t, "bob", bob, identity.RoleMember)
		list := func() error {
			_, err := gateCallsSend(t, w.client.AdminListPlatformAdmins, "bob", &identitypb.AdminListPlatformAdminsRequest{})
			return err
		}
		require.NoError(t, list())

		revoked, err := revoke(t, w, bob)
		require.NoError(t, err)
		assert.True(t, revoked)
		w.refused(t, list(), connect.CodePermissionDenied, refusal.CallerNotOperator)
	})

	t.Run("the last person keeps it", func(t *testing.T) {
		w := newGateCallsWorld(t, db)
		_, err := revoke(t, w, w.operator)
		w.refused(t, err, connect.CodeFailedPrecondition, refusal.PlatformAdminLast)
		assert.Equal(t, []string{w.operator}, w.admins(t))
	})

	t.Run("one who had none", func(t *testing.T) {
		w := newGateCallsWorld(t, db)
		revoked, err := revoke(t, w, w.person(t, "bob@acme.example"))
		require.NoError(t, err)
		assert.False(t, revoked)
	})
}

func TestGateCallsAdminListPlatformAdmins(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newGateCallsWorld(t, db)
	bob := w.person(t, "bob@acme.example")
	_, err := store.NewPlatformAdmins(db).Grant(w.staff, bob, w.operator, 2500)
	require.NoError(t, err)

	list, err := gateCallsSend(t, w.client.AdminListPlatformAdmins, gateCallsOperator, &identitypb.AdminListPlatformAdminsRequest{})
	require.NoError(t, err)
	gateCallsSame(t, &identitypb.AdminListPlatformAdminsResponse{PlatformAdmins: []*identitypb.PlatformAdmin{
		{UserId: w.operator, Email: "olivia@acme.example", GrantedAt: &timestamppb.Timestamp{Seconds: 1}},
		{UserId: bob, Email: "bob@acme.example", GrantedBy: w.operator, GrantedAt: &timestamppb.Timestamp{Seconds: 2, Nanos: 500_000_000}},
	}}, list)

	_, err = gateCallsSend(t, w.client.AdminListPlatformAdmins, gateCallsAdmin, &identitypb.AdminListPlatformAdminsRequest{})
	w.refused(t, err, connect.CodePermissionDenied, refusal.CallerNotOperator)
}

func TestGateCallsAdminCreateWebhookSubscription(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newGateCallsWorld(t, db)
	other := identity.ProjectOf(w.other).ID
	before := time.Now().UnixMilli()

	added, err := gateCallsSend(t, w.client.AdminCreateWebhookSubscription, gateCallsOperator, &identitypb.AdminCreateWebhookSubscriptionRequest{
		ProjectId: other, Url: "https://hooks.acme.example/in", EventTypes: []string{"member.removed", "member.joined"},
	})
	require.NoError(t, err, "whatever the project's own owners may do")
	got := added.GetSubscription()
	assert.GreaterOrEqual(t, got.GetCreatedAtMs(), before)
	gateCallsSame(t, &identitypb.WebhookSubscription{
		SubscriptionId: got.GetSubscriptionId(), Url: "https://hooks.acme.example/in", EventTypes: []string{"member.joined", "member.removed"},
		CreatedAtMs: got.GetCreatedAtMs(), SecretSetAtMs: got.GetCreatedAtMs(),
	}, got)
	assert.Equal(t, []string{got.GetSubscriptionId()}, w.listeners(w.other, t))
	assert.Equal(t, []string{added.GetSigningSecret()}, w.signedWith(w.other, t))

	for name, tc := range map[string]struct {
		asks   *identitypb.AdminCreateWebhookSubscriptionRequest
		reason refusal.Reason
	}{
		"no project named": {
			&identitypb.AdminCreateWebhookSubscriptionRequest{Url: "https://hooks.acme.example/in"}, refusal.ProjectNotNamed,
		},
		"a URL that is none": {
			&identitypb.AdminCreateWebhookSubscriptionRequest{ProjectId: other, Url: "http://hooks.acme.example"}, refusal.ListenerURLInvalid,
		},
		"a host this server may not call": {
			&identitypb.AdminCreateWebhookSubscriptionRequest{ProjectId: other, Url: "https://" + gateCallsInside}, refusal.ListenerURLUnreachable,
		},
		"an event nobody knows": {
			&identitypb.AdminCreateWebhookSubscriptionRequest{ProjectId: other, Url: "https://hooks.acme.example/in", EventTypes: []string{"member.danced"}},
			refusal.ListenerEventUnknown,
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := gateCallsSend(t, w.client.AdminCreateWebhookSubscription, gateCallsOperator, tc.asks)
			w.refused(t, err, connect.CodeInvalidArgument, tc.reason)
			assert.Len(t, w.listeners(w.other, t), 1)
			assert.Empty(t, w.listeners(w.staff, t))
		})
	}
}

func TestGateCallsAdminDeleteWebhookSubscription(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newGateCallsWorld(t, db)
	w.listener(w.other, t, "whs_one", 1000)
	w.listener(w.product, t, "whs_two", 1000)
	remove := func(t *testing.T, projectID string) error {
		t.Helper()
		_, err := gateCallsSend(t, w.client.AdminDeleteWebhookSubscription, gateCallsOperator,
			&identitypb.AdminDeleteWebhookSubscriptionRequest{ProjectId: projectID, SubscriptionId: "whs_one"})
		return err
	}

	w.refused(t, remove(t, identity.ProjectOf(w.product).ID), connect.CodeNotFound, refusal.ListenerUnknown)
	w.refused(t, remove(t, ""), connect.CodeInvalidArgument, refusal.ProjectNotNamed)
	assert.Equal(t, []string{"whs_one"}, w.listeners(w.other, t))
	assert.Equal(t, []string{"whs_two"}, w.listeners(w.product, t))

	require.NoError(t, remove(t, identity.ProjectOf(w.other).ID))
	assert.Empty(t, w.listeners(w.other, t))
}

// gateCallsTwoListeners adds two listeners to the project of ctx, and returns them as a client reads them.
func gateCallsTwoListeners(t *testing.T, w *gateCallsWorld) []*identitypb.WebhookSubscription {
	t.Helper()
	w.listener(w.product, t, "whs_two", 2000)
	w.listener(w.product, t, "whs_one", 1000, "member.joined")
	return []*identitypb.WebhookSubscription{
		{SubscriptionId: "whs_one", Url: "https://hooks.acme.example/whs_one", EventTypes: []string{"member.joined"}, CreatedAtMs: 1000, SecretSetAtMs: 1000},
		{SubscriptionId: "whs_two", Url: "https://hooks.acme.example/whs_two", CreatedAtMs: 2000, SecretSetAtMs: 2000},
	}
}

func TestGateCallsAdminListWebhookSubscriptions(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newGateCallsWorld(t, db)
	want := gateCallsTwoListeners(t, w)

	list, err := gateCallsSend(t, w.client.AdminListWebhookSubscriptions, gateCallsOperator,
		&identitypb.AdminListWebhookSubscriptionsRequest{ProjectId: identity.ProjectOf(w.product).ID})
	require.NoError(t, err)
	gateCallsSame(t, &identitypb.AdminListWebhookSubscriptionsResponse{Subscriptions: want}, list)
	assert.NotContains(t, list.String(), gateCallsSecretOf("whs_one"))

	_, err = gateCallsSend(t, w.client.AdminListWebhookSubscriptions, gateCallsOperator, &identitypb.AdminListWebhookSubscriptionsRequest{})
	w.refused(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
}

func TestGateCallsAdminRotateWebhookSubscriptionSecret(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newGateCallsWorld(t, db)
	w.listener(w.other, t, "whs_one", 1000)
	rotate := func(t *testing.T, projectID string) (*identitypb.AdminRotateWebhookSubscriptionSecretResponse, error) {
		t.Helper()
		return gateCallsSend(t, w.client.AdminRotateWebhookSubscriptionSecret, gateCallsOperator,
			&identitypb.AdminRotateWebhookSubscriptionSecretRequest{ProjectId: projectID, SubscriptionId: "whs_one"})
	}

	_, err := rotate(t, identity.ProjectOf(w.product).ID)
	w.refused(t, err, connect.CodeNotFound, refusal.ListenerUnknown)
	_, err = rotate(t, "")
	w.refused(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
	assert.Equal(t, []string{gateCallsSecretOf("whs_one")}, w.signedWith(w.other, t))

	rotated, err := rotate(t, identity.ProjectOf(w.other).ID)
	require.NoError(t, err, "whatever the project's own owners may do")
	got := rotated.GetSubscription()
	assert.Greater(t, got.GetSecretSetAtMs(), int64(1000))
	gateCallsSame(t, &identitypb.WebhookSubscription{
		SubscriptionId: "whs_one", Url: "https://hooks.acme.example/whs_one", CreatedAtMs: 1000, SecretSetAtMs: got.GetSecretSetAtMs(),
	}, got)
	assert.NotEqual(t, gateCallsSecretOf("whs_one"), rotated.GetSigningSecret())
	assert.Equal(t, []string{rotated.GetSigningSecret()}, w.signedWith(w.other, t), "the next event has the new signature")
}

func TestGateCallsCreateProjectWebhookSubscription(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	add := func(t *testing.T, w *gateCallsWorld, token, projectID string) (*identitypb.CreateProjectWebhookSubscriptionResponse, error) {
		t.Helper()
		return gateCallsSend(t, w.client.CreateProjectWebhookSubscription, token,
			&identitypb.CreateProjectWebhookSubscriptionRequest{ProjectId: projectID, Url: "https://hooks.acme.example/in"})
	}

	t.Run("added", func(t *testing.T) {
		w := newGateCallsWorld(t, db)
		added, err := add(t, w, gateCallsOwner, identity.ProjectOf(w.product).ID)
		require.NoError(t, err)
		got := added.GetSubscription()
		gateCallsSame(t, &identitypb.WebhookSubscription{
			SubscriptionId: got.GetSubscriptionId(), Url: "https://hooks.acme.example/in",
			CreatedAtMs: got.GetCreatedAtMs(), SecretSetAtMs: got.GetCreatedAtMs(),
		}, got)
		assert.Equal(t, []string{got.GetSubscriptionId()}, w.listeners(w.product, t), "in the product, and not in the console")
		assert.Empty(t, w.listeners(w.console, t))
		assert.Equal(t, []string{added.GetSigningSecret()}, w.signedWith(w.product, t))
	})

	t.Run("refused", func(t *testing.T) {
		w := newGateCallsWorld(t, db)
		product, other := identity.ProjectOf(w.product).ID, identity.ProjectOf(w.other).ID
		_, err := add(t, w, gateCallsStranger, other)
		w.refused(t, err, connect.CodePermissionDenied, refusal.ListenersOff)
		_, err = add(t, w, gateCallsStranger, product)
		w.refused(t, err, connect.CodePermissionDenied, refusal.CallerNotOfProject)
		_, err = add(t, w, gateCallsOwner, "")
		w.refused(t, err, connect.CodePermissionDenied, refusal.CallerProjectRole)
		_, err = add(t, w, gateCallsResting, product)
		w.refused(t, err, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
		assert.Empty(t, w.listeners(w.product, t))
		assert.Empty(t, w.listeners(w.other, t))
	})

	t.Run("a console admin who names no project", func(t *testing.T) {
		w := newGateCallsWorld(t, db)
		w.signIn(w.console, t, "admin", storetest.AccountID(w.console, 1), identity.RoleAdmin)
		_, err := add(t, w, "admin", "")
		w.refused(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
		assert.Empty(t, w.listeners(w.console, t))
	})

	t.Run("one more than there may be", func(t *testing.T) {
		w := newGateCallsWorld(t, db)
		for i := range 16 {
			w.listener(w.product, t, fmt.Sprintf("whs_%d", i), int64(i+1))
		}
		_, err := add(t, w, gateCallsOwner, identity.ProjectOf(w.product).ID)
		w.refused(t, err, connect.CodeResourceExhausted, refusal.ListenersTooMany)
		assert.Len(t, w.listeners(w.product, t), 16)
	})
}

func TestGateCallsDeleteProjectWebhookSubscription(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newGateCallsWorld(t, db)
	w.listener(w.product, t, "whs_one", 1000)
	w.listener(w.other, t, "whs_two", 1000)
	remove := func(t *testing.T, token, id string) error {
		t.Helper()
		_, err := gateCallsSend(t, w.client.DeleteProjectWebhookSubscription, token,
			&identitypb.DeleteProjectWebhookSubscriptionRequest{ProjectId: identity.ProjectOf(w.product).ID, SubscriptionId: id})
		return err
	}

	w.refused(t, remove(t, gateCallsOwner, "whs_two"), connect.CodeNotFound, refusal.ListenerUnknown)
	w.refused(t, remove(t, gateCallsStranger, "whs_one"), connect.CodePermissionDenied, refusal.CallerNotOfProject)
	assert.Equal(t, []string{"whs_one"}, w.listeners(w.product, t))
	assert.Equal(t, []string{"whs_two"}, w.listeners(w.other, t))

	require.NoError(t, remove(t, gateCallsOwner, "whs_one"))
	assert.Empty(t, w.listeners(w.product, t))
}

func TestGateCallsListProjectWebhookSubscriptions(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newGateCallsWorld(t, db)
	want := gateCallsTwoListeners(t, w)
	list := func(t *testing.T, token, projectID string) (*identitypb.ListProjectWebhookSubscriptionsResponse, error) {
		t.Helper()
		return gateCallsSend(t, w.client.ListProjectWebhookSubscriptions, token,
			&identitypb.ListProjectWebhookSubscriptionsRequest{ProjectId: projectID})
	}

	two, err := list(t, gateCallsOwner, identity.ProjectOf(w.product).ID)
	require.NoError(t, err)
	gateCallsSame(t, &identitypb.ListProjectWebhookSubscriptionsResponse{Subscriptions: want}, two)
	assert.NotContains(t, two.String(), gateCallsSecretOf("whs_one"))

	none, err := list(t, gateCallsStranger, identity.ProjectOf(w.other).ID)
	require.NoError(t, err, "whoever may add none sees what there is")
	assert.Empty(t, none.GetSubscriptions())

	_, err = list(t, gateCallsStranger, identity.ProjectOf(w.product).ID)
	w.refused(t, err, connect.CodePermissionDenied, refusal.CallerNotOfProject)
}

func TestGateCallsRotateProjectWebhookSubscriptionSecret(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newGateCallsWorld(t, db)
	w.listener(w.product, t, "whs_one", 1000)
	project := identity.ProjectOf(w.product).ID
	rotate := func(t *testing.T, token string) (*identitypb.RotateProjectWebhookSubscriptionSecretResponse, error) {
		t.Helper()
		return gateCallsSend(t, w.client.RotateProjectWebhookSubscriptionSecret, token,
			&identitypb.RotateProjectWebhookSubscriptionSecretRequest{ProjectId: project, SubscriptionId: "whs_one"})
	}

	t.Run("a session that proved nothing of late is told the steps", func(t *testing.T) {
		_, err := rotate(t, gateCallsResting)
		w.refused(t, err, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
		var answer *connect.Error
		require.ErrorAs(t, err, &answer)
		require.Len(t, answer.Details(), 1)
		detail, err := answer.Details()[0].Value()
		require.NoError(t, err)
		gateCallsSame(t, &identitypb.MoreProofNeededDetails{Steps: []*identitypb.ProofStep{
			{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PASSKEY, Name: identity.WayPasskey}}},
		}}, detail)
		assert.Equal(t, []string{gateCallsSecretOf("whs_one")}, w.signedWith(w.product, t))
	})

	t.Run("the new secret is shown once", func(t *testing.T) {
		rotated, err := rotate(t, gateCallsOwner)
		require.NoError(t, err)
		require.NotEmpty(t, rotated.GetSigningSecret())
		assert.Equal(t, "whs_one", rotated.GetSubscription().GetSubscriptionId())
		assert.Equal(t, []string{rotated.GetSigningSecret()}, w.signedWith(w.product, t))

		list, err := gateCallsSend(t, w.client.ListProjectWebhookSubscriptions, gateCallsOwner,
			&identitypb.ListProjectWebhookSubscriptionsRequest{ProjectId: project})
		require.NoError(t, err)
		assert.NotContains(t, list.String(), rotated.GetSigningSecret())
		require.Len(t, list.GetSubscriptions(), 1)
		assert.Equal(t, rotated.GetSubscription().GetSecretSetAtMs(), list.GetSubscriptions()[0].GetSecretSetAtMs())
	})

	t.Run("where the owners may change none", func(t *testing.T) {
		w.listener(w.other, t, "whs_one", 1000)
		_, err := gateCallsSend(t, w.client.RotateProjectWebhookSubscriptionSecret, gateCallsStranger,
			&identitypb.RotateProjectWebhookSubscriptionSecretRequest{ProjectId: identity.ProjectOf(w.other).ID, SubscriptionId: "whs_one"})
		w.refused(t, err, connect.CodePermissionDenied, refusal.ListenersOff)
	})
}
