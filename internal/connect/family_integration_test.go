package connect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/passwords"
)

// familyCallsWorld is the bench behind a server with its edge in front, and an app that calls it.
type familyCallsWorld struct {
	*familyCallsBench
	client identityconnect.IdentityServiceClient
	claims map[string]jwt.Claims
	// key is that of another service of the project, which asks who may decide for a child.
	key string
	// asked is how often each call came in, by its name.
	asked map[string]int
	// reason is why the last call was refused, or empty.
	reason string
}

func newFamilyCallsWorld(t *testing.T) (*familyCallsWorld, context.Context) {
	t.Helper()
	b, ctx := newFamilyCallsBench(t)
	w := &familyCallsWorld{familyCallsBench: b, claims: map[string]jwt.Claims{}, asked: map[string]int{}}
	id, secret := "reader_"+identity.NewID(), "secret-"+identity.NewID()
	digest := sha256.Sum256([]byte(secret))
	_, err := b.db.Exec(ctx, `INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms)
		VALUES ($2, $1, 'managed_child_reader', $2, $3, 'active', 1)`, identity.ProjectOf(ctx).ID, id, hex.EncodeToString(digest[:]))
	require.NoError(t, err)
	w.key = id + "." + secret

	meters, err := gate.NewMeters(metricnoop.Meter{})
	require.NoError(t, err)
	decides := gate.New(gate.Deps{
		DB: b.db, Reads: store.NewGateReads(b.db), PlatformAdmins: store.NewPlatformAdmins(b.db), Sessions: gateCallsSessions{},
		Passwords: gateCallsPasswords{b.db}, Accounts: gateCallsAccounts{db: b.db}, Projects: gateCallsProjects{}, Events: b.events,
		Asks: identity.Asks, Host: gate.Host{AdminSecret: gateCallsSecret}, Meters: meters, Log: b.log,
	})
	names, err := gate.NewNames(identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService"), identity.Asks)
	require.NoError(t, err)
	edge := NewEdge(EdgeDeps{Gate: decides, Names: names, Projects: gateCallsProjects{}, Offers: gateCallsOffers{}, Log: b.log})
	_, handler := identityconnect.NewIdentityServiceHandler(
		familyCallsServed{familyCalls: b.familyCalls, bench: b}, connect.WithInterceptors(edge))

	// The app reaches the server through a proxy on the same machine.
	trusted, err := middleware.ParseTrustedProxies("127.0.0.0/8,::1/128")
	require.NoError(t, err)
	server := httptest.NewServer(middleware.ClientIPMiddleware(trusted)(w.verified(identity.ProjectOf(ctx), handler)))
	t.Cleanup(server.Close)
	app := &http.Client{Transport: familyCallsApp{server.Client().Transport}}
	w.client = identityconnect.NewIdentityServiceClient(app, server.URL)
	return w, ctx
}

// verified stands where a server looks at the token of a request, and where it writes down how the request ended.
func (w *familyCallsWorld) verified(project identity.Project, next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.asked[shortName(r.URL.Path)]++
		outcome := &observability.RequestOutcome{}
		ctx := identity.WithProject(observability.WithRequestOutcome(r.Context(), outcome), project)
		if access, sent := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); sent {
			claims, known := w.claims[access]
			if !known {
				http.Error(rw, "nobody has this token", http.StatusInternalServerError)
				return
			}
			ctx = middleware.WithVerified(ctx, middleware.Verified{Claims: &claims})
		}
		next.ServeHTTP(rw, r.WithContext(ctx))
		w.reason = outcome.Snapshot().RefusalCode
	})
}

// access signs somebody in, and returns the token they send from then on.
func (w *familyCallsWorld) access(ctx context.Context, userID string, change ...func(*jwt.Claims)) string {
	claims := jwt.Claims{
		Sub: userID, Kind: "human", Role: identity.RoleMember, Project: identity.ProjectOf(ctx).ID, SID: "session",
		Opens: jwt.OpensAccount, AuthTime: time.Now().Unix(),
	}
	for _, do := range change {
		do(&claims)
	}
	access := "access-of-" + userID
	w.claims[access] = claims
	return access
}

// authorized asks as the other service does, which has a key and no token.
func (w *familyCallsWorld) authorized(
	t *testing.T, msg *identitypb.GetManagedChildAuthorizationRequest,
) (*identitypb.GetManagedChildAuthorizationResponse, error) {
	t.Helper()
	req := gateCallsRequest("", msg)
	req.Header().Set(ManagedChildKeyHeader, w.key)
	resp, err := w.client.GetManagedChildAuthorization(t.Context(), req)
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// login has a grown-up of the bench sign in, by the name they were added with.
func (w *familyCallsWorld) login(t *testing.T, name string) (*identitypb.PasswordLoginResponse, error) {
	t.Helper()
	return gateCallsSend(t, w.client.PasswordLogin, "",
		&identitypb.PasswordLoginRequest{Email: name + "@acme.example", Password: familyCallsAlices})
}

// stopped has somebody without a date of birth sign in where one is needed, and returns the ticket to give it with.
func (w *familyCallsWorld) stopped(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	w.rules.DateOfBirthRequired = true
	w.grownUp(ctx, t, name, familyCallsAgeless)
	_, err := w.login(t, name)
	refused := w.refused(t, err, connect.CodeFailedPrecondition, refusal.DOBRequired)
	assert.True(t, strings.HasPrefix(refused.Message(), "dob_required"), "apps look for the word it begins with")
	require.Len(t, refused.Details(), 1)
	detail, err := refused.Details()[0].Value()
	require.NoError(t, err)
	asks, ok := detail.(*identitypb.DOBRequiredDetails)
	require.True(t, ok)
	require.NotEmpty(t, asks.GetCompletionToken())
	return asks.GetCompletionToken()
}

// refused checks that the last call was refused, with a code, a sentence and a reason, and returns what the app reads.
// The reason is the one the server writes down. The app gets the code and the sentence.
func (w *familyCallsWorld) refused(t *testing.T, err error, code connect.Code, reason refusal.Reason) *connect.Error {
	t.Helper()
	var refused *connect.Error
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, string(reason), w.reason)
	assert.Equal(t, code.String(), refused.Code().String())
	assert.NotEmpty(t, refused.Message())
	return refused
}

// familyCallsApp sends every request as one app does, from one network.
type familyCallsApp struct{ transport http.RoundTripper }

func (a familyCallsApp) RoundTrip(r *http.Request) (*http.Response, error) {
	sent := r.Clone(r.Context())
	sent.Header.Set("User-Agent", familyCallsUserAgent)
	sent.Header.Set("X-Forwarded-For", familyCallsNetwork)
	return a.transport.RoundTrip(sent)
}

// familyCallsServed answers the calls of the family. It takes a password too, as signing in is where somebody is asked
// for their date of birth.
type familyCallsServed struct {
	unbuilt
	familyCalls
	bench *familyCallsBench
}

func (s familyCallsServed) PasswordLogin(
	ctx context.Context, req *connect.Request[identitypb.PasswordLoginRequest],
) (*connect.Response[identitypb.PasswordLoginResponse], error) {
	names := []identity.Name{{Kind: identity.KindEmail, Value: req.Msg.GetEmail()}}
	held, err := store.NewIdentifiers(s.bench.db).Holders(ctx, names, false)
	if err != nil {
		return nil, err
	}
	if len(held) != 1 {
		return nil, errors.New("nobody has this address")
	}
	right, err := s.bench.credentials.CheckPassword(ctx, held[0].UserID, req.Msg.GetPassword())
	if err != nil {
		return nil, err
	}
	if !right {
		return nil, errors.New("this account has no password")
	}
	var in identity.SignedIn
	err = s.bench.db.InTx(ctx, func(ctx context.Context) (err error) {
		in, err = s.bench.sessions.Open(ctx, identity.NewSession{UserID: held[0].UserID, Proved: []identity.SessionProof{
			{IdentifierID: held[0].ID, Way: identity.WayPassword, ProvedAtMs: s.bench.clock.Load()},
		}})
		return err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.PasswordLoginResponse{AccessToken: in.AccessToken, RefreshToken: in.RefreshToken}), nil
}

// familyCallsAll are the names of the calls of the family. A call somebody adds is among them by itself.
func familyCallsAll() []string {
	calls := reflect.TypeFor[familyCalls]()
	names := make([]string, calls.NumMethod())
	for i := range names {
		names[i] = calls.Method(i).Name
	}
	return names
}

func TestEveryCallOfTheFamilyIsAnswered(t *testing.T) {
	t.Parallel()
	t.Run("as it is meant", familyCallsAsMeant)
	t.Run("with nothing in the request", familyCallsWithNothing)
}

// familyCallsAsMeant makes each call as an app does, and looks at every field of what comes back.
func familyCallsAsMeant(t *testing.T) {
	t.Parallel()
	w, ctx := newFamilyCallsWorld(t)
	c := w.client
	alice, bob := w.grownUp(ctx, t, "alice"), w.grownUp(ctx, t, "bob")
	access := w.access(ctx, alice)
	secrets := []string{familyCallsAlices, familyCallsRobins, access, w.key, familyCallsAccess, familyCallsRefresh}

	// An app of before sends no id of the request, and the date of birth in the older field.
	older := w.newChild("robin")
	older.DateOfBirthMs, older.DateOfBirthUnixMs = older.GetDateOfBirthUnixMs(), nil
	made, err := gateCallsSend(t, c.CreateManagedChildAccount, access, older)
	require.NoError(t, err)
	robin, firstConsent := made.GetChild().GetId(), made.GetConsent().GetId()
	require.NotEmpty(t, robin)
	require.NotEmpty(t, firstConsent)
	callsSame(t, &identitypb.CreateManagedChildAccountResponse{
		Child: w.whole(robin, "robin", w.now()), Consent: w.consent(firstConsent, robin, alice, w.now()),
	}, made)

	newer := w.newChild("kim")
	newer.Password, newer.PasskeyEnrolment, newer.ClientRequestId = "", true, "the-first-try"
	made, err = gateCallsSend(t, c.CreateManagedChildAccount, access, newer)
	require.NoError(t, err)
	kim := made.GetChild().GetId()
	require.NotEmpty(t, made.GetEnrolmentToken())
	secrets = append(secrets, made.GetEnrolmentToken())
	callsSame(t, &identitypb.CreateManagedChildAccountResponse{
		Child: w.whole(kim, "kim", w.now()), Consent: w.consent(made.GetConsent().GetId(), kim, alice, w.now()),
		EnrolmentToken: made.GetEnrolmentToken(),
	}, made)

	renamed, err := gateCallsSend(t, c.SetManagedChildUsername, access, &identitypb.SetManagedChildUsernameRequest{
		ChildUserId: robin, Username: "robin.b", StepUpPassword: familyCallsAlices,
	})
	require.NoError(t, err)
	callsSame(t, &identitypb.SetManagedChildUsernameResponse{Child: w.whole(robin, "robin.b", w.now())}, renamed)

	profile, err := gateCallsSend(t, c.GetManagedChildProfile, access,
		&identitypb.GetManagedChildProfileRequest{ChildUserId: robin, StepUpPassword: familyCallsAlices})
	require.NoError(t, err)
	callsSame(t, &identitypb.GetManagedChildProfileResponse{Child: w.whole(robin, "robin.b", w.now())}, profile)

	const chosen = "Robins-password-8"
	secrets = append(secrets, chosen)
	kept, err := gateCallsSend(t, c.SetManagedChildPassword, access, &identitypb.SetManagedChildPasswordRequest{
		ChildUserId: robin, NewPassword: chosen, StepUpPassword: familyCallsAlices,
	})
	require.NoError(t, err)
	callsSame(t, &identitypb.SetManagedChildPasswordResponse{}, kept)
	assert.True(t, passwords.Verify(chosen, w.user(ctx, t, robin).PasswordHash))

	out, err := gateCallsSend(t, c.RevokeManagedChildSessions, access,
		&identitypb.RevokeManagedChildSessionsRequest{ChildUserId: robin, StepUpPassword: familyCallsAlices})
	require.NoError(t, err)
	callsSame(t, &identitypb.RevokeManagedChildSessionsResponse{}, out)
	assert.Contains(t, w.ending.ended, familyCallsEnded{robin, identity.End{Why: "signed_out_everywhere", By: alice}})

	w.credentials.passkeys[robin] = true
	reset, err := gateCallsSend(t, c.ResetManagedChildPasskeys, access,
		&identitypb.ResetManagedChildPasskeysRequest{ChildUserId: robin, StepUpPassword: familyCallsAlices})
	require.NoError(t, err)
	require.NotEmpty(t, reset.GetEnrolmentToken())
	secrets = append(secrets, reset.GetEnrolmentToken())
	callsSame(t, &identitypb.ResetManagedChildPasskeysResponse{EnrolmentToken: reset.GetEnrolmentToken(), PasskeysRemoved: 1}, reset)

	off, err := gateCallsSend(t, c.DeactivateManagedChildAccount, access,
		&identitypb.DeactivateManagedChildAccountRequest{ChildUserId: robin, StepUpPassword: familyCallsAlices})
	require.NoError(t, err)
	callsSame(t, &identitypb.DeactivateManagedChildAccountResponse{}, off)
	assert.Equal(t, identity.StatusDeactivated, w.user(ctx, t, robin).Status)

	on, err := gateCallsSend(t, c.ReactivateManagedChildAccount, access,
		&identitypb.ReactivateManagedChildAccountRequest{ChildUserId: robin, StepUpPassword: familyCallsAlices})
	require.NoError(t, err)
	callsSame(t, &identitypb.ReactivateManagedChildAccountResponse{}, on)
	assert.Equal(t, identity.StatusActive, w.user(ctx, t, robin).Status)

	// Sam can be reached by mail and by phone, and Kim has a second guardian. A list says none of that.
	sam := w.child(ctx, t, "sam", func(u *identity.User) { u.Email, u.PhoneNumber = "sam@acme.example", "+15550199" })
	w.guards(ctx, t, alice, sam)
	w.guards(ctx, t, bob, kim)
	summaries := map[string]*identitypb.User{
		robin: w.summary(robin, "robin.b", w.now()), kim: w.summary(kim, "kim", w.now()), sam: w.summary(sam, "sam", w.before()),
	}
	children := familyCallsPages(t, func(cursor string) ([]*identitypb.User, string, error) {
		page, err := gateCallsSend(t, c.ListManagedChildren, access, &identitypb.ListManagedChildrenRequest{Limit: 1, Cursor: cursor})
		return page.GetChildren(), page.GetNextCursor(), err
	})
	assert.Len(t, children, len(summaries))
	guardians := familyCallsPages(t, func(cursor string) ([]*identitypb.User, string, error) {
		page, err := gateCallsSend(t, c.GetGuardians, access,
			&identitypb.GetGuardiansRequest{ChildUserId: kim, Limit: 1, Cursor: cursor})
		return page.GetGuardians(), page.GetNextCursor(), err
	})
	assert.Len(t, guardians, 2)
	summaries[alice], summaries[bob] = w.parent(alice, "alice"), w.parent(bob, "bob")
	for _, shown := range append(children, guardians...) {
		callsSame(t, summaries[shown.GetId()], shown)
		delete(summaries, shown.GetId())
	}
	assert.Empty(t, summaries, "each is shown once")

	secrets = append(secrets, familyCallsAnotherGuardian(ctx, t, w, access, alice, robin)...)

	may, err := w.authorized(t, &identitypb.GetManagedChildAuthorizationRequest{ChildUserId: robin, GuardianUserId: alice})
	require.NoError(t, err)
	callsSame(t, &identitypb.GetManagedChildAuthorizationResponse{Authorized: true}, may)

	taken, err := gateCallsSend(t, c.RevokeParentalConsent, access,
		&identitypb.RevokeParentalConsentRequest{ChildUserId: robin, Reason: "we moved away"})
	require.NoError(t, err)
	over := w.consent(firstConsent, robin, alice, w.now())
	over.RevokedAt, over.RevokedByUserId = w.now(), alice
	callsSame(t, &identitypb.RevokeParentalConsentResponse{
		Record: over, ChildStatus: identitypb.UserStatus_USER_STATUS_PENDING_PARENTAL_CONSENT,
	}, taken)

	given, err := gateCallsSend(t, c.GrantParentalConsent, access, &identitypb.GrantParentalConsentRequest{
		ChildUserId: robin, PolicyVersion: familyCallsPolicy, StepUpPassword: familyCallsAlices,
	})
	require.NoError(t, err)
	assert.NotEqual(t, firstConsent, given.GetRecord().GetId())
	callsSame(t, &identitypb.GrantParentalConsentResponse{
		Record: w.consent(given.GetRecord().GetId(), robin, alice, w.now()), ChildStatus: identitypb.UserStatus_USER_STATUS_ACTIVE,
	}, given)

	gone, err := gateCallsSend(t, c.DeleteManagedChildAccount, access,
		&identitypb.DeleteManagedChildAccountRequest{ChildUserId: kim, StepUpPassword: familyCallsAlices})
	require.NoError(t, err)
	callsSame(t, &identitypb.DeleteManagedChildAccountResponse{}, gone)
	assert.ElementsMatch(t, []string{robin, sam}, w.children(ctx, t, alice))

	begun, err := gateCallsSend(t, c.BeginIdentityVerification, access, &identitypb.BeginIdentityVerificationRequest{})
	require.NoError(t, err)
	callsAllSet(t, begun)
	callsSame(t, &identitypb.BeginIdentityVerificationResponse{
		VerificationId: begun.GetVerificationId(), Provider: "stub", SessionToken: begun.GetSessionToken(),
		ExpiresAt: timestamppb.New(time.UnixMilli(w.clock.Load()).Add(15 * time.Minute)),
	}, begun)
	secrets = append(secrets, begun.GetSessionToken())
	status, err := gateCallsSend(t, c.GetIdentityVerificationStatus, access,
		&identitypb.GetIdentityVerificationStatusRequest{VerificationId: begun.GetVerificationId()})
	require.NoError(t, err)
	callsSame(t, w.decided(ctx, t, alice, begun.GetVerificationId(), w.now(),
		identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_APPROVED, ""), status)

	ticket := w.stopped(ctx, t, "carol")
	secrets = append(secrets, ticket)
	born := *w.born(40)
	in, err := gateCallsSend(t, c.SubmitDateOfBirth, "", &identitypb.SubmitDateOfBirthRequest{CompletionToken: ticket, DateOfBirthMs: born})
	require.NoError(t, err)
	callsSame(t, &identitypb.SubmitDateOfBirthResponse{
		User: w.own(in.GetUser().GetId(), "carol", "+15550104", born), AccessToken: familyCallsAccess,
		RefreshToken: familyCallsRefresh, ExpiresIn: 900,
	}, in)
	again, err := w.login(t, "carol")
	require.NoError(t, err, "whoever gave the date is not asked for it again")
	assert.Equal(t, familyCallsAccess, again.GetAccessToken())

	for _, call := range familyCallsAll() {
		assert.Positive(t, w.asked[call], "%s was not called", call)
	}
	w.unsaid(ctx, t, nil, secrets...)
}

// familyCallsAnotherGuardian has Alice take back one invitation to look after Robin with them, and put out whoever
// accepted another. It returns what nobody may read anywhere.
func familyCallsAnotherGuardian(ctx context.Context, t *testing.T, w *familyCallsWorld, access, alice, robin string) []string {
	t.Helper()
	c := w.client
	// The clock stands still here, and two guardians of one moment are in the order of their ids.
	_, err := w.db.Exec(ctx, `
		UPDATE guardian_edges SET created_at_ms = created_at_ms - 1
		WHERE project_id = $1 AND child_user_id = $2 AND guardian_user_id = $3`, identity.ProjectOf(ctx).ID, robin, alice)
	require.NoError(t, err)
	dora := w.grownUp(ctx, t, "dora")
	doras := w.access(ctx, dora)
	invites := func(name string) *identitypb.GuardianInvitation {
		t.Helper()
		asked, err := gateCallsSend(t, c.InviteGuardian, access, &identitypb.InviteGuardianRequest{
			ChildUserId: robin, Email: name + "@acme.example", StepUpPassword: familyCallsAlices,
		})
		require.NoError(t, err)
		require.NotEmpty(t, asked.GetInvitation().GetId())
		callsSame(t, &identitypb.InviteGuardianResponse{
			Invitation: &identitypb.GuardianInvitation{
				Id: asked.GetInvitation().GetId(), ChildUserId: robin, Email: name + "@acme.example", InvitedByUserId: alice,
				CreatedAt: w.now(), ExpiresAt: timestamppb.New(w.now().AsTime().Add(familyCallsWeek)),
			},
			EmailSendStatus: identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT,
		}, asked)
		return asked.GetInvitation()
	}
	open := func(want ...*identitypb.GuardianInvitation) {
		t.Helper()
		shown, err := gateCallsSend(t, c.GetGuardians, access, &identitypb.GetGuardiansRequest{ChildUserId: robin})
		require.NoError(t, err)
		require.Len(t, shown.GetInvitations(), len(want))
		for i, invitation := range want {
			callsSame(t, invitation, shown.GetInvitations()[i])
		}
	}

	first := invites("erin")
	open(first)
	back, err := gateCallsSend(t, c.CancelGuardianInvitation, access,
		&identitypb.CancelGuardianInvitationRequest{ChildUserId: robin, InvitationId: first.GetId()})
	require.NoError(t, err)
	callsSame(t, &identitypb.CancelGuardianInvitationResponse{}, back)
	open()

	second := invites("dora")
	require.Len(t, w.teller.links, 2)
	link := w.teller.links[1]
	read, err := gateCallsSend(t, c.GetGuardianInvitation, doras, &identitypb.GetGuardianInvitationRequest{Token: link})
	require.NoError(t, err)
	callsSame(t, &identitypb.GetGuardianInvitationResponse{
		ChildDisplayName: "Robin", InvitedByDisplayName: "alice", ExpiresAt: second.GetExpiresAt(),
	}, read)

	joined, err := gateCallsSend(t, c.AcceptGuardianInvitation, doras, &identitypb.AcceptGuardianInvitationRequest{
		Token: link, PolicyVersion: familyCallsPolicy, StepUpPassword: familyCallsAlices,
	})
	require.NoError(t, err)
	require.NotEmpty(t, joined.GetRecord().GetId())
	callsSame(t, &identitypb.AcceptGuardianInvitationResponse{
		Record: w.consent(joined.GetRecord().GetId(), robin, dora, w.now()), Child: w.summary(robin, "robin.b", w.now()),
	}, joined)
	open()

	out, err := gateCallsSend(t, c.RemoveGuardian, access,
		&identitypb.RemoveGuardianRequest{ChildUserId: robin, GuardianUserId: dora, StepUpPassword: familyCallsAlices})
	require.NoError(t, err)
	callsSame(t, &identitypb.RemoveGuardianResponse{}, out)
	assert.Empty(t, w.children(ctx, t, dora))
	return w.teller.links
}

// familyCallsWithNothing makes each call with an empty request. It is answered, or told what is wrong.
func familyCallsWithNothing(t *testing.T) {
	t.Parallel()
	w, ctx := newFamilyCallsWorld(t)
	c := w.client
	alice, _ := w.household(ctx, t)
	access := w.access(ctx, alice)
	bobs := w.access(ctx, w.grownUp(ctx, t, "bob"))

	type told struct {
		code   connect.Code
		reason refusal.Reason
	}
	noChild := &told{connect.CodePermissionDenied, refusal.NamedChildUnknown}
	invalid := &told{connect.CodeInvalidArgument, refusal.ChildRequestInvalid}
	calls := map[string]struct {
		send func(t *testing.T) error
		no   *told
	}{
		"CreateManagedChildAccount":     {familyCallsEmpty(c.CreateManagedChildAccount, access), invalid},
		"GetManagedChildProfile":        {familyCallsEmpty(c.GetManagedChildProfile, access), noChild},
		"SetManagedChildPassword":       {familyCallsEmpty(c.SetManagedChildPassword, access), noChild},
		"SetManagedChildUsername":       {familyCallsEmpty(c.SetManagedChildUsername, access), noChild},
		"RevokeManagedChildSessions":    {familyCallsEmpty(c.RevokeManagedChildSessions, access), noChild},
		"DeactivateManagedChildAccount": {familyCallsEmpty(c.DeactivateManagedChildAccount, access), noChild},
		"ReactivateManagedChildAccount": {familyCallsEmpty(c.ReactivateManagedChildAccount, access), noChild},
		"DeleteManagedChildAccount":     {familyCallsEmpty(c.DeleteManagedChildAccount, access), noChild},
		"GetGuardians":                  {familyCallsEmpty(c.GetGuardians, access), noChild},
		"GrantParentalConsent":          {familyCallsEmpty(c.GrantParentalConsent, access), noChild},
		"RevokeParentalConsent":         {familyCallsEmpty(c.RevokeParentalConsent, access), noChild},
		"InviteGuardian":                {familyCallsEmpty(c.InviteGuardian, access), noChild},
		"CancelGuardianInvitation":      {familyCallsEmpty(c.CancelGuardianInvitation, access), noChild},
		"RemoveGuardian":                {familyCallsEmpty(c.RemoveGuardian, access), noChild},
		"ResetManagedChildPasskeys":     {familyCallsEmpty(c.ResetManagedChildPasskeys, access), noChild},
		"AcceptGuardianInvitation":      {familyCallsEmpty(c.AcceptGuardianInvitation, access), invalid},
		"GetGuardianInvitation": {
			familyCallsEmpty(c.GetGuardianInvitation, access), &told{connect.CodeNotFound, refusal.GuardianInvitationUnknown},
		},
		"GetManagedChildAuthorization": {func(t *testing.T) error {
			t.Helper()
			_, err := w.authorized(t, &identitypb.GetManagedChildAuthorizationRequest{})
			return err
		}, invalid},
		"SubmitDateOfBirth": {
			familyCallsEmpty(c.SubmitDateOfBirth, ""), &told{connect.CodeUnauthenticated, refusal.DateOfBirthTicketInvalid},
		},
		// Nothing has to be in these. Without an id it is the newest check that is asked about, and Bob has none.
		"ListManagedChildren":       {familyCallsEmpty(c.ListManagedChildren, access), nil},
		"BeginIdentityVerification": {familyCallsEmpty(c.BeginIdentityVerification, access), nil},
		"GetIdentityVerificationStatus": {
			familyCallsEmpty(c.GetIdentityVerificationStatus, bobs), &told{connect.CodeNotFound, refusal.IdentityCheckNotFound},
		},
	}
	assert.ElementsMatch(t, familyCallsAll(), slices.Collect(maps.Keys(calls)))
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err := call.send(t)
			if call.no == nil {
				require.NoError(t, err)
				return
			}
			_ = w.refused(t, err, call.no.code, call.no.reason)
		})
	}
}

// familyCallsEmpty is a call with nothing in its request.
func familyCallsEmpty[Q, A any](
	call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), access string,
) func(t *testing.T) error {
	return func(t *testing.T) error {
		t.Helper()
		_, err := gateCallsSend(t, call, access, new(Q))
		return err
	}
}

// familyCallsReasons are the reasons that internal/refusal/family.go declares.
func familyCallsReasons(t *testing.T) []refusal.Reason {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "../refusal/family.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	var reasons []refusal.Reason
	for _, declared := range file.Decls {
		constants, ok := declared.(*ast.GenDecl)
		if !ok || constants.Tok != token.CONST {
			continue
		}
		for _, spec := range constants.Specs {
			for _, value := range spec.(*ast.ValueSpec).Values {
				reason, err := strconv.Unquote(value.(*ast.BasicLit).Value)
				require.NoError(t, err)
				reasons = append(reasons, refusal.Reason(reason))
			}
		}
	}
	return reasons
}

func TestAFamilyRefusalSaysWhatToDo(t *testing.T) {
	t.Parallel()
	type bring func(ctx context.Context, t *testing.T, w *familyCallsWorld) error
	// creates has Alice ask for a child, with one thing changed in the request.
	creates := func(change func(w *familyCallsWorld, req *identitypb.CreateManagedChildAccountRequest)) bring {
		return func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			req := w.newChild("robin")
			change(w, req)
			_, err := gateCallsSend(t, w.client.CreateManagedChildAccount, w.access(ctx, w.grownUp(ctx, t, "alice")), req)
			return err
		}
	}
	// asks has somebody whom change makes different from other grown-ups ask for a child.
	asks := func(change func(w *familyCallsWorld, u *identity.User)) bring {
		return func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice := w.grownUp(ctx, t, "alice", func(u *identity.User) { change(w, u) })
			_, err := gateCallsSend(t, w.client.CreateManagedChildAccount, w.access(ctx, alice), w.newChild("robin"))
			return err
		}
	}
	// switchesOn has Alice switch on their child, whose account is in a status.
	switchesOn := func(status string) bring {
		return func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice := w.grownUp(ctx, t, "alice")
			robin := w.child(ctx, t, "robin", func(u *identity.User) { u.Status = status })
			w.guards(ctx, t, alice, robin)
			_, err := gateCallsSend(t, w.client.ReactivateManagedChildAccount, w.access(ctx, alice),
				&identitypb.ReactivateManagedChildAccountRequest{ChildUserId: robin, StepUpPassword: familyCallsAlices})
			return err
		}
	}
	// begins has somebody ask for a check of their identity.
	begins := func(t *testing.T, w *familyCallsWorld, access string) error {
		t.Helper()
		_, err := gateCallsSend(t, w.client.BeginIdentityVerification, access, &identitypb.BeginIdentityVerificationRequest{})
		return err
	}
	born := func(t *testing.T, w *familyCallsWorld, ticket string) error {
		t.Helper()
		_, err := gateCallsSend(t, w.client.SubmitDateOfBirth, "",
			&identitypb.SubmitDateOfBirthRequest{CompletionToken: ticket, DateOfBirthUnixMs: w.born(40)})
		return err
	}
	views := func(t *testing.T, w *familyCallsWorld, access, childID, password string) error {
		t.Helper()
		_, err := gateCallsSend(t, w.client.GetManagedChildProfile, access,
			&identitypb.GetManagedChildProfileRequest{ChildUserId: childID, StepUpPassword: password})
		return err
	}

	invites := func(t *testing.T, w *familyCallsWorld, access, childID, email string) error {
		t.Helper()
		_, err := gateCallsSend(t, w.client.InviteGuardian, access,
			&identitypb.InviteGuardianRequest{ChildUserId: childID, Email: email, StepUpPassword: familyCallsAlices})
		return err
	}
	removes := func(t *testing.T, w *familyCallsWorld, access, childID, guardianID string) error {
		t.Helper()
		_, err := gateCallsSend(t, w.client.RemoveGuardian, access,
			&identitypb.RemoveGuardianRequest{ChildUserId: childID, GuardianUserId: guardianID, StepUpPassword: familyCallsAlices})
		return err
	}

	cases := map[refusal.Reason]struct {
		code  connect.Code
		bring bring
	}{
		// A guardian may send a deletion again, so the gate still knows them. There is nothing left to look at.
		refusal.NotGuardian: {connect.CodePermissionDenied, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice, robin := w.household(ctx, t)
			access := w.access(ctx, alice)
			_, err := gateCallsSend(t, w.client.DeleteManagedChildAccount, access,
				&identitypb.DeleteManagedChildAccountRequest{ChildUserId: robin, StepUpPassword: familyCallsAlices})
			require.NoError(t, err)
			return views(t, w, access, robin, familyCallsAlices)
		}},
		refusal.GuardianStepUpFailed: {connect.CodeUnauthenticated, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice, robin := w.household(ctx, t)
			return views(t, w, w.access(ctx, alice), robin, "Alices-password-8")
		}},
		refusal.GuardianNotAdult: {connect.CodePermissionDenied, asks(func(w *familyCallsWorld, u *identity.User) {
			u.DateOfBirthMs = w.born(15)
		})},
		refusal.GuardianFactorMissing: {connect.CodeFailedPrecondition, asks(func(_ *familyCallsWorld, u *identity.User) {
			u.PhoneNumber = ""
		})},
		refusal.GuardianRightsOver: {connect.CodeFailedPrecondition, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice := w.grownUp(ctx, t, "alice")
			robin := w.child(ctx, t, "robin", func(u *identity.User) { u.DateOfBirthMs = w.born(19) })
			w.guards(ctx, t, alice, robin)
			return views(t, w, w.access(ctx, alice), robin, familyCallsAlices)
		}},
		refusal.GuardianTooMany: {connect.CodeFailedPrecondition, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice, robin := w.household(ctx, t)
			access := w.access(ctx, alice)
			for _, name := range []string{"bob", "carol", "dan", "erin"} {
				require.NoError(t, invites(t, w, access, robin, name+"@acme.example"))
			}
			return invites(t, w, access, robin, "frank@acme.example")
		}},
		refusal.GuardianCameBefore: {connect.CodePermissionDenied, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice, robin := w.household(ctx, t)
			w.clock.Add(1000)
			bob := w.grownUp(ctx, t, "bob")
			w.guards(ctx, t, bob, robin)
			return removes(t, w, w.access(ctx, bob), robin, alice)
		}},
		refusal.GuardianLast: {connect.CodeFailedPrecondition, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice, robin := w.household(ctx, t)
			return removes(t, w, w.access(ctx, alice), robin, alice)
		}},
		refusal.GuardianWasRemoved: {connect.CodePermissionDenied, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice, robin := w.household(ctx, t)
			w.clock.Add(1000)
			bob := w.grownUp(ctx, t, "bob")
			w.guards(ctx, t, bob, robin)
			require.NoError(t, removes(t, w, w.access(ctx, alice), robin, bob))
			_, err := gateCallsSend(t, w.client.RevokeParentalConsent, w.access(ctx, alice),
				&identitypb.RevokeParentalConsentRequest{ChildUserId: robin})
			require.NoError(t, err)
			_, err = gateCallsSend(t, w.client.GrantParentalConsent, w.access(ctx, bob), &identitypb.GrantParentalConsentRequest{
				ChildUserId: robin, PolicyVersion: familyCallsPolicy, StepUpPassword: familyCallsAlices,
			})
			return err
		}},
		refusal.GuardianInvitationUnknown: {connect.CodeNotFound, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice, robin := w.household(ctx, t)
			require.NoError(t, invites(t, w, w.access(ctx, alice), robin, "bob@acme.example"))
			_, err := gateCallsSend(t, w.client.GetGuardianInvitation, w.access(ctx, w.grownUp(ctx, t, "carol")),
				&identitypb.GetGuardianInvitationRequest{Token: w.teller.links[0]})
			return err
		}},
		refusal.ChildRequestInvalid: {connect.CodeInvalidArgument, creates(
			func(_ *familyCallsWorld, req *identitypb.CreateManagedChildAccountRequest) { req.PolicyVersion = "" },
		)},
		refusal.ChildNotMinor: {connect.CodeFailedPrecondition, creates(
			func(w *familyCallsWorld, req *identitypb.CreateManagedChildAccountRequest) {
				req.DateOfBirthUnixMs = w.born(30)
			},
		)},
		refusal.ChildStatusUnsuited:     {connect.CodeFailedPrecondition, switchesOn(identity.StatusPendingDeletion)},
		refusal.ParentalConsentRequired: {connect.CodeFailedPrecondition, switchesOn(identity.StatusPendingParentalConsent)},
		// Another parent was quicker: the child waits no longer once this one's password was looked at.
		refusal.ConsentNotAwaited: {connect.CodeFailedPrecondition, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice, robin := w.waiting(ctx, t)
			var moved bool
			var failed error
			w.credentials.before = func(ctx context.Context) {
				moved, failed = store.NewUsers(w.db).SetStatus(ctx, robin,
					identity.StatusPendingParentalConsent, identity.StatusActive, w.clock.Load())
			}
			_, err := gateCallsSend(t, w.client.GrantParentalConsent, w.access(ctx, alice), &identitypb.GrantParentalConsentRequest{
				ChildUserId: robin, PolicyVersion: familyCallsPolicy, StepUpPassword: familyCallsAlices,
			})
			require.NoError(t, failed)
			require.True(t, moved)
			return err
		}},
		refusal.ConsentNotFound: {connect.CodeNotFound, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			alice, robin := w.grownUp(ctx, t, "alice"), w.child(ctx, t, "robin")
			added, err := store.NewGuardians(w.db).Add(ctx, alice, robin, w.clock.Load())
			require.NoError(t, err)
			require.True(t, added)
			_, err = gateCallsSend(t, w.client.RevokeParentalConsent, w.access(ctx, alice),
				&identitypb.RevokeParentalConsentRequest{ChildUserId: robin})
			return err
		}},
		refusal.FamilyCursorInvalid: {connect.CodeInvalidArgument, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			_, err := gateCallsSend(t, w.client.ListManagedChildren, w.access(ctx, w.grownUp(ctx, t, "alice")),
				&identitypb.ListManagedChildrenRequest{Cursor: "%"})
			return err
		}},
		refusal.DateOfBirthInvalid: {connect.CodeInvalidArgument, creates(
			func(w *familyCallsWorld, req *identitypb.CreateManagedChildAccountRequest) {
				req.DateOfBirthUnixMs = w.born(-2)
			},
		)},
		refusal.DateOfBirthAlreadySet: {connect.CodeFailedPrecondition, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			ticket := w.stopped(ctx, t, "alice")
			require.NoError(t, born(t, w, ticket))
			return born(t, w, ticket)
		}},
		refusal.DateOfBirthTicketInvalid: {connect.CodeUnauthenticated, func(_ context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			return born(t, w, "no-ticket")
		}},
		refusal.AgeRulesOff: {connect.CodeUnavailable, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			ticket := w.stopped(ctx, t, "alice")
			w.rules.Bands = false
			return born(t, w, ticket)
		}},
		refusal.MarketUnknown: {connect.CodeInvalidArgument, creates(
			func(w *familyCallsWorld, _ *identitypb.CreateManagedChildAccountRequest) {
				w.rules.Markets = map[string]family.Thresholds{"FR": {ChildMaxAge: 14, AdultAge: 18}}
			},
		)},
		refusal.MinorDataMinimized: {connect.CodePermissionDenied, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			w.rules.KeepLess = true
			_, robin := w.household(ctx, t)
			return begins(t, w, w.access(ctx, robin, func(c *jwt.Claims) { c.Child = true }))
		}},
		refusal.IdentityCheckUnavailable: {connect.CodeUnavailable, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			w.checkers.provider = nil
			return begins(t, w, w.access(ctx, w.grownUp(ctx, t, "alice")))
		}},
		refusal.IdentityCheckNotFound: {connect.CodeNotFound, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			_, err := gateCallsSend(t, w.client.GetIdentityVerificationStatus, w.access(ctx, w.grownUp(ctx, t, "alice")),
				&identitypb.GetIdentityVerificationStatusRequest{VerificationId: "idv_nobody"})
			return err
		}},
		refusal.IdentityCheckAnonymous: {connect.CodeFailedPrecondition, func(ctx context.Context, t *testing.T, w *familyCallsWorld) error {
			t.Helper()
			nobody := w.add(ctx, t, identity.User{IsAnonymous: true})
			return begins(t, w, w.access(ctx, nobody, func(c *jwt.Claims) { c.Anonymous = true }))
		}},
	}
	assert.ElementsMatch(t, familyCallsReasons(t), slices.Collect(maps.Keys(cases)), "each reason is brought about by a call")

	for reason, c := range cases {
		t.Run(string(reason), func(t *testing.T) {
			t.Parallel()
			w, ctx := newFamilyCallsWorld(t)
			refused := w.refused(t, c.bring(ctx, t, w), c.code, reason)
			assert.Empty(t, refused.Details())
		})
	}

	t.Run("a date of birth that is missing comes with the ticket to give it with", func(t *testing.T) {
		t.Parallel()
		w, ctx := newFamilyCallsWorld(t)
		require.NoError(t, born(t, w, w.stopped(ctx, t, "alice")))
		assert.Len(t, w.sessions.opened, 1, "the sign-in goes on where it stopped")
	})

	t.Run("a product that is not for their age", func(t *testing.T) {
		t.Parallel()
		w, ctx := newFamilyCallsWorld(t)
		w.rules.ProductMinimum = "ADULT"
		w.grownUp(ctx, t, "alice", func(u *identity.User) { u.DateOfBirthMs = w.born(15) })
		_, err := w.login(t, "alice")
		refused := w.refused(t, err, connect.CodePermissionDenied, refusal.ProductAgeRestricted)
		assert.True(t, strings.HasPrefix(refused.Message(), "product_age_restricted"), "apps look for the word it begins with")
		assert.Empty(t, w.sessions.opened)
	})
}
