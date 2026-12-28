package connect

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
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
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/idv"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passwords"
)

const (
	familyCallsAlices  = "Alices-password-7"
	familyCallsRobins  = "Robins-password-7"
	familyCallsPolicy  = "2026-01"
	familyCallsPicture = "https://example.com/robin.png"
	// Where every call comes from, which a consent keeps.
	familyCallsNetwork   = "192.0.2.7"
	familyCallsUserAgent = "phone/1"
	// The tokens of any session that opens.
	familyCallsAccess  = "the-access-token"
	familyCallsRefresh = "the-refresh-token"
)

// familyCallsMinute is a minute in milliseconds. Accounts and ties were last changed that long before a test begins.
const familyCallsMinute = int64(60_000)

// familyCallsBench is the calls over the real service, the real stores and a real database, in a project of its own.
// The clock and the other areas are fakes.
type familyCallsBench struct {
	familyCalls
	db          *store.DB
	clock       *atomic.Int64
	rules       *familyCallsRules
	credentials *familyCallsCredentials
	approvals   *familyCallsApprovals
	sessions    *familyCallsSessions
	ending      *familyCallsEnding
	members     *familyCallsMembers
	checkers    *familyCallsCheckers
	teller      *familyCallsTeller
	provider    *idv.StubProvider
	events      *event.Service
	log         *zap.Logger
	logs        *observer.ObservedLogs
	// numbers is how many phone numbers were given out.
	numbers int
}

// newFamilyCallsBench returns the calls, and a context of their project for a call nobody is signed in on. Ages are
// told apart: somebody of 12 is a child still, and somebody of 18 an adult.
func newFamilyCallsBench(t *testing.T) (*familyCallsBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	core, logs := observer.New(zapcore.DebugLevel)
	b := &familyCallsBench{
		db: db, clock: &atomic.Int64{}, log: zap.New(core), logs: logs, provider: idv.NewStubProvider(),
		rules:     &familyCallsRules{family.AgeRules{Bands: true, Otherwise: family.Thresholds{ChildMaxAge: 12, AdultAge: 18}}},
		approvals: &familyCallsApprovals{prepared: map[string]string{}},
		sessions:  &familyCallsSessions{}, ending: &familyCallsEnding{open: map[string]int{}}, members: &familyCallsMembers{},
		teller: &familyCallsTeller{},
	}
	// Whoever verifies a ticket reads the real clock, so this one begins there.
	b.clock.Store(time.Now().UnixMilli())
	b.provider.Clock = func() time.Time { return time.UnixMilli(b.clock.Load()) }
	b.checkers = &familyCallsCheckers{provider: b.provider}
	b.credentials = &familyCallsCredentials{gateCallsPasswords: gateCallsPasswords{db}, now: b.clock.Load, passkeys: map[string]bool{}}

	meters, err := event.NewMeters(metricnoop.Meter{})
	require.NoError(t, err)
	b.events = event.New(event.Deps{
		DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
		Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db),
		Teller: gateCallsTeller{}, Projects: gateCallsProjects{}, Seals: gateCallsSeals{}, Hosts: gateCallsHosts{},
		Owners: gateCallsOwners{}, Sender: &gateCallsSender{},
		Sending: event.Sending{On: true, FirstWaitMs: 1000, LongestWaitMs: 60_000, EveryMs: 1000, AtOnce: 10},
		Meters:  meters, Now: b.clock.Load, Log: b.log,
	})
	b.family = family.New(family.Deps{
		DB: db, Guardians: store.NewGuardians(db), Consents: store.NewParentalConsents(db),
		Checks: store.NewIdentityVerifications(db), Users: store.NewUsers(db),
		Invitations: store.NewGuardianInvitations(db), Challenges: store.NewPasskeyChallenges(db),
		Names: familyCallsNames{db}, Credentials: b.credentials, Approvals: b.approvals, Tickets: familyCallsTickets(t, b.log),
		Checkers: b.checkers, Settings: b.rules,
		Accounts: familyCallsAccounts{gateCallsAccounts: gateCallsAccounts{db: db}, now: b.clock.Load},
		Sessions: b.sessions, Ending: b.ending, Members: b.members, Events: b.events, Now: b.clock.Load, Log: b.log,
		Teller: b.teller, Languages: familyCallsNeighbours{}, Domains: familyCallsNeighbours{}, Limiter: familyCallsNeighbours{},
		Limits: func(context.Context) (family.InvitationLimits, error) {
			return family.InvitationLimits{WindowMs: 60 * familyCallsMinute, PerInviter: 10, PerRecipient: 5, AgainMs: familyCallsMinute}, nil
		},
	})
	b.sessions.family = b.family
	return b, ctx
}

// familyCallsAs is the context of a call somebody makes who is signed in.
func familyCallsAs(ctx context.Context, userID string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		Procedure: "CreateManagedChildAccount", UserID: userID, SID: "session", ProjectID: identity.ProjectOf(ctx).ID,
		Network: familyCallsNetwork, UserAgent: familyCallsUserAgent,
	})
}

// born is the date of birth of somebody who turned an age yesterday.
func (b *familyCallsBench) born(years int) *int64 {
	return new(time.UnixMilli(b.clock.Load()).UTC().AddDate(-years, 0, -1).UnixMilli())
}

// now is the moment it is.
func (b *familyCallsBench) now() *timestamppb.Timestamp {
	return timestamppb.New(time.UnixMilli(b.clock.Load()))
}

// before is when the accounts and the ties that a test begins with were made.
func (b *familyCallsBench) before() *timestamppb.Timestamp {
	return timestamppb.New(time.UnixMilli(b.clock.Load() - familyCallsMinute))
}

// add writes an account with each of its names proved, and returns its id. It is an active person's unless u says
// otherwise.
func (b *familyCallsBench) add(ctx context.Context, t *testing.T, u identity.User) string {
	t.Helper()
	at := b.clock.Load() - familyCallsMinute
	u.ID, u.Kind = identity.NewID(), identity.UserKindHuman
	u.CreatedAt, u.UpdatedAt = time.UnixMilli(at), time.UnixMilli(at)
	u.Role, u.Status = cmp.Or(u.Role, identity.RoleMember), cmp.Or(u.Status, identity.StatusActive)
	require.NoError(t, store.NewUsers(b.db).Insert(ctx, u))
	for _, name := range []identity.Identifier{
		{Kind: identity.KindEmail, Value: u.Email, Address: u.Email, IsMain: true},
		{Kind: identity.KindPhone, Value: u.PhoneNumber},
		{Kind: identity.KindUsername, Value: u.Username, IsMain: u.Email == ""},
	} {
		if name.Value == "" {
			continue
		}
		_, name.Domain, _ = strings.Cut(name.Address, "@")
		name.ID, name.ProjectID, name.UserID = identity.NewID(), identity.ProjectOf(ctx).ID, u.ID
		name.Use, name.State = identity.ForSignIn, identity.IdentifierActive
		name.AddedAtMs, name.ProvedAtMs = at, at
		added, err := store.NewIdentifiers(b.db).Insert(ctx, name)
		require.NoError(t, err)
		require.True(t, added)
	}
	return u.ID
}

// grownUp adds somebody of 40 with an address, a number and Alice's password, and returns their id.
func (b *familyCallsBench) grownUp(ctx context.Context, t *testing.T, name string, change ...func(*identity.User)) string {
	t.Helper()
	b.numbers++
	u := identity.User{
		Name: name, Email: name + "@acme.example", PhoneNumber: fmt.Sprintf("+155501%02d", b.numbers),
		DateOfBirthMs: b.born(40), PasswordHash: familyCallsHash(t, familyCallsAlices),
	}
	for _, do := range change {
		do(&u)
	}
	return b.add(ctx, t, u)
}

// child adds somebody of 8 with a username and Robin's password, and returns their id.
func (b *familyCallsBench) child(ctx context.Context, t *testing.T, username string, change ...func(*identity.User)) string {
	t.Helper()
	u := identity.User{
		Name: "Robin", Username: username, AvatarURL: familyCallsPicture, Market: "GB",
		DateOfBirthMs: b.born(8), PasswordHash: familyCallsHash(t, familyCallsRobins),
	}
	for _, do := range change {
		do(&u)
	}
	return b.add(ctx, t, u)
}

func familyCallsHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := passwords.Hash(password)
	require.NoError(t, err)
	return hash
}

// guards makes somebody a child's guardian by a consent they gave.
func (b *familyCallsBench) guards(ctx context.Context, t *testing.T, guardianID, childID string) {
	t.Helper()
	at := b.clock.Load() - familyCallsMinute
	added, err := store.NewGuardians(b.db).Add(ctx, guardianID, childID, at)
	require.NoError(t, err)
	require.True(t, added)
	require.NoError(t, store.NewParentalConsents(b.db).Insert(ctx, store.ParentalConsent{
		ID: "pconsent_" + identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, ChildUserID: childID, ConsentingUserID: guardianID,
		PolicyVersion: familyCallsPolicy, Factors: family.FactorVerifiedPhone, SteppedUp: true,
		ConsentIP: familyCallsNetwork, ConsentUserAgent: familyCallsUserAgent, GrantedAtMs: at,
	}))
}

// household adds Alice and their child Robin.
func (b *familyCallsBench) household(ctx context.Context, t *testing.T) (alice, robin string) {
	t.Helper()
	alice, robin = b.grownUp(ctx, t, "alice"), b.child(ctx, t, "robin")
	b.guards(ctx, t, alice, robin)
	return alice, robin
}

// waiting adds Alice, and Robin who signed up alone and waits for a parent's consent.
func (b *familyCallsBench) waiting(ctx context.Context, t *testing.T) (alice, robin string) {
	t.Helper()
	return b.grownUp(ctx, t, "alice"), b.child(ctx, t, "robin", familyCallsWaits)
}

func familyCallsWaits(u *identity.User) { u.Status = identity.StatusPendingParentalConsent }

// newChild is a request for a child of 8 who gets a password, confirmed with Alice's.
func (b *familyCallsBench) newChild(username string) *identitypb.CreateManagedChildAccountRequest {
	return &identitypb.CreateManagedChildAccountRequest{
		Username: username, DisplayName: "Robin", DateOfBirthUnixMs: b.born(8), Market: "GB", AvatarUrl: familyCallsPicture,
		Password: familyCallsRobins, PolicyVersion: familyCallsPolicy, StepUpPassword: familyCallsAlices,
	}
}

// approves is a passkey's answer that approves one action on one child, once.
func (b *familyCallsBench) approves(action, childID string) *identitypb.PasskeyReauthentication {
	answer := &identitypb.PasskeyReauthentication{
		ChallengeId: "challenge-" + identity.NewID(), CredentialJson: `{"id":"` + identity.NewID() + `"}`,
	}
	b.approvals.prepared[answer.GetChallengeId()] = familyCallsApproval(answer.GetCredentialJson(), action, childID)
	return answer
}

// user is an account as it is kept.
func (b *familyCallsBench) user(ctx context.Context, t *testing.T, userID string) *identity.User {
	t.Helper()
	u, err := store.NewUsers(b.db).Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return u
}

// children are the ids of the children somebody is a guardian of.
func (b *familyCallsBench) children(ctx context.Context, t *testing.T, guardianID string) []string {
	t.Helper()
	ids, err := store.NewGuardians(b.db).Children(ctx, guardianID, "", 100)
	require.NoError(t, err)
	return ids
}

// consents are the consents for a child that are in force.
func (b *familyCallsBench) consents(ctx context.Context, t *testing.T, childID string) []store.ParentalConsent {
	t.Helper()
	given, err := store.NewParentalConsents(b.db).Active(ctx, childID)
	require.NoError(t, err)
	return given
}

// ticket has somebody without a date of birth stopped at their sign-in, and returns the ticket they get.
func (b *familyCallsBench) ticket(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	b.rules.DateOfBirthRequired = true
	err := b.family.Enter(ctx, b.user(ctx, t, userID), b.signIn(userID))
	refused := familyCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.DOBRequired)
	detail, ok := refused.Detail.(*identitypb.DOBRequiredDetails)
	require.True(t, ok)
	require.NotEmpty(t, detail.GetCompletionToken())
	return detail.GetCompletionToken()
}

// signIn is the session that ticket stopped.
func (b *familyCallsBench) signIn(userID string) identity.NewSession {
	return identity.NewSession{
		UserID: userID, TenantID: "acme",
		Proved: []identity.SessionProof{{AttemptID: "attempt", Way: identity.WayPassword, ProvedAtMs: b.clock.Load() - familyCallsMinute}},
	}
}

// told are the details of the audit lines of one type that say something was done, in no order.
func (b *familyCallsBench) told(ctx context.Context, t *testing.T, kind audit.EventType) []map[string]any {
	t.Helper()
	var told []map[string]any
	for _, line := range b.audited(ctx, t, kind) {
		if !line.Success {
			continue
		}
		var details map[string]any
		require.NoError(t, json.Unmarshal(line.Details, &details))
		told = append(told, details)
	}
	return told
}

// audited are the audit lines of one type, or of all where it is empty.
func (b *familyCallsBench) audited(ctx context.Context, t *testing.T, kind audit.EventType) []identity.AuditEvent {
	t.Helper()
	lines, err := store.NewAuditEvents(b.db).Page(ctx, store.ProjectAuditFilter{Type: string(kind), Limit: 1000})
	require.NoError(t, err)
	return lines
}

// unsaid checks that a secret is in no error, no line of the log and no line of the audit list. An empty one is none.
func (b *familyCallsBench) unsaid(ctx context.Context, t *testing.T, err error, secrets ...string) {
	t.Helper()
	said := []string{fmt.Sprint(err)}
	for _, entry := range b.logs.All() {
		said = append(said, fmt.Sprint(entry.Message, entry.ContextMap()))
	}
	for _, line := range b.audited(ctx, t, "") {
		said = append(said, string(line.Details))
	}
	all := strings.Join(said, "\n")
	for _, secret := range secrets {
		if secret != "" {
			assert.NotContains(t, all, secret)
		}
	}
}

// familyCallsRefused checks that a call was refused, with a code and a reason, and returns the refusal.
func familyCallsRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, reason, refused.Reason)
	assert.Equal(t, code.String(), refused.Code.String())
	assert.NotEmpty(t, refused.Say)
	return *refused
}

// familyCallsKnown checks that a request has these fields and no other. A field somebody adds to the contract fails it,
// until there is a test of that one too.
func familyCallsKnown(t *testing.T, request proto.Message, names ...string) {
	t.Helper()
	fields := request.ProtoReflect().Descriptor().Fields()
	has := make([]string, fields.Len())
	for i := range has {
		has[i] = string(fields.Get(i).Name())
	}
	assert.ElementsMatch(t, names, has)
}

// familyCallsPages follows a list from its first page to its last, with one account on each.
func familyCallsPages(t *testing.T, page func(cursor string) ([]*identitypb.User, string, error)) []*identitypb.User {
	t.Helper()
	var all []*identitypb.User
	cursor := ""
	for range 10 {
		accounts, next, err := page(cursor)
		require.NoError(t, err)
		require.Len(t, accounts, 1)
		all = append(all, accounts...)
		if next == "" {
			return all
		}
		cursor = next
	}
	require.Fail(t, "the list has no last page")
	return nil
}

// familyCallsSend makes one call for a child, confirmed with a password, with a passkey, with both or with neither.
type familyCallsSend func(
	ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
) error

// familyCallsGuarded checks a call for a child that is only their guardian's to make, and that the guardian confirms.
func familyCallsGuarded(t *testing.T, action string, send familyCallsSend) {
	t.Helper()
	familyCallsSteppedUp(t, action, (*familyCallsBench).household, send)
	t.Run("another's child is refused as one that never was", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		_, robin := b.household(ctx, t)
		bob := b.grownUp(ctx, t, "bob")
		for _, child := range []string{robin, "nobody"} {
			err := send(familyCallsAs(ctx, bob), b, child, familyCallsAlices, nil)
			said := familyCallsRefused(t, err, connect.CodePermissionDenied, refusal.NotGuardian)
			assert.Equal(t, "caller is not a guardian of this account", said.Say)
		}
	})
}

// familyCallsSteppedUp checks that a call passes on whichever way a guardian confirms it by, and that nothing else than
// one right answer serves. prepare adds a guardian and a child.
func familyCallsSteppedUp(
	t *testing.T, action string,
	prepare func(b *familyCallsBench, ctx context.Context, t *testing.T) (guardianID, childID string),
	send familyCallsSend,
) {
	t.Helper()
	type answer = *identitypb.PasskeyReauthentication
	for name, c := range map[string]struct {
		password string
		passkey  func(b *familyCallsBench, childID string) answer
		passes   bool
	}{
		"a password": {password: familyCallsAlices, passes: true},
		"a passkey": {
			passkey: func(b *familyCallsBench, childID string) answer { return b.approves(action, childID) }, passes: true,
		},
		"neither":          {},
		"a wrong password": {password: "Alices-password-8"},
		"both": {
			password: familyCallsAlices,
			passkey:  func(b *familyCallsBench, childID string) answer { return b.approves(action, childID) },
		},
		"a passkey's answer for something else": {
			passkey: func(b *familyCallsBench, childID string) answer {
				return b.approves("guardian.something_else", childID)
			},
		},
		"a passkey's answer for another child": {
			passkey: func(b *familyCallsBench, _ string) answer { return b.approves(action, "another") },
		},
		"a passkey's answer with nothing in it": {
			passkey: func(*familyCallsBench, string) answer { return &identitypb.PasskeyReauthentication{} },
		},
	} {
		t.Run("confirmed with "+name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newFamilyCallsBench(t)
			guardian, child := prepare(b, ctx, t)
			var passkey answer
			if c.passkey != nil {
				passkey = c.passkey(b, child)
			}
			err := send(familyCallsAs(ctx, guardian), b, child, c.password, passkey)
			b.unsaid(ctx, t, err, c.password, passkey.GetChallengeId(), passkey.GetCredentialJson())
			if c.passes {
				require.NoError(t, err)
				return
			}
			familyCallsRefused(t, err, connect.CodeUnauthenticated, refusal.GuardianStepUpFailed)
		})
	}
	t.Run("no child named", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		guardian, _ := prepare(b, ctx, t)
		err := send(familyCallsAs(ctx, guardian), b, "", familyCallsAlices, nil)
		familyCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
	})
}

// familyCallsKey signs the tickets of all these tests. It is made once, as making one takes long.
var familyCallsKey struct {
	once   sync.Once
	signer *jwttest.Signer
}

func familyCallsTickets(t *testing.T, log *zap.Logger) family.SignedTickets {
	t.Helper()
	familyCallsKey.once.Do(func() { familyCallsKey.signer = jwttest.NewSigner(t, "family-calls") })
	return family.SignedTickets{
		Signer: familyCallsKey.signer, Tenant: "default", Issuer: "https://auth.example.com", Audience: "app",
		AudienceRequired: true, ProjectAudience: true, Log: log,
	}
}

// familyCallsRules are the rules of the project, which a test may change.
type familyCallsRules struct{ family.AgeRules }

func (r *familyCallsRules) Ages(context.Context) (family.AgeRules, error) { return r.AgeRules, nil }

// familyCallsNames keeps usernames and addresses in small letters, and takes any without a space.
type familyCallsNames struct{ db *store.DB }

func (familyCallsNames) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	value := strings.ToLower(strings.TrimSpace(typed))
	if _, domain, isAddress := strings.Cut(value, "@"); kind == identity.KindEmail && isAddress {
		return identity.Name{Kind: kind, Value: value, Address: value, Domain: domain}, nil
	}
	if kind != identity.KindUsername || value == "" || strings.Contains(value, " ") {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.UsernameInvalid, "username: this is none")
	}
	return identity.Name{Kind: kind, Value: value}, nil
}

func (n familyCallsNames) RenameUsername(ctx context.Context, userID, username string) error {
	held, err := store.NewIdentifiers(n.db).Holders(ctx, []identity.Name{{Kind: identity.KindUsername, Value: username}}, false)
	if err != nil {
		return err
	}
	if len(held) > 0 {
		return identity.Refuse(connect.CodeAlreadyExists, refusal.UsernameTaken, "This username is taken.")
	}
	_, err = n.db.Exec(ctx, `UPDATE identifiers SET value = $3 WHERE project_id = $1 AND user_id = $2 AND kind = 'username'`,
		identity.ProjectOf(ctx).ID, userID, username)
	return err
}

// familyCallsCredentials checks and keeps real passwords. passkeys are the accounts that have a passkey.
type familyCallsCredentials struct {
	gateCallsPasswords
	now      func() int64
	passkeys map[string]bool
	// before runs before a password is checked, where something else can happen to an account while a call is made.
	before func(ctx context.Context)
}

func (c *familyCallsCredentials) SetPassword(ctx context.Context, userID, hash string) error {
	return store.NewUsers(c.db).SetPassword(ctx, userID, hash, false, c.now())
}

func (c *familyCallsCredentials) RemovePasskeys(_ context.Context, userID string) (int, error) {
	if !c.passkeys[userID] {
		return 0, nil
	}
	delete(c.passkeys, userID)
	return 1, nil
}

func (c *familyCallsCredentials) CheckPassword(ctx context.Context, userID, password string) (bool, error) {
	if c.before != nil {
		c.before(ctx)
	}
	u, err := store.NewUsers(c.db).Get(ctx, userID)
	switch {
	case err != nil:
		return false, err
	case u == nil || u.PasswordHash == "":
		return false, nil
	case !passwords.Verify(password, u.PasswordHash):
		return false, identity.Refuse(connect.CodeUnauthenticated, refusal.PasswordWrong, "this is not the password")
	default:
		return true, nil
	}
}

func (c *familyCallsCredentials) HasPasskey(_ context.Context, userID string) (bool, error) {
	return c.passkeys[userID], nil
}

// familyCallsApprovals takes the answers that were prepared, each once and for the one thing it approves.
type familyCallsApprovals struct{ prepared map[string]string }

func familyCallsApproval(answer, action, childID string) string {
	return strings.Join([]string{answer, action, childID}, "|")
}

func (a *familyCallsApprovals) Approve(_ context.Context, challengeID, credentialJSON, action, resourceID string) error {
	approved, known := a.prepared[challengeID]
	delete(a.prepared, challengeID)
	if !known || approved != familyCallsApproval(credentialJSON, action, resourceID) {
		return identity.Refuse(connect.CodeUnauthenticated, refusal.ReauthenticationFailed, "this passkey's answer does not serve")
	}
	return nil
}

// familyCallsAccounts makes the account a guardian asks for, and deletes one.
type familyCallsAccounts struct {
	gateCallsAccounts
	now func() int64
}

func (a familyCallsAccounts) Make(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	if !store.Inside(ctx) || !n.ByAdmin {
		return nil, errors.New("a guardian has it made, in the transaction that keeps their consent")
	}
	at := time.UnixMilli(a.now())
	user := identity.User{
		ID: n.UserID, Name: n.Profile.Name, AvatarURL: n.Profile.PictureURL, PasswordHash: n.PasswordHash,
		DateOfBirthMs: n.DateOfBirthMs, Market: n.Market, Role: identity.RoleMember, Status: identity.StatusActive,
		Kind: identity.UserKindHuman, CreatedAt: at, UpdatedAt: at,
	}
	if err := store.NewUsers(a.db).Insert(ctx, user); err != nil {
		return nil, err
	}
	for i, name := range n.Names {
		added, err := store.NewIdentifiers(a.db).Insert(ctx, identity.Identifier{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: user.ID, Kind: name.Kind, Value: name.Value,
			Use: identity.ForSignIn, IsMain: i == 0, State: identity.IdentifierActive, AddedAtMs: a.now(),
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

func (a familyCallsAccounts) Close(ctx context.Context, userID, _ string) error {
	gone, err := store.NewUsers(a.db).Delete(ctx, userID, "")
	if err != nil {
		return err
	}
	if !gone {
		return errors.New("there is no such account to close")
	}
	return nil
}

// familyCallsSessions opens a session for whoever the rules let in, and keeps what was asked for.
type familyCallsSessions struct {
	identity.Sessions
	family *family.Service
	opened []identity.NewSession
}

func (s *familyCallsSessions) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	if !store.Inside(ctx) {
		return identity.SignedIn{}, errors.New("a session opens in the transaction that finishes the proof")
	}
	u, err := s.family.Users.Get(ctx, n.UserID)
	if err != nil {
		return identity.SignedIn{}, err
	}
	if u == nil {
		return identity.SignedIn{}, errors.New("there is no such account to sign in")
	}
	if err := s.family.Enter(ctx, u, n); err != nil {
		return identity.SignedIn{}, err
	}
	s.opened = append(s.opened, n)
	return identity.SignedIn{
		UserID: n.UserID, SID: "session", AccessToken: familyCallsAccess, RefreshToken: familyCallsRefresh, ExpiresIn: 900,
		Opens: identity.OpensAccount,
	}, nil
}

// familyCallsEnding ends the sessions of an account. open is how many each has, and ended what was asked for.
type familyCallsEnding struct {
	identity.Ending
	open  map[string]int
	ended []familyCallsEnded
}

type familyCallsEnded struct {
	userID string
	end    identity.End
}

func (e *familyCallsEnding) Sessions(_ context.Context, _, userID string, end identity.End) (int, error) {
	n := e.open[userID]
	delete(e.open, userID)
	e.ended = append(e.ended, familyCallsEnded{userID, end})
	return n, nil
}

// familyCallsMembers keeps the places that were given.
type familyCallsMembers struct {
	identity.Members
	joined []identity.NewPlace
}

func (m *familyCallsMembers) Join(_ context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	m.joined = append(m.joined, p)
	return identity.TenantMembership{TenantID: p.TenantID, UserID: p.UserID, IdentifierID: p.IdentifierID, Source: p.Source, Role: p.Role}, nil
}

// familyCallsCheckers has one provider for every project, or none.
type familyCallsCheckers struct{ provider idv.Provider }

func (c *familyCallsCheckers) Checker(context.Context) (idv.Provider, error) { return c.provider, nil }

// familyCallsTeller keeps the secret of each link that was mailed, and whom news went to. fails is what the relay answers.
type familyCallsTeller struct {
	identity.Teller
	fails error
	links []string
	told  []string
}

func (*familyCallsTeller) Ready(context.Context, string) error { return nil }

func (t *familyCallsTeller) Now(_ context.Context, _ string, _ identity.Told, secret map[string]string) (identity.Outgoing, error) {
	if t.fails != nil {
		return identity.Outgoing{}, t.fails
	}
	t.links = append(t.links, secret["link"])
	return identity.Outgoing{}, nil
}

func (t *familyCallsTeller) Tell(_ context.Context, _ string, about identity.Told) error {
	t.told = append(t.told, about.UserID)
	return nil
}

// familyCallsNeighbours are a project nobody has chosen a language in, whose domains are no company's, and that counts
// nothing.
type familyCallsNeighbours struct{}

func (familyCallsNeighbours) Of(context.Context, string) (string, error) { return "", nil }

func (familyCallsNeighbours) Controller(context.Context, string) (*identity.Controller, error) {
	return nil, nil
}

func (familyCallsNeighbours) Allow(context.Context, string, int, int64) (bool, error) {
	return true, nil
}
