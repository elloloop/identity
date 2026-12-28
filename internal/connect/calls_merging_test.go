package connect

import (
	"context"
	"crypto/sha256"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apppassword"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/merging"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	mergingCallsNow = int64(1_700_000_000_000)
	// mergingCallsProof is the one proof there is.
	mergingCallsProof = "a proof"
	// mergingCallsMail is the one service that takes app passwords.
	mergingCallsMail = "mail"
	// mergingCallsBand is the age band of everybody who is shown.
	mergingCallsBand = "ADULT"
)

// mergingCallsWorld is the calls on the real services and tables, in a project that merges accounts and has app
// passwords. The other areas beside them say no more than these tests need.
type mergingCallsWorld struct {
	mergingCalls
	db    *store.DB
	clock atomic.Int64
	// ada is who calls, at Acme by an address of theirs there. alan is the account the proof is of.
	ada, adaAtAcme, alan string
	acme                 string
	// lacks is what the proof leaves missing.
	lacks identity.Missing
}

// newMergingCalls returns the calls, and the context of a call of Ada's.
func newMergingCalls(t *testing.T) (*mergingCallsWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	w := &mergingCallsWorld{db: db, ada: project + "-ada", alan: project + "-alan", acme: project + "-acme"}
	w.clock.Store(mergingCallsNow)
	users, rules := store.NewUsers(db), mergingCallsRules{acme: w.acme}
	names, places := store.NewIdentifiers(db), store.NewMemberships(db)
	w.merging = merging.New(merging.Deps{
		DB: db, Merges: store.NewMerges(db), Users: users, Identifiers: names, Marks: store.NewCredentialsUnderTenant(db),
		Passkeys: store.NewPasskeys(db), Totp: store.NewTotpSecrets(db), RecoveryCodes: store.NewRecoveryCodes(db),
		ResetTokens: store.NewPasswordResetTokens(db), Attached: store.NewAttachedLogins(db), AppPasswords: store.NewAppPasswords(db),
		Tenants: store.NewTenants(db), Memberships: places, Groups: store.NewGroups(db),
		MemberRemovals: store.NewMemberRemovals(db),
		NonHumans:      store.NewNonHumanAccounts(db),
		NonHumanKeys:   store.NewNonHumanKeys(db), Directory: store.NewDirectoryPeople(db), AppLines: store.NewAppLines(db),
		Languages: store.NewAccountLanguages(db),
		Ending:    mergingCallsEnding{}, Apps: mergingCallsApps{}, Rules: rules, Events: mergingCallsEvents{},
		Proofs: mergingCallsProofs{w: w}, Reach: mergingCallsReach{w: w}, Children: mergingCallsChildren{},
		Now: w.clock.Load, Log: zap.NewNop(),
	})
	w.appPasswords = apppassword.New(apppassword.Deps{
		DB: db, Passwords: store.NewAppPasswords(db), Users: users, Identifiers: names, Memberships: places,
		Tenants: store.NewTenants(db), Rules: rules,
		Events: mergingCallsEvents{}, Teller: mergingCallsTeller{}, Resources: mergingCallsResources{}, Names: mergingCallsNames{},
		Reach: mergingCallsReach{w: w}, Now: w.clock.Load, Log: zap.NewNop(),
	})

	w.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Acme', 'claimed', 1, 1)`,
		w.acme, project)
	for id, name := range map[string]string{w.ada: "ada", w.alan: "alan"} {
		w.exec(ctx, t, `INSERT INTO users (id, project_id, name, account_address, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, 1, 1)`,
			id, project, name, name+"@mail.example")
	}
	w.adaAtAcme = w.address(ctx, t, w.ada, "ada@acme.example", 0)
	w.exec(ctx, t, `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'added', 'member', 'active', 1, 1)`, identity.NewID(), project, w.acme, w.ada, w.adaAtAcme)

	ctx = identity.WithProject(ctx, identity.Project{ID: project, Ways: identity.ProjectWays{
		Allowed: []string{identity.WayEmailCode, identity.WayPassword}, MaxEmails: 5, MergeAccounts: true, AppPasswords: true,
		BasicAuth: "app_passwords", Times: identity.Times{RecoveryHoldDays: 7},
	}})
	return w, identity.WithCaller(ctx, identity.Caller{UserID: w.ada, SID: identity.NewID(), ProjectID: project})
}

func (w *mergingCallsWorld) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := w.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// address gives an account a proved address and returns its id. An account that was recovered with it is held from
// heldSinceMs on.
func (w *mergingCallsWorld) address(ctx context.Context, t *testing.T, userID, address string, heldSinceMs int64) string {
	t.Helper()
	id := identity.NewID()
	_, domain, _ := strings.Cut(address, "@")
	w.exec(ctx, t, `
		INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, state, added_at_ms, proved_at_ms, hold_started_at_ms)
		VALUES ($1, $2, $3, 'email', $4, $4, $5, 'active', 1, 1, $6)`,
		id, identity.ProjectOf(ctx).ID, userID, address, domain, heldSinceMs)
	return id
}

// account is an account as the tables have it, with what is worked out when it is shown.
func (w *mergingCallsWorld) account(ctx context.Context, t *testing.T, userID string) *identity.User {
	t.Helper()
	found, err := store.NewUsers(w.db).Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, found)
	found.AgeBand = mergingCallsBand
	return found
}

// makes has Ada make an app password for their address at Acme, and returns the answer.
func (w *mergingCallsWorld) makes(ctx context.Context, t *testing.T, name string) *identitypb.CreateAppPasswordResponse {
	t.Helper()
	made, err := w.CreateAppPassword(ctx, connect.NewRequest(&identitypb.CreateAppPasswordRequest{
		Name: name, IdentifierId: w.adaAtAcme, Resource: mergingCallsMail,
	}))
	require.NoError(t, err)
	proofCallsUnstored(t, made)
	return made.Msg
}

// lists are Ada's app passwords, as they are answered.
func (w *mergingCallsWorld) lists(ctx context.Context, t *testing.T) []*identitypb.AppPassword {
	t.Helper()
	listed, err := w.ListAppPasswords(ctx, connect.NewRequest(&identitypb.ListAppPasswordsRequest{}))
	require.NoError(t, err)
	return listed.Msg.GetAppPasswords()
}

// mergingCallsProofs has one proof, which is one of the password of Alan.
type mergingCallsProofs struct {
	identity.Proofs
	w *mergingCallsWorld
}

func (p mergingCallsProofs) Take(_ context.Context, proofID string) (identity.Proven, error) {
	if proofID != mergingCallsProof {
		return identity.Proven{}, identity.Refuse(connect.CodeNotFound, refusal.ProofNotFound, "There is no such proof.")
	}
	return identity.Proven{Way: identity.WayPassword, UserID: p.w.alan}, nil
}

func (mergingCallsProofs) Taken(context.Context, string) (*identity.Proven, error) { return nil, nil }

func (mergingCallsProofs) Rows(context.Context, string, string) ([]identity.SessionProof, error) {
	return []identity.SessionProof{{Way: identity.WayPassword, ProvedAtMs: 1}}, nil
}

type mergingCallsReach struct{ w *mergingCallsWorld }

func (r mergingCallsReach) Would(context.Context, string, []identity.SessionProof, string) (own, company identity.Missing, heldBy string, err error) {
	return r.w.lacks, nil, "", nil
}

type mergingCallsChildren struct{}

func (mergingCallsChildren) Managed(context.Context, string) (bool, error) { return false, nil }

func (mergingCallsChildren) Fill(_ context.Context, users ...*identity.User) error {
	for _, u := range users {
		u.AgeBand = mergingCallsBand
	}
	return nil
}

type mergingCallsEnding struct{ identity.Ending }

func (mergingCallsEnding) Sessions(context.Context, string, string, identity.End) (int, error) {
	return 0, nil
}

type mergingCallsApps struct{ identity.Apps }

func (mergingCallsApps) End(context.Context, identity.Which, string) (int, error) { return 0, nil }

func (mergingCallsApps) Recheck(context.Context, string, string, string) (int, error) { return 0, nil }

type mergingCallsEvents struct{ identity.Events }

func (mergingCallsEvents) Write(context.Context, ...identity.Event) error { return nil }

func (mergingCallsEvents) Audit(context.Context, ...identity.AuditEvent) error { return nil }

type mergingCallsTeller struct{ identity.Teller }

func (mergingCallsTeller) Tell(context.Context, string, identity.Told) error { return nil }

// mergingCallsRules knows one company, which has acme.example and allows app passwords.
type mergingCallsRules struct {
	identity.Rules
	acme string
}

func (r mergingCallsRules) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	if domain != "acme.example" {
		return nil, nil
	}
	rule := identity.TenantRule{TenantID: r.acme, AppPasswordsAllowed: true}
	return &identity.Controller{TenantID: r.acme, Domain: domain, Rule: rule}, nil
}

func (r mergingCallsRules) Hold(context.Context, string) (identity.TenantRule, error) {
	return identity.TenantRule{TenantID: r.acme, AppPasswordsAllowed: true}, nil
}

type mergingCallsResources struct{}

func (mergingCallsResources) Of(context.Context, string) (string, error) {
	return mergingCallsMail, nil
}

func (mergingCallsResources) Registered(_ context.Context, resource string) (bool, error) {
	return resource == mergingCallsMail, nil
}

type mergingCallsNames struct{}

func (mergingCallsNames) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	_, domain, _ := strings.Cut(typed, "@")
	return identity.Name{Kind: kind, Value: typed, Address: typed, Domain: domain}, nil
}

func (mergingCallsNames) Kept(_ context.Context, n identity.Name) ([]identity.Name, error) {
	return []identity.Name{n}, nil
}

func (mergingCallsNames) Wrong(context.Context, string) error { return nil }

func TestMergeAccountsCall(t *testing.T) {
	t.Parallel()
	asks := func(take bool) *connect.Request[identitypb.MergeAccountsRequest] {
		return connect.NewRequest(&identitypb.MergeAccountsRequest{ProofId: mergingCallsProof, TakeAddress: take})
	}
	for _, take := range []bool{true, false} {
		t.Run("it merges, with take_address "+strconv.FormatBool(take), func(t *testing.T) {
			t.Parallel()
			w, ctx := newMergingCalls(t)
			res, err := w.MergeAccounts(ctx, asks(take))
			require.NoError(t, err)
			ada := w.account(ctx, t, w.ada)
			callsSame(t, accountProto(ada, ""), res.Msg.GetUser())
			assert.Equal(t, identitypb.AgeBand_AGE_BAND_ADULT, res.Msg.GetUser().GetAgeBand())
			assert.Equal(t, w.ada, w.account(ctx, t, w.alan).MergedIntoUserID)
			want := "ada@mail.example"
			if take {
				want = "alan@mail.example"
			}
			assert.Equal(t, want, res.Msg.GetUser().GetAccountAddress())
		})
	}

	// refused is a refusal as the person gets it.
	refused := func(ctx context.Context, t *testing.T, w *mergingCallsWorld, offers *edgeOffers) (*connect.Error, []proto.Message) {
		t.Helper()
		res, err := w.MergeAccounts(ctx, asks(true))
		assert.Nil(t, res)
		assert.Empty(t, w.account(ctx, t, w.alan).MergedIntoUserID)
		return edgeAnswer(t, NewEdge(EdgeDeps{Offers: offers, Log: zap.NewNop()}).Answer(ctx, err))
	}

	t.Run("the steps that are missing are in the refusal", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMergingCalls(t)
		w.lacks = edgeMissing
		offers := &edgeOffers{steps: []identity.Step{edgePasswordOrPasskey}}
		answer, details := refused(ctx, t, w, offers)
		assert.Equal(t, connect.CodeFailedPrecondition, answer.Code())
		require.Len(t, details, 1)
		callsSame(t, &identitypb.MoreProofNeededDetails{Steps: []*identitypb.ProofStep{edgePasswordOrPasskeyProto()}}, details[0])
		assert.Equal(t, []string{w.alan}, offers.of, "they are steps of the other account")
	})

	t.Run("the end of a hold is in the refusal", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMergingCalls(t)
		const day = int64(24 * 60 * 60 * 1000)
		w.address(ctx, t, w.alan, "alan@example.com", mergingCallsNow-day)
		answer, details := refused(ctx, t, w, &edgeOffers{})
		assert.Equal(t, connect.CodeFailedPrecondition, answer.Code())
		require.Len(t, details, 1)
		callsSame(t, &identitypb.RecoveryHoldDetails{HoldUntil: mergingCallsNow + 6*day}, details[0])
	})

	t.Run("the proof that is named is the one that is asked for", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMergingCalls(t)
		res, err := w.MergeAccounts(ctx, connect.NewRequest(&identitypb.MergeAccountsRequest{ProofId: "another"}))
		assert.Nil(t, res)
		proofCallsRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
	})
}

func TestCreateAppPasswordCall(t *testing.T) {
	t.Parallel()
	w, ctx := newMergingCalls(t)

	made := w.makes(ctx, t, "My phone")
	assert.Len(t, made.GetPassword(), 32)
	digest := sha256.Sum256([]byte(made.GetPassword()))
	row, err := store.NewAppPasswords(w.db).ByDigest(ctx, w.ada, digest[:])
	require.NoError(t, err)
	require.NotNil(t, row)
	want := &identitypb.AppPassword{
		Id: row.ID, Name: "My phone", Address: "ada@acme.example", Resource: mergingCallsMail, CreatedAt: msToTimestamp(mergingCallsNow),
	}
	callsSame(t, want, made.GetAppPassword())
	assert.Equal(t, w.adaAtAcme, row.IdentifierID)

	for name, c := range map[string]struct {
		asks   *identitypb.CreateAppPasswordRequest
		code   connect.Code
		reason refusal.Reason
	}{
		"no name": {
			&identitypb.CreateAppPasswordRequest{IdentifierId: w.adaAtAcme, Resource: mergingCallsMail},
			connect.CodeInvalidArgument, refusal.AppPasswordNameInvalid,
		},
		"a service nobody knows": {
			&identitypb.CreateAppPasswordRequest{Name: "My phone", IdentifierId: w.adaAtAcme, Resource: "elsewhere"},
			connect.CodeInvalidArgument, refusal.AppPasswordResourceUnknown,
		},
		"an address that is not theirs": {
			&identitypb.CreateAppPasswordRequest{Name: "My phone", IdentifierId: "another", Resource: mergingCallsMail},
			connect.CodeNotFound, refusal.AppPasswordAddressNotYours,
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := w.CreateAppPassword(ctx, connect.NewRequest(c.asks))
			assert.Nil(t, res)
			proofCallsRefused(t, err, c.code, c.reason)
		})
	}
	assert.Len(t, w.lists(ctx, t), 1, "nothing more was made")
}

func TestListAppPasswordsCall(t *testing.T) {
	t.Parallel()
	w, ctx := newMergingCalls(t)
	assert.Empty(t, w.lists(ctx, t))

	phone := w.makes(ctx, t, "My phone")
	w.clock.Add(1000)
	laptop := w.makes(ctx, t, "My laptop")
	listed := w.lists(ctx, t)
	require.Len(t, listed, 2)
	callsSame(t, laptop.GetAppPassword(), listed[0])
	callsSame(t, phone.GetAppPassword(), listed[1])
	for _, one := range listed {
		assert.NotContains(t, prototext.Format(one), phone.GetPassword())
		assert.NotContains(t, prototext.Format(one), laptop.GetPassword())
	}
}

func TestRevokeAppPasswordCall(t *testing.T) {
	t.Parallel()
	w, ctx := newMergingCalls(t)
	phone, laptop := w.makes(ctx, t, "My phone"), w.makes(ctx, t, "My laptop")

	res, err := w.RevokeAppPassword(ctx, connect.NewRequest(&identitypb.RevokeAppPasswordRequest{
		AppPasswordId: phone.GetAppPassword().GetId(),
	}))
	require.NoError(t, err)
	callsSame(t, &identitypb.RevokeAppPasswordResponse{}, res.Msg)
	left := w.lists(ctx, t)
	require.Len(t, left, 1)
	assert.Equal(t, laptop.GetAppPassword().GetId(), left[0].GetId())

	for id, code := range map[string]connect.Code{"": connect.CodeInvalidArgument, "another": connect.CodeNotFound} {
		res, err := w.RevokeAppPassword(ctx, connect.NewRequest(&identitypb.RevokeAppPasswordRequest{AppPasswordId: id}))
		assert.Nil(t, res)
		proofCallsRefused(t, err, code, refusal.AppPasswordUnknown)
	}
}

func TestCheckAppPasswordCall(t *testing.T) {
	t.Parallel()
	w, ctx := newMergingCalls(t)
	made := w.makes(ctx, t, "My phone")
	server := identity.WithCaller(ctx, identity.Caller{Credential: "the mail service"})
	asks := func(address, password string) *connect.Request[identitypb.CheckAppPasswordRequest] {
		return connect.NewRequest(&identitypb.CheckAppPasswordRequest{Address: address, Password: password})
	}

	for name, c := range map[string]struct {
		address, password string
		want              *identitypb.CheckAppPasswordResponse
	}{
		"right": {"ada@acme.example", made.GetPassword(), &identitypb.CheckAppPasswordResponse{
			UserId: w.ada, AppPasswordId: made.GetAppPassword().GetId(), TenantId: w.acme,
		}},
		"another password":                  {"ada@acme.example", "a guess", &identitypb.CheckAppPasswordResponse{}},
		"an address nobody has":             {"nobody@acme.example", made.GetPassword(), &identitypb.CheckAppPasswordResponse{}},
		"an address the password is not of": {"ada@mail.example", made.GetPassword(), &identitypb.CheckAppPasswordResponse{}},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := w.CheckAppPassword(server, asks(c.address, c.password))
			require.NoError(t, err)
			callsSame(t, c.want, res.Msg)
		})
	}

	t.Run("the project has none", func(t *testing.T) {
		project := identity.ProjectOf(server)
		project.Ways.AppPasswords = false
		res, err := w.CheckAppPassword(identity.WithProject(server, project), asks("ada@acme.example", made.GetPassword()))
		assert.Nil(t, res)
		proofCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.AppPasswordsOff)
	})
}
