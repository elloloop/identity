package account

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp"
	apptotp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/crypto/bcrypt"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/totp"
)

const (
	authenticatorKey      = "0123456789abcdef0123456789abcdef"
	authenticatorOtherKey = "fedcba9876543210fedcba9876543210"
	authenticatorPepper   = "a pepper of forty letters for the codes."
	authenticatorPassword = "correct horse battery 7"

	// authenticatorStart is ten seconds into a half minute, and authenticatorHalfMinute is how long a code is for.
	authenticatorStart      = int64(1_800_000_010_000)
	authenticatorHalfMinute = int64(30_000)
)

// errAuthenticatorUndone ends a transaction that something after the second step refused.
var errAuthenticatorUndone = errors.New("the sign-in failed later on")

// authenticatorWorld is the Service on the real tables, with what it logged, audited, told people and voided. The last
// three have only what a kept transaction did, as the tables they stand in for would.
type authenticatorWorld struct {
	*Service
	at   int64
	logs *observer.ObservedLogs

	mu     sync.Mutex
	lines  []identity.AuditEvent
	told   []authenticatorTold
	voided []identity.Name
}

type authenticatorTold struct {
	kind  string
	about identity.Told
}

type authenticatorEvents struct {
	identity.Events
	w *authenticatorWorld
}

func (e authenticatorEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	e.w.keep(ctx, func() { e.w.lines = append(e.w.lines, lines...) })
	return nil
}

type authenticatorTeller struct {
	identity.Teller
	w *authenticatorWorld
}

func (a authenticatorTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	a.w.keep(ctx, func() { a.w.told = append(a.w.told, authenticatorTold{kind: kind, about: about}) })
	return nil
}

type authenticatorProofs struct {
	Proofs
	w *authenticatorWorld
}

func (p authenticatorProofs) Void(ctx context.Context, names ...identity.Name) (int, error) {
	p.w.keep(ctx, func() { p.w.voided = append(p.w.voided, names...) })
	return len(names), nil
}

// authenticatorLooks says what an app shows beside an account: the name the project set for that, or its own.
type authenticatorLooks struct{ identity.Looks }

func (authenticatorLooks) AuthenticatorName(l identity.ProjectLook) string {
	return cmp.Or(l.AuthenticatorName, l.Name)
}

// authenticatorPublicMail knows no public mail provider.
type authenticatorPublicMail struct{}

func (authenticatorPublicMail) IsPublicEmailDomain(string) bool { return false }

// newAuthenticatorWorld returns a Service, and a context for a project whose name in an app is Acme.
func newAuthenticatorWorld(t *testing.T) (*authenticatorWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	core, logs := observer.New(zap.DebugLevel)
	w := &authenticatorWorld{at: authenticatorStart, logs: logs}
	w.Service = New(Deps{
		DB:             db,
		Users:          store.NewUsers(db),
		Identifiers:    store.NewIdentifiers(db),
		Marks:          store.NewCredentialsUnderTenant(db),
		Passkeys:       store.NewPasskeys(db),
		Authenticators: store.NewTotpSecrets(db),
		RecoveryCodes:  store.NewRecoveryCodes(db),
		Visitors:       store.NewVisitors(db),
		Events:         authenticatorEvents{w: w},
		Teller:         authenticatorTeller{w: w},
		Looks:          authenticatorLooks{},
		PublicMail:     authenticatorPublicMail{},
		Proofs:         authenticatorProofs{w: w},
		Policies: func(context.Context) (Policy, error) {
			return Policy{PasswordMinLength: 10, WrongMost: 5, LockMs: 60_000}, nil
		},
		SecretKey: authenticatorKey,
		Pepper:    authenticatorPepper,
		Log:       zap.New(core),
	})
	w.now = func() int64 { return w.at }
	return w, identity.WithProject(ctx, identity.Project{
		ID: identity.ProjectOf(ctx).ID, Look: identity.ProjectLook{Name: "Acme Cloud", AuthenticatorName: "Acme"},
	})
}

// keep runs do once the transaction of ctx is kept.
func (w *authenticatorWorld) keep(ctx context.Context, do func()) {
	store.After(ctx, func(context.Context) {
		w.mu.Lock()
		defer w.mu.Unlock()
		do()
	})
}

// authenticatorName is a name to sign in by. An address is the main one of its account.
func authenticatorName(kind, value string) identity.Identifier {
	name := identity.Identifier{Kind: kind, Value: value}
	if kind == identity.KindEmail {
		_, domain, _ := strings.Cut(value, "@")
		name.Address, name.Domain, name.IsMain = value, domain, true
	}
	return name
}

// person adds an account with these names, and a password unless it is empty, and returns a context for the calls of its
// holder.
func (w *authenticatorWorld) person(ctx context.Context, t *testing.T, password string, names ...identity.Identifier) context.Context {
	t.Helper()
	u := identity.User{
		ID: identity.NewID(), Role: roleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		CreatedAt: time.UnixMilli(1), UpdatedAt: time.UnixMilli(1),
	}
	if password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
		require.NoError(t, err)
		u.PasswordHash = string(hash)
	}
	require.NoError(t, w.d.Users.Insert(ctx, u))
	for _, name := range names {
		w.name(ctx, t, u.ID, name)
	}
	return identity.WithCaller(ctx, identity.Caller{UserID: u.ID, SID: "a session"})
}

// name gives an account a name that was proved.
func (w *authenticatorWorld) name(ctx context.Context, t *testing.T, userID string, name identity.Identifier) {
	t.Helper()
	name.ID, name.ProjectID, name.UserID = identity.NewID(), identity.ProjectOf(ctx).ID, userID
	name.Use, name.State = identity.ForSignIn, identity.IdentifierActive
	name.AddedAtMs, name.ProvedAtMs, name.LastUsedAtMs = 1, 1, 1
	added, err := w.d.Identifiers.Insert(ctx, name)
	require.NoError(t, err)
	require.True(t, added)
}

// alice adds an account with a password and an address of its holder's own.
func (w *authenticatorWorld) alice(ctx context.Context, t *testing.T) (call context.Context, userID string) {
	t.Helper()
	call = w.person(ctx, t, authenticatorPassword, authenticatorName(identity.KindEmail, "alice@example.com"))
	return call, identity.CallerOf(call).UserID
}

// passkeyOnly adds an account that a passkey opens and nothing else, and that has no name at all.
func (w *authenticatorWorld) passkeyOnly(ctx context.Context, t *testing.T) (call context.Context, userID string) {
	t.Helper()
	call = w.person(ctx, t, "")
	userID = identity.CallerOf(call).UserID
	added, err := w.d.Passkeys.Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID,
		CredentialID: "a passkey", PublicKey: "its key", CreatedAtMs: 1,
	})
	require.NoError(t, err)
	require.True(t, added)
	return call, userID
}

// underAcme adds an account that only an address of Acme opens, and returns the company's id beside it.
func (w *authenticatorWorld) underAcme(ctx context.Context, t *testing.T) (call context.Context, userID, tenantID string) {
	t.Helper()
	project := identity.ProjectOf(ctx).ID
	tenantID = project + "-acme"
	_, err := w.d.DB.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($2, $1, 'Acme', 'claimed', 1, 1)`, project, tenantID)
	require.NoError(t, err)
	_, err = w.d.DB.Exec(ctx, `
		INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($3, $1, $2, 'acme.example', 'dns_txt', 'verified', 1, 1, 1)`, project, tenantID, tenantID+"-domain")
	require.NoError(t, err)
	call = w.person(ctx, t, "", authenticatorName(identity.KindEmail, "alice@acme.example"))
	return call, identity.CallerOf(call).UserID, tenantID
}

// on sets an authenticator up for the caller, and returns what was shown. The next half minute has begun by then, so
// the app shows a code that was not used.
func (w *authenticatorWorld) on(call context.Context, t *testing.T) Authenticating {
	t.Helper()
	shown, err := w.BeginAuthenticator(call)
	require.NoError(t, err)
	require.NoError(t, w.FinishAuthenticator(call, w.code(t, shown.Secret)))
	w.at += authenticatorHalfMinute
	return shown
}

// code is what an app with this secret shows now.
func (w *authenticatorWorld) code(t *testing.T, secret string) string {
	t.Helper()
	code, err := apptotp.GenerateCodeCustom(secret, time.UnixMilli(w.at), apptotp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	return code
}

// wrongCode is six digits that an app with this secret shows neither now nor half a minute from now.
func (w *authenticatorWorld) wrongCode(t *testing.T, secret string) string {
	t.Helper()
	for _, code := range []string{"000000", "111111", "222222", "333333"} {
		if _, right := totp.StepOf(secret, code, time.UnixMilli(w.at)); !right {
			return code
		}
	}
	t.Fatal("each of four codes is right, and only three can be")
	return ""
}

// second gives a code as the second step of a sign-in, in a transaction that is kept.
func (w *authenticatorWorld) second(ctx context.Context, userID, code string) (way string, err error) {
	err = w.d.DB.InTx(ctx, func(ctx context.Context) (err error) {
		if _, err = w.Lock(ctx, userID); err == nil {
			way, err = w.secondStep(ctx, userID, code)
		}
		return err
	})
	return way, err
}

// opens is second for a code that is no fault.
func (w *authenticatorWorld) opens(ctx context.Context, t *testing.T, userID, code string) string {
	t.Helper()
	way, err := w.second(ctx, userID, code)
	require.NoError(t, err)
	return way
}

// asked returns what an account can answer a sign-in with, beside its names.
func (w *authenticatorWorld) asked(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	ways, err := w.Answers(ctx, userID)
	require.NoError(t, err)
	return ways
}

// user returns an account as the table has it.
func (w *authenticatorWorld) user(ctx context.Context, t *testing.T, userID string) identity.User {
	t.Helper()
	u, err := w.User(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return *u
}

// kept returns every column of every authenticator and recovery code of an account, a text for each row.
func (w *authenticatorWorld) kept(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	rows, err := w.d.DB.Query(ctx, `
		SELECT to_jsonb(s)::text FROM totp_secrets AS s WHERE s.project_id = $1 AND s.user_id = $2
		UNION ALL
		SELECT to_jsonb(c)::text FROM recovery_codes AS c WHERE c.project_id = $1 AND c.user_id = $2`,
		identity.ProjectOf(ctx).ID, userID)
	require.NoError(t, err)
	texts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return texts
}

// marks returns the company each thing of an account counts as, by its kind.
func (w *authenticatorWorld) marks(ctx context.Context, t *testing.T, userID string) map[string]string {
	t.Helper()
	rows, err := w.d.Marks.Of(ctx, userID)
	require.NoError(t, err)
	marks := map[string]string{}
	for _, row := range rows {
		marks[row.Kind] = row.TenantID
	}
	return marks
}

// logged returns every log line with all its fields.
func (w *authenticatorWorld) logged() []string {
	entries := w.logs.All()
	texts := make([]string, len(entries))
	for i, entry := range entries {
		texts[i] = entry.Message + " " + fmt.Sprint(entry.ContextMap())
	}
	return texts
}

// authenticatorTells is one message to the holder of an account.
func authenticatorTells(ctx context.Context, kind, userID, what string) authenticatorTold {
	return authenticatorTold{kind: kind, about: identity.Told{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Fields: map[string]string{"what": what},
	}}
}

// authenticatorHidden checks that none of the texts has the secret of an authenticator or a recovery code in it.
func authenticatorHidden(t *testing.T, shown Authenticating, texts []string) {
	t.Helper()
	require.NotEmpty(t, texts)
	for _, text := range texts {
		assert.NotContains(t, text, shown.Secret)
		for _, code := range shown.RecoveryCodes {
			assert.NotContains(t, text, code)
		}
	}
}

func authenticatorRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, reason, refused.Reason)
	assert.Equal(t, code, refused.Code)
}

// authenticatorFault checks that an error is a fault of ours and not a no to the caller.
func authenticatorFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var refused *identity.Refusal
	assert.NotErrorAs(t, err, &refused)
}

// authenticatorAtOnce calls do from n callers that all start at the same moment, and returns how many were told yes.
func authenticatorAtOnce(t *testing.T, n int, do func() (bool, error)) int {
	t.Helper()
	var (
		callers sync.WaitGroup
		yes     atomic.Int64
		start   = make(chan struct{})
	)
	for range n {
		callers.Go(func() {
			<-start
			ok, err := do()
			assert.NoError(t, err)
			if ok {
				yes.Add(1)
			}
		})
	}
	close(start)
	callers.Wait()
	return int(yes.Load())
}

func TestBeginAuthenticator(t *testing.T) {
	t.Parallel()

	t.Run("the first one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)

		shown, err := w.BeginAuthenticator(call)
		require.NoError(t, err)
		assert.Len(t, shown.RecoveryCodes, 10)

		begun, err := w.d.Authenticators.Of(ctx, alice, false)
		require.NoError(t, err)
		require.NotNil(t, begun)
		assert.Equal(t, authenticatorStart, begun.CreatedAtMs)
		secret, err := w.openAuthenticator(*begun)
		require.NoError(t, err)
		assert.Equal(t, shown.Secret, secret)

		kept := w.kept(ctx, t, alice)
		assert.Len(t, kept, 1, "no recovery code is kept before the authenticator is finished")
		authenticatorHidden(t, shown, kept)
		authenticatorHidden(t, shown, w.logged())
		assert.Equal(t, alice, w.logs.FilterMessage("authenticator_begun").All()[0].ContextMap()["user_id"])

		assert.Equal(t, []string{identity.WayPassword}, w.asked(ctx, t, alice), "a sign-in still asks one step")
		assert.False(t, w.user(ctx, t, alice).TotpRequired)
		assert.Empty(t, w.lines)
		assert.Empty(t, w.told)
	})

	t.Run("again before it was finished", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		first, err := w.BeginAuthenticator(call)
		require.NoError(t, err)
		second, err := w.BeginAuthenticator(call)
		require.NoError(t, err)
		assert.NotEqual(t, first.Secret, second.Secret)
		assert.NotEqual(t, first.RecoveryCodes, second.RecoveryCodes)

		authenticatorRefused(t, w.FinishAuthenticator(call, w.code(t, first.Secret)),
			connect.CodeInvalidArgument, refusal.AuthenticatorCodeInvalid)
		require.NoError(t, w.FinishAuthenticator(call, w.code(t, second.Secret)))
		assert.Empty(t, w.opens(ctx, t, alice, first.RecoveryCodes[0]))
		assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, second.RecoveryCodes[0]))
	})

	t.Run("over one that works", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		old := w.on(call, t)
		next, err := w.BeginAuthenticator(call)
		require.NoError(t, err)

		assert.Empty(t, w.opens(ctx, t, alice, w.code(t, next.Secret)))
		assert.Empty(t, w.opens(ctx, t, alice, next.RecoveryCodes[0]))
		assert.Equal(t, identity.WayAuthenticator, w.opens(ctx, t, alice, w.code(t, old.Secret)))
		assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, old.RecoveryCodes[0]))
	})

	t.Run("the project named itself and nothing for an app", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, _ := w.alice(ctx, t)
		named := identity.Project{ID: identity.ProjectOf(ctx).ID, Look: identity.ProjectLook{Name: "Beta"}}

		shown, err := w.BeginAuthenticator(identity.WithProject(call, named))
		require.NoError(t, err)
		entry, err := url.Parse(shown.QRURI)
		require.NoError(t, err)
		assert.Equal(t, "Beta", entry.Query().Get("issuer"))
	})

	t.Run("the project has no name an app could show", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		nameless := identity.WithProject(call, identity.Project{ID: identity.ProjectOf(ctx).ID})

		_, err := w.BeginAuthenticator(nameless)
		authenticatorRefused(t, err, connect.CodeFailedPrecondition, refusal.LookNameMissing)
		assert.Empty(t, w.kept(ctx, t, alice))
	})

	t.Run("a server key nothing can be sealed with is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		w.d.SecretKey = "short"

		_, err := w.BeginAuthenticator(call)
		authenticatorFault(t, err)
		assert.Empty(t, w.kept(ctx, t, alice))
	})
}

func TestBeginAuthenticatorLabel(t *testing.T) {
	t.Parallel()
	address := authenticatorName(identity.KindEmail, "alice@acme.example")
	username := authenticatorName(identity.KindUsername, "alice")
	number := authenticatorName(identity.KindPhone, "+15550100")

	for name, test := range map[string]struct {
		names []identity.Identifier
		want  string
	}{
		"an address before all": {names: []identity.Identifier{number, username, address}, want: "alice@acme.example"},
		"a username":            {names: []identity.Identifier{number, username}, want: "alice"},
		"a number":              {names: []identity.Identifier{number}, want: "+15550100"},
		"no name at all":        {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newAuthenticatorWorld(t)
			call := w.person(ctx, t, authenticatorPassword, test.names...)
			want := test.want
			if want == "" {
				want = identity.CallerOf(call).UserID
			}

			shown, err := w.BeginAuthenticator(call)
			require.NoError(t, err)
			entry, err := url.Parse(shown.QRURI)
			require.NoError(t, err)
			assert.Equal(t, "otpauth", entry.Scheme)
			assert.Equal(t, "/Acme:"+want, entry.Path)
			assert.Equal(t, "Acme", entry.Query().Get("issuer"))
			assert.Equal(t, shown.Secret, entry.Query().Get("secret"))
		})
	}
}

func TestBeginAuthenticatorIsForPeople(t *testing.T) {
	t.Parallel()
	w, ctx := newAuthenticatorWorld(t)
	_, owner := w.alice(ctx, t)

	for name, u := range map[string]identity.User{
		"a non-human identity":      {Kind: identity.UserKindNonHuman, OwnerUserID: owner},
		"an account without a name": {Kind: identity.UserKindHuman, IsAnonymous: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u.ID, u.Role, u.Status = identity.NewID(), roleMember, identity.StatusActive
			u.CreatedAt, u.UpdatedAt = time.UnixMilli(1), time.UnixMilli(1)
			require.NoError(t, w.d.Users.Insert(ctx, u))

			_, err := w.BeginAuthenticator(identity.WithCaller(ctx, identity.Caller{UserID: u.ID}))
			authenticatorRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNotHuman)
			assert.Empty(t, w.kept(ctx, t, u.ID))
		})
	}
}

func TestCodesOf(t *testing.T) {
	t.Parallel()
	codes := codesOf("SECRET", authenticatorPepper)
	require.Len(t, codes, 10)

	seen := map[string]bool{}
	for _, code := range codes {
		assert.False(t, seen[code], "each is another one")
		seen[code] = true
		assert.Regexp(t, `^[A-Z2-7]{10}$`, code)
		assert.NotEmpty(t, totp.HashRecoveryCode(code, []byte(authenticatorPepper)), "it can be kept")
	}

	assert.Equal(t, codes, codesOf("SECRET", authenticatorPepper), "the same secret gives the same ten")
	for name, others := range map[string][]string{
		"another secret": codesOf("SECRES", authenticatorPepper),
		"another pepper": codesOf("SECRET", authenticatorOtherKey),
	} {
		for _, other := range others {
			assert.False(t, seen[other], name)
		}
	}
}

func TestFinishAuthenticator(t *testing.T) {
	t.Parallel()

	t.Run("on, and the next sign-in asks for it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown, err := w.BeginAuthenticator(call)
		require.NoError(t, err)
		code := w.code(t, shown.Secret)
		require.NoError(t, w.FinishAuthenticator(call, code[:3]+" "+code[3:]), "as apps show it")

		assert.ElementsMatch(t, []string{identity.WayPassword, identity.WayAuthenticator, identity.WayRecoveryCode}, w.asked(ctx, t, alice))
		assert.True(t, w.user(ctx, t, alice).TotpRequired)
		assert.Empty(t, w.marks(ctx, t, alice), "it is the person's own")
		assert.Equal(t, []identity.AuditEvent{{EventType: auditTotpOn, Target: alice, Success: true}}, w.lines)
		assert.Equal(t, []authenticatorTold{authenticatorTells(ctx, tellWayAdded, alice, whatAuthenticator)}, w.told)
		kept := w.kept(ctx, t, alice)
		assert.Len(t, kept, 1+recoveryCodesEach)
		authenticatorHidden(t, shown, kept)

		assert.Empty(t, w.opens(ctx, t, alice, code), "the code that finished it signs nobody in")
		w.at += authenticatorHalfMinute
		assert.Equal(t, identity.WayAuthenticator, w.opens(ctx, t, alice, w.code(t, shown.Secret)))
	})

	t.Run("a wrong code", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown, err := w.BeginAuthenticator(call)
		require.NoError(t, err)

		authenticatorRefused(t, w.FinishAuthenticator(call, w.wrongCode(t, shown.Secret)),
			connect.CodeInvalidArgument, refusal.AuthenticatorCodeInvalid)
		assert.Equal(t, []string{identity.WayPassword}, w.asked(ctx, t, alice))
		assert.Zero(t, w.user(ctx, t, alice).FailedLoginCount, "it is no guess at the account")
		assert.Empty(t, w.told)
		assert.Equal(t, []identity.AuditEvent{{
			EventType: auditTotpOn, Target: alice, Details: json.RawMessage(`{"reason":"invalid_code"}`),
		}}, w.lines, "the line about it stays")

		require.NoError(t, w.FinishAuthenticator(call, w.code(t, shown.Secret)), "a right one after it is taken")
	})

	t.Run("no code", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, _ := w.alice(ctx, t)
		_, err := w.BeginAuthenticator(call)
		require.NoError(t, err)

		authenticatorRefused(t, w.FinishAuthenticator(call, ""), connect.CodeInvalidArgument, refusal.AuthenticatorCodeInvalid)
		assert.Empty(t, w.lines)
	})

	t.Run("none was begun", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, _ := w.alice(ctx, t)

		authenticatorRefused(t, w.FinishAuthenticator(call, "123456"), connect.CodeNotFound, refusal.AuthenticatorNotBegun)
		assert.Empty(t, w.lines)
	})

	t.Run("a later one was begun", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		first, err := w.BeginAuthenticator(call)
		require.NoError(t, err)
		_, err = w.BeginAuthenticator(call)
		require.NoError(t, err)

		authenticatorRefused(t, w.FinishAuthenticator(call, w.code(t, first.Secret)),
			connect.CodeInvalidArgument, refusal.AuthenticatorCodeInvalid)
		assert.False(t, w.user(ctx, t, alice).TotpRequired)
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown := w.on(call, t)

		authenticatorRefused(t, w.FinishAuthenticator(call, w.code(t, shown.Secret)), connect.CodeNotFound, refusal.AuthenticatorNotBegun)
		assert.Equal(t, identity.WayAuthenticator, w.opens(ctx, t, alice, w.code(t, shown.Secret)), "it goes on working")
		assert.Len(t, w.told, 1)
	})

	t.Run("in place of another", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		old := w.on(call, t)
		next := w.on(call, t)

		assert.Empty(t, w.opens(ctx, t, alice, w.code(t, old.Secret)))
		for _, code := range old.RecoveryCodes {
			assert.Empty(t, w.opens(ctx, t, alice, code))
		}
		assert.Equal(t, identity.WayAuthenticator, w.opens(ctx, t, alice, w.code(t, next.Secret)))
		assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, next.RecoveryCodes[0]))
		assert.Len(t, w.kept(ctx, t, alice), 1+recoveryCodesEach)
	})

	t.Run("under a company it is that company's way", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice, acme := w.underAcme(ctx, t)
		w.on(call, t)
		assert.Equal(t, map[string]string{door.HeldAuthenticator: acme, door.HeldRecoveryCodes: acme}, w.marks(ctx, t, alice))

		own := authenticatorName(identity.KindEmail, "alice@example.com")
		own.IsMain = false
		w.name(ctx, t, alice, own)
		w.on(call, t)
		assert.Empty(t, w.marks(ctx, t, alice), "set up again from a way of the person's own it is theirs")
	})

	t.Run("a secret nobody can read is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown, err := w.BeginAuthenticator(call)
		require.NoError(t, err)
		w.d.SecretKey = authenticatorOtherKey

		authenticatorFault(t, w.FinishAuthenticator(call, w.code(t, shown.Secret)))
		assert.Empty(t, w.lines)
		assert.False(t, w.user(ctx, t, alice).TotpRequired)
	})
}

func TestSetRecoveryCodes(t *testing.T) {
	t.Parallel()
	w, ctx := newAuthenticatorWorld(t)
	_, alice := w.alice(ctx, t)
	set := func(codes ...string) error {
		return w.d.DB.InTx(ctx, func(ctx context.Context) error { return w.setRecoveryCodes(ctx, alice, codes) })
	}

	require.NoError(t, set("AAAAAAAAAA", "BBBBBBBBBB"))
	require.NoError(t, set("CCCCCCCCCC", "DDDDDDDDDD"))
	authenticatorHidden(t, Authenticating{Secret: "AAAAAAAAAA", RecoveryCodes: []string{"BBBBBBBBBB", "CCCCCCCCCC", "DDDDDDDDDD"}},
		w.kept(ctx, t, alice))
	assert.Empty(t, w.opens(ctx, t, alice, "AAAAAAAAAA"), "an old one is worth nothing")
	assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, "CCCCCCCCCC"))
	assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, " ddddd-ddddd "), "as somebody may type it")

	authenticatorFault(t, set("EEEEEEEEEE", ""))
	assert.Len(t, w.kept(ctx, t, alice), 2, "a set with an empty one leaves the set before")

	w.d.Pepper = authenticatorPepper[:totp.MinRecoveryPepperBytes-1]
	authenticatorFault(t, set("EEEEEEEEEE"))
	_, err := w.second(ctx, alice, "EEEEEEEEEE")
	authenticatorFault(t, err)
}

func TestStopAuthenticator(t *testing.T) {
	t.Parallel()

	t.Run("off, and the next sign-in asks for none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown := w.on(call, t)
		_, err := w.BeginAuthenticator(call) // Another that was begun goes as well.
		require.NoError(t, err)
		w.lines, w.told = nil, nil

		require.NoError(t, w.StopAuthenticator(call, authenticatorPassword))
		assert.Equal(t, []string{identity.WayPassword}, w.asked(ctx, t, alice))
		assert.False(t, w.user(ctx, t, alice).TotpRequired)
		assert.Empty(t, w.kept(ctx, t, alice))
		assert.Empty(t, w.opens(ctx, t, alice, w.code(t, shown.Secret)))
		assert.Empty(t, w.opens(ctx, t, alice, shown.RecoveryCodes[0]))
		assert.Equal(t, []identity.AuditEvent{{EventType: auditTotpOff, Target: alice, Success: true}}, w.lines)
		assert.Equal(t, []authenticatorTold{authenticatorTells(ctx, tellWayRemoved, alice, whatAuthenticator)}, w.told)
		require.Len(t, w.voided, 1, "a sign-in that was begun with it ends")
		assert.Equal(t, "alice@example.com", w.voided[0].Value)
	})

	t.Run("a company that wants two steps shuts", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		w.on(call, t)
		missing := func() identity.Missing {
			t.Helper()
			var v *store.Visiting
			require.NoError(t, w.d.DB.InTx(ctx, func(ctx context.Context) (err error) {
				v, err = w.visitor(ctx, alice)
				return err
			}))
			v.Project.Allowed = []string{identity.WayPassword, identity.WayAuthenticator}
			v.Membership = identity.TenantMembership{ID: "a place", TenantID: "acme", Role: identity.RoleMember, Status: identity.PlaceActive}
			v.Rule = identity.TenantRule{TenantID: "acme", Members: json.RawMessage(`{"two_steps":true}`)}
			v.Proofs = []identity.SessionProof{
				{Way: identity.WayPassword, ProvedAtMs: w.at}, {Way: identity.WayAuthenticator, ProvedAtMs: w.at},
			}
			return door.New().Company(v.Visitor)
		}

		assert.Empty(t, missing())
		require.NoError(t, w.StopAuthenticator(call, authenticatorPassword))
		assert.Equal(t, identity.Missing{{{Way: identity.WayAuthenticator, Add: true}}}, missing())
	})

	t.Run("a wrong password, and none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown := w.on(call, t)

		authenticatorRefused(t, w.StopAuthenticator(call, "not the password"), connect.CodePermissionDenied, refusal.PasswordWrong)
		authenticatorRefused(t, w.StopAuthenticator(call, ""), connect.CodeInvalidArgument, refusal.PasswordMissing)
		assert.Equal(t, identity.WayAuthenticator, w.opens(ctx, t, alice, w.code(t, shown.Secret)))
		assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, shown.RecoveryCodes[0]))
	})

	t.Run("an account without a password", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.passkeyOnly(ctx, t)
		w.on(call, t)

		require.NoError(t, w.StopAuthenticator(call, ""))
		assert.Equal(t, []string{identity.WayPasskey}, w.asked(ctx, t, alice))
		assert.Empty(t, w.voided, "it has no name a sign-in could have been begun with")
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		w.on(call, t)
		require.NoError(t, w.StopAuthenticator(call, authenticatorPassword))
		require.NoError(t, w.StopAuthenticator(call, authenticatorPassword))

		assert.Equal(t, []string{identity.WayPassword}, w.asked(ctx, t, alice))
		assert.Len(t, w.told, 2, "on, and off once")
		assert.Len(t, w.lines, 2)
	})

	t.Run("one that was only begun", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		_, err := w.BeginAuthenticator(call)
		require.NoError(t, err)

		require.NoError(t, w.StopAuthenticator(call, authenticatorPassword))
		assert.Empty(t, w.kept(ctx, t, alice))
		assert.Empty(t, w.told, "the account had none")
		assert.Empty(t, w.lines)
	})

	t.Run("a company's leaves no mark", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice, _ := w.underAcme(ctx, t)
		w.on(call, t)
		require.NotEmpty(t, w.marks(ctx, t, alice))

		require.NoError(t, w.StopAuthenticator(call, ""))
		assert.Empty(t, w.marks(ctx, t, alice))
	})
}

func TestNewRecoveryCodes(t *testing.T) {
	t.Parallel()

	t.Run("ten, and an old one is refused", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown := w.on(call, t)
		require.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, shown.RecoveryCodes[0]))
		w.told = nil

		codes, err := w.NewRecoveryCodes(call, authenticatorPassword)
		require.NoError(t, err)
		require.Len(t, codes, 10)
		assert.Empty(t, w.opens(ctx, t, alice, shown.RecoveryCodes[1]))
		for _, code := range codes {
			assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, code))
		}
		assert.Equal(t, identity.WayAuthenticator, w.opens(ctx, t, alice, w.code(t, shown.Secret)), "the authenticator is as it was")
		assert.Equal(t, []authenticatorTold{authenticatorTells(ctx, tellWayAdded, alice, whatRecoveryCodes)}, w.told)
		assert.Equal(t, alice, w.logs.FilterMessage("recovery_codes_made").All()[0].ContextMap()["user_id"])
		made := Authenticating{Secret: shown.Secret, RecoveryCodes: codes}
		authenticatorHidden(t, made, w.kept(ctx, t, alice))
		authenticatorHidden(t, made, w.logged())
	})

	t.Run("no authenticator, and one that was only begun", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		_, err := w.NewRecoveryCodes(call, authenticatorPassword)
		authenticatorRefused(t, err, connect.CodeNotFound, refusal.AuthenticatorNotOn)

		_, err = w.BeginAuthenticator(call)
		require.NoError(t, err)
		_, err = w.NewRecoveryCodes(call, authenticatorPassword)
		authenticatorRefused(t, err, connect.CodeNotFound, refusal.AuthenticatorNotOn)
		assert.Equal(t, []string{identity.WayPassword}, w.asked(ctx, t, alice))
		assert.Empty(t, w.told)
	})

	t.Run("a wrong password", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown := w.on(call, t)

		_, err := w.NewRecoveryCodes(call, "not the password")
		authenticatorRefused(t, err, connect.CodePermissionDenied, refusal.PasswordWrong)
		assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, shown.RecoveryCodes[0]))
	})

	t.Run("two at once leave one set", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		w.on(call, t)
		sets := make(chan []string, 2)
		made := authenticatorAtOnce(t, 2, func() (bool, error) {
			codes, err := w.NewRecoveryCodes(call, authenticatorPassword)
			sets <- codes
			return err == nil, err
		})
		require.Equal(t, 2, made)

		var good []int
		for range 2 {
			count := 0
			for _, code := range <-sets {
				if w.opens(ctx, t, alice, code) != "" {
					count++
				}
			}
			good = append(good, count)
		}
		assert.ElementsMatch(t, []int{0, 10}, good)
	})

	t.Run("under a company, and then from a way of the person's own", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice, acme := w.underAcme(ctx, t)
		w.on(call, t)
		_, err := w.NewRecoveryCodes(call, "")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{door.HeldAuthenticator: acme, door.HeldRecoveryCodes: acme}, w.marks(ctx, t, alice))

		own := authenticatorName(identity.KindEmail, "alice@example.com")
		own.IsMain = false
		w.name(ctx, t, alice, own)
		_, err = w.NewRecoveryCodes(call, "")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{door.HeldAuthenticator: acme}, w.marks(ctx, t, alice))
	})
}

func TestConfirm(t *testing.T) {
	t.Parallel()
	w, ctx := newAuthenticatorWorld(t)

	withPassword, alice := w.alice(ctx, t)
	require.NoError(t, w.confirm(withPassword, authenticatorPassword))
	authenticatorRefused(t, w.confirm(withPassword, ""), connect.CodeInvalidArgument, refusal.PasswordMissing)
	assert.Zero(t, w.user(ctx, t, alice).FailedLoginCount, "none is no guess")
	authenticatorRefused(t, w.confirm(withPassword, "not the password"), connect.CodePermissionDenied, refusal.PasswordWrong)
	assert.EqualValues(t, 1, w.user(ctx, t, alice).FailedLoginCount)

	withPasskey, _ := w.passkeyOnly(ctx, t)
	require.NoError(t, w.confirm(withPasskey, ""))
	require.NoError(t, w.confirm(withPasskey, "typed all the same"))
}

func TestSecondStep(t *testing.T) {
	t.Parallel()

	t.Run("each code once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown := w.on(call, t)
		code := w.code(t, shown.Secret)

		assert.Equal(t, identity.WayAuthenticator, w.opens(ctx, t, alice, code))
		assert.Empty(t, w.opens(ctx, t, alice, code))
		assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, shown.RecoveryCodes[3]))
		assert.Empty(t, w.opens(ctx, t, alice, shown.RecoveryCodes[3]))
	})

	t.Run("a wrong one uses nothing up", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown := w.on(call, t)

		for _, wrong := range []string{"", " - ", w.wrongCode(t, shown.Secret), "AAAAAAAAAA"} {
			assert.Empty(t, w.opens(ctx, t, alice, wrong))
		}
		assert.Equal(t, identity.WayAuthenticator, w.opens(ctx, t, alice, w.code(t, shown.Secret)))
	})

	t.Run("an account without one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown, err := w.BeginAuthenticator(call)
		require.NoError(t, err)

		assert.Empty(t, w.opens(ctx, t, alice, w.code(t, shown.Secret)), "it was only begun")
		assert.Empty(t, w.opens(ctx, t, alice, shown.RecoveryCodes[0]))
	})

	t.Run("undone with the transaction it was part of", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown := w.on(call, t)

		for way, code := range map[string]string{
			identity.WayAuthenticator: w.code(t, shown.Secret),
			identity.WayRecoveryCode:  shown.RecoveryCodes[0],
		} {
			err := w.d.DB.InTx(ctx, func(ctx context.Context) error {
				used, err := w.secondStep(ctx, alice, code)
				assert.NoError(t, err)
				assert.Equal(t, way, used)
				return errAuthenticatorUndone
			})
			require.ErrorIs(t, err, errAuthenticatorUndone)
			assert.Equal(t, way, w.opens(ctx, t, alice, code), "it is good again")
		}
		assert.Equal(t, 1, w.logs.FilterMessage("recovery_code_used").Len(), "the one that was undone was not used")
	})

	t.Run("a secret nobody can read is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		call, alice := w.alice(ctx, t)
		shown := w.on(call, t)
		w.d.SecretKey = authenticatorOtherKey

		_, err := w.second(ctx, alice, w.code(t, shown.Secret))
		authenticatorFault(t, err)
		authenticatorHidden(t, shown, []string{err.Error()})
	})
}

func TestAuthenticator(t *testing.T) {
	t.Parallel()
	w, ctx := newAuthenticatorWorld(t)
	call, alice := w.alice(ctx, t)

	none, err := w.Authenticator(ctx, alice)
	require.NoError(t, err)
	assert.Nil(t, none)

	shown, err := w.BeginAuthenticator(call)
	require.NoError(t, err)
	begun, err := w.Authenticator(ctx, alice)
	require.NoError(t, err)
	assert.Nil(t, begun, "one that was only begun is none")

	require.NoError(t, w.FinishAuthenticator(call, w.code(t, shown.Secret)))
	finished, err := w.Authenticator(ctx, alice)
	require.NoError(t, err)
	require.NotNil(t, finished)
	assert.NotEmpty(t, finished.NodeID)
	assert.NotEmpty(t, finished.SecretEncrypted)
	assert.Equal(t, alice, finished.UserID)
	assert.True(t, finished.Verified)
	assert.Equal(t, authenticatorStart, finished.CreatedAt)
	assert.Equal(t, authenticatorStart-10_000, finished.LastUsedAt, "the start of the half minute of its first code")
}

func TestAuthenticatorUsed(t *testing.T) {
	t.Parallel()
	w, ctx := newAuthenticatorWorld(t)
	call, alice := w.alice(ctx, t)
	w.on(call, t)
	works, err := w.Authenticator(ctx, alice)
	require.NoError(t, err)
	require.NotNil(t, works)
	first := works.LastUsedAt + authenticatorHalfMinute

	for _, step := range []struct {
		name    string
		startMs int64
		want    bool
	}{
		{"the first", first, true},
		{"the same half minute", first, false},
		{"an earlier one", first - authenticatorHalfMinute, false},
		{"a later one", first + authenticatorHalfMinute, true},
	} {
		got, err := w.AuthenticatorUsed(ctx, alice, works.NodeID, step.startMs)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.want, got, step.name)
	}

	assert.Equal(t, 1, authenticatorAtOnce(t, 2, func() (bool, error) {
		return w.AuthenticatorUsed(ctx, alice, works.NodeID, first+2*authenticatorHalfMinute)
	}))

	w.on(call, t)
	replaced, err := w.AuthenticatorUsed(ctx, alice, works.NodeID, first+10*authenticatorHalfMinute)
	require.NoError(t, err)
	assert.False(t, replaced, "another took its place")
}

func TestSpendRecoveryCode(t *testing.T) {
	t.Parallel()
	w, ctx := newAuthenticatorWorld(t)
	call, alice := w.alice(ctx, t)
	shown := w.on(call, t)
	bobs := w.person(ctx, t, authenticatorPassword, authenticatorName(identity.KindEmail, "bob@example.com"))
	bob := identity.CallerOf(bobs).UserID
	w.on(bobs, t)
	digest := func(code string) string { return totp.HashRecoveryCode(code, []byte(authenticatorPepper)) }

	for _, step := range []struct {
		name, userID, code string
		want               bool
	}{
		{"another account's", bob, shown.RecoveryCodes[0], false},
		{"unused", alice, shown.RecoveryCodes[0], true},
		{"used", alice, shown.RecoveryCodes[0], false},
	} {
		got, err := w.SpendRecoveryCode(ctx, step.userID, digest(step.code))
		require.NoError(t, err, step.name)
		assert.Equal(t, step.want, got, step.name)
	}
	used := w.logs.FilterMessage("recovery_code_used").All()
	require.Len(t, used, 1)
	assert.Equal(t, map[string]any{"user_id": alice, "left": int64(9)}, used[0].ContextMap())

	assert.Equal(t, 1, authenticatorAtOnce(t, 2, func() (bool, error) {
		return w.SpendRecoveryCode(ctx, alice, digest(shown.RecoveryCodes[1]))
	}))
}
