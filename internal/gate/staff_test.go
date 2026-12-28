package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/crypto/bcrypt"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/passwords"
)

const (
	staffNow      = int64(5_000_000)
	staffPassword = "Correct-horse-7-battery"
)

// staffProjects serves every project by its id.
type staffProjects struct{ identity.Projects }

func (staffProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == "" {
		return nil, errors.New("there is no such project")
	}
	return identity.WithProject(ctx, identity.Project{ID: projectID}), nil
}

// staffEvents keeps the audit lines that were written, each with the project whose list it is in and who did it.
type staffEvents struct {
	identity.Events
	mu    sync.Mutex
	lines []identity.AuditEvent
	err   error
}

func (e *staffEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.err != nil {
		return e.err
	}
	for _, line := range lines {
		line.ProjectID, line.Actor = identity.ProjectOf(ctx).ID, identity.CallerOf(ctx).By()
		e.lines = append(e.lines, line)
	}
	return nil
}

func (e *staffEvents) written() []identity.AuditEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]identity.AuditEvent{}, e.lines...)
}

// staffAccounts makes accounts as an admin's are made: active, with an address nobody proved.
type staffAccounts struct {
	identity.Accounts
	db *store.DB
}

func (a staffAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	held, err := store.NewIdentifiers(a.db).Holders(ctx, []identity.Name{n}, false)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	return &held[0], nil
}

func (a staffAccounts) Make(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	if !n.ByAdmin {
		return nil, identity.Refuse(connect.CodePermissionDenied, refusal.SignUpByInvitationOnly, "nobody signs up here")
	}
	at := time.UnixMilli(staffNow)
	user := identity.User{
		ID: identity.NewID(), Role: "member", Status: identity.StatusActive, Kind: identity.UserKindHuman, CreatedAt: at, UpdatedAt: at,
	}
	if err := store.NewUsers(a.db).Insert(ctx, user); err != nil {
		return nil, err
	}
	for i, name := range n.Names {
		added, err := store.NewIdentifiers(a.db).Insert(ctx, identity.Identifier{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: user.ID, Kind: name.Kind, Value: name.Value,
			Source: name.Source, Address: name.Address, Domain: name.Domain, Use: identity.ForSignIn, IsMain: i == 0,
			State: identity.IdentifierActive, AddedAtMs: staffNow,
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

// staffPasswords holds a password to the rule everybody has, and hashes it for real but fast.
type staffPasswords struct{ db *store.DB }

func (staffPasswords) Fit(_ context.Context, password string, _ identity.Name) error {
	if issues := passwords.ValidateStrengthWithPolicy(password, passwords.StrengthPolicy{}); len(issues) > 0 {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordTooWeak, issues[0])
	}
	return nil
}

func (staffPasswords) Hash(ctx context.Context, password string) (string, error) {
	if store.Inside(ctx) {
		return "", errors.New("a password is hashed outside a transaction")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	return string(hash), err
}

func (p staffPasswords) Keep(ctx context.Context, userID, hash string) error {
	tag, err := p.db.Exec(ctx, `UPDATE users SET password_hash = $3 WHERE project_id = $1 AND id = $2 AND password_hash = ''`,
		identity.ProjectOf(ctx).ID, userID, hash)
	if err == nil && tag.RowsAffected() != 1 {
		return errors.New("there is no account without a password")
	}
	return err
}

// staffWorld is the gate of a server whose staff project is the one of ctx.
type staffWorld struct {
	*Service
	db     *store.DB
	events *staffEvents
	logs   *observer.ObservedLogs
}

func newStaffWorld(ctx context.Context, t *testing.T, db *store.DB) staffWorld {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	w := staffWorld{db: db, events: &staffEvents{}, logs: logs}
	w.Service = New(Deps{
		DB: db, PlatformAdmins: store.NewPlatformAdmins(db), Passwords: staffPasswords{db}, Accounts: staffAccounts{db: db},
		Projects: staffProjects{}, Events: w.events, Host: Host{StaffProjectID: identity.ProjectOf(ctx).ID}, Log: zap.New(core),
	})
	w.now = func() int64 { return staffNow }
	return w
}

// staffAsks is the context of a call by the server's own secret, or by an account, that came in by another project.
func staffAsks(ctx context.Context, userID string) context.Context {
	caller := identity.Caller{UserID: userID, Operator: true}
	if userID == "" {
		caller.Credential = "server"
	}
	return identity.WithCaller(identity.WithProject(ctx, identity.Project{ID: "another-project"}), caller)
}

// staffAccount adds an account of the project of ctx that suits the role, with its address proved.
func (w staffWorld) staffAccount(ctx context.Context, t *testing.T, address string) string {
	t.Helper()
	name, err := mailName(address)
	require.NoError(t, err)
	user, err := staffAccounts{db: w.db}.Make(ctx, identity.NewAccount{Names: []identity.Name{name}, ByAdmin: true})
	require.NoError(t, err)
	w.exec(ctx, t, `UPDATE identifiers SET proved_at_ms = 1 WHERE project_id = $1 AND user_id = $2`, user.ID)
	return user.ID
}

// exec writes what a test needs in the project of ctx, which is $1.
func (w staffWorld) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := w.db.Exec(ctx, sql, append([]any{identity.ProjectOf(ctx).ID}, args...)...)
	require.NoError(t, err)
}

// grant gives the role to accounts as the table keeps it, one millisecond after another.
func (w staffWorld) grant(ctx context.Context, t *testing.T, userIDs ...string) {
	t.Helper()
	for i, id := range userIDs {
		_, err := w.admins.Grant(ctx, id, "", int64(i+1))
		require.NoError(t, err)
	}
}

// adminIDs is who has the role, the first given first.
func (w staffWorld) adminIDs(ctx context.Context, t *testing.T) []string {
	t.Helper()
	list, err := w.PlatformAdmins(staffAsks(ctx, ""))
	require.NoError(t, err)
	ids := make([]string, len(list))
	for i, admin := range list {
		ids[i] = admin.UserID
	}
	return ids
}

// count is how many rows of a table the project of ctx has.
func (w staffWorld) count(ctx context.Context, t *testing.T, table string) int {
	t.Helper()
	var n int
	require.NoError(t, w.db.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE project_id = $1`, identity.ProjectOf(ctx).ID).Scan(&n))
	return n
}

// signsIn says whether a password opens an account of the project of ctx.
func (w staffWorld) signsIn(ctx context.Context, t *testing.T, userID, password string) bool {
	t.Helper()
	var hash string
	require.NoError(t, w.db.QueryRow(ctx, `SELECT password_hash FROM users WHERE project_id = $1 AND id = $2 AND status = 'active'`,
		identity.ProjectOf(ctx).ID, userID).Scan(&hash))
	return passwords.Verify(password, hash)
}

// staffMachine is a non-human identity with a key, made as whoever serves the call makes one.
func (w staffWorld) staffMachine(publicKey string) FirstMachine {
	return FirstMachine{PublicKey: []byte(publicKey), Make: func(ctx context.Context, ownerUserID string) (identityID, keyID string, err error) {
		identityID, keyID = identity.NewID(), identity.NewID()
		projectID := identity.ProjectOf(ctx).ID
		_, err = w.db.Exec(ctx, `
			INSERT INTO users (id, project_id, name, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
			VALUES ($2, $1, 'setup', 'non_human', $3, 1, 1)`, projectID, identityID, ownerUserID)
		if err != nil {
			return "", "", err
		}
		_, err = w.db.Exec(ctx, `INSERT INTO non_human_identity_states (project_id, identity_id) VALUES ($1, $2)`, projectID, identityID)
		if err != nil {
			return "", "", err
		}
		_, err = w.db.Exec(ctx, `
			INSERT INTO non_human_identity_keys (project_id, id, identity_id, name, algorithm, public_key, created_by, first_added_by,
				first_added_at_ms, created_at_ms, expires_at_ms)
			VALUES ($1, $2, $3, 'setup', 'eddsa', $4, $5, $5, 1, 1, 9000000000000)`,
			projectID, keyID, identityID, []byte(publicKey), ownerUserID)
		return identityID, keyID, err
	}}
}

// addMachine adds a non-human identity of a person beside what a call makes.
func (w staffWorld) addMachine(ctx context.Context, t *testing.T, publicKey, ownerUserID string) string {
	t.Helper()
	var id string
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) (err error) {
		id, _, err = w.staffMachine(publicKey).Make(ctx, ownerUserID)
		return err
	}))
	return id
}

// staffRefused checks that err is a refusal with a code and a reason.
func staffRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
}

// staffLine is the line of the audit list for the first platform admin.
func staffLine(ctx context.Context, target string) identity.AuditEvent {
	return identity.AuditEvent{
		ProjectID: identity.ProjectOf(ctx).ID, Actor: "credential:server", EventType: "platform_admin_granted", Target: target,
		Success: true, Details: json.RawMessage(`{"first":"true"}`),
	}
}

// staffRefusedLine is the line of the audit list for a call by the server's secret that made nobody.
func staffRefusedLine(ctx context.Context, why refusal.Reason) identity.AuditEvent {
	return identity.AuditEvent{
		ProjectID: identity.ProjectOf(ctx).ID, Actor: "credential:server", EventType: "call_refused", Target: "CreateFirstPlatformAdmin",
		Details: fmt.Appendf(nil, `{"reason":%q}`, why),
	}
}

func TestServiceMakeFirstAdmin(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	world := func(t *testing.T) (staffWorld, context.Context) {
		t.Helper()
		ctx := storetest.Project(t, db)
		return newStaffWorld(ctx, t, db), ctx
	}

	t.Run("with a password of theirs", func(t *testing.T) {
		w, ctx := world(t)
		first, err := w.MakeFirstAdmin(staffAsks(ctx, ""), " Alice+setup@Acme.example ", staffPassword)
		require.NoError(t, err)
		assert.Equal(t, FirstAdmin{UserID: first.UserID, Email: "alice+setup@acme.example"}, first, "a password they chose is not said back")
		assert.True(t, w.signsIn(ctx, t, first.UserID, staffPassword))

		user, err := store.NewUsers(db).Get(ctx, first.UserID)
		require.NoError(t, err)
		require.NotNil(t, user)
		assert.Equal(t, identity.RoleAdmin, user.Role)
		held, err := store.NewIdentifiers(db).Of(ctx, first.UserID)
		require.NoError(t, err)
		require.Len(t, held, 1)
		assert.Equal(t, "alice@acme.example", held[0].Value)
		assert.Equal(t, staffNow, held[0].ProvedAtMs)

		list, err := w.PlatformAdmins(staffAsks(ctx, ""))
		require.NoError(t, err)
		assert.Equal(t, []PlatformAdmin{{UserID: first.UserID, Email: "alice+setup@acme.example", GrantedAtMs: staffNow}}, list)
		assert.Equal(t, []identity.AuditEvent{staffLine(ctx, first.UserID)}, w.events.written())
	})

	t.Run("with a password made here", func(t *testing.T) {
		w, ctx := world(t)
		first, err := w.MakeFirstAdmin(staffAsks(ctx, ""), "alice@acme.example", "")
		require.NoError(t, err)
		assert.NotEmpty(t, first.Password)
		assert.True(t, w.signsIn(ctx, t, first.UserID, first.Password))
	})

	t.Run("refused", func(t *testing.T) {
		for name, test := range map[string]struct {
			email, password string
			code            connect.Code
			reason          refusal.Reason
		}{
			"a weak password": {"alice@acme.example", "alice", connect.CodeInvalidArgument, refusal.PasswordTooWeak},
			"not an address":  {"alice", staffPassword, connect.CodeInvalidArgument, refusal.FirstAdminInvalid},
			"no address":      {"", staffPassword, connect.CodeInvalidArgument, refusal.FirstAdminInvalid},
		} {
			t.Run(name, func(t *testing.T) {
				w, ctx := world(t)
				first, err := w.MakeFirstAdmin(staffAsks(ctx, ""), test.email, test.password)
				staffRefused(t, err, test.code, test.reason)
				assert.Zero(t, first)
				assert.Zero(t, w.count(ctx, t, "users"), "no account was made")
				assert.Empty(t, w.adminIDs(ctx, t))
				assert.Empty(t, w.events.written())
			})
		}
	})

	t.Run("an address taken", func(t *testing.T) {
		w, ctx := world(t)
		w.staffAccount(ctx, t, "bob@acme.example")
		first, err := w.MakeFirstAdmin(staffAsks(ctx, ""), "bob+new@acme.example", staffPassword)
		staffRefused(t, err, connect.CodeAlreadyExists, refusal.FirstAdminHeld)
		assert.Zero(t, first)
		assert.Equal(t, 1, w.count(ctx, t, "users"), "no account was made")
		assert.Empty(t, w.adminIDs(ctx, t))
		assert.Equal(t, []identity.AuditEvent{staffRefusedLine(ctx, refusal.FirstAdminHeld)}, w.events.written())
	})

	t.Run("there is one already", func(t *testing.T) {
		w, ctx := world(t)
		first, err := w.MakeFirstAdmin(staffAsks(ctx, ""), "alice@acme.example", staffPassword)
		require.NoError(t, err)
		again, err := w.MakeFirstAdmin(staffAsks(ctx, ""), "bob@acme.example", "")
		staffRefused(t, err, connect.CodeFailedPrecondition, refusal.FirstAdminExists)
		assert.Zero(t, again, "no password is shown of an account that was not made")
		_, err = w.MakeFirstAdmin(staffAsks(ctx, ""), "alice@acme.example", staffPassword)
		staffRefused(t, err, connect.CodeAlreadyExists, refusal.FirstAdminHeld)
		assert.Equal(t, 1, w.count(ctx, t, "users"))
		assert.Equal(t, []string{first.UserID}, w.adminIDs(ctx, t))
		assert.Equal(t, []identity.AuditEvent{
			staffLine(ctx, first.UserID), staffRefusedLine(ctx, refusal.FirstAdminExists), staffRefusedLine(ctx, refusal.FirstAdminHeld),
		}, w.events.written(), "whoever has the server's secret and uses it for nothing is written down")
	})

	t.Run("what cannot be written down leaves nothing", func(t *testing.T) {
		w, ctx := world(t)
		w.events.err = errors.New("the audit list takes nothing")
		_, err := w.MakeFirstAdmin(staffAsks(ctx, ""), "alice@acme.example", staffPassword)
		require.ErrorIs(t, err, w.events.err)
		assert.Zero(t, w.count(ctx, t, "users"))
		assert.Empty(t, w.adminIDs(ctx, t))
	})

	t.Run("no staff project", func(t *testing.T) {
		w, ctx := world(t)
		w.host.StaffProjectID = ""
		_, err := w.MakeFirstAdmin(staffAsks(ctx, ""), "alice@acme.example", staffPassword)
		require.Error(t, err)
	})

	for name, addresses := range map[string][2]string{
		"two at once make one":                  {"alice@acme.example", "bob@acme.example"},
		"two at once with one address make one": {"alice@acme.example", "alice@acme.example"},
	} {
		t.Run(name, func(t *testing.T) {
			w, ctx := world(t)
			var (
				both  sync.WaitGroup
				start = make(chan struct{})
				made  [2]FirstAdmin
				errs  [2]error
			)
			for i, address := range addresses {
				both.Go(func() {
					<-start
					made[i], errs[i] = w.MakeFirstAdmin(staffAsks(ctx, ""), address, staffPassword)
				})
			}
			close(start)
			both.Wait()
			won := 0
			if errs[0] != nil {
				won = 1
			}
			require.NoError(t, errs[won])
			var refused *identity.Refusal
			require.ErrorAs(t, errs[1-won], &refused)
			assert.Equal(t, 1, w.count(ctx, t, "users"), "one account")
			assert.Equal(t, []string{made[won].UserID}, w.adminIDs(ctx, t))
			assert.ElementsMatch(t, []identity.AuditEvent{
				staffLine(ctx, made[won].UserID), staffRefusedLine(ctx, refused.Reason),
			}, w.events.written())
		})
	}
}

func TestServiceMakeFirstAdminAndMachine(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	world := func(t *testing.T) (staffWorld, context.Context) {
		t.Helper()
		ctx := storetest.Project(t, db)
		return newStaffWorld(ctx, t, db), ctx
	}

	t.Run("both have the role", func(t *testing.T) {
		w, ctx := world(t)
		first, err := w.MakeFirstAdminAndMachine(staffAsks(ctx, ""), "alice@acme.example", "", w.staffMachine("key one"))
		require.NoError(t, err)
		assert.True(t, w.signsIn(ctx, t, first.UserID, first.Password))
		assert.NotEmpty(t, first.KeyID)
		assert.ElementsMatch(t, []string{first.UserID, first.MachineID}, w.adminIDs(ctx, t))
		assert.Equal(t, []identity.AuditEvent{staffLine(ctx, first.UserID), staffLine(ctx, first.MachineID)}, w.events.written())
	})

	t.Run("sent again answers the same and changes nothing", func(t *testing.T) {
		w, ctx := world(t)
		first, err := w.MakeFirstAdminAndMachine(staffAsks(ctx, ""), "alice@acme.example", "", w.staffMachine("key one"))
		require.NoError(t, err)
		again, err := w.MakeFirstAdminAndMachine(staffAsks(ctx, ""), "alice@acme.example", "", w.staffMachine("key one"))
		require.NoError(t, err)
		assert.Equal(t, FirstAdmin{UserID: first.UserID, Email: first.Email, MachineID: first.MachineID, KeyID: first.KeyID}, again)
		assert.True(t, w.signsIn(ctx, t, first.UserID, first.Password), "the password of the first time is the one that opens it")
		assert.Equal(t, 2, w.count(ctx, t, "users"))
		assert.Len(t, w.events.written(), 2)
	})

	t.Run("another call is refused", func(t *testing.T) {
		for name, test := range map[string]struct {
			before  func(ctx context.Context, t *testing.T, w staffWorld, first FirstAdmin)
			email   string
			machine string
			code    connect.Code
			reason  refusal.Reason
		}{
			"another key":     {nil, "alice@acme.example", "key two", connect.CodeAlreadyExists, refusal.FirstAdminHeld},
			"another address": {nil, "carol@acme.example", "key one", connect.CodeFailedPrecondition, refusal.FirstAdminExists},
			"the key of another person's": {
				before: func(ctx context.Context, t *testing.T, w staffWorld, _ FirstAdmin) {
					t.Helper()
					w.grant(ctx, t, w.addMachine(ctx, t, "key of bob", w.staffAccount(ctx, t, "bob@acme.example")))
				},
				email: "alice@acme.example", machine: "key of bob", code: connect.CodeAlreadyExists, reason: refusal.FirstAdminHeld,
			},
			"the role was taken from the identity": {
				before: func(ctx context.Context, t *testing.T, w staffWorld, first FirstAdmin) {
					t.Helper()
					had, err := w.RevokePlatformAdmin(staffAsks(ctx, first.UserID), first.MachineID)
					require.NoError(t, err)
					require.True(t, had)
				},
				email: "alice@acme.example", machine: "key one", code: connect.CodeAlreadyExists, reason: refusal.FirstAdminHeld,
			},
		} {
			t.Run(name, func(t *testing.T) {
				w, ctx := world(t)
				first, err := w.MakeFirstAdminAndMachine(staffAsks(ctx, ""), "alice@acme.example", staffPassword, w.staffMachine("key one"))
				require.NoError(t, err)
				if test.before != nil {
					test.before(ctx, t, w, first)
				}
				users, admins := w.count(ctx, t, "users"), w.adminIDs(ctx, t)
				_, err = w.MakeFirstAdminAndMachine(staffAsks(ctx, ""), test.email, staffPassword, w.staffMachine(test.machine))
				staffRefused(t, err, test.code, test.reason)
				assert.Equal(t, users, w.count(ctx, t, "users"))
				assert.Equal(t, admins, w.adminIDs(ctx, t))
			})
		}
	})

	t.Run("an identity that cannot be made leaves no person", func(t *testing.T) {
		w, ctx := world(t)
		notMade := errors.New("the key is no key")
		machine := FirstMachine{PublicKey: []byte("key"), Make: func(context.Context, string) (string, string, error) { return "", "", notMade }}
		first, err := w.MakeFirstAdminAndMachine(staffAsks(ctx, ""), "alice@acme.example", "", machine)
		require.ErrorIs(t, err, notMade)
		assert.Zero(t, first)
		assert.Zero(t, w.count(ctx, t, "users"))
		assert.Empty(t, w.adminIDs(ctx, t))
	})
}

func TestServiceGrantPlatformAdmin(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := newStaffWorld(ctx, t, db)
	alice := w.staffAccount(ctx, t, "alice@acme.example")
	w.grant(ctx, t, alice)
	person := func(t *testing.T, address, change string) string {
		t.Helper()
		id := w.staffAccount(ctx, t, address)
		if change != "" {
			w.exec(ctx, t, change, id)
		}
		return id
	}

	t.Run("new, and given again", func(t *testing.T) {
		bob := person(t, "bob@acme.example", "")
		added, err := w.GrantPlatformAdmin(staffAsks(ctx, alice), bob)
		require.NoError(t, err)
		assert.True(t, added)
		line := identity.AuditEvent{
			ProjectID: identity.ProjectOf(ctx).ID, Actor: alice, EventType: "platform_admin_granted", Target: bob, Success: true,
		}
		assert.Equal(t, []identity.AuditEvent{line}, w.events.written())

		added, err = w.GrantPlatformAdmin(staffAsks(ctx, bob), bob)
		require.NoError(t, err)
		assert.False(t, added)
		assert.Len(t, w.events.written(), 1, "nothing changed, so there is no line")
		list, err := w.PlatformAdmins(staffAsks(ctx, alice))
		require.NoError(t, err)
		assert.Contains(t, list, PlatformAdmin{UserID: bob, Email: "bob@acme.example", GrantedBy: alice, GrantedAtMs: staffNow})
	})

	t.Run("a non-human identity of the staff project", func(t *testing.T) {
		machine := w.addMachine(ctx, t, "key", alice)
		added, err := w.GrantPlatformAdmin(staffAsks(ctx, alice), machine)
		require.NoError(t, err)
		assert.True(t, added)
	})

	elsewhere := storetest.Project(t, db)
	theirs := w.staffAccount(elsewhere, t, "carol@acme.example")
	stray := w.addMachine(ctx, t, "key of gina", person(t, "gina@acme.example", ""))
	off := person(t, "dave@acme.example", `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`)
	unproved := person(t, "erin@acme.example", `UPDATE identifiers SET proved_at_ms = 0 WHERE project_id = $1 AND user_id = $2`)
	for name, test := range map[string]struct {
		userID string
		code   connect.Code
		reason refusal.Reason
	}{
		"nobody":                                   {"nobody", connect.CodeNotFound, refusal.PlatformAdminUnknown},
		"an account of another project":            {theirs, connect.CodeNotFound, refusal.PlatformAdminUnknown},
		"one switched off":                         {off, connect.CodeInvalidArgument, refusal.PlatformAdminUnsuited},
		"one with no proved address":               {unproved, connect.CodeInvalidArgument, refusal.PlatformAdminUnsuited},
		"an identity of somebody without the role": {stray, connect.CodeInvalidArgument, refusal.PlatformAdminUnsuited},
	} {
		t.Run(name, func(t *testing.T) {
			admins, lines := w.adminIDs(ctx, t), w.events.written()
			added, err := w.GrantPlatformAdmin(staffAsks(ctx, alice), test.userID)
			staffRefused(t, err, test.code, test.reason)
			assert.False(t, added)
			assert.Equal(t, admins, w.adminIDs(ctx, t))
			assert.Equal(t, lines, w.events.written())
		})
	}

	t.Run("what cannot be written down is not given", func(t *testing.T) {
		broken := newStaffWorld(ctx, t, db)
		broken.events.err = errors.New("the audit list takes nothing")
		frank := person(t, "frank@acme.example", "")
		added, err := broken.GrantPlatformAdmin(staffAsks(ctx, alice), frank)
		require.ErrorIs(t, err, broken.events.err)
		assert.False(t, added)
		assert.NotContains(t, w.adminIDs(ctx, t), frank)
	})
}

func TestServiceRevokePlatformAdmin(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	world := func(t *testing.T) (w staffWorld, ctx context.Context, alice, bob string) {
		t.Helper()
		ctx = storetest.Project(t, db)
		w = newStaffWorld(ctx, t, db)
		return w, ctx, w.staffAccount(ctx, t, "alice@acme.example"), w.staffAccount(ctx, t, "bob@acme.example")
	}

	t.Run("one of two", func(t *testing.T) {
		w, ctx, alice, bob := world(t)
		w.grant(ctx, t, alice, bob)
		had, err := w.RevokePlatformAdmin(staffAsks(ctx, alice), bob)
		require.NoError(t, err)
		assert.True(t, had)
		assert.Equal(t, []string{alice}, w.adminIDs(ctx, t))
		assert.Equal(t, []identity.AuditEvent{{
			ProjectID: identity.ProjectOf(ctx).ID, Actor: alice, EventType: "platform_admin_revoked", Target: bob, Success: true,
		}}, w.events.written())
	})
	t.Run("the last person, while a non-human identity has it too", func(t *testing.T) {
		w, ctx, alice, _ := world(t)
		machine := w.addMachine(ctx, t, "key", alice)
		w.grant(ctx, t, alice, machine)
		had, err := w.RevokePlatformAdmin(staffAsks(ctx, machine), alice)
		staffRefused(t, err, connect.CodeFailedPrecondition, refusal.PlatformAdminLast)
		assert.False(t, had)
		assert.Equal(t, []string{alice, machine}, w.adminIDs(ctx, t))
		assert.Empty(t, w.events.written())
	})
	t.Run("one who does not have it", func(t *testing.T) {
		w, ctx, alice, bob := world(t)
		w.grant(ctx, t, alice)
		for _, id := range []string{bob, "nobody"} {
			had, err := w.RevokePlatformAdmin(staffAsks(ctx, alice), id)
			require.NoError(t, err)
			assert.False(t, had)
		}
		assert.Empty(t, w.events.written())
	})
	t.Run("what cannot be written down is not taken", func(t *testing.T) {
		w, ctx, alice, bob := world(t)
		w.grant(ctx, t, alice, bob)
		w.events.err = errors.New("the audit list takes nothing")
		had, err := w.RevokePlatformAdmin(staffAsks(ctx, alice), bob)
		require.ErrorIs(t, err, w.events.err)
		assert.False(t, had)
		assert.Equal(t, []string{alice, bob}, w.adminIDs(ctx, t))
	})
	t.Run("two people take it from each other at once and one is left", func(t *testing.T) {
		w, ctx, alice, bob := world(t)
		w.grant(ctx, t, alice, bob)
		staffTakeFromEachOther(ctx, t, w, alice, bob)
		assert.Len(t, w.adminIDs(ctx, t), 1)
		assert.Len(t, w.events.written(), 1)
	})
}

// staffTakeFromEachOther has two people take the role from each other at the same moment, and checks that one of them
// did and the other was told that nobody else would have it.
func staffTakeFromEachOther(ctx context.Context, t *testing.T, w staffWorld, alice, bob string) {
	t.Helper()
	var (
		both  sync.WaitGroup
		start = make(chan struct{})
		had   [2]bool
		errs  [2]error
	)
	for i, who := range [][2]string{{alice, bob}, {bob, alice}} {
		both.Go(func() {
			<-start
			had[i], errs[i] = w.RevokePlatformAdmin(staffAsks(ctx, who[0]), who[1])
		})
	}
	close(start)
	both.Wait()
	lost := 0
	if errs[0] == nil {
		lost = 1
	}
	require.NoError(t, errs[1-lost])
	assert.True(t, had[1-lost])
	staffRefused(t, errs[lost], connect.CodeFailedPrecondition, refusal.PlatformAdminLast)
}

func TestServicePlatformAdmins(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := newStaffWorld(ctx, t, db)
	list, err := w.PlatformAdmins(staffAsks(ctx, ""))
	require.NoError(t, err)
	assert.Empty(t, list)

	alice, bob := w.staffAccount(ctx, t, "alice@acme.example"), w.staffAccount(ctx, t, "bob@acme.example")
	machine := w.addMachine(ctx, t, "key", bob)
	for _, grant := range []struct {
		userID, by string
		atMs       int64
	}{{machine, bob, 3}, {bob, alice, 2}, {alice, "", 1}} {
		_, err := w.admins.Grant(ctx, grant.userID, grant.by, grant.atMs)
		require.NoError(t, err)
	}
	list, err = w.PlatformAdmins(staffAsks(ctx, bob))
	require.NoError(t, err)
	assert.Equal(t, []PlatformAdmin{
		{UserID: alice, Email: "alice@acme.example", GrantedAtMs: 1},
		{UserID: bob, Email: "bob@acme.example", GrantedBy: alice, GrantedAtMs: 2},
		{UserID: machine, GrantedBy: bob, GrantedAtMs: 3},
	}, list)
}

func TestMailName(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]identity.Name{
		"alice@acme.example": {Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"},
		//nolint:gocritic // mapKey: the spaces around it are what this one is about.
		" Alice+Setup@ACME.example. ":     {Value: "alice@acme.example", Address: "alice+setup@acme.example", Domain: "acme.example"},
		"alice@b\u00fccher.example":       {Value: "alice@xn--bcher-kva.example", Address: "alice@xn--bcher-kva.example", Domain: "xn--bcher-kva.example"},
		"first.last+a@googlemail.com":     {Value: "firstlast@gmail.com", Address: "first.last+a@gmail.com", Domain: "gmail.com"},
		"First.Last@accounts.example.com": {Value: "first.last@accounts.example.com", Address: "first.last@accounts.example.com", Domain: "accounts.example.com"},
	} {
		t.Run(typed, func(t *testing.T) {
			t.Parallel()
			got, err := mailName(typed)
			require.NoError(t, err)
			want.Kind = identity.KindEmail
			assert.Equal(t, want, got)
		})
	}
	for name, typed := range map[string]string{
		"empty": "", "no sign": "alice", "no domain": "alice@", "a host alone": "alice@acme", "nobody": "+setup@acme.example",
		"two lines": "alice@acme.example\r\nbob@acme.example", "a name before it": "Alice alice@acme.example",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := mailName(typed)
			staffRefused(t, err, connect.CodeInvalidArgument, refusal.FirstAdminInvalid)
		})
	}
}

func TestSuits(t *testing.T) {
	t.Parallel()
	person := store.AdminCandidate{UserID: "a", Kind: "human", Status: "active", Proved: true}
	machine := store.AdminCandidate{UserID: "m", Kind: "non_human", Status: "active", OwnerUserID: "a"}
	for name, test := range map[string]struct {
		of     store.AdminCandidate
		change func(*store.AdminCandidate)
		suits  bool
	}{
		"a person":                            {person, func(*store.AdminCandidate) {}, true},
		"a non-human identity":                {machine, func(*store.AdminCandidate) {}, true},
		"a person switched off":               {person, func(c *store.AdminCandidate) { c.Status = "deactivated" }, false},
		"a person who is leaving":             {person, func(c *store.AdminCandidate) { c.Status = "pending_deletion" }, false},
		"a person who was only invited":       {person, func(c *store.AdminCandidate) { c.Status = "invited" }, false},
		"a visitor":                           {person, func(c *store.AdminCandidate) { c.Anonymous = true }, false},
		"an account a tenant made":            {person, func(c *store.AdminCandidate) { c.ManagedBy = "acme" }, false},
		"a child":                             {person, func(c *store.AdminCandidate) { c.Child = true }, false},
		"a person with no proved address":     {person, func(c *store.AdminCandidate) { c.Proved = false }, false},
		"a non-human identity switched off":   {machine, func(c *store.AdminCandidate) { c.Status = "deactivated" }, false},
		"a non-human identity of a tenant":    {machine, func(c *store.AdminCandidate) { c.OwnerUserID, c.OwnerTenantID = "", "acme" }, false},
		"a non-human identity has no address": {machine, func(c *store.AdminCandidate) { c.Proved = false }, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := test.of
			test.change(&c)
			err := suits(c)
			if test.suits {
				require.NoError(t, err)
				return
			}
			staffRefused(t, err, connect.CodeInvalidArgument, refusal.PlatformAdminUnsuited)
			assert.NotEmpty(t, err.Error())
		})
	}

	t.Run("each reason has a sentence of its own", func(t *testing.T) {
		t.Parallel()
		said := map[string]bool{}
		for _, c := range []store.AdminCandidate{
			{Kind: "human", Status: "deactivated"},
			{Kind: "human", Status: "active", Anonymous: true},
			{Kind: "human", Status: "active", ManagedBy: "acme"},
			{Kind: "human", Status: "active", Child: true},
			{Kind: "human", Status: "active"},
			{Kind: "non_human", Status: "active", OwnerTenantID: "acme"},
		} {
			err := suits(c)
			require.Error(t, err)
			said[err.Error()] = true
		}
		assert.Len(t, said, 6)
	})
}

func TestNewPassword(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for range 1000 {
		password := newPassword()
		assert.Empty(t, passwords.ValidateStrengthWithPolicy(password, passwords.StrengthPolicy{MinLength: 50}))
		seen[password] = true
	}
	assert.Len(t, seen, 1000, "no two are the same")
}
