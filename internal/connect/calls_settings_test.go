package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

const (
	settingsProject   = "acme-shop"
	settingsNetwork   = "203.0.113.7"
	settingsUserAgent = "a browser"

	// settingsDigests has a project keep addresses that are not a person's own as digests, which takes an address key.
	settingsDigests = `{"ways":{"addresses_kept":"digest_of_work","own_addresses":"public_mail","address_in_tokens":false,"addresses_listed":false}}`
)

// settingsStore keeps projects as consoleStore does, and judges a write as the settings on a database do: shut is how
// many companies it would leave that nobody could enter.
type settingsStore struct {
	*consoleStore
	shut   int
	broken error
}

func (s *settingsStore) Try(_ context.Context, projectID string, was int64, _ string) (int, error) {
	if s.version[projectID] != was {
		return 0, settings.ErrConflict
	}
	return s.shut, nil
}

func (s *settingsStore) UpdateProjectConfig(ctx context.Context, projectID string, was int64, next string) (string, int64, error) {
	if s.broken != nil {
		return "", 0, s.broken
	}
	if s.shut > 0 {
		return "", 0, identity.Refuse(connect.CodeFailedPrecondition, refusal.SettingShutsOut, "This would leave some companies that nobody could enter.")
	}
	return s.consoleStore.UpdateProjectConfig(ctx, projectID, was, next)
}

// settingsAudit keeps what the older code writes to the audit list.
type settingsAudit struct {
	mu    sync.Mutex
	lines []string
}

func (a *settingsAudit) WriteAudit(_ context.Context, record audit.Record) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lines = append(a.lines, fmt.Sprint(record))
	return nil
}

// settingsLines keeps what an area writes to the audit list.
type settingsLines struct {
	identity.Events
	lines []identity.AuditEvent
}

func (l *settingsLines) Audit(_ context.Context, lines ...identity.AuditEvent) error {
	l.lines = append(l.lines, lines...)
	return nil
}

type settingsScopes struct{}

func (settingsScopes) Forget(string) {}

func (settingsScopes) Into(ctx context.Context, _ string) (context.Context, error) { return ctx, nil }

// settingsConsole is a console whose owners may change access and ways, with one project of theirs.
type settingsConsole struct {
	settingsCalls
	store *settingsStore
	audit *settingsAudit
}

func newSettingsConsole() *settingsConsole {
	kept := &settingsStore{consoleStore: newConsoleStore()}
	kept.config[consoleTestProject] = `{"console":{"owner_editable_settings":["access","ways"]}}`
	kept.addProject(settingsProject, consoleTestOwner)
	written := &settingsAudit{}
	return &settingsConsole{store: kept, audit: written, settingsCalls: settingsCalls{
		console: service.NewProjectConsoleService(service.ProjectConsoleDeps{
			DeveloperProjectID: consoleTestProject,
			Members:            kept,
			Settings:           kept,
			Tries:              kept,
			Projects:           kept,
			Scopes:             kept,
			Users: consoleUsers{
				consoleTestOwner: {ID: consoleTestOwner, Email: "owner@acme.example", EmailVerified: true},
			},
			MailDelivers: true,
			ServerConfig: testConfig(),
			Audit:        audit.NewLogger(written, consoleTestProject, zap.NewNop()),
		}),
	}}
}

// settingsBy is the context of a call by an account of the console about settingsProject, as the gate leaves it.
func settingsBy(t *testing.T, userID string) context.Context {
	t.Helper()
	ctx := service.WithProjectScope(t.Context(), &service.ProjectScope{ProjectID: settingsProject})
	ctx = identity.WithProject(ctx, identity.Project{ID: settingsProject, Ways: settings.DefaultWays(), Look: settings.DefaultLook()})
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, ProjectID: consoleTestProject, Network: settingsNetwork, UserAgent: settingsUserAgent,
	})
}

func requireSettingsRefusal(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
}

// settingsWaysWithout is a change that takes one way out of those a project starts with.
func settingsWaysWithout(t *testing.T, way string) string {
	t.Helper()
	left := slices.DeleteFunc(settings.DefaultWays().Allowed, func(w string) bool { return w == way })
	change, err := json.Marshal(map[string]any{"ways": map[string]any{"allowed": left}})
	require.NoError(t, err)
	return string(change)
}

func TestSettingsCallsDescribe(t *testing.T) {
	t.Parallel()
	c := newSettingsConsole()
	ask := func(c settingsCalls, projectID string) (*identitypb.DescribeProjectSettingsResponse, error) {
		answer, err := c.DescribeProjectSettings(settingsBy(t, consoleTestOwner),
			connect.NewRequest(&identitypb.DescribeProjectSettingsRequest{ProjectId: projectID}))
		if err != nil {
			return nil, err
		}
		return answer.Msg, nil
	}
	got, err := ask(c.settingsCalls, settingsProject)
	require.NoError(t, err)
	described := map[string]*identitypb.ProjectSettingDescriptor{}
	for _, s := range got.GetSettings() {
		require.NotContains(t, described, s.GetPath(), "a setting is there once")
		described[s.GetPath()] = s
	}

	t.Run("every setting of both sections with its default", func(t *testing.T) {
		t.Parallel()
		var sections []string
		for _, s := range got.GetSections() {
			assert.NotEmpty(t, s.GetDescription(), s.GetName())
			sections = append(sections, s.GetName())
		}
		assert.Subset(t, sections, []string{"ways", "look", "address_keys", "access"})
		for _, row := range settings.Rows() {
			s := described[row.Path]
			if !assert.NotNil(t, s, row.Path) {
				continue
			}
			want, err := settings.Default(row.Path)
			require.NoError(t, err)
			assert.JSONEq(t, string(want), s.GetDefaultJson(), row.Path)
			assert.True(t, s.GetMemberEditable(), row.Path)
		}
	})

	t.Run("the operator's call has the same", func(t *testing.T) {
		t.Parallel()
		h := newConsoleHandlerFixture("{}").h
		staff, err := h.AdminDescribeProjectSettings(asOperator(t.Context()), connect.NewRequest(&identitypb.AdminDescribeProjectSettingsRequest{}))
		require.NoError(t, err)
		assert.True(t, proto.Equal(
			&identitypb.DescribeProjectSettingsResponse{Sections: staff.Msg.GetSections(), Settings: staff.Msg.GetSettings()},
			&identitypb.DescribeProjectSettingsResponse{Sections: got.GetSections(), Settings: got.GetSettings()},
		))
	})

	t.Run("a secret is marked and has no default", func(t *testing.T) {
		t.Parallel()
		secrets := 0
		for path, s := range described {
			if !s.GetSecret() {
				continue
			}
			secrets++
			assert.Empty(t, s.GetDefaultJson(), path)
			assert.NotEmpty(t, s.GetSetByRpc(), path)
		}
		assert.Positive(t, secrets)
		for _, path := range []string{"address_keys.key_enc", "address_keys.before_key_enc"} {
			assert.True(t, described[path].GetSecret(), path)
			assert.Equal(t, "AdminSetProjectSecret", described[path].GetSetByRpc(), path)
		}
	})

	t.Run("each type of event once", func(t *testing.T) {
		t.Parallel()
		for name, types := range map[string]struct{ got, ours, older []string }{
			"the audit list": {got.GetAuditEventTypes(), identity.AuditEventTypes, audit.EventTypes()},
			"the listeners":  {got.GetEventTypes(), identity.EventTypes, events.EventTypes()},
		} {
			assert.True(t, slices.IsSorted(types.got), name)
			assert.Len(t, slices.Compact(slices.Clone(types.got)), len(types.got), name)
			assert.Subset(t, types.got, types.ours, name)
			assert.Subset(t, types.got, types.older, name)
			assert.NotContains(t, types.got, "", name)
		}
	})

	t.Run("no console", func(t *testing.T) {
		t.Parallel()
		_, err := ask(settingsCalls{}, settingsProject)
		requireCode(t, err, connect.CodeUnimplemented)
	})

	t.Run("no project named", func(t *testing.T) {
		t.Parallel()
		for name, calls := range map[string]settingsCalls{"with a console": c.settingsCalls, "without one": {}} {
			for _, none := range []string{"", " "} {
				_, err := ask(calls, none)
				require.Error(t, err, name)
				requireSettingsRefusal(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
			}
		}
	})
}

func TestEverySettingIsDescribed(t *testing.T) {
	t.Parallel()
	catalog, err := service.DescribeProjectSettings()
	require.NoError(t, err)
	described := map[string]service.ProjectSetting{}
	for _, s := range catalog.Settings {
		described[s.Path] = s
	}

	for _, row := range settings.Rows() {
		s, there := described[row.Path]
		if !assert.True(t, there, row.Path) {
			continue
		}
		assert.Equal(t, row.Says, s.Description, row.Path)
		assert.ElementsMatch(t, row.Words, s.AllowedValues, row.Path)
		assert.Equal(t, row.Longest, int(s.MaxLength), row.Path)
		assert.False(t, s.Secret, row.Path)
		if row.Bounds == nil {
			assert.Nil(t, s.Minimum, row.Path)
			assert.Nil(t, s.Maximum, row.Path)
		} else if assert.NotNil(t, s.Minimum, row.Path) && assert.NotNil(t, s.Maximum, row.Path) {
			assert.Equal(t, row.Bounds.Least, *s.Minimum, row.Path)
			assert.Equal(t, row.Bounds.Most, *s.Maximum, row.Path)
		}
		want, err := settings.Default(row.Path)
		require.NoError(t, err)
		assert.JSONEq(t, string(want), s.DefaultJSON, row.Path)
	}
}

func TestSettingsCallsUpdate(t *testing.T) {
	t.Parallel()
	update := func(t *testing.T, c settingsCalls, userID string, msg *identitypb.UpdateProjectSettingsRequest) (*identitypb.UpdateProjectSettingsResponse, error) {
		t.Helper()
		answer, err := c.UpdateProjectSettings(settingsBy(t, userID), connect.NewRequest(msg))
		if err != nil {
			return nil, err
		}
		return answer.Msg, nil
	}
	change := func(t *testing.T) *identitypb.UpdateProjectSettingsRequest {
		t.Helper()
		return &identitypb.UpdateProjectSettingsRequest{ProjectId: settingsProject, SettingsJson: settingsWaysWithout(t, identity.WayPhoneCode)}
	}

	t.Run("saved", func(t *testing.T) {
		t.Parallel()
		c := newSettingsConsole()
		got, err := update(t, c.settingsCalls, consoleTestOwner, change(t))
		require.NoError(t, err)
		assert.EqualValues(t, 1, got.GetVersion())
		assert.Zero(t, got.GetTenantsLeftWithoutAWay())

		var told struct {
			Ways identity.ProjectWays `json:"ways"`
		}
		require.NoError(t, json.Unmarshal([]byte(got.GetSettingsJson()), &told))
		assert.NotContains(t, told.Ways.Allowed, identity.WayPhoneCode)
		assert.Contains(t, told.Ways.Allowed, identity.WayEmailCode)
		kept, err := settings.Read(c.store.config[settingsProject])
		require.NoError(t, err)
		assert.Equal(t, told.Ways.Allowed, kept.Ways.Allowed)

		require.Len(t, c.audit.lines, 1)
		assert.Contains(t, c.audit.lines[0], consoleTestOwner)
		assert.Contains(t, c.audit.lines[0], settingsNetwork)
		assert.Contains(t, c.audit.lines[0], settingsUserAgent)
	})

	t.Run("only tried", func(t *testing.T) {
		t.Parallel()
		c := newSettingsConsole()
		c.store.shut = 2
		msg := change(t)
		msg.TryOnly = true
		got, err := update(t, c.settingsCalls, consoleTestOwner, msg)
		require.NoError(t, err)
		assert.EqualValues(t, 2, got.GetTenantsLeftWithoutAWay())
		assert.Zero(t, got.GetVersion())
		assert.JSONEq(t, "{}", c.store.config[settingsProject], "nothing is stored")
		assert.Empty(t, c.audit.lines)

		msg.TryOnly = false
		_, err = update(t, c.settingsCalls, consoleTestOwner, msg)
		requireSettingsRefusal(t, err, connect.CodeFailedPrecondition, refusal.SettingShutsOut)
		assert.JSONEq(t, "{}", c.store.config[settingsProject])
		assert.Empty(t, c.audit.lines)
	})

	t.Run("an old version", func(t *testing.T) {
		t.Parallel()
		c := newSettingsConsole()
		c.store.version[settingsProject] = 4
		for _, tryOnly := range []bool{false, true} {
			msg := change(t)
			msg.ExpectedVersion, msg.TryOnly = 3, tryOnly
			_, err := update(t, c.settingsCalls, consoleTestOwner, msg)
			require.Error(t, err)
			assert.Equal(t, connect.CodeAborted, settingsCodeOf(err))
		}
		assert.EqualValues(t, 4, c.store.version[settingsProject])
	})

	t.Run("a section owners may not change", func(t *testing.T) {
		t.Parallel()
		c := newSettingsConsole()
		_, err := update(t, c.settingsCalls, consoleTestOwner, &identitypb.UpdateProjectSettingsRequest{
			ProjectId: settingsProject, SettingsJson: `{"look":{"name":"Acme"}}`,
		})
		require.Error(t, err)
		assert.Equal(t, connect.CodeInvalidArgument, settingsCodeOf(err))
		assert.Contains(t, err.Error(), "look")
		assert.Zero(t, c.store.version[settingsProject])
	})

	t.Run("a project of somebody else", func(t *testing.T) {
		t.Parallel()
		c := newSettingsConsole()
		c.store.addProject("beta-shop", "user-other")
		msg := change(t)
		msg.ProjectId = "beta-shop"
		_, err := update(t, c.settingsCalls, consoleTestOwner, msg)
		require.Error(t, err)
		assert.Equal(t, connect.CodePermissionDenied, settingsCodeOf(err))
		assert.Zero(t, c.store.version["beta-shop"])
	})

	t.Run("a fault tells no cause", func(t *testing.T) {
		t.Parallel()
		c := newSettingsConsole()
		c.store.broken = errors.New("the database at 10.0.0.1 is away")
		_, err := update(t, c.settingsCalls, consoleTestOwner, change(t))
		require.ErrorIs(t, err, c.store.broken)
		var answer *connect.Error
		assert.NotErrorAs(t, err, &answer, "an answer of its own would show the caller the cause")
	})

	t.Run("nobody signed in", func(t *testing.T) {
		t.Parallel()
		_, err := update(t, newSettingsConsole().settingsCalls, "", change(t))
		requireCode(t, err, connect.CodeUnauthenticated)
	})

	t.Run("no console", func(t *testing.T) {
		t.Parallel()
		_, err := update(t, settingsCalls{}, consoleTestOwner, change(t))
		requireCode(t, err, connect.CodeUnimplemented)
	})

	t.Run("no project named", func(t *testing.T) {
		t.Parallel()
		msg := change(t)
		msg.ProjectId = ""
		for _, calls := range []settingsCalls{newSettingsConsole().settingsCalls, {}} {
			_, err := update(t, calls, consoleTestOwner, msg)
			requireSettingsRefusal(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
		}
	})
}

// settingsCodeOf is the code err is answered with, whether the console refused or the settings did.
func settingsCodeOf(err error) connect.Code {
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return refused.Code
	}
	return connect.CodeOf(err)
}

// settingsSecretsNow is what the clock of the host says while a secret is set, far from what the machine's says.
const settingsSecretsNow int64 = 1_000_000

// settingsSecrets is a control plane with a project that is on a real database, where its address keys are, and in
// memory, where its other secrets are.
type settingsSecrets struct {
	settingsCalls
	ctx       context.Context
	projectID string
	db        *store.DB
	vault     *service.ProjectSecretVault
	memory    *consoleStore
	lines     *settingsLines
	log       *observer.ObservedLogs
}

func newSettingsSecrets(t *testing.T) *settingsSecrets {
	t.Helper()
	db, ctx := storetest.New(t)
	core, log := observer.New(zapcore.DebugLevel)
	s := &settingsSecrets{
		ctx: ctx, projectID: identity.ProjectOf(ctx).ID, db: db, log: log,
		vault: service.NewProjectSecretVault(handlerSecretsKey()), memory: newConsoleStore(), lines: &settingsLines{},
	}
	s.memory.addProject(s.projectID, consoleTestOwner)
	secrets := service.NewProjectSecrets(s.memory, s.vault, audit.NewLogger(nil, consoleTestProject, zap.New(core)))
	s.settingsCalls = settingsCalls{
		settings: settings.New(settings.Deps{
			DB: db, Projects: store.NewProjects(db), Names: store.NewIdentifiers(db), Events: s.lines, Seals: s.vault,
			Scopes: settingsScopes{}, Host: settings.Defaults(), LookFits: func(identity.ProjectLook) error { return nil },
			Now: func() int64 { return settingsSecretsNow },
		}),
		admin: service.NewControlPlaneAdminService(nil, nil, nil, nil, nil).
			WithProjectSecrets(secrets),
	}
	return s
}

func (s *settingsSecrets) set(name, value string) (*identitypb.ProjectSecretStatus, error) {
	answer, err := s.AdminSetProjectSecret(asOperator(s.ctx), connect.NewRequest(&identitypb.AdminSetProjectSecretRequest{
		ProjectId: s.projectID, Name: name, Value: value,
	}))
	if err != nil {
		return nil, err
	}
	return answer.Msg.GetSecret(), nil
}

// keepDigests has the project keep digests from now on, which gives it its first address key.
func (s *settingsSecrets) keepDigests(t *testing.T) {
	t.Helper()
	_, err := s.settings.Save(s.ctx, s.projectID, s.row(t).ConfigVersion, settingsDigests)
	require.NoError(t, err)
}

func (s *settingsSecrets) row(t *testing.T) *store.ProjectRow {
	t.Helper()
	row, err := store.NewProjects(s.db).ByID(s.ctx, s.projectID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return row
}

func (s *settingsSecrets) keys(t *testing.T) settings.AddressKeys {
	t.Helper()
	var config struct {
		Keys settings.AddressKeys `json:"address_keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(s.row(t).ConfigJSON), &config))
	return config.Keys
}

// said is everything the server wrote down while it served the calls.
func (s *settingsSecrets) said() string {
	lines, logged := fmt.Sprintf("%+v", s.lines.lines), fmt.Sprintf("%+v", s.log.All())
	for _, line := range s.lines.lines {
		lines += string(line.Details)
	}
	return lines + logged
}

func TestSettingsCallsAdminSetProjectSecret(t *testing.T) {
	t.Parallel()

	t.Run("a secret of a client", func(t *testing.T) {
		t.Parallel()
		s := newSettingsSecrets(t)
		got, err := s.set(service.ProjectSecretWhatsAppAccessToken, secretsTestToken)
		require.NoError(t, err)
		assert.Equal(t, service.ProjectSecretWhatsAppAccessToken, got.GetName())
		assert.NotEmpty(t, got.GetDescription())
		assert.True(t, got.GetSet())
		assert.Positive(t, got.GetSetAtMs())
		assert.NotContains(t, got.String(), secretsTestToken)
		assert.NotContains(t, s.memory.config[s.projectID], secretsTestToken)
		assert.NotContains(t, s.said(), secretsTestToken)

		cleared, err := s.set(service.ProjectSecretWhatsAppAccessToken, "")
		require.NoError(t, err)
		assert.False(t, cleared.GetSet())
		assert.Zero(t, cleared.GetSetAtMs())
	})

	t.Run("a secret nobody knows", func(t *testing.T) {
		t.Parallel()
		_, err := newSettingsSecrets(t).set("phone.nothing", "a value")
		requireCode(t, err, connect.CodeInvalidArgument)
		assert.NotContains(t, err.Error(), "a value")
	})

	t.Run("a new address key", func(t *testing.T) {
		t.Parallel()
		s := newSettingsSecrets(t)
		s.keepDigests(t)
		first := s.keys(t)
		got, err := s.set(settings.SecretAddressKey, "")
		require.NoError(t, err)
		assert.Equal(t, settings.SecretAddressKey, got.GetName())
		assert.NotEmpty(t, got.GetDescription())
		assert.True(t, got.GetSet())
		assert.Equal(t, settingsSecretsNow, got.GetSetAtMs(), "by the clock of the host")

		now := s.keys(t)
		assert.EqualValues(t, 2, now.Version)
		assert.Equal(t, first.KeyEnc, now.BeforeKeyEnc)
		assert.NotEqual(t, first.KeyEnc, now.KeyEnc)
		key, err := s.vault.OpenRecordSecret(s.projectID, "address_keys:2", now.KeyEnc)
		require.NoError(t, err)
		require.NotEmpty(t, key)
		require.NotEmpty(t, s.lines.lines, "the audit list says a key was made")
		for _, secret := range []string{key, now.KeyEnc, now.BeforeKeyEnc} {
			assert.NotContains(t, got.String(), secret)
			assert.NotContains(t, s.said(), secret)
		}
	})

	t.Run("an address key with a value", func(t *testing.T) {
		t.Parallel()
		s := newSettingsSecrets(t)
		s.keepDigests(t)
		was := s.keys(t)
		_, err := s.set(settings.SecretAddressKey, "a-key-of-my-own")
		requireSettingsRefusal(t, err, connect.CodeInvalidArgument, refusal.AddressKeyGiven)
		assert.NotContains(t, err.Error(), "a-key-of-my-own")
		assert.NotContains(t, s.said(), "a-key-of-my-own")
		assert.Equal(t, was, s.keys(t))
	})

	t.Run("a new address key too soon after the last", func(t *testing.T) {
		t.Parallel()
		s := newSettingsSecrets(t)
		s.keepDigests(t)
		_, err := s.set(settings.SecretAddressKey, "")
		require.NoError(t, err)
		was := s.keys(t)
		_, err = s.set(settings.SecretAddressKey, "")
		requireSettingsRefusal(t, err, connect.CodeFailedPrecondition, refusal.AddressKeyTooSoon)
		assert.Equal(t, was, s.keys(t))
	})

	t.Run("a project that keeps no digests", func(t *testing.T) {
		t.Parallel()
		s := newSettingsSecrets(t)
		_, err := s.set(settings.SecretAddressKey, "")
		requireSettingsRefusal(t, err, connect.CodeFailedPrecondition, refusal.AddressKeyNone)
		assert.Zero(t, s.keys(t))
	})

	t.Run("no control plane", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{service.ProjectSecretWhatsAppAccessToken, settings.SecretAddressKey} {
			_, err := settingsCalls{}.AdminSetProjectSecret(t.Context(), connect.NewRequest(&identitypb.AdminSetProjectSecretRequest{
				ProjectId: settingsProject, Name: name,
			}))
			requireCode(t, err, connect.CodeUnimplemented)
		}
	})

	t.Run("no project named", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{service.ProjectSecretWhatsAppAccessToken, settings.SecretAddressKey} {
			_, err := settingsCalls{}.AdminSetProjectSecret(t.Context(), connect.NewRequest(&identitypb.AdminSetProjectSecretRequest{
				Name: name, Value: "a value",
			}))
			requireSettingsRefusal(t, err, connect.CodeInvalidArgument, refusal.ProjectNotNamed)
		}
	})
}

func TestSettingsAnswer(t *testing.T) {
	t.Parallel()
	refused := identity.Refuse(connect.CodeFailedPrecondition, refusal.SettingShutsOut, "This would leave a company that nobody could enter.")
	away := errors.New("connection refused")

	for name, tt := range map[string]struct {
		err  error
		want connect.Code
		same bool
	}{
		"a refusal of an area":            {err: refused, want: connect.CodeFailedPrecondition, same: true},
		"one with more said around it":    {err: fmt.Errorf("saving: %w", refused), want: connect.CodeFailedPrecondition, same: true},
		"a known error of the older code": {err: fmt.Errorf("%w: look", service.ErrInvalidArgument), want: connect.CodeInvalidArgument},
		"a fault":                         {err: away, want: connect.CodeUnknown, same: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := settingsAnswer(tt.err)
			assert.Equal(t, tt.want, settingsCodeOf(got))
			var answer *connect.Error
			assert.Equal(t, !tt.same, errors.As(got, &answer))
			if tt.same {
				assert.Equal(t, tt.err, got)
			}
		})
	}
	t.Run("a save that came second", func(t *testing.T) {
		t.Parallel()
		late := fmt.Errorf("%w: version 3, not 2", service.ErrProjectConfigConflict)
		requireSettingsRefusal(t, settingsAnswer(late), connect.CodeAborted, refusal.SettingsVersionOld)
	})
}

func TestSettingsOut(t *testing.T) {
	t.Parallel()
	least, most := int64(1), int64(20)
	sections, described := settingsOut(&service.ProjectSettingsCatalog{
		Sections: []service.ProjectSettingsSection{
			{Name: "ways", Description: "The ways in.", MemberEditable: true},
			{Name: "age_gate", Description: "Ages.", OperatorOnlyWithProductGuardrails: true},
		},
		Settings: []service.ProjectSetting{
			{Path: "ways.max_emails", Section: "ways", Kind: service.SettingKindInteger, Description: "How many.", Minimum: &least, Maximum: &most, DefaultJSON: "5", MemberEditable: true},
			{Path: "ways.companies", Section: "ways", Kind: service.SettingKindString, Description: "Who.", AllowedValues: []string{"none", "people"}, DefaultJSON: `"none"`},
			{
				Path: "ages.*", Section: "age_gate", Kind: service.SettingKindInteger, Description: "An age.",
				Keys: []service.ProjectSettingKey{{Path: "ages.*", Description: "A country.", AllowedValues: []string{"DE"}}},
			},
			{Path: "phone.token", Section: "phone", Kind: service.SettingKindString, Description: "A token.", Secret: true, SetByRPC: "SetProjectSecret", MaxLength: 40, Format: service.SettingFormatHTTPSURL},
		},
	})

	require.Len(t, sections, 2)
	assert.True(t, proto.Equal(&identitypb.ProjectSettingsSection{Name: "ways", Description: "The ways in.", MemberEditable: true}, sections[0]))
	assert.True(t, proto.Equal(&identitypb.ProjectSettingsSection{Name: "age_gate", Description: "Ages.", OperatorOnlyWithProductGuardrails: true}, sections[1]))

	require.Len(t, described, 4)
	number, words, keyed, secret := described[0], described[1], described[2], described[3]
	assert.Equal(t, "ways.max_emails", number.GetPath())
	assert.EqualValues(t, 1, number.GetMinimum())
	assert.EqualValues(t, 20, number.GetMaximum())
	assert.Equal(t, "5", number.GetDefaultJson())
	assert.True(t, number.GetMemberEditable())

	assert.Equal(t, []string{"none", "people"}, words.GetAllowedValues())
	assert.Nil(t, words.Minimum, "a text has no bounds, and 0 would be one")
	assert.Nil(t, words.Maximum)
	assert.NotEqual(t, number.GetKind(), words.GetKind())

	require.Len(t, keyed.GetKeys(), 1)
	assert.Equal(t, "A country.", keyed.GetKeys()[0].GetDescription())
	assert.Equal(t, []string{"DE"}, keyed.GetKeys()[0].GetAllowedValues())

	assert.True(t, secret.GetSecret())
	assert.Equal(t, "SetProjectSecret", secret.GetSetByRpc())
	assert.EqualValues(t, 40, secret.GetMaxLength())
	assert.Empty(t, secret.GetDefaultJson())

	sections, described = settingsOut(&service.ProjectSettingsCatalog{})
	assert.NotNil(t, sections)
	assert.Empty(t, sections)
	assert.NotNil(t, described)
	assert.Empty(t, described)
}

func TestTypesOut(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		lists [][]string
		want  []string
	}{
		"one in both lists": {lists: [][]string{{"user.merged", "address.added"}, {"user.created", "user.merged"}}, want: []string{"address.added", "user.created", "user.merged"}},
		"twice in one list": {lists: [][]string{{"login", "login"}}, want: []string{"login"}},
		"an empty list":     {lists: [][]string{{"login"}, nil}, want: []string{"login"}},
		"none":              {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, typesOut(tt.lists...))
		})
	}

	ours, older := make([]string, 0, 8), []string{"user.created", "address.added"}
	ours = append(ours, "user.merged", "address.added")
	typesOut(ours, older)
	assert.Equal(t, []string{"user.merged", "address.added"}, ours, "a list stays as it was")
	assert.Equal(t, []string{"user.created", "address.added"}, older)
	assert.Equal(t, make([]string, 6), ours[2:8], "and so does the room behind it")
}
