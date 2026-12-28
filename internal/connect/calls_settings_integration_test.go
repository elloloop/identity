package connect_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// The projects of these tests: a product, the console its owners use, and the staff of the host.
const (
	settingsShop    = "shop"
	settingsConsole = "console"
	settingsStaff   = "staff"
)

// settingsServer is a whole server on a database of its own, with what it logged.
type settingsServer struct {
	db      *store.DB
	signer  *jwttest.Signer
	web     identityv1connect.IdentityServiceClient
	logs    *observer.ObservedLogs
	secrets *service.ProjectSecretVault
}

func newSettingsServer(t *testing.T) *settingsServer {
	t.Helper()
	dsn, secretsKey := storetest.DSN(t), make([]byte, 32)
	core, logs := observer.New(zap.DebugLevel)
	s := &settingsServer{
		signer: jwttest.NewSigner(t, "settings"), logs: logs, secrets: service.NewProjectSecretVault(secretsKey),
	}
	srv, err := identityserver.New(context.Background(), identityserver.Options{
		Config: config.Config{ // #nosec G101 -- passkey relying-party settings are public WebAuthn metadata.
			PostgresDSN:                dsn,
			DefaultTenantID:            "tenant",
			DefaultProjectID:           settingsShop,
			DeveloperProjectID:         settingsConsole,
			StaffProjectID:             settingsStaff,
			ConsoleEnabled:             true,
			AdminAPISecret:             "a-secret-of-the-operator-of-this-test",
			ProjectSecretsKey:          base64.StdEncoding.EncodeToString(secretsKey),
			RevocationMode:             config.RevocationModeSession,
			DefaultProjectAccessMode:   "open",
			AuthAllowLocal:             true,
			PasswordSignupEnabled:      true,
			PasswordResetEnabled:       true,
			TenantSelectionEnabled:     true,
			AllowedOrigins:             "http://localhost:9002",
			JWTExpirySeconds:           900,
			RefreshExpirySeconds:       604800,
			LoginMaxFailedAttempts:     5,
			LoginLockoutSeconds:        900,
			PasskeyRPID:                "localhost",
			PasskeyRPName:              "SettingsTest",
			PasskeyOrigin:              "http://localhost:9002",
			QRLoginExpirySeconds:       300,
			PasswordResetExpirySeconds: 3600,
		},
		Logger:          zap.New(core),
		Signer:          s.signer,
		MetricsRegistry: prometheus.NewRegistry(),
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { assert.NoError(t, srv.Shutdown(context.Background())) })
	web := httptest.NewServer(srv.Handler())
	t.Cleanup(web.Close)
	s.web = identityv1connect.NewIdentityServiceClient(web.Client(), web.URL)

	pooled, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	pooled.PrepareConn = store.PrepareConn
	pool, err := pgxpool.NewWithConfig(t.Context(), pooled)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	s.db = store.New(pool)

	for _, project := range []string{settingsShop, settingsConsole, settingsStaff} {
		s.write(t, project, `INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms)
			VALUES ($2, $1, 'publishable', $2, '', 'active', $3)`, settingsKeyOf(project), identity.NowMs())
	}
	// A product with passkeys: without a party of its own it has the server's only where it says so.
	s.write(t, settingsShop, `UPDATE projects SET config_json = '{"access":{"mode":"open"},"passkey":{"source":"host_default"}}' WHERE id = $1`)
	return s
}

// settingsKeyOf is the publishable key of a project, which says that a call comes from an app of that project.
func settingsKeyOf(project string) string { return project + "-key" }

// write runs a statement in a project, whose id is its first argument.
func (s *settingsServer) write(t *testing.T, project, sql string, args ...any) {
	t.Helper()
	_, err := s.db.Exec(identity.WithProject(t.Context(), identity.Project{ID: project}), sql, append([]any{project}, args...)...)
	require.NoError(t, err)
}

// visitor is the headers of an app of a project that nobody is signed in to.
func (*settingsServer) visitor(project string) http.Header {
	h := http.Header{}
	h.Set(middleware.ProjectKeyHeader, settingsKeyOf(project))
	return h
}

// person adds an account to a project and signs it in with a passkey, just now. It returns the headers of what they
// call from then on, with a token as change leaves it.
func (s *settingsServer) person(t *testing.T, project, name string, change ...func(*jwt.Claims)) http.Header {
	t.Helper()
	now, address, sid := identity.NowMs(), name+"@example.com", name+"-session"
	s.write(t, project, `INSERT INTO users (id, project_id, name, role, status, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $2, 'member', 'active', $3, $3)`, name, now)
	s.write(t, project, `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, is_main, state, added_at_ms, proved_at_ms, value_key_version)
		VALUES ($2, $1, $3, 'email', $4, $4, 'example.com', 'sign_in', true, 'active', $5, $5, 0)`, name+"-address", name, address, now)
	s.write(t, project, `INSERT INTO passkeys (id, project_id, credential_id, user_id, public_key, created_at_ms)
		VALUES ($2, $1, $2, $3, 'a public key', $4)`, name+"-passkey", name, now)
	s.write(t, project, `INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms) VALUES ($2, $1, $2, $3, $4)`, sid, name, now)
	s.write(t, project, `INSERT INTO session_proofs (project_id, sid, attempt_id, credential_id, way, two_steps, proved_at_ms)
		VALUES ($1, $2, 'one', $3, 'passkey', true, $4)`, sid, name+"-passkey", now)

	claims := jwt.Claims{Sub: name, SID: sid, Project: project, Tenant: "tenant", Role: identity.RoleMember, Opens: jwt.OpensAccount}
	for _, c := range change {
		c(&claims)
	}
	token, err := s.signer.SignAccessToken(t.Context(), claims, time.Hour)
	require.NoError(t, err)
	h := s.visitor(project)
	h.Set("Authorization", "Bearer "+token)
	return h
}

// owner adds Cora, an account of the console who owns the shop.
func (s *settingsServer) owner(t *testing.T) http.Header {
	t.Helper()
	cora := s.person(t, settingsConsole, "cora")
	s.write(t, settingsShop, `INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES ($1, 'cora', 'owner', $2)`, identity.NowMs())
	return cora
}

// settingsSend sends one call with these headers.
func settingsSend[Q, A any](
	t *testing.T, by http.Header, call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), msg *Q,
) (*A, error) {
	t.Helper()
	req := connect.NewRequest(msg)
	maps.Copy(req.Header(), by)
	answer, err := call(t.Context(), req)
	if err != nil {
		return nil, err
	}
	return answer.Msg, nil
}

// change saves a change of the shop's settings, or only tries it.
func (s *settingsServer) change(t *testing.T, by http.Header, change string, was int64, try bool) (*identitypb.UpdateProjectSettingsResponse, error) {
	t.Helper()
	return settingsSend(t, by, s.web.UpdateProjectSettings, &identitypb.UpdateProjectSettingsRequest{
		ProjectId: settingsShop, SettingsJson: change, ExpectedVersion: was, TryOnly: try,
	})
}

// read returns the shop's ways as its owner is shown them, and the version they are at.
func (s *settingsServer) read(t *testing.T, by http.Header) (identity.ProjectWays, int64) {
	t.Helper()
	got, err := settingsSend(t, by, s.web.GetProjectSettings, &identitypb.GetProjectSettingsRequest{ProjectId: settingsShop})
	require.NoError(t, err)
	stored, err := settings.Read(got.GetSettingsJson())
	require.NoError(t, err)
	return stored.Ways, got.GetVersion()
}

// noted returns the whole lines of one kind in a project's audit list, or of every kind where it is empty, in the order
// they came.
func (s *settingsServer) noted(t *testing.T, project, kind string) []string {
	t.Helper()
	rows, err := s.db.Query(identity.WithProject(t.Context(), identity.Project{ID: project}), `
		SELECT to_jsonb(line)::text FROM audit_events AS line
		WHERE project_id = $1 AND ($2 = '' OR event_type = $2) ORDER BY occurred_at_ms, id`, project, kind)
	require.NoError(t, err)
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return lines
}

// kept is everything the server wrote down so far where people read it: its log, and the audit lists of the shop and
// the staff.
func (s *settingsServer) kept(t *testing.T) string {
	t.Helper()
	lines := append(s.noted(t, settingsShop, ""), s.noted(t, settingsStaff, "")...)
	for _, entry := range s.logs.All() {
		lines = append(lines, fmt.Sprintf("%s %v", entry.Message, entry.ContextMap()))
	}
	return strings.Join(lines, "\n")
}

func requireSettingsRefused(t *testing.T, err error, code connect.Code, says string) {
	t.Helper()
	require.Error(t, err)
	require.Equal(t, code, connect.CodeOf(err), err.Error())
	require.ErrorContains(t, err, says)
}

// settingsChange is a change of the section ways.
func settingsChange(t *testing.T, ways identity.ProjectWays) string {
	t.Helper()
	text, err := json.Marshal(map[string]identity.ProjectWays{"ways": ways})
	require.NoError(t, err)
	return string(text)
}

// settingsWithout is some ways with one less to sign in by.
func settingsWithout(ways identity.ProjectWays, way string) identity.ProjectWays {
	ways.Allowed = slices.DeleteFunc(slices.Clone(ways.Allowed), func(allowed string) bool { return allowed == way })
	return ways
}

// settingsLeaves are the paths of everything a type has in JSON that has no parts. A key somebody chooses is "*".
func settingsLeaves(of reflect.Type, path string) []string {
	switch {
	case of == reflect.TypeFor[json.RawMessage](): // The one value kept as it was sent: the rule a company starts with.
		return settingsLeaves(reflect.TypeFor[settings.RuleShape](), path)
	case of.Kind() == reflect.Pointer:
		return settingsLeaves(of.Elem(), path)
	case of.Kind() == reflect.Map:
		return settingsLeaves(of.Elem(), path+".*")
	case of.Kind() != reflect.Struct:
		return []string{path}
	}
	var leaves []string
	for field := range of.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		leaves = append(leaves, settingsLeaves(field.Type, strings.TrimPrefix(path+"."+name, "."))...)
	}
	return leaves
}

// settingsOnly is a change that says one setting and nothing else.
func settingsOnly(path, value string) string {
	for _, name := range slices.Backward(strings.Split(path, ".")) {
		value = fmt.Sprintf("{%q:%s}", name, value)
	}
	return value
}

// settingsAt is what a configuration has at a path, and empty where it says nothing.
func settingsAt(t *testing.T, configJSON, path string) string {
	t.Helper()
	value := json.RawMessage(configJSON)
	for name := range strings.SplitSeq(path, ".") {
		var fields map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(value, &fields), path)
		value = fields[name]
	}
	return string(value)
}

// settingsOutside are the values next to what a setting may be: one below the least, one above the most, and a word
// that is not in its list.
func settingsOutside(row settings.Row, kind identitypb.SettingKind) []string {
	var values []string
	if row.Bounds != nil {
		values = append(values, strconv.FormatInt(row.Bounds.Least-1, 10), strconv.FormatInt(row.Bounds.Most+1, 10))
	}
	switch {
	case row.Words == nil:
	case kind == identitypb.SettingKind_SETTING_KIND_STRING_LIST:
		values = append(values, `["something_else"]`)
	default:
		values = append(values, `"something_else"`)
	}
	return values
}

func TestTheDescriptionIsComplete(t *testing.T) {
	t.Parallel()
	s := newSettingsServer(t)
	cora := s.owner(t)
	answer, err := settingsSend(t, cora, s.web.DescribeProjectSettings, &identitypb.DescribeProjectSettingsRequest{ProjectId: settingsShop})
	require.NoError(t, err)

	described, paths := map[string]*identitypb.ProjectSettingDescriptor{}, []string{}
	for _, d := range answer.GetSettings() {
		described[d.GetPath()] = d
		paths = append(paths, d.GetPath())
		assert.True(t, strings.HasSuffix(d.GetDescription(), "."), "%s has no sentence: %q", d.GetPath(), d.GetDescription())
	}
	assert.ElementsMatch(t, settingsLeaves(reflect.TypeFor[service.ProjectConfig](), ""), paths)

	defaults := map[string]string{}
	for _, row := range settings.Rows() {
		d := described[row.Path]
		require.NotNil(t, d, row.Path)
		start, err := settings.Default(row.Path)
		require.NoError(t, err, row.Path)
		defaults[row.Path] = string(start)

		assert.Equal(t, row.Says, d.GetDescription(), row.Path)
		assert.ElementsMatch(t, row.Words, d.GetAllowedValues(), row.Path)
		assert.EqualValues(t, row.Longest, d.GetMaxLength(), row.Path)
		assert.JSONEq(t, string(start), d.GetDefaultJson(), row.Path)
		if row.Bounds == nil {
			assert.Nil(t, d.Minimum, row.Path)
			assert.Nil(t, d.Maximum, row.Path)
			continue
		}
		require.NotNil(t, d.Minimum, row.Path)
		require.NotNil(t, d.Maximum, row.Path)
		assert.Equal(t, row.Bounds.Least, d.GetMinimum(), row.Path)
		assert.Equal(t, row.Bounds.Most, d.GetMaximum(), row.Path)
	}

	_, version := s.read(t, cora)
	for _, row := range settings.Rows() {
		saved, err := s.change(t, cora, settingsOnly(row.Path, defaults[row.Path]), version, false)
		if !assert.NoError(t, err, "the default of %s", row.Path) {
			continue
		}
		version = saved.GetVersion()
		// The rule a company starts with is kept as it was sent, so an empty list of it may be none.
		if !strings.HasPrefix(row.Path, "ways.default_rule.") {
			assert.JSONEq(t, defaults[row.Path], settingsAt(t, saved.GetSettingsJson(), row.Path), row.Path)
		}
	}
	for _, row := range settings.Rows() {
		for _, value := range settingsOutside(row, described[row.Path].GetKind()) {
			_, err := s.change(t, cora, settingsOnly(row.Path, value), version, false)
			if assert.Error(t, err, "%s was %s", row.Path, value) {
				assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err), "%s was %s: %v", row.Path, value, err)
				assert.ErrorContains(t, err, row.Path)
			}
		}
	}
	_, after := s.read(t, cora)
	assert.Equal(t, version, after, "nothing that was refused was stored")
}

func TestAnOwnerChangesTheWays(t *testing.T) {
	t.Parallel()
	s := newSettingsServer(t)
	cora, dora, bob := s.owner(t), s.person(t, settingsConsole, "dora"), s.person(t, settingsShop, "bob")
	olive := s.person(t, settingsShop, "olive", func(c *jwt.Claims) { c.Tenant, c.TenantRole = "acme", "owner" })
	now := identity.NowMs()
	s.write(t, settingsShop, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ('acme', $1, 'Acme', 'claimed', $2, $2)`, now)
	s.write(t, settingsShop, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, duties, status, created_at_ms, updated_at_ms)
		VALUES ('olive-at-acme', $1, 'acme', 'olive', 'olive-address', 'added', 'owner', '{}', 'active', $2, $2)`, now)
	s.write(t, settingsShop, `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, admins_may_change, version, updated_by, updated_at_ms)
		VALUES ($1, 'acme', '{"ways":["passkey"]}', '{}', '{members.ways}', 1, 'olive', $2)`, now)

	ways, version := s.read(t, cora)
	require.Contains(t, ways.Allowed, identity.WayPasskey)

	// Neither of these two reaches the handler: the change is one that would be stored.
	for _, refused := range []struct {
		name    string
		by      http.Header
		project string // Whose audit list says so: the one the call came to.
		reason  refusal.Reason
	}{
		{"a member of the product", bob, settingsShop, refusal.CallerProjectRole},
		{"somebody of the console with no part in the product", dora, settingsConsole, refusal.CallerNotOfProject},
	} {
		_, err := s.change(t, refused.by, settingsChange(t, settingsWithout(ways, identity.WayPhoneCode)), version, false)
		requireSettingsRefused(t, err, connect.CodePermissionDenied, "")
		lines := s.noted(t, refused.project, "call_refused")
		require.Len(t, lines, 1, refused.name)
		assert.Contains(t, lines[0], strconv.Quote(string(refused.reason)), refused.name)
	}
	same, at := s.read(t, cora)
	assert.Equal(t, ways, same)
	assert.Equal(t, version, at)
	for _, project := range []string{settingsShop, settingsConsole} {
		for _, line := range s.noted(t, project, "project_settings_updated") {
			assert.Contains(t, line, `"actor": "system"`, "only the server's own set-up changed the settings of "+project)
		}
	}

	_, err := s.change(t, cora, `{"phone":{}}`, version, false)
	requireSettingsRefused(t, err, connect.CodeInvalidArgument, `"phone"`)

	start := func() error {
		_, err := settingsSend(t, s.visitor(settingsShop), s.web.StartProof, &identitypb.StartProofRequest{
			Use: identitypb.ProofUse_PROOF_USE_SIGN_IN, Way: identitypb.Way_WAY_PASSKEY,
		})
		return err
	}
	require.NoError(t, start(), "the way is still on")

	less := settingsChange(t, settingsWithout(ways, identity.WayPasskey))
	tried, err := s.change(t, cora, less, version, true)
	require.NoError(t, err)
	assert.EqualValues(t, 1, tried.GetTenantsLeftWithoutAWay(), "Acme takes a passkey and nothing else")
	assert.Equal(t, version, tried.GetVersion())
	_, err = s.change(t, cora, less, version, false)
	requireSettingsRefused(t, err, connect.CodeFailedPrecondition, "")

	rule, err := settingsSend(t, olive, s.web.GetTenantRule, &identitypb.GetTenantRuleRequest{TenantId: "acme"})
	require.NoError(t, err)
	next := rule.GetRule()
	require.Equal(t, []identitypb.Way{identitypb.Way_WAY_PASSKEY}, next.GetMembers().GetWays())
	next.Members.Ways = append(next.Members.Ways, identitypb.Way_WAY_EMAIL_CODE)
	changed, err := settingsSend(t, olive, s.web.SetTenantRule, &identitypb.SetTenantRuleRequest{
		TenantId: "acme", Rule: next, ExpectedVersion: next.GetVersion(),
	})
	require.NoError(t, err)
	require.True(t, changed.GetSaved())

	tried, err = s.change(t, cora, less, version, true)
	require.NoError(t, err)
	assert.Zero(t, tried.GetTenantsLeftWithoutAWay())
	assert.Equal(t, version, tried.GetVersion())
	require.NoError(t, start(), "a try changes nothing")

	saved, err := s.change(t, cora, less, version, false)
	require.NoError(t, err)
	assert.Equal(t, version+1, saved.GetVersion())
	assert.Zero(t, saved.GetTenantsLeftWithoutAWay())
	stored, at := s.read(t, cora)
	assert.NotContains(t, stored.Allowed, identity.WayPasskey)
	assert.Equal(t, saved.GetVersion(), at)

	requireSettingsRefused(t, start(), connect.CodeFailedPrecondition, "This way of signing in is not turned on here.")
}

func TestTheStaffMakesANewKey(t *testing.T) {
	t.Parallel()
	s := newSettingsServer(t)
	cora, ann := s.owner(t), s.person(t, settingsStaff, "ann")
	s.write(t, settingsStaff, `INSERT INTO platform_admin_grants (project_id, user_id, created_at_ms) VALUES ($1, 'ann', $2)`, identity.NowMs())

	ways, version := s.read(t, cora)
	ways.AddressesKept, ways.OwnAddresses = "digest_of_work", "public_mail"
	ways.AddressInTokens, ways.AddressesListed = false, false
	_, err := s.change(t, cora, settingsChange(t, ways), version, false)
	require.NoError(t, err)

	newKey := func(value string) (*identitypb.AdminSetProjectSecretResponse, error) {
		return settingsSend(t, ann, s.web.AdminSetProjectSecret, &identitypb.AdminSetProjectSecretRequest{
			ProjectId: settingsShop, Name: settings.SecretAddressKey, Value: value,
		})
	}
	before := identity.NowMs()
	made, err := newKey("")
	require.NoError(t, err)
	assert.Equal(t, settings.SecretAddressKey, made.GetSecret().GetName())
	assert.True(t, made.GetSecret().GetSet())
	assert.GreaterOrEqual(t, made.GetSecret().GetSetAtMs(), before)

	var text string
	require.NoError(t, s.db.QueryRow(identity.WithProject(t.Context(), identity.Project{ID: settingsShop}),
		`SELECT config_json::text FROM projects WHERE id = $1`, settingsShop).Scan(&text))
	var stored struct {
		Keys settings.AddressKeys `json:"address_keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &stored))
	require.EqualValues(t, 2, stored.Keys.Version)
	key, err := s.secrets.OpenRecordSecret(settingsShop, "address_keys:2", stored.Keys.KeyEnc)
	require.NoError(t, err)

	kept := s.kept(t)
	assert.Contains(t, kept, "project_settings_updated", "the audit list says that somebody did it")
	assert.Contains(t, kept, "address_keys")
	for _, secret := range []string{key, stored.Keys.KeyEnc, stored.Keys.BeforeKeyEnc} {
		require.NotEmpty(t, secret)
		assert.NotContains(t, made.String(), secret)
		assert.NotContains(t, kept, secret)
	}

	_, err = newKey("")
	requireSettingsRefused(t, err, connect.CodeFailedPrecondition, "")

	const chosen = "a-key-that-somebody-chose"
	_, err = newKey(chosen)
	requireSettingsRefused(t, err, connect.CodeInvalidArgument, "Send no value.")
	assert.NotContains(t, err.Error(), chosen)
	require.NotEmpty(t, s.logs.All())
	assert.NotContains(t, s.kept(t), chosen)
}
