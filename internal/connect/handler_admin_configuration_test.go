package connect

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

// ListProjects pages s.listed, which a test keeps in id order.
func (s *adminControlStore) ListProjects(_ context.Context, afterID string, limit int) ([]*service.ProjectSummary, error) {
	var page []*service.ProjectSummary
	for _, p := range s.listed {
		if p.ID > afterID && len(page) < limit {
			page = append(page, p)
		}
	}
	return page, nil
}

// callConfigurationRPCs calls each configuration reference RPC with secret
// and returns the errors by RPC name.
func callConfigurationRPCs(client identityconnectgen.IdentityServiceClient, secret string) map[string]error {
	ctx := context.Background()
	errs := map[string]error{}
	_, errs["AdminDescribeProjectSettings"] = client.AdminDescribeProjectSettings(ctx, withAdminSecret(&identitypb.AdminDescribeProjectSettingsRequest{}, secret))
	_, errs["AdminGetServerSettings"] = client.AdminGetServerSettings(ctx, withAdminSecret(&identitypb.AdminGetServerSettingsRequest{}, secret))
	_, errs["AdminListProjects"] = client.AdminListProjects(ctx, withAdminSecret(&identitypb.AdminListProjectsRequest{}, secret))
	return errs
}

func TestAdminConfigurationRPCs_NoControlPlane_Unimplemented(t *testing.T) {
	t.Parallel()
	for rpc, err := range callConfigurationRPCs(startAdminServer(t, nil), handlerAdminSecret) {
		t.Run(rpc, func(t *testing.T) { requireCode(t, err, connect.CodeUnimplemented) })
	}
}

func TestAdminConfigurationRPCs_NoSecretConfigured_Unimplemented(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc("")
	svc.WithServerConfig(testConfig())
	for rpc, err := range callConfigurationRPCs(startAdminServer(t, svc), "anything") {
		t.Run(rpc, func(t *testing.T) { requireCode(t, err, connect.CodeUnimplemented) })
	}
}

func TestAdminConfigurationRPCs_WrongSecret_Denied(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	svc.WithServerConfig(testConfig())
	client := startAdminServer(t, svc)
	for name, secret := range map[string]string{"wrong": "nope", "missing": ""} {
		for rpc, err := range callConfigurationRPCs(client, secret) {
			t.Run(name+"/"+rpc, func(t *testing.T) { requireCode(t, err, connect.CodePermissionDenied) })
		}
	}
}

// A tenant_operator key opens the tenant operations and nothing else.
func TestAdminConfigurationRPCs_TenantOperatorKey_Denied(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	svc.WithServerConfig(testConfig())
	client := startAdminServer(t, svc)
	ctx := context.Background()
	const key = "ok_public.secret"

	_, err := client.AdminDescribeProjectSettings(ctx, withTenantOperatorKey(&identitypb.AdminDescribeProjectSettingsRequest{}, key))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminGetServerSettings(ctx, withTenantOperatorKey(&identitypb.AdminGetServerSettingsRequest{}, key))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminListProjects(ctx, withTenantOperatorKey(&identitypb.AdminListProjectsRequest{}, key))
	requireCode(t, err, connect.CodePermissionDenied)
}

// The response carries the service's catalog whole: every field of every
// section, setting and key, with each kind and format on the wire.
func TestAdminDescribeProjectSettings_Handler(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()

	resp, err := client.AdminDescribeProjectSettings(ctx, withAdminSecret(&identitypb.AdminDescribeProjectSettingsRequest{}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminDescribeProjectSettings: %v", err)
	}
	want, err := svc.AdminDescribeProjectSettings(ctx, service.OperatorCredentials{AdminSecret: handlerAdminSecret})
	if err != nil {
		t.Fatal(err)
	}

	if len(resp.Msg.GetSections()) != len(want.Sections) || len(resp.Msg.GetSettings()) != len(want.Settings) {
		t.Fatalf("got %d sections and %d settings, want %d and %d",
			len(resp.Msg.GetSections()), len(resp.Msg.GetSettings()), len(want.Sections), len(want.Settings))
	}
	for i, section := range resp.Msg.GetSections() {
		w := want.Sections[i]
		if section.GetName() != w.Name || section.GetDescription() != w.Description ||
			section.GetMemberEditable() != w.MemberEditable ||
			section.GetOperatorOnlyWithProductGuardrails() != w.OperatorOnlyWithProductGuardrails {
			t.Errorf("section %d = %v, want %+v", i, section, w)
		}
	}

	methods := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService").Methods()
	for i, got := range resp.Msg.GetSettings() {
		w := want.Settings[i]
		if got.GetKind() == identitypb.SettingKind_SETTING_KIND_UNSPECIFIED || got.GetKind() != projectSettingKinds[w.Kind] {
			t.Errorf("%s: kind %v for service kind %d", w.Path, got.GetKind(), w.Kind)
		}
		if (w.Format != service.SettingFormatNone) != (got.GetFormat() != identitypb.SettingFormat_SETTING_FORMAT_UNSPECIFIED) ||
			got.GetFormat() != projectSettingFormats[w.Format] {
			t.Errorf("%s: format %v for service format %d", w.Path, got.GetFormat(), w.Format)
		}
		if got.GetPath() != w.Path || got.GetSection() != w.Section || got.GetDescription() != w.Description ||
			!slices.Equal(got.GetAllowedValues(), w.AllowedValues) || got.GetMaxLength() != w.MaxLength ||
			got.GetDefaultJson() != w.DefaultJSON || got.GetSecret() != w.Secret ||
			got.GetSetByRpc() != w.SetByRPC || got.GetMemberEditable() != w.MemberEditable {
			t.Errorf("%s: got %v, want %+v", w.Path, got, w)
		}
		if !sameBound(got.Minimum, w.Minimum) || !sameBound(got.Maximum, w.Maximum) {
			t.Errorf("%s: bounds %v..%v, want %v..%v", w.Path, got.Minimum, got.Maximum, w.Minimum, w.Maximum)
		}
		if len(got.GetKeys()) != len(w.Keys) {
			t.Fatalf("%s: %d keys, want %d", w.Path, len(got.GetKeys()), len(w.Keys))
		}
		for j, key := range got.GetKeys() {
			wk := w.Keys[j]
			if key.GetPath() != wk.Path || key.GetDescription() != wk.Description ||
				key.GetFormat() != projectSettingFormats[wk.Format] || !slices.Equal(key.GetAllowedValues(), wk.AllowedValues) {
				t.Errorf("%s: key %d = %v, want %+v", w.Path, j, key, wk)
			}
		}
		// A secret names the RPC that sets it, and that RPC exists.
		if got.GetSecret() && methods.ByName(protoreflect.Name(got.GetSetByRpc())) == nil {
			t.Errorf("%s: set_by_rpc %q is not an IdentityService RPC", w.Path, got.GetSetByRpc())
		}
	}
}

func sameBound(got, want *int64) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	return *got == *want
}

// Every kind and format the service and the config package can name has a
// value on the wire, so none goes out UNSPECIFIED.
func TestSettingEnums_EveryValueIsOnTheWire(t *testing.T) {
	t.Parallel()
	for _, kind := range []service.SettingKind{
		service.SettingKindBoolean, service.SettingKindInteger, service.SettingKindString, service.SettingKindStringList,
	} {
		if projectSettingKinds[kind] == identitypb.SettingKind_SETTING_KIND_UNSPECIFIED {
			t.Errorf("service kind %d has no wire value", kind)
		}
	}
	for _, format := range []service.SettingFormat{
		service.SettingFormatEmail, service.SettingFormatDomain, service.SettingFormatHostname, service.SettingFormatOrigin,
		service.SettingFormatURL, service.SettingFormatHTTPSURL, service.SettingFormatCallingCode, service.SettingFormatUUID,
	} {
		if projectSettingFormats[format] == identitypb.SettingFormat_SETTING_FORMAT_UNSPECIFIED {
			t.Errorf("service format %d has no wire value", format)
		}
	}
	if len(projectSettingFormats) != len(identitypb.SettingFormat_name)-1 {
		t.Errorf("%d formats are mapped, the proto declares %d", len(projectSettingFormats), len(identitypb.SettingFormat_name)-1)
	}
	for _, typ := range []config.SettingType{
		config.SettingTypeBoolean, config.SettingTypeInteger, config.SettingTypeNumber, config.SettingTypeString,
	} {
		if serverSettingKinds[typ] == identitypb.SettingKind_SETTING_KIND_UNSPECIFIED {
			t.Errorf("config type %q has no wire value", typ)
		}
	}
}

// serverSettingsConfig is a server configuration built in code, as an
// embedding host builds one: two secrets, a public string, an integer and a
// boolean away from their defaults, and an integer at its default.
func serverSettingsConfig() *config.Config {
	return &config.Config{
		AdminAPISecret:       handlerAdminSecret,
		PostgresDSN:          "postgres://identity:dsn-password@db.example.com:5432/identity",
		JWTIssuer:            "https://id.example.com",
		JWTExpirySeconds:     600,
		CookieSecure:         true,
		RefreshExpirySeconds: 604800,
	}
}

func TestAdminGetServerSettings_Handler(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	cfg := serverSettingsConfig()
	svc.WithServerConfig(cfg)
	client := startAdminServer(t, svc)

	resp, err := client.AdminGetServerSettings(context.Background(), withAdminSecret(&identitypb.AdminGetServerSettingsRequest{}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminGetServerSettings: %v", err)
	}
	want := cfg.ServerSettings()
	if len(resp.Msg.GetSettings()) != len(want) || len(want) == 0 {
		t.Fatalf("got %d settings, want %d", len(resp.Msg.GetSettings()), len(want))
	}
	byName := map[string]*identitypb.ServerSetting{}
	for i, got := range resp.Msg.GetSettings() {
		w := want[i]
		byName[got.GetName()] = got
		if got.GetKind() == identitypb.SettingKind_SETTING_KIND_UNSPECIFIED || got.GetKind() != serverSettingKinds[w.Type] {
			t.Errorf("%s: kind %v for type %q", w.Name, got.GetKind(), w.Type)
		}
		if got.GetName() != w.Name || got.GetDefaultValue() != w.Default || got.GetDefaultComputed() != w.DefaultComputed ||
			got.GetRequired() != w.Required || got.GetDescription() != w.Description || got.GetCategory() != w.Category ||
			got.GetValue() != w.Value || got.GetRedacted() != w.Redacted || got.GetIsSet() != w.IsSet ||
			got.GetDiffersFromDefault() != w.DiffersFromDefault {
			t.Errorf("%s: got %v, want %+v", w.Name, got, w)
		}
	}

	for name, check := range map[string]func(*identitypb.ServerSetting) bool{
		"GATEWAY_ADMIN_API_SECRET": func(s *identitypb.ServerSetting) bool {
			return s.GetRedacted() && s.GetValue() == "" && s.GetIsSet() && s.GetDiffersFromDefault()
		},
		"GATEWAY_POSTGRES_DSN": func(s *identitypb.ServerSetting) bool {
			return s.GetRedacted() && s.GetValue() == "" && s.GetIsSet()
		},
		"GATEWAY_JWT_ISSUER": func(s *identitypb.ServerSetting) bool {
			return !s.GetRedacted() && s.GetValue() == "https://id.example.com" && s.GetDiffersFromDefault()
		},
		"GATEWAY_JWT_EXPIRY_SECONDS": func(s *identitypb.ServerSetting) bool {
			return !s.GetRedacted() && s.GetValue() == "600" && s.GetDefaultValue() == "900" && s.GetDiffersFromDefault()
		},
		"GATEWAY_COOKIE_SECURE": func(s *identitypb.ServerSetting) bool {
			return !s.GetRedacted() && s.GetValue() == "true" && s.GetIsSet() && s.GetDiffersFromDefault()
		},
		"GATEWAY_REFRESH_EXPIRY_SECONDS": func(s *identitypb.ServerSetting) bool {
			return !s.GetRedacted() && s.GetValue() == s.GetDefaultValue() && !s.GetDiffersFromDefault()
		},
	} {
		if got := byName[name]; got == nil || !check(got) {
			t.Errorf("%s: unexpected %v", name, got)
		}
	}

	// Nothing of either secret is anywhere in the response.
	text := prototext.Format(resp.Msg)
	for _, secret := range []string{handlerAdminSecret, "dsn-password", cfg.PostgresDSN} {
		if strings.Contains(text, secret) {
			t.Errorf("the response holds the secret %q", secret)
		}
	}
}

// A service that was given no server configuration has none to describe.
func TestAdminGetServerSettings_NoServerConfig_Unimplemented(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	_, err := client.AdminGetServerSettings(context.Background(), withAdminSecret(&identitypb.AdminGetServerSettingsRequest{}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
}

func TestAdminListProjects_Handler(t *testing.T) {
	t.Parallel()
	svc, store, _ := newAdminControlSvc(handlerAdminSecret)
	for i := 1; i <= 3; i++ {
		store.listed = append(store.listed, &service.ProjectSummary{
			ID:                fmt.Sprintf("p-%d", i),
			Name:              fmt.Sprintf("Project %d", i),
			Status:            "active",
			StorageScopeID:    fmt.Sprintf("scope-%d", i),
			CreatedAtMs:       int64(i) * 1000,
			UpdatedAtMs:       int64(i)*1000 + 500,
			ConfigVersion:     int64(i),
			PrimaryAuthDomain: fmt.Sprintf("signin-%d.example.com", i),
		})
	}
	client := startAdminServer(t, svc)
	ctx := context.Background()

	first, err := client.AdminListProjects(ctx, withAdminSecret(&identitypb.AdminListProjectsRequest{Limit: 2}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminListProjects: %v", err)
	}
	if len(first.Msg.GetProjects()) != 2 || first.Msg.GetNextCursor() == "" {
		t.Fatalf("first page: %d projects, cursor %q; want 2 and a cursor", len(first.Msg.GetProjects()), first.Msg.GetNextCursor())
	}
	got := first.Msg.GetProjects()[1]
	if got.GetProjectId() != "p-2" || got.GetName() != "Project 2" || got.GetStatus() != "active" ||
		got.GetStorageScopeId() != "scope-2" || got.GetConfigVersion() != 2 ||
		got.GetPrimaryAuthDomain() != "signin-2.example.com" ||
		got.GetCreatedAt().AsTime().UnixMilli() != 2000 || got.GetUpdatedAt().AsTime().UnixMilli() != 2500 {
		t.Fatalf("second project = %v", got)
	}

	second, err := client.AdminListProjects(ctx, withAdminSecret(&identitypb.AdminListProjectsRequest{Limit: 2, Cursor: first.Msg.GetNextCursor()}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("second page: %v", err)
	}
	if len(second.Msg.GetProjects()) != 1 || second.Msg.GetProjects()[0].GetProjectId() != "p-3" || second.Msg.GetNextCursor() != "" {
		t.Fatalf("second page = %v, want p-3 alone and no cursor", second.Msg)
	}

	_, err = client.AdminListProjects(ctx, withAdminSecret(&identitypb.AdminListProjectsRequest{Cursor: "!!!"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeInvalidArgument)
}

func TestAdminListProjects_NoProjects_EmptyPage(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	resp, err := startAdminServer(t, svc).AdminListProjects(context.Background(), withAdminSecret(&identitypb.AdminListProjectsRequest{}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminListProjects: %v", err)
	}
	if len(resp.Msg.GetProjects()) != 0 || resp.Msg.GetNextCursor() != "" {
		t.Fatalf("got %v, want an empty last page", resp.Msg)
	}
}

// The config version travels on both RPCs, and a write that names the
// version it read is refused once another write has landed.
func TestAdminRPCs_ProjectConfigVersion_Handler(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()
	const first, second = `{"anonymous":{"enabled":true}}`, `{"tenants":{"self_service":true}}`
	upsert := func(cfg string, expected *int64) (*connect.Response[identitypb.UpsertProjectConfigResponse], error) {
		return client.UpsertProjectConfig(ctx, withAdminSecret(
			&identitypb.UpsertProjectConfigRequest{ProjectId: "p", ConfigJson: cfg, ExpectedVersion: expected}, handlerAdminSecret))
	}
	read := func() *identitypb.GetProjectConfigResponse {
		t.Helper()
		got, err := client.GetProjectConfig(ctx, withAdminSecret(&identitypb.GetProjectConfigRequest{ProjectId: "p"}, handlerAdminSecret))
		if err != nil {
			t.Fatalf("GetProjectConfig: %v", err)
		}
		return got.Msg
	}

	if v := read().GetVersion(); v != 0 {
		t.Fatalf("a config never written is at version %d, want 0", v)
	}
	// 0 is a version like any other: sent explicitly it guards the first write.
	zero := int64(0)
	up, err := upsert(first, &zero)
	if err != nil || up.Msg.GetVersion() != 1 {
		t.Fatalf("guarded first write: %v, version %d", err, up.Msg.GetVersion())
	}
	if got := read(); got.GetVersion() != 1 || got.GetConfigJson() != first {
		t.Fatalf("after the first write: %v", got)
	}

	// The same expected version again is stale: nothing is written.
	_, err = upsert(second, &zero)
	requireCode(t, err, connect.CodeAborted)
	if got := read(); got.GetVersion() != 1 || got.GetConfigJson() != first {
		t.Fatalf("a refused write changed the config: %v", got)
	}

	// With no expected version the write replaces whatever is stored.
	up, err = upsert(second, nil)
	if err != nil || up.Msg.GetVersion() != 2 || up.Msg.GetConfigJson() != second {
		t.Fatalf("unguarded write: %v, %v", err, up.Msg)
	}
	current := read().GetVersion()
	up, err = upsert(first, &current)
	if err != nil || up.Msg.GetVersion() != 3 {
		t.Fatalf("write at the version just read: %v, version %d", err, up.Msg.GetVersion())
	}
}
