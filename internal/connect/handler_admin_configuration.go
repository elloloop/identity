package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

// The configuration reference RPCs let a host build its own admin screens
// from the API alone. They are operator RPCs like the rest of this surface:
// h.controlAdmin is nil without a control plane, which yields Unimplemented.

// AdminDescribeProjectSettings returns the catalog of everything a project's
// config_json can hold. Operator-only.
func (h *IdentityHandler) AdminDescribeProjectSettings(
	ctx context.Context,
	req *connect.Request[identitypb.AdminDescribeProjectSettingsRequest],
) (*connect.Response[identitypb.AdminDescribeProjectSettingsResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	catalog, err := h.controlAdmin.AdminDescribeProjectSettings(ctx, operatorCredentials(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	out := &identitypb.AdminDescribeProjectSettingsResponse{
		Sections: make([]*identitypb.ProjectSettingsSection, 0, len(catalog.Sections)),
		Settings: make([]*identitypb.ProjectSettingDescriptor, 0, len(catalog.Settings)),
	}
	for _, s := range catalog.Sections {
		out.Sections = append(out.Sections, &identitypb.ProjectSettingsSection{
			Name:                              s.Name,
			Description:                       s.Description,
			MemberEditable:                    s.MemberEditable,
			OperatorOnlyWithProductGuardrails: s.OperatorOnlyWithProductGuardrails,
		})
	}
	for _, s := range catalog.Settings {
		out.Settings = append(out.Settings, projectSettingToProto(s))
	}
	return connect.NewResponse(out), nil
}

// AdminGetServerSettings returns the server's GATEWAY_* settings with the
// values in use, secrets withheld. Operator-only.
func (h *IdentityHandler) AdminGetServerSettings(
	ctx context.Context,
	req *connect.Request[identitypb.AdminGetServerSettingsRequest],
) (*connect.Response[identitypb.AdminGetServerSettingsResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	settings, err := h.controlAdmin.AdminGetServerSettings(ctx, operatorCredentials(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	out := make([]*identitypb.ServerSetting, 0, len(settings))
	for _, s := range settings {
		out = append(out, &identitypb.ServerSetting{
			Name:               s.Name,
			Kind:               serverSettingKinds[s.Type],
			DefaultValue:       s.Default,
			DefaultComputed:    s.DefaultComputed,
			Required:           s.Required,
			Description:        s.Description,
			Category:           s.Category,
			Value:              s.Value,
			Redacted:           s.Redacted,
			IsSet:              s.IsSet,
			DiffersFromDefault: s.DiffersFromDefault,
		})
	}
	return connect.NewResponse(&identitypb.AdminGetServerSettingsResponse{Settings: out}), nil
}

// AdminListProjects pages through the server's projects. Operator-only.
func (h *IdentityHandler) AdminListProjects(
	ctx context.Context,
	req *connect.Request[identitypb.AdminListProjectsRequest],
) (*connect.Response[identitypb.AdminListProjectsResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	page, err := h.controlAdmin.AdminListProjects(ctx, operatorCredentials(req.Header()), req.Msg.Limit, req.Msg.Cursor)
	if err != nil {
		return nil, toConnectError(err)
	}
	out := make([]*identitypb.AdminProjectSummary, 0, len(page.Projects))
	for _, p := range page.Projects {
		out = append(out, &identitypb.AdminProjectSummary{
			ProjectId:         p.ID,
			Name:              p.Name,
			Status:            p.Status,
			StorageScopeId:    p.StorageScopeID,
			CreatedAt:         msToTimestamp(p.CreatedAtMs),
			UpdatedAt:         msToTimestamp(p.UpdatedAtMs),
			ConfigVersion:     p.ConfigVersion,
			PrimaryAuthDomain: p.PrimaryAuthDomain,
		})
	}
	return connect.NewResponse(&identitypb.AdminListProjectsResponse{Projects: out, NextCursor: page.NextCursor}), nil
}

// projectSettingKinds, projectSettingFormats and serverSettingKinds map the
// service's and the config package's value types onto the wire enums. A value
// with no entry goes out UNSPECIFIED, which the handler tests refuse.
var (
	projectSettingKinds = map[service.SettingKind]identitypb.SettingKind{
		service.SettingKindBoolean:    identitypb.SettingKind_SETTING_KIND_BOOLEAN,
		service.SettingKindInteger:    identitypb.SettingKind_SETTING_KIND_INTEGER,
		service.SettingKindString:     identitypb.SettingKind_SETTING_KIND_STRING,
		service.SettingKindStringList: identitypb.SettingKind_SETTING_KIND_STRING_LIST,
	}
	projectSettingFormats = map[service.SettingFormat]identitypb.SettingFormat{
		service.SettingFormatEmail:       identitypb.SettingFormat_SETTING_FORMAT_EMAIL,
		service.SettingFormatDomain:      identitypb.SettingFormat_SETTING_FORMAT_DOMAIN,
		service.SettingFormatHostname:    identitypb.SettingFormat_SETTING_FORMAT_HOSTNAME,
		service.SettingFormatOrigin:      identitypb.SettingFormat_SETTING_FORMAT_ORIGIN,
		service.SettingFormatURL:         identitypb.SettingFormat_SETTING_FORMAT_URL,
		service.SettingFormatHTTPSURL:    identitypb.SettingFormat_SETTING_FORMAT_HTTPS_URL,
		service.SettingFormatCallingCode: identitypb.SettingFormat_SETTING_FORMAT_CALLING_CODE,
		service.SettingFormatUUID:        identitypb.SettingFormat_SETTING_FORMAT_UUID,
	}
	serverSettingKinds = map[config.SettingType]identitypb.SettingKind{
		config.SettingTypeBoolean: identitypb.SettingKind_SETTING_KIND_BOOLEAN,
		config.SettingTypeInteger: identitypb.SettingKind_SETTING_KIND_INTEGER,
		config.SettingTypeNumber:  identitypb.SettingKind_SETTING_KIND_NUMBER,
		config.SettingTypeString:  identitypb.SettingKind_SETTING_KIND_STRING,
	}
)

func projectSettingToProto(s service.ProjectSetting) *identitypb.ProjectSettingDescriptor {
	out := &identitypb.ProjectSettingDescriptor{
		Path:           s.Path,
		Section:        s.Section,
		Kind:           projectSettingKinds[s.Kind],
		Description:    s.Description,
		AllowedValues:  s.AllowedValues,
		Minimum:        s.Minimum,
		Maximum:        s.Maximum,
		MaxLength:      s.MaxLength,
		DefaultJson:    s.DefaultJSON,
		Format:         projectSettingFormats[s.Format],
		Secret:         s.Secret,
		SetByRpc:       s.SetByRPC,
		MemberEditable: s.MemberEditable,
		Keys:           make([]*identitypb.ProjectSettingKey, 0, len(s.Keys)),
	}
	for _, k := range s.Keys {
		out.Keys = append(out.Keys, &identitypb.ProjectSettingKey{
			Path:          k.Path,
			Description:   k.Description,
			Format:        projectSettingFormats[k.Format],
			AllowedValues: k.AllowedValues,
		})
	}
	return out
}
