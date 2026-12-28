package connect

import (
	"context"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
)

// projectOpen refuses a session in a suspended project. The host's operator may open one to look into it, and nobody
// is signed in there while they do. It is the first session.Gate.
type projectOpen struct{}

// Enter refuses everybody while the project of the context is suspended.
func (projectOpen) Enter(ctx context.Context, _ *identity.User, _ identity.NewSession) error {
	scope, err := settingsScope(ctx)
	if err != nil {
		return err
	}
	if scope.Suspended {
		return identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such product.")
	}
	return nil
}

// namelessAllowed refuses an account without a name where the project no longer lets people in without one. It is the
// second session.Gate, and it is asked at a renewal too: the session and its refresh token stay as they are, as that
// token is the only way back in such an account has.
type namelessAllowed struct{}

// Enter refuses an anonymous account in a project that has them turned off.
func (namelessAllowed) Enter(ctx context.Context, u *identity.User, _ identity.NewSession) error {
	if !u.IsAnonymous {
		return nil
	}
	scope, err := settingsScope(ctx)
	if err != nil {
		return err
	}
	if !scope.Anonymous.Enabled {
		return identity.Refuse(connect.CodePermissionDenied, refusal.AnonymousDisabled, "This product no longer lets people in without a name.")
	}
	return nil
}

// Keeps returns how the project of the context keeps sessions. It is session.Deps.Settings.
func (p projectSettings) Keeps(ctx context.Context) (session.Settings, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return session.Settings{}, err
	}
	policy := scope.AuthPolicy(p.cfg)
	return session.Settings{
		OwnTokenSeconds: int64(policy.AccessTokenExpiry() / time.Second),
		RenewSeconds:    int64(policy.RefreshExpiry() / time.Second),
		QRSeconds:       int64(policy.QRLoginExpiry() / time.Second),
		Issuer:          p.cfg.JWTIssuer,
		Audience:        p.cfg.JWTAudience,
		ProjectAudience: p.cfg.JWTProjectAudience,
		DefaultTenantID: p.cfg.DefaultTenantID,
		TenantTokens:    p.cfg.TenantSelectionEnabled,
		ProvedAddress:   policy.RequireVerifiedEmail(),
		AppBase:         identity.ProjectOf(ctx).Look.LinkBase,
	}, nil
}
