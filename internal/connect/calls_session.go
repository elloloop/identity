package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/session"
)

// sessionCalls serves the calls about who is signed in: renewing, listing and ending sessions, the caller's companies,
// and signing in on a new device with a QR code.
type sessionCalls struct {
	sessions *session.Service
}

// RefreshToken trades a refresh token for a new one and an access token, for one company or for none.
func (c sessionCalls) RefreshToken(ctx context.Context, req *connect.Request[identitypb.RefreshTokenRequest]) (*connect.Response[identitypb.RefreshTokenResponse], error) {
	renewed, err := c.sessions.Renew(ctx, session.Renewal{
		Token:    req.Msg.GetRefreshToken(),
		TenantID: req.Msg.GetTenantId(),
		PastRule: req.Msg.GetBreakGlass(),
	})
	if err != nil {
		return nil, entryRefused(err, req.Msg.GetNewerReasons())
	}
	return unstored(&identitypb.RefreshTokenResponse{
		User:         accountProto(renewed.User, ""),
		AccessToken:  renewed.AccessToken,
		RefreshToken: renewed.RefreshToken,
		Opens:        opensProto(renewed.Opens),
	}), nil
}

// Logout ends the session a refresh token is of, and for a non-human identity the session of its access token.
func (c sessionCalls) Logout(ctx context.Context, req *connect.Request[identitypb.LogoutRequest]) (*connect.Response[identitypb.LogoutResponse], error) {
	if err := c.sessions.SignOut(ctx, req.Msg.GetRefreshToken()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.LogoutResponse{}), nil
}

// SignOutEverywhere ends every session of the caller.
func (c sessionCalls) SignOutEverywhere(ctx context.Context, req *connect.Request[identitypb.SignOutEverywhereRequest]) (*connect.Response[identitypb.SignOutEverywhereResponse], error) {
	ended, err := c.sessions.SignOutEverywhere(ctx, req.Msg.GetPassword())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SignOutEverywhereResponse{RevokedCount: intToProtoInt32(ended)}), nil
}

// RevokeAllSessions is SignOutEverywhere under its other name.
func (c sessionCalls) RevokeAllSessions(ctx context.Context, req *connect.Request[identitypb.RevokeAllSessionsRequest]) (*connect.Response[identitypb.RevokeAllSessionsResponse], error) {
	ended, err := c.sessions.SignOutEverywhere(ctx, req.Msg.GetPassword())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeAllSessionsResponse{RevokedCount: intToProtoInt32(ended)}), nil
}

// RevokeSession ends one of the caller's sessions.
func (c sessionCalls) RevokeSession(ctx context.Context, req *connect.Request[identitypb.RevokeSessionRequest]) (*connect.Response[identitypb.RevokeSessionResponse], error) {
	if err := c.sessions.Revoke(ctx, req.Msg.GetSessionId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeSessionResponse{}), nil
}

// ListMySessions lists the caller's sessions, the last used first.
func (c sessionCalls) ListMySessions(ctx context.Context, _ *connect.Request[identitypb.ListMySessionsRequest]) (*connect.Response[identitypb.ListMySessionsResponse], error) {
	listed, err := c.sessions.List(ctx)
	if err != nil {
		return nil, err
	}
	sessions := make([]*identitypb.Session, len(listed))
	for i, one := range listed {
		sessions[i] = listedProto(one)
	}
	return connect.NewResponse(&identitypb.ListMySessionsResponse{Sessions: sessions}), nil
}

// ListMyTenants lists the companies the caller belongs to, with what each would still ask of this session, and what
// their own space would.
func (c sessionCalls) ListMyTenants(ctx context.Context, _ *connect.Request[identitypb.ListMyTenantsRequest]) (*connect.Response[identitypb.ListMyTenantsResponse], error) {
	places, own, err := c.sessions.Mine(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListMyTenantsResponse{Tenants: placesProto(places), OwnSteps: stepsProto(own)}), nil
}

// EndTenantVisits signs one person, or everybody the caller stands over, out of the company and of nothing else.
func (c sessionCalls) EndTenantVisits(ctx context.Context, req *connect.Request[identitypb.EndTenantVisitsRequest]) (*connect.Response[identitypb.EndTenantVisitsResponse], error) {
	ended, err := c.sessions.EndVisits(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.EndTenantVisitsResponse{VisitsEnded: intToProtoInt32(ended)}), nil
}

// InitiateQrLogin begins a sign-in on a new device.
func (c sessionCalls) InitiateQrLogin(ctx context.Context, req *connect.Request[identitypb.InitiateQrLoginRequest]) (*connect.Response[identitypb.InitiateQrLoginResponse], error) {
	agent := req.Msg.GetUserAgent()
	if agent == "" {
		agent = identity.CallerOf(ctx).UserAgent
	}
	started, err := c.sessions.StartQR(ctx, req.Msg.GetDeviceInfo(), agent)
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.InitiateQrLoginResponse{
		SessionId:  started.SessionID,
		QrUrl:      started.URL,
		ExpiresIn:  intToProtoInt32(int(started.ExpiresIn)),
		PollSecret: started.PollSecret,
		Number:     started.Number,
	}), nil
}

// GetQrLoginSession shows a signed-in person what a QR code would let in. The number is on the new device alone, and
// the answer has no field for it.
func (c sessionCalls) GetQrLoginSession(ctx context.Context, req *connect.Request[identitypb.GetQrLoginSessionRequest]) (*connect.Response[identitypb.GetQrLoginSessionResponse], error) {
	shown, err := c.sessions.ShowQR(ctx, req.Msg.GetSessionId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetQrLoginSessionResponse{
		Status:        qrLoginStatusToProto(shown.Status),
		NewDeviceInfo: shown.DeviceInfo,
		NewDeviceIp:   shown.DeviceIP,
		ExpiresAt:     msToTimestamp(shown.ExpiresAtMs),
	}), nil
}

// ApproveQrLogin lets a new device in, or turns it away.
func (c sessionCalls) ApproveQrLogin(ctx context.Context, req *connect.Request[identitypb.ApproveQrLoginRequest]) (*connect.Response[identitypb.ApproveQrLoginResponse], error) {
	status, err := c.sessions.DecideQR(ctx, req.Msg.GetSessionId(), req.Msg.GetApprove(), req.Msg.GetNumber())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ApproveQrLoginResponse{Status: qrLoginStatusToProto(status)}), nil
}

// PollQrLogin tells the new device where its request stands, and signs it in once it was approved.
func (c sessionCalls) PollQrLogin(ctx context.Context, req *connect.Request[identitypb.PollQrLoginRequest]) (*connect.Response[identitypb.PollQrLoginResponse], error) {
	polled, err := c.sessions.PollQR(ctx, req.Msg.GetSessionId(), req.Msg.GetPollSecret())
	if err != nil {
		return nil, err
	}
	answer := &identitypb.PollQrLoginResponse{Status: qrLoginStatusToProto(polled.Status)}
	if in := polled.SignedIn; in != nil {
		answer.User = accountProto(polled.User, "")
		answer.AccessToken = in.AccessToken
		answer.RefreshToken = in.RefreshToken
		answer.ExpiresIn = intToProtoInt32(int(in.ExpiresIn))
		answer.Opens = opensProto(in.Opens)
	}
	return unstored(answer), nil
}

// unstored is an answer with a token or another secret in it, which nothing on its way may keep.
func unstored[T any](answer *T) *connect.Response[T] {
	resp := connect.NewResponse(answer)
	resp.Header().Set("Cache-Control", "no-store")
	return resp
}
