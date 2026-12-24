package identityserver

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/protoadapt"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// grpcBridge adapts identity's Connect service implementation to the
// grpc-go IdentityServiceServer interface. Each method unwraps the plain
// proto request, wraps it in a connect.Request (copying incoming gRPC
// metadata into the request headers so the handler reads client IP,
// user-agent and the authenticated user id the same way it does over
// HTTP), invokes the existing Connect handler, and unwraps the response.
//
// This reuses the one service-layer wiring rather than duplicating
// handler logic: RegisterGRPC and Handler both drive the same
// *identityconnect.IdentityHandler.
//
// The HTTP middleware chain does not run here. Directory, account-proof and
// tenant-operator limits are enforced from the same instances, preserving
// budgets across transports.
type grpcBridge struct {
	identitypb.UnimplementedIdentityServiceServer
	h *identityconnect.IdentityHandler
	// directoryLimits holds the per-IP limit of each directory read, by
	// procedure.
	directoryLimits    map[string]middleware.PathLimit
	accountProofLimits map[string]middleware.PathLimit
	operatorLimits     map[string]middleware.PathLimit
	// nonHumanIdentityLimits holds the per-IP limit of each call of the
	// non-human identity surface, by procedure.
	nonHumanIdentityLimits map[string]middleware.PathLimit
	// oidcLimits are the per-address limits of the OpenID Connect provider's
	// calls, present only when the provider is served.
	oidcLimits            map[string]middleware.PathLimit
	emailPolicyLimit      middleware.PathLimit
	invitationReadLimit   middleware.PathLimit
	invitationSignupLimit middleware.PathLimit
	// adminHelpLimit is RequestAdminHelp's per-IP budget, set only where
	// managed accounts are enabled; without one the call is not throttled
	// here, as over HTTP.
	adminHelpLimit         middleware.PathLimit
	reauthenticationLimits map[string]middleware.PathLimit
	trustedProxies         []*net.IPNet
	projectResolver        service.ProjectResolver
	defaultProjectID       string
	logger                 *zap.Logger
	trust                  grpcTrust
}

// grpcTrust names the x-authenticated-* keys besides the user id that the
// host said its interceptor sets from the verified token, after deleting any
// value the client sent (Options.GRPCTrustAuthTime, GRPCTrustAMR, which
// covers x-authenticated-amr and x-authenticated-recovery-email-id, and
// GRPCTrustSessionID). The bridge drops every other one.
type grpcTrust struct {
	authTime  bool
	amr       bool
	sessionID bool
}

func newGRPCBridge(built *app.Built, logger *zap.Logger, trust grpcTrust) *grpcBridge {
	directoryLimits := make(map[string]middleware.PathLimit, 2)
	for _, procedure := range []string{identityv1connect.IdentityServiceLookupUsersProcedure, identityv1connect.IdentityServiceMatchTenantMemberPhonesProcedure} {
		limit, found := middleware.MatchPathLimit(built.RateLimits, procedure)
		if !found {
			// app.Build always configures these; reaching here means the
			// wiring drifted and the read runs unthrottled on this surface.
			logger.Error("directory_lookup_grpc_unthrottled", zap.String("procedure", procedure))
		}
		directoryLimits[procedure] = limit
	}
	accountProofLimits := make(map[string]middleware.PathLimit, 2)
	for _, procedure := range []string{identityv1connect.IdentityServiceClassifyAccountsProcedure, identityv1connect.IdentityServiceGetManagedChildAuthorizationProcedure} {
		if limit, found := middleware.MatchPathLimit(built.RateLimits, procedure); found {
			accountProofLimits[procedure] = limit
		}
	}
	operatorLimits := make(map[string]middleware.PathLimit, len(app.TenantOperatorProcedures))
	for _, procedure := range app.TenantOperatorProcedures {
		limit, found := middleware.MatchPathLimit(built.RateLimits, procedure)
		if !found {
			// app.Build always configures these; reaching here means the
			// wiring drifted and the procedure runs unthrottled on gRPC.
			logger.Error("tenant_operator_grpc_unthrottled", zap.String("procedure", procedure))
			continue
		}
		operatorLimits[procedure] = limit
	}
	nonHumanIdentityLimits := make(map[string]middleware.PathLimit)
	for _, procedure := range append(slices.Clone(app.NonHumanIdentityAssertionProcedures), app.NonHumanIdentityControlProcedures...) {
		limit, found := middleware.MatchPathLimit(built.RateLimits, procedure)
		if !found {
			// app.Build always configures these; reaching here means the
			// wiring drifted and the call runs unthrottled on gRPC.
			logger.Error("non_human_identity_grpc_unthrottled", zap.String("procedure", procedure))
			continue
		}
		nonHumanIdentityLimits[procedure] = limit
	}
	oidcLimits := make(map[string]middleware.PathLimit, len(app.OIDCProviderProcedures))
	for _, procedure := range app.OIDCProviderProcedures {
		if limit, found := middleware.MatchPathLimit(built.RateLimits, procedure); found {
			oidcLimits[procedure] = limit
		}
	}
	emailPolicyLimit, _ := middleware.MatchPathLimit(built.RateLimits, identityv1connect.IdentityServiceGetProjectEmailDeliveryProcedure)
	invitationReadLimit, _ := middleware.MatchPathLimit(built.RateLimits, identityv1connect.IdentityServiceGetTenantInvitationProcedure)
	invitationSignupLimit, _ := middleware.MatchPathLimit(built.RateLimits, identityv1connect.IdentityServiceSignUpWithTenantInvitationProcedure)
	adminHelpLimit, _ := middleware.MatchPathLimit(built.RateLimits, identityv1connect.IdentityServiceRequestAdminHelpProcedure)
	reauthenticationLimits := make(map[string]middleware.PathLimit, 4)
	for _, procedure := range []string{identityv1connect.IdentityServiceBeginReauthenticationProcedure, identityv1connect.IdentityServiceVerifyReauthenticationProcedure, identityv1connect.IdentityServiceBeginPasskeyEligibilityVerificationProcedure, identityv1connect.IdentityServiceCompletePasskeyEligibilityVerificationProcedure} {
		if limit, ok := middleware.MatchPathLimit(built.RateLimits, procedure); ok {
			reauthenticationLimits[procedure] = limit
		}
	}
	return &grpcBridge{
		accountProofLimits:     accountProofLimits,
		nonHumanIdentityLimits: nonHumanIdentityLimits,
		oidcLimits:             oidcLimits,
		operatorLimits:         operatorLimits,
		emailPolicyLimit:       emailPolicyLimit,
		invitationReadLimit:    invitationReadLimit,
		invitationSignupLimit:  invitationSignupLimit,
		adminHelpLimit:         adminHelpLimit,
		reauthenticationLimits: reauthenticationLimits,
		h:                      built.ConnectHandler,
		directoryLimits:        directoryLimits,
		trustedProxies:         built.TrustedProxies,
		projectResolver:        built.ProjectResolver,
		defaultProjectID:       built.DefaultProjectID,
		logger:                 logger,
		trust:                  trust,
	}
}

// retryAfterMetadataKey carries a throttled call's wait, in whole seconds,
// in the response header metadata — the gRPC counterpart of the HTTP
// Retry-After header.
const retryAfterMetadataKey = "retry-after"

// throttle charges the calling client IP against limit. Over quota it
// answers RESOURCE_EXHAUSTED with the limit's window in retry-after
// metadata, before the RPC runs. The host-wide ceiling is charged first and
// needs no project, so an address over it is refused before the project its
// x-project-key names is looked up: only a caller still within its ceiling
// can cost a lookup.
func (b *grpcBridge) throttle(ctx context.Context, limit middleware.PathLimit) error {
	clientIP := b.clientIP(ctx)
	now := time.Now()
	if limit.AllowHostWide(clientIP, now) && limit.AllowProject(b.throttleScope(ctx), clientIP, now) {
		return nil
	}
	if err := grpc.SetHeader(ctx, metadata.Pairs(retryAfterMetadataKey, strconv.Itoa(limit.RetryAfterSeconds()))); err != nil {
		b.logger.Warn("rate_limit_retry_after_not_sent", zap.String("path", limit.PathPrefix), zap.Error(err))
	}
	b.logger.Info(
		"rate_limit_exceeded",
		zap.String("path", limit.PathPrefix),
		zap.String("tag", limit.Tag),
		zap.String("client_ip", clientIP),
	)
	return status.Error(codes.ResourceExhausted, "rate limit exceeded")
}

// throttleScope is the project a call is charged to, so each project's calls
// spend that project's budget as over HTTP: the scope the call already
// carries, else the one its x-project-key names, else the default project,
// which is where HTTP pins a request that names none. A key that does not
// resolve is charged to the default project's budget too; the call is refused
// later where the project matters.
func (b *grpcBridge) throttleScope(ctx context.Context) *service.ProjectScope {
	if scope := service.ProjectScopeFromContext(ctx); scope != nil {
		return scope
	}
	if key := incomingMetadata(ctx)(middleware.ProjectKeyHeader); key != "" && b.projectResolver != nil {
		if project, err := b.projectResolver.ResolveByCredential(ctx, key); err == nil && project != nil {
			return project.Scope()
		}
	}
	return &service.ProjectScope{ProjectID: b.defaultProjectID}
}

// throttleTenantOperator charges a call to procedure, one of
// app.TenantOperatorProcedures, against the tenant-operator budget when it
// presents a tenant_operator key, as RateLimitMiddleware does on HTTP. A
// call made with the admin secret alone is not counted.
func (b *grpcBridge) throttleTenantOperator(ctx context.Context, procedure string) error {
	limit, ok := b.operatorLimits[procedure]
	if !ok || !limit.Counts(incomingMetadata(ctx)) {
		return nil
	}
	return b.throttle(ctx, limit)
}

// incomingMetadata reads the call's incoming metadata by name, as an HTTP
// header is read: the first value, or "" for none.
func incomingMetadata(ctx context.Context) func(name string) string {
	md, _ := metadata.FromIncomingContext(ctx)
	return func(name string) string {
		if vals := md.Get(name); len(vals) > 0 {
			return vals[0]
		}
		return ""
	}
}

// clientIP attributes a native-gRPC call the way ClientIPMiddleware
// attributes an HTTP request: the transport peer, unless it is a trusted
// proxy, in which case the first untrusted x-forwarded-for hop. "" when the
// transport has no peer address.
func (b *grpcBridge) clientIP(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	var xff []string
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		xff = md.Get("x-forwarded-for")
	}
	return middleware.ResolveClientIP(p.Addr.String(), xff, b.trustedProxies)
}

// invoke runs one Connect handler method behind the gRPC interface. It
// is generic over the request/response message types so every RPC reuses
// the same metadata-copy + error-translation path.
//
// The client IP header is the one piece of metadata never taken from the
// caller: it is set from the transport (clientIP), as ClientIPMiddleware sets
// it on HTTP, so a caller cannot choose the address its rate limits, budgets
// and audit entries are keyed on.
func invoke[Req, Resp any](
	ctx context.Context,
	b *grpcBridge,
	in *Req,
	fn func(context.Context, *connect.Request[Req]) (*connect.Response[Resp], error),
) (*Resp, error) {
	creq := connect.NewRequest(in)
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		for key, vals := range md {
			for _, v := range vals {
				creq.Header().Add(key, v)
			}
		}
	}
	// The handlers fall back to X-Forwarded-For / X-Real-Ip when the client IP
	// header is absent; on gRPC those were copied from the caller's metadata,
	// so they go too. clientIP already honoured a trusted proxy's
	// x-forwarded-for when it resolved the address.
	for _, h := range []string{middleware.ClientIPHeader, "X-Forwarded-For", "X-Real-Ip"} {
		creq.Header().Del(h)
	}
	if ip := b.clientIP(ctx); ip != "" {
		creq.Header().Set(middleware.ClientIPHeader, ip)
	}
	// An interceptor written before a key existed may pass on whatever the
	// client sent for it, so a key reaches the handlers only once the host
	// said its interceptor owns it.
	if !b.trust.sessionID {
		creq.Header().Del(middleware.AuthenticatedSessionIDHeader)
	}
	if !b.trust.authTime {
		creq.Header().Del(middleware.AuthenticatedAuthTimeHeader)
	}
	// A missing amr would read as a session no recovery email opened, so a
	// session whose amr no one vouches for is marked as possibly one, and
	// names no recovery email: a client-chosen one could be an address the
	// account still holds.
	if !b.trust.amr {
		creq.Header().Set(middleware.AuthenticatedAMRHeader, service.AMRUnvouched)
		creq.Header().Del(middleware.AuthenticatedRecoveryEmailIDHeader)
	}
	ctx, err := b.admitVerifiedCaller(ctx, creq.Header().Get(middleware.AuthenticatedUserIDHeader))
	if err != nil {
		return nil, err
	}
	cresp, err := fn(ctx, creq)
	if err != nil {
		return nil, toGRPCError(err)
	}
	return cresp.Msg, nil
}

// nonHumanIdentityCallRefusedMessage is the bridge's answer to a call the
// caller's kind may not make.
const nonHumanIdentityCallRefusedMessage = "this caller may not make this call"

// admitVerifiedCaller holds the caller the host's interceptor verified to what
// its token may do over HTTP. The interceptor passes the token's subject and
// project claim, so the bridge does what the HTTP chain does with them: it
// resolves the project (the x-project-key credential, else the default
// project), refuses a token issued for another project, and reads the
// caller's kind and role from its account in that project to hold a non-human
// identity to the calls it may make (middleware.NonHumanIdentityMayCall). A
// caller whose account does not exist in the project is refused, never
// answered as a human.
func (b *grpcBridge) admitVerifiedCaller(ctx context.Context, userID string) (context.Context, error) {
	if userID == "" {
		return ctx, nil
	}
	procedure, _ := grpc.Method(ctx)
	metadataValue := incomingMetadata(ctx)
	if key := metadataValue(middleware.ProjectKeyHeader); key != "" && b.projectResolver != nil {
		scoped, err := b.projectScopeFromKey(ctx, key)
		if err != nil {
			return nil, err
		}
		ctx = scoped
	}
	kind, role, err := b.h.VerifiedCaller(ctx, userID, metadataValue(middleware.AuthenticatedProjectHeader))
	switch {
	case errors.Is(err, service.ErrPermissionDenied):
		return nil, status.Error(codes.PermissionDenied, "access token was issued for a different project")
	case errors.Is(err, service.ErrUnauthenticated):
		return nil, status.Error(codes.Unauthenticated, "the caller's account was not found")
	case err != nil:
		b.logger.Warn("verified_caller_unread", zap.String("procedure", procedure), zap.Error(err))
		return nil, status.Error(codes.Unavailable, "the caller could not be read")
	}
	ctx = middleware.WithVerifiedCaller(ctx, middleware.VerifiedCaller{Kind: kind, Role: role})
	if middleware.CallerMayCall(kind, role, procedure) {
		return ctx, nil
	}
	b.h.RecordRefusedNonHumanIdentityCall(ctx, userID, procedure, b.clientIP(ctx), incomingMetadata(ctx)("user-agent"))
	return nil, status.Error(codes.PermissionDenied, nonHumanIdentityCallRefusedMessage)
}

// toGRPCError converts a Connect handler error into a gRPC status error.
// connect.Code and grpc/codes.Code share the same integer values
// (defined off the same RPC spec), so connect.CodeOf maps directly onto
// the gRPC code. The connect.Error message (which strips the code prefix
// connect.Error.Error() adds) is preserved as the status message, and any
// error details (e.g. the dob_required completion ticket) are carried
// across so native-gRPC clients get the same wire contract.
func toGRPCError(err error) error {
	if err == nil {
		return nil
	}
	code := codes.Code(connect.CodeOf(err))
	var cerr *connect.Error
	if errors.As(err, &cerr) {
		st := status.New(code, cerr.Message())
		for _, d := range cerr.Details() {
			msg, dErr := d.Value()
			if dErr != nil {
				continue
			}
			if withDetails, wErr := st.WithDetails(protoadapt.MessageV1Of(msg)); wErr == nil {
				st = withDetails
			}
		}
		return st.Err()
	}
	return status.Error(code, err.Error())
}

// ─── Authentication ─────────────────────────────────────────────────

func (b *grpcBridge) BeginOAuthLogin(ctx context.Context, in *identitypb.BeginOAuthLoginRequest) (*identitypb.BeginOAuthLoginResponse, error) {
	return invoke(ctx, b, in, b.h.BeginOAuthLogin)
}

func (b *grpcBridge) OAuthLogin(ctx context.Context, in *identitypb.OAuthLoginRequest) (*identitypb.OAuthLoginResponse, error) {
	return invoke(ctx, b, in, b.h.OAuthLogin)
}

func (b *grpcBridge) RedeemOAuthCode(ctx context.Context, in *identitypb.RedeemOAuthCodeRequest) (*identitypb.RedeemOAuthCodeResponse, error) {
	return invoke(ctx, b, in, b.h.RedeemOAuthCode)
}

func (b *grpcBridge) PasswordSignup(ctx context.Context, in *identitypb.PasswordSignupRequest) (*identitypb.PasswordSignupResponse, error) {
	return invoke(ctx, b, in, b.h.PasswordSignup)
}

func (b *grpcBridge) UsernameSignup(ctx context.Context, in *identitypb.UsernameSignupRequest) (*identitypb.UsernameSignupResponse, error) {
	return invoke(ctx, b, in, b.h.UsernameSignup)
}

func (b *grpcBridge) SignUpWithTenantInvitation(ctx context.Context, in *identitypb.SignUpWithTenantInvitationRequest) (*identitypb.SignUpWithTenantInvitationResponse, error) {
	if b.invitationSignupLimit.Limiter == nil {
		return nil, status.Error(codes.Unavailable, "tenant invitation sign-up unavailable")
	}
	if err := b.throttle(ctx, b.invitationSignupLimit); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SignUpWithTenantInvitation)
}

func (b *grpcBridge) PasswordLogin(ctx context.Context, in *identitypb.PasswordLoginRequest) (*identitypb.PasswordLoginResponse, error) {
	return invoke(ctx, b, in, b.h.PasswordLogin)
}

func (b *grpcBridge) CompleteRequiredPasswordChange(ctx context.Context, in *identitypb.CompleteRequiredPasswordChangeRequest) (*identitypb.CompleteRequiredPasswordChangeResponse, error) {
	return invoke(ctx, b, in, b.h.CompleteRequiredPasswordChange)
}

func (b *grpcBridge) SubmitDateOfBirth(ctx context.Context, in *identitypb.SubmitDateOfBirthRequest) (*identitypb.SubmitDateOfBirthResponse, error) {
	return invoke(ctx, b, in, b.h.SubmitDateOfBirth)
}

func (b *grpcBridge) GetProjectEmailDelivery(ctx context.Context, in *identitypb.GetProjectEmailDeliveryRequest) (*identitypb.GetProjectEmailDeliveryResponse, error) {
	if b.emailPolicyLimit.Limiter == nil {
		return nil, status.Error(codes.Unavailable, "project email policy unavailable")
	}
	if err := b.throttle(ctx, b.emailPolicyLimit); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.GetProjectEmailDelivery)
}

func (b *grpcBridge) RequestEmailLoginCode(ctx context.Context, in *identitypb.RequestEmailLoginCodeRequest) (*identitypb.RequestEmailLoginCodeResponse, error) {
	return invoke(ctx, b, in, b.h.RequestEmailLoginCode)
}

func (b *grpcBridge) reauthenticationContext(ctx context.Context, procedure string) (context.Context, error) {
	limit, ok := b.reauthenticationLimits[procedure]
	if !ok || limit.Limiter == nil {
		return nil, status.Error(codes.Unavailable, "reauthentication unavailable")
	}
	if err := b.throttle(ctx, limit); err != nil {
		return nil, err
	}
	return b.accountProofProjectContext(ctx)
}

func (b *grpcBridge) BeginReauthentication(ctx context.Context, in *identitypb.BeginReauthenticationRequest) (*identitypb.BeginReauthenticationResponse, error) {
	ctx, err := b.reauthenticationContext(ctx, identityv1connect.IdentityServiceBeginReauthenticationProcedure)
	if err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.BeginReauthentication)
}

func (b *grpcBridge) VerifyReauthentication(ctx context.Context, in *identitypb.VerifyReauthenticationRequest) (*identitypb.VerifyReauthenticationResponse, error) {
	ctx, err := b.reauthenticationContext(ctx, identityv1connect.IdentityServiceVerifyReauthenticationProcedure)
	if err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.VerifyReauthentication)
}

func (b *grpcBridge) VerifyEmailLoginCode(ctx context.Context, in *identitypb.VerifyEmailLoginCodeRequest) (*identitypb.VerifyEmailLoginCodeResponse, error) {
	return invoke(ctx, b, in, b.h.VerifyEmailLoginCode)
}

func (b *grpcBridge) RequestMagicLink(ctx context.Context, in *identitypb.RequestMagicLinkRequest) (*identitypb.RequestMagicLinkResponse, error) {
	return invoke(ctx, b, in, b.h.RequestMagicLink)
}

func (b *grpcBridge) RedeemMagicLink(ctx context.Context, in *identitypb.RedeemMagicLinkRequest) (*identitypb.RedeemMagicLinkResponse, error) {
	return invoke(ctx, b, in, b.h.RedeemMagicLink)
}

// Client assurance. These MUST be bridged: enforcement reads the
// X-Assurance-Token header, and invoke copies incoming gRPC metadata into
// the Connect headers — so a native-gRPC host with an enforce toggle on
// would otherwise have the gated RPCs deny forever with no way to obtain
// a token from the same surface.
func (b *grpcBridge) CreateAssuranceChallenge(ctx context.Context, in *identitypb.CreateAssuranceChallengeRequest) (*identitypb.CreateAssuranceChallengeResponse, error) {
	return invoke(ctx, b, in, b.h.CreateAssuranceChallenge)
}

func (b *grpcBridge) IssueAssuranceToken(ctx context.Context, in *identitypb.IssueAssuranceTokenRequest) (*identitypb.IssueAssuranceTokenResponse, error) {
	return invoke(ctx, b, in, b.h.IssueAssuranceToken)
}

func (b *grpcBridge) SignInAnonymously(ctx context.Context, in *identitypb.SignInAnonymouslyRequest) (*identitypb.SignInAnonymouslyResponse, error) {
	return invoke(ctx, b, in, b.h.SignInAnonymously)
}

func (b *grpcBridge) UpgradeAnonymousAccount(ctx context.Context, in *identitypb.UpgradeAnonymousAccountRequest) (*identitypb.UpgradeAnonymousAccountResponse, error) {
	return invoke(ctx, b, in, b.h.UpgradeAnonymousAccount)
}

func (b *grpcBridge) RefreshAssuranceToken(ctx context.Context, in *identitypb.RefreshAssuranceTokenRequest) (*identitypb.RefreshAssuranceTokenResponse, error) {
	return invoke(ctx, b, in, b.h.RefreshAssuranceToken)
}

// ─── Session / Token ────────────────────────────────────────────────

func (b *grpcBridge) GetCurrentUser(ctx context.Context, in *identitypb.GetCurrentUserRequest) (*identitypb.GetCurrentUserResponse, error) {
	return invoke(ctx, b, in, b.h.GetCurrentUser)
}

func (b *grpcBridge) RefreshToken(ctx context.Context, in *identitypb.RefreshTokenRequest) (*identitypb.RefreshTokenResponse, error) {
	return invoke(ctx, b, in, b.h.RefreshToken)
}

func (b *grpcBridge) Logout(ctx context.Context, in *identitypb.LogoutRequest) (*identitypb.LogoutResponse, error) {
	return invoke(ctx, b, in, b.h.Logout)
}

// ─── Profile / Password ─────────────────────────────────────────────

func (b *grpcBridge) UpdateProfile(ctx context.Context, in *identitypb.UpdateProfileRequest) (*identitypb.UpdateProfileResponse, error) {
	return invoke(ctx, b, in, b.h.UpdateProfile)
}

func (b *grpcBridge) SetAccountMarket(ctx context.Context, in *identitypb.SetAccountMarketRequest) (*identitypb.SetAccountMarketResponse, error) {
	return invoke(ctx, b, in, b.h.SetAccountMarket)
}

// ─── Parental consent / guardian edges ──────────────────────────────

func (b *grpcBridge) GrantParentalConsent(ctx context.Context, in *identitypb.GrantParentalConsentRequest) (*identitypb.GrantParentalConsentResponse, error) {
	return invoke(ctx, b, in, b.h.GrantParentalConsent)
}

func (b *grpcBridge) RevokeParentalConsent(ctx context.Context, in *identitypb.RevokeParentalConsentRequest) (*identitypb.RevokeParentalConsentResponse, error) {
	return invoke(ctx, b, in, b.h.RevokeParentalConsent)
}

func (b *grpcBridge) ListManagedChildren(ctx context.Context, in *identitypb.ListManagedChildrenRequest) (*identitypb.ListManagedChildrenResponse, error) {
	return invoke(ctx, b, in, b.h.ListManagedChildren)
}

func (b *grpcBridge) GetGuardians(ctx context.Context, in *identitypb.GetGuardiansRequest) (*identitypb.GetGuardiansResponse, error) {
	return invoke(ctx, b, in, b.h.GetGuardians)
}

func (b *grpcBridge) CreateManagedChildAccount(ctx context.Context, in *identitypb.CreateManagedChildAccountRequest) (*identitypb.CreateManagedChildAccountResponse, error) {
	return invoke(ctx, b, in, b.h.CreateManagedChildAccount)
}

func (b *grpcBridge) GetManagedChildProfile(ctx context.Context, in *identitypb.GetManagedChildProfileRequest) (*identitypb.GetManagedChildProfileResponse, error) {
	return invoke(ctx, b, in, b.h.GetManagedChildProfile)
}

func (b *grpcBridge) SetManagedChildPassword(ctx context.Context, in *identitypb.SetManagedChildPasswordRequest) (*identitypb.SetManagedChildPasswordResponse, error) {
	return invoke(ctx, b, in, b.h.SetManagedChildPassword)
}

func (b *grpcBridge) SetManagedChildUsername(ctx context.Context, in *identitypb.SetManagedChildUsernameRequest) (*identitypb.SetManagedChildUsernameResponse, error) {
	return invoke(ctx, b, in, b.h.SetManagedChildUsername)
}

func (b *grpcBridge) RevokeManagedChildSessions(ctx context.Context, in *identitypb.RevokeManagedChildSessionsRequest) (*identitypb.RevokeManagedChildSessionsResponse, error) {
	return invoke(ctx, b, in, b.h.RevokeManagedChildSessions)
}

func (b *grpcBridge) DeactivateManagedChildAccount(ctx context.Context, in *identitypb.DeactivateManagedChildAccountRequest) (*identitypb.DeactivateManagedChildAccountResponse, error) {
	return invoke(ctx, b, in, b.h.DeactivateManagedChildAccount)
}

func (b *grpcBridge) ReactivateManagedChildAccount(ctx context.Context, in *identitypb.ReactivateManagedChildAccountRequest) (*identitypb.ReactivateManagedChildAccountResponse, error) {
	return invoke(ctx, b, in, b.h.ReactivateManagedChildAccount)
}

func (b *grpcBridge) DeleteManagedChildAccount(ctx context.Context, in *identitypb.DeleteManagedChildAccountRequest) (*identitypb.DeleteManagedChildAccountResponse, error) {
	return invoke(ctx, b, in, b.h.DeleteManagedChildAccount)
}

func (b *grpcBridge) CreateNonHumanIdentity(ctx context.Context, in *identitypb.CreateNonHumanIdentityRequest) (*identitypb.CreateNonHumanIdentityResponse, error) {
	return invoke(ctx, b, in, b.h.CreateNonHumanIdentity)
}

func (b *grpcBridge) ListNonHumanIdentities(ctx context.Context, in *identitypb.ListNonHumanIdentitiesRequest) (*identitypb.ListNonHumanIdentitiesResponse, error) {
	return invoke(ctx, b, in, b.h.ListNonHumanIdentities)
}

func (b *grpcBridge) UpdateNonHumanIdentity(ctx context.Context, in *identitypb.UpdateNonHumanIdentityRequest) (*identitypb.UpdateNonHumanIdentityResponse, error) {
	return invoke(ctx, b, in, b.h.UpdateNonHumanIdentity)
}

func (b *grpcBridge) TransferNonHumanIdentity(ctx context.Context, in *identitypb.TransferNonHumanIdentityRequest) (*identitypb.TransferNonHumanIdentityResponse, error) {
	return invoke(ctx, b, in, b.h.TransferNonHumanIdentity)
}

func (b *grpcBridge) AcceptNonHumanIdentityTransfer(ctx context.Context, in *identitypb.AcceptNonHumanIdentityTransferRequest) (*identitypb.AcceptNonHumanIdentityTransferResponse, error) {
	return invoke(ctx, b, in, b.h.AcceptNonHumanIdentityTransfer)
}

func (b *grpcBridge) DeclineNonHumanIdentityTransfer(ctx context.Context, in *identitypb.DeclineNonHumanIdentityTransferRequest) (*identitypb.DeclineNonHumanIdentityTransferResponse, error) {
	return invoke(ctx, b, in, b.h.DeclineNonHumanIdentityTransfer)
}

func (b *grpcBridge) CancelNonHumanIdentityTransfer(ctx context.Context, in *identitypb.CancelNonHumanIdentityTransferRequest) (*identitypb.CancelNonHumanIdentityTransferResponse, error) {
	return invoke(ctx, b, in, b.h.CancelNonHumanIdentityTransfer)
}

func (b *grpcBridge) ListIncomingNonHumanIdentityTransfers(ctx context.Context, in *identitypb.ListIncomingNonHumanIdentityTransfersRequest) (*identitypb.ListIncomingNonHumanIdentityTransfersResponse, error) {
	return invoke(ctx, b, in, b.h.ListIncomingNonHumanIdentityTransfers)
}

func (b *grpcBridge) DeactivateNonHumanIdentity(ctx context.Context, in *identitypb.DeactivateNonHumanIdentityRequest) (*identitypb.DeactivateNonHumanIdentityResponse, error) {
	return invoke(ctx, b, in, b.h.DeactivateNonHumanIdentity)
}

func (b *grpcBridge) ReactivateNonHumanIdentity(ctx context.Context, in *identitypb.ReactivateNonHumanIdentityRequest) (*identitypb.ReactivateNonHumanIdentityResponse, error) {
	return invoke(ctx, b, in, b.h.ReactivateNonHumanIdentity)
}

func (b *grpcBridge) DeleteNonHumanIdentity(ctx context.Context, in *identitypb.DeleteNonHumanIdentityRequest) (*identitypb.DeleteNonHumanIdentityResponse, error) {
	return invoke(ctx, b, in, b.h.DeleteNonHumanIdentity)
}

func (b *grpcBridge) ChangePassword(ctx context.Context, in *identitypb.ChangePasswordRequest) (*identitypb.ChangePasswordResponse, error) {
	return invoke(ctx, b, in, b.h.ChangePassword)
}

func (b *grpcBridge) RequestPasswordReset(ctx context.Context, in *identitypb.RequestPasswordResetRequest) (*identitypb.RequestPasswordResetResponse, error) {
	return invoke(ctx, b, in, b.h.RequestPasswordReset)
}

func (b *grpcBridge) ConfirmPasswordReset(ctx context.Context, in *identitypb.ConfirmPasswordResetRequest) (*identitypb.ConfirmPasswordResetResponse, error) {
	return invoke(ctx, b, in, b.h.ConfirmPasswordReset)
}

// ─── Email verification / change ────────────────────────────────────

func (b *grpcBridge) SendEmailVerification(ctx context.Context, in *identitypb.SendEmailVerificationRequest) (*identitypb.SendEmailVerificationResponse, error) {
	return invoke(ctx, b, in, b.h.SendEmailVerification)
}

func (b *grpcBridge) VerifyEmail(ctx context.Context, in *identitypb.VerifyEmailRequest) (*identitypb.VerifyEmailResponse, error) {
	return invoke(ctx, b, in, b.h.VerifyEmail)
}

func (b *grpcBridge) RequestEmailChange(ctx context.Context, in *identitypb.RequestEmailChangeRequest) (*identitypb.RequestEmailChangeResponse, error) {
	return invoke(ctx, b, in, b.h.RequestEmailChange)
}

func (b *grpcBridge) ConfirmEmailChange(ctx context.Context, in *identitypb.ConfirmEmailChangeRequest) (*identitypb.ConfirmEmailChangeResponse, error) {
	return invoke(ctx, b, in, b.h.ConfirmEmailChange)
}

// ─── Identity verification ──────────────────────────────────────────

func (b *grpcBridge) BeginIdentityVerification(ctx context.Context, in *identitypb.BeginIdentityVerificationRequest) (*identitypb.BeginIdentityVerificationResponse, error) {
	return invoke(ctx, b, in, b.h.BeginIdentityVerification)
}

func (b *grpcBridge) GetIdentityVerificationStatus(ctx context.Context, in *identitypb.GetIdentityVerificationStatusRequest) (*identitypb.GetIdentityVerificationStatusResponse, error) {
	return invoke(ctx, b, in, b.h.GetIdentityVerificationStatus)
}

// ─── Admin help ─────────────────────────────────────────────────────

func (b *grpcBridge) RequestAdminHelp(ctx context.Context, in *identitypb.RequestAdminHelpRequest) (*identitypb.RequestAdminHelpResponse, error) {
	if b.adminHelpLimit.Limiter != nil {
		if err := b.throttle(ctx, b.adminHelpLimit); err != nil {
			return nil, err
		}
	}
	return invoke(ctx, b, in, b.h.RequestAdminHelp)
}

func (b *grpcBridge) ListHelpRequests(ctx context.Context, in *identitypb.ListHelpRequestsRequest) (*identitypb.ListHelpRequestsResponse, error) {
	return invoke(ctx, b, in, b.h.ListHelpRequests)
}

func (b *grpcBridge) ResolveHelpRequest(ctx context.Context, in *identitypb.ResolveHelpRequestRequest) (*identitypb.ResolveHelpRequestResponse, error) {
	return invoke(ctx, b, in, b.h.ResolveHelpRequest)
}

// ─── Passkeys ───────────────────────────────────────────────────────

func (b *grpcBridge) BeginPasskeyRegistration(ctx context.Context, in *identitypb.BeginPasskeyRegistrationRequest) (*identitypb.BeginPasskeyRegistrationResponse, error) {
	return invoke(ctx, b, in, b.h.BeginPasskeyRegistration)
}

func (b *grpcBridge) CompletePasskeyRegistration(ctx context.Context, in *identitypb.CompletePasskeyRegistrationRequest) (*identitypb.CompletePasskeyRegistrationResponse, error) {
	return invoke(ctx, b, in, b.h.CompletePasskeyRegistration)
}

func (b *grpcBridge) BeginPasskeyLogin(ctx context.Context, in *identitypb.BeginPasskeyLoginRequest) (*identitypb.BeginPasskeyLoginResponse, error) {
	return invoke(ctx, b, in, b.h.BeginPasskeyLogin)
}

func (b *grpcBridge) CompletePasskeyLogin(ctx context.Context, in *identitypb.CompletePasskeyLoginRequest) (*identitypb.CompletePasskeyLoginResponse, error) {
	return invoke(ctx, b, in, b.h.CompletePasskeyLogin)
}

func (b *grpcBridge) ListPasskeys(ctx context.Context, in *identitypb.ListPasskeysRequest) (*identitypb.ListPasskeysResponse, error) {
	return invoke(ctx, b, in, b.h.ListPasskeys)
}

func (b *grpcBridge) DeletePasskey(ctx context.Context, in *identitypb.DeletePasskeyRequest) (*identitypb.DeletePasskeyResponse, error) {
	return invoke(ctx, b, in, b.h.DeletePasskey)
}

// ─── QR login ───────────────────────────────────────────────────────

func (b *grpcBridge) InitiateQrLogin(ctx context.Context, in *identitypb.InitiateQrLoginRequest) (*identitypb.InitiateQrLoginResponse, error) {
	return invoke(ctx, b, in, b.h.InitiateQrLogin)
}

func (b *grpcBridge) GetQrLoginSession(ctx context.Context, in *identitypb.GetQrLoginSessionRequest) (*identitypb.GetQrLoginSessionResponse, error) {
	return invoke(ctx, b, in, b.h.GetQrLoginSession)
}

func (b *grpcBridge) ApproveQrLogin(ctx context.Context, in *identitypb.ApproveQrLoginRequest) (*identitypb.ApproveQrLoginResponse, error) {
	return invoke(ctx, b, in, b.h.ApproveQrLogin)
}

func (b *grpcBridge) PollQrLogin(ctx context.Context, in *identitypb.PollQrLoginRequest) (*identitypb.PollQrLoginResponse, error) {
	return invoke(ctx, b, in, b.h.PollQrLogin)
}

// ─── TOTP ───────────────────────────────────────────────────────────

func (b *grpcBridge) BeginTotpSetup(ctx context.Context, in *identitypb.BeginTotpSetupRequest) (*identitypb.BeginTotpSetupResponse, error) {
	return invoke(ctx, b, in, b.h.BeginTotpSetup)
}

func (b *grpcBridge) VerifyTotpSetup(ctx context.Context, in *identitypb.VerifyTotpSetupRequest) (*identitypb.VerifyTotpSetupResponse, error) {
	return invoke(ctx, b, in, b.h.VerifyTotpSetup)
}

func (b *grpcBridge) DisableTotp(ctx context.Context, in *identitypb.DisableTotpRequest) (*identitypb.DisableTotpResponse, error) {
	return invoke(ctx, b, in, b.h.DisableTotp)
}

func (b *grpcBridge) VerifyTotp(ctx context.Context, in *identitypb.VerifyTotpRequest) (*identitypb.VerifyTotpResponse, error) {
	return invoke(ctx, b, in, b.h.VerifyTotp)
}

func (b *grpcBridge) RegenerateRecoveryCodes(ctx context.Context, in *identitypb.RegenerateRecoveryCodesRequest) (*identitypb.RegenerateRecoveryCodesResponse, error) {
	return invoke(ctx, b, in, b.h.RegenerateRecoveryCodes)
}

// ─── Session management ─────────────────────────────────────────────

func (b *grpcBridge) ListMySessions(ctx context.Context, in *identitypb.ListMySessionsRequest) (*identitypb.ListMySessionsResponse, error) {
	return invoke(ctx, b, in, b.h.ListMySessions)
}

func (b *grpcBridge) RevokeSession(ctx context.Context, in *identitypb.RevokeSessionRequest) (*identitypb.RevokeSessionResponse, error) {
	return invoke(ctx, b, in, b.h.RevokeSession)
}

func (b *grpcBridge) RevokeAllSessions(ctx context.Context, in *identitypb.RevokeAllSessionsRequest) (*identitypb.RevokeAllSessionsResponse, error) {
	return invoke(ctx, b, in, b.h.RevokeAllSessions)
}

func (b *grpcBridge) SignOutEverywhere(ctx context.Context, in *identitypb.SignOutEverywhereRequest) (*identitypb.SignOutEverywhereResponse, error) {
	return invoke(ctx, b, in, b.h.SignOutEverywhere)
}

// ─── Audit ──────────────────────────────────────────────────────────

func (b *grpcBridge) ListAuditEvents(ctx context.Context, in *identitypb.ListAuditEventsRequest) (*identitypb.ListAuditEventsResponse, error) {
	return invoke(ctx, b, in, b.h.ListAuditEvents)
}

// ─── Users ──────────────────────────────────────────────────────────

func (b *grpcBridge) CreateUser(ctx context.Context, in *identitypb.CreateUserRequest) (*identitypb.CreateUserResponse, error) {
	return invoke(ctx, b, in, b.h.CreateUser)
}

func (b *grpcBridge) GetUser(ctx context.Context, in *identitypb.GetUserRequest) (*identitypb.GetUserResponse, error) {
	return invoke(ctx, b, in, b.h.GetUser)
}

func (b *grpcBridge) UpdateUser(ctx context.Context, in *identitypb.UpdateUserRequest) (*identitypb.UpdateUserResponse, error) {
	return invoke(ctx, b, in, b.h.UpdateUser)
}

func (b *grpcBridge) DeleteUser(ctx context.Context, in *identitypb.DeleteUserRequest) (*identitypb.DeleteUserResponse, error) {
	return invoke(ctx, b, in, b.h.DeleteUser)
}

func (b *grpcBridge) ListUsers(ctx context.Context, in *identitypb.ListUsersRequest) (*identitypb.ListUsersResponse, error) {
	return invoke(ctx, b, in, b.h.ListUsers)
}

// ─── Groups ─────────────────────────────────────────────────────────

func (b *grpcBridge) CreateGroup(ctx context.Context, in *identitypb.CreateGroupRequest) (*identitypb.CreateGroupResponse, error) {
	return invoke(ctx, b, in, b.h.CreateGroup)
}

func (b *grpcBridge) UpdateGroup(ctx context.Context, in *identitypb.UpdateGroupRequest) (*identitypb.UpdateGroupResponse, error) {
	return invoke(ctx, b, in, b.h.UpdateGroup)
}

func (b *grpcBridge) DeleteGroup(ctx context.Context, in *identitypb.DeleteGroupRequest) (*identitypb.DeleteGroupResponse, error) {
	return invoke(ctx, b, in, b.h.DeleteGroup)
}

func (b *grpcBridge) ListGroups(ctx context.Context, in *identitypb.ListGroupsRequest) (*identitypb.ListGroupsResponse, error) {
	return invoke(ctx, b, in, b.h.ListGroups)
}

func (b *grpcBridge) AddGroupMember(ctx context.Context, in *identitypb.AddGroupMemberRequest) (*identitypb.AddGroupMemberResponse, error) {
	return invoke(ctx, b, in, b.h.AddGroupMember)
}

func (b *grpcBridge) RemoveGroupMember(ctx context.Context, in *identitypb.RemoveGroupMemberRequest) (*identitypb.RemoveGroupMemberResponse, error) {
	return invoke(ctx, b, in, b.h.RemoveGroupMember)
}

func (b *grpcBridge) ListGroupMembers(ctx context.Context, in *identitypb.ListGroupMembersRequest) (*identitypb.ListGroupMembersResponse, error) {
	return invoke(ctx, b, in, b.h.ListGroupMembers)
}

// ─── Tenant domains ─────────────────────────────────────────────────

func (b *grpcBridge) CreateDomain(ctx context.Context, in *identitypb.CreateDomainRequest) (*identitypb.CreateDomainResponse, error) {
	return invoke(ctx, b, in, b.h.CreateDomain)
}

func (b *grpcBridge) VerifyDomain(ctx context.Context, in *identitypb.VerifyDomainRequest) (*identitypb.VerifyDomainResponse, error) {
	return invoke(ctx, b, in, b.h.VerifyDomain)
}

func (b *grpcBridge) ListTenantDomains(ctx context.Context, in *identitypb.ListTenantDomainsRequest) (*identitypb.ListTenantDomainsResponse, error) {
	return invoke(ctx, b, in, b.h.ListTenantDomains)
}

func (b *grpcBridge) SetDomainJoin(ctx context.Context, in *identitypb.SetDomainJoinRequest) (*identitypb.SetDomainJoinResponse, error) {
	return invoke(ctx, b, in, b.h.SetDomainJoin)
}

// ─── Admin user management ──────────────────────────────────────────

func (b *grpcBridge) InviteUser(ctx context.Context, in *identitypb.InviteUserRequest) (*identitypb.InviteUserResponse, error) {
	return invoke(ctx, b, in, b.h.InviteUser)
}

func (b *grpcBridge) AcceptInvitation(ctx context.Context, in *identitypb.AcceptInvitationRequest) (*identitypb.AcceptInvitationResponse, error) {
	return invoke(ctx, b, in, b.h.AcceptInvitation)
}

func (b *grpcBridge) DeactivateUser(ctx context.Context, in *identitypb.DeactivateUserRequest) (*identitypb.DeactivateUserResponse, error) {
	return invoke(ctx, b, in, b.h.DeactivateUser)
}

func (b *grpcBridge) ReactivateUser(ctx context.Context, in *identitypb.ReactivateUserRequest) (*identitypb.ReactivateUserResponse, error) {
	return invoke(ctx, b, in, b.h.ReactivateUser)
}

func (b *grpcBridge) ResetUserPassword(ctx context.Context, in *identitypb.ResetUserPasswordRequest) (*identitypb.ResetUserPasswordResponse, error) {
	return invoke(ctx, b, in, b.h.ResetUserPassword)
}

func (b *grpcBridge) SetUserQuota(ctx context.Context, in *identitypb.SetUserQuotaRequest) (*identitypb.SetUserQuotaResponse, error) {
	return invoke(ctx, b, in, b.h.SetUserQuota)
}

var _ identitypb.IdentityServiceServer = (*grpcBridge)(nil)

// ─── Remaining service surface ──────────────────────────────────────
//
// Every RPC on IdentityService is declared here. The bridge embeds
// UnimplementedIdentityServiceServer, so an omission compiles fine and only
// shows up as codes.Unimplemented at a host — see
// grpc_bridge_parity_test.go, which fails if this stops being exhaustive.

func (b *grpcBridge) AcceptTenantInvitation(ctx context.Context, in *identitypb.AcceptTenantInvitationRequest) (*identitypb.AcceptTenantInvitationResponse, error) {
	return invoke(ctx, b, in, b.h.AcceptTenantInvitation)
}

func (b *grpcBridge) AddProjectAuthDomain(ctx context.Context, in *identitypb.AddProjectAuthDomainRequest) (*identitypb.AddProjectAuthDomainResponse, error) {
	return invoke(ctx, b, in, b.h.AddProjectAuthDomain)
}

func (b *grpcBridge) AdminAddProjectAuthDomain(ctx context.Context, in *identitypb.AdminAddProjectAuthDomainRequest) (*identitypb.AdminAddProjectAuthDomainResponse, error) {
	return invoke(ctx, b, in, b.h.AdminAddProjectAuthDomain)
}

func (b *grpcBridge) AdminAddTenantAdmin(ctx context.Context, in *identitypb.AdminAddTenantAdminRequest) (*identitypb.AdminAddTenantAdminResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminAddTenantAdminProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminAddTenantAdmin)
}

func (b *grpcBridge) AdminAddTenantMember(ctx context.Context, in *identitypb.AdminAddTenantMemberRequest) (*identitypb.AdminAddTenantMemberResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminAddTenantMemberProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminAddTenantMember)
}

func (b *grpcBridge) AdminCreateProject(ctx context.Context, in *identitypb.AdminCreateProjectRequest) (*identitypb.AdminCreateProjectResponse, error) {
	return invoke(ctx, b, in, b.h.AdminCreateProject)
}

func (b *grpcBridge) AdminRevokeProjectCredential(ctx context.Context, in *identitypb.AdminRevokeProjectCredentialRequest) (*identitypb.AdminRevokeProjectCredentialResponse, error) {
	return invoke(ctx, b, in, b.h.AdminRevokeProjectCredential)
}

func (b *grpcBridge) LookupUsers(ctx context.Context, in *identitypb.LookupUsersRequest) (*identitypb.LookupUsersResponse, error) {
	if err := b.throttle(ctx, b.directoryLimits[identityv1connect.IdentityServiceLookupUsersProcedure]); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.LookupUsers)
}

func (b *grpcBridge) MatchTenantMemberPhones(ctx context.Context, in *identitypb.MatchTenantMemberPhonesRequest) (*identitypb.MatchTenantMemberPhonesResponse, error) {
	if err := b.throttle(ctx, b.directoryLimits[identityv1connect.IdentityServiceMatchTenantMemberPhonesProcedure]); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.MatchTenantMemberPhones)
}

func (b *grpcBridge) AdminCreateProjectCredential(ctx context.Context, in *identitypb.AdminCreateProjectCredentialRequest) (*identitypb.AdminCreateProjectCredentialResponse, error) {
	return invoke(ctx, b, in, b.h.AdminCreateProjectCredential)
}

func (b *grpcBridge) AdminCreateTenant(ctx context.Context, in *identitypb.AdminCreateTenantRequest) (*identitypb.AdminCreateTenantResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminCreateTenantProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminCreateTenant)
}

func (b *grpcBridge) AdminGetTenant(ctx context.Context, in *identitypb.AdminGetTenantRequest) (*identitypb.AdminGetTenantResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminGetTenantProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminGetTenant)
}

func (b *grpcBridge) AdminListTenants(ctx context.Context, in *identitypb.AdminListTenantsRequest) (*identitypb.AdminListTenantsResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminListTenantsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminListTenants)
}

func (b *grpcBridge) AdminSuspendTenant(ctx context.Context, in *identitypb.AdminSuspendTenantRequest) (*identitypb.AdminSuspendTenantResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminSuspendTenantProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminSuspendTenant)
}

func (b *grpcBridge) AdminRestoreTenant(ctx context.Context, in *identitypb.AdminRestoreTenantRequest) (*identitypb.AdminRestoreTenantResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminRestoreTenantProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminRestoreTenant)
}

func (b *grpcBridge) AdminRecoverTenantOwnership(ctx context.Context, in *identitypb.AdminRecoverTenantOwnershipRequest) (*identitypb.AdminRecoverTenantOwnershipResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminRecoverTenantOwnershipProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminRecoverTenantOwnership)
}

func (b *grpcBridge) AdminRegisterTenantDomain(ctx context.Context, in *identitypb.AdminRegisterTenantDomainRequest) (*identitypb.AdminRegisterTenantDomainResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminRegisterTenantDomainProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminRegisterTenantDomain)
}

func (b *grpcBridge) AdminVerifyTenantDomain(ctx context.Context, in *identitypb.AdminVerifyTenantDomainRequest) (*identitypb.AdminVerifyTenantDomainResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminVerifyTenantDomainProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminVerifyTenantDomain)
}

func (b *grpcBridge) AdminListTenantDomains(ctx context.Context, in *identitypb.AdminListTenantDomainsRequest) (*identitypb.AdminListTenantDomainsResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminListTenantDomainsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminListTenantDomains)
}

func (b *grpcBridge) AdminCreateTenantInvitation(ctx context.Context, in *identitypb.AdminCreateTenantInvitationRequest) (*identitypb.AdminCreateTenantInvitationResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceAdminCreateTenantInvitationProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminCreateTenantInvitation)
}

func (b *grpcBridge) AdminDeleteProjectOAuthProvider(ctx context.Context, in *identitypb.AdminDeleteProjectOAuthProviderRequest) (*identitypb.AdminDeleteProjectOAuthProviderResponse, error) {
	return invoke(ctx, b, in, b.h.AdminDeleteProjectOAuthProvider)
}

func (b *grpcBridge) AdminDeleteProjectOAuthHostClient(ctx context.Context, in *identitypb.AdminDeleteProjectOAuthHostClientRequest) (*identitypb.AdminDeleteProjectOAuthHostClientResponse, error) {
	return invoke(ctx, b, in, b.h.AdminDeleteProjectOAuthHostClient)
}

func (b *grpcBridge) AdminDescribeProjectSettings(ctx context.Context, in *identitypb.AdminDescribeProjectSettingsRequest) (*identitypb.AdminDescribeProjectSettingsResponse, error) {
	return invoke(ctx, b, in, b.h.AdminDescribeProjectSettings)
}

func (b *grpcBridge) AdminGetServerSettings(ctx context.Context, in *identitypb.AdminGetServerSettingsRequest) (*identitypb.AdminGetServerSettingsResponse, error) {
	return invoke(ctx, b, in, b.h.AdminGetServerSettings)
}

func (b *grpcBridge) AdminListProjects(ctx context.Context, in *identitypb.AdminListProjectsRequest) (*identitypb.AdminListProjectsResponse, error) {
	return invoke(ctx, b, in, b.h.AdminListProjects)
}

func (b *grpcBridge) AdminGetProjectAssurance(ctx context.Context, in *identitypb.AdminGetProjectAssuranceRequest) (*identitypb.AdminGetProjectAssuranceResponse, error) {
	return invoke(ctx, b, in, b.h.AdminGetProjectAssurance)
}

func (b *grpcBridge) AdminListProjectOAuthProviders(ctx context.Context, in *identitypb.AdminListProjectOAuthProvidersRequest) (*identitypb.AdminListProjectOAuthProvidersResponse, error) {
	return invoke(ctx, b, in, b.h.AdminListProjectOAuthProviders)
}

func (b *grpcBridge) AdminSetProjectOAuthHostClient(ctx context.Context, in *identitypb.AdminSetProjectOAuthHostClientRequest) (*identitypb.AdminSetProjectOAuthHostClientResponse, error) {
	return invoke(ctx, b, in, b.h.AdminSetProjectOAuthHostClient)
}

func (b *grpcBridge) AdminSetProjectAssurance(ctx context.Context, in *identitypb.AdminSetProjectAssuranceRequest) (*identitypb.AdminSetProjectAssuranceResponse, error) {
	return invoke(ctx, b, in, b.h.AdminSetProjectAssurance)
}

func (b *grpcBridge) AdminSetProjectOAuthProvider(ctx context.Context, in *identitypb.AdminSetProjectOAuthProviderRequest) (*identitypb.AdminSetProjectOAuthProviderResponse, error) {
	return invoke(ctx, b, in, b.h.AdminSetProjectOAuthProvider)
}

func (b *grpcBridge) BeginPasskeySignup(ctx context.Context, in *identitypb.BeginPasskeySignupRequest) (*identitypb.BeginPasskeySignupResponse, error) {
	return invoke(ctx, b, in, b.h.BeginPasskeySignup)
}

func (b *grpcBridge) CancelAccountDeletion(ctx context.Context, in *identitypb.CancelAccountDeletionRequest) (*identitypb.CancelAccountDeletionResponse, error) {
	return invoke(ctx, b, in, b.h.CancelAccountDeletion)
}

func (b *grpcBridge) CompletePasskeySignup(ctx context.Context, in *identitypb.CompletePasskeySignupRequest) (*identitypb.CompletePasskeySignupResponse, error) {
	return invoke(ctx, b, in, b.h.CompletePasskeySignup)
}

func (b *grpcBridge) CreateFirstPlatformAdmin(ctx context.Context, in *identitypb.CreateFirstPlatformAdminRequest) (*identitypb.CreateFirstPlatformAdminResponse, error) {
	return invoke(ctx, b, in, b.h.CreateFirstPlatformAdmin)
}

func (b *grpcBridge) CreateTenantInvitation(ctx context.Context, in *identitypb.CreateTenantInvitationRequest) (*identitypb.CreateTenantInvitationResponse, error) {
	return invoke(ctx, b, in, b.h.CreateTenantInvitation)
}

func (b *grpcBridge) DeleteLoginPolicy(ctx context.Context, in *identitypb.DeleteLoginPolicyRequest) (*identitypb.DeleteLoginPolicyResponse, error) {
	return invoke(ctx, b, in, b.h.DeleteLoginPolicy)
}

func (b *grpcBridge) DeleteMyAccount(ctx context.Context, in *identitypb.DeleteMyAccountRequest) (*identitypb.DeleteMyAccountResponse, error) {
	return invoke(ctx, b, in, b.h.DeleteMyAccount)
}

func (b *grpcBridge) ExportMyData(ctx context.Context, in *identitypb.ExportMyDataRequest) (*identitypb.ExportMyDataResponse, error) {
	return invoke(ctx, b, in, b.h.ExportMyData)
}

func (b *grpcBridge) GetLoginPolicy(ctx context.Context, in *identitypb.GetLoginPolicyRequest) (*identitypb.GetLoginPolicyResponse, error) {
	if err := b.throttleTenantOperator(ctx, identityv1connect.IdentityServiceGetLoginPolicyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.GetLoginPolicy)
}

func (b *grpcBridge) GetProjectConfig(ctx context.Context, in *identitypb.GetProjectConfigRequest) (*identitypb.GetProjectConfigResponse, error) {
	return invoke(ctx, b, in, b.h.GetProjectConfig)
}

func (b *grpcBridge) GetTenantInvitation(ctx context.Context, in *identitypb.GetTenantInvitationRequest) (*identitypb.GetTenantInvitationResponse, error) {
	if b.invitationReadLimit.Limiter == nil {
		return nil, status.Error(codes.Unavailable, "tenant invitation reads unavailable")
	}
	if err := b.throttle(ctx, b.invitationReadLimit); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.GetTenantInvitation)
}

func (b *grpcBridge) LinkIdentity(ctx context.Context, in *identitypb.LinkIdentityRequest) (*identitypb.LinkIdentityResponse, error) {
	return invoke(ctx, b, in, b.h.LinkIdentity)
}

func (b *grpcBridge) ListLinkedIdentities(ctx context.Context, in *identitypb.ListLinkedIdentitiesRequest) (*identitypb.ListLinkedIdentitiesResponse, error) {
	return invoke(ctx, b, in, b.h.ListLinkedIdentities)
}

func (b *grpcBridge) ListProjectAuthDomains(ctx context.Context, in *identitypb.ListProjectAuthDomainsRequest) (*identitypb.ListProjectAuthDomainsResponse, error) {
	return invoke(ctx, b, in, b.h.ListProjectAuthDomains)
}

func (b *grpcBridge) ListTenantInvitations(ctx context.Context, in *identitypb.ListTenantInvitationsRequest) (*identitypb.ListTenantInvitationsResponse, error) {
	return invoke(ctx, b, in, b.h.ListTenantInvitations)
}

func (b *grpcBridge) RevokeTenantInvitation(ctx context.Context, in *identitypb.RevokeTenantInvitationRequest) (*identitypb.RevokeTenantInvitationResponse, error) {
	return invoke(ctx, b, in, b.h.RevokeTenantInvitation)
}

func (b *grpcBridge) ListTenantMembers(ctx context.Context, in *identitypb.ListTenantMembersRequest) (*identitypb.ListTenantMembersResponse, error) {
	return invoke(ctx, b, in, b.h.ListTenantMembers)
}

func (b *grpcBridge) NativeOAuthLogin(ctx context.Context, in *identitypb.NativeOAuthLoginRequest) (*identitypb.NativeOAuthLoginResponse, error) {
	return invoke(ctx, b, in, b.h.NativeOAuthLogin)
}

func (b *grpcBridge) RemoveTenantMember(ctx context.Context, in *identitypb.RemoveTenantMemberRequest) (*identitypb.RemoveTenantMemberResponse, error) {
	return invoke(ctx, b, in, b.h.RemoveTenantMember)
}

func (b *grpcBridge) SuspendTenantMember(ctx context.Context, in *identitypb.SuspendTenantMemberRequest) (*identitypb.SuspendTenantMemberResponse, error) {
	return invoke(ctx, b, in, b.h.SuspendTenantMember)
}

func (b *grpcBridge) RestoreTenantMember(ctx context.Context, in *identitypb.RestoreTenantMemberRequest) (*identitypb.RestoreTenantMemberResponse, error) {
	return invoke(ctx, b, in, b.h.RestoreTenantMember)
}

func (b *grpcBridge) TransferTenantOwnership(ctx context.Context, in *identitypb.TransferTenantOwnershipRequest) (*identitypb.TransferTenantOwnershipResponse, error) {
	return invoke(ctx, b, in, b.h.TransferTenantOwnership)
}

func (b *grpcBridge) SetTenantMemberRole(ctx context.Context, in *identitypb.SetTenantMemberRoleRequest) (*identitypb.SetTenantMemberRoleResponse, error) {
	return invoke(ctx, b, in, b.h.SetTenantMemberRole)
}

func (b *grpcBridge) CheckManagedAddresses(ctx context.Context, in *identitypb.CheckManagedAddressesRequest) (*identitypb.CheckManagedAddressesResponse, error) {
	return invoke(ctx, b, in, b.h.CheckManagedAddresses)
}

func (b *grpcBridge) ResetManagedAccount(ctx context.Context, in *identitypb.ResetManagedAccountRequest) (*identitypb.ResetManagedAccountResponse, error) {
	return invoke(ctx, b, in, b.h.ResetManagedAccount)
}

func (b *grpcBridge) CreateTenant(ctx context.Context, in *identitypb.CreateTenantRequest) (*identitypb.CreateTenantResponse, error) {
	return invoke(ctx, b, in, b.h.CreateTenant)
}

func (b *grpcBridge) ListMyTenants(ctx context.Context, in *identitypb.ListMyTenantsRequest) (*identitypb.ListMyTenantsResponse, error) {
	return invoke(ctx, b, in, b.h.ListMyTenants)
}

func (b *grpcBridge) CreateProject(ctx context.Context, in *identitypb.CreateProjectRequest) (*identitypb.CreateProjectResponse, error) {
	return invoke(ctx, b, in, b.h.CreateProject)
}

func (b *grpcBridge) ListMyProjects(ctx context.Context, in *identitypb.ListMyProjectsRequest) (*identitypb.ListMyProjectsResponse, error) {
	return invoke(ctx, b, in, b.h.ListMyProjects)
}

func (b *grpcBridge) GetProjectSettings(ctx context.Context, in *identitypb.GetProjectSettingsRequest) (*identitypb.GetProjectSettingsResponse, error) {
	return invoke(ctx, b, in, b.h.GetProjectSettings)
}

func (b *grpcBridge) UpdateProjectSettings(ctx context.Context, in *identitypb.UpdateProjectSettingsRequest) (*identitypb.UpdateProjectSettingsResponse, error) {
	return invoke(ctx, b, in, b.h.UpdateProjectSettings)
}

func (b *grpcBridge) ListProjectUsers(ctx context.Context, in *identitypb.ListProjectUsersRequest) (*identitypb.ListProjectUsersResponse, error) {
	return invoke(ctx, b, in, b.h.ListProjectUsers)
}

func (b *grpcBridge) GetProjectUser(ctx context.Context, in *identitypb.GetProjectUserRequest) (*identitypb.GetProjectUserResponse, error) {
	return invoke(ctx, b, in, b.h.GetProjectUser)
}

func (b *grpcBridge) InviteProjectUser(ctx context.Context, in *identitypb.InviteProjectUserRequest) (*identitypb.InviteProjectUserResponse, error) {
	return invoke(ctx, b, in, b.h.InviteProjectUser)
}

func (b *grpcBridge) DeactivateProjectUser(ctx context.Context, in *identitypb.DeactivateProjectUserRequest) (*identitypb.DeactivateProjectUserResponse, error) {
	return invoke(ctx, b, in, b.h.DeactivateProjectUser)
}

func (b *grpcBridge) ReactivateProjectUser(ctx context.Context, in *identitypb.ReactivateProjectUserRequest) (*identitypb.ReactivateProjectUserResponse, error) {
	return invoke(ctx, b, in, b.h.ReactivateProjectUser)
}

func (b *grpcBridge) DeleteProjectUser(ctx context.Context, in *identitypb.DeleteProjectUserRequest) (*identitypb.DeleteProjectUserResponse, error) {
	return invoke(ctx, b, in, b.h.DeleteProjectUser)
}

func (b *grpcBridge) SendProjectUserPasswordReset(ctx context.Context, in *identitypb.SendProjectUserPasswordResetRequest) (*identitypb.SendProjectUserPasswordResetResponse, error) {
	return invoke(ctx, b, in, b.h.SendProjectUserPasswordReset)
}

func (b *grpcBridge) SetProjectUserRole(ctx context.Context, in *identitypb.SetProjectUserRoleRequest) (*identitypb.SetProjectUserRoleResponse, error) {
	return invoke(ctx, b, in, b.h.SetProjectUserRole)
}

func (b *grpcBridge) AdminAppointProjectOwner(ctx context.Context, in *identitypb.AdminAppointProjectOwnerRequest) (*identitypb.AdminAppointProjectOwnerResponse, error) {
	return invoke(ctx, b, in, b.h.AdminAppointProjectOwner)
}

func (b *grpcBridge) AdminListProjectMembers(ctx context.Context, in *identitypb.AdminListProjectMembersRequest) (*identitypb.AdminListProjectMembersResponse, error) {
	return invoke(ctx, b, in, b.h.AdminListProjectMembers)
}

func (b *grpcBridge) AdminRemoveProjectMember(ctx context.Context, in *identitypb.AdminRemoveProjectMemberRequest) (*identitypb.AdminRemoveProjectMemberResponse, error) {
	return invoke(ctx, b, in, b.h.AdminRemoveProjectMember)
}

func (b *grpcBridge) ListJoinableTenants(ctx context.Context, in *identitypb.ListJoinableTenantsRequest) (*identitypb.ListJoinableTenantsResponse, error) {
	return invoke(ctx, b, in, b.h.ListJoinableTenants)
}

func (b *grpcBridge) JoinTenantByDomain(ctx context.Context, in *identitypb.JoinTenantByDomainRequest) (*identitypb.JoinTenantByDomainResponse, error) {
	return invoke(ctx, b, in, b.h.JoinTenantByDomain)
}

func (b *grpcBridge) RequestRecoveryEmail(ctx context.Context, in *identitypb.RequestRecoveryEmailRequest) (*identitypb.RequestRecoveryEmailResponse, error) {
	return invoke(ctx, b, in, b.h.RequestRecoveryEmail)
}

func (b *grpcBridge) VerifyRecoveryEmail(ctx context.Context, in *identitypb.VerifyRecoveryEmailRequest) (*identitypb.VerifyRecoveryEmailResponse, error) {
	return invoke(ctx, b, in, b.h.VerifyRecoveryEmail)
}

func (b *grpcBridge) ListRecoveryEmails(ctx context.Context, in *identitypb.ListRecoveryEmailsRequest) (*identitypb.ListRecoveryEmailsResponse, error) {
	return invoke(ctx, b, in, b.h.ListRecoveryEmails)
}

func (b *grpcBridge) RemoveRecoveryEmail(ctx context.Context, in *identitypb.RemoveRecoveryEmailRequest) (*identitypb.RemoveRecoveryEmailResponse, error) {
	return invoke(ctx, b, in, b.h.RemoveRecoveryEmail)
}

func (b *grpcBridge) RemovePhone(ctx context.Context, in *identitypb.RemovePhoneRequest) (*identitypb.RemovePhoneResponse, error) {
	return invoke(ctx, b, in, b.h.RemovePhone)
}

func (b *grpcBridge) RequestPhoneVerification(ctx context.Context, in *identitypb.RequestPhoneVerificationRequest) (*identitypb.RequestPhoneVerificationResponse, error) {
	return invoke(ctx, b, in, b.h.RequestPhoneVerification)
}

func (b *grpcBridge) SetPrimaryAuthDomain(ctx context.Context, in *identitypb.SetPrimaryAuthDomainRequest) (*identitypb.SetPrimaryAuthDomainResponse, error) {
	return invoke(ctx, b, in, b.h.SetPrimaryAuthDomain)
}

func (b *grpcBridge) UnlinkIdentity(ctx context.Context, in *identitypb.UnlinkIdentityRequest) (*identitypb.UnlinkIdentityResponse, error) {
	return invoke(ctx, b, in, b.h.UnlinkIdentity)
}

func (b *grpcBridge) UpsertLoginPolicy(ctx context.Context, in *identitypb.UpsertLoginPolicyRequest) (*identitypb.UpsertLoginPolicyResponse, error) {
	return invoke(ctx, b, in, b.h.UpsertLoginPolicy)
}

func (b *grpcBridge) UpsertProjectConfig(ctx context.Context, in *identitypb.UpsertProjectConfigRequest) (*identitypb.UpsertProjectConfigResponse, error) {
	return invoke(ctx, b, in, b.h.UpsertProjectConfig)
}

func (b *grpcBridge) VerifyPhoneCode(ctx context.Context, in *identitypb.VerifyPhoneCodeRequest) (*identitypb.VerifyPhoneCodeResponse, error) {
	return invoke(ctx, b, in, b.h.VerifyPhoneCode)
}

func (b *grpcBridge) VerifyProjectAuthDomain(ctx context.Context, in *identitypb.VerifyProjectAuthDomainRequest) (*identitypb.VerifyProjectAuthDomainResponse, error) {
	return invoke(ctx, b, in, b.h.VerifyProjectAuthDomain)
}

func (b *grpcBridge) MergeAccounts(ctx context.Context, in *identitypb.MergeAccountsRequest) (*identitypb.MergeAccountsResponse, error) {
	return invoke(ctx, b, in, b.h.MergeAccounts)
}

func (b *grpcBridge) MergeUsers(ctx context.Context, in *identitypb.MergeUsersRequest) (*identitypb.MergeUsersResponse, error) {
	return invoke(ctx, b, in, b.h.MergeUsers)
}

func (b *grpcBridge) CreateOAuthClient(ctx context.Context, in *identitypb.CreateOAuthClientRequest) (*identitypb.CreateOAuthClientResponse, error) {
	return invoke(ctx, b, in, b.h.CreateOAuthClient)
}

func (b *grpcBridge) GetOAuthClient(ctx context.Context, in *identitypb.GetOAuthClientRequest) (*identitypb.GetOAuthClientResponse, error) {
	return invoke(ctx, b, in, b.h.GetOAuthClient)
}

func (b *grpcBridge) UpdateOAuthClient(ctx context.Context, in *identitypb.UpdateOAuthClientRequest) (*identitypb.UpdateOAuthClientResponse, error) {
	return invoke(ctx, b, in, b.h.UpdateOAuthClient)
}

func (b *grpcBridge) ListOAuthClients(ctx context.Context, in *identitypb.ListOAuthClientsRequest) (*identitypb.ListOAuthClientsResponse, error) {
	return invoke(ctx, b, in, b.h.ListOAuthClients)
}

func (b *grpcBridge) GetNonHumanIdentityAuthorization(ctx context.Context, in *identitypb.GetNonHumanIdentityAuthorizationRequest) (*identitypb.GetNonHumanIdentityAuthorizationResponse, error) {
	return invoke(ctx, b, in, b.h.GetNonHumanIdentityAuthorization)
}

func (b *grpcBridge) DecideNonHumanIdentityAuthorization(ctx context.Context, in *identitypb.DecideNonHumanIdentityAuthorizationRequest) (*identitypb.DecideNonHumanIdentityAuthorizationResponse, error) {
	return invoke(ctx, b, in, b.h.DecideNonHumanIdentityAuthorization)
}

func (b *grpcBridge) ListNonHumanIdentityDelegations(ctx context.Context, in *identitypb.ListNonHumanIdentityDelegationsRequest) (*identitypb.ListNonHumanIdentityDelegationsResponse, error) {
	return invoke(ctx, b, in, b.h.ListNonHumanIdentityDelegations)
}

func (b *grpcBridge) RevokeNonHumanIdentityDelegation(ctx context.Context, in *identitypb.RevokeNonHumanIdentityDelegationRequest) (*identitypb.RevokeNonHumanIdentityDelegationResponse, error) {
	return invoke(ctx, b, in, b.h.RevokeNonHumanIdentityDelegation)
}

func (b *grpcBridge) ClassifyAccounts(ctx context.Context, in *identitypb.ClassifyAccountsRequest) (*identitypb.ClassifyAccountsResponse, error) {
	if err := b.throttle(ctx, b.accountProofLimits[identityv1connect.IdentityServiceClassifyAccountsProcedure]); err != nil {
		return nil, err
	}
	ctx, err := b.accountProofProjectContext(ctx)
	if err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ClassifyAccounts)
}

func (b *grpcBridge) GetManagedChildAuthorization(ctx context.Context, in *identitypb.GetManagedChildAuthorizationRequest) (*identitypb.GetManagedChildAuthorizationResponse, error) {
	if err := b.throttle(ctx, b.accountProofLimits[identityv1connect.IdentityServiceGetManagedChildAuthorizationProcedure]); err != nil {
		return nil, err
	}
	ctx, err := b.accountProofProjectContext(ctx)
	if err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.GetManagedChildAuthorization)
}

// Unlike HTTP there is no host/default project middleware on native gRPC.
// Require an explicit public project key and never downgrade an invalid key.
func (b *grpcBridge) accountProofProjectContext(ctx context.Context) (context.Context, error) {
	if b.projectResolver == nil {
		return nil, status.Error(codes.Unimplemented, "account proof requires a project resolver")
	}
	key := incomingMetadata(ctx)(middleware.ProjectKeyHeader)
	if key == "" {
		return nil, status.Error(codes.Unauthenticated, "project key is required")
	}
	return b.projectScopeFromKey(ctx, key)
}

// projectScopeFromKey resolves the project a credential names and scopes ctx
// to it. A key that does not resolve is refused, never downgraded to the
// default project.
func (b *grpcBridge) projectScopeFromKey(ctx context.Context, key string) (context.Context, error) {
	project, err := b.projectResolver.ResolveByCredential(ctx, key)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "project resolution failed")
	}
	if project == nil || project.ID == "" {
		return nil, status.Error(codes.Unauthenticated, "invalid project key")
	}
	return service.WithProjectScope(ctx, project.Scope()), nil
}

func (b *grpcBridge) BeginPasskeyEligibilityVerification(ctx context.Context, in *identitypb.BeginPasskeyEligibilityVerificationRequest) (*identitypb.BeginPasskeyEligibilityVerificationResponse, error) {
	ctx, err := b.reauthenticationContext(ctx, identityv1connect.IdentityServiceBeginPasskeyEligibilityVerificationProcedure)
	if err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.BeginPasskeyEligibilityVerification)
}

func (b *grpcBridge) CompletePasskeyEligibilityVerification(ctx context.Context, in *identitypb.CompletePasskeyEligibilityVerificationRequest) (*identitypb.CompletePasskeyEligibilityVerificationResponse, error) {
	ctx, err := b.reauthenticationContext(ctx, identityv1connect.IdentityServiceCompletePasskeyEligibilityVerificationProcedure)
	if err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.CompletePasskeyEligibilityVerification)
}

func (b *grpcBridge) AdminGrantPlatformAdmin(ctx context.Context, in *identitypb.AdminGrantPlatformAdminRequest) (*identitypb.AdminGrantPlatformAdminResponse, error) {
	return invoke(ctx, b, in, b.h.AdminGrantPlatformAdmin)
}

func (b *grpcBridge) AdminRevokePlatformAdmin(ctx context.Context, in *identitypb.AdminRevokePlatformAdminRequest) (*identitypb.AdminRevokePlatformAdminResponse, error) {
	return invoke(ctx, b, in, b.h.AdminRevokePlatformAdmin)
}

func (b *grpcBridge) AdminListPlatformAdmins(ctx context.Context, in *identitypb.AdminListPlatformAdminsRequest) (*identitypb.AdminListPlatformAdminsResponse, error) {
	return invoke(ctx, b, in, b.h.AdminListPlatformAdmins)
}

// ─── Non-human identities ───────────────────────────────────────────
//
// Every call of the surface is charged against the same per-IP budget it
// has on HTTP (app.NonHumanIdentityAssertionProcedures and
// app.NonHumanIdentityControlProcedures) before it runs.

// throttleNonHumanIdentity charges a call to procedure against its budget.
func (b *grpcBridge) throttleNonHumanIdentity(ctx context.Context, procedure string) error {
	limit, ok := b.nonHumanIdentityLimits[procedure]
	if !ok {
		return nil
	}
	return b.throttle(ctx, limit)
}

func (b *grpcBridge) AddNonHumanIdentityKey(ctx context.Context, in *identitypb.AddNonHumanIdentityKeyRequest) (*identitypb.AddNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAddNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AddNonHumanIdentityKey)
}

func (b *grpcBridge) ListNonHumanIdentityKeys(ctx context.Context, in *identitypb.ListNonHumanIdentityKeysRequest) (*identitypb.ListNonHumanIdentityKeysResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceListNonHumanIdentityKeysProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ListNonHumanIdentityKeys)
}

func (b *grpcBridge) RevokeNonHumanIdentityKey(ctx context.Context, in *identitypb.RevokeNonHumanIdentityKeyRequest) (*identitypb.RevokeNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceRevokeNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RevokeNonHumanIdentityKey)
}

func (b *grpcBridge) RotateNonHumanIdentityKey(ctx context.Context, in *identitypb.RotateNonHumanIdentityKeyRequest) (*identitypb.RotateNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceRotateNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RotateNonHumanIdentityKey)
}

func (b *grpcBridge) SignInNonHumanIdentity(ctx context.Context, in *identitypb.SignInNonHumanIdentityRequest) (*identitypb.SignInNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSignInNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SignInNonHumanIdentity)
}

func (b *grpcBridge) RenewNonHumanIdentitySession(ctx context.Context, in *identitypb.RenewNonHumanIdentitySessionRequest) (*identitypb.RenewNonHumanIdentitySessionResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceRenewNonHumanIdentitySessionProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RenewNonHumanIdentitySession)
}

func (b *grpcBridge) ListNonHumanIdentitySessions(ctx context.Context, in *identitypb.ListNonHumanIdentitySessionsRequest) (*identitypb.ListNonHumanIdentitySessionsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceListNonHumanIdentitySessionsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ListNonHumanIdentitySessions)
}

func (b *grpcBridge) RevokeNonHumanIdentitySessions(ctx context.Context, in *identitypb.RevokeNonHumanIdentitySessionsRequest) (*identitypb.RevokeNonHumanIdentitySessionsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceRevokeNonHumanIdentitySessionsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RevokeNonHumanIdentitySessions)
}

func (b *grpcBridge) SetNonHumanIdentityRole(ctx context.Context, in *identitypb.SetNonHumanIdentityRoleRequest) (*identitypb.SetNonHumanIdentityRoleResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSetNonHumanIdentityRoleProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SetNonHumanIdentityRole)
}

func (b *grpcBridge) SetNonHumanIdentityAllowedNetworks(ctx context.Context, in *identitypb.SetNonHumanIdentityAllowedNetworksRequest) (*identitypb.SetNonHumanIdentityAllowedNetworksResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSetNonHumanIdentityAllowedNetworksProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SetNonHumanIdentityAllowedNetworks)
}

func (b *grpcBridge) SuspendNonHumanIdentities(ctx context.Context, in *identitypb.SuspendNonHumanIdentitiesRequest) (*identitypb.SuspendNonHumanIdentitiesResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSuspendNonHumanIdentitiesProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SuspendNonHumanIdentities)
}

func (b *grpcBridge) AddNonHumanIdentityTenantMember(ctx context.Context, in *identitypb.AddNonHumanIdentityTenantMemberRequest) (*identitypb.AddNonHumanIdentityTenantMemberResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAddNonHumanIdentityTenantMemberProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AddNonHumanIdentityTenantMember)
}

func (b *grpcBridge) AdminCreateNonHumanIdentity(ctx context.Context, in *identitypb.AdminCreateNonHumanIdentityRequest) (*identitypb.AdminCreateNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminCreateNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminCreateNonHumanIdentity)
}

func (b *grpcBridge) AdminListNonHumanIdentities(ctx context.Context, in *identitypb.AdminListNonHumanIdentitiesRequest) (*identitypb.AdminListNonHumanIdentitiesResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminListNonHumanIdentitiesProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminListNonHumanIdentities)
}

func (b *grpcBridge) AdminGetNonHumanIdentity(ctx context.Context, in *identitypb.AdminGetNonHumanIdentityRequest) (*identitypb.AdminGetNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminGetNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminGetNonHumanIdentity)
}

func (b *grpcBridge) AdminUpdateNonHumanIdentity(ctx context.Context, in *identitypb.AdminUpdateNonHumanIdentityRequest) (*identitypb.AdminUpdateNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminUpdateNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminUpdateNonHumanIdentity)
}

func (b *grpcBridge) AdminDeactivateNonHumanIdentity(ctx context.Context, in *identitypb.AdminDeactivateNonHumanIdentityRequest) (*identitypb.AdminDeactivateNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminDeactivateNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminDeactivateNonHumanIdentity)
}

func (b *grpcBridge) AdminReactivateNonHumanIdentity(ctx context.Context, in *identitypb.AdminReactivateNonHumanIdentityRequest) (*identitypb.AdminReactivateNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminReactivateNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminReactivateNonHumanIdentity)
}

func (b *grpcBridge) AdminDeleteNonHumanIdentity(ctx context.Context, in *identitypb.AdminDeleteNonHumanIdentityRequest) (*identitypb.AdminDeleteNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminDeleteNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminDeleteNonHumanIdentity)
}

func (b *grpcBridge) AdminTransferNonHumanIdentity(ctx context.Context, in *identitypb.AdminTransferNonHumanIdentityRequest) (*identitypb.AdminTransferNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminTransferNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminTransferNonHumanIdentity)
}

func (b *grpcBridge) AdminAddNonHumanIdentityKey(ctx context.Context, in *identitypb.AdminAddNonHumanIdentityKeyRequest) (*identitypb.AdminAddNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminAddNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminAddNonHumanIdentityKey)
}

func (b *grpcBridge) AdminListNonHumanIdentityKeys(ctx context.Context, in *identitypb.AdminListNonHumanIdentityKeysRequest) (*identitypb.AdminListNonHumanIdentityKeysResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminListNonHumanIdentityKeysProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminListNonHumanIdentityKeys)
}

func (b *grpcBridge) AdminRevokeNonHumanIdentityKey(ctx context.Context, in *identitypb.AdminRevokeNonHumanIdentityKeyRequest) (*identitypb.AdminRevokeNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminRevokeNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminRevokeNonHumanIdentityKey)
}

func (b *grpcBridge) AdminListNonHumanIdentitySessions(ctx context.Context, in *identitypb.AdminListNonHumanIdentitySessionsRequest) (*identitypb.AdminListNonHumanIdentitySessionsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminListNonHumanIdentitySessionsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminListNonHumanIdentitySessions)
}

func (b *grpcBridge) AdminRevokeNonHumanIdentitySessions(ctx context.Context, in *identitypb.AdminRevokeNonHumanIdentitySessionsRequest) (*identitypb.AdminRevokeNonHumanIdentitySessionsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminRevokeNonHumanIdentitySessionsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminRevokeNonHumanIdentitySessions)
}

func (b *grpcBridge) AdminSetNonHumanIdentityRole(ctx context.Context, in *identitypb.AdminSetNonHumanIdentityRoleRequest) (*identitypb.AdminSetNonHumanIdentityRoleResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminSetNonHumanIdentityRoleProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminSetNonHumanIdentityRole)
}

func (b *grpcBridge) AdminSetNonHumanIdentityAllowedNetworks(ctx context.Context, in *identitypb.AdminSetNonHumanIdentityAllowedNetworksRequest) (*identitypb.AdminSetNonHumanIdentityAllowedNetworksResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminSetNonHumanIdentityAllowedNetworksProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminSetNonHumanIdentityAllowedNetworks)
}

func (b *grpcBridge) AdminSuspendNonHumanIdentities(ctx context.Context, in *identitypb.AdminSuspendNonHumanIdentitiesRequest) (*identitypb.AdminSuspendNonHumanIdentitiesResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminSuspendNonHumanIdentitiesProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminSuspendNonHumanIdentities)
}

func (b *grpcBridge) AdminAddNonHumanIdentityTenantMember(ctx context.Context, in *identitypb.AdminAddNonHumanIdentityTenantMemberRequest) (*identitypb.AdminAddNonHumanIdentityTenantMemberResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminAddNonHumanIdentityTenantMemberProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminAddNonHumanIdentityTenantMember)
}

// ─── Native product selectors ────────────────────────────────────────

func (b *grpcBridge) AdminClaimNativeProduct(ctx context.Context, in *identitypb.AdminClaimNativeProductRequest) (*identitypb.AdminClaimNativeProductResponse, error) {
	return invoke(ctx, b, in, b.h.AdminClaimNativeProduct)
}

func (b *grpcBridge) AdminReleaseNativeProduct(ctx context.Context, in *identitypb.AdminReleaseNativeProductRequest) (*identitypb.AdminReleaseNativeProductResponse, error) {
	return invoke(ctx, b, in, b.h.AdminReleaseNativeProduct)
}

func (b *grpcBridge) AdminRotateProjectSAMLKey(ctx context.Context, in *identitypb.AdminRotateProjectSAMLKeyRequest) (*identitypb.AdminRotateProjectSAMLKeyResponse, error) {
	return invoke(ctx, b, in, b.h.AdminRotateProjectSAMLKey)
}

func (b *grpcBridge) AdminListNativeProducts(ctx context.Context, in *identitypb.AdminListNativeProductsRequest) (*identitypb.AdminListNativeProductsResponse, error) {
	return invoke(ctx, b, in, b.h.AdminListNativeProducts)
}

// ─── Per-project integration secrets (ADR-0027) ──────────────────────

func (b *grpcBridge) AdminSetProjectSecret(ctx context.Context, in *identitypb.AdminSetProjectSecretRequest) (*identitypb.AdminSetProjectSecretResponse, error) {
	return invoke(ctx, b, in, b.h.AdminSetProjectSecret)
}

func (b *grpcBridge) AdminListProjectSecrets(ctx context.Context, in *identitypb.AdminListProjectSecretsRequest) (*identitypb.AdminListProjectSecretsResponse, error) {
	return invoke(ctx, b, in, b.h.AdminListProjectSecrets)
}

func (b *grpcBridge) SetProjectSecret(ctx context.Context, in *identitypb.SetProjectSecretRequest) (*identitypb.SetProjectSecretResponse, error) {
	return invoke(ctx, b, in, b.h.SetProjectSecret)
}

func (b *grpcBridge) ListProjectSecrets(ctx context.Context, in *identitypb.ListProjectSecretsRequest) (*identitypb.ListProjectSecretsResponse, error) {
	return invoke(ctx, b, in, b.h.ListProjectSecrets)
}
