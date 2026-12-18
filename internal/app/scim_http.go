package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/scim"
)

// scimProjectsPath is where a project's SCIM surface is also served by its
// id: /scim/v2/projects/{project_id}/.
const scimProjectsPath = scim.DefaultBasePath + "/projects/"

// scimAuthFailureAuditCooldown is how often a project's audit log records a
// refused SCIM request: the first refusal is recorded at once, and those that
// follow within the cooldown are counted onto the next entry instead of each
// writing one. The log line is written for every refusal.
const scimAuthFailureAuditCooldown = time.Minute

// scimHandler serves inbound SCIM 2.0 provisioning (#260) under /scim/v2/.
// Each project provisions only its own users, with its own token (ADR-0027):
//
//   - /scim/v2/... serves the project the request resolved to: the project
//     whose auth domain it was sent to, whose key it carries, or the default
//     project;
//   - /scim/v2/projects/{project_id}/... serves the project it names, on a
//     request that resolved to that project or to the default project (the
//     server's own host), so one project's address never answers for
//     another.
//
// The bearer token must be the served project's own token. Any other,
// another project's included, is refused before anything is read.
type scimHandler struct {
	repo service.Repository
	// tokens resolves a project's SCIM token digest.
	tokens service.SCIMTokens
	// audit records the account-lifecycle audit entries a SCIM mutation
	// produces, using the SAME audit.Logger the admin/gRPC paths write through
	// (nil ⇒ no audit, matching the best-effort contract).
	audit *audit.Logger
	// publisher emits the user.* lifecycle events a SCIM mutation produces, via
	// the SAME service.EmitUserEvent construction site the admin/gRPC paths use
	// (nil ⇒ the no-op publisher).
	publisher events.Publisher
	// tenantID stamps the lifecycle event's TenantID, mirroring the admin path
	// (Config.DefaultTenantID).
	tenantID string
	logger   *zap.Logger
	// projects reads a project's stored policy (nil on drivers without a
	// control plane). defaultProjectID and defaultAccounts are the
	// env-configured default project and its account policy, used when the
	// served project is the default one, exactly as the project-resolution
	// middleware's default pin uses them.
	projects         service.ActiveProjectStore
	defaultProjectID string
	defaultAccounts  service.ProjectAccountsConfig

	// now is the clock the audit cooldown reads; nil is time.Now.
	now func() time.Time

	mu sync.Mutex
	// surfaces is the SCIM surface built for each project and base path an
	// authenticated request has been served under, so a request does not
	// build a provider and route table of its own. Only an authenticated
	// request adds one: the keys are bounded by the projects with a token.
	surfaces map[scimSurface]http.Handler
	// refusals is each project's audit cooldown on scim_auth_failed.
	refusals map[string]*scimRefusals
}

// scimSurface is a project's SCIM surface under one base path.
type scimSurface struct {
	projectID string
	base      string
}

// scimRefusals is when a project's audit log last recorded a refused SCIM
// request, and how many it has been refused since without an entry.
type scimRefusals struct {
	auditedAt  time.Time
	suppressed int
}

// mountSCIM registers inbound SCIM 2.0 provisioning (#260) when
// GATEWAY_SCIM_ENABLED is true; otherwise /scim/v2/* 404s and the headless
// RPCs are unaffected. tokens is the one source of each project's token
// (buildProjectRegistrations).
func mountSCIM(mux *http.ServeMux, deps Deps, tokens service.SCIMTokens, repo service.Repository, auditLog *audit.Logger, publisher events.Publisher, logger *zap.Logger) error {
	if !deps.Config.SCIMEnabled {
		logger.Info("scim_server_disabled",
			zap.String("hint", "set GATEWAY_SCIM_ENABLED=true to serve /scim/v2"))
		return nil
	}
	defaultAccounts, err := service.NewDefaultProjectAccounts(deps.Config)
	if err != nil {
		return fmt.Errorf("default project accounts config (check GATEWAY_DEFAULT_EMAIL_DOMAIN): %w", err)
	}
	logger.Info("scim_server_enabled", zap.String("mount", middleware.SCIMPathPrefix))
	(&scimHandler{
		repo:      repo,
		tokens:    tokens,
		audit:     auditLog,
		publisher: publisher,
		tenantID:  deps.Config.DefaultTenantID,
		logger:    logger,

		projects:         deps.ActiveProjects,
		defaultProjectID: deps.Config.DefaultProjectID,
		defaultAccounts:  defaultAccounts,
	}).register(mux)
	return nil
}

// register serves the SCIM surface on mux under /scim/v2/.
func (h *scimHandler) register(mux *http.ServeMux) {
	mux.Handle(middleware.SCIMPathPrefix, h)
}

// ServeHTTP authenticates the request as the served project's and hands it
// to the SCIM provider bound to that project.
//
// It pins the request to the served project by OVERWRITING any ProjectScope
// the upstream project-resolution middleware injected, so an audit write,
// which resolves its project from the request scope, lands under the project
// the token belongs to. The pinned scope carries the project's account
// policy, so a SCIM email change re-derives an account address exactly as a
// self-service one does. A failed token or policy read is a 503:
// provisioning without the policy would leave addresses spelling emails
// people gave up.
func (h *scimHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	projectID, base, ok := h.servedProject(r)
	if !ok {
		writeSCIMError(w, http.StatusNotFound, "no SCIM surface is served at this address")
		return
	}
	safeProjectID := strings.ReplaceAll(strings.ReplaceAll(observability.SanitizeLogValue(projectID), "\r", "_"), "\n", "_")
	ctx := service.WithProjectScope(r.Context(), &service.ProjectScope{ProjectID: projectID})
	reason, err := h.bearerRefusal(ctx, projectID, r.Header.Get("Authorization"))
	if err != nil {
		observability.MarkFaultLogged(ctx, "unavailable", err)
		cause := strings.ReplaceAll(strings.ReplaceAll(observability.SanitizeLogValue(err.Error()), "\r", "_"), "\n", "_")
		h.logger.Error("scim_token_unavailable",
			zap.String("project_id", safeProjectID),
			zap.String("cause", cause),
			zap.Error(err),
			observability.TraceContextField(ctx))
		http.Error(w, "project token unavailable", http.StatusServiceUnavailable)
		return
	}
	if reason != "" {
		h.refuse(ctx, w, r, projectID, base, reason)
		return
	}
	observability.SetVerifiedCaller(ctx, "scim", "project:"+projectID)
	accounts, active, err := h.projectAccounts(ctx, projectID)
	if err != nil {
		observability.MarkFaultLogged(ctx, "unavailable", err)
		cause := strings.ReplaceAll(strings.ReplaceAll(observability.SanitizeLogValue(err.Error()), "\r", "_"), "\n", "_")
		h.logger.Error("scim_project_policy_unavailable",
			zap.String("project_id", safeProjectID),
			zap.String("cause", cause),
			zap.Error(errors.New(cause)),
			observability.TraceContextField(ctx))
		http.Error(w, "project policy unavailable", http.StatusServiceUnavailable)
		return
	}
	if !active {
		h.refuse(ctx, w, r, projectID, base, scimRefusedProjectInactive)
		return
	}
	ctx = service.WithProjectScope(r.Context(), &service.ProjectScope{ProjectID: projectID, Accounts: accounts})
	h.surface(projectID, base).ServeHTTP(w, r.WithContext(ctx))
}

// surface is projectID's SCIM surface under base, built on the first request
// that needs it and kept.
func (h *scimHandler) surface(projectID, base string) http.Handler {
	key := scimSurface{projectID: projectID, base: base}
	h.mu.Lock()
	defer h.mu.Unlock()
	if handler, ok := h.surfaces[key]; ok {
		return handler
	}
	if h.surfaces == nil {
		h.surfaces = map[scimSurface]http.Handler{}
	}
	handler := h.provider(projectID).Handler(base)
	h.surfaces[key] = handler
	return handler
}

// servedProject is the project a SCIM request is for and the base path its
// surface is served under, or false when the request names no project this
// address may serve.
func (h *scimHandler) servedProject(r *http.Request) (projectID, base string, ok bool) {
	scope := service.ProjectScopeFromContext(r.Context())
	if scope == nil || scope.ProjectID == "" {
		return "", "", false
	}
	rest, named := strings.CutPrefix(r.URL.Path, scimProjectsPath)
	if !named {
		return scope.ProjectID, scim.DefaultBasePath, true
	}
	id, _, _ := strings.Cut(rest, "/")
	if !validSCIMProjectID(id) {
		return "", "", false
	}
	if id != scope.ProjectID && scope.ProjectID != h.defaultProjectID {
		return "", "", false
	}
	return id, scimProjectsPath + id, true
}

// validSCIMProjectID reports whether id can be a project id in a SCIM path:
// non-empty, of letters, digits, '-', '_' and '.' only. A project id is
// generated in that alphabet; anything else names no project, and is kept
// out of the provider's route patterns.
func validSCIMProjectID(id string) bool {
	if id == "" {
		return false
	}
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// provider builds the scim.Provider over the repository bound to projectID.
func (h *scimHandler) provider(projectID string) *scim.Provider {
	return scim.NewProvider(&repoSCIMStore{
		repo:      h.repo.WithProject(projectID),
		audit:     h.audit,
		publisher: h.publisher,
		projectID: projectID,
		tenantID:  h.tenantID,
		logger:    h.logger,
	})
}

// projectAccounts is the served project's account policy: the env default
// project's for the default project (as the middleware's default pin), else
// the project's stored config. active is false for a project that is not
// active. A deployment with no control plane has only the default project.
func (h *scimHandler) projectAccounts(ctx context.Context, projectID string) (service.ProjectAccountsConfig, bool, error) {
	if projectID == h.defaultProjectID || h.projects == nil {
		return h.defaultAccounts, true, nil
	}
	proj, err := h.projects.ActiveProjectByID(ctx, projectID)
	if err != nil {
		return service.ProjectAccountsConfig{}, false, err
	}
	if proj == nil {
		return service.ProjectAccountsConfig{}, false, nil
	}
	return proj.Accounts, true, nil
}

// Reasons a SCIM request is refused, recorded on the scim_auth_failed log
// line and, for a project that has a token, its audit entry.
const (
	scimRefusedMissingToken    = "missing_token"
	scimRefusedInvalidToken    = "invalid_token"
	scimRefusedNoProjectToken  = "project_has_no_token"
	scimRefusedProjectInactive = "project_inactive"
)

// bearerRefusal returns why the Authorization header does not authenticate
// the request as projectID's, or "" when it carries that project's token. A
// project with no token refuses every request.
func (h *scimHandler) bearerRefusal(ctx context.Context, projectID, authorization string) (string, error) {
	digest, err := h.tokens.ProjectSCIMTokenDigest(ctx, projectID)
	if err != nil {
		return "", err
	}
	if digest == nil {
		return scimRefusedNoProjectToken, nil
	}
	const prefix = "Bearer "
	token, ok := strings.CutPrefix(authorization, prefix)
	if !ok || token == "" {
		return scimRefusedMissingToken, nil
	}
	if !service.SCIMTokenMatches(digest, token) {
		return scimRefusedInvalidToken, nil
	}
	return "", nil
}

// refuse answers an unauthenticated SCIM request with a 401 and leaves a
// trace of it: a warning log line for operators watching the process and,
// when the project has a token being guessed at, a scim_auth_failed audit
// entry under that project, so a stream of guesses is visible rather than
// silent. The per-IP limit on the SCIM path bounds how many log lines one
// source can cause; the audit entries are bounded per project as well
// (scimAuthFailureAuditCooldown), since many sources together are not. The
// log names the base path the request resolved to (servedProject), never the
// request's own path, which is the caller's to write.
func (h *scimHandler) refuse(ctx context.Context, w http.ResponseWriter, r *http.Request, projectID, base, reason string) {
	safeProjectID := strings.ReplaceAll(strings.ReplaceAll(observability.SanitizeLogValue(projectID), "\r", "_"), "\n", "_")
	safeBase := strings.ReplaceAll(strings.ReplaceAll(observability.SanitizeLogValue(base), "\r", "_"), "\n", "_")
	clientIP := r.Header.Get(middleware.ClientIPHeader)
	safeClientIP := strings.ReplaceAll(strings.ReplaceAll(observability.SanitizeLogValue(clientIP), "\r", "_"), "\n", "_")
	observability.MarkRefusalLogged(ctx, reason)
	h.logger.Warn("scim_auth_failed",
		zap.String("project_id", safeProjectID),
		zap.String("reason", reason),
		zap.String("reason_code", reason),
		zap.String("base_path", safeBase),
		zap.String("client_ip", safeClientIP),
		observability.TraceContextField(ctx))
	if h.audit != nil && reason != scimRefusedNoProjectToken {
		if suppressed, record := h.auditRefusal(projectID); record {
			h.audit.Log(ctx, audit.EventSCIMAuthFailed,
				audit.WithActor(scimAuditActor),
				audit.WithIP(clientIP),
				audit.WithUserAgent(r.UserAgent()),
				audit.WithSuccess(false),
				audit.WithDetails(map[string]any{"reason": reason, "refusals_not_recorded": suppressed}),
			)
		}
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeSCIMError(w, http.StatusUnauthorized, "invalid or missing bearer token")
}

// auditRefusal reports whether a refused request at projectID is recorded
// in its audit log, and how many were refused without an entry since the
// last one was.
func (h *scimHandler) auditRefusal(projectID string) (suppressed int, record bool) {
	now := time.Now
	if h.now != nil {
		now = h.now
	}
	at := now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.refusals == nil {
		h.refusals = map[string]*scimRefusals{}
	}
	last, seen := h.refusals[projectID]
	if seen && at.Sub(last.auditedAt) < scimAuthFailureAuditCooldown {
		last.suppressed++
		return 0, false
	}
	if seen {
		suppressed = last.suppressed
	}
	h.refusals[projectID] = &scimRefusals{auditedAt: at}
	return suppressed, true
}

// writeSCIMError writes a SCIM-shaped error (RFC 7644 §3.12) the handler
// answers before the provider runs.
func writeSCIMError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"schemas":[%q],"detail":%q,"status":"%d"}`, scim.SchemaError, detail, status)
}

// repoSCIMStore adapts service.Repository to scim.Store. It maps the SCIM
// User core schema onto the host User model: userName ⇒ email (canonicalized
// as sign-up canonicalizes it, emailaddr.Canonicalize, so a provisioned
// account is the one sign-in and a later self-sign-up resolve), externalId ⇒
// ExternalID, name ⇒ a single Name field is not stored (the host has only a
// display Name), so given/family are joined into Name and split back out on
// read for round-tripping. active is the inverse of the "deactivated" status;
// deactivation also revokes sessions + refresh tokens to take effect at once,
// matching AdminService.DeactivateUser.
//
// Every mutation records the SAME audit entry and emits the SAME user.*
// lifecycle event the equivalent admin/gRPC operation does, so a SCIM offboard
// fires the downstream-deprovisioning webhooks an admin-driven one would. The
// event is built through the one shared site (service.EmitUserEvent), not
// reimplemented here. audit/publisher are nil-tolerant (best-effort).
type repoSCIMStore struct {
	repo      service.Repository
	audit     *audit.Logger
	publisher events.Publisher
	projectID string
	tenantID  string
	logger    *zap.Logger
}

const (
	statusActive      = "active"
	statusDeactivated = "deactivated"
)

// scimAuditActor is the fixed actor recorded on a SCIM-driven audit entry: the
// SCIM surface has no user principal (its sole credential is the project's SCIM
// token), so the acting identity is the SCIM system. scimAuditSource tags
// the entry's details so the audit trail distinguishes SCIM-driven lifecycle
// changes from admin/gRPC ones.
const (
	scimAuditActor  = "system:scim"
	scimAuditSource = "scim"
)

// logAudit records a best-effort SCIM audit entry, mirroring the admin path's
// audit.Logger.Log call shape. A nil logger is a no-op.
func (s *repoSCIMStore) logAudit(ctx context.Context, event audit.EventType, targetID string, details map[string]any) {
	if s.audit == nil {
		return
	}
	opts := []audit.Option{
		audit.WithActor(scimAuditActor),
		audit.WithTarget(targetID),
		audit.WithSuccess(true),
	}
	if details != nil {
		opts = append(opts, audit.WithDetails(details))
	}
	s.audit.Log(ctx, event, opts...)
}

// emitLifecycle publishes one user.* lifecycle event through the shared
// construction site. A nil publisher is a no-op.
func (s *repoSCIMStore) emitLifecycle(ctx context.Context, t events.EventType, u *service.User) {
	service.EmitUserEvent(ctx, s.publisher, s.logger, s.projectID, s.tenantID, t, u)
}

// emitUserChange records the audit entry + lifecycle event for a PUT/PATCH,
// mirroring AdminService's UNCONDITIONAL-on-target-state behavior so the
// deprovisioning signal is never lost:
//
//   - deactivating (the request set active:false) → user_deactivated audit +
//     user.deactivated event, emitted REGARDLESS of the pre-write state. This
//     is the fix for the retry-after-partial-failure hole: if the status write
//     committed but revocation failed on a prior attempt, the row is already
//     "deactivated", yet a retry — whose request still sets active:false — must
//     re-emit user.deactivated (a transition-gated check would misclassify it
//     as a no-op profile update and permanently drop the deprovision signal).
//   - reactivating (the request set active:true on a previously-deactivated
//     account) → user_reactivated audit + user.updated event.
//   - any other change → user.updated event only (matching
//     AdminService.UpdateUser, which records no audit entry).
//
// deactivating/reactivating are derived from the REQUESTED target state by the
// caller, not from the observed transition.
func (s *repoSCIMStore) emitUserChange(ctx context.Context, deactivating, reactivating bool, updated *service.User) {
	switch {
	case deactivating:
		s.logAudit(ctx, audit.EventUserDeactivated, updated.ID, map[string]any{"source": scimAuditSource})
		s.emitLifecycle(ctx, events.EventUserDeactivated, updated)
	case reactivating:
		s.logAudit(ctx, audit.EventUserReactivated, updated.ID, map[string]any{"source": scimAuditSource})
		s.emitLifecycle(ctx, events.EventUserUpdated, updated)
	default:
		s.emitLifecycle(ctx, events.EventUserUpdated, updated)
	}
}

// isActiveStatus reports whether a host status string is an active (non-
// deactivated) account, the inverse of the "deactivated" sentinel.
func isActiveStatus(status string) bool {
	return !strings.EqualFold(status, statusDeactivated)
}

// scimStatusChange is the status a SCIM write that sets active stores, and
// whether it stores one. SCIM shows every account that is not deactivated as
// active, pending ones included, so a write that repeats the state SCIM showed
// changes nothing and leaves the account's own status alone. That keeps
// active:true from turning an account that is pending parental consent,
// scheduled for deletion or invited into an active one: each of those leaves
// its status only by its own flow, as service.reactivationRefusal says for
// ReactivateUser. Only a deactivated account becomes active. Deactivating is
// allowed from any status: it is the offboarding signal an identity provider
// sends, and it takes the account out of use.
func scimStatusChange(current string, active bool) (status string, changes bool) {
	if active == isActiveStatus(current) {
		return "", false
	}
	if active {
		return statusActive, true
	}
	return statusDeactivated, true
}

func (s *repoSCIMStore) CreateUser(ctx context.Context, u scim.User) (scim.User, error) {
	// An identity provider provisions email accounts, which a project with
	// email accounts off has none of: SCIM is an admin channel, refused as
	// admin creation is.
	if scope := service.ProjectScopeFromContext(ctx); scope != nil && scope.Accounts.EmailAccountsOff() {
		return scim.User{}, fmt.Errorf("%w: this project does not create email accounts", scim.ErrForbidden)
	}
	status := statusActive
	if !u.Active {
		status = statusDeactivated
	}
	email, err := scimEmail(u.Email)
	if err != nil {
		return scim.User{}, err
	}
	name, err := scimName(u.GivenName, u.FamilyName)
	if err != nil {
		return scim.User{}, err
	}
	su := &service.User{
		Email:      email,
		Name:       name,
		ExternalID: u.ExternalID,
		Status:     status,
		Role:       "member",
	}
	id, err := s.repo.CreateUser(ctx, su)
	if err != nil {
		return scim.User{}, mapStoreErr(err)
	}
	su.ID = id

	// Mirror AdminService.InviteUser(createImmediately): a provisioned user
	// records a user_invited audit entry and emits user.created so downstream
	// SaaS can provision access.
	s.logAudit(ctx, audit.EventUserInvited, id, map[string]any{"source": scimAuditSource, "email": su.Email})
	s.emitLifecycle(ctx, events.EventUserCreated, su)

	return toSCIMUser(su), nil
}

// refuseManaged refuses, with scim.ErrForbidden, a SCIM write to an account
// a tenant manages: the tenant owns its lifecycle and its address, so an
// identity provider may read it but not replace, patch, deactivate or delete
// it. Each refusal is logged as managed_account_refused with the operation.
func (s *repoSCIMStore) refuseManaged(u *service.User, op string) error {
	if u.ManagedByTenantID == "" {
		return nil
	}
	s.logger.Info("managed_account_refused",
		zap.String("project_id", s.projectID), zap.String("tenant_id", u.ManagedByTenantID),
		zap.String("user_id", u.ID), zap.String("surface", "scim:"+op))
	return fmt.Errorf("%w: a tenant manages this account", scim.ErrForbidden)
}

// loadSCIMAddressable resolves the user behind a SCIM id, or ErrNotFound.
//
// Anonymous accounts are deliberately absent from this surface. They hold no
// email, and RFC 7643 §4.1.1 makes userName REQUIRED and unique — so
// exporting one yields a resource with an empty userName, and the list
// filter excludes them for that reason. Every by-id method resolves through
// here so the store answers consistently: a write that "repaired" a blank
// userName would give the account a real address while is_anonymous stayed
// true, making it email-loginable AND still matched by the retention sweep,
// which hard-deletes it with its sessions. UpgradeAnonymousAccount is the
// one path that attaches an identity and clears the flag together.
//
// A merged account is absent too: it is retired for good, so no PUT or PATCH
// may reactivate it or change it; its successor is the account to provision.
func (s *repoSCIMStore) loadSCIMAddressable(ctx context.Context, id string) (*service.User, error) {
	u, err := s.repo.GetUser(ctx, id)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	// A non-human identity is not provisioned by an IdP and has no userName,
	// so it is no more addressable here than it is listed.
	if u == nil || u.IsAnonymous || u.MergedIntoUserID != "" || u.IsNonHumanIdentity() {
		return nil, scim.ErrNotFound
	}
	return u, nil
}

func (s *repoSCIMStore) GetUser(ctx context.Context, id string) (scim.User, error) {
	u, err := s.loadSCIMAddressable(ctx, id)
	if err != nil {
		return scim.User{}, err
	}
	return toSCIMUser(u), nil
}

func (s *repoSCIMStore) ReplaceUser(ctx context.Context, id string, u scim.User) (scim.User, error) {
	existing, err := s.loadSCIMAddressable(ctx, id)
	if err != nil {
		return scim.User{}, err
	}
	if err := s.refuseManaged(existing, "ReplaceUser"); err != nil {
		return scim.User{}, err
	}
	status, changesStatus := scimStatusChange(existing.Status, u.Active)
	email, err := scimEmail(u.Email)
	if err != nil {
		return scim.User{}, err
	}
	name, err := scimName(u.GivenName, u.FamilyName)
	if err != nil {
		return scim.User{}, err
	}
	fields := map[string]any{
		"email":       email,
		"name":        name,
		"external_id": u.ExternalID,
		// Stamp updated_at so meta.lastModified reflects this write.
		"updated_at": time.Now().UnixMilli(),
	}
	if changesStatus {
		fields["status"] = status
	}
	unverified := unverifyOnEmailChange(fields, existing, email)
	if err := s.writeUser(ctx, existing, fields); err != nil {
		return scim.User{}, err
	}
	if unverified {
		s.auditEmailUnverified(ctx, existing)
	}
	// A PUT that flips the user to inactive must take effect immediately, the
	// same as a PATCH active:false — otherwise a deprovisioned account keeps
	// its live sessions and refresh tokens until they expire.
	if !u.Active {
		if err := s.revokeUserAccess(ctx, id); err != nil {
			return scim.User{}, err
		}
	}
	updated, err := s.repo.GetUser(ctx, id)
	if err != nil {
		return scim.User{}, mapStoreErr(err)
	}
	if updated == nil {
		return scim.User{}, scim.ErrNotFound
	}
	s.followEmailChange(ctx, existing, updated)
	// A PUT always carries the full target active state, so a false deactivates
	// and a true on a previously-deactivated account reactivates.
	s.emitUserChange(ctx, !u.Active, changesStatus && u.Active, updated)
	return toSCIMUser(updated), nil
}

// writeUser stores fields on existing, the account as the write read it. Every
// write holds only while the account still has the status it was read with
// and is not merged away: the write was judged on that read (whether it may
// change the status, whether the account is SCIM's to change at all), and
// another writer may have scheduled its deletion, put it behind a
// parental-consent hold, merged it away or deactivated it since. A status
// written over that would undo it, and a profile written to a merged-away
// account would land on an account SCIM no longer addresses. A lost race is
// scim.ErrChanged with nothing written, the same refusal the admin
// reactivation gives; an identity provider reads the account again and
// retries.
func (s *repoSCIMStore) writeUser(ctx context.Context, existing *service.User, fields map[string]any) error {
	err := s.repo.UpdateUserIfStatus(ctx, existing.ID, existing.Status, fields)
	if errors.Is(err, service.ErrAccountChanged) {
		return fmt.Errorf("%w: the account changed while it was being updated; read it again and retry", scim.ErrChanged)
	}
	return mapStoreErr(err)
}

// unverifyOnEmailChange marks the account's email unverified when a SCIM write
// moves it to an address its earlier proof does not reach: the IdP asserts
// the new address, it does not prove the user receives mail there. It clears
// the flag whatever the read said, so a verification of the old address
// landing between the read and this write cannot carry over to the new one.
// It reports whether it cleared the flag.
func unverifyOnEmailChange(fields map[string]any, before *service.User, email string) bool {
	if service.ProofCarriesTo(before.Email, email) {
		return false
	}
	fields["email_verified"] = false
	fields["email_verified_at"] = int64(0)
	return true
}

// auditEmailUnverified records that a SCIM write left the account's email
// unverified. It is recorded for every such write, not only one that read
// verified, because the write clears a verification that lands after the read.
func (s *repoSCIMStore) auditEmailUnverified(ctx context.Context, before *service.User) {
	s.logAudit(ctx, audit.EventEmailUnverified, before.ID, map[string]any{
		"source":       scimAuditSource,
		"was_verified": before.EmailVerified,
	})
}

// followEmailChange releases the account address that spells the old email
// when a SCIM write changed its spelling, and issues the one that spells the
// new email while that is verified; an unverified email gets its address at
// the account's first session after verification. The address follows the
// spelling, so this compares spellings, while verification follows the
// mailbox (unverifyOnEmailChange).
func (s *repoSCIMStore) followEmailChange(ctx context.Context, before, after *service.User) {
	if service.FoldEmail(before.Email) == service.FoldEmail(after.Email) {
		return
	}
	service.ReissueAddressAfterEmailChange(ctx, s.repo, s.logger, after)
}

// revokeUserAccess kills a user's live sessions and refresh tokens, and those
// of the non-human identities they own, so a deactivation or deletion takes
// effect at once rather than at token expiry. It is service.RevokeUserAccess,
// the one implementation the admin and self-service paths use, and backs the
// PATCH active:false, the PUT (ReplaceUser) deactivation and the DELETE paths.
func (s *repoSCIMStore) revokeUserAccess(ctx context.Context, id string) error {
	if err := service.RevokeUserAccess(ctx, s.repo, id, time.Now().UnixMilli()); err != nil {
		return mapStoreErr(err)
	}
	return nil
}

// PatchUser applies a SCIM PATCH partial update: only the non-nil fields of
// patch are written, mirroring the ReplaceUser attribute mapping (userName /
// email → email, given/family → display name, externalId → external_id, active
// → status). The current display name is read first so a patch of only
// givenName (or familyName) preserves the other half. Setting active false
// revokes sessions + refresh tokens, exactly like the PUT deactivation path.
func (s *repoSCIMStore) PatchUser(ctx context.Context, id string, patch scim.UserPatch) (scim.User, error) {
	existing, err := s.loadSCIMAddressable(ctx, id)
	if err != nil {
		return scim.User{}, err
	}
	if err := s.refuseManaged(existing, "PatchUser"); err != nil {
		return scim.User{}, err
	}

	fields := map[string]any{}
	unverified := false
	// userName and email both map to the host email column; an explicit email
	// wins when both are present, and only the value that is stored is
	// validated, so an IdP whose userName is not an address can still send
	// one alongside it.
	address := patch.UserName
	if patch.Email != nil {
		address = patch.Email
	}
	if address != nil {
		email, err := scimEmail(*address)
		if err != nil {
			return scim.User{}, err
		}
		fields["email"] = email
		unverified = unverifyOnEmailChange(fields, existing, email)
	}
	if patch.ExternalID != nil {
		fields["external_id"] = *patch.ExternalID
	}
	if patch.GivenName != nil || patch.FamilyName != nil {
		given, family := splitDisplayName(existing.Name)
		if patch.GivenName != nil {
			given = *patch.GivenName
		}
		if patch.FamilyName != nil {
			family = *patch.FamilyName
		}
		name, err := scimName(given, family)
		if err != nil {
			return scim.User{}, err
		}
		fields["name"] = name
	}
	deactivate, reactivating, changesStatus := false, false, false
	if patch.Active != nil {
		var status string
		status, changesStatus = scimStatusChange(existing.Status, *patch.Active)
		if changesStatus {
			fields["status"] = status
		}
		deactivate = !*patch.Active
		reactivating = changesStatus && *patch.Active
	}
	// Stamp updated_at so meta.lastModified reflects the change.
	fields["updated_at"] = time.Now().UnixMilli()

	if err := s.writeUser(ctx, existing, fields); err != nil {
		return scim.User{}, err
	}
	if unverified {
		s.auditEmailUnverified(ctx, existing)
	}
	if deactivate {
		if err := s.revokeUserAccess(ctx, id); err != nil {
			return scim.User{}, err
		}
	}
	updated, err := s.repo.GetUser(ctx, id)
	if err != nil {
		return scim.User{}, mapStoreErr(err)
	}
	if updated == nil {
		return scim.User{}, scim.ErrNotFound
	}
	s.followEmailChange(ctx, existing, updated)
	// The deactivation / reactivation events derive from the REQUESTED target
	// state (patch.Active / the deactivate flag above), not the observed
	// transition, so a retry after a partial-failure deactivation re-emits
	// user.deactivated rather than misclassifying the already-deactivated row as
	// a plain profile update. An absent active leaves the account state
	// unchanged (a profile-only patch).
	s.emitUserChange(ctx, deactivate, reactivating, updated)
	return toSCIMUser(updated), nil
}

func (s *repoSCIMStore) DeleteUser(ctx context.Context, id string) error {
	existing, err := s.loadSCIMAddressable(ctx, id)
	if err != nil {
		return err
	}
	if err := s.refuseManaged(existing, "DeleteUser"); err != nil {
		return err
	}
	// Before the delete, so the non-human identities the user owns are cut off
	// too: the delete cascade reaches the user's own sessions, not theirs.
	if err := s.revokeUserAccess(ctx, id); err != nil {
		return err
	}
	if err := s.repo.DeleteUser(ctx, id); err != nil {
		return mapStoreErr(err)
	}

	// Mirror AdminService.DeleteUser: a hard delete records a user_deleted audit
	// entry and is a deprovisioning signal, so it emits user.deactivated for
	// downstream access removal.
	s.logAudit(ctx, audit.EventUserDeleted, id, map[string]any{"source": scimAuditSource})
	existing.Status = statusDeactivated
	s.emitLifecycle(ctx, events.EventUserDeactivated, existing)

	return nil
}

func (s *repoSCIMStore) ListUsers(ctx context.Context, f scim.ListFilter) ([]scim.User, int, error) {
	// userName maps to email; both filter the same column.
	email := f.Email
	if email == "" {
		email = f.UserName
	}
	if email != "" {
		resolved, err := s.filterEmail(ctx, email)
		if err != nil {
			return nil, 0, err
		}
		// A filter on a blank address names nobody. Passed on as "" it would
		// read as no filter at all and list every user.
		if resolved == "" {
			return nil, 0, nil
		}
		email = resolved
	}
	offset := f.StartIndex - 1
	if offset < 0 {
		offset = 0
	}
	filter := service.UserListFilter{
		Email:      email,
		ExternalID: f.ExternalID,
		Offset:     offset,
		Limit:      f.Count, // the provider always supplies a clamped, positive page size
	}
	// totalResults is the count of ALL matching rows, computed in the DB
	// independently of the page window — so it reflects the whole project and
	// is never truncated to the page size or the MaxUserListLimit cap. The page
	// itself is fetched with the real offset/limit, so a client can page beyond
	// the first 500 users.
	total, err := s.repo.CountUsers(ctx, filter)
	if err != nil {
		return nil, 0, mapStoreErr(err)
	}
	// count=0 (RFC 7644 §3.4.2.4) is a totals-only request: the provider emits
	// zero resources, so skip the page SELECT entirely rather than fetch and
	// discard a window.
	if f.Count == 0 {
		return nil, total, nil
	}
	page, err := s.repo.ListUsers(ctx, filter)
	if err != nil {
		return nil, 0, mapStoreErr(err)
	}
	out := make([]scim.User, 0, len(page))
	for _, u := range page {
		out = append(out, toSCIMUser(u))
	}
	return out, total, nil
}

// scimEmail is the address a SCIM write stores for an IdP's userName or
// email: its canonical form, refused as an invalid value when that is not a
// mailbox an account can hold (a bare "+tag" local part, no domain).
func scimEmail(raw string) (string, error) {
	email, usable := emailaddr.Mailbox(raw)
	if !usable {
		return "", fmt.Errorf("%w: %q is not a usable email address", scim.ErrInvalidValue, raw)
	}
	return email, nil
}

// filterEmail resolves a userName / emails filter value to the address to
// match. The writes above store the canonical form, so that is what the filter
// matches — unless no account has it and the value as sent names one: an
// account provisioned before SCIM canonicalized was stored as the IdP spelled
// it, and an IdP re-sync filters by that spelling before deciding to create,
// so missing it would create a second account for the same mailbox. The next
// PUT or PATCH of that account rewrites it in canonical form.
func (s *repoSCIMStore) filterEmail(ctx context.Context, raw string) (string, error) {
	canonical := emailaddr.Canonicalize(raw)
	asSent := strings.TrimSpace(raw)
	if service.FoldEmail(asSent) == service.FoldEmail(canonical) {
		return canonical, nil
	}
	n, err := s.repo.CountUsers(ctx, service.UserListFilter{Email: canonical})
	if err != nil {
		return "", mapStoreErr(err)
	}
	if n > 0 {
		return canonical, nil
	}
	return asSent, nil
}

func toSCIMUser(u *service.User) scim.User {
	given, family := splitDisplayName(u.Name)
	return scim.User{
		ID:         u.ID,
		ExternalID: u.ExternalID,
		UserName:   u.Email,
		Email:      u.Email,
		GivenName:  given,
		FamilyName: family,
		Active:     isActiveStatus(u.Status),
		CreatedAt:  u.CreatedAt,
		UpdatedAt:  u.UpdatedAt,
	}
}

func joinName(given, family string) string {
	return strings.TrimSpace(strings.TrimSpace(given) + " " + strings.TrimSpace(family))
}

// scimName is the name a SCIM write stores for an IdP's givenName and
// familyName: the two joined, refused as an invalid value when it is not a
// name an account may hold (a control character, which would reach the
// mails that greet the user by name).
func scimName(given, family string) (string, error) {
	name, err := service.NormalizeHumanName("name", joinName(given, family))
	if err != nil {
		return "", fmt.Errorf("%w: %w", scim.ErrInvalidValue, err)
	}
	return name, nil
}

func splitDisplayName(full string) (given, family string) {
	full = strings.TrimSpace(full)
	if full == "" {
		return "", ""
	}
	if i := strings.LastIndex(full, " "); i >= 0 {
		return strings.TrimSpace(full[:i]), strings.TrimSpace(full[i+1:])
	}
	return full, ""
}

// mapStoreErr translates service-layer sentinels to the SCIM store sentinels
// the provider understands. service.ErrAlreadyExists ⇒ 409; everything else
// is surfaced as an internal error by the provider.
func mapStoreErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, service.ErrAlreadyExists):
		return scim.ErrConflict
	case errors.Is(err, service.ErrNotFound):
		return scim.ErrNotFound
	default:
		return err
	}
}
