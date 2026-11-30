package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/scim"
)

// scimHandler mounts the inbound SCIM 2.0 server (#260) under /scim/v2/. It
// is registered only when GATEWAY_SCIM_ENABLED is true (see register); when
// disabled the routes are never added and the mux 404s, leaving the headless
// RPCs untouched. Every request must carry the configured bearer token, and
// every SCIM operation is scoped to the single configured project (projectID,
// from GATEWAY_SCIM_PROJECT_ID) — NOT the project the request's Host/auth-domain
// resolves to. The deployment-wide bearer token therefore authorizes exactly
// one project's user pool: it can never read or mutate another project's users,
// no matter which auth-domain it is presented against.
type scimHandler struct {
	repo        service.Repository
	projectID   string
	bearerToken string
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
	// projects reads the configured project's stored policy (nil on drivers
	// without a control plane). defaultProjectID and defaultAccounts are the
	// env-configured default project and its account policy, used when the
	// SCIM project is the default one, exactly as the project-resolution
	// middleware's default pin uses them.
	projects         service.ActiveProjectStore
	defaultProjectID string
	defaultAccounts  service.ProjectAccountsConfig
}

// register wires the SCIM routes onto mux when enabled is true. The bearer
// auth wrapper runs before the SCIM provider so an unauthenticated request
// never reaches the store.
func (h *scimHandler) register(mux *http.ServeMux, enabled bool) {
	if !enabled {
		return
	}
	mux.Handle(middleware.SCIMPathPrefix, h.authenticate(h.scimProvider()))
}

// validateSCIMProject fails boot when GATEWAY_SCIM_PROJECT_ID does not name a
// real, ACTIVE control-plane project, so a typo surfaces as a clear startup
// error rather than a 500 on the first SCIM request. lookup is the driver's
// control-plane project-by-id read; it is nil on drivers without a control
// plane (memory), where there is nothing to verify against and the check is a
// no-op — matching how the native-OAuth product→project validation and
// ensureDefaultProject skip the memory driver.
func validateSCIMProject(lookup service.ActiveProjectStore, projectID string) error {
	if lookup == nil {
		return nil
	}
	proj, err := lookup.ActiveProjectByID(context.Background(), projectID)
	if err != nil {
		return fmt.Errorf("scim: verify GATEWAY_SCIM_PROJECT_ID %q: %w", projectID, err)
	}
	if proj == nil {
		return fmt.Errorf("scim: GATEWAY_SCIM_PROJECT_ID %q does not name an active project", projectID)
	}
	return nil
}

// scimProvider builds the scim.Provider over the repository bound to the single
// configured project. The binding is fixed (it does NOT read the request's
// resolved project), so the deployment-wide bearer token is constrained to that
// one project's users — the cross-project provisioning hole. The bound repo is
// built once and reused: every SCIM request shares the same project scope.
func (h *scimHandler) scimProvider() http.Handler {
	repo := h.repo.WithProject(h.projectID)
	store := &repoSCIMStore{
		repo:      repo,
		audit:     h.audit,
		publisher: h.publisher,
		projectID: h.projectID,
		tenantID:  h.tenantID,
		logger:    h.logger,
	}
	return scim.NewProvider(store).Handler()
}

// authenticate enforces the SCIM bearer token using a constant-time compare.
// A missing or wrong token is a 401 with a SCIM-shaped JSON error, and is
// logged and audited (see refuse).
//
// On success it pins the request to the configured project by OVERWRITING any
// ProjectScope the upstream project-resolution middleware injected from the
// request's Host/auth-domain. This is the same fixed binding the store's
// repository uses, so an audit write — which resolves its project from the
// request scope — lands under GATEWAY_SCIM_PROJECT_ID and never the
// Host-resolved project. It is what keeps the deployment-wide bearer token
// constrained to exactly one project across BOTH the data write and its audit.
//
// The pinned scope carries the project's account policy, read once the token
// is accepted, so a SCIM email change re-derives an account address exactly
// as a self-service one does. A failed policy read is a 503: provisioning
// without the policy would leave addresses spelling emails people gave up.
func (h *scimHandler) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := service.WithProjectScope(r.Context(), &service.ProjectScope{ProjectID: h.projectID})
		if reason := h.bearerRefusal(r.Header.Get("Authorization")); reason != "" {
			h.refuse(ctx, w, r, reason)
			return
		}
		accounts, err := h.projectAccounts(ctx)
		if err != nil {
			h.logger.Error("scim_project_policy_unavailable", zap.String("project_id", h.projectID), zap.Error(err))
			http.Error(w, "project policy unavailable", http.StatusServiceUnavailable)
			return
		}
		ctx = service.WithProjectScope(r.Context(), &service.ProjectScope{ProjectID: h.projectID, Accounts: accounts})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// projectAccounts is the SCIM project's account policy: the env default
// project's for the default project (as the middleware's default pin), else
// the project's stored config. A deployment with no control plane has only
// the default project.
func (h *scimHandler) projectAccounts(ctx context.Context) (service.ProjectAccountsConfig, error) {
	if h.projectID == h.defaultProjectID || h.projects == nil {
		return h.defaultAccounts, nil
	}
	proj, err := h.projects.ActiveProjectByID(ctx, h.projectID)
	if err != nil {
		return service.ProjectAccountsConfig{}, err
	}
	if proj == nil {
		return service.ProjectAccountsConfig{}, fmt.Errorf("project %q is not active", h.projectID)
	}
	return proj.Accounts, nil
}

// Reasons a SCIM request is refused, recorded on the scim_auth_failed audit
// entry and log line.
const (
	scimRefusedMissingToken = "missing_token"
	scimRefusedInvalidToken = "invalid_token"
)

// bearerRefusal returns why the Authorization header does not authenticate
// the SCIM surface, or "" when it carries the configured bearer token.
func (h *scimHandler) bearerRefusal(authorization string) string {
	const prefix = "Bearer "
	token, ok := strings.CutPrefix(authorization, prefix)
	if !ok || token == "" {
		return scimRefusedMissingToken
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(h.bearerToken)) != 1 {
		return scimRefusedInvalidToken
	}
	return ""
}

// refuse answers an unauthenticated SCIM request with a 401 and leaves a
// trace of it: a warning log line for operators watching the process and a
// scim_auth_failed audit entry under the SCIM project, so a stream of guesses
// at the deployment-wide token is visible rather than silent. The per-IP
// limit on the SCIM path bounds how many of either one source can cause.
func (h *scimHandler) refuse(ctx context.Context, w http.ResponseWriter, r *http.Request, reason string) {
	clientIP := r.Header.Get(middleware.ClientIPHeader)
	h.logger.Warn("scim_auth_failed",
		zap.String("reason", reason),
		zap.String("path", r.URL.Path),
		zap.String("client_ip", clientIP))
	if h.audit != nil {
		h.audit.Log(ctx, audit.EventSCIMAuthFailed,
			audit.WithActor(scimAuditActor),
			audit.WithIP(clientIP),
			audit.WithUserAgent(r.UserAgent()),
			audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"reason": reason}),
		)
	}
	w.Header().Set("Content-Type", "application/scim+json")
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"detail":"invalid or missing bearer token","status":"401"}`))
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
// SCIM surface has no user principal (its sole credential is the deployment-wide
// bearer token), so the acting identity is the SCIM system. scimAuditSource tags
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
	name, err := service.NormalizePersonName("name", joinName(given, family))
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
