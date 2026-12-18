package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

// Native product selectors. A native client names the product it signs in
// for, and the operator decides which project each selector belongs to: a
// project that could claim a selector itself would receive another product's
// sign-ins, so the claim is the operator's alone and a selector belongs to at
// most one project.
const (
	// maxNativeProductBytes bounds a selector. Native clients often send an
	// application identifier, which is why the shape allows dots.
	maxNativeProductBytes = 128
	// nativeProductClaimSourceUpgrade is the source recorded on the audit event
	// of a claim made by the upgrade from GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS.
	nativeProductClaimSourceUpgrade = "upgrade"
	// nativeProductClaimSourceOperator is the source of a claim an operator made.
	nativeProductClaimSourceOperator = "operator"
	// nativeProductImportStep is the record, in the upgrade steps, that the
	// import of the server's product map finished.
	nativeProductImportStep = "native_product_claims"
)

// nativeProductPattern is the shape of a normalized selector.
var nativeProductPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,` + strconv.Itoa(maxNativeProductBytes-1) + `}$`)

// ErrNativeProductIsProjectID is a claim of a selector that is another
// project's id, in any case. A native client may send a project's id as its
// product, so the claim would take that project's sign-ins. It is an
// ErrInvalidArgument.
var ErrNativeProductIsProjectID = fmt.Errorf("%w: product is the id of another project", ErrInvalidArgument)

// NativeProductRoutes resolves the product selector of a native sign-in to the
// project that holds it.
type NativeProductRoutes interface {
	// ProjectIDForNativeProduct returns the project that holds product, a
	// normalized selector, or ok=false when no project does.
	ProjectIDForNativeProduct(ctx context.Context, product string) (projectID string, ok bool, err error)
}

// NativeProductStore is the control-plane record of which project holds each
// product selector. A selector is held by one project at a time, however many
// replicas claim it together.
type NativeProductStore interface {
	NativeProductRoutes
	// ClaimNativeProduct gives product to the project and reports whether it
	// changed anything: claiming a selector the project already holds is a
	// no-op (false). It checks, in this order, that the project exists
	// (ErrNotFound), that product is not another project's id however it is
	// cased (ErrNativeProductIsProjectID: a native client may send a project's
	// id as its product, and a claim would take those sign-ins), and that no
	// other project holds it (ErrAlreadyExists).
	ClaimNativeProduct(ctx context.Context, projectID, product string, atMs int64) (claimed bool, err error)
	// ReleaseNativeProduct takes product from the project that holds it. A
	// selector the project does not hold is ErrNotFound.
	ReleaseNativeProduct(ctx context.Context, projectID, product string) error
	// ListNativeProducts returns the selectors the project holds, sorted.
	ListNativeProducts(ctx context.Context, projectID string) ([]string, error)
}

// WithNativeProducts lets the operator claim and release product selectors
// and returns the service for chaining. Without it those RPCs are
// ErrUnimplemented.
func (s *ControlPlaneAdminService) WithNativeProducts(store NativeProductStore) *ControlPlaneAdminService {
	s.nativeProducts = store
	return s
}

// normalizeNativeProduct returns the stored form of a selector, or
// ErrInvalidArgument when it cannot be one.
func normalizeNativeProduct(raw string) (string, error) {
	product := normalizeProductSlug(raw)
	if !nativeProductPattern.MatchString(product) {
		return "", fmt.Errorf("%w: product must be 1 to %d letters, digits, '.', '_' or '-', starting with a letter or digit", ErrInvalidArgument, maxNativeProductBytes)
	}
	return product, nil
}

// operatorNativeProductCall admits an operator call on a project's native
// product selectors: the admin secret or a platform admin, never a
// tenant_operator credential, whose authority is a tenant's. It returns the
// context bound to the operator, which records who acted.
func (s *ControlPlaneAdminService) operatorNativeProductCall(ctx context.Context, call OperatorCall, access operatorAccess) (context.Context, string, error) {
	op, err := s.authorize(ctx, call.Credentials, access)
	if err != nil {
		return nil, "", err
	}
	if op.isCredential() {
		return nil, "", ErrPermissionDenied
	}
	if s.nativeProducts == nil {
		return nil, "", ErrUnimplemented
	}
	projectID := strings.TrimSpace(call.ProjectID)
	if projectID == "" {
		return nil, "", fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	return op.bind(ctx), projectID, nil
}

// AdminClaimNativeProduct gives the project a product selector, so that a
// native client sending it signs in to that project. A project that does not
// exist is ErrNotFound; a selector that is another project's id, in any
// case, is ErrInvalidArgument; one held by another project is
// ErrAlreadyExists. A claim that changes nothing writes no audit event.
func (s *ControlPlaneAdminService) AdminClaimNativeProduct(ctx context.Context, call OperatorCall, rawProduct string) error {
	ctx, projectID, err := s.operatorNativeProductCall(ctx, call, operatorWrite)
	if err != nil {
		return err
	}
	product, err := normalizeNativeProduct(rawProduct)
	if err != nil {
		return err
	}
	claimed, err := s.nativeProducts.ClaimNativeProduct(ctx, projectID, product, s.nowFunc())
	if err != nil {
		return err
	}
	if claimed {
		s.auditNativeProduct(ctx, audit.EventNativeProductClaimed, projectID, product, nativeProductClaimSourceOperator)
	}
	return nil
}

// AdminReleaseNativeProduct takes a product selector from the project that
// holds it.
func (s *ControlPlaneAdminService) AdminReleaseNativeProduct(ctx context.Context, call OperatorCall, rawProduct string) error {
	ctx, projectID, err := s.operatorNativeProductCall(ctx, call, operatorWrite)
	if err != nil {
		return err
	}
	product, err := normalizeNativeProduct(rawProduct)
	if err != nil {
		return err
	}
	if err := s.nativeProducts.ReleaseNativeProduct(ctx, projectID, product); err != nil {
		return err
	}
	s.auditNativeProduct(ctx, audit.EventNativeProductReleased, projectID, product, nativeProductClaimSourceOperator)
	return nil
}

// AdminListNativeProducts returns the product selectors the project holds.
func (s *ControlPlaneAdminService) AdminListNativeProducts(ctx context.Context, call OperatorCall) ([]string, error) {
	ctx, projectID, err := s.operatorNativeProductCall(ctx, call, operatorRead)
	if err != nil {
		return nil, err
	}
	return s.nativeProducts.ListNativeProducts(ctx, projectID)
}

func (s *ControlPlaneAdminService) auditNativeProduct(ctx context.Context, event audit.EventType, projectID, product, source string) {
	s.audit.Log(WithProjectScope(ctx, &ProjectScope{ProjectID: projectID}), event, audit.WithSuccess(true), audit.WithDetails(map[string]any{
		"project_id": projectID,
		"product":    product,
		"source":     source,
	}))
}

// NativeProductImport is the upgrade that keeps a deployment's native
// sign-ins routed. Before selectors were claimed in the control plane, the
// server's GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS mapped them to projects. Run,
// once, at the first boot of a server that has the claims, records each pair
// of that map as a claim, so the deployment routes as it did. The map is not
// read again: a claim an operator releases afterwards stays released.
type NativeProductImport struct {
	store   NativeProductStore
	steps   UpgradeStepStore
	pairs   map[string]string
	audit   *audit.Logger
	logger  *zap.Logger
	nowFunc func() time.Time
}

// NewNativeProductImport returns the import of pairs, product to project id,
// as the server's configuration holds them.
func NewNativeProductImport(store NativeProductStore, steps UpgradeStepStore, pairs map[string]string, auditLog *audit.Logger, logger *zap.Logger) *NativeProductImport {
	return &NativeProductImport{store: store, steps: steps, pairs: pairs, audit: auditLog, logger: logger, nowFunc: time.Now}
}

// Run imports the pairs unless an earlier boot has, and returns how many
// claims it made (a pair the project already holds is not one). A pair that
// cannot be a claim because of its own shape (a selector of the wrong shape) or
// because the project it names does not exist is logged and left out: a native
// login through it did not reach a working project before either. A selector
// that is another project's id, or that another project holds, is different:
// left out, the sign-ins through it would reach another project after the
// upgrade than the map sent them to before. Run claims every other pair, then
// fails without recording the step, naming each such selector and the project
// involved, so the boot stops until the operator corrects the map. Any other
// failure also stops the run before it is recorded, so the next boot tries
// again and what it claimed is not claimed twice.
func (i *NativeProductImport) Run(ctx context.Context) (int, error) {
	_, done, err := i.steps.UpgradeStepDoneAt(ctx, nativeProductImportStep)
	if err != nil {
		return 0, fmt.Errorf("native product import: %w", err)
	}
	if done {
		return 0, nil
	}
	products := make([]string, 0, len(i.pairs))
	for product := range i.pairs {
		products = append(products, product)
	}
	sort.Strings(products)

	claimed := 0
	var conflicts []error
	for _, raw := range products {
		projectID := i.pairs[raw]
		product, err := normalizeNativeProduct(raw)
		inserted := false
		if err == nil {
			inserted, err = i.store.ClaimNativeProduct(ctx, projectID, product, i.nowFunc().UnixMilli())
		}
		switch {
		case err == nil && !inserted:
			// Held by this project already: nothing changed, so nothing to count or audit.
		case err == nil:
			claimed++
			i.audit.Log(WithProjectScope(ctx, &ProjectScope{ProjectID: projectID}), audit.EventNativeProductClaimed, audit.WithSuccess(true), audit.WithDetails(map[string]any{
				"project_id": projectID,
				"product":    product,
				"source":     nativeProductClaimSourceUpgrade,
			}))
		case errors.Is(err, ErrNativeProductIsProjectID), errors.Is(err, ErrAlreadyExists):
			conflicts = append(conflicts, fmt.Errorf("selector %q (mapped to project %q): %w", raw, projectID, err))
		case errors.Is(err, ErrInvalidArgument), errors.Is(err, ErrNotFound):
			observability.LoggerFor(ctx, i.logger).Warn("native_product_import_skipped",
				zap.String("product", raw), zap.String("project_id", projectID), zap.Error(err))
		default:
			return claimed, fmt.Errorf("native product import: product %q: %w", raw, err)
		}
	}
	if len(conflicts) > 0 {
		return claimed, fmt.Errorf("native product import: GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS cannot be imported until these are corrected: %w", errors.Join(conflicts...))
	}
	if err := i.steps.MarkUpgradeStepDone(ctx, nativeProductImportStep, i.nowFunc().UnixMilli()); err != nil {
		return claimed, fmt.Errorf("native product import: %w", err)
	}
	return claimed, nil
}
