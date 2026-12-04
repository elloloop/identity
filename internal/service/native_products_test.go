package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

const (
	testNativeProduct  = "acme-kids"
	testNativeProjectA = "proj-a"
	testNativeProjectB = "proj-b"
	// testNativeMixedCaseProject is a project id with capitals, which a native
	// client sends as its product verbatim.
	testNativeMixedCaseProject = "Proj-MixedCase"
	testNativeAdminSecret      = "native-admin-secret"
	nativeProductClaimEvent    = "native_product_claimed"
)

// fakeNativeProductStore is an in-memory NativeProductStore with the
// postgres store's semantics: a missing project is refused first, then a
// selector that is another project's id in any case, then one another project
// holds; claiming a held selector again changes nothing, and releasing is the
// holder's alone.
type fakeNativeProductStore struct {
	mu     sync.Mutex
	claims map[string]string // product → project id
	// known are the projects that exist; nil accepts every project id.
	known map[string]bool
	err   error
}

func newFakeNativeProductStore() *fakeNativeProductStore {
	return &fakeNativeProductStore{claims: map[string]string{}}
}

func (f *fakeNativeProductStore) ProjectIDForNativeProduct(_ context.Context, product string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", false, f.err
	}
	id, ok := f.claims[product]
	return id, ok, nil
}

func (f *fakeNativeProductStore) ClaimNativeProduct(_ context.Context, projectID, product string, _ int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return false, f.err
	}
	if f.known != nil {
		if !f.known[projectID] {
			return false, ErrNotFound
		}
		for id := range f.known {
			if id != projectID && strings.EqualFold(id, product) {
				return false, fmt.Errorf("%w (project %q)", ErrNativeProductIsProjectID, id)
			}
		}
	}
	holder, held := f.claims[product]
	if held && holder != projectID {
		return false, ErrAlreadyExists
	}
	f.claims[product] = projectID
	return !held, nil
}

func (f *fakeNativeProductStore) ReleaseNativeProduct(_ context.Context, projectID, product string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if holder, held := f.claims[product]; !held || holder != projectID {
		return ErrNotFound
	}
	delete(f.claims, product)
	return nil
}

func (f *fakeNativeProductStore) ListNativeProducts(_ context.Context, projectID string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	products := []string{}
	for product, holder := range f.claims {
		if holder == projectID {
			products = append(products, product)
		}
	}
	sort.Strings(products)
	return products, nil
}

type nativeProductFixture struct {
	*adminFixture
	claims *fakeNativeProductStore
}

func newNativeProductFixture(t *testing.T) *nativeProductFixture {
	t.Helper()
	f := &nativeProductFixture{adminFixture: newAdminFixture(testNativeAdminSecret), claims: newFakeNativeProductStore()}
	f.claims.known = map[string]bool{testNativeProjectA: true, testNativeProjectB: true, testNativeMixedCaseProject: true}
	f.svc.WithNativeProducts(f.claims)
	return f
}

func (f *nativeProductFixture) call(projectID string) OperatorCall {
	return OperatorCall{Credentials: asAdmin(testNativeAdminSecret), ProjectID: projectID}
}

func TestNormalizeNativeProduct(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, in, want string
		ok             bool
	}{
		{"lower-cased and trimmed", "  Acme-Kids ", "acme-kids", true},
		{"application identifier", "com.Example.App", "com.example.app", true},
		{"underscore", "acme_kids", "acme_kids", true},
		{"empty", "", "", false},
		{"blank", "   ", "", false},
		{"leading dash", "-acme", "", false},
		{"space inside", "acme kids", "", false},
		{"slash", "acme/kids", "", false},
		{"at the length bound", strings.Repeat("a", maxNativeProductBytes), strings.Repeat("a", maxNativeProductBytes), true},
		{"past the length bound", strings.Repeat("a", maxNativeProductBytes+1), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := normalizeNativeProduct(tc.in)
			if !tc.ok {
				require.ErrorIs(t, err, ErrInvalidArgument)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestAdminNativeProducts_ClaimListReleaseAndAudit(t *testing.T) {
	f := newNativeProductFixture(t)
	ctx := context.Background()

	require.NoError(t, f.svc.AdminClaimNativeProduct(ctx, f.call(testNativeProjectA), "  Acme-Kids"))
	require.NoError(t, f.svc.AdminClaimNativeProduct(ctx, f.call(testNativeProjectA), testNativeProduct), "claiming a held selector again is a no-op")
	assert.Equal(t, 1, f.audit.countByEventType(nativeProductClaimEvent), "a claim that changes nothing records nothing")

	got, err := f.svc.AdminListNativeProducts(ctx, f.call(testNativeProjectA))
	require.NoError(t, err)
	assert.Equal(t, []string{testNativeProduct}, got)
	other, err := f.svc.AdminListNativeProducts(ctx, f.call(testNativeProjectB))
	require.NoError(t, err)
	assert.Empty(t, other, "a selector is listed for its holder only")

	require.NoError(t, f.svc.AdminReleaseNativeProduct(ctx, f.call(testNativeProjectA), "ACME-KIDS"))
	got, err = f.svc.AdminListNativeProducts(ctx, f.call(testNativeProjectA))
	require.NoError(t, err)
	assert.Empty(t, got)

	details := f.audit.detailsOf(nativeProductClaimEvent)
	require.NotEmpty(t, details)
	assert.Equal(t, testNativeProduct, details[0]["product"])
	assert.Equal(t, testNativeProjectA, details[0]["project_id"])
	assert.Equal(t, nativeProductClaimSourceOperator, details[0]["source"])
	assert.Equal(t, 1, f.audit.countByEventType("native_product_released"))
}

// A selector held by one project is refused to another, and the second
// project's release cannot take it: one project's routing never serves, or
// removes, another's.
func TestAdminNativeProducts_AProjectCannotTakeAnothersSelector(t *testing.T) {
	f := newNativeProductFixture(t)
	ctx := context.Background()
	require.NoError(t, f.svc.AdminClaimNativeProduct(ctx, f.call(testNativeProjectA), testNativeProduct))

	err := f.svc.AdminClaimNativeProduct(ctx, f.call(testNativeProjectB), testNativeProduct)
	require.ErrorIs(t, err, ErrAlreadyExists)
	err = f.svc.AdminReleaseNativeProduct(ctx, f.call(testNativeProjectB), testNativeProduct)
	require.ErrorIs(t, err, ErrNotFound)

	holder, held, err := f.claims.ProjectIDForNativeProduct(ctx, testNativeProduct)
	require.NoError(t, err)
	require.True(t, held)
	assert.Equal(t, testNativeProjectA, holder)
}

// A native client may send a project's id as its product, and a login routes
// a claimed selector before it reads the product as an id. A claim of another
// project's id, in any case, would take that project's sign-ins.
func TestAdminNativeProducts_AProjectIDCannotBeClaimedByAnotherProject(t *testing.T) {
	f := newNativeProductFixture(t)
	ctx := context.Background()

	for _, product := range []string{testNativeProjectB, "PROJ-B", strings.ToLower(testNativeMixedCaseProject), strings.ToUpper(testNativeMixedCaseProject)} {
		err := f.svc.AdminClaimNativeProduct(ctx, f.call(testNativeProjectA), product)
		require.ErrorIs(t, err, ErrInvalidArgument, product)
	}
	assert.Empty(t, f.claims.claims, "a refused claim holds nothing")
	require.NoError(t, f.svc.AdminClaimNativeProduct(ctx, f.call(testNativeProjectA), testNativeProjectA), "a project may claim its own id")
	require.NoError(t, f.svc.AdminClaimNativeProduct(ctx, f.call(testNativeMixedCaseProject), strings.ToLower(testNativeMixedCaseProject)),
		"a project may claim its own id in another case")
}

// A project that does not exist is NOT_FOUND whatever else is wrong with the
// claim: the project is checked before the selector's holder.
func TestAdminNativeProducts_AMissingProjectIsNotFoundBeforeAlreadyExists(t *testing.T) {
	f := newNativeProductFixture(t)
	ctx := context.Background()
	require.NoError(t, f.svc.AdminClaimNativeProduct(ctx, f.call(testNativeProjectA), testNativeProduct))

	err := f.svc.AdminClaimNativeProduct(ctx, f.call("proj-gone"), testNativeProduct)
	require.ErrorIs(t, err, ErrNotFound, "the selector is held by another project, but the project does not exist")
	require.NotErrorIs(t, err, ErrAlreadyExists)
}

func TestAdminNativeProducts_OnlyTheOperatorMayClaim(t *testing.T) {
	f := newTenantOperatorFixture(t, testAdminSecret)
	claims := newFakeNativeProductStore()
	f.svc.WithNativeProducts(claims)
	ctx := context.Background()

	calls := map[string]func(OperatorCredentials) error{
		"claim": func(c OperatorCredentials) error {
			return f.svc.AdminClaimNativeProduct(ctx, OperatorCall{Credentials: c, ProjectID: "proj"}, testNativeProduct)
		},
		"release": func(c OperatorCredentials) error {
			return f.svc.AdminReleaseNativeProduct(ctx, OperatorCall{Credentials: c, ProjectID: "proj"}, testNativeProduct)
		},
		"list": func(c OperatorCredentials) error {
			_, err := f.svc.AdminListNativeProducts(ctx, OperatorCall{Credentials: c, ProjectID: "proj"})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, call(asTenantOperator(f.key.RawKey)), ErrPermissionDenied, "a tenant_operator key answers for a tenant, not for routing")
			require.ErrorIs(t, call(asAdmin("wrong")), ErrPermissionDenied)
			require.ErrorIs(t, call(OperatorCredentials{}), ErrPermissionDenied)
		})
	}
	assert.Empty(t, claims.claims, "a refused call claims nothing")
}

func TestAdminNativeProducts_RefusalsAndUnwired(t *testing.T) {
	f := newNativeProductFixture(t)
	ctx := context.Background()

	require.ErrorIs(t, f.svc.AdminClaimNativeProduct(ctx, f.call(testNativeProjectA), "not valid!"), ErrInvalidArgument)
	require.ErrorIs(t, f.svc.AdminClaimNativeProduct(ctx, OperatorCall{Credentials: asAdmin(testNativeAdminSecret)}, testNativeProduct), ErrInvalidArgument, "a project is required")
	require.ErrorIs(t, f.svc.AdminReleaseNativeProduct(ctx, f.call(testNativeProjectA), testNativeProduct), ErrNotFound, "releasing a selector nobody holds")

	f.svc.WithNativeProducts(nil)
	require.ErrorIs(t, f.svc.AdminClaimNativeProduct(ctx, f.call(testNativeProjectA), testNativeProduct), ErrUnimplemented, "without a control plane there is nothing to claim in")
	_, err := f.svc.AdminListNativeProducts(ctx, f.call(testNativeProjectA))
	require.ErrorIs(t, err, ErrUnimplemented)
}

func TestNativeProductImport_ClaimsTheMapOnceAndAuditsEachClaim(t *testing.T) {
	ctx := context.Background()
	claims := newFakeNativeProductStore()
	claims.known = map[string]bool{testNativeProjectA: true, testNativeProjectB: true}
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	writer := newRecordingAuditWriter()
	auditLog := audit.NewLogger(writer, "test-project", zap.NewNop())
	pairs := map[string]string{
		"Acme-Kids": testNativeProjectA,
		"acme-pro":  testNativeProjectB,
		"bad name":  testNativeProjectA,
		"orphan":    "proj-gone",
	}
	_, err := claims.ClaimNativeProduct(ctx, testNativeProjectA, "already-mine", 1)
	require.NoError(t, err)
	pairs["already-mine"] = testNativeProjectA

	imported := NewNativeProductImport(claims, steps, pairs, auditLog, zap.NewNop())
	n, err := imported.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, n, "a selector of the wrong shape or for a missing project is left out, and one the project holds is not a claim")
	assert.Equal(t, map[string]string{"acme-kids": testNativeProjectA, "acme-pro": testNativeProjectB, "already-mine": testNativeProjectA}, claims.claims)
	assert.Equal(t, 2, writer.countByEventType(nativeProductClaimEvent))
	for _, d := range writer.detailsOf(nativeProductClaimEvent) {
		assert.Equal(t, nativeProductClaimSourceUpgrade, d["source"])
	}

	// A claim an operator released stays released: the map is not read again.
	require.NoError(t, claims.ReleaseNativeProduct(ctx, testNativeProjectA, "acme-kids"))
	n, err = imported.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, n)
	_, held, _ := claims.ProjectIDForNativeProduct(ctx, "acme-kids")
	assert.False(t, held)
	assert.Equal(t, 2, writer.countByEventType(nativeProductClaimEvent), "the second run audits nothing")
}

// A selector the map sent to one project that cannot be claimed because it is
// another project's id, or because another project holds it, would route to
// that other project after the upgrade. The import claims the rest, fails
// naming each selector and project, and does not record the step, so the
// boot stops until the map is corrected and the next boot imports it.
func TestNativeProductImport_ASelectorThatWouldReachAnotherProjectFailsTheBoot(t *testing.T) {
	ctx := context.Background()
	const (
		otherID      = "Acme-Kids" // a project whose id the mapped selector matches in another case
		heldSelector = "held"
	)
	claims := newFakeNativeProductStore()
	claims.known = map[string]bool{testNativeProjectA: true, testNativeProjectB: true, otherID: true}
	_, err := claims.ClaimNativeProduct(ctx, testNativeProjectB, heldSelector, 1)
	require.NoError(t, err)
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	pairs := map[string]string{
		"acme-kids":  testNativeProjectA, // lower-case form of another project's id
		heldSelector: testNativeProjectA, // held by another project
		"fine":       testNativeProjectA,
	}
	imported := NewNativeProductImport(claims, steps, pairs, audit.NewLogger(nil, "test", nil), zap.NewNop())

	n, err := imported.Run(ctx)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrNativeProductIsProjectID)
	require.ErrorIs(t, err, ErrAlreadyExists)
	for _, want := range []string{`"acme-kids"`, `"` + otherID + `"`, `"` + heldSelector + `"`, `"` + testNativeProjectA + `"`} {
		assert.Contains(t, err.Error(), want, "the error names the selector and the project")
	}
	assert.Equal(t, 1, n, "the pairs that can be claimed are")
	assert.Empty(t, steps.done, "the step is not recorded while such a selector remains")

	// The next boot, with the map corrected, finishes the import.
	delete(pairs, "acme-kids")
	delete(pairs, heldSelector)
	n, err = imported.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, n, "what was claimed already is not claimed twice")
	assert.Contains(t, steps.done, nativeProductImportStep)
	assert.Equal(t, map[string]string{heldSelector: testNativeProjectB, "fine": testNativeProjectA}, claims.claims)
}

func TestNativeProductImport_AStoreFailureLeavesTheImportToTheNextBoot(t *testing.T) {
	ctx := context.Background()
	claims := newFakeNativeProductStore()
	claims.err = errors.New("store down")
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	imported := NewNativeProductImport(claims, steps, map[string]string{testNativeProduct: testNativeProjectA}, audit.NewLogger(nil, "test", nil), zap.NewNop())

	_, err := imported.Run(ctx)
	require.Error(t, err)
	assert.Empty(t, steps.done, "an import that did not finish is not recorded as done")

	claims.err = nil
	n, err := imported.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.True(t, slices.Contains(mapKeys(steps.done), nativeProductImportStep))
}

func mapKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// A native login resolves its product through the claims alone: a project
// that never claimed a selector is not reached by it, and a failing lookup is
// an error, not a fall-through to the product read as a project id.
func TestNativeOAuthLogin_RoutesByClaimsOnly(t *testing.T) {
	repo := newFakeRepo()
	signer := newNativeTokenSigner(t)
	projects := &fakeActiveProjects{active: map[string]*AdminProject{
		"proj-acme":  nativeProjWithAuds("proj-acme", "scope-acme"),
		"proj-other": nativeProjWithAuds("proj-other", "scope-other"),
	}}
	svc := newNativeTestAuthService(t, repo, signer, projects, nil)

	tok := signer.googleToken(t, "g-unclaimed", "u@example.com", nativeGoogleAud)
	_, err := svc.NativeOAuthLogin(context.Background(), NativeOAuthLoginParams{Provider: "google", IDToken: tok, Product: "unclaimed"})
	require.ErrorIs(t, err, ErrInvalidArgument, "an unclaimed selector that is no project's id reaches no project")

	failing := newFakeNativeProductStore()
	failing.err = errors.New("claims unavailable")
	svc.WithNativeProductRoutes(failing)
	tok = signer.googleToken(t, "g-failing", "u2@example.com", nativeGoogleAud)
	_, err = svc.NativeOAuthLogin(context.Background(), NativeOAuthLoginParams{Provider: "google", IDToken: tok, Product: "proj-other"})
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrInvalidArgument), "an infrastructure failure is not the client's error: %v", err)
}
