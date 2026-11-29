package service

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// ListProjects pages f.listed, which a test keeps in id order, as the
// postgres store pages its table.
func (f *fakeControlPlaneStore) ListProjects(_ context.Context, afterID string, limit int) ([]*ProjectSummary, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	if limit <= 0 {
		return nil, fmt.Errorf("%w: limit must be positive", ErrInvalidArgument)
	}
	var page []*ProjectSummary
	for _, p := range f.listed {
		if p.ID > afterID && len(page) < limit {
			page = append(page, p)
		}
	}
	return page, nil
}

// seedListedProjects gives the fixture n projects, p-001 … p-n.
func seedListedProjects(f *adminFixture, n int) {
	for i := 1; i <= n; i++ {
		f.projects.listed = append(f.projects.listed, &ProjectSummary{
			ID:             fmt.Sprintf("p-%03d", i),
			Name:           fmt.Sprintf("Project %d", i),
			Status:         "active",
			StorageScopeID: fmt.Sprintf("scope-%03d", i),
			ConfigVersion:  int64(i),
		})
	}
}

func projectIDs(page *ProjectPage) []string {
	ids := make([]string, 0, len(page.Projects))
	for _, p := range page.Projects {
		ids = append(ids, p.ID)
	}
	return ids
}

// Paging walks every project exactly once, in id order, and ends with an
// empty cursor.
func TestAdminListProjects_PagesEveryProjectOnce(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(policyAdminSecret)
	seedListedProjects(f, 5)
	ctx := context.Background()

	var seen []string
	cursor := ""
	for pages := 0; ; pages++ {
		if pages > len(f.projects.listed) {
			t.Fatal("paging did not end")
		}
		page, err := f.svc.AdminListProjects(ctx, asAdmin(policyAdminSecret), 2, cursor)
		if err != nil {
			t.Fatalf("AdminListProjects(cursor %q): %v", cursor, err)
		}
		if len(page.Projects) > 2 {
			t.Fatalf("page holds %d projects, limit was 2", len(page.Projects))
		}
		seen = append(seen, projectIDs(page)...)
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	want := []string{"p-001", "p-002", "p-003", "p-004", "p-005"}
	if fmt.Sprint(seen) != fmt.Sprint(want) {
		t.Fatalf("paged %v, want %v", seen, want)
	}
}

// A page that ends exactly on the last project is the last page: no cursor
// leads to an empty one.
func TestAdminListProjects_ExactPageIsLast(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(policyAdminSecret)
	seedListedProjects(f, 3)
	page, err := f.svc.AdminListProjects(context.Background(), asAdmin(policyAdminSecret), 3, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Projects) != 3 || page.NextCursor != "" {
		t.Fatalf("got %d projects and cursor %q, want 3 and no cursor", len(page.Projects), page.NextCursor)
	}
}

func TestAdminListProjects_ReturnsTheRecord(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(policyAdminSecret)
	want := &ProjectSummary{
		ID: "acme", Name: "Acme", Status: "suspended", StorageScopeID: "scope-acme",
		CreatedAtMs: 1000, UpdatedAtMs: 2000, ConfigVersion: 7, PrimaryAuthDomain: "signin.example.com",
	}
	f.projects.listed = []*ProjectSummary{want}
	page, err := f.svc.AdminListProjects(context.Background(), asAdmin(policyAdminSecret), 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Projects) != 1 || *page.Projects[0] != *want {
		t.Fatalf("got %+v, want %+v", page.Projects, want)
	}
}

func TestAdminListProjects_NoProjectsIsAnEmptyPage(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(policyAdminSecret)
	page, err := f.svc.AdminListProjects(context.Background(), asAdmin(policyAdminSecret), 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Projects) != 0 || page.NextCursor != "" {
		t.Fatalf("got %+v, want an empty last page", page)
	}
}

func TestAdminListProjects_LimitDefaultsAndIsCapped(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(policyAdminSecret)
	seedListedProjects(f, maxProjectPageSize+1)
	ctx := context.Background()
	for limit, want := range map[int32]int{
		0:                      defaultProjectPageSize,
		-1:                     defaultProjectPageSize,
		maxProjectPageSize + 1: maxProjectPageSize,
		7:                      7,
	} {
		page, err := f.svc.AdminListProjects(ctx, asAdmin(policyAdminSecret), limit, "")
		if err != nil {
			t.Fatalf("limit %d: %v", limit, err)
		}
		if len(page.Projects) != want || page.NextCursor == "" {
			t.Errorf("limit %d: page of %d with cursor %q, want %d and a cursor", limit, len(page.Projects), page.NextCursor, want)
		}
	}
}

func TestAdminListProjects_MalformedCursor(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(policyAdminSecret)
	seedListedProjects(f, 1)
	for name, cursor := range map[string]string{
		"not base64":  "!!!",
		"padded":      "cC0wMDE=",
		"invalid utf": "_w",
		"holds a NUL": "cAAx",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := f.svc.AdminListProjects(context.Background(), asAdmin(policyAdminSecret), 0, cursor); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err = %v, want ErrInvalidArgument", err)
			}
		})
	}
}

func TestProjectCursor_RoundTrips(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"default", "p-001", "0f3a9c", "prøjekt"} {
		got, err := decodeProjectCursor(encodeProjectCursor(id))
		if err != nil || got != id {
			t.Errorf("round trip of %q = %q, %v", id, got, err)
		}
	}
}

func TestAdminListProjects_Authorization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAdminFixture(policyAdminSecret)
	seedListedProjects(f, 1)
	for name, caller := range map[string]OperatorCredentials{
		"wrong secret": asAdmin("wrong"),
		"no secret":    {},
		// A tenant_operator key opens the tenant operations only.
		"tenant operator key": asTenantOperator("ok_public.secret"),
	} {
		if _, err := f.svc.AdminListProjects(ctx, caller, 0, ""); !errors.Is(err, ErrPermissionDenied) {
			t.Errorf("%s: err = %v, want ErrPermissionDenied", name, err)
		}
	}
	disabled := newAdminFixture("")
	if _, err := disabled.svc.AdminListProjects(ctx, asAdmin("anything"), 0, ""); !errors.Is(err, ErrUnimplemented) {
		t.Errorf("no secret configured: err = %v, want ErrUnimplemented", err)
	}
}

func TestAdminListProjects_StoreErrorSurfaces(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(policyAdminSecret)
	f.projects.listErr = errors.New("store down")
	if _, err := f.svc.AdminListProjects(context.Background(), asAdmin(policyAdminSecret), 0, ""); !errors.Is(err, f.projects.listErr) {
		t.Fatalf("err = %v, want the store's", err)
	}
}

func TestClampPageSize(t *testing.T) {
	t.Parallel()
	const def, ceiling = 50, 200
	for limit, want := range map[int32]int{-5: def, 0: def, 1: 1, 200: 200, 201: ceiling} {
		if got := clampPageSize(limit, def, ceiling); got != want {
			t.Errorf("clampPageSize(%d) = %d, want %d", limit, got, want)
		}
	}
}
