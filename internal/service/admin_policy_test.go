package service

import (
	"context"
	"errors"
	"testing"

	"github.com/elloloop/identity/pkg/audit"
)

func TestUpsertProjectConfig_RoundTripsAndAudits(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()
	// Seed a project so the config write targets an existing row.
	projectID, err := f.svc.AdminCreateProject(asOperator(ctx), "Kids", "scope-kids")
	if err != nil {
		t.Fatalf("AdminCreateProject: %v", err)
	}

	const cfg = `{"cors":{"allowed_origins":["https://kids.example.com"]}}`
	stored, _, err := f.svc.UpsertProjectConfig(asOperator(ctx), projectID, cfg, nil)
	if err != nil {
		t.Fatalf("UpsertProjectConfig: %v", err)
	}
	if stored != cfg {
		t.Fatalf("stored = %q, want %q", stored, cfg)
	}

	read, _, err := f.svc.GetProjectConfig(asOperator(ctx), projectID)
	if err != nil {
		t.Fatalf("GetProjectConfig: %v", err)
	}
	if read != cfg {
		t.Fatalf("read = %q, want %q", read, cfg)
	}
	// The stored blob decodes to the typed config the resolver consumes.
	parsed, err := ParseProjectConfig(read)
	if err != nil {
		t.Fatalf("ParseProjectConfig: %v", err)
	}
	if len(parsed.CORS.AllowedOrigins) != 1 || parsed.CORS.AllowedOrigins[0] != "https://kids.example.com" {
		t.Fatalf("parsed config = %+v", parsed)
	}

	if n := f.audit.countByEventType(string(audit.EventProjectConfigUpdated)); n != 1 {
		t.Fatalf("project_config_updated events = %d, want 1", n)
	}
}

func TestUpsertProjectConfig_RejectsMalformed(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()
	projectID, err := f.svc.AdminCreateProject(asOperator(ctx), "P", "scope-p")
	if err != nil {
		t.Fatalf("AdminCreateProject: %v", err)
	}
	if _, _, err := f.svc.UpsertProjectConfig(asOperator(ctx), projectID, "{not json", nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
}

// TestUpsertProjectConfig_RejectsInvalidCORSOrigin pins that a CORS entry the
// resolver would refuse is refused at write time, instead of being stored and
// then failing every request resolved to the project.
func TestUpsertProjectConfig_RejectsInvalidCORSOrigin(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()
	projectID, err := f.svc.AdminCreateProject(asOperator(ctx), "P", "scope-p")
	if err != nil {
		t.Fatalf("AdminCreateProject: %v", err)
	}
	for _, entry := range []string{"*", "https://*.app", "https://*.pages.dev", "https://pr-*.example.app", "https://app.example.app/x", "file://", "app://example-desktop/", "app://*.example-desktop"} {
		cfg := `{"cors":{"allowed_origins":["https://app.example.app","` + entry + `"]}}`
		if _, _, err := f.svc.UpsertProjectConfig(asOperator(ctx), projectID, cfg, nil); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("entry %q: err = %v, want ErrInvalidArgument", entry, err)
		}
	}
	valid := `{"cors":{"allowed_origins":["https://app.example.app","https://*.previews.example.app","app://example-desktop"]}}`
	if _, _, err := f.svc.UpsertProjectConfig(asOperator(ctx), projectID, valid, nil); err != nil {
		t.Fatalf("valid pattern and app-scheme origin rejected: %v", err)
	}
}

func TestUpsertProjectConfig_UnknownProject(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	if _, _, err := f.svc.UpsertProjectConfig(asOperator(context.Background()), "no-such-project", "{}", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestProjectConfig_BadSecretDenied(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	if _, _, err := f.svc.UpsertProjectConfig(context.Background(), "p", "{}", nil); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("upsert err = %v", err)
	}
	if _, _, err := f.svc.GetProjectConfig(context.Background(), "p"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("get err = %v", err)
	}
}
