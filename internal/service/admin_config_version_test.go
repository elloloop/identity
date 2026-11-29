package service

import (
	"context"
	"errors"
	"testing"

	"github.com/elloloop/identity/pkg/audit"
)

func int64Ptr(v int64) *int64 { return &v }

// configVersionFixture is an admin fixture with one project to write to.
func configVersionFixture(t *testing.T) (*adminFixture, string) {
	t.Helper()
	f := newAdminFixture(policyAdminSecret)
	projectID, err := f.svc.AdminCreateProject(context.Background(), OperatorCredentials{AdminSecret: policyAdminSecret}, "Acme", "scope-acme")
	if err != nil {
		t.Fatalf("AdminCreateProject: %v", err)
	}
	return f, projectID
}

// A read returns the version, and every write returns the next one.
func TestProjectConfig_VersionCountsWrites(t *testing.T) {
	t.Parallel()
	f, projectID := configVersionFixture(t)
	ctx := context.Background()

	_, version, err := f.svc.GetProjectConfig(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID)
	if err != nil || version != 0 {
		t.Fatalf("a project never written is at version %d (err %v), want 0", version, err)
	}
	for want := int64(1); want <= 2; want++ {
		_, version, err = f.svc.UpsertProjectConfig(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID, `{"anonymous":{"enabled":true}}`, nil)
		if err != nil || version != want {
			t.Fatalf("write %d returned version %d (err %v)", want, version, err)
		}
		_, read, err := f.svc.GetProjectConfig(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID)
		if err != nil || read != want {
			t.Fatalf("after write %d a read returns version %d (err %v)", want, read, err)
		}
	}
}

// With the version it read, a write lands once; replayed, or sent with any
// other version, it is refused and nothing is written or audited.
func TestUpsertProjectConfig_ExpectedVersionIsOneCompareAndSwap(t *testing.T) {
	t.Parallel()
	f, projectID := configVersionFixture(t)
	ctx := context.Background()
	const first, second = `{"anonymous":{"enabled":true}}`, `{"tenants":{"self_service":true}}`

	stored, version, err := f.svc.UpsertProjectConfig(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID, first, int64Ptr(0))
	if err != nil || stored != first || version != 1 {
		t.Fatalf("write at the version read: stored %q version %d err %v", stored, version, err)
	}

	for name, stale := range map[string]int64{"replayed": 0, "ahead": 2, "negative": -1} {
		if _, _, err := f.svc.UpsertProjectConfig(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID, second, int64Ptr(stale)); !errors.Is(err, ErrProjectConfigConflict) {
			t.Fatalf("%s version %d: err = %v, want ErrProjectConfigConflict", name, stale, err)
		}
	}
	got, version, err := f.svc.GetProjectConfig(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID)
	if err != nil || got != first || version != 1 {
		t.Fatalf("a refused write changed the config: %q at version %d (err %v)", got, version, err)
	}
	if n := f.audit.countByEventType(string(audit.EventProjectConfigUpdated)); n != 1 {
		t.Fatalf("project_config_updated events = %d, want 1: a refused write records nothing", n)
	}

	if _, version, err = f.svc.UpsertProjectConfig(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID, second, int64Ptr(1)); err != nil || version != 2 {
		t.Fatalf("write at the current version: version %d err %v", version, err)
	}
}

// A version-guarded write does not retry: a writer that gets in between its
// read and its write wins, and the guarded write reports the conflict.
func TestUpsertProjectConfig_ExpectedVersionDoesNotRetry(t *testing.T) {
	t.Parallel()
	f, projectID := configVersionFixture(t)
	f.projects.forceConflict = true
	if _, _, err := f.svc.UpsertProjectConfig(context.Background(), OperatorCredentials{AdminSecret: policyAdminSecret}, projectID, `{}`, int64Ptr(0)); !errors.Is(err, ErrProjectConfigConflict) {
		t.Fatalf("err = %v, want ErrProjectConfigConflict", err)
	}
}

// Without an expected version a write still replaces whatever is stored,
// whatever version it is at.
func TestUpsertProjectConfig_UnguardedWriteReplaces(t *testing.T) {
	t.Parallel()
	f, projectID := configVersionFixture(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, _, err := f.svc.UpsertProjectConfig(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID, `{"anonymous":{"enabled":true}}`, nil); err != nil {
			t.Fatalf("unguarded write %d: %v", i, err)
		}
	}
}

// The version guard does not open a way round validation: the config and the
// project are checked as on any write.
func TestUpsertProjectConfig_ExpectedVersionStillValidates(t *testing.T) {
	t.Parallel()
	f, projectID := configVersionFixture(t)
	ctx := context.Background()
	if _, _, err := f.svc.UpsertProjectConfig(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID, `{"access":{"mode":"sometimes"}}`, int64Ptr(0)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("invalid config: err = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := f.svc.UpsertProjectConfig(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, "no-such-project", `{}`, int64Ptr(0)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown project: err = %v, want ErrNotFound", err)
	}
	if _, _, err := f.svc.UpsertProjectConfig(ctx, OperatorCredentials{AdminSecret: "wrong"}, projectID, `{}`, int64Ptr(0)); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("wrong secret: err = %v, want ErrPermissionDenied", err)
	}
}
