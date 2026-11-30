package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/scim"
)

// readThenChange is a repository whose first GetUser of an account is
// followed by change, run once and before the caller sees the account. It is
// the other writer committing between a SCIM write's read and its write.
type readThenChange struct {
	service.Repository
	change func(ctx context.Context)
}

func (r *readThenChange) GetUser(ctx context.Context, id string) (*service.User, error) {
	u, err := r.Repository.GetUser(ctx, id)
	if r.change != nil {
		change := r.change
		r.change = nil
		change(ctx)
	}
	return u, err
}

// TestRepoSCIMStore_StatusWriteRacingAnotherChange_Postgres commits another
// writer's change to the account between SCIM's read and its status write, on
// the real driver. SCIM's write must be refused with nothing written and the
// other change must stand: an account scheduled for deletion, put behind a
// parental-consent hold, deactivated by an admin or merged away is not undone
// by a SCIM status the IdP decided from the state it read before.
func TestRepoSCIMStore_StatusWriteRacingAnotherChange_Postgres(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset - skipping the SCIM status race on Postgres")
	}
	ctx := context.Background()
	projectID := fmt.Sprintf("scim-status-race-%d", time.Now().UnixNano())
	built, err := repo.Build(ctx, repo.Config{
		Driver: repo.DriverPostgres, PostgresDSN: dsn, PostgresMaxConns: 4, PostgresAutoMigrate: true, ProjectID: projectID,
	}, zap.NewNop())
	require.NoError(t, err)
	if closer, ok := built.Repository.(interface{ Close() }); ok {
		t.Cleanup(closer.Close)
	}
	_, err = built.ProjectStore.EnsureDefaultProject(ctx, projectID, projectID, "scim-status-race")
	require.NoError(t, err)

	survivorID, err := built.Repository.CreateUser(ctx, &service.User{Email: "survivor@example.test", Status: service.StatusActive, Role: "member"})
	require.NoError(t, err)

	cases := []struct {
		name       string
		read       string // status when SCIM reads
		active     bool   // what the IdP asks for
		change     map[string]any
		wantStatus string // what must remain
	}{
		{
			"reactivate vs deletion scheduled", service.StatusDeactivated, true,
			map[string]any{"status": service.StatusPendingDeletion},
			service.StatusPendingDeletion,
		},
		{
			"reactivate vs parental-consent hold", service.StatusDeactivated, true,
			map[string]any{"status": service.StatusPendingParentalConsent},
			service.StatusPendingParentalConsent,
		},
		{
			"reactivate vs merge", service.StatusDeactivated, true,
			map[string]any{"merged_into_user_id": survivorID},
			service.StatusDeactivated,
		},
		{
			"deactivate vs deletion scheduled", service.StatusActive, false,
			map[string]any{"status": service.StatusPendingDeletion},
			service.StatusPendingDeletion,
		},
		{
			"deactivate vs parental-consent hold", service.StatusActive, false,
			map[string]any{"status": service.StatusPendingParentalConsent},
			service.StatusPendingParentalConsent,
		},
	}
	for path, write := range scimStatusWrites {
		for i, tc := range cases {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				email := fmt.Sprintf("race-%s-%d@example.test", path, i)
				id, err := built.Repository.CreateUser(ctx, &service.User{Email: email, Status: tc.read, Role: "member", Name: "Ann Race"})
				require.NoError(t, err)

				racing := &readThenChange{Repository: built.Repository}
				racing.change = func(ctx context.Context) {
					require.NoError(t, built.Repository.UpdateUser(ctx, id, tc.change))
				}
				err = write(&repoSCIMStore{repo: racing, logger: zap.NewNop()}, id, email, tc.active)
				require.Truef(t, errors.Is(err, scim.ErrChanged), "SCIM write that lost the race = %v, want scim.ErrChanged", err)

				got, err := built.Repository.GetUser(ctx, id)
				require.NoError(t, err)
				require.Equal(t, tc.wantStatus, got.Status, "the other writer's status must stand")
				require.Equal(t, "Ann Race", got.Name, "a refused write must leave the rest of the account alone")
				if merged, ok := tc.change["merged_into_user_id"].(string); ok {
					require.Equal(t, merged, got.MergedIntoUserID)
				}
			})
		}
	}
}
