package conformance

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
	"github.com/stretchr/testify/require"
)

func runMachineKeyChallenges(t *testing.T, driver Driver) {
	t.Helper()
	t.Run(driver.Name+"/MachineKeyChallenges", func(t *testing.T) {
		ctx := context.Background()
		fresh := func(t *testing.T) (machineFixture, *service.NonHumanIdentityMachineChallenge) {
			t.Helper()
			fixture := seedNonHumanIdentityMachine(ctx, t, driver.NewRepo(t))
			now := time.Now().UnixMilli()
			challenge := &service.NonHumanIdentityMachineChallenge{ID: "challenge", MachineID: fixture.machine.ID, Operation: service.NonHumanIdentityMachineRoster, Binding: strings.Repeat("a", 64), PublicKey: strings.Repeat("b", 64), Message: "issuer/project/machine/operation/nonce", CreatedAtMs: now, ExpiresAtMs: now + service.NonHumanIdentityMachineChallengeLifetimeMs}
			return fixture, challenge
		}
		t.Run("ARenewedRegistrationDropsTheOldKeysChallenges", func(t *testing.T) {
			f, c := fresh(t)
			require.NoError(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, c))
			f.renew(ctx, t, 3, "renewed-machine-key")
			// The challenge issued to the retired key is gone, and one is issued to
			// the renewed registration.
			gone, err := f.repo.GetNonHumanIdentityMachineChallenge(ctx, c.ID)
			require.NoError(t, err)
			require.Nil(t, gone)
			next := *c
			next.ID, next.PublicKey = "challenge-renewed", f.machine.PublicKey
			require.NoError(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, &next))
			stored, err := f.repo.GetNonHumanIdentityMachineChallenge(ctx, next.ID)
			require.NoError(t, err)
			require.Equal(t, &next, stored)
		})
		t.Run("AtomicConsumptionAndIsolation", func(t *testing.T) {
			f, c := fresh(t)
			require.NoError(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, c))
			require.ErrorIs(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, c), service.ErrAlreadyExists)
			stored, err := f.repo.GetNonHumanIdentityMachineChallenge(ctx, c.ID)
			require.NoError(t, err)
			require.Equal(t, c, stored)
			stored.Message = "caller mutation"
			stored, err = f.repo.GetNonHumanIdentityMachineChallenge(ctx, c.ID)
			require.NoError(t, err)
			require.Equal(t, c.Message, stored.Message)
			consumed, err := f.repo.ConsumeNonHumanIdentityMachineChallenge(ctx, c.ID, c.CreatedAtMs-1)
			require.NoError(t, err)
			require.False(t, consumed)
			if driver.BindProject != nil {
				other := driver.BindProject(t, f.base, "other-machine-project").(service.NonHumanIdentityMachineRepository)
				hidden, err := other.GetNonHumanIdentityMachineChallenge(ctx, c.ID)
				require.NoError(t, err)
				require.Nil(t, hidden)
				used, err := other.ConsumeNonHumanIdentityMachineChallenge(ctx, c.ID, c.CreatedAtMs)
				require.NoError(t, err)
				require.False(t, used)
			}
			results := make(chan bool, 16)
			failures := make(chan error, 16)
			var group sync.WaitGroup
			for range 16 {
				group.Go(func() {
					used, err := f.repo.ConsumeNonHumanIdentityMachineChallenge(ctx, c.ID, c.CreatedAtMs)
					results <- used
					failures <- err
				})
			}
			group.Wait()
			close(results)
			close(failures)
			for err := range failures {
				require.NoError(t, err)
			}
			successes := 0
			for used := range results {
				if used {
					successes++
				}
			}
			require.Equal(t, 1, successes)
			stored, err = f.repo.GetNonHumanIdentityMachineChallenge(ctx, c.ID)
			require.NoError(t, err)
			require.Nil(t, stored)
		})
		t.Run("ExpiryCapAndRevocation", func(t *testing.T) {
			f, c := fresh(t)
			require.ErrorIs(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, nil), service.ErrInvalidArgument)
			for i := range service.MaxNonHumanIdentityMachineChallenges {
				copy := *c
				copy.ID = fmt.Sprintf("challenge-%d", i)
				require.NoError(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, &copy))
			}
			require.ErrorIs(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, c), service.ErrNonHumanIdentityMachineChallengeLimit)
			consumed, err := f.repo.ConsumeNonHumanIdentityMachineChallenge(ctx, "challenge-0", c.ExpiresAtMs)
			require.NoError(t, err)
			require.False(t, consumed)
			c.CreatedAtMs = c.ExpiresAtMs
			c.ExpiresAtMs += service.NonHumanIdentityMachineChallengeLifetimeMs
			require.NoError(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, c))
			gone, err := f.repo.GetNonHumanIdentityMachineChallenge(ctx, "challenge-0")
			require.NoError(t, err)
			require.Nil(t, gone)
			_, err = f.repo.MutateNonHumanIdentityMachine(ctx, f.machine.ID, service.NonHumanIdentityMachineMutation{Operation: service.NonHumanIdentityMachineRevoke, OwnerID: f.machine.OwnerID, AtMs: c.CreatedAtMs})
			require.NoError(t, err)
			c.ID = "after-revoke"
			require.ErrorIs(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, c), service.ErrNonHumanIdentityOAuthGrant)
		})

		t.Run("BoundedSweepPreservesLiveChallengesAndDurableGrants", func(t *testing.T) {
			f, c := fresh(t)
			grant := f.ensure(ctx, t, "durable-child")
			for _, id := range []string{"expired-a", "expired-b"} {
				copy := *c
				copy.ID = id
				require.NoError(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, &copy))
			}
			live := *c
			live.ID = "live"
			live.CreatedAtMs++
			live.ExpiresAtMs++
			require.NoError(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, &live))
			require.ErrorIs(t, f.repo.DeleteExpiredNonHumanIdentityMachineChallenges(ctx, c.ExpiresAtMs, 0), service.ErrInvalidArgument)
			require.NoError(t, f.repo.DeleteExpiredNonHumanIdentityMachineChallenges(ctx, c.ExpiresAtMs, 1))
			remaining := 0
			for _, id := range []string{"expired-a", "expired-b"} {
				stored, err := f.repo.GetNonHumanIdentityMachineChallenge(ctx, id)
				require.NoError(t, err)
				if stored != nil {
					remaining++
				}
			}
			require.Equal(t, 1, remaining)
			require.NoError(t, f.repo.DeleteExpiredNonHumanIdentityMachineChallenges(ctx, c.ExpiresAtMs, 100))
			stored, err := f.repo.GetNonHumanIdentityMachineChallenge(ctx, live.ID)
			require.NoError(t, err)
			require.Equal(t, &live, stored)
			durable, err := f.oauth.GetNonHumanIdentityAuthorization(ctx, grant.ID)
			require.NoError(t, err)
			require.Equal(t, grant, durable)
		})
		if driver.Reopen != nil {
			t.Run("SurvivesRestartWithoutReplay", func(t *testing.T) {
				f, c := fresh(t)
				require.NoError(t, f.repo.CreateNonHumanIdentityMachineChallenge(ctx, c))
				reopened := driver.Reopen(t, f.base).(service.NonHumanIdentityMachineRepository)
				stored, err := reopened.GetNonHumanIdentityMachineChallenge(ctx, c.ID)
				require.NoError(t, err)
				require.Equal(t, c, stored)
				used, err := reopened.ConsumeNonHumanIdentityMachineChallenge(ctx, c.ID, c.CreatedAtMs)
				require.NoError(t, err)
				require.True(t, used)
				used, err = reopened.ConsumeNonHumanIdentityMachineChallenge(ctx, c.ID, c.CreatedAtMs)
				require.NoError(t, err)
				require.False(t, used)
			})
		}
	})
}
