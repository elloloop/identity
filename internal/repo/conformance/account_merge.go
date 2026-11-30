package conformance

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
)

// mergeNonHumanIdentityCap is the per-owner cap the merges in these suites run
// under, where what they test is not the cap.
const mergeNonHumanIdentityCap = 5

// runAccountMergeConformance pins ApplyAccountMerge across drivers: one
// transaction that retires the other account, moves what it is asked to, and
// refuses (changing nothing) when either account is no longer active and
// unmerged.
func runAccountMergeConformance(t *testing.T, driver Driver) {
	t.Helper()
	t.Run(driver.Name+"/AccountMerge", func(t *testing.T) {
		t.Run("MovesCredentialsEmailAndTearsDownSessions", func(t *testing.T) {
			ctx := context.Background()
			r := driver.NewRepo(t)
			survivor, err := r.CreateUser(ctx, &service.User{Status: "active", Role: "member", Username: "am-carol"})
			if err != nil {
				t.Fatal(err)
			}
			other, err := r.CreateUser(ctx, &service.User{
				Status: "active", Role: "member", Email: "am-carol@example.com",
				EmailVerified: true, EmailVerifiedAt: 500,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := r.CreateOAuthIdentity(ctx, &service.OAuthIdentity{UserID: other, Provider: "google", ProviderUserID: "am-g-1", CreatedAt: 1}); err != nil {
				t.Fatalf("CreateOAuthIdentity: %v", err)
			}
			if _, err := r.CreateRefreshToken(ctx, &service.RefreshTokenRecord{TokenHash: "am-rt-1", UserID: other, ExpiresAt: 9_000_000_000_000, CreatedAt: 1, LastUsedAt: 1}); err != nil {
				t.Fatalf("CreateRefreshToken: %v", err)
			}
			if _, err := r.CreateSession(ctx, &service.SessionRecord{SID: "am-sid-live", UserID: other, CreatedAtMs: 1}); err != nil {
				t.Fatalf("CreateSession: %v", err)
			}
			if _, err := r.CreateSession(ctx, &service.SessionRecord{SID: "am-sid-old", UserID: other, CreatedAtMs: 1}); err != nil {
				t.Fatalf("CreateSession: %v", err)
			}
			if err := r.RevokeSession(ctx, "am-sid-old", 700); err != nil {
				t.Fatalf("RevokeSession: %v", err)
			}

			if err := r.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: survivor, OtherID: other, MoveEmail: true, AtMs: 1000}); err != nil {
				t.Fatalf("ApplyAccountMerge: %v", err)
			}
			s, _ := r.GetUser(ctx, survivor)
			o, _ := r.GetUser(ctx, other)
			if s.Email != "am-carol@example.com" || !s.EmailVerified || s.EmailVerifiedAt != 500 || s.Username != "am-carol" {
				t.Fatalf("survivor after merge: %#v", s)
			}
			if o.Email != "" || o.EmailVerified || o.EmailVerifiedAt != 0 {
				t.Fatalf("retired keeps the moved email or its verification: %#v", o)
			}
			linked, err := r.FindUserByProviderID(ctx, "google", "am-g-1")
			if err != nil || linked == nil || linked.ID != survivor {
				t.Fatalf("provider identity after merge: %#v %v", linked, err)
			}
			if rt, err := r.FindRefreshTokenByHash(ctx, "am-rt-1"); err != nil || rt != nil {
				t.Fatalf("retired refresh token must be gone: %#v %v", rt, err)
			}
			if live, err := r.GetSessionBySid(ctx, "am-sid-live"); err != nil || live == nil || live.RevokedAtMs != 1000 {
				t.Fatalf("live session after merge: %#v %v", live, err)
			}
			if old, err := r.GetSessionBySid(ctx, "am-sid-old"); err != nil || old == nil || old.RevokedAtMs != 700 {
				t.Fatalf("an already-revoked session keeps its time: %#v %v", old, err)
			}
		})

		t.Run("MovesRecoveryEmailsAndThePhoneClaim", func(t *testing.T) {
			ctx := context.Background()
			r := driver.NewRepo(t)
			survivor := createTestUser(t, r, "am-rec-s@example.com")
			other := createTestUser(t, r, "am-rec-o@example.com")
			third := createTestUser(t, r, "am-rec-t@example.com")
			// Proved in an order that interleaves the two accounts', so the
			// survivor's list after the merge is oldest first across both.
			proved := []struct {
				user, addr string
				at         int64
			}{{other, "o-spare@example.net", 1}, {survivor, "s-spare@example.net", 2}, {other, "o-second@example.net", 3}}
			ids := make(map[string]string, len(proved))
			for _, p := range proved {
				if err := r.AddRecoveryEmail(ctx, &service.RecoveryEmail{UserID: p.user, Email: p.addr, VerifiedAt: p.at}, 5); err != nil {
					t.Fatalf("AddRecoveryEmail %s: %v", p.addr, err)
				}
				ids[p.addr] = recoveryEmailIDOf(t, r, p.user, p.addr)
			}
			const number = "+14155550142"
			if _, err := r.ClaimPhoneNumber(ctx, other, number, 10, 0); err != nil {
				t.Fatalf("ClaimPhoneNumber: %v", err)
			}

			if err := r.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: survivor, OtherID: other, MovePhone: true, RecoveryEmailsMax: 3, AtMs: 1000}); err != nil {
				t.Fatalf("ApplyAccountMerge: %v", err)
			}
			list, err := r.ListRecoveryEmails(ctx, survivor)
			if err != nil || len(list) != 3 {
				t.Fatalf("survivor's recovery emails = %#v %v, want all three", list, err)
			}
			for i, p := range proved {
				if list[i].Email != p.addr || list[i].ID != ids[p.addr] || list[i].UserID != survivor {
					t.Fatalf("survivor's recovery email %d = %#v, want %s oldest first with its own ID", i, list[i], p.addr)
				}
			}
			if gone, _ := r.ListRecoveryEmails(ctx, other); len(gone) != 0 {
				t.Fatalf("the retired account keeps recovery emails: %#v", gone)
			}
			if holder, err := r.FindRecoveryEmailHolder(ctx, "o-spare@example.net"); err != nil || holder == nil || holder.UserID != survivor {
				t.Fatalf("holder of a moved address = %#v %v, want the survivor", holder, err)
			}
			s, _ := r.GetUser(ctx, survivor)
			o, _ := r.GetUser(ctx, other)
			if s.PhoneNumber != number || !s.PhoneVerified || s.PhoneVerifiedAt != 10 {
				t.Fatalf("survivor's phone after merge: %q %t %d", s.PhoneNumber, s.PhoneVerified, s.PhoneVerifiedAt)
			}
			if o.PhoneNumber != "" || o.PhoneVerified {
				t.Fatalf("the retired account keeps the moved phone: %q %t", o.PhoneNumber, o.PhoneVerified)
			}
			// The claim moved with the number: another account still may not
			// take it, and the survivor holds it already.
			if _, err := r.ClaimPhoneNumber(ctx, third, number, 2000, 0); !errors.Is(err, service.ErrPhoneNumberTaken) {
				t.Fatalf("a third account claims the moved number: want ErrPhoneNumberTaken, got %v", err)
			}
			if previous, err := r.ClaimPhoneNumber(ctx, survivor, number, 2000, 0); err != nil || previous != "" {
				t.Fatalf("the survivor claims its own number = %q %v", previous, err)
			}
		})

		t.Run("RecoveryEmailsPastTheCapRefuseTheMerge", func(t *testing.T) {
			ctx := context.Background()
			r := driver.NewRepo(t)
			survivor := createTestUser(t, r, "am-cap-s@example.com")
			other := createTestUser(t, r, "am-cap-o@example.com")
			for user, addr := range map[string]string{survivor: "cap-s@example.net", other: "cap-o@example.net"} {
				if err := r.AddRecoveryEmail(ctx, &service.RecoveryEmail{UserID: user, Email: addr, VerifiedAt: 1}, 5); err != nil {
					t.Fatalf("AddRecoveryEmail: %v", err)
				}
			}
			if err := r.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: survivor, OtherID: other, RecoveryEmailsMax: 1, AtMs: 1000}); !errors.Is(err, service.ErrRecoveryEmailLimit) {
				t.Fatalf("want ErrRecoveryEmailLimit, got %v", err)
			}
			if o, _ := r.GetUser(ctx, other); o.Status != "active" {
				t.Fatalf("a refused merge retired the other account: %#v", o)
			}
			if list, _ := r.ListRecoveryEmails(ctx, other); len(list) != 1 {
				t.Fatalf("a refused merge moved recovery emails: %#v", list)
			}
		})

		// The hold is read in the merge's own transaction, so a recovery
		// sign-in that lands after the caller's checks still stops it.
		t.Run("RecoveryHoldOnEitherAccountRefusesTheMerge", func(t *testing.T) {
			ctx := context.Background()
			r := driver.NewRepo(t)
			for _, heldOn := range []string{"survivor", "other"} {
				survivor := createTestUser(t, r, "am-hold-s-"+heldOn+"@example.com")
				other := createTestUser(t, r, "am-hold-o-"+heldOn+"@example.com")
				holder := map[string]string{"survivor": survivor, "other": other}[heldOn]
				addr := "am-hold-" + heldOn + "@example.net"
				if err := r.AddRecoveryEmail(ctx, &service.RecoveryEmail{UserID: holder, Email: addr, VerifiedAt: 1}, 5); err != nil {
					t.Fatalf("AddRecoveryEmail: %v", err)
				}
				const signedInAt, hold = int64(1_000), int64(500)
				if err := r.MarkRecoveryEmailSignIn(ctx, holder, recoveryEmailIDOf(t, r, holder, addr), signedInAt, hold); err != nil {
					t.Fatalf("MarkRecoveryEmailSignIn: %v", err)
				}
				merge := service.AccountMerge{SurvivorID: survivor, OtherID: other, RecoveryEmailsMax: 5, RecoveryHold: time.Duration(hold) * time.Millisecond, AtMs: signedInAt + hold - 1}
				var refusal *service.RecoveryHoldError
				if err := r.ApplyAccountMerge(ctx, merge); !errors.As(err, &refusal) || refusal.UntilMs != signedInAt+hold {
					t.Fatalf("merge while the %s is held = %v (%+v), want a RecoveryHoldError until %d", heldOn, err, refusal, signedInAt+hold)
				}
				if o, _ := r.GetUser(ctx, other); o.Status != "active" || o.MergedIntoUserID != "" {
					t.Fatalf("a held merge retired the other account: %#v", o)
				}
				if list, _ := r.ListRecoveryEmails(ctx, holder); len(list) != 1 || list[0].UserID != holder {
					t.Fatalf("a held merge moved recovery emails: %#v", list)
				}
				merge.AtMs = signedInAt + hold
				if err := r.ApplyAccountMerge(ctx, merge); err != nil {
					t.Fatalf("merge once the hold on the %s has ended: %v", heldOn, err)
				}
			}
		})

		t.Run("ReleasesTheRetiredNumberWhenTheSurvivorHasOne", func(t *testing.T) {
			ctx := context.Background()
			r := driver.NewRepo(t)
			survivor := createTestUser(t, r, "am-ph-s@example.com")
			other := createTestUser(t, r, "am-ph-o@example.com")
			third := createTestUser(t, r, "am-ph-t@example.com")
			if _, err := r.ClaimPhoneNumber(ctx, survivor, "+14155550143", 10, 0); err != nil {
				t.Fatalf("ClaimPhoneNumber survivor: %v", err)
			}
			if _, err := r.ClaimPhoneNumber(ctx, other, "+14155550144", 10, 0); err != nil {
				t.Fatalf("ClaimPhoneNumber other: %v", err)
			}
			// MovePhone was decided while the survivor had no number; it has one.
			if err := r.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: survivor, OtherID: other, MovePhone: true, RecoveryEmailsMax: 5, AtMs: 1000}); !errors.Is(err, service.ErrMergeConflict) {
				t.Fatalf("MovePhone onto a survivor with a phone: want ErrMergeConflict, got %v", err)
			}
			if err := r.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: survivor, OtherID: other, RecoveryEmailsMax: 5, AtMs: 1000}); err != nil {
				t.Fatalf("ApplyAccountMerge: %v", err)
			}
			if s, _ := r.GetUser(ctx, survivor); s.PhoneNumber != "+14155550143" {
				t.Fatalf("survivor's phone = %q, want its own", s.PhoneNumber)
			}
			if previous, err := r.ClaimPhoneNumber(ctx, third, "+14155550144", 2000, 0); err != nil || previous != "" {
				t.Fatalf("the retired account's number is not free: %q %v", previous, err)
			}
		})

		t.Run("SurvivorFieldFilledMeanwhileIsAConflict", func(t *testing.T) {
			ctx := context.Background()
			r := driver.NewRepo(t)
			survivor, _ := r.CreateUser(ctx, &service.User{Status: "active", Role: "member", Email: "am-d@example.com"})
			other, _ := r.CreateUser(ctx, &service.User{Status: "active", Role: "member", Username: "am-dave"})
			// MoveEmail was decided while the survivor had no email; it has one now.
			if err := r.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: survivor, OtherID: other, MoveEmail: true, AtMs: 1}); !errors.Is(err, service.ErrMergeConflict) {
				t.Fatalf("want ErrMergeConflict, got %v", err)
			}
			if o, _ := r.GetUser(ctx, other); o.Status != "active" {
				t.Fatalf("a conflicting merge changed the other account: %#v", o)
			}
		})

		t.Run("MovesAndRetires", func(t *testing.T) {
			ctx := context.Background()
			r := driver.NewRepo(t)
			survivor, err := r.CreateUser(ctx, &service.User{Status: "active", Role: "member", Email: "am-s@example.com", AccountAddress: "am-s@accounts.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			other, err := r.CreateUser(ctx, &service.User{Status: "active", Role: "member", Username: "am-bob", PasswordHash: "hash", AccountAddress: "am-bob@accounts.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			if err := r.ApplyAccountMerge(ctx, service.AccountMerge{
				SurvivorID: survivor, OtherID: other,
				MoveUsername: true, MovePassword: true, SwapAddress: true, AtMs: 1000,
			}); err != nil {
				t.Fatalf("ApplyAccountMerge: %v", err)
			}
			s, _ := r.GetUser(ctx, survivor)
			o, _ := r.GetUser(ctx, other)
			if s.Username != "am-bob" || s.PasswordHash != "hash" || s.AccountAddress != "am-bob@accounts.example.com" {
				t.Fatalf("survivor after merge: %#v", s)
			}
			if o.Status != "deactivated" || o.MergedIntoUserID != survivor || o.Username != "" || o.AccountAddress != "am-s@accounts.example.com" {
				t.Fatalf("retired after merge: %#v", o)
			}
			// A second merge of the same account is a conflict and changes nothing.
			if err := r.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: survivor, OtherID: other, AtMs: 2000}); !errors.Is(err, service.ErrMergeConflict) {
				t.Fatalf("second merge: want ErrMergeConflict, got %v", err)
			}
			// Nor can the survivor be merged into the retired account.
			if err := r.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: other, OtherID: survivor, AtMs: 3000}); !errors.Is(err, service.ErrMergeConflict) {
				t.Fatalf("reverse merge: want ErrMergeConflict, got %v", err)
			}
			s2, _ := r.GetUser(ctx, survivor)
			if s2.Status != "active" || s2.Username != "am-bob" {
				t.Fatalf("a refused merge changed the survivor: %#v", s2)
			}
		})

		// The survivor owns the retired account's non-human identities after a
		// merge, so it is held to the owner cap creation holds: counting
		// identities of any status, and refused with nothing changed.
		t.Run("HoldsTheSurvivorToThePerOwnerCap", func(t *testing.T) {
			ctx := context.Background()
			const limit = 3
			owns := func(r service.Repository, owner string) int {
				t.Helper()
				n, err := r.CountUsers(ctx, service.UserListFilter{Kinds: service.UserKindsNonHuman, IncludeAnonymous: true, OwnerUserID: owner})
				if err != nil {
					t.Fatalf("CountUsers: %v", err)
				}
				return n
			}
			seed := func(r service.Repository, owner string, n int, status string) {
				t.Helper()
				for range n {
					if _, err := r.CreateUser(ctx, &service.User{Kind: service.UserKindNonHuman, OwnerUserID: owner, Status: status, Role: service.RoleMember}); err != nil {
						t.Fatalf("CreateUser(non-human identity): %v", err)
					}
				}
			}
			merge := func(r service.Repository, survivor, other string) error {
				return r.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: survivor, OtherID: other, RecoveryEmailsMax: 5, NonHumanIdentitiesMax: limit, AtMs: 1000})
			}
			pair := func(t *testing.T, r service.Repository, name string) (survivor, other string) {
				t.Helper()
				return createTestUser(t, r, name+"-s@example.com"), createTestUser(t, r, name+"-o@example.com")
			}

			t.Run("RefusesWhatWouldPassIt", func(t *testing.T) {
				r := driver.NewRepo(t)
				survivor, other := pair(t, r, "am-cap1")
				seed(r, survivor, 2, service.StatusActive)
				seed(r, other, 1, service.StatusActive)
				seed(r, other, 1, service.StatusDeactivated) // a suspended identity counts, as for creation
				if err := merge(r, survivor, other); !errors.Is(err, service.ErrNonHumanIdentityLimitReached) {
					t.Fatalf("a merge to 4 identities under a cap of %d: want ErrNonHumanIdentityLimitReached, got %v", limit, err)
				}
				if o, _ := r.GetUser(ctx, other); o.Status != service.StatusActive || o.MergedIntoUserID != "" {
					t.Fatalf("a refused merge retired the other account: %#v", o)
				}
				if got := owns(r, survivor); got != 2 {
					t.Fatalf("a refused merge moved identities: the survivor owns %d, want 2", got)
				}
			})

			t.Run("AllowsUpToIt", func(t *testing.T) {
				r := driver.NewRepo(t)
				survivor, other := pair(t, r, "am-cap2")
				seed(r, survivor, 1, service.StatusActive)
				seed(r, other, 2, service.StatusActive)
				if err := merge(r, survivor, other); err != nil {
					t.Fatalf("a merge to exactly the cap: %v", err)
				}
				if got := owns(r, survivor); got != limit {
					t.Fatalf("the survivor owns %d after the merge, want %d", got, limit)
				}
			})

			t.Run("NeverRefusesAMergeThatMovesNone", func(t *testing.T) {
				r := driver.NewRepo(t)
				survivor, other := pair(t, r, "am-cap3")
				seed(r, survivor, limit+2, service.StatusActive) // over a cap lowered since
				if err := merge(r, survivor, other); err != nil {
					t.Fatalf("a survivor over the cap merging an account with none: %v", err)
				}
			})

			// The merge counts under the lock on the survivor's row, which
			// creation takes before it counts, so whichever commits second sees
			// the other and the owner never ends above the cap. Either alone fits
			// (the survivor owns 2, the other account 1, the cap is 3); both do not.
			t.Run("IsAtomicWithACreation", func(t *testing.T) {
				for round := range 6 {
					r := driver.NewRepo(t)
					survivor, other := pair(t, r, "am-cap4")
					seed(r, survivor, limit-1, service.StatusActive)
					seed(r, other, 1, service.StatusActive)
					request := service.NonHumanIdentityCreation{
						CallerID: survivor, Fingerprint: strings.Repeat("a", 64), OwnerLimit: limit,
						NonHumanIdentity: &service.User{Kind: service.UserKindNonHuman, OwnerUserID: survivor, Status: service.StatusActive, Role: service.RoleMember},
					}
					var wg sync.WaitGroup
					var mergeErr, createErr error
					wg.Add(2)
					go func() { defer wg.Done(); mergeErr = merge(r, survivor, other) }()
					go func() { defer wg.Done(); _, _, createErr = r.CreateNonHumanIdentity(ctx, request) }()
					wg.Wait()
					mergeRefused := errors.Is(mergeErr, service.ErrNonHumanIdentityLimitReached)
					createRefused := errors.Is(createErr, service.ErrNonHumanIdentityLimitReached)
					if (mergeErr != nil && !mergeRefused) || (createErr != nil && !createRefused) {
						t.Fatalf("round %d: merge %v, creation %v", round, mergeErr, createErr)
					}
					if mergeRefused == createRefused {
						t.Fatalf("round %d: merge refused=%v, creation refused=%v, want exactly one", round, mergeRefused, createRefused)
					}
					if got := owns(r, survivor); got > limit {
						t.Fatalf("round %d: the survivor owns %d, above the cap of %d", round, got, limit)
					}
				}
			})
		})
	})
}
