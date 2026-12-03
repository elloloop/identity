package passwords

import (
	"testing"
	"time"
)

const (
	// constantTimeSamples is the number of interleaved samples taken per
	// candidate. The per-candidate minimum is the statistic compared, so more
	// samples only make a load-free sample more likely.
	constantTimeSamples = 40

	// constantTimeMaxRatio bounds how far any candidate's fastest observed
	// Verify may sit from another's. Real bcrypt work is identical for every
	// candidate, so the minima agree closely; a short-circuit compare would
	// be orders of magnitude (not 2x) faster.
	constantTimeMaxRatio = 2.0
)

// TestSec_VerifyConstantTime asserts that Verify does not leak information
// via timing: a wrong password whose first byte differs must not be
// measurably faster than one whose last byte differs, and neither may skip
// the bcrypt work a correct password pays for.
//
// bcrypt.CompareHashAndPassword hashes the candidate with the stored salt and
// compares digests in constant time, so every candidate costs the same. A
// short-circuit comparison would make an early mismatch far faster.
//
// Why this is robust under CPU load: a wall-clock mean is dominated by
// whichever candidate happened to be measured while the machine was busy, and
// measuring candidates in separate blocks lets one burst of contention skew
// only one side. Instead the candidates are sampled interleaved, round by
// round, so contention hits all of them alike, and the per-candidate minimum
// is compared. Contention only ever adds time, so the minimum converges on the
// true cost and is insensitive to outliers.
func TestSec_VerifyConstantTime(t *testing.T) {
	correct := "TheC0rrect#PasswordValue!"
	hash, err := Hash(correct)
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	// Wrong candidates have the same length as `correct` to keep length
	// effects out of timing.
	candidates := []struct {
		name     string
		password string
		want     bool
	}{
		{"correct", correct, true},
		{"early-diff", "XheC0rrect#PasswordValue!", false}, // first byte differs
		{"late-diff", "TheC0rrect#PasswordValueX", false},  // last byte differs
	}

	minimum := make([]time.Duration, len(candidates))
	for round := 0; round < constantTimeSamples; round++ {
		for i, c := range candidates {
			start := time.Now()
			got := Verify(c.password, hash)
			elapsed := time.Since(start)
			if got != c.want {
				t.Fatalf("Verify(%s) = %v, want %v", c.name, got, c.want)
			}
			if round == 0 || elapsed < minimum[i] {
				minimum[i] = elapsed
			}
		}
	}

	for i, c := range candidates {
		t.Logf("Verify min %-10s = %v", c.name, minimum[i])
		if minimum[i] <= 0 {
			t.Fatalf("non-positive measurement for %s: %v", c.name, minimum[i])
		}
	}

	// Every pair of candidates must cost about the same. This covers the
	// early-vs-late leak and a wrong password skipping work that a correct
	// one performs.
	for i := range candidates {
		for j := i + 1; j < len(candidates); j++ {
			ratio := float64(minimum[i]) / float64(minimum[j])
			if ratio > constantTimeMaxRatio || ratio < 1/constantTimeMaxRatio {
				t.Errorf("Verify timing differs >%.0fx between %s (%v) and %s (%v): ratio=%.2f (possible timing leak)",
					constantTimeMaxRatio, candidates[i].name, minimum[i], candidates[j].name, minimum[j], ratio)
			}
		}
	}
}

// TestSec_HashCost_AtLeast30ms asserts the bcrypt cost factor has not been
// silently lowered. With ProductionBcryptCost (=12), Hash should take well
// over 30 ms on any modern hardware. If this fails, someone reduced the work
// factor and the codebase is now vulnerable to fast offline cracking.
//
// TestMain lowers bcryptCost to MinCost so the rest of the suite runs fast;
// we explicitly restore production cost here so this check measures the real
// production work factor.
func TestSec_HashCost_AtLeast30ms(t *testing.T) {
	if ProductionBcryptCost < 12 {
		t.Fatalf("ProductionBcryptCost lowered to %d; must be >= 12", ProductionBcryptCost)
	}

	restore := SetCostForTests(ProductionBcryptCost)
	defer restore()

	const minDuration = 30 * time.Millisecond

	start := time.Now()
	_, err := Hash("CostFactorCheck#1!")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	t.Logf("Hash elapsed=%v (min=%v)", elapsed, minDuration)
	if elapsed < minDuration {
		t.Errorf("Hash took %v, expected >= %v — bcrypt cost may have been lowered", elapsed, minDuration)
	}
}
