package service

import "testing"

func TestNonHumanIdentitySessionWithin(t *testing.T) {
	cases := []struct {
		name     string
		session  NonHumanIdentitySession
		nowMs    int64
		within   bool
		idleEnds int64
	}{
		{"no limits", NonHumanIdentitySession{CreatedAtMs: 100, RenewedAtMs: 100}, 1 << 40, true, 0},
		{"idle running", NonHumanIdentitySession{CreatedAtMs: 100, RenewedAtMs: 500, IdleTimeoutMs: 100}, 599, true, 600},
		{"idle reached", NonHumanIdentitySession{CreatedAtMs: 100, RenewedAtMs: 500, IdleTimeoutMs: 100}, 600, false, 600},
		{"absolute reached", NonHumanIdentitySession{CreatedAtMs: 100, RenewedAtMs: 100, ExpiresAtMs: 200}, 200, false, 0},
		{"idle capped at absolute", NonHumanIdentitySession{CreatedAtMs: 100, RenewedAtMs: 150, IdleTimeoutMs: 100, ExpiresAtMs: 200}, 199, true, 200},
		{"absolute wins over idle", NonHumanIdentitySession{CreatedAtMs: 100, RenewedAtMs: 150, IdleTimeoutMs: 100, ExpiresAtMs: 200}, 200, false, 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := c.session
			if got := s.Within(c.nowMs); got != c.within {
				t.Fatalf("Within(%d) = %v, want %v", c.nowMs, got, c.within)
			}
			if s.IdleExpiresAtMs != c.idleEnds {
				t.Fatalf("IdleExpiresAtMs = %d, want %d", s.IdleExpiresAtMs, c.idleEnds)
			}
		})
	}
}

func TestNonHumanIdentityKeyAsOf(t *testing.T) {
	key := &NonHumanIdentityKey{CreatedAtMs: 10, ExpiresAtMs: 100, PublicKey: []byte{1}}
	if read := key.AsOf(99); read.RevokedAtMs != 0 || !read.WorksAt(99) {
		t.Fatalf("before expiry: %+v", read)
	}
	read := key.AsOf(100)
	if read.RevokedAtMs != 100 || read.RevocationReason != NonHumanIdentityKeyExpired || read.WorksAt(100) {
		t.Fatalf("at expiry: %+v", read)
	}
	read.PublicKey[0] = 9
	if key.PublicKey[0] != 1 {
		t.Fatal("AsOf shares the public key with the stored key")
	}
	revoked := &NonHumanIdentityKey{ExpiresAtMs: 100, RevokedAtMs: 50, RevocationReason: NonHumanIdentityKeyCompromised}
	if read := revoked.AsOf(200); read.RevokedAtMs != 50 || read.RevocationReason != NonHumanIdentityKeyCompromised {
		t.Fatalf("revoked key read past expiry: %+v", read)
	}
}
