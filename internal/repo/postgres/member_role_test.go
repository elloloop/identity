package postgres

import (
	"os"
	"testing"
)

// memberRoleDSN is GATEWAY_TEST_POSTGRES_DSN, or a skip without it.
func memberRoleDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping member role test")
	}
	return dsn
}
