//go:build smoke

package smoke

import (
	"os"
	"testing"

	"github.com/elloloop/identity/internal/store/storetest"
)

// TestMain names the database server the started programs keep their data on. Each start gets a database of its own
// there, and without the variable the tests that start one are skipped.
func TestMain(m *testing.M) {
	storetest.Main(m, os.Getenv("GATEWAY_TEST_POSTGRES_DSN"))
}
