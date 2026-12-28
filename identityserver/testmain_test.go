package identityserver_test

import (
	"os"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/passwords"
)

func TestMain(m *testing.M) {
	passwords.SetCostForTests(bcrypt.MinCost)
	storetest.Main(m, os.Getenv("GATEWAY_TEST_POSTGRES_DSN"))
}
