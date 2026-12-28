package apppassword_test

import (
	"os"
	"testing"

	"github.com/elloloop/identity/internal/store/storetest"
)

func TestMain(m *testing.M) { storetest.Main(m, os.Getenv("GATEWAY_TEST_POSTGRES_DSN")) }
