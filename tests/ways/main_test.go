//go:build e2e || load

package ways

import (
	"os"
	"testing"
)

// TestMain starts one database server for the package and migrates one database in it, which every World copies.
func TestMain(m *testing.M) { os.Exit(runOnOneServer(m)) }
