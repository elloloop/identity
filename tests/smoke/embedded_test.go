//go:build smoke

package smoke

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/elloloop/identity/internal/store/storetest"
)

// TestTheEmbeddedExampleRuns builds the program that shows how a host mounts
// identity into its own server, and runs it on a database that has only the
// first migration: it makes the tables that are missing.
func TestTheEmbeddedExampleRuns(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "embedded")
	build := exec.Command("go", "build", "-o", binary, "./examples/embedded")
	build.Dir = repoRoot(t)
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if said, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the example: %v\n%s", err, said)
	}
	httpPort, grpcPort := freePort(t), freePort(t)
	command := func(database string) *exec.Cmd {
		c := exec.Command(binary, "-http", "127.0.0.1:"+strconv.Itoa(httpPort), "-grpc", "127.0.0.1:"+strconv.Itoa(grpcPort))
		c.Env = append(os.Environ(), "GATEWAY_POSTGRES_DSN="+database)
		return c
	}

	out, exited, waitErr := cfgLaunch(t, command(""))
	<-exited
	if *waitErr == nil {
		t.Fatal("it started without a database")
	}
	cfgAssertContains(t, out, []string{"set GATEWAY_POSTGRES_DSN to the address of a Postgres database"})

	cfgRunsClean(t, command(storetest.DSNAt(t, 1)), httpPort, []string{"http_listening", "grpc_listening"}, nil)
}
