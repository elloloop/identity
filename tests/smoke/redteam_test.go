//go:build smoke

package smoke

import (
	"maps"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestTheRedTeamGetsNowhere starts the quick start's server with non-human identities on, and runs the attacks of
// tests/redteam against it. Those skip where no server is named, so a pass that skipped one is a failure here.
func TestTheRedTeamGetsNowhere(t *testing.T) {
	const issuer, project = "https://identity.example.com", "attacked"
	settings := quickstartSettings(t, repoRoot(t))
	maps.Copy(settings, map[string]string{
		"GATEWAY_DEFAULT_PROJECT_ID":           project,
		"GATEWAY_JWT_ISSUER":                   issuer,
		"GATEWAY_NON_HUMAN_IDENTITIES_ENABLED": "true",
	})
	baseURL, out, stop := quickstartStart(t, settings)
	name(t, firstAdmin(t, baseURL, settings["GATEWAY_ADMIN_API_SECRET"], out), project, "Acme")

	attacks := exec.Command("go", "test", "-tags=redteam", "-count=1", "-v", "./tests/redteam/")
	attacks.Dir = repoRoot(t)
	attacks.Env = append(os.Environ(),
		"REDTEAM_BASE_URL="+baseURL, "REDTEAM_PROJECT_ID="+project, "REDTEAM_ISSUER="+issuer)
	said, err := attacks.CombinedOutput()
	if err != nil || strings.Contains(string(said), "--- SKIP") || !strings.Contains(string(said), "--- PASS") {
		t.Fatalf("the attacks of tests/redteam: %v\n%s", err, said)
	}
	stop()
}
