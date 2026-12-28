package docs_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// secretOrCall finds a call an example makes, and the header with the admin secret.
var secretOrCall = regexp.MustCompile(`identity\.v1\.IdentityService/(\w+)|X-Admin-Secret: `)

// TestTheAdminSecretOpensOneCall: an example that sends the admin secret with any other call would be refused.
func TestTheAdminSecretOpensOneCall(t *testing.T) {
	found := 0
	for _, page := range collectDocs(t, repoRoot(t)) {
		if !strings.HasPrefix(page.relPath, "docs-site/") {
			continue // The notes on earlier releases show what those took.
		}
		call := ""
		for _, m := range secretOrCall.FindAllStringSubmatch(page.text, -1) {
			if m[1] != "" {
				call = m[1]
				continue
			}
			found++
			require.Equal(t, "CreateFirstPlatformAdmin", call, "%s sends the admin secret with this call", page.relPath)
		}
	}
	require.NotZero(t, found)
}
