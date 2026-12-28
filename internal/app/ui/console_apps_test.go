package ui

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// TestConsoleAppsSection: the section about apps names every field an app's settings have in the contract, so one that
// is added and not shown fails.
func TestConsoleAppsSection(t *testing.T) {
	t.Parallel()
	page, err := consoleFS.ReadFile(consolePageFile)
	require.NoError(t, err)
	_, section, found := strings.Cut(string(page), "// ── Apps ─")
	require.True(t, found, "the page has no section about apps")
	section, _, found = strings.Cut(section, "// ── Message delivery")
	require.True(t, found, "the section about apps has no end")

	for _, message := range []proto.Message{&identitypb.AppSettings{}, &identitypb.SamlApp{}, &identitypb.AppAccess{}, &identitypb.AppStatus{}} {
		fields := message.ProtoReflect().Descriptor().Fields()
		for i := range fields.Len() {
			name := fields.Get(i).JSONName()
			assert.Regexp(t, `\b`+regexp.QuoteMeta(name)+`\b`, section,
				"%s.%s is in the contract and not on the page", fields.Get(i).Parent().Name(), name)
		}
	}
}
