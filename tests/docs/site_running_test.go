package docs_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
)

// TestEveryReasonIsOnThePage keeps the page about observing whole, for an operator who has only a line of the log: every
// reason a call is refused for and every metric is there with what it means, and nothing that is not there any more.
// Each reason says who can put it right, and the page says once what to do about each of those.
func TestEveryReasonIsOnThePage(t *testing.T) {
	t.Parallel()
	page := mustReadPage(t, observingPage)

	canAct := map[string]bool{}
	reasons := map[string]string{}
	for _, row := range companyRows(pageSection(page, "Every reason")) {
		if len(row) == 2 {
			assert.NotEmpty(t, plainText(row[1]), "what to do about %s", plainText(row[0]))
			canAct[plainText(row[0])] = false
			continue
		}
		require.Len(t, row, 4)
		reason, message := companyNames(row[0]), companyNames(row[1])
		require.Len(t, reason, 1)
		require.Len(t, message, 1)
		assert.NotContains(t, reasons, reason[0], "%s is there twice", reason[0])
		reasons[reason[0]] = message[0]
		assert.True(t, strings.HasSuffix(plainText(row[2]), "."), "%s has no sentence", reason[0])
		who := plainText(row[3])
		assert.Contains(t, canAct, who, "%s: nothing says what to do about it", reason[0])
		canAct[who] = true
	}
	for who, used := range canAct {
		assert.True(t, used, "no reason is for %s", who)
	}
	want := map[string]string{}
	for _, entry := range refusal.Catalog() {
		want[string(entry.Reason)] = entry.Message
	}
	assert.Equal(t, want, reasons)

	metrics := slices.DeleteFunc(companyRowNames(pageSection(page, "Metrics")), func(name string) bool {
		return !strings.HasPrefix(name, "identity_")
	})
	assert.ElementsMatch(t, runningMetrics(t, repoRoot(t)), metrics)
}
