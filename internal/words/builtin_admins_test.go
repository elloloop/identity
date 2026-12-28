package words

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestEnglishWordsOfAdmins holds what a company's owners and admins are told to naming the company, as one person may
// look after several.
func TestEnglishWordsOfAdmins(t *testing.T) {
	t.Parallel()
	type drawing struct {
		name string
		kind string
		with map[string]string
	}
	var drawings []drawing
	for _, kind := range englishKinds(t, "admins") {
		drawings = append(drawings, drawing{name: kind, kind: kind})
	}
	drawings = append(drawings,
		drawing{name: "staff_acted by the staff", kind: "staff_acted", with: map[string]string{"who": Staff}},
		drawing{name: "staff_acted by a person", kind: "staff_acted", with: map[string]string{"who": "bob@acme.example"}},
		drawing{name: "rule_changed by the staff", kind: "rule_changed", with: map[string]string{"who": Staff}},
		drawing{name: "guests_paused for one", kind: "guests_paused", with: map[string]string{"count": "1"}},
	)
	for _, d := range drawings {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			w := englishWords(t, d.kind)
			assert.Empty(t, w.Button)
			fields, _ := exampleOf(d.kind, "Acme", englishNow)
			maps.Copy(fields, d.with)
			full, bare := englishNews(t, testLibrary(t), w, fields)
			assert.Contains(t, full.Subject, "Acme")
			assert.Contains(t, bare.Subject, "Acme")
		})
	}
}
