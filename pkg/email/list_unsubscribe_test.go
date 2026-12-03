package email

import (
	"strings"
	"testing"
)

func TestValidateListUnsubscribe(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		value string
		ok    bool
	}{
		{"empty omits the header", "", true},
		{"mailto", "<mailto:unsubscribe@example.com>", true},
		{"mailto with a subject", "<mailto:unsubscribe@example.com?subject=stop>", true},
		{"https", "<https://example.com/unsubscribe?u=1>", true},
		{"both ways", "<mailto:unsubscribe@example.com>, <https://example.com/unsubscribe>", true},
		{"no brackets", "mailto:unsubscribe@example.com", false},
		{"unclosed", "<mailto:unsubscribe@example.com", false},
		{"http is not enough", "<http://example.com/unsubscribe>", false},
		{"other scheme", "<javascript:alert(1)>", false},
		{"userinfo", "<https://user:pass@example.com/unsubscribe>", false},
		{"display name in the address", "<mailto:Acme <a@example.com>>", false},
		{"not an address", "<mailto:not an address>", false},
		{"line break starts a header", "<mailto:a@example.com>\r\nBcc: b@example.com", false},
		{"space inside", "<https://example.com/un subscribe>", false},
		{"too many entries", strings.Repeat("<mailto:a@example.com>,", maxListUnsubscribeEntries) + "<mailto:a@example.com>", false},
		{"too long", "<https://example.com/" + strings.Repeat("a", MaxListUnsubscribeLen) + ">", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateListUnsubscribe(tc.value); (err == nil) != tc.ok {
				t.Errorf("ValidateListUnsubscribe(%q) = %v, want ok = %v", tc.value, err, tc.ok)
			}
		})
	}
}
