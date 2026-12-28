package emailaddr

import "testing"

func TestThrowaway(t *testing.T) {
	t.Parallel()
	for domain, want := range map[string]bool{
		"mailinator.com":         true,
		"box.mailinator.com":     true,
		"a.b.yopmail.com":        true,
		"company.example":        false,
		"notmailinator.com":      false,
		"mailinator.com.example": false,
		"com":                    false,
		"":                       false,
	} {
		if got := Throwaway(domain); got != want {
			t.Errorf("Throwaway(%q) = %t, want %t", domain, got, want)
		}
	}
}
