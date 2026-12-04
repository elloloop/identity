package email

import (
	"strings"
	"testing"
)

var allTemplates = []string{
	TemplatePasswordReset, TemplateEmailVerification, TemplateInvitation, TemplateTenantInvitation,
	TemplateEmailChangeVerify, TemplateEmailChangeNotice, TemplateEmailLoginCode, TemplateMagicLink,
	TemplateAccountMerged, TemplateRecoveryEmailCode, TemplateAccountNotice, TemplatePhoneCodeCapture,
	TemplateManagedAccountSetup,
}

const (
	testTermsURL   = "https://acme.example/terms"
	testPrivacyURL = "https://acme.example/privacy"
)

func TestRender_LinksTheProjectsLegalPages(t *testing.T) {
	t.Parallel()
	for _, name := range allTemplates {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			html, text, err := Render(name, map[string]any{"TermsURL": testTermsURL, "PrivacyURL": testPrivacyURL})
			if err != nil {
				t.Fatalf("Render: %v", err)
			}
			for _, want := range []string{testTermsURL, testPrivacyURL} {
				if !strings.Contains(html, `href="`+want+`"`) {
					t.Errorf("html does not link %q", want)
				}
				if !strings.Contains(text, want) {
					t.Errorf("text does not name %q", want)
				}
			}
		})
	}
}

func TestRender_OneLegalPageIsLinkedAlone(t *testing.T) {
	t.Parallel()
	html, text, err := Render(TemplatePasswordReset, map[string]any{"PrivacyURL": testPrivacyURL})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if strings.Contains(html, "Terms of service") || strings.Contains(text, "Terms of service") {
		t.Error("a terms link was rendered without a terms URL")
	}
	if strings.Contains(html, "&middot;") {
		t.Error("a separator was rendered with one link")
	}
	if !strings.Contains(html, testPrivacyURL) || !strings.Contains(text, testPrivacyURL) {
		t.Error("the privacy link is missing")
	}
}

// With neither page set no template renders a trace of the partial, so the
// output of a project with no legal pages is what it was before they existed.
func TestRender_NoLegalPagesLeavesNoTrace(t *testing.T) {
	t.Parallel()
	for _, name := range allTemplates {
		html, text, err := Render(name, map[string]any{"TermsURL": "", "PrivacyURL": ""})
		if err != nil {
			t.Fatalf("%s: Render: %v", name, err)
		}
		for _, trace := range []string{"Terms of service", "Privacy policy"} {
			if strings.Contains(html, trace) || strings.Contains(text, trace) {
				t.Errorf("%s: renders %q with no legal page set", name, trace)
			}
		}
		if !strings.HasSuffix(html, "</body>\n</html>\n") {
			t.Errorf("%s: html does not end as the template does: %q", name, html[max(0, len(html)-40):])
		}
	}
}

// The plain-text part is not escaped, so a line break in a URL must not start
// a line of its own.
func TestRender_LegalURLStaysOnOneLineInText(t *testing.T) {
	t.Parallel()
	_, text, err := Render(TemplatePasswordReset, map[string]any{"TermsURL": "https://acme.example/terms\nBcc: x@example.test"})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if strings.Contains(text, "\nBcc:") {
		t.Errorf("a line break in the URL started a line: %q", text)
	}
}

// Render is public, so a caller's data may predate the legal links: a map
// without the two keys, or a struct without the two fields, still renders and
// links nothing, and a struct that has the fields links them.
func TestRender_DataWithoutLegalFieldsStillRenders(t *testing.T) {
	t.Parallel()
	type legacy struct {
		UserName, Link, ExpiresIn, ProductName, LogoURL, PrimaryColor, SupportEmail string
	}
	type current struct {
		legacy
		TermsURL, PrivacyURL string
	}
	base := legacy{UserName: "Ann", Link: "https://acme.example/reset?token=t", ExpiresIn: "1 hour", ProductName: "Acme"}
	for name, data := range map[string]any{
		"a map with neither key":     map[string]any{"UserName": "Ann", "Link": base.Link, "ExpiresIn": "1 hour", "ProductName": "Acme", "LogoURL": "", "PrimaryColor": "", "SupportEmail": ""},
		"a struct without the field": base,
		"a pointer to such a struct": &base,
	} {
		html, text, err := Render(TemplatePasswordReset, data)
		if err != nil {
			t.Fatalf("%s: Render: %v", name, err)
		}
		for _, trace := range []string{"Terms of service", "Privacy policy"} {
			if strings.Contains(html, trace) || strings.Contains(text, trace) {
				t.Errorf("%s: renders %q with no legal page", name, trace)
			}
		}
	}

	html, text, err := Render(TemplatePasswordReset, current{legacy: base, TermsURL: testTermsURL})
	if err != nil {
		t.Fatalf("a struct with the fields: Render: %v", err)
	}
	if !strings.Contains(html, testTermsURL) || !strings.Contains(text, testTermsURL) {
		t.Errorf("a struct with the fields does not link its terms: %q", text)
	}
}

func TestLegalURL(t *testing.T) {
	t.Parallel()
	type withField struct{ TermsURL string }
	type notAString struct{ TermsURL int }
	var nilPointer *withField
	for name, tc := range map[string]struct {
		data any
		want string
	}{
		"a struct field":             {withField{TermsURL: testTermsURL}, testTermsURL},
		"a pointer to a struct":      {&withField{TermsURL: testTermsURL}, testTermsURL},
		"a nil pointer":              {nilPointer, ""},
		"a nil value":                {nil, ""},
		"a map entry":                {map[string]any{"TermsURL": testTermsURL}, testTermsURL},
		"a string map entry":         {map[string]string{"TermsURL": testTermsURL}, testTermsURL},
		"a missing map entry":        {map[string]any{}, ""},
		"an entry that is no string": {map[string]any{"TermsURL": 7}, ""},
		"a field that is no string":  {notAString{TermsURL: 7}, ""},
		"a struct without the field": {struct{ Other string }{"x"}, ""},
		"a value of another kind":    {"https://acme.example/terms", ""},
	} {
		if got := legalURL(tc.data, "TermsURL"); got != tc.want {
			t.Errorf("%s: legalURL = %q, want %q", name, got, tc.want)
		}
	}
}
