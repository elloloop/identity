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
