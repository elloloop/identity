package email

import (
	"bytes"
	"embed"
	"fmt"
	htmltpl "html/template"
	"strings"
	texttpl "text/template"
)

//go:embed templates/*.html templates/*.txt templates/partials/*
var templateFS embed.FS

// Known template names. Keep this list in sync with templates/.
const (
	TemplatePasswordReset     = "password_reset"
	TemplateEmailVerification = "email_verification"
	TemplateInvitation        = "invitation"
	// TemplateTenantInvitation invites a recipient to join a redesign Tenant
	// (the company-governance entity), distinct from the admin-provisioning
	// TemplateInvitation. Carries the tenant name, the role offered, and the
	// raw-token acceptance link.
	TemplateTenantInvitation = "tenant_invitation"
	// TemplateEmailChangeVerify is sent to the *new* address with the
	// verification link to confirm the email change.
	TemplateEmailChangeVerify = "email_change_verify"
	// TemplateEmailChangeNotice is sent to the *old* address as a
	// security notice that an email change has been requested.
	TemplateEmailChangeNotice = "email_change_notice"
	// TemplateEmailLoginCode carries the 6-digit OTP for passwordless
	// email login.
	TemplateEmailLoginCode = "email_login_code"
	// TemplateMagicLink carries the clickable single-use sign-in link for
	// passwordless email login.
	TemplateMagicLink = "magic_link"
	// TemplateAccountMerged is the security notice sent when one account is
	// merged into another: to the retired account's address (Retired true)
	// and to the survivor's, each naming only the recipient's own account.
	TemplateAccountMerged = "account_merged"
	// TemplateRecoveryEmailCode carries the 6-digit code that proves an
	// address before it is kept as an account's recovery email.
	TemplateRecoveryEmailCode = "recovery_email_code"
	// TemplateAccountNotice is the security notice sent to an account's
	// addresses when its recovery emails or phone change, a recovery email
	// signs in to it, or the tenant that manages it resets it. Headline is
	// the subject, Detail plain sentences saying what happened, and Advice,
	// when set, what to do about it in place of the advice to an account's
	// owner.
	TemplateAccountNotice = "account_notice"
	// TemplatePhoneCodeCapture carries a phone verification code to the
	// account's own address on a local deployment that captures phone codes
	// instead of sending them: the Code, the redacted Phone it is for, the
	// Channel it would have gone by and ExpiresIn.
	TemplatePhoneCodeCapture = "phone_code_capture"
	// TemplateManagedAccountSetup carries the set-up link of an account a
	// tenant manages: the UserName the tenant gave it, its AccountAddress,
	// the TenantName and Role, ExpiresIn and the Link that sets its password.
	TemplateManagedAccountSetup = "managed_account_setup"
)

// The partial every template ends with, which links the terms of service and
// the privacy policy a project sets (TermsURL, PrivacyURL) and renders
// nothing when it sets neither, or when the data has no such field.
const (
	legalHTMLPath = "templates/partials/legal.html"
	legalTextPath = "templates/partials/legal.txt"
)

// Render returns the HTML and plain-text bodies for the given template name,
// with data substituted. The HTML side uses html/template (auto-escaping); the
// text side uses text/template.
//
// Returns a wrapped error if the template is unknown or if execution fails.
func Render(name string, data any) (html, text string, err error) {
	htmlPath := "templates/" + name + ".html"
	textPath := "templates/" + name + ".txt"

	htmlSrc, err := templateFS.ReadFile(htmlPath)
	if err != nil {
		return "", "", fmt.Errorf("email: unknown template %q: %w", name, err)
	}
	textSrc, err := templateFS.ReadFile(textPath)
	if err != nil {
		return "", "", fmt.Errorf("email: unknown template %q: %w", name, err)
	}

	legalHTML, err := templateFS.ReadFile(legalHTMLPath)
	if err != nil {
		return "", "", fmt.Errorf("email: read legal links partial: %w", err)
	}
	legalText, err := templateFS.ReadFile(legalTextPath)
	if err != nil {
		return "", "", fmt.Errorf("email: read legal links partial: %w", err)
	}

	htmlT, err := htmltpl.New(name + ".html").Funcs(htmltpl.FuncMap{legalURLFunc: legalURL}).Parse(string(htmlSrc))
	if err != nil {
		return "", "", fmt.Errorf("email: parse html template %q: %w", name, err)
	}
	if _, err := htmlT.Parse(string(legalHTML)); err != nil {
		return "", "", fmt.Errorf("email: parse legal links partial: %w", err)
	}
	textT, err := texttpl.New(name + ".txt").Funcs(texttpl.FuncMap{singleLineFunc: singleLine, legalURLFunc: legalURL}).Parse(string(textSrc))
	if err != nil {
		return "", "", fmt.Errorf("email: parse text template %q: %w", name, err)
	}
	if _, err := textT.Parse(string(legalText)); err != nil {
		return "", "", fmt.Errorf("email: parse legal links partial: %w", err)
	}
	for _, t := range textT.Templates() {
		singleLineInterpolations(t.Root)
	}

	var hb, tb bytes.Buffer
	if err := htmlT.Execute(&hb, data); err != nil {
		return "", "", fmt.Errorf("email: render html template %q: %w", name, err)
	}
	if err := textT.Execute(&tb, data); err != nil {
		return "", "", fmt.Errorf("email: render text template %q: %w", name, err)
	}
	return hb.String(), strings.TrimRight(tb.String(), "\n") + "\n", nil
}
