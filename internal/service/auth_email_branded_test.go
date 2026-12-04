package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/elloloop/identity/internal/config"
)

// TestAppBaseURL covers appBaseURL's resolution: a project's own
// links.app_base_url, then its primary auth domain, then the server's
// GATEWAY_APP_BASE_URL only where the project chose the host's link defaults.
// A project with none has no base: it is refused, never pointed at the host's.
func TestAppBaseURL(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{AppBaseURL: "https://fallback.example/", DefaultProjectID: "host-project"}
	scoped := func(scope ProjectScope) context.Context { return WithProjectScope(context.Background(), &scope) }
	for _, tc := range []struct {
		name string
		ctx  context.Context
		cfg  *config.Config
		want string
		err  error
	}{
		{"no project: the deployment's own base, trailing slash trimmed", context.Background(), cfg, "https://fallback.example", nil},
		{"no project, empty config: the development default", context.Background(), &config.Config{}, config.DefaultAppBaseURL, nil},
		{"no project, no config: no base", context.Background(), nil, "", ErrLinkBaseUnavailable},
		{"a primary auth domain", scoped(ProjectScope{ProjectID: "p", PrimaryAuthDomain: "auth.acme.com"}), cfg, "https://auth.acme.com", nil},
		{"the project's own base beats its auth domain", scoped(ProjectScope{
			ProjectID: "p", PrimaryAuthDomain: "auth.acme.com", Links: ProjectLinksConfig{AppBaseURL: "https://app.acme.com/"},
		}), cfg, "https://app.acme.com", nil},
		{"no base and no choice: refused", scoped(ProjectScope{ProjectID: "p"}), cfg, "", ErrLinkBaseUnavailable},
		{"chose none: refused", scoped(ProjectScope{ProjectID: "p", Links: ProjectLinksConfig{Source: IntegrationSourceNone}}), cfg, "", ErrLinkBaseUnavailable},
		{"chose the host's", scoped(ProjectScope{ProjectID: "p", Links: ProjectLinksConfig{Source: IntegrationSourceHostDefault}}), cfg, "https://fallback.example", nil},
		{"the host's own project, nothing stored", scoped(ProjectScope{ProjectID: "host-project"}), cfg, "https://fallback.example", nil},
		{"the auth domain still beats the host's", scoped(ProjectScope{
			ProjectID: "p", PrimaryAuthDomain: "auth.acme.com", Links: ProjectLinksConfig{Source: IntegrationSourceHostDefault},
		}), cfg, "https://auth.acme.com", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := appBaseURL(tc.ctx, tc.cfg)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("err = %v, want %v", err, tc.err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("appBaseURL = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// TestRequestPasswordReset_EmailLinkBaseBeatsBrandedDomain is the production
// shape the setting exists for: the request resolves to a project whose
// primary auth domain is identity's own host, which serves no reset page.
// With GATEWAY_EMAIL_LINK_BASE_URL set the link goes to the hub instead;
// without it, to the branded domain.
func TestRequestPasswordReset_EmailLinkBaseBeatsBrandedDomain(t *testing.T) {
	branded := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     "hub", PrimaryAuthDomain: "auth.acme.example",
		Access: ProjectAccessConfig{Mode: AccessModeOpen},
		Links:  ProjectLinksConfig{Source: IntegrationSourceHostDefault},
	}))
	for _, tc := range []struct {
		name, base, wantPrefix string
	}{
		{"no base", "", "https://auth.acme.example/auth/reset-password?token="},
		{"hub base", "https://signin.acme.example", "https://signin.acme.example/reset-password?token="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, repo, rec := newAuthSvcWithMailer(t)
			svc.cfg.EmailLinkBaseURL = tc.base
			seedUser(repo, "alice@test.com", "x", "active")

			if err := svc.RequestPasswordReset(branded, "alice@test.com", EmailLinkParams{}); err != nil {
				t.Fatalf("RequestPasswordReset: %v", err)
			}
			sent := rec.Sent()
			if len(sent) != 1 {
				t.Fatalf("expected 1 email, got %d", len(sent))
			}
			text := sent[0].Text
			if got, want := linkInBody(t, text, "https://"), tc.wantPrefix+extractTokenFromLink(t, text); got != want {
				t.Fatalf("reset link = %q, want %q", got, want)
			}
		})
	}
}

// TestEmails_BrandedByNamedProduct: every email that takes link params
// carries the named product's branding from the project's products block;
// the same request without a product carries the project's.
func TestEmails_BrandedByNamedProduct(t *testing.T) {
	ctx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		Links:         hostLinksChoice,
		EmailDelivery: testHostMail,
		ProjectID:     "hub",
		Access:        ProjectAccessConfig{Mode: AccessModeOpen},
		Branding:      ProjectBrandingConfig{ProductName: "Acme", EmailFromName: "Acme"},
		Products: ProjectProductsConfig{"kids": {Branding: ProjectBrandingConfig{
			ProductName: "Acme Kids", EmailFrom: "no-reply@kids.acme.example", EmailFromName: "Acme Kids",
		}}},
	}))
	for _, sender := range linkParamSenders(ctx) {
		for _, tc := range []struct {
			name, product, wantFrom, wantName string
		}{
			{"named product", "Kids", `"Acme Kids" <no-reply@kids.acme.example>`, "Acme Kids"},
			{"no product", "", `"Acme" <no-reply@test.local>`, "Acme"},
		} {
			t.Run(sender.name+"/"+tc.name, func(t *testing.T) {
				svc, repo, rec := newAuthSvcWithMailer(t)

				if err := sender.send(svc, repo, EmailLinkParams{Product: tc.product}); err != nil {
					t.Fatalf("%s: %v", sender.name, err)
				}
				sent := rec.Sent()
				if len(sent) != 1 {
					t.Fatalf("expected 1 email, got %d", len(sent))
				}
				if sent[0].From != tc.wantFrom {
					t.Errorf("From = %q, want %q", sent[0].From, tc.wantFrom)
				}
				if !strings.HasPrefix(sent[0].Text, tc.wantName+"\n") {
					t.Errorf("text body should open with %q: %q", tc.wantName, sent[0].Text)
				}
			})
		}
	}
}

// TestEmails_LinkOnTheProjectsOwnBase: a project's branding.email_link_base_url
// places every reset and verification link it sends ahead of
// GATEWAY_EMAIL_LINK_BASE_URL, and a named product's ahead of the project's;
// the From address follows the same branding.
func TestEmails_LinkOnTheProjectsOwnBase(t *testing.T) {
	ctx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     "acme", PrimaryAuthDomain: "auth.acme.example",
		Access: ProjectAccessConfig{Mode: AccessModeOpen},
		Branding: ProjectBrandingConfig{
			EmailFrom: "no-reply@acme.example", EmailLinkBaseURL: "https://signin.acme.example/",
		},
		Products: ProjectProductsConfig{"kids": {Branding: ProjectBrandingConfig{
			EmailLinkBaseURL: "https://signin.kids.acme.example",
		}}},
	}))
	for _, sender := range linkParamSenders(ctx) {
		for _, tc := range []struct {
			name, product, wantPage string
		}{
			{"project", "", "https://signin.acme.example/" + sender.page + "?token="},
			{"named product", "kids", "https://signin.kids.acme.example/" + sender.page + "?token="},
		} {
			t.Run(sender.name+"/"+tc.name, func(t *testing.T) {
				svc, repo, rec := newAuthSvcWithMailer(t)
				svc.cfg.EmailLinkBaseURL = "https://signin.example"

				if err := sender.send(svc, repo, EmailLinkParams{Product: tc.product}); err != nil {
					t.Fatalf("%s: %v", sender.name, err)
				}
				sent := rec.Sent()
				if len(sent) != 1 {
					t.Fatalf("expected 1 email, got %d", len(sent))
				}
				text := sent[0].Text
				want := tc.wantPage + extractTokenFromLink(t, text)
				if tc.product != "" {
					want += "&product=" + tc.product
				}
				if got := linkInBody(t, text, "https://"); got != want {
					t.Fatalf("link = %q, want %q", got, want)
				}
				if sent[0].From != "no-reply@acme.example" {
					t.Errorf("From = %q, want the project's no-reply@acme.example", sent[0].From)
				}
			})
		}
	}
}

// linkParamSender sends one of the emails that take EmailLinkParams, for the
// request in the context it was made with, and names the page its link opens.
type linkParamSender struct {
	name, page string
	send       func(svc *AuthService, repo *fakeRepo, params EmailLinkParams) error
}

// linkParamSenders are every call that mails a reset or verification link
// built from EmailLinkParams, each sending for the request in ctx.
func linkParamSenders(ctx context.Context) []linkParamSender {
	return []linkParamSender{
		{"RequestPasswordReset", emailLinkPageResetPassword, func(svc *AuthService, repo *fakeRepo, params EmailLinkParams) error {
			seedUser(repo, "alice@test.com", "x", "active")
			return svc.RequestPasswordReset(ctx, "alice@test.com", params)
		}},
		{"SendEmailVerification", emailLinkPageVerifyEmail, func(svc *AuthService, repo *fakeRepo, params EmailLinkParams) error {
			user := seedUser(repo, "alice@test.com", "x", "active")
			return svc.SendEmailVerification(ctx, user.ID, params)
		}},
		{"PasswordSignup", emailLinkPageVerifyEmail, func(svc *AuthService, _ *fakeRepo, params EmailLinkParams) error {
			_, err := svc.PasswordSignup(ctx, "alice@test.com", "Str0ng!Pass1", "Alice", "", nil, "", params)
			return err
		}},
	}
}
