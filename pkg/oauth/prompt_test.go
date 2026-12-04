package oauth

import (
	"context"
	"net/url"
	"testing"
)

// WithPrompt lets one shared client show each project's users the prompt that
// project chose: the context's prompt replaces the client's own, and an empty
// one leaves it.
func TestWithPrompt_ReplacesTheClientsOwnPrompt(t *testing.T) {
	t.Parallel()

	const (
		own     = "select_account"
		chosen  = "consent"
		google  = "google"
		windows = "microsoft"
	)
	build := map[string]func(prompt string) Authorizer{
		google: func(prompt string) Authorizer {
			az, _ := NewGoogle(GoogleConfig{ClientID: "id", Prompt: prompt, AuthorizationURL: "https://accounts.example.test/authorize"}).(Authorizer)
			return az
		},
		windows: func(prompt string) Authorizer {
			az, _ := NewMicrosoft(MicrosoftConfig{ClientID: "id", Prompt: prompt, AuthorizationURL: "https://login.example.test/authorize"}).(Authorizer)
			return az
		},
	}
	for name, newAuthorizer := range build {
		prompted := func(ctx context.Context, own string) (string, bool) {
			az := newAuthorizer(own)
			if az == nil {
				t.Fatalf("%s: exchanger is not an Authorizer", name)
			}
			got, err := az.AuthorizationURL(ctx, "https://app.test/callback", "state", "challenge")
			if err != nil {
				t.Fatalf("%s: AuthorizationURL: %v", name, err)
			}
			u, err := url.Parse(got)
			if err != nil {
				t.Fatalf("%s: parse %q: %v", name, got, err)
			}
			return u.Query().Get("prompt"), u.Query().Has("prompt")
		}

		if got, _ := prompted(WithPrompt(context.Background(), chosen), own); got != chosen {
			t.Errorf("%s: the context's prompt = %q, want %q over the client's own", name, got, chosen)
		}
		if got, _ := prompted(WithPrompt(context.Background(), chosen), ""); got != chosen {
			t.Errorf("%s: the context's prompt = %q, want %q on a client with none", name, got, chosen)
		}
		if got, _ := prompted(WithPrompt(context.Background(), ""), own); got != own {
			t.Errorf("%s: an empty context prompt = %q, want the client's own %q", name, got, own)
		}
		if _, has := prompted(context.Background(), ""); has {
			t.Errorf("%s: no prompt anywhere must send none", name)
		}
	}
}
