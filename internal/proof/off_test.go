package proof

import (
	"context"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// What StartProof asked for a provider is asked again before the answer is looked at, with the page the browser came back
// to, and with whether that is a page of this server.
func TestWouldBeginAtAProvider(t *testing.T) {
	t.Parallel()
	begun := func(k kept) step {
		return step{
			attempt: identity.ProofAttempt{ID: "attempt", Use: identity.ProofSignIn, Way: identity.WayProvider, Source: "google"},
			kept:    k,
		}
	}
	const page = "https://app.example/signed-in"
	for name, tt := range map[string]struct {
		st   step
		want identity.Start
	}{
		"back at the app's page": {
			st:   begun(kept{ReturnTo: page}),
			want: identity.Start{Use: identity.ProofSignIn, Way: identity.WayProvider, Provider: "google", RedirectURI: page},
		},
		"back at a page of this server": {
			st: begun(kept{ReturnTo: page, Hosted: json.RawMessage(`{"answer":"sealed"}`)}),
			want: identity.Start{
				Use: identity.ProofSignIn, Way: identity.WayProvider, Provider: "google", RedirectURI: page, OwnPage: true,
			},
		},
		"by the kit of an app": {
			st:   begun(kept{}),
			want: identity.Start{Use: identity.ProofSignIn, Way: identity.WayProvider, Provider: "google"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startAlone(t)
			var asked identity.Start
			w.onAsk = func(_ context.Context, _ identity.ProofAttempt, st identity.Start) error {
				asked = st
				return nil
			}
			require.NoError(t, s.wouldBegin(ctx, tt.st))
			assert.Equal(t, tt.want, asked)

			gone := identity.Refuse(connect.CodeInvalidArgument, refusal.ReturnNotAllowed, "not one of this product's")
			w.onAsk = func(context.Context, identity.ProofAttempt, identity.Start) error { return gone }
			assert.Equal(t, error(gone), s.wouldBegin(ctx, tt.st), "a page that was taken off the list since")
		})
	}
}
