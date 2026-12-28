package grant

import (
	"context"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestAYesAgainstEverythingThatEndsOne(t *testing.T) {
	t.Parallel()
	for name, ends := range standingEndings() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			answerAgainst(t, ends, 200)
		})
	}
}

// answerLooks has a program ask and the page look at it. It returns what is shown, and the place that is asked about, or
// none where the page leaves it out.
func answerLooks(ctx context.Context, t *testing.T, b *bench, clientID, resource, tenantID string) (Asking, *ShownPlace) {
	t.Helper()
	asked := b.begins(ctx, t, clientID, resource, "tasks:read", "tasks:write")
	shown, err := b.Look(ctx, asked.RequestID, "")
	require.NoError(t, err)
	for _, place := range shown.Places {
		if place.TenantID == tenantID {
			return shown, &place
		}
	}
	return shown, nil
}

// answerAgrees looks at one place and then answers as the page would, and in the ways that no page does.
func answerAgrees(ctx context.Context, t *testing.T, b *bench, clientID, resource, tenantID string, want State) {
	t.Helper()
	_, place := answerLooks(ctx, t, b, clientID, resource, tenantID)
	require.NotNil(t, place)
	require.Equal(t, want, place.State)

	says := func(as string, change func(a *Answer)) (string, error) {
		shown, place := answerLooks(ctx, t, b, clientID, resource, tenantID)
		require.NotNil(t, place)
		a := Answer{
			RequestID: shown.RequestID, ExpectedRevision: shown.Revision, Yes: true,
			TenantID: tenantID, ActsAsUserID: as, Scopes: slices.Clone(place.Scopes),
		}
		change(&a)
		_, err := b.Answer(ctx, a)
		return shown.RequestID, err
	}
	for name, change := range map[string]func(a *Answer){
		"a scope that was never offered":   func(a *Answer) { a.Scopes = append(a.Scopes, "tasks:all") },
		"an identity that was never named": func(a *Answer) { a.ActsAsUserID = identity.NewID() },
		"an end that has passed":           func(a *Answer) { a.EndsAtMs = b.now() - 1 },
	} {
		id, err := says("", change)
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused, name)
		require.Empty(t, answerRead(ctx, t, b, id).Answer, name)
	}

	actors := []string{""}
	for _, as := range place.Actors {
		actors = append(actors, as.UserID)
	}
	for _, as := range actors {
		id, err := says(as, func(*Answer) {})
		switch want {
		case Open:
			require.NoError(t, err)
			r := answerRead(ctx, t, b, id)
			assert.Equal(t, place.Scopes, r.Given)
			assert.Equal(t, as, r.ActsAsUserID)
			assert.Equal(t, tenantID, r.TenantID)
		case MoreProof:
			refused := benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramNeedsProof)
			assert.NotEmpty(t, refused.Missing)
			assert.Equal(t, place.Missing, refused.Missing, "the steps are those that the page had")
		case AskAdmin, AskedAdmin:
			benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramNeedsAdmin)
		default:
			benchRefused(t, err, connect.CodePermissionDenied, refusal.ProgramNotLet)
		}
	}
}

func TestThePageAndTheAnswerAgree(t *testing.T) {
	t.Parallel()
	kinds := []string{identity.ProgramByAddress, identity.ProgramByRegistration, identity.ProgramByApp}
	for name, c := range map[string]struct {
		rule func(rule *identity.TenantRule)
		// want is the state in Acme, whose rule this is, by the kind of the program.
		want map[string]State
	}{
		"a place that takes programs": {
			rule: func(*identity.TenantRule) {},
			want: map[string]State{
				identity.ProgramByAddress: Open, identity.ProgramByRegistration: Open, identity.ProgramByApp: Open,
			},
		},
		"a proof is missing": {
			rule: func(rule *identity.TenantRule) { rule.Members = questionMerged(rule.Members, "two_steps", true) },
			want: map[string]State{
				identity.ProgramByAddress: MoreProof, identity.ProgramByRegistration: MoreProof, identity.ProgramByApp: MoreProof,
			},
		},
		"an admin has to allow it": {
			rule: func(rule *identity.TenantRule) {
				rule.Programs = questionMerged(rule.Programs, "allowed", identity.ProgramsListed)
			},
			want: map[string]State{
				identity.ProgramByAddress: AskAdmin, identity.ProgramByRegistration: Refused, identity.ProgramByApp: AskAdmin,
			},
		},
		"a place that takes none": {
			rule: func(rule *identity.TenantRule) {
				rule.Programs = questionMerged(rule.Programs, "allowed", identity.ProgramsNobody)
			},
			want: map[string]State{
				identity.ProgramByAddress: Refused, identity.ProgramByRegistration: Refused, identity.ProgramByApp: Refused,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, w := newStandingWorld(t)
			b.d.Limits.Waiting = 1000 // Most of what is asked here is refused, and goes on waiting.
			beta := b.company(ctx, t, "Beta", nil)
			b.place(ctx, t, beta, w.alice, identity.RoleMember, identity.PlaceActive)
			b.nonHuman(ctx, t, w.alice, w.acme)
			b.company(ctx, t, "Acme", c.rule)
			for i, kind := range kinds {
				clientID := b.known(ctx, t, "program"+string(rune('a'+i)), kind)
				answerAgrees(ctx, t, b, clientID, w.resource, "", Open)
				answerAgrees(ctx, t, b, clientID, w.resource, w.acme, c.want[kind])
				answerAgrees(ctx, t, b, clientID, w.resource, beta, Open)
			}
		})
	}

	t.Run("the project refuses the program", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		b.d.Limits.Waiting = 1000
		for i, kind := range kinds {
			clientID := b.known(ctx, t, "program"+string(rune('a'+i)), kind)
			// The program is refused after it asked, as one that is refused already gets no page.
			for _, tenantID := range []string{"", w.acme} {
				asked := b.begins(ctx, t, clientID, w.resource, "tasks:read")
				standingSays(ctx, t, b, "", clientID, identity.ProgramRefused)
				shown, err := b.Look(ctx, asked.RequestID, "")
				require.NoError(t, err)
				for _, place := range shown.Places {
					assert.Equal(t, Refused, place.State)
				}
				_, err = b.Answer(ctx, Answer{
					RequestID: asked.RequestID, ExpectedRevision: shown.Revision, Yes: true, TenantID: tenantID, Scopes: []string{"tasks:read"},
				})
				benchRefused(t, err, connect.CodePermissionDenied, refusal.ProgramNotLet)
				b.exec(ctx, t, `DELETE FROM program_words WHERE project_id = $1 AND client_id = $2`, identity.ProjectOf(ctx).ID, clientID)
			}
		}
	})

	t.Run("the own space lacks a proof", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		// She signed in with a password that is gone since, so that this session proved nothing that still counts.
		b.exec(ctx, t, `UPDATE users SET password_hash = '' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, w.alice)
		answerAgrees(ctx, t, b, w.program, w.resource, "", MoreProof)
	})
}

func TestTheAnswerIsLost(t *testing.T) {
	t.Parallel()
	b, ctx, w := newStandingWorld(t)
	beta := b.company(ctx, t, "Beta", nil)
	b.place(ctx, t, beta, w.alice, identity.RoleMember, identity.PlaceActive)

	asked, yes := answerAsks(ctx, t, b, w.program, w.resource, "tasks:read")
	lost, err := b.Answer(ctx, yes)
	require.NoError(t, err)
	b.clock.Add(1000)
	back, err := b.Answer(ctx, yes)
	require.NoError(t, err)
	first, second := answerCode(t, asked, lost), answerCode(t, asked, back)
	require.NotEqual(t, first, second)

	_, err = endingTrades(ctx, b, asked, first)
	benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCodeDead)
	for name, a := range map[string]Answer{
		"a no after a yes": {RequestID: asked.RequestID, ExpectedRevision: yes.ExpectedRevision},
		"a yes for another company": {
			RequestID: asked.RequestID, ExpectedRevision: yes.ExpectedRevision, Yes: true, TenantID: beta, Scopes: yes.Scopes,
		},
	} {
		_, err := b.Answer(ctx, a)
		benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramRequestAnswered)
		assert.Equal(t, w.acme, answerRead(ctx, t, b, asked.RequestID).TenantID, name)
	}
	_, err = endingTrades(ctx, b, asked, second)
	require.NoError(t, err, "the first code spent nothing, and what was refused changed nothing")

	_, err = b.Answer(ctx, yes)
	benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramRequestAnswered)
	g := endingRead(ctx, t, b, answerRead(ctx, t, b, asked.RequestID).GrantID)
	assert.Zero(t, g.EndedAtMs)
	assert.Equal(t, w.acme, g.TenantID)

	asked, yes = answerAsks(ctx, t, b, w.program, w.resource, "tasks:read")
	no := Answer{RequestID: asked.RequestID, ExpectedRevision: yes.ExpectedRevision}
	lost, err = b.Answer(ctx, no)
	require.NoError(t, err)
	for range 2 {
		back, err = b.Answer(ctx, no)
		require.NoError(t, err)
		assert.Equal(t, lost, back)
	}
	_, err = b.Answer(ctx, yes)
	benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramRequestAnswered)
	assert.Equal(t, identity.ProgramAnswerNo, answerRead(ctx, t, b, asked.RequestID).Answer)
}
