package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// Delegated access (ADR-0016, kept by ADR-0025 §12) is a human lending
// authority to a non-human identity under the human's own session. Once a
// non-human identity holds sessions of its own, its session must never stand
// in for the human's: it cannot consent, decide or manage delegated grants,
// so it can never mint a delegated token in its own name or another's.
func TestNonHumanIdentitySession_CannotActAsTheDelegatingHuman(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	identity := seedAgent(f.repo, f.owner.ID)
	_, err := f.repo.CreateSession(ctx, &SessionRecord{SID: "sid-non-human", UserID: identity.ID, CreatedAtMs: f.svc.nowMs(), SecondFactor: true})
	require.NoError(t, err)
	caller := AgentOAuthHuman{UserID: identity.ID, SignIn: SessionSignIn{SessionID: "sid-non-human", AuthTimeSec: f.svc.nowMs() / 1000}}

	for _, grants := range []bool{true, false} {
		_, err := f.svc.delegatingPerson(ctx, f.repo, caller, grants)
		require.Error(t, err, "a non-human identity's own session stood as the human (grants=%v)", grants)
	}
}

// The human's session is what binds a delegated grant: another account's
// session, even the owner's own identity's, never stands for it.
func TestDelegatingHuman_NeedsTheirOwnLiveRecentSession(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	identity := seedAgent(f.repo, f.owner.ID)
	now := f.svc.nowMs()
	for _, s := range []*SessionRecord{
		{SID: "sid-owner", UserID: f.owner.ID, CreatedAtMs: now},
		{SID: "sid-identity", UserID: identity.ID, CreatedAtMs: now},
		{SID: "sid-revoked", UserID: f.owner.ID, CreatedAtMs: now, RevokedAtMs: now},
	} {
		_, err := f.repo.CreateSession(ctx, s)
		require.NoError(t, err)
	}
	recent := now / 1000
	_, err := f.svc.delegatingPerson(ctx, f.repo, AgentOAuthHuman{UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-owner", AuthTimeSec: recent}}, true)
	require.NoError(t, err, "the control: the owner's own live, recent session")

	for name, caller := range map[string]AgentOAuthHuman{
		"the_identitys_session":     {UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-identity", AuthTimeSec: recent}},
		"a_revoked_session":         {UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-revoked", AuthTimeSec: recent}},
		"no_session":                {UserID: f.owner.ID, SignIn: SessionSignIn{AuthTimeSec: recent}},
		"a_stale_sign_in":           {UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-owner", AuthTimeSec: recent - 24*60*60}},
		"no_sign_in_time":           {UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-owner"}},
		"a_sign_in_from_the_future": {UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-owner", AuthTimeSec: recent + 60*60}},
	} {
		_, err := f.svc.delegatingPerson(ctx, f.repo, caller, true)
		require.Error(t, err, name)
	}
}
