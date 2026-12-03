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
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	identity := seedNonHumanIdentity(f.repo, f.owner.ID)
	_, err := f.repo.CreateSession(ctx, &SessionRecord{SID: "sid-non-human", UserID: identity.ID, CreatedAtMs: f.svc.nowMs(), SecondFactor: true})
	require.NoError(t, err)
	caller := NonHumanIdentityDelegationHuman{UserID: identity.ID, SignIn: SessionSignIn{SessionID: "sid-non-human", AuthTimeSec: f.svc.nowMs() / 1000}}

	for _, grants := range []bool{true, false} {
		_, err := f.svc.delegatingHuman(ctx, f.repo, caller, grants)
		require.Error(t, err, "a non-human identity's own session stood as the human (grants=%v)", grants)
	}
}

// The human's session is what binds a delegated grant: another account's
// session, even the owner's own identity's, never stands for it.
func TestDelegatingHuman_NeedsTheirOwnLiveRecentSession(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	identity := seedNonHumanIdentity(f.repo, f.owner.ID)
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
	_, err := f.svc.delegatingHuman(ctx, f.repo, NonHumanIdentityDelegationHuman{UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-owner", AuthTimeSec: recent}}, true)
	require.NoError(t, err, "the control: the owner's own live, recent session")

	for name, caller := range map[string]NonHumanIdentityDelegationHuman{
		"the_identitys_session":     {UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-identity", AuthTimeSec: recent}},
		"a_revoked_session":         {UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-revoked", AuthTimeSec: recent}},
		"no_session":                {UserID: f.owner.ID, SignIn: SessionSignIn{AuthTimeSec: recent}},
		"a_stale_sign_in":           {UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-owner", AuthTimeSec: recent - 24*60*60}},
		"no_sign_in_time":           {UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-owner"}},
		"a_sign_in_from_the_future": {UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-owner", AuthTimeSec: recent + 60*60}},
	} {
		_, err := f.svc.delegatingHuman(ctx, f.repo, caller, true)
		require.Error(t, err, name)
	}
}

// The window in which a human's sign-in may grant delegated access is the
// project's non_human_identities.delegation_reauth_max_age_seconds: 300 when
// the project sets none, and what it sets otherwise, so a project may hold
// consent to a shorter or a longer sign-in than the default.
func TestDelegatingHuman_SignInWindowIsTheProjectsSetting(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	base := context.Background()
	_, err := f.repo.CreateSession(base, &SessionRecord{SID: "sid-owner", UserID: f.owner.ID, CreatedAtMs: f.svc.nowMs()})
	require.NoError(t, err)
	now := f.svc.nowMs() / 1000
	withSetting := func(seconds int) context.Context {
		return WithProjectScope(base, hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, NonHumanIdentities: ProjectNonHumanIdentitiesConfig{DelegationReauthMaxAgeSeconds: seconds}}))
	}

	for name, tc := range map[string]struct {
		ctx      context.Context
		ago      int64
		accepted bool
	}{
		"default accepts 299 seconds": {ctx: base, ago: 299, accepted: true},
		"default refuses 301 seconds": {ctx: base, ago: 301},
		"60 refuses 61 seconds":       {ctx: withSetting(60), ago: 61},
		"60 accepts 59 seconds":       {ctx: withSetting(60), ago: 59, accepted: true},
		"900 accepts 899 seconds":     {ctx: withSetting(900), ago: 899, accepted: true},
		"900 refuses 901 seconds":     {ctx: withSetting(900), ago: 901},
	} {
		t.Run(name, func(t *testing.T) {
			human := NonHumanIdentityDelegationHuman{UserID: f.owner.ID, SignIn: SessionSignIn{SessionID: "sid-owner", AuthTimeSec: now - tc.ago}}
			_, err := f.svc.delegatingHuman(tc.ctx, f.repo, human, true)
			if tc.accepted {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrNonHumanIdentityDelegationReauthenticationRequired)
		})
	}
}
