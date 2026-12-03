package service

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	nhiTestProject = "acme"
	nhiTestIssuer  = "https://id.example.test"
	nhiOwnerSID    = "owner-session"
	nhiAdminSID    = "admin-session"
)

// countingLimiter admits max attempts per key.
type countingLimiter struct {
	max  int
	seen map[string]int
}

func (l *countingLimiter) Allow(key string, _ time.Time) bool {
	l.seen[key]++
	return l.seen[key] <= l.max
}

type nhiFixture struct {
	svc      *AuthService
	repo     *fakeRepo
	writer   *recordingAuditWriter
	mail     *recordingTransport
	limiter  *countingLimiter
	now      time.Time
	ctx      context.Context
	scope    *ProjectScope
	owner    *User
	admin    *User
	stranger *User
	identity *User
}

func newNHIFixture(t *testing.T) *nhiFixture {
	t.Helper()
	repo := newFakeRepo()
	writer := newRecordingAuditWriter()
	svc := newTestAuthServiceWithAudit(t, repo, writer).WithAccountPurger(&fakePurger{repo: repo})
	f := &nhiFixture{
		svc: svc, repo: repo, writer: writer, mail: &recordingTransport{},
		limiter: &countingLimiter{max: 1000, seen: map[string]int{}},
		now:     time.UnixMilli(1_800_000_000_000),
		scope:   hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: nhiTestProject}),
	}
	svc.mailer = f.mail
	svc.cfg.NonHumanIdentitiesEnabled = true
	svc.cfg.RevocationMode = config.RevocationModeSession
	svc.cfg.JWTIssuer = nhiTestIssuer
	svc.nowFunc = func() time.Time { return f.now }
	repo.nhiNow = func() int64 { return f.now.UnixMilli() }
	svc.WithNonHumanIdentityLimiter(f.limiter)
	f.ctx = WithProjectScope(context.Background(), f.scope)
	f.owner = seedHuman(repo, "owner@example.com")
	f.admin = seedHuman(repo, "admin@example.com")
	f.stranger = seedHuman(repo, "stranger@example.com")
	repo.mu.Lock()
	f.admin.Role = RoleAdmin
	repo.mu.Unlock()
	f.identity = seedNonHumanIdentity(repo, f.owner.ID)
	f.session(t, nhiOwnerSID, f.owner.ID, true)
	f.session(t, nhiAdminSID, f.admin.ID, true)
	return f
}

// identityDB is a graph DB holding the fixture's identity, for the
// ProfileService calls that read an account from it.
func (f *nhiFixture) identityDB() *errorDB {
	db := newErrorDB()
	db.addUserWithPassword(f.identity.ID, "", f.identity.Name, RoleMember, StatusActive, "")
	db.nodes[f.identity.ID].Payload[ufKind] = UserKindNonHuman
	return db
}

func (f *nhiFixture) session(t *testing.T, sid, userID string, secondFactor bool) {
	t.Helper()
	_, err := f.repo.CreateSession(context.Background(), &SessionRecord{SID: sid, UserID: userID, CreatedAtMs: f.now.UnixMilli(), SecondFactor: secondFactor})
	require.NoError(t, err)
}

// human is a caller signed in just now, from sid.
func (f *nhiFixture) human(u *User, sid string) NonHumanIdentityCaller {
	return HumanCaller(u.ID, SessionSignIn{AuthTimeSec: f.now.Unix(), SessionID: sid}, "198.51.100.7", "test")
}

func (f *nhiFixture) operator() NonHumanIdentityCaller {
	return operatorCaller(operatorPrincipal{kind: OperatorKindAdminSecret}, SessionSignIn{}, "198.51.100.9", "test")
}

// nhiKey is a key an identity's runtime holds.
type nhiKey struct {
	signer crypto.Signer
	der    []byte
	alg    string
	stored string
	id     string
}

func newNHIKey(t *testing.T, ed bool) *nhiKey {
	t.Helper()
	var signer crypto.Signer
	k := &nhiKey{alg: jwt.NonHumanIdentityAlgES256, stored: NonHumanIdentityKeyES256}
	if ed {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		signer, k.alg, k.stored = priv, jwt.NonHumanIdentityAlgEdDSA, NonHumanIdentityKeyEdDSA
	} else {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		signer = priv
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)
	k.signer, k.der = signer, der
	return k
}

// enroll adds k to the fixture's identity as its owner would.
func (f *nhiFixture) enroll(t *testing.T, k *nhiKey) {
	t.Helper()
	key, err := f.svc.AddNonHumanIdentityKey(f.ctx, f.human(f.owner, nhiOwnerSID), NonHumanIdentityKeyRequest{
		IdentityID: f.identity.ID, Name: "runtime", Algorithm: k.stored, PublicKey: k.der,
	})
	require.NoError(t, err)
	k.id = key.ID
}

// assertion signs an assertion of type typ by k for the fixture's identity,
// issued now, which edit may change.
func (f *nhiFixture) assertion(t *testing.T, k *nhiKey, typ string, edit func(*jwt.NonHumanIdentityAssertion)) string {
	t.Helper()
	jti, err := jwt.NewNonHumanIdentityJTI()
	require.NoError(t, err)
	a := &jwt.NonHumanIdentityAssertion{
		Type: typ, KeyID: k.id, Issuer: f.identity.ID, Subject: f.identity.ID,
		Audience: jwt.NonHumanIdentityAudience(nhiTestIssuer, nhiTestProject),
		IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Minute).Unix(), JWTID: jti,
	}
	if edit != nil {
		edit(a)
	}
	compact, err := jwt.SignNonHumanIdentityAssertion(a, k.signer)
	require.NoError(t, err)
	return compact
}

func (f *nhiFixture) signIn(t *testing.T, k *nhiKey) *NonHumanIdentityToken {
	t.Helper()
	token, err := f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil), "203.0.113.5", "runtime/1")
	require.NoError(t, err)
	return token
}

func (f *nhiFixture) refusals(reason string) int {
	return f.writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentitySignInRefused), "reason", reason)
}

// ── G1: keys only, ES256 and EdDSA, the public half alone ───────────────

func TestNonHumanIdentityKey_OnlyES256AndEdDSAPublicKeys(t *testing.T) {
	f := newNHIFixture(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	ec := newNHIKey(t, false)
	ed := newNHIKey(t, true)
	for name, req := range map[string]NonHumanIdentityKeyRequest{
		"rsa key as es256":    {Name: "k", Algorithm: NonHumanIdentityKeyES256, PublicKey: rsaDER},
		"unknown algorithm":   {Name: "k", Algorithm: "rs256", PublicKey: ec.der},
		"eddsa key as es256":  {Name: "k", Algorithm: NonHumanIdentityKeyES256, PublicKey: ed.der},
		"private key bytes":   {Name: "k", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: ed.signer.(ed25519.PrivateKey)},
		"blank name":          {Name: "  ", Algorithm: NonHumanIdentityKeyES256, PublicKey: ec.der},
		"expiry past the cap": {Name: "k", Algorithm: NonHumanIdentityKeyES256, PublicKey: ec.der, ExpiresAt: f.now.Add(400 * 24 * time.Hour)},
		"expiry within hour":  {Name: "k", Algorithm: NonHumanIdentityKeyES256, PublicKey: ec.der, ExpiresAt: f.now.Add(time.Minute)},
	} {
		req.IdentityID = f.identity.ID
		_, err := f.svc.AddNonHumanIdentityKey(f.ctx, f.human(f.owner, nhiOwnerSID), req)
		assert.ErrorIs(t, err, ErrInvalidArgument, name)
	}
	f.enroll(t, ec)
	keys, err := f.svc.ListNonHumanIdentityKeys(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, ec.der, keys[0].PublicKey, "only the public half is stored")
	assert.Equal(t, f.now.Add(90*24*time.Hour).UnixMilli(), keys[0].ExpiresAtMs, "unset expiry is the project's longest")
}

// ── G2: enrollment is a human's one approval ────────────────────────────

func TestNonHumanIdentityKey_EnrollmentNeedsARecentSecondFactorSession(t *testing.T) {
	f := newNHIFixture(t)
	f.session(t, "no-second-factor", f.owner.ID, false)
	add := func(c NonHumanIdentityCaller) error {
		_, err := f.svc.AddNonHumanIdentityKey(f.ctx, c, NonHumanIdentityKeyRequest{
			IdentityID: f.identity.ID, Name: "k", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: newNHIKey(t, true).der,
		})
		return err
	}
	stale := f.human(f.owner, nhiOwnerSID)
	stale.SignIn.AuthTimeSec = f.now.Add(-301 * time.Second).Unix()
	assert.ErrorIs(t, add(stale), ErrNonHumanIdentityReauthenticationRequired, "a sign-in older than the window")
	assert.ErrorIs(t, add(f.human(f.owner, "")), ErrNonHumanIdentityReauthenticationRequired, "no session")
	assert.ErrorIs(t, add(f.human(f.owner, "unknown-session")), ErrNonHumanIdentityReauthenticationRequired, "a session the store does not hold")
	assert.ErrorIs(t, add(f.human(f.owner, nhiAdminSID)), ErrNonHumanIdentityReauthenticationRequired, "another account's session")
	assert.ErrorIs(t, add(f.human(f.owner, "no-second-factor")), ErrNonHumanIdentitySecondFactorRequired)
	require.NoError(t, f.repo.RevokeSession(context.Background(), nhiOwnerSID, f.now.UnixMilli()))
	assert.ErrorIs(t, add(f.human(f.owner, nhiOwnerSID)), ErrNonHumanIdentityReauthenticationRequired, "a revoked session")
	assert.Equal(t, 6, f.writer.countByEventType(string(audit.EventNonHumanIdentityKeyAdded)), "every refusal is audited")
}

func TestNonHumanIdentityKey_AuthorityAndOwnerNotice(t *testing.T) {
	f := newNHIFixture(t)
	req := func() NonHumanIdentityKeyRequest {
		return NonHumanIdentityKeyRequest{IdentityID: f.identity.ID, Name: "k", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: newNHIKey(t, true).der}
	}
	f.session(t, "stranger-session", f.stranger.ID, true)
	_, err := f.svc.AddNonHumanIdentityKey(f.ctx, f.human(f.stranger, "stranger-session"), req())
	assert.ErrorIs(t, err, ErrPermissionDenied)

	_, err = f.svc.AddNonHumanIdentityKey(f.ctx, f.human(f.owner, nhiOwnerSID), req())
	require.NoError(t, err)
	assert.Empty(t, f.mail.Sent(), "the owner is not told of their own key")

	key, err := f.svc.AddNonHumanIdentityKey(f.ctx, f.human(f.admin, nhiAdminSID), req())
	require.NoError(t, err)
	assert.Equal(t, f.admin.ID, key.CreatedBy)
	sent := f.mail.Sent()
	require.Len(t, sent, 1, "the owner is told of an admin's key")
	assert.Equal(t, f.owner.Email, sent[0].To)
	assert.Contains(t, sent[0].Text, key.Fingerprint())

	_, err = f.svc.AddNonHumanIdentityKey(f.ctx, f.operator(), req())
	assert.ErrorIs(t, err, ErrNonHumanIdentityKeyLimit, "two keys work already")
}

func TestNonHumanIdentityKey_OperatorEnrollsWithoutASession(t *testing.T) {
	f := newNHIFixture(t)
	key, err := f.svc.AddNonHumanIdentityKey(f.ctx, f.operator(), NonHumanIdentityKeyRequest{
		IdentityID: f.identity.ID, Name: "k", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: newNHIKey(t, true).der,
	})
	require.NoError(t, err)
	assert.Equal(t, OperatorActorID, key.CreatedBy)

	staff := operatorCaller(operatorPrincipal{kind: OperatorKindPlatformAdmin, actor: "staff-1", staff: &User{ID: "staff-1"}},
		SessionSignIn{AuthTimeSec: f.now.Add(-10 * time.Minute).Unix()}, "", "")
	_, err = f.svc.AddNonHumanIdentityKey(f.ctx, staff, NonHumanIdentityKeyRequest{
		IdentityID: f.identity.ID, Name: "k", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: newNHIKey(t, true).der,
	})
	assert.ErrorIs(t, err, ErrNonHumanIdentityReauthenticationRequired, "a platform admin is held to the project's window")
}

func TestNonHumanIdentityKey_StrangerAndIdentityAreRefusedAlike(t *testing.T) {
	f := newNHIFixture(t)
	other := seedNonHumanIdentity(f.repo, f.stranger.ID)
	for name, c := range map[string]NonHumanIdentityCaller{
		"stranger":                  f.human(f.stranger, ""),
		"another non-human account": HumanCaller(other.ID, SessionSignIn{}, "", ""),
		"the identity itself":       HumanCaller(f.identity.ID, SessionSignIn{}, "", ""),
	} {
		for _, target := range []string{f.identity.ID, f.owner.ID, "no-such-account"} {
			_, err := f.svc.ListNonHumanIdentityKeys(f.ctx, c, target)
			require.Error(t, err, name)
			assert.Equal(t, errNonHumanIdentityRefused.Error(), err.Error(), "%s on %s", name, target)
		}
	}
}

// ── G3, G4, G10, G11: sign-in, renewal, no refresh token ─────────────────

func TestNonHumanIdentitySignIn_IssuesAKindedTokenAndASession(t *testing.T) {
	f := newNHIFixture(t)
	k := newNHIKey(t, false)
	f.enroll(t, k)
	token := f.signIn(t, k)

	claims, err := jwt.VerifyAccessToken(token.AccessToken, f.svc.signer, "", "", false)
	require.NoError(t, err)
	assert.Equal(t, f.identity.ID, claims.Sub)
	assert.Equal(t, UserKindNonHuman, claims.Kind)
	assert.Equal(t, token.Session.SID, claims.SID)
	assert.Equal(t, int32((5 * time.Minute).Seconds()), token.ExpiresIn, "the project's access_token_seconds")
	assert.Equal(t, int64(5*60), claims.ExpiresAt-claims.IssuedAt)
	record, err := f.repo.GetSessionBySid(context.Background(), token.Session.SID)
	require.NoError(t, err)
	require.NotNil(t, record, "access tokens are checked against a session record")
	assert.Equal(t, f.identity.ID, record.UserID)
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentitySignedIn), f.identity.ID, f.identity.ID))
}

func TestNonHumanIdentitySignIn_RefusesEveryForgery(t *testing.T) {
	f := newNHIFixture(t)
	k := newNHIKey(t, false)
	f.enroll(t, k)
	other := seedNonHumanIdentity(f.repo, f.owner.ID)
	otherKey := newNHIKey(t, true)
	_, err := f.svc.AddNonHumanIdentityKey(f.ctx, f.human(f.owner, nhiOwnerSID), NonHumanIdentityKeyRequest{IdentityID: other.ID, Name: "o", Algorithm: otherKey.stored, PublicKey: otherKey.der})
	require.NoError(t, err)

	signIn := func(compact string) error {
		_, err := f.svc.SignInNonHumanIdentity(f.ctx, compact, "203.0.113.5", "")
		return err
	}
	replayed := f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil)
	require.NoError(t, signIn(replayed))
	for name, compact := range map[string]string{
		"replayed": replayed,
		"empty":    "",
		"rotation type": f.assertion(t, k, jwt.NonHumanIdentityRotationType, func(a *jwt.NonHumanIdentityAssertion) {
			a.NewKey = &jwt.NonHumanIdentityNewKey{Name: "n", Algorithm: k.alg, PublicKey: newNHIKey(t, false).der}
		}),
		"other audience":      f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.Audience = nhiTestIssuer + "/projects/other" }),
		"expired":             f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.IssuedAt -= 120; a.ExpiresAt -= 120 }),
		"from the future":     f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.IssuedAt += 30; a.ExpiresAt += 30 }),
		"another's kid":       f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.KeyID = otherKey.id }),
		"as another identity": f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.Issuer, a.Subject = other.ID, other.ID }),
		"signed by an unknown key": func() string {
			unknown := newNHIKey(t, false)
			unknown.id = k.id
			return f.assertion(t, unknown, jwt.NonHumanIdentityAssertionType, nil)
		}(),
		"with a sid": f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.SessionID = "s" }),
	} {
		assert.ErrorIs(t, signIn(compact), ErrNonHumanIdentityAssertionRefused, name)
	}
	assert.Equal(t, 1, f.refusals(string(NonHumanIdentityRefusedReplayed)))
	assert.Equal(t, 2, f.refusals(string(NonHumanIdentityRefusedOutsideWindow)), "the expired one, and the one further ahead than the lead")
}

func TestNonHumanIdentitySignIn_InactiveIdentityAndRevokedKey(t *testing.T) {
	f := newNHIFixture(t)
	k := newNHIKey(t, false)
	f.enroll(t, k)
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, "test"))
	_, err := f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil), "", "")
	assert.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused)
	assert.Equal(t, 1, f.refusals(string(NonHumanIdentityRefusedIdentityInactive)))

	require.NoError(t, f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID))
	token := f.signIn(t, k)
	_, err = f.svc.RevokeNonHumanIdentityKey(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, k.id, NonHumanIdentityKeyCompromised)
	require.NoError(t, err)
	assert.True(t, sessionRevoked(t, f.repo, token.Session.SID), "revoking a key ends the sessions it opened")
	_, err = f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil), "", "")
	assert.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused)
	assert.Equal(t, 1, f.refusals(string(NonHumanIdentityRefusedKeyStopped)))
}

func TestNonHumanIdentityRenewal_NeedsANewSignatureWithinTheSessionsLimits(t *testing.T) {
	f := newNHIFixture(t)
	f.svc.cfg.RefreshExpirySeconds = 3600
	k := newNHIKey(t, true)
	f.enroll(t, k)
	token := f.signIn(t, k)
	assert.Equal(t, f.now.Add(time.Hour).UnixMilli(), token.Session.IdleExpiresAtMs, "the refresh-token lifetime stands in for an idle timeout")

	renew := func() (*NonHumanIdentityToken, error) {
		return f.svc.RenewNonHumanIdentitySession(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.SessionID = token.Session.SID }), "", "")
	}
	f.now = f.now.Add(54 * time.Minute)
	renewed, err := renew()
	require.NoError(t, err)
	assert.Equal(t, token.Session.SID, renewed.Session.SID)
	assert.Equal(t, f.now.Add(time.Hour).UnixMilli(), renewed.Session.IdleExpiresAtMs)

	_, err = f.svc.RenewNonHumanIdentitySession(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil), "", "")
	assert.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused, "a renewal names its session")

	f.now = f.now.Add(66 * time.Minute)
	_, err = renew()
	assert.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused, "past the idle timeout")
	assert.Equal(t, 1, f.refusals(string(refusal.SessionEnded)))
}

// ── G5: rotation ─────────────────────────────────────────────────────────

func TestNonHumanIdentityRotation_OncePerDayWithOverlapAndNotice(t *testing.T) {
	f := newNHIFixture(t)
	current := newNHIKey(t, false)
	f.enroll(t, current)
	f.mail.Reset()
	rotate := func(signer *nhiKey, next *nhiKey) (*NonHumanIdentityKeyRotated, error) {
		return f.svc.RotateNonHumanIdentityKey(f.ctx, f.assertion(t, signer, jwt.NonHumanIdentityRotationType, func(a *jwt.NonHumanIdentityAssertion) {
			a.NewKey = &jwt.NonHumanIdentityNewKey{Name: "next", Algorithm: next.alg, PublicKey: next.der}
		}), "", "")
	}
	next := newNHIKey(t, true)
	rotated, err := rotate(current, next)
	require.NoError(t, err)
	assert.Equal(t, f.identity.ID, rotated.Next.CreatedBy)
	assert.Equal(t, f.now.Add(24*time.Hour).UnixMilli(), rotated.Previous.ExpiresAtMs, "the signing key works for the overlap")
	require.Len(t, f.mail.Sent(), 1, "the owner is told of every rotation")
	next.id = rotated.Next.ID

	_, err = rotate(next, newNHIKey(t, true))
	assert.ErrorIs(t, err, ErrNonHumanIdentityRotatedRecently)

	f.now = f.now.Add(25 * time.Hour)
	third := newNHIKey(t, false)
	rotated, err = rotate(next, third)
	require.NoError(t, err)
	third.id = rotated.Next.ID
	f.now = f.now.Add(25 * time.Hour)
	extra := newNHIKey(t, true)
	_, err = f.svc.AddNonHumanIdentityKey(f.ctx, f.operator(), NonHumanIdentityKeyRequest{IdentityID: f.identity.ID, Name: "extra", Algorithm: extra.stored, PublicKey: extra.der})
	require.NoError(t, err)
	_, err = rotate(third, newNHIKey(t, false))
	assert.ErrorIs(t, err, ErrNonHumanIdentityKeyLimit, "third and extra work: a rotation never makes a third")
}

func TestNonHumanIdentityRotation_OffWhenTheProjectSaysSo(t *testing.T) {
	f := newNHIFixture(t)
	off := false
	f.scope.NonHumanIdentities.SelfRotation = &off
	k := newNHIKey(t, false)
	f.enroll(t, k)
	_, err := f.svc.RotateNonHumanIdentityKey(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityRotationType, func(a *jwt.NonHumanIdentityAssertion) {
		a.NewKey = &jwt.NonHumanIdentityNewKey{Name: "next", Algorithm: jwt.NonHumanIdentityAlgEdDSA, PublicKey: newNHIKey(t, true).der}
	}), "", "")
	assert.ErrorIs(t, err, ErrNonHumanIdentitySelfRotationOff)
}

// ── G6: no escalation ────────────────────────────────────────────────────

func TestNonHumanIdentity_NoEscalation(t *testing.T) {
	f := newNHIFixture(t)
	self := HumanCaller(f.identity.ID, SessionSignIn{}, "", "")
	_, err := f.svc.CreateNonHumanIdentity(f.ctx, self, "child", "", "", "")
	assert.ErrorIs(t, err, ErrPermissionDenied, "an identity creates none")
	_, err = f.svc.CreateNonHumanIdentity(f.ctx, f.human(f.admin, nhiAdminSID), "owned", "", f.identity.ID, "")
	assert.ErrorIs(t, err, ErrInvalidArgument, "an identity owns none")
	_, err = f.svc.TransferNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), seedNonHumanIdentity(f.repo, f.owner.ID).ID, f.identity.ID)
	assert.ErrorIs(t, err, ErrInvalidArgument, "an identity accepts no transfer")

	_, err = f.svc.SetNonHumanIdentityRole(f.ctx, f.human(f.admin, nhiAdminSID), f.identity.ID, RoleAdmin)
	assert.ErrorIs(t, err, ErrPermissionDenied, "admin roles are off by default")
	f.scope.NonHumanIdentities.AllowAdminRoles = true
	_, err = f.svc.SetNonHumanIdentityRole(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, RoleAdmin)
	assert.ErrorIs(t, err, ErrPermissionDenied, "a member owner gives no role above their own")
	updated, err := f.svc.SetNonHumanIdentityRole(f.ctx, f.human(f.admin, nhiAdminSID), f.identity.ID, RoleAdmin)
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, updated.Role)
}

// ── G7, G8: orphans and dormancy, under the project's policy ────────────

func TestNonHumanIdentitySweep_SuspendsUnderTheProjectsPolicy(t *testing.T) {
	f := newNHIFixture(t)
	grace := 0
	f.scope.NonHumanIdentities.OrphanGraceDays = &grace
	dormant := seedNonHumanIdentity(f.repo, f.admin.ID)
	f.repo.mu.Lock()
	f.repo.nhiInit()
	f.repo.nhiState(f.identity.ID).UnownedSinceMs = f.now.UnixMilli()
	f.repo.users[dormant.ID].CreatedAt = f.now.Add(-91 * 24 * time.Hour)
	f.repo.mu.Unlock()

	swept, err := f.svc.SweepNonHumanIdentities(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{f.identity.ID}, swept.Orphaned)
	assert.Equal(t, []string{dormant.ID}, swept.Dormant)
	assert.Equal(t, 1, f.writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentitiesSuspended), "scope", nonHumanIdentitySuspendedOrphaned))
	assert.Equal(t, 1, f.writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentitiesSuspended), "scope", nonHumanIdentitySuspendedDormant))
}

// ── G9: kill switches ────────────────────────────────────────────────────

func TestNonHumanIdentitySuspend_ProjectAndOwnerScopes(t *testing.T) {
	f := newNHIFixture(t)
	k := newNHIKey(t, false)
	f.enroll(t, k)
	token := f.signIn(t, k)
	adminsIdentity := seedNonHumanIdentity(f.repo, f.admin.ID)

	_, err := SuspendNonHumanIdentitiesIn(f.ctx, f.svc, nil, f.human(f.owner, nhiOwnerSID), NonHumanIdentitySuspension{Project: true})
	assert.ErrorIs(t, err, ErrPermissionDenied, "the project's switch is an admin's")
	_, err = SuspendNonHumanIdentitiesIn(f.ctx, f.svc, nil, f.human(f.stranger, ""), NonHumanIdentitySuspension{OwnerUserID: f.owner.ID})
	assert.ErrorIs(t, err, ErrPermissionDenied)
	_, err = SuspendNonHumanIdentitiesIn(f.ctx, f.svc, nil, f.human(f.owner, nhiOwnerSID), NonHumanIdentitySuspension{Project: true, OwnerUserID: f.owner.ID})
	assert.ErrorIs(t, err, ErrInvalidArgument, "one scope")

	ids, err := SuspendNonHumanIdentitiesIn(f.ctx, f.svc, nil, f.human(f.owner, nhiOwnerSID), NonHumanIdentitySuspension{OwnerUserID: f.owner.ID, Reason: "drill"})
	require.NoError(t, err)
	assert.Equal(t, []string{f.identity.ID}, ids)
	assert.True(t, sessionRevoked(t, f.repo, token.Session.SID))

	ids, err = SuspendNonHumanIdentitiesIn(f.ctx, f.svc, nil, f.operator(), NonHumanIdentitySuspension{Project: true})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{f.identity.ID, adminsIdentity.ID}, ids,
		"the operator's switch also raises what the owner's suspended, which it changes the authority of")
	f.repo.mu.Lock()
	defer f.repo.mu.Unlock()
	assert.Equal(t, NonHumanIdentityAuthorityOperator, f.repo.nhiState(f.identity.ID).SuspendedBy)
	assert.Equal(t, NonHumanIdentityAuthorityOperator, f.repo.nhiState(adminsIdentity.ID).SuspendedBy)
}

// ── D9: the owner answers for the identity, and does not run it ─────────

func TestNonHumanIdentity_OwnersStandingDoesNotReachItsSessions(t *testing.T) {
	f := newNHIFixture(t)
	k := newNHIKey(t, false)
	f.enroll(t, k)
	token := f.signIn(t, k)
	require.NoError(t, RevokeUserAccess(f.ctx, f.repo, f.owner.ID, f.now.UnixMilli()))
	f.repo.mu.Lock()
	f.repo.users[f.owner.ID].Status = StatusDeactivated
	f.repo.users[f.owner.ID].EmailVerified = false
	f.repo.mu.Unlock()
	f.svc.cfg.AuthRequireVerifiedEmail = true

	assert.False(t, sessionRevoked(t, f.repo, token.Session.SID), "the owner's deprovisioning leaves the identity's session")
	f.signIn(t, k)
}

// ── G12: allowed networks ────────────────────────────────────────────────

func TestNonHumanIdentityNetworks_ConfineSignIn(t *testing.T) {
	f := newNHIFixture(t)
	k := newNHIKey(t, false)
	f.enroll(t, k)
	for _, bad := range [][]string{{"10.0.0.1/8"}, {"not-a-cidr"}, {"10.0.0.0/8", "10.0.0.0/8"}, make([]string, 33)} {
		_, err := f.svc.SetNonHumanIdentityAllowedNetworks(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, bad)
		assert.ErrorIs(t, err, ErrInvalidArgument, "%v", bad)
	}
	updated, err := f.svc.SetNonHumanIdentityAllowedNetworks(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, []string{"203.0.113.0/24", "2001:db8::/32"})
	require.NoError(t, err)
	assert.Equal(t, []string{"203.0.113.0/24", "2001:db8::/32"}, updated.NonHumanIdentityState.AllowedNetworks)

	f.signIn(t, k)
	for _, ip := range []string{"198.51.100.1", "", "::ffff:198.51.100.1"} {
		_, err = f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil), ip, "")
		assert.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused, ip)
	}
	_, err = f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil), "::ffff:203.0.113.9", "")
	assert.NoError(t, err, "an IPv4-mapped address is the IPv4 address")
	assert.Equal(t, 3, f.refusals(string(refusal.NetworkNotAllowed)))
}

// ── G13: caps per owner, and the per-identity rate limit ─────────────────

func TestNonHumanIdentity_CreationCapAndWhoMayCreate(t *testing.T) {
	f := newNHIFixture(t)
	f.scope.NonHumanIdentities.MaxPerOwner = 1
	_, err := f.svc.CreateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), "second", "", "", "")
	assert.ErrorIs(t, err, ErrNonHumanIdentityLimitReached, "the owner holds one already")

	f.scope.NonHumanIdentities.MaxPerOwner = 5
	f.scope.NonHumanIdentities.WhoMayCreate = NonHumanIdentityCreatorsAdmins
	_, err = f.svc.CreateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), "second", "", "", "")
	assert.ErrorIs(t, err, ErrPermissionDenied, "only admins create")
	created, err := f.svc.CreateNonHumanIdentity(f.ctx, f.operator(), "by the operator", "", f.owner.ID, "")
	require.NoError(t, err)
	assert.Equal(t, f.owner.ID, created.OwnerUserID)
	_, err = f.svc.CreateNonHumanIdentity(f.ctx, f.operator(), "nobody's", "", "", "")
	assert.ErrorIs(t, err, ErrInvalidArgument, "the operator names an owner")
}

func TestNonHumanIdentitySignIn_RateLimitedPerIdentityOnceSigned(t *testing.T) {
	f := newNHIFixture(t)
	f.limiter.max = 1
	k := newNHIKey(t, false)
	f.enroll(t, k)
	garbage := newNHIKey(t, false)
	garbage.id = k.id
	for range 3 {
		_, err := f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, garbage, jwt.NonHumanIdentityAssertionType, nil), "", "")
		assert.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused, "a bad signature spends nothing of the identity's budget")
	}
	f.signIn(t, k)
	_, err := f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil), "", "")
	assert.ErrorIs(t, err, ErrNonHumanIdentityRateLimited)
	assert.Equal(t, 1, f.refusals(string(refusal.RateLimited)))

	f.svc.WithNonHumanIdentityLimiter(nil)
	_, err = f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil), "", "")
	assert.ErrorIs(t, err, ErrNonHumanIdentityRateLimited, "no limiter refuses")
}

// ── D7: the identity's own sessions, and the human calls it is refused ──

func TestNonHumanIdentity_ManagesItsOwnSessions(t *testing.T) {
	f := newNHIFixture(t)
	profile := NewProfileService(f.repo, f.identityDB(), "", f.svc.audit, zap.NewNop())
	k := newNHIKey(t, false)
	f.enroll(t, k)
	first, second := f.signIn(t, k), f.signIn(t, k)
	sessions, err := profile.ListMySessions(f.ctx, f.identity.ID)
	require.NoError(t, err)
	assert.Len(t, sessions, 2)

	require.NoError(t, profile.LogoutNonHumanIdentity(f.ctx, f.identity.ID, first.Session.SID))
	assert.True(t, sessionRevoked(t, f.repo, first.Session.SID))
	n, err := profile.RevokeAllSessions(f.ctx, f.identity.ID, SessionSignIn{}, "")
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.True(t, sessionRevoked(t, f.repo, second.Session.SID))
}

func TestNonHumanIdentity_RefusedOnAHumansOwnCalls(t *testing.T) {
	f := newNHIFixture(t)
	self := f.identity.ID
	signIn := SessionSignIn{AuthTimeSec: f.now.Unix(), SessionID: "s"}
	_, _, err := f.svc.BeginPasskeyRegistration(f.ctx, self, signIn, "device", false)
	assert.ErrorIs(t, err, ErrNonHumanIdentityCredential, "passkey")
	assert.ErrorIs(t, f.svc.RequestPhoneVerification(f.ctx, self, signIn, "+15555550100"), ErrNonHumanIdentityCredential, "phone")
	assert.ErrorIs(t, f.svc.RequestEmailChange(f.ctx, self, signIn, "nhi@example.com", ""), ErrNonHumanIdentityCredential, "email change")
	_, err = f.svc.SetAccountMarket(f.ctx, self, "US")
	assert.ErrorIs(t, err, ErrNonHumanIdentityCredential, "market")
	profile := NewProfileService(f.repo, f.identityDB(), "", f.svc.audit, zap.NewNop())
	assert.ErrorIs(t, profile.ChangePassword(f.ctx, self, signIn, "anything", "a-new-password-1"), ErrNonHumanIdentityCredential, "password")
	_, err = profile.DeleteMyAccount(f.ctx, self, signIn, "")
	assert.ErrorIs(t, err, ErrNonHumanIdentityCredential, "self-deletion")
	_, err = profile.UpdateProfile(f.ctx, self, "renamed", "")
	assert.ErrorIs(t, err, ErrNonHumanIdentityCredential, "profile")
}

// ── Kind on every token (G10) ────────────────────────────────────────────

func TestAccessTokenClaims_CarryKind(t *testing.T) {
	f := newNHIFixture(t)
	assert.Equal(t, UserKindHuman, f.svc.accessTokenClaims(f.ctx, f.owner, 0).Kind)
	assert.Equal(t, UserKindNonHuman, f.svc.accessTokenClaims(f.ctx, f.identity, 0).Kind)
}

// ── Settings (D10) ───────────────────────────────────────────────────────

func TestProjectNonHumanIdentitiesConfig_ValidatesFailClosed(t *testing.T) {
	zero, seven, sixtyNine := 0, 7, 6
	_ = sixtyNine
	for _, ok := range []ProjectNonHumanIdentitiesConfig{
		{},
		{WhoMayCreate: NonHumanIdentityCreatorsAdmins, MaxPerOwner: 500, KeyMaxLifetimeDays: 365, RotationOverlapHours: 168, EnrollmentReauthMaxAgeSeconds: 60, DelegationReauthMaxAgeSeconds: 900, AccessTokenSeconds: 900, DormantSuspendDays: &zero, OrphanGraceDays: &zero},
		{DormantSuspendDays: &seven},
	} {
		assert.NoError(t, ok.validate(), "%+v", ok)
	}
	six, ninetyOne, negative := 6, 91, -1
	for name, bad := range map[string]ProjectNonHumanIdentitiesConfig{
		"who_may_create":           {WhoMayCreate: "everyone"},
		"max_per_owner":            {MaxPerOwner: 501},
		"key_max_lifetime_days":    {KeyMaxLifetimeDays: 366},
		"rotation_overlap_hours":   {RotationOverlapHours: 169},
		"enrollment_reauth low":    {EnrollmentReauthMaxAgeSeconds: 59},
		"delegation_reauth low":    {DelegationReauthMaxAgeSeconds: 59},
		"delegation_reauth high":   {DelegationReauthMaxAgeSeconds: 901},
		"access_token_seconds":     {AccessTokenSeconds: 901},
		"dormant below seven":      {DormantSuspendDays: &six},
		"orphan grace above":       {OrphanGraceDays: &ninetyOne},
		"orphan grace negative":    {OrphanGraceDays: &negative},
		"max_per_owner negative":   {MaxPerOwner: -1},
		"access_token_seconds low": {AccessTokenSeconds: 59},
	} {
		err := bad.validate()
		assert.ErrorIs(t, err, ErrInvalidArgument, name)
		assert.True(t, strings.Contains(err.Error(), "non_human_identities."), name)
	}
	policy := ProjectNonHumanIdentitiesConfig{}.sweepPolicy()
	assert.Equal(t, 90*24*time.Hour, policy.Dormant)
	assert.Equal(t, 7*24*time.Hour, policy.OrphanGrace)
	assert.Equal(t, time.Duration(0), ProjectNonHumanIdentitiesConfig{DormantSuspendDays: &zero}.sweepPolicy().Dormant, "0 turns dormancy off")
}
