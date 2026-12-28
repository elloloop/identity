package apps

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/samlidp"
)

// samlNoAudit is a writer of events whose audit list takes no line.
type samlNoAudit struct{ identity.Events }

func (samlNoAudit) Audit(context.Context, ...identity.AuditEvent) error { return errSAML }

// samlNoProject knows no project beside the one of the call, and says so with err.
type samlNoProject struct {
	identity.Projects
	err error
}

func (p samlNoProject) With(context.Context, string) (context.Context, error) { return nil, p.err }

// published returns the digests of the certificates that the project's apps are shown now, in their order. The first is
// the one that signs.
func (b *samlBench) published(t *testing.T) []string {
	t.Helper()
	about, pair, err := b.about(b.ctx, "", "")
	require.NoError(t, err)
	assert.Equal(t, pair.CertDER, about.CertsDER[0])
	digests := make([]string, len(about.CertsDER))
	for i, cert := range about.CertsDER {
		digests[i] = samlidp.CertificateFingerprint(cert)
	}
	return digests
}

// rotates gives the project a new key, and returns the digest of its certificate.
func (b *samlBench) rotates(t *testing.T, want KeyChange) string {
	t.Helper()
	changed, err := b.RotateSAMLKey(b.ctx, b.project(), want)
	require.NoError(t, err)
	return changed.CertificateSHA256
}

func TestRotateSAMLKey(t *testing.T) {
	t.Parallel()
	const rotated = "project_saml_key_rotated"

	t.Run("the first key", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.keys.sealed = map[string]string{}
		changed, err := b.RotateSAMLKey(b.ctx, "", KeyChange{})
		require.NoError(t, err)
		assert.Equal(t, KeyChanged{
			CertificateSHA256: changed.CertificateSHA256,
			NotAfterMs:        time.UnixMilli(ownersNow).AddDate(10, 0, 0).UnixMilli(),
		}, changed, "there is no certificate before it")
		assert.Equal(t, []string{changed.CertificateSHA256}, b.published(t))
	})

	t.Run("the one before stays published for a while", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		before := b.published(t)[0]
		for _, overlap := range []struct{ asked, lasts int64 }{
			{0, 14 * ownersDay}, {1, 1000}, {90 * 24 * 60 * 60, 90 * ownersDay},
		} {
			now := b.now()
			changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{OverlapSeconds: overlap.asked})
			require.NoError(t, err)
			assert.Equal(t, now+overlap.lasts, changed.PreviousPublishedUntilMs)
			assert.Equal(t, []string{changed.CertificateSHA256, before}, b.published(t))
			b.clock.Store(changed.PreviousPublishedUntilMs)
			assert.Equal(t, []string{changed.CertificateSHA256}, b.published(t))
			before = changed.CertificateSHA256
		}
	})

	t.Run("a key that got out is dropped at once", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{OverlapSeconds: 60, DropPrevious: true})
		require.NoError(t, err)
		assert.Zero(t, changed.PreviousPublishedUntilMs)
		assert.Equal(t, []string{changed.CertificateSHA256}, b.published(t))
	})

	t.Run("twice within the overlap", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.rotates(t, KeyChange{})
		stands := b.published(t)
		b.clock.Add(14*ownersDay - 1)
		changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{})
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.SAMLKeyOverlaps)
		assert.Empty(t, changed)
		assert.Equal(t, stands, b.published(t))
		assert.Len(t, b.audited(t, rotated), 1, "nothing was changed the second time")

		dropped := b.rotates(t, KeyChange{DropPrevious: true})
		assert.Equal(t, []string{dropped}, b.published(t), "both before it are gone")
	})

	t.Run("a key that cannot be unsealed is replaced", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.keys.loses(newSAMLSecret())
		changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{})
		require.NoError(t, err)
		assert.Zero(t, changed.PreviousPublishedUntilMs, "nobody can read the certificate before")
		assert.Equal(t, []string{changed.CertificateSHA256}, b.published(t))
	})

	t.Run("nothing to seal by", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		stands, secret := b.published(t), b.keys.secret
		b.keys.loses(nil)
		changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{})
		require.Error(t, err)
		assert.Empty(t, changed)
		assert.Empty(t, b.audited(t, rotated))
		b.keys.loses(secret)
		assert.Equal(t, stands, b.published(t))
	})

	t.Run("an overlap that is none", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		stands := b.published(t)
		for _, seconds := range []int64{-1, 90*24*60*60 + 1} {
			for _, drop := range []bool{false, true} {
				_, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{OverlapSeconds: seconds, DropPrevious: drop})
				ownersRefused(t, err, connect.CodeInvalidArgument, refusal.SAMLKeyTimeInvalid)
			}
		}
		assert.Equal(t, stands, b.published(t))
	})

	t.Run("the project that is named, and not the one of the call", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		other := identity.WithProject(b.ctx, identity.Project{ID: "other"})
		changed, err := b.RotateSAMLKey(other, b.project(), KeyChange{DropPrevious: true})
		require.NoError(t, err)
		assert.Equal(t, []string{changed.CertificateSHA256}, b.published(t))
		assert.NotContains(t, b.keys.sealed, "other")

		unknown := identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "no such project")
		b.d.Projects = samlNoProject{err: unknown}
		_, err = b.RotateSAMLKey(b.ctx, "other", KeyChange{})
		ownersRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
		b.d.Projects = samlNoProject{err: errSAML}
		_, err = b.RotateSAMLKey(b.ctx, "other", KeyChange{})
		require.ErrorIs(t, err, errSAML)
		assert.NotContains(t, b.keys.sealed, "other")
	})

	t.Run("the line of the audit list", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.logs.TakeAll()
		changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{OverlapSeconds: 60})
		require.NoError(t, err)
		lines := b.audited(t, rotated)
		require.Len(t, lines, 1)
		assert.Equal(t, b.project(), lines[0].Target)
		assert.Empty(t, lines[0].TenantID)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"certificate_sha256":"`+changed.CertificateSHA256+`","previous_published_until_ms":1800000060000,"dropped_previous":false}`,
			string(lines[0].Details))
		assert.Equal(t, 1, b.logs.FilterMessage("saml_key_changed").Len())
	})

	t.Run("a line that cannot be written is an error, and the key is new", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		before := b.published(t)[0]
		b.d.Events = samlNoAudit{b.d.Events}
		changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{})
		require.ErrorIs(t, err, errSAML)
		assert.Empty(t, changed)
		stands := b.published(t)
		require.Len(t, stands, 2)
		assert.Equal(t, before, stands[1])
	})
}

func TestNextKey(t *testing.T) {
	t.Parallel()
	fresh := samlidp.KeyPair{KeyDER: []byte("new key"), CertDER: []byte("new certificate")}
	before := samlidp.KeyPair{KeyDER: []byte("key"), CertDER: []byte("certificate")}
	alone := SAMLKey{Pair: fresh}
	with := SAMLKey{Pair: fresh, RetiringCertDER: before.CertDER, RetiringUntilMs: ownersNow + 60_000}
	retiring := func(untilMs int64) *SAMLKey {
		return &SAMLKey{Pair: before, RetiringCertDER: []byte("one before that"), RetiringUntilMs: untilMs}
	}
	for name, c := range map[string]struct {
		current *SAMLKey
		drop    bool
		want    SAMLKey
		refused bool
	}{
		"none":                            {nil, false, alone, false},
		"none, and dropped":               {nil, true, alone, false},
		"one":                             {&SAMLKey{Pair: before}, false, with, false},
		"one, dropped":                    {&SAMLKey{Pair: before}, true, alone, false},
		"within the overlap":              {retiring(ownersNow + 1), false, SAMLKey{}, true},
		"within the overlap, and dropped": {retiring(ownersNow + 1), true, alone, false},
		"past the overlap":                {retiring(ownersNow), false, with, false},
		"past the overlap, and dropped":   {retiring(ownersNow), true, alone, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := nextKey(c.current, fresh, KeyChange{OverlapSeconds: 60, DropPrevious: c.drop}, ownersNow)
			if c.refused {
				ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.SAMLKeyOverlaps)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, c.want, got)
			assert.NotEqual(t, before.KeyDER, got.Pair.KeyDER, "the key before is kept nowhere")
		})
	}
}
