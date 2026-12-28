package apps

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/crewjam/saml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps/samlapp"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/samlidp"
)

func TestTheSigningKeyIsChanged(t *testing.T) {
	t.Parallel()

	// shows returns the certificates in the document that apps read, as they are named by whoever made them.
	shows := func(t *testing.T, b *samlBench) []string {
		t.Helper()
		var digests []string
		for _, cert := range samlPublished(t, b.library(t).IDPMetadata) {
			digests = append(digests, samlidp.CertificateFingerprint(cert))
		}
		return digests
	}
	// signs wants what the project signs to be signed with the certificate that has this digest, and with no other.
	signs := func(t *testing.T, b *samlBench, digest string) {
		t.Helper()
		post, err := b.samlRefusal(b.ctx, identity.App{}, samlACS, "_one", samlPage, samlapp.StatusNoPassive)
		require.NoError(t, err)
		for _, cert := range samlPublished(t, b.library(t).IDPMetadata) {
			if samlidp.CertificateFingerprint(cert) == digest {
				assert.Equal(t, "_one", samlReads[saml.Response](t, post.Value, cert).InResponseTo)
				return
			}
		}
		assert.Fail(t, "the document does not have the certificate that signs")
	}
	// unavailable wants nothing to be published or signed.
	unavailable := func(t *testing.T, b *samlBench) {
		t.Helper()
		document, err := b.SAMLMetadata(b.ctx, "")
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		assert.Empty(t, document)
		post, err := b.samlRefusal(b.ctx, identity.App{}, samlACS, "_one", samlPage, samlapp.StatusNoPassive)
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		assert.Nil(t, post)
	}

	t.Run("one after the other", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.keys.sealed = map[string]string{}
		unavailable(t, b)

		first := b.rotates(t, KeyChange{})
		assert.Equal(t, []string{first}, shows(t, b))
		signs(t, b, first)

		b.clock.Add(15 * ownersDay)
		second := b.rotates(t, KeyChange{})
		assert.Equal(t, []string{second, first}, shows(t, b), "an app that takes only one takes the one that signs")
		signs(t, b, second)

		_, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{})
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.SAMLKeyOverlaps)
		assert.Equal(t, []string{second, first}, shows(t, b))

		b.clock.Add(14 * ownersDay)
		assert.Equal(t, []string{second}, shows(t, b), "the time of the first is over")

		third := b.rotates(t, KeyChange{})
		assert.Equal(t, []string{third, second}, shows(t, b))
		fourth := b.rotates(t, KeyChange{DropPrevious: true})
		assert.Equal(t, []string{fourth}, shows(t, b))
		signs(t, b, fourth)
		assert.Len(t, b.audited(t, "project_saml_key_rotated"), 4)
	})

	t.Run("an app takes answers by the old key and by the new one", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp())
		alice := b.person(t, "alice@acme.example")
		session := b.enters(t, app, alice, alice.id)
		wiki := b.library(t)
		answer := func() Post {
			t.Helper()
			post, err := b.SAMLAnswer(b.ctx, b.decided(t, session), samlBrowser)
			require.NoError(t, err)
			return post
		}
		_, err := samlTakes(t, wiki, answer(), "_one")
		require.NoError(t, err)

		b.rotates(t, KeyChange{})
		_, err = samlTakes(t, wiki, answer(), "_one")
		require.Error(t, err, "it has not read the document since")
		wiki = b.library(t)
		_, err = samlTakes(t, wiki, answer(), "_one")
		require.NoError(t, err)
	})

	t.Run("two at the same moment", func(t *testing.T) {
		t.Parallel()
		for name, hadOne := range map[string]bool{"where there was none": false, "where there was one": true} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newSAMLBench(t)
				if !hadOne {
					b.keys.sealed = map[string]string{}
				}
				var made [2]KeyChanged
				rotate := func(i int) func() error {
					return func() error {
						var err error
						made[i], err = b.RotateSAMLKey(b.ctx, b.project(), KeyChange{})
						return err
					}
				}
				errs := ownersAtOnce(rotate(0), rotate(1))
				stand := shows(t, b)
				require.Len(t, stand, 2)
				changed := 0
				for i, err := range errs {
					if err != nil {
						ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.SAMLKeyOverlaps)
						continue
					}
					changed++
					assert.Contains(t, stand, made[i].CertificateSHA256, "whoever was told of a change sees it")
				}
				if hadOne {
					assert.Equal(t, 1, changed, "a second one would push out the certificate that apps have")
				} else {
					assert.Equal(t, 2, changed)
				}
				signs(t, b, stand[0])
			})
		}
	})

	t.Run("a key that cannot be unsealed", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.keys.loses(newSAMLSecret())
		unavailable(t, b)
		mended := b.rotates(t, KeyChange{})
		assert.Equal(t, []string{mended}, shows(t, b))
		signs(t, b, mended)
	})
}
