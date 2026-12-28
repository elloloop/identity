package apps

import (
	"bytes"
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/crewjam/saml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps/samlapp"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/samlidp"
)

// samlLoses is a writer of events that loses the lines of one kind, and takes the others.
type samlLoses struct {
	identity.Events
	kind string
}

func (e samlLoses) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	for _, line := range lines {
		if line.EventType == e.kind {
			return errSAML
		}
	}
	return e.Events.Audit(ctx, lines...)
}

// samlMeanwhile calls do before the first line is written: in the transaction that writes it.
type samlMeanwhile struct {
	identity.Events
	once *sync.Once
	do   func()
}

func (e samlMeanwhile) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	e.once.Do(e.do)
	return e.Events.Audit(ctx, lines...)
}

// onKeyChange has body run, as PL/pgSQL, whenever the row of a company's key in the bench's project is changed. Other
// tests share the table.
func (b *samlBench) onKeyChange(t *testing.T, body string) {
	t.Helper()
	name := `"on_key_change_` + b.project() + `"`
	for _, statement := range []string{
		`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`,
		`CREATE TRIGGER ` + name + ` BEFORE UPDATE ON tenant_saml_keys
			FOR EACH ROW WHEN (OLD.project_id = '` + b.project() + `') EXECUTE FUNCTION ` + name + `()`,
	} {
		_, err := b.db.Exec(b.ctx, statement)
		require.NoError(t, err)
	}
}

// putKey puts what is sealed into the row of a company's key, past everything that guards it.
func (b *samlBench) putKey(t *testing.T, tenantID, sealed string) {
	t.Helper()
	tag, err := b.db.Exec(b.ctx, `UPDATE tenant_saml_keys SET sealed_key = $3 WHERE project_id = $1 AND tenant_id = $2`,
		b.project(), tenantID, sealed)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

// samlNoCompanies shows no company at all.
type samlNoCompanies struct{ Looks }

func (samlNoCompanies) Shown(context.Context, ...string) (map[string]identity.ShownTenant, error) {
	return map[string]identity.ShownTenant{}, nil
}

// keyOf returns the row of a company's key, or nil.
func (b *samlBench) keyOf(t *testing.T, tenantID string) *identity.TenantSAMLKey {
	t.Helper()
	row, err := store.NewTenantSAMLKeys(b.db).Of(b.ctx, tenantID)
	require.NoError(t, err)
	return row
}

func samlAnother(entityID string) func(*SAMLSettings) {
	return func(s *SAMLSettings) { s.EntityID = entityID }
}

func TestTheKeyOfACompanyIsMade(t *testing.T) {
	t.Parallel()

	t.Run("with its first SAML app, once", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme := b.company(t, "Acme")
		b.ofCompany(t, acme, ownersNamed("Boards"))
		b.own(t, samlApp())
		assert.Nil(t, b.keyOf(t, acme), "neither an OIDC app nor an app of the project makes one")

		b.ofCompany(t, acme, samlApp())
		made := b.keyOf(t, acme)
		require.NotNil(t, made)
		assert.Equal(t, ownersNow, made.MadeAtMs)
		assert.NotEmpty(t, made.MadeBy)
		assert.Empty(t, made.RetiringCertificate)
		assert.Zero(t, made.RetiringUntilMs)

		b.ofCompany(t, acme, samlApp(samlAnother("https://other.example.com/saml")))
		assert.Equal(t, made, b.keyOf(t, acme))
	})

	t.Run("when two are added at the same moment", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme := b.company(t, "Acme")
		var added [2]Listed
		add := func(i int) func() error {
			return func() error {
				var err error
				added[i], _, err = b.SetTenantApp(b.ctx,
					ownersNew(acme, samlApp(samlAnother("https://wiki.example.com/"+strconv.Itoa(i)))))
				return err
			}
		}
		for _, err := range ownersAtOnce(add(0), add(1)) {
			require.NoError(t, err)
		}
		cert := b.certOf(t, acme)
		for _, app := range added {
			assert.Equal(t, [][]byte{cert}, samlPublished(t, b.libraryOf(t, app.Registered).IDPMetadata))
		}
	})

	t.Run("not on a host that has nothing to seal it by", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme := b.company(t, "Acme")
		b.d.Seals = service.NewProjectSecretVault(nil)
		before := b.kept(t)
		_, _, err := b.SetTenantApp(b.ctx, ownersNew(acme, samlApp()))
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.ServerKeyMissing)
		assert.Equal(t, before, b.kept(t))
		assert.Nil(t, b.keyOf(t, acme))
	})

	t.Run("not where one is there: a host that can seal nothing more adds another app", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme := b.company(t, "Acme")
		b.ofCompany(t, acme, samlApp())
		made := b.keyOf(t, acme)
		b.d.Seals = service.NewProjectSecretVault(nil)
		require.NoError(t, b.makeTenantKey(b.ctx, acme))
		assert.Equal(t, made, b.keyOf(t, acme))
	})

	t.Run("not for a company that is not there", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.d.Looks = samlNoCompanies{}
		require.NoError(t, b.makeTenantKey(b.ctx, "nobody"))
		assert.Nil(t, b.keyOf(t, "nobody"))
	})

	t.Run("a store that fails is no key made", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newSAMLBench(t, cut.Into)
		acme := b.company(t, "Acme")
		askingLoses(t, cut, func() error { return b.makeTenantKey(b.ctx, acme) })
		assert.NotNil(t, b.keyOf(t, acme))
	})
}

func TestACompanysKeyThatCannotBeOpenedSignsNothing(t *testing.T) {
	t.Parallel()
	b := newSAMLBench(t)
	acme, alice := b.company(t, "Acme"), b.person(t, "alice@example.com")
	b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	app, _ := b.ofCompany(t, acme, samlApp())
	code := b.decided(t, b.enters(t, app, alice, alice.id))

	for name, seals := range map[string]Seals{
		"another secret": service.NewProjectSecretVault(bytes.Repeat([]byte{9}, 32)),
		"none":           service.NewProjectSecretVault(nil),
	} {
		t.Log(name)
		b.d.Seals = seals
		document, err := b.SAMLMetadata(b.ctx, app.Client.ID)
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		assert.Empty(t, document)
		post, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		assert.Empty(t, post)
		refused, err := b.samlRefusal(b.ctx, app.App, samlACS, "_one", samlPage, samlapp.StatusNoPassive)
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		assert.Nil(t, refused)
	}

	b.d.Seals = ownersVault()
	_, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
	require.NoError(t, err, "no code was spent")
}

func TestWhatIsNoKeyOfTheCompanySignsNothing(t *testing.T) {
	t.Parallel()
	b := newSAMLBench(t)
	acme, beta := b.company(t, "Acme"), b.company(t, "Beta")
	ours, _ := b.ofCompany(t, acme, samlApp())
	b.ofCompany(t, beta, samlApp())
	noKey, err := b.d.Seals.SealRecordSecret(b.project(), tenantKeyBinding(acme), "no base64!", time.UnixMilli(ownersNow))
	require.NoError(t, err)

	for name, sealed := range map[string]string{
		"another company's": b.keyOf(t, beta).SealedKey, "no key": noKey, "nothing sealed": "in the clear",
	} {
		t.Log(name)
		b.putKey(t, acme, sealed)
		key, err := b.openTenantKey(b.ctx, acme)
		require.Error(t, err)
		assert.Nil(t, key)
		document, err := b.SAMLMetadata(b.ctx, ours.Client.ID)
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		assert.Empty(t, document)
	}
}

func TestTheKeyOfACompanyIsRenewed(t *testing.T) {
	t.Parallel()
	// bench has two companies with a SAML app each.
	bench := func(t *testing.T) (b *samlBench, acme, beta string, ours Registered) {
		t.Helper()
		b = newSAMLBench(t)
		acme, beta = b.company(t, "Acme"), b.company(t, "Beta")
		ours, _ = b.ofCompany(t, acme, samlApp())
		b.ofCompany(t, beta, samlApp())
		return b, acme, beta, ours
	}
	published := func(t *testing.T, b *samlBench, app Registered) [][]byte {
		t.Helper()
		return samlPublished(t, b.libraryOf(t, app).IDPMetadata)
	}

	t.Run("the one before stays published for a while", func(t *testing.T) {
		t.Parallel()
		b, acme, beta, ours := bench(t)
		first, theirs, project := b.certOf(t, acme), b.certOf(t, beta), b.published(t)

		changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme})
		require.NoError(t, err)
		second := b.certOf(t, acme)
		assert.Equal(t, samlidp.CertificateFingerprint(second), changed.CertificateSHA256)
		assert.Equal(t, ownersNow+defaultOverlapSeconds*1000, changed.PreviousPublishedUntilMs)
		assert.Equal(t, [][]byte{second, first}, published(t, b, ours))
		assert.Equal(t, theirs, b.certOf(t, beta), "another company's key is untouched")
		assert.Equal(t, project, b.published(t), "and the project's")
		post, err := b.samlRefusal(b.ctx, ours.App, samlACS, "_one", samlPage, samlapp.StatusNoPassive)
		require.NoError(t, err)
		assert.Equal(t, "_one", samlReads[saml.Response](t, post.Value, second).InResponseTo)

		_, err = b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme})
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.SAMLKeyOverlaps)
		assert.Equal(t, second, b.certOf(t, acme))

		b.clock.Store(changed.PreviousPublishedUntilMs)
		assert.Equal(t, [][]byte{second}, published(t, b, ours))

		_, err = b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme})
		require.NoError(t, err)
		third := b.certOf(t, acme)
		assert.Equal(t, [][]byte{third, second}, published(t, b, ours))

		dropped, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme, DropPrevious: true})
		require.NoError(t, err)
		assert.Zero(t, dropped.PreviousPublishedUntilMs)
		assert.Equal(t, [][]byte{b.certOf(t, acme)}, published(t, b, ours))
		assert.Empty(t, b.keyOf(t, acme).RetiringCertificate)
	})

	t.Run("both lists hear of it", func(t *testing.T) {
		t.Parallel()
		b, acme, _, _ := bench(t)
		b.logs.TakeAll()
		changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme, OverlapSeconds: 60})
		require.NoError(t, err)

		lines := b.audited(t, "project_saml_key_rotated")
		require.Len(t, lines, 1)
		assert.Equal(t, acme, lines[0].TenantID)
		assert.Equal(t, b.project(), lines[0].Target)
		assert.JSONEq(t, `{"certificate_sha256":"`+changed.CertificateSHA256+
			`","previous_published_until_ms":1800000060000,"dropped_previous":false}`, string(lines[0].Details))

		lines = b.audited(t, "staff_change")
		require.Len(t, lines, 1)
		assert.Equal(t, acme, lines[0].TenantID)
		assert.Equal(t, acme, lines[0].Target)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"what":"app_key_changed","certificate_sha256":"`+changed.CertificateSHA256+
			`","previous_published_until_ms":1800000060000}`, string(lines[0].Details))
		assert.Equal(t, 1, b.logs.FilterMessage("saml_key_changed").Len())
	})

	// asBefore checks that a renewal that failed left nothing behind.
	asBefore := func(t *testing.T, b *samlBench, before *identity.TenantSAMLKey, changed KeyChanged) {
		t.Helper()
		assert.Empty(t, changed)
		assert.Equal(t, before, b.keyOf(t, before.TenantID))
		assert.Empty(t, b.audited(t, "project_saml_key_rotated"))
		assert.Empty(t, b.audited(t, "staff_change"))
		assert.Zero(t, b.logs.FilterMessage("saml_key_changed").Len())
	}
	for _, kind := range []string{"project_saml_key_rotated", "staff_change"} {
		t.Run("where the line "+kind+" is lost, the key is as before", func(t *testing.T) {
			t.Parallel()
			b, acme, _, _ := bench(t)
			before := b.keyOf(t, acme)
			b.logs.TakeAll()
			b.d.Events = samlLoses{b.d.Events, kind}
			changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme})
			require.ErrorIs(t, err, errSAML)
			asBefore(t, b, before, changed)
		})
	}

	for name, tt := range map[string]struct{ body, says string }{
		"cannot be saved": {body: `RAISE EXCEPTION 'the write fails';`, says: "the write fails"},
		"is not saved":    {body: `RETURN NULL;`, says: "the row that was locked is gone"},
	} {
		t.Run("a key that "+name+" is not told of", func(t *testing.T) {
			t.Parallel()
			b, acme, _, _ := bench(t)
			before := b.keyOf(t, acme)
			b.logs.TakeAll()
			b.onKeyChange(t, tt.body)
			changed, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme})
			require.ErrorContains(t, err, tt.says)
			asBefore(t, b, before, changed)
		})
	}

	t.Run("two at once: the second finds that the first was there", func(t *testing.T) {
		t.Parallel()
		b, acme, _, ours := bench(t)
		first := b.certOf(t, acme)
		renews := func() error {
			_, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme})
			return err
		}
		second := make(chan error, 1)
		b.d.Events = samlMeanwhile{Events: b.d.Events, once: new(sync.Once), do: func() {
			go func() { second <- renews() }()
			select {
			case err := <-second:
				t.Errorf("the second did not wait for the first, and came to %v", err)
				second <- err
			case <-time.After(300 * time.Millisecond):
			}
		}}
		require.NoError(t, renews())
		ownersRefused(t, <-second, connect.CodeFailedPrecondition, refusal.SAMLKeyOverlaps)
		assert.Equal(t, [][]byte{b.certOf(t, acme), first}, published(t, b, ours))
		assert.Len(t, b.audited(t, "project_saml_key_rotated"), 1)
	})

	t.Run("a key that cannot be opened is replaced", func(t *testing.T) {
		t.Parallel()
		b, acme, _, ours := bench(t)
		first := b.certOf(t, acme)
		b.d.Seals = service.NewProjectSecretVault(bytes.Repeat([]byte{9}, 32))
		_, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme})
		require.NoError(t, err)
		assert.Equal(t, [][]byte{b.certOf(t, acme), first}, published(t, b, ours))
	})

	t.Run("no company, or one without a key", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme := b.company(t, "Acme")
		b.ofCompany(t, acme, ownersNamed("Boards"))
		for _, tenantID := range []string{acme, "nobody"} {
			_, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: tenantID})
			ownersRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown)
			assert.Nil(t, b.keyOf(t, tenantID))
		}
		assert.Empty(t, b.audited(t, "project_saml_key_rotated"))
	})

	t.Run("nothing to seal by", func(t *testing.T) {
		t.Parallel()
		b, acme, _, _ := bench(t)
		before := b.keyOf(t, acme)
		b.d.Seals = service.NewProjectSecretVault(nil)
		_, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme})
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.ServerKeyMissing)
		assert.Equal(t, before, b.keyOf(t, acme))
	})

	t.Run("a store that fails changes nothing", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newSAMLBench(t, cut.Into)
		acme := b.company(t, "Acme")
		b.ofCompany(t, acme, samlApp())
		askingLoses(t, cut, func() error {
			_, err := b.RotateSAMLKey(b.ctx, b.project(), KeyChange{TenantID: acme, DropPrevious: true})
			return err
		})
	})
}
