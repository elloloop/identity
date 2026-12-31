package settings

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// carryFits stands for the part that draws a look: it takes any but one whose links begin at no web address.
func carryFits(look identity.ProjectLook) error {
	if look.LinkBase != "" && !strings.HasPrefix(look.LinkBase, "https://") {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.SettingInvalid, "look.link_base must be a web address.")
	}
	return nil
}

func TestCarrierStart(t *testing.T) {
	t.Parallel()
	c := New(Deps{Host: fullHost()}).Carrier()

	ways, look := c.Start()
	assert.Equal(t, fullHost().Ways, ways)
	want := DefaultLook()
	want.Stopped, want.CodeInSubject = fullHost().Look.Stopped, true
	want.DefaultLanguage = fullHost().Look.DefaultLanguage
	want.ReportsBeforeHold, want.ReportsPerHundred, want.ReportDays = 9, 9, 9
	assert.Equal(t, want, look, "of the server's look only how messages are sent")

	assert.Positive(t, emptyLists(reflect.ValueOf(&ways).Elem()))
	assert.Positive(t, emptyLists(reflect.ValueOf(&look).Elem()))
	ways, look = c.Start()
	assert.Equal(t, fullHost().Ways, ways, "a list the caller changed does not come back")
	assert.Equal(t, want, look)

	assert.Equal(t, fullHost().Look, c.Shared(), "the whole of the server's look, for a project that chose it")
}

func TestCarrierFits(t *testing.T) {
	t.Parallel()
	c := New(Deps{Host: Defaults(), LookFits: carryFits}).Carrier()
	lookWith := func(change func(l *identity.ProjectLook)) identity.ProjectLook {
		look := DefaultLook()
		change(&look)
		return look
	}
	require.NoError(t, c.Fits(DefaultWays(), DefaultLook()))
	require.NoError(t, c.Fits(waysAllowing(identity.WayEmailCode, identity.WayPasskey), lookWith(func(l *identity.ProjectLook) {
		l.LinkBase, l.SenderAddress = "https://app.acme.example", "hello@acme.example"
	})), "whose domain the sender is on is asked by Sends")

	for name, tc := range map[string]struct {
		ways  identity.ProjectWays
		look  identity.ProjectLook
		names string
	}{
		"a way that is not one":          {waysAllowing(identity.WayPasskey, "knock"), DefaultLook(), "ways.allowed"},
		"a number that is too low":       {waysWith(func(w *identity.ProjectWays) { w.MaxEmails = -1 }), DefaultLook(), "ways.max_emails"},
		"a link base that is no address": {DefaultWays(), lookWith(func(l *identity.ProjectLook) { l.LinkBase = "acme" }), "look.link_base"},
		"a source that is not one":       {DefaultWays(), lookWith(func(l *identity.ProjectLook) { l.Source = "both" }), "look.source"},
		"both, and the ways are first": {
			waysAllowing(identity.WayPasskey, "knock"), lookWith(func(l *identity.ProjectLook) { l.LinkBase = "acme" }), "ways.allowed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireWaysRefusal(t, c.Fits(tc.ways, tc.look), refusal.SettingInvalid, tc.names)
		})
	}
}

func TestCarrierSends(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newContextWorld(db)
	ctx, id := w.project(t, `{}`)
	other, _ := w.project(t, `{}`)
	waysHost(ctx, t, db, "acme-"+id+".example", true)
	waysHost(ctx, t, db, "waiting-"+id+".example", false)
	waysHost(other, t, db, "beta-"+id+".example", true)
	for name, tc := range map[string]struct {
		sender string
		fits   bool
	}{
		"no sender":                    {"", true},
		"on a proved domain":           {"hello@acme-" + id + ".example", true},
		"on one nobody proved":         {"hello@waiting-" + id + ".example", false},
		"on another project's":         {"hello@beta-" + id + ".example", false},
		"on one no project ever named": {"hello@acme.example", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := w.Carrier().Sends(ctx, id, identity.ProjectLook{SenderAddress: tc.sender})
			if tc.fits {
				require.NoError(t, err)
				return
			}
			requireWaysRefusal(t, err, refusal.SenderDomainNotVerified, "look.sender_address")
		})
	}
	t.Run("no sender asks nothing", func(t *testing.T) {
		t.Parallel()
		ended, cancel := context.WithCancel(ctx)
		cancel()
		require.NoError(t, w.Carrier().Sends(ended, id, identity.ProjectLook{}))
	})
}

func TestCarrierPut(t *testing.T) {
	t.Parallel()
	const stored = `{"email": {"b":1, "a":1.0}, "nobody_knows": [ 3 ], "x": null, "ways": {"max_emails":9}}`
	want := waysChanged(func(s *Sections) { s.Ways.MaxEmails, s.Look.Name = 2, "Acme" })
	c := New(Deps{Host: fullHost()}).Carrier()

	text, err := c.Put(stored, want.Ways, want.Look)
	require.NoError(t, err)
	sections := waysSections(t, text)
	assert.Len(t, sections, 5)
	assert.Equal(t, `{"b":1, "a":1.0}`, string(sections["email"]), "to the byte")
	assert.Equal(t, `[ 3 ]`, string(sections["nobody_knows"]))
	assert.Equal(t, `null`, string(sections["x"]))
	got, err := Read(text)
	require.NoError(t, err)
	assert.Equal(t, want, got, "both sections are what was given, and nothing of the server's")

	_, err = c.Put(`[]`, want.Ways, want.Look)
	require.Error(t, err)
}

func TestCarrierSave(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	for name, suspended := range map[string]bool{"stored": false, "a suspended project": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newContextWorld(db)
			ctx, id := w.project(t, `{"email":{"provider":"smtp"}}`)
			if suspended {
				w.suspend(ctx, t)
			}
			want := waysChanged(func(s *Sections) { s.Ways.MaxEmails = 2 })
			next, err := w.Carrier().Put(waysRow(ctx, t, w).ConfigJSON, want.Ways, want.Look)
			require.NoError(t, err)
			require.NoError(t, w.Carrier().Save(t.Context(), id, 1, next))
			row := waysRow(ctx, t, w)
			assert.EqualValues(t, 2, row.ConfigVersion)
			got, err := Read(row.ConfigJSON)
			require.NoError(t, err)
			// The database keeps the rule a company starts with in an order of its own.
			assert.JSONEq(t, string(want.Ways.DefaultRule), string(got.Ways.DefaultRule))
			got.Ways.DefaultRule = want.Ways.DefaultRule
			assert.Equal(t, want, got)
			assert.JSONEq(t, `{"provider":"smtp"}`, string(waysSections(t, row.ConfigJSON)["email"]))
		})
	}
	t.Run("an old version", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{}`)
		before := waysRow(ctx, t, w)
		require.ErrorIs(t, w.Carrier().Save(t.Context(), id, 0, `{"ways":{"max_emails":2}}`), ErrConflict)
		assert.Equal(t, before, waysRow(ctx, t, w))
	})
	// A sender that is not ready holds no mail, so it is carried as it was and stops no server.
	for name, sender := range map[string]string{
		"a sender on a domain that is not shown": "hello@acme.example",
		"a sender that is not one address":       "Acme <hello@acme.example>",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newContextWorld(db)
			ctx, id := w.project(t, `{}`)
			require.NoError(t, w.Carrier().Save(t.Context(), id, 1, `{"look":{"sender_address":"`+sender+`"}}`))
			got, err := Read(waysRow(ctx, t, w).ConfigJSON)
			require.NoError(t, err)
			assert.Equal(t, sender, got.Look.SenderAddress)
		})
	}
}

// What is made for a project is made to agree with what is stored of it before it is written, as a write that was
// refused for it would stop the server's start.
func TestCarrierSettle(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	t.Run("digests with no key", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		w.seals = keysSeals{keyless: true}
		_, id := w.project(t, `{}`)
		ways := waysChanged(func(s *Sections) { s.Ways.AddressesKept = keptDigestOfWork }).Ways
		got, changed, shut, err := w.Carrier().Settle(t.Context(), id, ways)
		require.NoError(t, err)
		assert.Equal(t, Defaults().Ways.AddressesKept, got.AddressesKept)
		assert.Equal(t, []string{"ways.addresses_kept"}, changed)
		assert.Zero(t, shut)
	})
	t.Run("nothing to settle", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, id := w.project(t, `{}`)
		got, changed, shut, err := w.Carrier().Settle(t.Context(), id, Defaults().Ways)
		require.NoError(t, err)
		assert.Equal(t, Defaults().Ways, got)
		assert.Empty(t, changed)
		assert.Zero(t, shut)
	})
}
