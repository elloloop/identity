package settings

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	waysNoPassword = `{"ways":{"allowed":["email_code","passkey"],"company_sign_in":false}}`
	waysDigests    = `{"ways":{"addresses_kept":"digest_of_work","own_addresses":"public_mail","address_in_tokens":false,"addresses_listed":false}}`
)

var errWaysAudit = errors.New("the audit list does not answer")

// waysNoEvents stands for an audit list that takes no line.
type waysNoEvents struct{ identity.Events }

func (waysNoEvents) Audit(context.Context, ...identity.AuditEvent) error { return errWaysAudit }

// waysSeals counts what it seals.
type waysSeals struct {
	keysSeals
	sealed atomic.Int64
}

func (s *waysSeals) SealRecordSecret(projectID, binding, value string, now time.Time) (string, error) {
	s.sealed.Add(1)
	return s.keysSeals.SealRecordSecret(projectID, binding, value, now)
}

// waysRow is the project of ctx as it is stored.
func waysRow(ctx context.Context, t *testing.T, w *contextWorld) store.ProjectRow {
	t.Helper()
	row, err := w.projects.ByID(ctx, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// waysHost keeps a name for the project of ctx, which it has shown to be its own where verified.
func waysHost(ctx context.Context, t *testing.T, db *store.DB, host string, verified bool) {
	t.Helper()
	verifiedAtMs := 0
	if verified {
		verifiedAtMs = 1
	}
	_, err := db.Exec(ctx, `INSERT INTO project_auth_domains (id, project_id, hostname, verified_at_ms, created_at_ms) VALUES ($1, $2, $3, $4, 1)`,
		identity.NewID(), identity.ProjectOf(ctx).ID, host, verifiedAtMs)
	require.NoError(t, err)
}

// TestSaveOfAProjectNotCarried is the correction of a project whose settings could not be read when the server started.
func TestSaveOfAProjectNotCarried(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	const corrected = `{"login":{"allowed_methods":"passkey","require_2fa":true}}`
	for _, tc := range []struct {
		name, stored, next string
		written            bool
	}{
		{"corrected in the words of before", `{"login":[]}`, corrected, true},
		{"corrected once more", corrected, `{"login":{"require_2fa":true}}`, true},
		{"with a section of today", `{"login":[]}`, `{"login":{},"ways":{"two_steps":true}}`, false},
		{"another way of today, once it is corrected", corrected, `{"login":{"require_2fa":true},"ways":{"max_emails":3}}`, false},
		{"the look alone", corrected, `{"login":{"require_2fa":true},"look":{"name":"Beta"}}`, false},
		{"nothing left of what it was", corrected, `{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newContextWorld(db)
			_, id := w.project(t, tc.stored)
			before, err := w.projects.ByID(t.Context(), id)
			require.NoError(t, err)
			_, tried := w.Try(t.Context(), id, before.ConfigVersion, tc.next)
			_, err = w.Save(t.Context(), id, before.ConfigVersion, tc.next)
			after, readErr := w.projects.ByID(t.Context(), id)
			require.NoError(t, readErr)
			if tc.written {
				require.NoError(t, tried)
				require.NoError(t, err)
				assert.JSONEq(t, tc.next, after.ConfigJSON, "with a section of today it would not be carried")
			} else {
				requireUnreadable(t, id, tried)
				requireUnreadable(t, id, err)
				assert.Equal(t, before, after)
			}
			assert.Empty(t, w.events.written())
			_, err = w.With(t.Context(), id)
			requireUnreadable(t, id, err)
		})
	}
}

// requireUnreadable asks for the refusal of a project whose settings cannot be read.
func requireUnreadable(t *testing.T, projectID string, err error) {
	t.Helper()
	unreadable, is := errors.AsType[*identity.UnreadableSettingsError](err)
	require.True(t, is, "%v", err)
	assert.Equal(t, projectID, unreadable.ProjectID)
}

// TestAProjectThatWaitsToBeCarried has settings of the release before that were corrected on a running server.
func TestAProjectThatWaitsToBeCarried(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	const waits = `{"login":{"require_2fa":true}}`

	t.Run("nothing is done for it", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, waits)
		for name, call := range map[string]func() error{
			"With": func() error { _, err := w.With(t.Context(), id); return err },
			"Hold": func() error {
				return db.InTx(ctx, func(ctx context.Context) error { _, err := w.Hold(ctx); return err })
			},
			"OwnLook": func() error { _, err := w.OwnLook(ctx); return err },
			"Fill":    func() error { _, err := w.Fill(t.Context(), id); return err },
			"Name":    func() error { _, err := w.Name(t.Context(), id, "Beta"); return err },
		} {
			t.Run(name, func(t *testing.T) { requireUnreadable(t, id, call()) })
		}
		row, err := w.projects.ByID(t.Context(), id)
		require.NoError(t, err)
		assert.JSONEq(t, waits, row.ConfigJSON)
	})
	t.Run("the carrying writes it, and it is served", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, id := w.project(t, waits)
		row, err := w.projects.ByID(t.Context(), id)
		require.NoError(t, err)
		ways, look := w.Carrier().Start()
		ways.TwoSteps = true
		config, err := w.Carrier().Put(`{}`, ways, look)
		require.NoError(t, err)
		require.NoError(t, w.Carrier().Save(t.Context(), id, row.ConfigVersion, config))
		in, err := w.With(t.Context(), id)
		require.NoError(t, err)
		assert.True(t, identity.ProjectOf(in).Ways.TwoSteps)
	})
	t.Run("one that does not wait is read and saved, and gets both sections", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		made, err := w.NewConfig("new")
		require.NoError(t, err)
		for name, stored := range map[string]string{
			"a new one":                      made,
			"one with nothing in it":         `{}`,
			"one the server has just made":   `{"access":{"mode":"invite"}}`,
			"one with a section":             `{"login":{"lockout_seconds":60},"ways":{"two_steps":true}}`,
			"one the carrying never touches": `{"login":{"lockout_seconds":60},"ways":null}`,
		} {
			t.Run(name, func(t *testing.T) {
				_, id := w.project(t, stored)
				_, err := w.With(t.Context(), id)
				require.NoError(t, err)
				row, err := w.projects.ByID(t.Context(), id)
				require.NoError(t, err)
				saved, err := w.Save(t.Context(), id, row.ConfigVersion, `{"login":{"lockout_seconds":90}}`)
				require.NoError(t, err)
				keys, err := topLevel(saved.ConfigJSON)
				require.NoError(t, err)
				assert.True(t, says(keys, sectionWays))
				assert.True(t, says(keys, sectionLook))
				_, err = w.With(t.Context(), id)
				require.NoError(t, err)
			})
		}
	})
}

func TestSave(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)

	t.Run("a way turned off", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{}`)
		_, err := w.With(t.Context(), id)
		require.NoError(t, err)
		saved, err := w.Save(t.Context(), id, 1, waysNoPassword)
		require.NoError(t, err)
		assert.EqualValues(t, 2, saved.Version)
		row := waysRow(ctx, t, w)
		assert.Equal(t, saved, Saved{ConfigJSON: row.ConfigJSON, Version: row.ConfigVersion})
		now, err := w.With(t.Context(), id)
		require.NoError(t, err)
		assert.Equal(t, []string{identity.WayEmailCode, identity.WayPasskey}, identity.ProjectOf(now).Ways.Allowed, "at once, although it was remembered")
	})
	t.Run("the whole of both sections is stored", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, id := w.project(t, `{}`)
		saved, err := w.Save(t.Context(), id, 1, `{"ways":{"max_emails":2}}`)
		require.NoError(t, err)
		want, err := Write(`{}`, waysChanged(func(s *Sections) { s.Ways.MaxEmails = 2 }))
		require.NoError(t, err)
		assert.JSONEq(t, want, saved.ConfigJSON, "with the defaults, and with nothing of the server's")
	})
	t.Run("other sections as sent", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, id := w.project(t, `{"email":{"provider":"smtp"},"gone":true}`)
		saved, err := w.Save(t.Context(), id, 1, `{"email":{"provider":"other","port":0},"later":[null,1]}`)
		require.NoError(t, err)
		sections := waysSections(t, saved.ConfigJSON)
		assert.JSONEq(t, `{"provider":"other","port":0}`, string(sections["email"]))
		assert.JSONEq(t, `[null,1]`, string(sections["later"]))
		assert.NotContains(t, sections, "gone")
		assert.Empty(t, w.events.written(), "whoever changes another section writes its own line")
	})
	t.Run("what a newer server wrote stays and stops nothing", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{"ways":{"later":{"a":7},"times":{"soon_seconds":60}},"look":{"shade":"dark"}}`)
		const next = `{"ways":{"max_emails":2,"later":{"a":7},"times":{"soon_seconds":60}},"look":{"shade":"dark"}}`
		left, err := w.Try(t.Context(), id, 1, next)
		require.NoError(t, err)
		assert.Zero(t, left)
		saved, err := w.Save(t.Context(), id, 1, next)
		require.NoError(t, err)
		_, strays, err := parse(saved.ConfigJSON)
		require.NoError(t, err)
		require.Len(t, strays, 3)
		sections, err := Read(saved.ConfigJSON)
		require.NoError(t, err)
		assert.Equal(t, 2, sections.Ways.MaxEmails)

		before := waysRow(ctx, t, w)
		const changed = `{"ways":{"later":{"a":8}}}`
		_, err = w.Try(t.Context(), id, 2, changed)
		requireWaysRefusal(t, err, refusal.SettingUnknown, "ways.later")
		_, err = w.Save(t.Context(), id, 2, changed)
		requireWaysRefusal(t, err, refusal.SettingUnknown, "ways.later")
		assert.Equal(t, before, waysRow(ctx, t, w))
	})
	for _, word := range []string{"attached_phones_allowed", "attached_addresses_allowed"} {
		t.Run(word+" stored for every company", func(t *testing.T) {
			t.Parallel()
			w := newContextWorld(db)
			ctx, id := w.project(t, `{"ways":{"default_rule":{"`+word+`":true}}}`)
			waysCompany(ctx, t, db, "claimed")
			before := waysRow(ctx, t, w)
			kept := `{"ways":{"max_emails":2,"default_rule":{"` + word + `":true}}}`
			_, err := w.Try(t.Context(), id, 1, kept)
			requireWaysRefusal(t, err, refusal.SettingInvalid, "ways.default_rule."+word)
			_, err = w.Save(t.Context(), id, 1, kept)
			requireWaysRefusal(t, err, refusal.SettingInvalid, "ways.default_rule."+word)
			assert.Equal(t, before, waysRow(ctx, t, w))

			saved, err := w.Save(t.Context(), id, 1, `{"ways":{"max_emails":2}}`)
			require.NoError(t, err, "whoever takes the word out is let through")
			assert.NotContains(t, saved.ConfigJSON, `"`+word+`":`)
		})
	}
	t.Run("an old version", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{"ways":{"max_emails":2}}`)
		before := waysRow(ctx, t, w)
		for _, was := range []int64{0, 2} {
			saved, err := w.Save(t.Context(), id, was, `{}`)
			require.ErrorIs(t, err, ErrConflict)
			assert.Zero(t, saved)
		}
		refused := requireWaysRefusal(t, ErrConflict, refusal.SettingsVersionOld, "Read them again")
		assert.Equal(t, connect.CodeAborted, refused.Code)
		assert.Equal(t, before, waysRow(ctx, t, w))
		assert.Empty(t, w.events.written())
	})
	t.Run("an unknown project", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, err := w.Save(t.Context(), "nobody", 0, `{}`)
		refused := requireWaysRefusal(t, err, refusal.ProjectUnknown, "no such product")
		assert.Equal(t, connect.CodeNotFound, refused.Code)
	})
	t.Run("keys in what is sent are not taken", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		const theirs = `"version":9,"key_enc":"theirs"`
		_, plain := w.project(t, `{}`)
		saved, err := w.Save(t.Context(), plain, 1, `{"address_keys":{`+theirs+`}}`)
		require.NoError(t, err)
		keys, err := readKeys(saved.ConfigJSON)
		require.NoError(t, err)
		assert.Zero(t, keys)

		_, id := w.project(t, `{}`)
		stored := AddressKeys{Version: 1, KeyEnc: sealedKey(t, id, 1, 1), MadeAtMs: 5}
		ctx := identity.WithProject(t.Context(), identity.Project{ID: id})
		config, err := writeKeys(waysDigests, stored)
		require.NoError(t, err)
		w.configure(ctx, t, config)
		was := int64(2)
		for _, next := range []string{`{}`, `{"address_keys":null}`, `{"address_keys":{` + theirs + `}}`, `{"Address_Keys":{` + theirs + `}}`} {
			saved, err = w.Save(ctx, id, was, next)
			require.NoError(t, err)
			keys, err = readKeys(saved.ConfigJSON)
			require.NoError(t, err)
			assert.Equal(t, stored, keys, next)
			assert.NotContains(t, saved.ConfigJSON, "theirs")
			was = saved.Version
		}
	})
	t.Run("a refusal writes nothing and no line", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		w.lookFits = hostFits
		ctx, id := w.project(t, `{"ways":{"max_emails":2},"later":{"b":1,"a":2}}`)
		waysRule(ctx, t, db, waysCompany(ctx, t, db, "claimed"), `{"ways":["password"]}`)
		before := waysRow(ctx, t, w)
		for _, tc := range []struct {
			next   string
			reason refusal.Reason
			say    string
		}{
			{`[]`, refusal.SettingInvalid, "one JSON object"},
			{`{"ways":{"max_emials":3}}`, refusal.SettingUnknown, "max_emials"},
			{`{"ways":{"max_emails":-1}}`, refusal.SettingInvalid, "ways.max_emails"},
			{`{"ways":{"companies":"none"}}`, refusal.SettingInUse, "companies"},
			{waysNoPassword, refusal.SettingShutsOut, "a company"},
			{`{"look":{"sender_address":"hello@acme.example"}}`, refusal.SenderDomainNotVerified, "look.sender_address"},
		} {
			saved, err := w.Save(ctx, id, before.ConfigVersion, tc.next)
			requireWaysRefusal(t, err, tc.reason, tc.say)
			assert.Zero(t, saved)
		}
		_, err := w.Save(ctx, id, before.ConfigVersion, `{"look":{"name":"Ac\nme"}}`)
		require.Error(t, err, "what cannot be drawn")
		assert.Equal(t, before, waysRow(ctx, t, w))
		assert.Empty(t, w.events.written())
	})
	t.Run("the line has names and no values", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, id := w.project(t, `{}`)
		elsewhere, _ := w.project(t, `{}`) // The console's own project, where whoever changes it is signed in.
		const next = `{"ways":{"max_emails":2},"look":{"name":"Beta"}}`
		saved, err := w.Save(elsewhere, id, 1, next)
		require.NoError(t, err)
		lines := w.events.written()
		require.Len(t, lines, 1)
		assert.Equal(t, id, lines[0].ProjectID, "it is in the list of the project that changed")
		assert.Equal(t, id, lines[0].Target)
		assert.Equal(t, "project_settings_updated", lines[0].EventType)
		assert.True(t, lines[0].Success)
		var details map[string][]string
		require.NoError(t, json.Unmarshal(lines[0].Details, &details))
		assert.Len(t, details, 1)
		assert.ElementsMatch(t, []string{"ways.max_emails", "look.name"}, details["settings"])

		saved, err = w.Save(elsewhere, id, saved.Version, next)
		require.NoError(t, err)
		assert.EqualValues(t, 3, saved.Version)
		assert.Len(t, w.events.written(), 1, "the same settings again are no change")
	})
	t.Run("a line that cannot be written undoes the write", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		w.Service.events = waysNoEvents{}
		ctx, id := w.project(t, `{"ways":{"max_emails":3}}`)
		before := waysRow(ctx, t, w)
		saved, err := w.Save(ctx, id, 1, `{"ways":{"max_emails":2}}`)
		require.ErrorIs(t, err, errWaysAudit)
		assert.Zero(t, saved)
		assert.Equal(t, before, waysRow(ctx, t, w))
	})
	t.Run("a suspended project can still be changed", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{}`)
		w.suspend(ctx, t)
		saved, err := w.Save(t.Context(), id, 1, `{"ways":{"max_emails":2}}`)
		require.NoError(t, err)
		assert.EqualValues(t, 2, saved.Version)
	})
	t.Run("inside a transaction that is undone", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{"ways":{"max_emails":3}}`)
		undone := errors.New("undone")
		require.ErrorIs(t, w.db.InTx(ctx, func(ctx context.Context) error {
			_, err := w.Save(ctx, id, 1, `{"ways":{"max_emails":2}}`)
			require.NoError(t, err)
			return undone
		}), undone)
		assert.EqualValues(t, 1, waysRow(ctx, t, w).ConfigVersion)
	})
}

// waysAtOnce runs both at the same moment and returns the error of each.
func waysAtOnce(first, second func() error) [2]error {
	var failed [2]error
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, do := range []func() error{first, second} {
		wg.Go(func() {
			<-start
			failed[i] = do()
		})
	}
	close(start)
	wg.Wait()
	return failed
}

func TestSaveAndARuleAtTheSameMoment(t *testing.T) {
	t.Parallel()
	const rounds, passwordOnly = 30, `{"ways":["password"]}`
	db, _ := storetest.New(t, func(config *pgxpool.Config) { config.MaxConns = 8 })
	w := newContextWorld(db)
	rule, err := door.Read(json.RawMessage(passwordOnly))
	require.NoError(t, err)
	errUnmet := errors.New("nobody could come in")

	for round := range rounds {
		ctx, id := w.project(t, `{}`)
		company := waysCompany(ctx, t, db, "claimed")
		failed := waysAtOnce(func() error {
			_, err := w.Save(ctx, id, 1, waysNoPassword)
			return err
		}, func() error {
			return db.InTx(ctx, func(ctx context.Context) error {
				ctx, err := w.Hold(ctx)
				if err != nil {
					return err
				}
				if !door.CanBeMet(rule, identity.ProjectOf(ctx).Ways) {
					return errUnmet
				}
				return waysStoreRule(ctx, db, company, passwordOnly)
			})
		})
		if failed[0] == nil {
			require.ErrorIs(t, failed[1], errUnmet, "round %d: the setting was saved, so the rule is refused", round)
			continue
		}
		requireWaysRefusal(t, failed[0], refusal.SettingShutsOut, "a company")
		require.NoError(t, failed[1], "round %d: the setting was refused, so the rule is there", round)
	}
}

func TestTry(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t, func(config *pgxpool.Config) { config.MaxConns = 8 })

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{}`)
		waysRule(ctx, t, db, waysCompany(ctx, t, db, "claimed"), `{"ways":["passkey"]}`)
		shut, err := w.Try(t.Context(), id, 1, waysNoPassword)
		require.NoError(t, err)
		assert.Zero(t, shut)
	})
	t.Run("three companies, and nothing is written", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{}`)
		for range 3 {
			waysRule(ctx, t, db, waysCompany(ctx, t, db, "claimed"), `{"ways":["password"]}`)
		}
		waysCompany(ctx, t, db, "claimed")
		before := waysRow(ctx, t, w)
		shut, err := w.Try(t.Context(), id, 1, waysNoPassword)
		require.NoError(t, err)
		assert.Equal(t, 3, shut)
		assert.Equal(t, before, waysRow(ctx, t, w))
		assert.Empty(t, w.events.written())

		_, err = w.Save(t.Context(), id, 1, waysNoPassword)
		requireWaysRefusal(t, err, refusal.SettingShutsOut, "3 companies")
	})
	t.Run("a refusal is the same as that of Save", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{}`)
		waysCompany(ctx, t, db, "claimed")
		for _, tc := range []struct {
			id   string
			was  int64
			next string
		}{
			{id, 0, `{}`},
			{"nobody", 1, `{}`},
			{id, 1, `[]`},
			{id, 1, `{"ways":{"max_emials":3}}`},
			{id, 1, `{"ways":{"max_emails":-1}}`},
			{id, 1, `{"ways":{"companies":"none"}}`},
			{id, 1, `{"look":{"sender_address":"hello@acme.example"}}`},
		} {
			shut, tried := w.Try(ctx, tc.id, tc.was, tc.next)
			_, saved := w.Save(ctx, tc.id, tc.was, tc.next)
			require.Error(t, tried, tc.next)
			assert.Equal(t, saved, tried, tc.next)
			assert.Zero(t, shut)
		}
	})
	t.Run("an old version", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, id := w.project(t, `{}`)
		_, err := w.Try(t.Context(), id, 0, waysNoPassword)
		require.ErrorIs(t, err, ErrConflict)
	})
	t.Run("while somebody saves it waits for nobody", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{}`)
		limited, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		require.NoError(t, db.InTx(ctx, func(saving context.Context) error {
			_, err := w.projects.Lock(saving, id)
			require.NoError(t, err)
			// It runs outside the transaction that holds the row, on another connection.
			shut, err := w.Try(limited, id, 1, waysNoPassword)
			require.NoError(t, err)
			assert.Zero(t, shut)
			return nil
		}))
	})
}

func TestJudge(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newContextWorld(db)
	w.lookFits = hostFits
	bad := waysChanged(func(s *Sections) { s.Ways.MaxEmails, s.Look.Name = -1, "Ac\nme" })
	badLook := waysChanged(func(s *Sections) { s.Look.Name = "Ac\nme" })
	ended, cancel := context.WithCancel(t.Context())
	cancel()

	t.Run("nothing changed asks nothing", func(t *testing.T) {
		t.Parallel()
		shut, err := w.judge(ended, "nobody", bad, bad, false)
		require.NoError(t, err)
		assert.Zero(t, shut)
	})
	t.Run("an old bad look beside a new way passes", func(t *testing.T) {
		t.Parallel()
		ctx, id := w.project(t, `{}`)
		after := badLook
		after.Ways.MaxEmails = 2
		_, err := w.judge(ctx, id, badLook, after, false)
		require.NoError(t, err)
		after.Look.Name = "Be\nta"
		_, err = w.judge(ctx, id, badLook, after, false)
		require.Error(t, err, "a new bad one does not")
	})
	t.Run("an old bad way beside a new look passes", func(t *testing.T) {
		t.Parallel()
		before := waysChanged(func(s *Sections) { s.Ways.MaxEmails = -1 })
		after := before
		after.Look.Name = "Beta"
		_, err := w.judge(ended, "nobody", before, after, false)
		require.NoError(t, err)
	})
	t.Run("a bad way", func(t *testing.T) {
		t.Parallel()
		_, err := w.judge(ended, "nobody", Defaults(), waysChanged(func(s *Sections) { s.Ways.MaxEmails = -1 }), false)
		requireWaysRefusal(t, err, refusal.SettingInvalid, "ways.max_emails")
	})
	t.Run("a sender", func(t *testing.T) {
		t.Parallel()
		ctx, id := w.project(t, `{}`)
		before := waysChanged(func(s *Sections) { s.Look.SenderAddress = "hello@old.example" })
		after := waysChanged(func(s *Sections) { s.Look.SenderAddress, s.Look.Name = "hello@old.example", "Beta" })
		_, err := w.judge(ctx, id, before, after, false)
		require.NoError(t, err, "the same one, although its domain is gone")

		after.Look.SenderAddress = "hello@" + id + ".example"
		_, err = w.judge(ctx, id, before, after, false)
		requireWaysRefusal(t, err, refusal.SenderDomainNotVerified, "look.sender_address")
		waysHost(ctx, t, db, id+".example", true)
		_, err = w.judge(ctx, id, before, after, false)
		require.NoError(t, err)

		after.Look.SenderAddress = ""
		_, err = w.judge(ctx, id, before, after, false)
		require.NoError(t, err, "none at all")
	})
}

func TestCheckWithRows(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	digests := waysWith(func(w *identity.ProjectWays) { w.AddressesKept = keptDigestOfWork })
	alone := waysWith(func(w *identity.ProjectWays) { w.Companies = companiesNone })
	people := waysWith(func(w *identity.ProjectWays) { w.Companies = companiesPeople })
	for _, tc := range []struct {
		name             string
		before, after    identity.ProjectWays
		company, address bool
		keyless          bool
		reason           refusal.Reason
		say              string
	}{
		{name: "none with a company", before: DefaultWays(), after: alone, company: true, reason: refusal.SettingInUse, say: "companies"},
		{name: "none without", before: DefaultWays(), after: alone, address: true},
		{name: "made by people with a company", before: DefaultWays(), after: people, company: true},
		{name: "digests with an address", before: DefaultWays(), after: digests, address: true, reason: refusal.SettingInUse, say: "ways.addresses_kept"},
		{name: "digests without", before: DefaultWays(), after: digests, company: true},
		{name: "back to all with an address", before: digests, after: DefaultWays(), address: true, reason: refusal.SettingInUse, say: "ways.addresses_kept"},
		{name: "back to all without", before: digests, after: DefaultWays(), keyless: true},
		{name: "no server key", before: DefaultWays(), after: digests, keyless: true, reason: refusal.ServerKeyMissing, say: "no key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newContextWorld(db)
			w.seals = keysSeals{keyless: tc.keyless}
			ctx, _ := w.project(t, `{}`)
			if tc.company {
				waysCompany(ctx, t, db, "suspended")
			}
			if tc.address {
				newKeysWorld(db).keepAddress(ctx, t, "alice@acme.example", 0)
			}
			err := w.checkWithRows(ctx, tc.before, tc.after)
			if tc.reason == "" {
				require.NoError(t, err)
				return
			}
			refused := requireWaysRefusal(t, err, tc.reason, tc.say)
			assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
		})
	}
	t.Run("nothing of it changed asks nothing", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, _ := w.project(t, `{}`)
		ended, cancel := context.WithCancel(ctx)
		cancel()
		both := digests
		both.Companies = companiesNone
		changed := both
		changed.MaxEmails = 2
		require.NoError(t, w.checkWithRows(ended, both, changed))
		require.ErrorIs(t, w.checkWithRows(ended, DefaultWays(), alone), context.Canceled, "and the database is asked where it did")
		require.ErrorIs(t, w.checkWithRows(ended, DefaultWays(), digests), context.Canceled)
	})
}

func TestCheckSender(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newContextWorld(db)
	ctx, id := w.project(t, `{}`)
	other, _ := w.project(t, `{}`)
	waysHost(ctx, t, db, "Acme-"+id+".example", true)
	waysHost(ctx, t, db, "waiting-"+id+".example", false)
	waysHost(other, t, db, "beta-"+id+".example", true)
	for name, tc := range map[string]struct {
		address string
		fits    bool
	}{
		"on the domain":                     {"hello@acme-" + id + ".example", true},
		"below it":                          {"hello@mail.acme-" + id + ".example", true},
		"in capitals":                       {"Hello@ACME-" + id + ".EXAMPLE", true},
		"one that ends in the same letters": {"hello@notacme-" + id + ".example", false},
		"a domain that is there and not verified": {"hello@waiting-" + id + ".example", false},
		"another project's domain":                {"hello@beta-" + id + ".example", false},
		"a letter that looks like one of its own": {"hello@\u0430cme-" + id + ".example", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := w.checkSender(ctx, id, tc.address)
			if tc.fits {
				require.NoError(t, err)
				return
			}
			refused := requireWaysRefusal(t, err, refusal.SenderDomainNotVerified, "look.sender_address")
			assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
			assert.NotContains(t, refused.Say, tc.address)
		})
	}
	own := "hello@acme-" + id + ".example"
	for name, address := range map[string]string{
		"two addresses":                        "eve@beta.example, " + own,
		"two addresses without a space":        "eve@beta.example," + own,
		"an address with a name":               "Acme <" + own + ">",
		"an address in brackets":               "<" + own + ">",
		"an address with a note":               own + " (Acme)",
		"a header before the address":          "Bcc: eve@beta.example\r\n" + own,
		"a header behind the address":          own + "\r\nBcc: eve@beta.example",
		"a space before it":                    " " + own,
		"an address in front of the at sign":   `"eve@beta.example"@acme-` + id + ".example",
		"a domain alone":                       "acme-" + id + ".example",
		"no name before the at sign":           "@acme-" + id + ".example",
		"a domain without a dot":               "hello@example",
		"nothing that is left without its tag": "+news@acme-" + id + ".example",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refused := requireWaysRefusal(t, w.checkSender(ctx, id, address), refusal.LookInvalid, "look.sender_address")
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
			assert.NotContains(t, refused.Say, "beta")
		})
	}
	t.Run("the database does not answer", func(t *testing.T) {
		t.Parallel()
		ended, cancel := context.WithCancel(ctx)
		cancel()
		require.ErrorIs(t, w.checkSender(ended, id, "hello@acme.example"), context.Canceled)
	})
}

func TestKeep(t *testing.T) {
	t.Parallel()
	const project = "project-1"
	s := &Service{seals: keysSeals{}, now: func() int64 { return contextStart }}
	all := Defaults()
	digests := waysChanged(func(s *Sections) { s.Ways.AddressesKept = keptDigestOfWork })

	t.Run("keys stay whatever is sent", func(t *testing.T) {
		t.Parallel()
		stored := AddressKeys{Version: 2, KeyEnc: sealedKey(t, project, 2, 2), MadeAtMs: 5, BeforeKeyEnc: sealedKey(t, project, 1, 1)}
		config, err := writeKeys(`{}`, stored)
		require.NoError(t, err)
		for _, after := range []Sections{all, digests} {
			keys, err := s.keep(project, config, after)
			require.NoError(t, err)
			assert.Equal(t, stored, keys)
		}
	})
	t.Run("the first key", func(t *testing.T) {
		t.Parallel()
		keys, err := s.keep(project, `{"ways":{}}`, digests)
		require.NoError(t, err)
		assert.EqualValues(t, 1, keys.Version)
		assert.Equal(t, contextStart, keys.MadeAtMs)
		assert.Empty(t, keys.BeforeKeyEnc)
		opened, err := s.open(project, keys)
		require.NoError(t, err)
		require.Len(t, opened, 1)
		assert.Len(t, opened[0], addressKeyBytes)
	})
	t.Run("every address kept and no key", func(t *testing.T) {
		t.Parallel()
		keys, err := s.keep(project, `{}`, all)
		require.NoError(t, err)
		assert.Zero(t, keys)
	})
	t.Run("no server key", func(t *testing.T) {
		t.Parallel()
		_, err := (&Service{seals: keysSeals{keyless: true}}).keep(project, `{}`, digests)
		requireKeysRefusal(t, err, refusal.ServerKeyMissing)
	})
	t.Run("keys that cannot be read are never replaced", func(t *testing.T) {
		t.Parallel()
		_, err := s.keep(project, `{"address_keys":{"version":1}}`, digests)
		require.ErrorContains(t, err, "address_keys")
	})
	t.Run("one key made for one write, not two", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.New(t)
		w := newContextWorld(db)
		seals := &waysSeals{}
		w.seals = seals
		_, id := w.project(t, `{}`)
		saved, err := w.Save(t.Context(), id, 1, waysDigests)
		require.NoError(t, err)
		assert.EqualValues(t, 1, seals.sealed.Load())
		first, err := readKeys(saved.ConfigJSON)
		require.NoError(t, err)
		assert.EqualValues(t, 1, first.Version)

		saved, err = w.Save(t.Context(), id, saved.Version, waysDigests)
		require.NoError(t, err)
		again, err := readKeys(saved.ConfigJSON)
		require.NoError(t, err)
		assert.Equal(t, first, again)
		assert.EqualValues(t, 1, seals.sealed.Load())
	})
}

func TestShutsOut(t *testing.T) {
	t.Parallel()
	for shut, say := range map[int]string{1: "leave a company that", 2: "leave 2 companies that", 300: "leave 300 companies that"} {
		t.Run(strconv.Itoa(shut), func(t *testing.T) {
			t.Parallel()
			refused := requireWaysRefusal(t, shutsOut(shut), refusal.SettingShutsOut, say)
			assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
		})
	}
}
