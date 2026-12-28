package settings

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// hostFits stands for the part that draws a look: it takes any but one with a name on two lines.
func hostFits(look identity.ProjectLook) error {
	if strings.Contains(look.Name, "\n") {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.SettingInvalid, "look.name must be on one line.")
	}
	return nil
}

func TestReadHost(t *testing.T) {
	t.Parallel()
	changed := func(change func(s *Sections)) Sections {
		s := Defaults()
		change(&s)
		return s
	}
	for _, tc := range []struct {
		name, ways, look string
		want             Sections
	}{
		{name: "both empty", want: Defaults()},
		{name: "blank", ways: " \n", look: "\t", want: Defaults()},
		{name: "two objects with nothing in them", ways: "{}", look: "{}", want: Defaults()},
		{
			name: "one setting of each", ways: `{"max_emails":2}`, look: `{"name":"Acme"}`,
			want: changed(func(s *Sections) { s.Ways.MaxEmails, s.Look.Name = 2, "Acme" }),
		},
		{
			name: "one setting of the ways", ways: ` {"times":{"proof_seconds":300}} `,
			want: changed(func(s *Sections) { s.Ways.Times.ProofSeconds = 300 }),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadHost(tc.ways, tc.look, hostFits)
			require.NoError(t, err)
			requireSections(t, tc.want, got)
		})
	}

	const waysVariable, lookVariable = "GATEWAY_PROJECT_WAYS", "GATEWAY_PROJECT_LOOK"
	for _, tc := range []struct {
		name, ways, look string
		variable, says   string
		never            string // a value the error must not repeat
	}{
		{name: "a misspelt way", ways: `{"max_emials":17}`, variable: waysVariable, says: "max_emials", never: "17"},
		{name: "a misspelt look", look: `{"colour":"#1a73e8"}`, variable: lookVariable, says: "colour", never: "1a73e8"},
		{name: "a way nobody could sign in by", ways: `{"allowed":["authenticator"],"company_sign_in":false}`, variable: waysVariable, says: "ways.allowed"},
		{name: "a number too high", ways: `{"max_emails":4711}`, variable: waysVariable, says: "ways.max_emails", never: "4711"},
		{name: "a number of the look too high", look: `{"report_days":4711}`, variable: lookVariable, says: "look.report_days", never: "4711"},
		{name: "a look on two lines", look: `{"name":"Acme\nBeta"}`, variable: lookVariable, says: "look.name", never: "Beta"},
		{name: "a sender with a name", look: `{"sender_address":"Acme <hello@acme.example>"}`, variable: lookVariable, says: "look.sender_address", never: "hello"},
		{name: "a source", look: `{"source":"host_default"}`, variable: lookVariable, says: "look.source"},
		{name: "a source in capitals", look: `{"Source":"project"}`, variable: lookVariable, says: "look.source"},
		{name: "a domain companies get names under", ways: `{"mail_domains":["mail.example"]}`, variable: waysVariable, says: "ways.mail_domains", never: "mail.example"},
		{name: "a setting twice", ways: `{"max_emails":2,"max_emails":3}`, variable: waysVariable, says: "max_emails"},
		{name: "no JSON", ways: `max_emails=4711`, variable: waysVariable, says: "one JSON object", never: "4711"},
		{name: "a look that is no JSON", look: `name: Acme`, variable: lookVariable, says: "one JSON object", never: "Acme"},
		{name: "a list", ways: `[]`, variable: waysVariable, says: "one JSON object"},
		{name: "null", look: `null`, variable: lookVariable, says: "one JSON object"},
		{name: "two objects", ways: `{} {}`, variable: waysVariable, says: "one JSON object"},
		{name: "an object that would end the section", ways: `{},"look":{"name":"Acme"}`, variable: waysVariable, says: "one JSON object", never: "Acme"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadHost(tc.ways, tc.look, hostFits)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.variable)
			assert.Contains(t, err.Error(), tc.says)
			if tc.never != "" {
				assert.NotContains(t, err.Error(), tc.never)
			}
			assert.Zero(t, got)
		})
	}
}

// requireSections compares two states of the sections. The default rule may be written in two ways that say the same.
func requireSections(t *testing.T, want, got Sections) {
	t.Helper()
	differ, err := changedPaths(want, got)
	require.NoError(t, err)
	require.Empty(t, differ)
	got.Ways.DefaultRule = want.Ways.DefaultRule
	require.Equal(t, want, got)
}

func TestReadRelayKeys(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, text string
		want       []RelayKey
	}{
		{name: "none"},
		{name: "blank", text: "  "},
		{name: "one", text: "s1._domainkey=s1.dkim.example.com", want: []RelayKey{{Name: "s1._domainkey", Target: "s1.dkim.example.com"}}},
		{
			name: "two, with spaces around", text: " s1._domainkey = s1.dkim.example.com , s2._domainkey = s2.dkim.example.com ",
			want: []RelayKey{{Name: "s1._domainkey", Target: "s1.dkim.example.com"}, {Name: "s2._domainkey", Target: "s2.dkim.example.com"}},
		},
		{
			name: "capitals and dots at the end", text: "S1._DomainKey.=S1.DKIM.Example.com.",
			want: []RelayKey{{Name: "s1._domainkey", Target: "s1.dkim.example.com"}},
		},
		{
			name: "a target below _domainkey", text: "s1._domainkey=s1-acme._domainkey.example.com",
			want: []RelayKey{{Name: "s1._domainkey", Target: "s1-acme._domainkey.example.com"}},
		},
		{name: "a selector of two labels", text: "s1.eu._domainkey=s1.example.com", want: []RelayKey{{Name: "s1.eu._domainkey", Target: "s1.example.com"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadRelayKeys(tc.text)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	const good = "s1._domainkey=s1.example.com"
	for _, tc := range []struct{ name, text, entry string }{
		{"no target", "s1._domainkey", "entry 1"},
		{"an empty target", "s1._domainkey=", "entry 1"},
		{"a name without _domainkey", "s1=s1.example.com", "entry 1"},
		{"nothing before _domainkey", "_domainkey=s1.example.com", "entry 1"},
		{"a name with an empty label", "s1.._domainkey=s1.example.com", "entry 1"},
		{"a name with a domain behind it", "s1._domainkey.acme.example=s1.example.com", "entry 1"},
		{"a target without a dot", "s1._domainkey=relay", "entry 1"},
		{"a target that is an address of a page", "s1._domainkey=https://s1.example.com", "entry 1"},
		{"a target with two underscores", "s1._domainkey=__s1.example.com", "entry 1"},
		{"a label that is too long", "s1._domainkey=" + strings.Repeat("a", 64) + ".example.com", "entry 1"},
		{"a target that is too long", "s1._domainkey=" + strings.Repeat("a.", 130) + "example.com", "entry 1"},
		{"one name twice", good + ",S1._domainkey=s2.example.com", "entry 2"},
		{"an empty entry", good + ",", "entry 2"},
		{"an empty entry between two", good + ",,s2._domainkey=s2.example.com", "entry 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadRelayKeys(tc.text)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "GATEWAY_EMAIL_RELAY_DKIM")
			assert.Contains(t, err.Error(), tc.entry)
			assert.NotContains(t, err.Error(), "example.com")
			assert.Nil(t, got)
		})
	}
}

// fullHost returns settings of a server that differ from the defaults, with something in every list. Each call returns
// values of its own.
func fullHost() Sections {
	host := Defaults()
	host.Ways.MaxEmails = 7
	host.Ways.DefaultRule = json.RawMessage(`{"guests_allowed":false}`)
	host.Look = filledLook("host", 9)
	host.Look.Source = SourceProject
	return host
}

// filledLook returns a look with something in every field: a text or list that begins with word, or n.
func filledLook(word string, n int) identity.ProjectLook {
	var look identity.ProjectLook
	v := reflect.ValueOf(&look).Elem()
	for i := range v.NumField() {
		name := word + "-" + v.Type().Field(i).Name
		switch field := v.Field(i); field.Interface().(type) {
		case string:
			field.SetString(name)
		case []string:
			field.Set(reflect.ValueOf([]string{name}))
		case int:
			field.SetInt(int64(n))
		case bool:
			field.SetBool(true)
		default:
			panic("filledLook does not know the kind of " + v.Type().Field(i).Name)
		}
	}
	return look
}

// emptyLists empties each member of every list in a struct, and counts the lists that had one.
func emptyLists(v reflect.Value) int {
	lists := 0
	for i := range v.NumField() {
		switch field := v.Field(i); field.Kind() {
		case reflect.Struct:
			lists += emptyLists(field)
		case reflect.Slice:
			if field.Len() > 0 {
				lists++
			}
			for j := range field.Len() {
				field.Index(j).SetZero()
			}
		}
	}
	return lists
}

func TestStarting(t *testing.T) {
	t.Parallel()
	host := fullHost()
	got := starting(host)

	assert.Equal(t, host.Ways, got.Ways)
	want := DefaultLook()
	want.Stopped = host.Look.Stopped
	want.CodeInSubject = host.Look.CodeInSubject
	want.DefaultLanguage = host.Look.DefaultLanguage
	want.ReportsBeforeHold = host.Look.ReportsBeforeHold
	want.ReportsPerHundred = host.Look.ReportsPerHundred
	want.ReportDays = host.Look.ReportDays
	assert.Equal(t, want, got.Look, "only how messages are sent is the server's")
	assert.Empty(t, got.Look.Name)
	assert.Empty(t, got.Look.SenderAddress)
	assert.Equal(t, SourceProject, got.Look.Source)

	quiet := fullHost()
	quiet.Look.CodeInSubject = false
	assert.False(t, starting(quiet).Look.CodeInSubject)

	// The ways an account may have, what admins may change, the default rule, how programs are known, and the kinds of
	// message stopped.
	assert.Equal(t, 5, emptyLists(reflect.ValueOf(&got).Elem()))
	assert.Equal(t, fullHost(), host, "a change of the answer changes nothing of the server's")
}

func TestShown(t *testing.T) {
	t.Parallel()
	texts := []string{
		"Name", "LogoURL", "Color", "Support", "TermsURL", "PrivacyURL", "SenderAddress", "TextName", "TextDomain",
		"LinkBase", "AuthenticatorName", "DefaultLanguage",
	}
	besideSender := []string{"SenderName", "ReplyTo"}
	together := []string{"LogoHosts"}
	alwaysOwn := []string{"Source", "Stopped", "CodeInSubject", "ReportsBeforeHold", "ReportsPerHundred", "ReportDays"}

	field := func(look identity.ProjectLook, name string) any {
		return reflect.ValueOf(look).FieldByName(name).Interface()
	}
	host := filledLook("host", 9)
	empty := DefaultLook()
	empty.Source = SourceHost

	t.Run("every field has its place", func(t *testing.T) {
		t.Parallel()
		var fields []string
		for f := range reflect.TypeFor[identity.ProjectLook]().Fields() {
			fields = append(fields, f.Name)
		}
		assert.ElementsMatch(t, fields, slices.Concat(texts, besideSender, together, alwaysOwn))
	})
	t.Run("nothing of the server's without the source", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, DefaultLook(), Shown(DefaultLook(), host))
	})
	t.Run("every text empty", func(t *testing.T) {
		t.Parallel()
		shown := Shown(empty, host)
		for _, name := range slices.Concat(texts, besideSender, together) {
			assert.Equal(t, field(host, name), field(shown, name), name)
		}
		for _, name := range alwaysOwn {
			assert.Equal(t, field(empty, name), field(shown, name), name)
		}
	})
	t.Run("everything set", func(t *testing.T) {
		t.Parallel()
		own := filledLook("own", 4)
		own.Source, own.CodeInSubject = SourceHost, false
		shown := Shown(own, host)
		assert.Equal(t, []string{"own-LogoHosts", "host-LogoHosts"}, shown.LogoHosts)
		shown.LogoHosts = own.LogoHosts
		assert.Equal(t, own, shown)
	})
	for _, set := range texts {
		t.Run("one text set stays: "+set, func(t *testing.T) {
			t.Parallel()
			own := empty
			reflect.ValueOf(&own).Elem().FieldByName(set).SetString("own")
			shown := Shown(own, host)
			assert.Equal(t, "own", field(shown, set))
			for _, name := range texts {
				if name != set {
					assert.Equal(t, field(host, name), field(shown, name), name)
				}
			}
		})
	}
	t.Run("its own sender's address with nothing beside it", func(t *testing.T) {
		t.Parallel()
		own := empty
		own.SenderAddress = "hello@beta.example"
		shown := Shown(own, host)
		assert.Equal(t, "hello@beta.example", shown.SenderAddress)
		assert.Empty(t, shown.SenderName)
		assert.Empty(t, shown.ReplyTo)
	})
	t.Run("its own sender's name at the server's address", func(t *testing.T) {
		t.Parallel()
		own := empty
		own.SenderName = "Beta"
		shown := Shown(own, host)
		assert.Equal(t, "Beta", shown.SenderName)
		assert.Equal(t, host.SenderAddress, shown.SenderAddress)
		assert.Equal(t, host.ReplyTo, shown.ReplyTo)
	})
	t.Run("hosts of both, none twice", func(t *testing.T) {
		t.Parallel()
		own, server := empty, host
		own.LogoHosts = append(make([]string, 0, 8), "a.example", "b.example")
		server.LogoHosts = []string{"b.example", "c.example"}
		assert.Equal(t, []string{"a.example", "b.example", "c.example"}, Shown(own, server).LogoHosts)
		assert.Equal(t, []string{"a.example", "b.example", ""}, own.LogoHosts[:3], "nothing is written behind the project's own")
		assert.Equal(t, []string{"b.example", "c.example"}, server.LogoHosts)
	})
}

func TestNewConfig(t *testing.T) {
	t.Parallel()
	service := func(host Sections) *Service {
		return &Service{host: host, seals: keysSeals{}, now: func() int64 { return contextStart }}
	}
	read := func(t *testing.T, s *Service, projectID string) (Sections, AddressKeys) {
		t.Helper()
		config, err := s.NewConfig(projectID)
		require.NoError(t, err)
		sections, err := Read(config)
		require.NoError(t, err)
		keys, err := readKeys(config)
		require.NoError(t, err)
		return sections, keys
	}
	digests := fullHost()
	digests.Ways.OwnAddresses = ownPublicMail
	digests.Ways.AddressInTokens, digests.Ways.AddressesListed = false, false
	digests.Ways.AddressesKept = keptDigestOfWork

	t.Run("what the server's settings give", func(t *testing.T) {
		t.Parallel()
		sections, keys := read(t, service(fullHost()), "project-1")
		requireSections(t, starting(fullHost()), sections)
		assert.Zero(t, keys)
	})
	t.Run("two projects share no list", func(t *testing.T) {
		t.Parallel()
		s := service(fullHost())
		first, _ := read(t, s, "project-1")
		second, _ := read(t, s, "project-2")
		emptyLists(reflect.ValueOf(&first).Elem())
		requireSections(t, starting(fullHost()), second)
		assert.Equal(t, fullHost(), s.host)
	})
	t.Run("a server that keeps digests gives each project a key of its own", func(t *testing.T) {
		t.Parallel()
		s := service(digests)
		var opened [][]byte
		for _, id := range []string{"project-1", "project-2"} {
			sections, keys := read(t, s, id)
			requireSections(t, starting(digests), sections)
			assert.EqualValues(t, 1, keys.Version)
			key, err := s.open(id, keys)
			require.NoError(t, err)
			require.Len(t, key, 1)
			opened = append(opened, key[0])
		}
		assert.NotEqual(t, opened[0], opened[1])
	})
	t.Run("a server that keeps digests and has no key", func(t *testing.T) {
		t.Parallel()
		s := service(digests)
		s.seals = keysSeals{keyless: true}
		config, err := s.NewConfig("project-1")
		requireKeysRefusal(t, err, refusal.ServerKeyMissing)
		assert.Empty(t, config)
	})
}

func TestName(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	for _, c := range []struct {
		name, config, ofServer string
		// want is the name the project has of its own afterwards.
		want  string
		named bool
	}{
		{name: "nothing is set", config: `{}`, want: "Staff", named: true},
		{name: "both sections are there and no name", config: `{"ways":{"max_emails":3},"look":{"source":"host_default"}}`, want: "Staff", named: true},
		{name: "it has one", config: `{"look":{"name":"Beta"}}`, want: "Beta"},
		{name: "it shows the server's", config: `{"look":{"source":"host_default"}}`, ofServer: "The server"},
		{name: "the server has one and the project does not show it", config: `{"look":{}}`, ofServer: "The server", want: "Staff", named: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newContextWorld(db)
			w.host.Look.Name = c.ofServer
			_, id := w.project(t, c.config)
			before, err := w.projects.ByID(t.Context(), id)
			require.NoError(t, err)
			want, err := Read(before.ConfigJSON)
			require.NoError(t, err)
			want.Look.Name = c.want

			named, err := w.Name(t.Context(), id, "Staff")
			require.NoError(t, err)
			assert.Equal(t, c.named, named)
			after, err := w.projects.ByID(t.Context(), id)
			require.NoError(t, err)
			got, err := Read(after.ConfigJSON)
			require.NoError(t, err)
			requireSections(t, want, got)

			named, err = w.Name(t.Context(), id, "Staff")
			require.NoError(t, err)
			assert.False(t, named, "a second start changes nothing")
		})
	}
	t.Run("there is no such project", func(t *testing.T) {
		t.Parallel()
		named, err := newContextWorld(db).Name(t.Context(), "nowhere", "Staff")
		require.ErrorContains(t, err, "nowhere")
		assert.False(t, named)
	})
}

func TestFill(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	// sections reads what is stored for a project, and its version.
	sections := func(t *testing.T, w *contextWorld, id string) (Sections, int64) {
		t.Helper()
		row, err := w.projects.ByID(t.Context(), id)
		require.NoError(t, err)
		require.NotNil(t, row)
		got, err := Read(row.ConfigJSON)
		require.NoError(t, err)
		return got, row.ConfigVersion
	}

	t.Run("an empty configuration, and nothing is left for a second time", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		id := identity.ProjectOf(storetest.Project(t, db)).ID
		filled, err := w.Fill(t.Context(), id)
		require.NoError(t, err)
		assert.Equal(t, 1, filled)

		want := starting(w.host)
		want.Look.Source = SourceHost
		got, version := sections(t, w, id)
		requireSections(t, want, got)
		assert.EqualValues(t, 1, version)
		ctx, err := w.With(t.Context(), id)
		require.NoError(t, err)
		assert.Equal(t, hostColor, identity.ProjectOf(ctx).Look.Color, "the server's look is the one of this project")
		lines := w.events.written()
		require.Len(t, lines, 1)
		assert.Equal(t, eventSaved, lines[0].EventType)
		assert.Equal(t, id, lines[0].ProjectID)

		filled, err = w.Fill(t.Context(), id)
		require.NoError(t, err)
		assert.Zero(t, filled)
		_, version = sections(t, w, id)
		assert.EqualValues(t, 1, version)
		assert.Len(t, w.events.written(), 1)
	})
	t.Run("the ways are there and stay", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, id := w.project(t, `{"ways":{"max_emails":2}}`)
		filled, err := w.Fill(t.Context(), id)
		require.NoError(t, err)
		assert.Equal(t, 1, filled)
		got, _ := sections(t, w, id)
		assert.Equal(t, 2, got.Ways.MaxEmails)
		assert.Equal(t, SourceHost, got.Look.Source)
	})
	t.Run("the look is there and stays, and so does what this package does not know", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{"look":{"name":"Beta"},"ways":null,"another":{"kept":true}}`)
		filled, err := w.Fill(t.Context(), id)
		require.NoError(t, err)
		assert.Equal(t, 1, filled)
		got, _ := sections(t, w, id)
		assert.Equal(t, w.host.Ways.MaxEmails, got.Ways.MaxEmails)
		assert.Equal(t, "Beta", got.Look.Name)
		assert.Equal(t, SourceProject, got.Look.Source)
		var kept bool
		require.NoError(t, db.QueryRow(ctx, `SELECT (config_json #>> '{another,kept}')::boolean FROM projects WHERE id = $1`, id).Scan(&kept))
		assert.True(t, kept)
	})
	t.Run("both there writes nothing", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, id := w.project(t, `{"ways":{},"look":{}}`)
		_, before := sections(t, w, id)
		filled, err := w.Fill(t.Context(), id)
		require.NoError(t, err)
		assert.Zero(t, filled)
		_, after := sections(t, w, id)
		assert.Equal(t, before, after)
		assert.Empty(t, w.events.written())
	})
	t.Run("two servers at once", func(t *testing.T) {
		t.Parallel()
		id := identity.ProjectOf(storetest.Project(t, db)).ID
		start := make(chan struct{})
		filled, errs := make([]int, 2), make([]error, 2)
		var wg sync.WaitGroup
		for i := range errs {
			w := newContextWorld(db)
			wg.Go(func() {
				<-start
				filled[i], errs[i] = w.Fill(t.Context(), id)
			})
		}
		close(start)
		wg.Wait()
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		assert.Equal(t, 1, filled[0]+filled[1])
		_, version := sections(t, newContextWorld(db), id)
		assert.EqualValues(t, 1, version)
	})
	t.Run("what another server wrote between the look and the lock stays", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		slow, _ := storetest.New(t, cut.Into)
		w, other := newContextWorld(slow), newContextWorld(db)
		ctx := storetest.Project(t, db)
		id := identity.ProjectOf(ctx).ID
		var wrote atomic.Bool
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "FOR NO KEY UPDATE") && wrote.CompareAndSwap(false, true) {
				other.configure(ctx, t, `{"look":{"name":"Beta"}}`)
			}
			return storetest.Answered
		})
		filled, err := w.Fill(t.Context(), id)
		require.NoError(t, err)
		assert.True(t, wrote.Load())
		assert.Equal(t, 1, filled)
		got, version := sections(t, other, id)
		assert.Equal(t, "Beta", got.Look.Name)
		assert.Equal(t, w.host.Ways.MaxEmails, got.Ways.MaxEmails)
		assert.EqualValues(t, 2, version)
	})
	t.Run("a project that is not there", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		id := identity.ProjectOf(storetest.Project(t, db)).ID
		filled, err := w.Fill(t.Context(), id, "nobody")
		requireKeysRefusal(t, err, refusal.ProjectUnknown)
		assert.Contains(t, err.Error(), "nobody")
		assert.Equal(t, 1, filled, "the one before it is done")
	})
	t.Run("a configuration that cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, id := w.project(t, unreadable)
		filled, err := w.Fill(t.Context(), id)
		require.Error(t, err)
		assert.Contains(t, err.Error(), id)
		assert.Zero(t, filled)
	})
}

func TestTheHostsLookIsShownOnlyWhereAsked(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	host, err := ReadHost(
		`{"max_emails":2,"merge_accounts":true}`,
		`{"name":"Acme","color":"#1a73e8","sender_address":"hello@acme.example","sender_name":"Acme"}`,
		hostFits)
	require.NoError(t, err)
	w := newContextWorld(db)
	w.host = host

	// saved returns the context of a new project that saved a configuration.
	saved := func(config string) context.Context {
		id := identity.ProjectOf(storetest.Project(t, db)).ID
		_, err := w.Save(t.Context(), id, 0, config)
		require.NoError(t, err)
		ctx, err := w.With(t.Context(), id)
		require.NoError(t, err)
		return ctx
	}

	asks := saved(`{"look":{"source":"host_default","name":"Beta"}}`)
	look := identity.ProjectOf(asks).Look
	assert.Equal(t, "Beta", look.Name)
	assert.Equal(t, "#1a73e8", look.Color)
	assert.Equal(t, "hello@acme.example", look.SenderAddress)
	assert.Equal(t, "Acme", look.SenderName)

	own, err := w.OwnLook(asks)
	require.NoError(t, err)
	want := DefaultLook()
	want.Source, want.Name = SourceHost, "Beta"
	assert.Equal(t, want, own)

	alone := saved(`{"look":{"source":"project","name":"Beta"}}`)
	want.Source = SourceProject
	assert.Equal(t, want, identity.ProjectOf(alone).Look, "its name and nothing else")

	config, err := w.NewConfig("project-1")
	require.NoError(t, err)
	project := identity.ProjectOf(saved(config))
	assert.Equal(t, 2, project.Ways.MaxEmails)
	assert.True(t, project.Ways.MergeAccounts)
	assert.Empty(t, project.Look.Name)
	assert.Empty(t, project.Look.SenderAddress)
	assert.Empty(t, project.Look.SenderName)
}
